//! 7-Zip (`.7z`) writer.
//!
//! Written from the public `7zFormat.txt` description of the container.
//! The builder streams file bodies through the selected coder straight
//! onto the device, right after the 32-byte signature header, and keeps
//! only per-file metadata in memory. On [`finish`](ArchiveBuilder::finish)
//! it appends the end header (by default LZMA-packed behind a
//! `kEncodedHeader`, as 7-Zip does) and finally fills in the signature
//! header, whose CRCs cover the header just written.
//!
//! ```text
//!   0      signature header (32 bytes, written last)
//!   32     pack stream of folder 0, folder 1, …   (streamed as files arrive)
//!          [packed header stream]                 (kEncodedHeader only)
//!          next header (plain kHeader or kEncodedHeader)
//! ```
//!
//! ## Coders
//!
//! - **LZMA2** (default): files are concatenated into solid folders, a new
//!   folder starting once the current one reaches
//!   [`SevenZWriteOpts::solid_size`] (unlimited by default) — or one folder
//!   per file with `solid=false`.
//! - **Copy**: same folder layout, bodies stored verbatim (`level=0` also
//!   selects it, as 7-Zip's `-mx0` does).
//!
//! ## Entries
//!
//! Names are UTF-16LE with `/` separators (as 7-Zip writes them on Unix).
//! Directories and empty files are `kEmptyStream` entries (`kEmptyFile`
//! for the latter). Every entry carries `kMTime` and `kAttributes`; the
//! attributes hold the Windows bits in the low 16 bits and, flagged by
//! `0x8000`, the full Unix `st_mode` (type + permissions) in the high 16
//! bits. Symlinks are stored as 7-Zip's `-snl` does: a regular stream
//! whose data is the link target, with `S_IFLNK` in the Unix mode.
//! Device nodes, FIFOs and sockets have no 7z representation and are
//! refused.

use std::io::Read;

use compcol::{Encoder as _, Flush, Status};

use crate::block::BlockDevice;
use crate::fs::archive::ArchiveBuilder;
use crate::fs::archive::{ArchiveFs, tree};
use crate::fs::{DeviceKind, FileMeta};
use crate::{Error, Result};

/// Signature header length; pack streams start right after it.
const SIGNATURE_HEADER_LEN: u64 = 32;
const SIGNATURE: [u8; 6] = [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C];
/// Format version written (major 0, minor 4 — what current 7-Zip emits).
const VERSION: [u8; 2] = [0, 4];

// Property ids (7zFormat.txt).
const K_END: u8 = 0x00;
const K_HEADER: u8 = 0x01;
const K_MAIN_STREAMS_INFO: u8 = 0x04;
const K_FILES_INFO: u8 = 0x05;
const K_PACK_INFO: u8 = 0x06;
const K_UNPACK_INFO: u8 = 0x07;
const K_SUBSTREAMS_INFO: u8 = 0x08;
const K_SIZE: u8 = 0x09;
const K_CRC: u8 = 0x0A;
const K_FOLDER: u8 = 0x0B;
const K_CODERS_UNPACK_SIZE: u8 = 0x0C;
const K_NUM_UNPACK_STREAM: u8 = 0x0D;
const K_EMPTY_STREAM: u8 = 0x0E;
const K_EMPTY_FILE: u8 = 0x0F;
const K_NAME: u8 = 0x11;
const K_MTIME: u8 = 0x14;
const K_ATTRIBUTES: u8 = 0x15;
const K_ENCODED_HEADER: u8 = 0x17;

// Coder ids.
const CODER_COPY: &[u8] = &[0x00];
const CODER_LZMA2: &[u8] = &[0x21];
const CODER_LZMA: &[u8] = &[0x03, 0x01, 0x01];

// Windows attribute bits.
const FILE_ATTRIBUTE_READONLY: u32 = 0x01;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;
/// p7zip / 7-Zip extension: the high 16 bits hold the Unix `st_mode`.
const FILE_ATTRIBUTE_UNIX_EXTENSION: u32 = 0x8000;

const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

/// Seconds between 1601-01-01 (FILETIME epoch) and 1970-01-01.
const FILETIME_UNIX_OFFSET: u64 = 11_644_473_600;

/// Largest dictionary compcol's LZMA2 encoder searches (fixed 4 MiB).
const LZMA2_MAX_DICT: u64 = 4 << 20;
/// Smallest dictionary LZMA2 can advertise.
const LZMA2_MIN_DICT: u64 = 4 << 10;

/// I/O chunk used when streaming bodies and draining the encoder.
const CHUNK: usize = 64 * 1024;

/// Coder used for file data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SevenZCompression {
    /// Bodies stored verbatim (coder `00`).
    Copy,
    /// Raw LZMA2 (coder `21`).
    Lzma2,
}

impl SevenZCompression {
    fn parse(s: &str) -> Option<Self> {
        Some(match s.to_ascii_lowercase().as_str() {
            "copy" | "store" | "stored" | "none" => Self::Copy,
            "lzma2" => Self::Lzma2,
            _ => return None,
        })
    }
}

/// 7z creation options.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SevenZWriteOpts {
    /// Coder for file data.
    pub compression: SevenZCompression,
    /// Compression level 0..=9. `0` selects [`SevenZCompression::Copy`]
    /// (as 7-Zip's `-mx0`); otherwise it sets the LZMA level of the packed
    /// header. compcol's LZMA2 encoder has a single fixed tuning, so the
    /// level does not change file-data compression.
    pub level: u32,
    /// Pack files together into solid folders (`true`, default) or give
    /// every file its own folder.
    pub solid: bool,
    /// Start a new solid folder once the current one holds at least this
    /// many uncompressed bytes. `None` = unlimited (one folder).
    pub solid_size: Option<u64>,
    /// LZMA2 dictionary size in bytes, `4 KiB..=4 MiB` (4 MiB, compcol's
    /// encoder window, by default). A smaller value resets the dictionary
    /// every `dict_size` bytes so decoders need only that much memory.
    pub dict_size: u64,
    /// Pack the end header with LZMA behind a `kEncodedHeader` (default),
    /// falling back to a plain header when that would not be smaller.
    pub header_compression: bool,
}

impl Default for SevenZWriteOpts {
    fn default() -> Self {
        Self {
            compression: SevenZCompression::Lzma2,
            level: 6,
            solid: true,
            solid_size: None,
            dict_size: LZMA2_MAX_DICT,
            header_compression: true,
        }
    }
}

impl SevenZWriteOpts {
    /// Consume the 7z keys from `bag`: `compression=lzma2|copy`,
    /// `level=0..9`, `solid=bool`, `solid_size=SIZE`, `dict_size=SIZE`,
    /// `header_compression=bool`.
    pub fn apply_options(&mut self, bag: &mut crate::format_opts::OptionMap) -> Result<()> {
        if let Some(l) = bag.take_u32("level")? {
            if l > 9 {
                return Err(Error::InvalidArgument(format!(
                    "7z: compression level {l} out of range (0..=9)"
                )));
            }
            self.level = l;
            if l == 0 {
                self.compression = SevenZCompression::Copy;
            }
        }
        // After `level` so an explicit method wins over `level=0`.
        if let Some(c) = bag.take_str("compression") {
            self.compression = SevenZCompression::parse(&c).ok_or_else(|| {
                Error::InvalidArgument(format!(
                    "7z: unknown compression {c:?} (use `lzma2` or `copy`)"
                ))
            })?;
        }
        if let Some(s) = bag.take_bool("solid")? {
            self.solid = s;
        }
        if let Some(sz) = bag.take_size("solid_size")? {
            if sz == 0 {
                return Err(Error::InvalidArgument(
                    "7z: solid_size must be non-zero (use solid=false for one folder per file)"
                        .into(),
                ));
            }
            self.solid_size = Some(sz);
        }
        if let Some(d) = bag.take_size("dict_size")? {
            if !(LZMA2_MIN_DICT..=LZMA2_MAX_DICT).contains(&d) {
                return Err(Error::InvalidArgument(format!(
                    "7z: dict_size {d} out of range (4KiB..=4MiB — compcol's LZMA2 \
                     encoder window is 4 MiB)"
                )));
            }
            self.dict_size = d;
        }
        if let Some(h) = bag.take_bool("header_compression")? {
            self.header_compression = h;
        }
        Ok(())
    }
}

/// Write-only 7z filesystem handle: `create_*` stream into the archive,
/// `flush` writes the header. Reading goes through
/// [`SevenZFs`](super::sevenz::SevenZFs).
pub struct SevenZWriterFs(pub ArchiveFs);

impl SevenZWriterFs {
    pub fn format(_dev: &mut dyn BlockDevice, opts: &SevenZWriteOpts) -> Result<Self> {
        Ok(Self(ArchiveFs::writer(
            "7z",
            Box::new(SevenZWriter::new(opts.clone())),
        )))
    }
}

crate::impl_archive_fs_filesystem!(SevenZWriterFs);

/// Lets the generic create/repack helpers format a 7z archive. `open` is
/// refused: this handle only writes — read through
/// [`SevenZFs`](super::sevenz::SevenZFs).
impl crate::fs::FilesystemFactory for SevenZWriterFs {
    type FormatOpts = SevenZWriteOpts;
    fn format(dev: &mut dyn BlockDevice, opts: &Self::FormatOpts) -> Result<Self> {
        Self::format(dev, opts)
    }
    fn open(_dev: &mut dyn BlockDevice) -> Result<Self> {
        Err(Error::Unsupported(
            "7z: the writer handle cannot open an archive (use SevenZFs)".into(),
        ))
    }
}

/// One archive entry's metadata (kept until the header is written).
struct Entry {
    name: String,
    /// Has a data stream (non-empty file or symlink).
    has_stream: bool,
    /// Empty-stream entry that is a file (not a directory).
    empty_file: bool,
    mtime: u32,
    attrib: u32,
}

/// A finished folder: one coder, one pack stream.
struct Folder {
    method: SevenZCompression,
    pack_size: u64,
    unpack_size: u64,
    /// Per-file (size, CRC-32) of the substreams, in order.
    substreams: Vec<(u64, u32)>,
}

/// The folder currently receiving data.
struct OpenFolder {
    method: SevenZCompression,
    lzma2: Option<Box<compcol::lzma2::Encoder>>,
    pack_size: u64,
    unpack_size: u64,
    /// Bytes fed since the last LZMA2 dictionary reset.
    since_reset: u64,
    substreams: Vec<(u64, u32)>,
}

/// Streaming 7z builder (see the module docs).
pub struct SevenZWriter {
    opts: SevenZWriteOpts,
    /// Next free device offset.
    pos: u64,
    entries: Vec<Entry>,
    folders: Vec<Folder>,
    open: Option<OpenFolder>,
    buf: Vec<u8>,
    out: Vec<u8>,
}

impl SevenZWriter {
    pub fn new(opts: SevenZWriteOpts) -> Self {
        Self {
            opts,
            pos: SIGNATURE_HEADER_LEN,
            entries: Vec::new(),
            folders: Vec::new(),
            open: None,
            buf: vec![0; CHUNK],
            out: vec![0; CHUNK],
        }
    }

    fn name_of(path: &str) -> Result<String> {
        let n = tree::normalise_path(path);
        let n = n.trim_start_matches('/');
        if n.is_empty() {
            return Err(Error::InvalidArgument("7z: empty entry path".into()));
        }
        Ok(n.to_string())
    }

    /// Close the open folder: flush the encoder and record the folder.
    fn close_folder(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        let Some(mut f) = self.open.take() else {
            return Ok(());
        };
        if let Some(enc) = f.lzma2.as_mut() {
            loop {
                let (p, st) = enc.finish(&mut self.out).map_err(codec_err)?;
                dev.write_at(self.pos, &self.out[..p.written])?;
                self.pos += p.written as u64;
                f.pack_size += p.written as u64;
                if st == Status::StreamEnd {
                    break;
                }
            }
        }
        self.folders.push(Folder {
            method: f.method,
            pack_size: f.pack_size,
            unpack_size: f.unpack_size,
            substreams: f.substreams,
        });
        Ok(())
    }

    /// Make sure a folder is open that may take another file.
    fn ensure_folder(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        if let Some(f) = &self.open {
            let full = !self.opts.solid
                || self
                    .opts
                    .solid_size
                    .is_some_and(|limit| f.unpack_size >= limit);
            if !full {
                return Ok(());
            }
            self.close_folder(dev)?;
        }
        let method = self.opts.compression;
        self.open = Some(OpenFolder {
            method,
            lzma2: (method == SevenZCompression::Lzma2)
                .then(|| Box::new(compcol::lzma2::Encoder::new())),
            pack_size: 0,
            unpack_size: 0,
            since_reset: 0,
            substreams: Vec::new(),
        });
        Ok(())
    }

    /// Feed `data` through the open folder's coder onto the device.
    fn feed(&mut self, dev: &mut dyn BlockDevice, mut data: &[u8]) -> Result<()> {
        let dict = self.opts.dict_size;
        let f = self.open.as_mut().expect("folder open");
        let Some(enc) = f.lzma2.as_mut() else {
            dev.write_at(self.pos, data)?;
            self.pos += data.len() as u64;
            f.pack_size += data.len() as u64;
            return Ok(());
        };
        while !data.is_empty() {
            // Reset the dictionary every `dict` bytes so no match reaches
            // further back than the advertised dictionary size.
            if f.since_reset == dict {
                loop {
                    let (p, st) = enc.flush(&mut self.out, Flush::Full).map_err(codec_err)?;
                    dev.write_at(self.pos, &self.out[..p.written])?;
                    self.pos += p.written as u64;
                    f.pack_size += p.written as u64;
                    if st == Status::InputEmpty {
                        break;
                    }
                }
                f.since_reset = 0;
            }
            let room = (dict - f.since_reset).min(data.len() as u64) as usize;
            let (mut part, rest) = data.split_at(room);
            data = rest;
            f.since_reset += part.len() as u64;
            while !part.is_empty() {
                let (p, _) = enc.encode(part, &mut self.out).map_err(codec_err)?;
                dev.write_at(self.pos, &self.out[..p.written])?;
                self.pos += p.written as u64;
                f.pack_size += p.written as u64;
                part = &part[p.consumed..];
            }
        }
        Ok(())
    }

    /// Append one file's data as a substream of the open folder.
    fn push_stream(
        &mut self,
        dev: &mut dyn BlockDevice,
        body: &mut dyn Read,
        len: u64,
    ) -> Result<()> {
        self.ensure_folder(dev)?;
        let mut crc = 0u32;
        let mut remaining = len;
        let mut buf = std::mem::take(&mut self.buf);
        let res: Result<()> = (|| {
            while remaining > 0 {
                let want = remaining.min(buf.len() as u64) as usize;
                body.read_exact(&mut buf[..want]).map_err(Error::from)?;
                crc = crate::crc::crc32_append(crc, &buf[..want]);
                self.feed(dev, &buf[..want])?;
                remaining -= want as u64;
            }
            Ok(())
        })();
        self.buf = buf;
        res?;
        let f = self.open.as_mut().expect("folder open");
        f.unpack_size += len;
        f.substreams.push((len, crc));
        Ok(())
    }

    fn add_entry(
        &mut self,
        dev: &mut dyn BlockDevice,
        name: String,
        unix_mode: u32,
        meta: &FileMeta,
        body: Option<(&mut dyn Read, u64)>,
    ) -> Result<()> {
        let is_dir = unix_mode & 0o170000 == S_IFDIR;
        let has_stream = matches!(body, Some((_, len)) if len > 0);
        if let Some((r, len)) = body
            && len > 0
        {
            self.push_stream(dev, r, len)?;
        }
        self.entries.push(Entry {
            name,
            has_stream,
            empty_file: !has_stream && !is_dir,
            mtime: meta.mtime,
            attrib: attributes(unix_mode),
        });
        Ok(())
    }
}

fn codec_err(e: compcol::Error) -> Error {
    Error::InvalidImage(format!("7z: encoder error: {e:?}"))
}

/// Windows attributes + Unix-mode extension for `unix_mode`
/// (type bits | permissions).
fn attributes(unix_mode: u32) -> u32 {
    let mut a = if unix_mode & 0o170000 == S_IFDIR {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_ARCHIVE
    };
    if unix_mode & 0o200 == 0 {
        a |= FILE_ATTRIBUTE_READONLY;
    }
    a | FILE_ATTRIBUTE_UNIX_EXTENSION | (unix_mode << 16)
}

impl ArchiveBuilder for SevenZWriter {
    fn add_file_streaming(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        body: &mut dyn Read,
        len: u64,
        meta: FileMeta,
    ) -> Result<()> {
        let name = Self::name_of(path)?;
        let mode = S_IFREG | u32::from(meta.mode & 0o7777);
        self.add_entry(dev, name, mode, &meta, Some((body, len)))
    }

    fn add_dir(&mut self, dev: &mut dyn BlockDevice, path: &str, meta: FileMeta) -> Result<()> {
        if tree::normalise_path(path) == "/" {
            return Ok(()); // root is implicit
        }
        let name = Self::name_of(path)?;
        let mode = S_IFDIR | u32::from(meta.mode & 0o7777);
        self.add_entry(dev, name, mode, &meta, None)
    }

    fn add_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        target: &str,
        meta: FileMeta,
    ) -> Result<()> {
        let name = Self::name_of(path)?;
        let mode = S_IFLNK | u32::from(meta.mode & 0o7777);
        let mut t = target.as_bytes();
        let len = t.len() as u64;
        self.add_entry(dev, name, mode, &meta, Some((&mut t, len)))
    }

    fn add_device(
        &mut self,
        _dev: &mut dyn BlockDevice,
        path: &str,
        _kind: DeviceKind,
        _major: u32,
        _minor: u32,
        _meta: FileMeta,
    ) -> Result<()> {
        Err(Error::Unsupported(format!(
            "7z: cannot store device/special node {path:?} — 7z has no such entry type"
        )))
    }

    fn finish(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        self.close_folder(dev)?;
        let mut start = [0u8; 32];
        start[..6].copy_from_slice(&SIGNATURE);
        start[6..8].copy_from_slice(&VERSION);

        if !self.entries.is_empty() {
            let header = build_header(&self.entries, &self.folders, self.opts.dict_size);
            let mut next = header.clone();
            if self.opts.header_compression {
                let level = self.opts.level.max(1) as u8;
                let (props, packed) = lzma_compress(&header, level)?;
                let enc = build_encoded_header(
                    self.pos - SIGNATURE_HEADER_LEN,
                    packed.len() as u64,
                    &props,
                    header.len() as u64,
                    crate::crc::crc32(&header),
                );
                if packed.len() + enc.len() < header.len() {
                    dev.write_at(self.pos, &packed)?;
                    self.pos += packed.len() as u64;
                    next = enc;
                }
            }
            let next_off = self.pos - SIGNATURE_HEADER_LEN;
            dev.write_at(self.pos, &next)?;
            self.pos += next.len() as u64;
            start[12..20].copy_from_slice(&next_off.to_le_bytes());
            start[20..28].copy_from_slice(&(next.len() as u64).to_le_bytes());
            start[28..32].copy_from_slice(&crate::crc::crc32(&next).to_le_bytes());
        }
        let start_crc = crate::crc::crc32(&start[12..32]);
        start[8..12].copy_from_slice(&start_crc.to_le_bytes());
        dev.write_at(0, &start)?;
        dev.sync()?;
        Ok(())
    }

    fn position(&self) -> u64 {
        self.pos
    }
}

// ─── header serialisation ──────────────────────────────────────────────

/// 7z variable-length `UINT64`: the count of leading 1 bits in the first
/// byte is the number of extra little-endian bytes; the first byte's
/// remaining low bits hold the value's top bits.
fn put_num(out: &mut Vec<u8>, v: u64) {
    for extra in 0..8u32 {
        if v < 1u64 << (7 * (extra + 1)) {
            let mask = !(0xFFu8 >> extra);
            let high = (v >> (8 * extra)) as u8;
            out.push(mask | high);
            out.extend_from_slice(&v.to_le_bytes()[..extra as usize]);
            return;
        }
    }
    out.push(0xFF);
    out.extend_from_slice(&v.to_le_bytes());
}

/// Bit vector, most significant bit of each byte first.
fn put_bits(out: &mut Vec<u8>, bits: &[bool]) {
    for chunk in bits.chunks(8) {
        let mut b = 0u8;
        for (i, &set) in chunk.iter().enumerate() {
            if set {
                b |= 0x80 >> i;
            }
        }
        out.push(b);
    }
}

/// A property record: id, size, payload.
fn put_prop(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    put_num(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

/// LZMA2 dictionary-size property byte: the smallest code whose size
/// `(2 | (p & 1)) << (p / 2 + 11)` covers `dict`.
fn lzma2_dict_prop(dict: u64) -> u8 {
    let dict = dict.max(LZMA2_MIN_DICT);
    (0u8..40)
        .find(|&p| (2u64 | u64::from(p & 1)) << (p / 2 + 11) >= dict)
        .unwrap_or(40)
}

/// One single-coder folder record.
fn put_folder(out: &mut Vec<u8>, id: &[u8], props: &[u8]) {
    put_num(out, 1); // NumCoders
    let mut flags = id.len() as u8;
    if !props.is_empty() {
        flags |= 0x20;
    }
    out.push(flags);
    out.extend_from_slice(id);
    if !props.is_empty() {
        put_num(out, props.len() as u64);
        out.extend_from_slice(props);
    }
}

fn build_header(entries: &[Entry], folders: &[Folder], dict_size: u64) -> Vec<u8> {
    let mut h = vec![K_HEADER];

    if !folders.is_empty() {
        h.push(K_MAIN_STREAMS_INFO);

        h.push(K_PACK_INFO);
        put_num(&mut h, 0); // PackPos
        put_num(&mut h, folders.len() as u64);
        h.push(K_SIZE);
        for f in folders {
            put_num(&mut h, f.pack_size);
        }
        h.push(K_END);

        h.push(K_UNPACK_INFO);
        h.push(K_FOLDER);
        put_num(&mut h, folders.len() as u64);
        h.push(0); // External
        for f in folders {
            match f.method {
                SevenZCompression::Copy => put_folder(&mut h, CODER_COPY, &[]),
                SevenZCompression::Lzma2 => {
                    // Matches never reach before the folder start or past
                    // `dict_size`, so the smaller of the two suffices.
                    let prop = lzma2_dict_prop(f.unpack_size.min(dict_size));
                    put_folder(&mut h, CODER_LZMA2, &[prop]);
                }
            }
        }
        h.push(K_CODERS_UNPACK_SIZE);
        for f in folders {
            put_num(&mut h, f.unpack_size);
        }
        h.push(K_END);

        h.push(K_SUBSTREAMS_INFO);
        if folders.iter().any(|f| f.substreams.len() != 1) {
            h.push(K_NUM_UNPACK_STREAM);
            for f in folders {
                put_num(&mut h, f.substreams.len() as u64);
            }
        }
        if folders.iter().any(|f| f.substreams.len() > 1) {
            h.push(K_SIZE);
            for f in folders {
                for &(size, _) in &f.substreams[..f.substreams.len() - 1] {
                    put_num(&mut h, size);
                }
            }
        }
        h.push(K_CRC);
        h.push(1); // AllAreDefined
        for f in folders {
            for &(_, crc) in &f.substreams {
                h.extend_from_slice(&crc.to_le_bytes());
            }
        }
        h.push(K_END);

        h.push(K_END); // MainStreamsInfo
    }

    h.push(K_FILES_INFO);
    put_num(&mut h, entries.len() as u64);

    if entries.iter().any(|e| !e.has_stream) {
        let empty: Vec<bool> = entries.iter().map(|e| !e.has_stream).collect();
        let mut v = Vec::new();
        put_bits(&mut v, &empty);
        put_prop(&mut h, K_EMPTY_STREAM, &v);

        let files: Vec<bool> = entries
            .iter()
            .filter(|e| !e.has_stream)
            .map(|e| e.empty_file)
            .collect();
        if files.iter().any(|&b| b) {
            let mut v = Vec::new();
            put_bits(&mut v, &files);
            put_prop(&mut h, K_EMPTY_FILE, &v);
        }
    }

    let mut names = vec![0u8]; // External
    for e in entries {
        for u in e.name.encode_utf16() {
            names.extend_from_slice(&u.to_le_bytes());
        }
        names.extend_from_slice(&[0, 0]);
    }
    put_prop(&mut h, K_NAME, &names);

    let mut times = vec![1u8, 0]; // AllAreDefined, External
    for e in entries {
        let ft = (u64::from(e.mtime) + FILETIME_UNIX_OFFSET) * 10_000_000;
        times.extend_from_slice(&ft.to_le_bytes());
    }
    put_prop(&mut h, K_MTIME, &times);

    let mut attrs = vec![1u8, 0]; // AllAreDefined, External
    for e in entries {
        attrs.extend_from_slice(&e.attrib.to_le_bytes());
    }
    put_prop(&mut h, K_ATTRIBUTES, &attrs);

    h.push(K_END); // FilesInfo
    h.push(K_END); // Header
    h
}

/// `kEncodedHeader` pointing at an LZMA-packed copy of the real header.
fn build_encoded_header(
    pack_pos: u64,
    pack_size: u64,
    props: &[u8],
    unpack_size: u64,
    unpack_crc: u32,
) -> Vec<u8> {
    let mut h = vec![K_ENCODED_HEADER];
    h.push(K_PACK_INFO);
    put_num(&mut h, pack_pos);
    put_num(&mut h, 1);
    h.push(K_SIZE);
    put_num(&mut h, pack_size);
    h.push(K_END);

    h.push(K_UNPACK_INFO);
    h.push(K_FOLDER);
    put_num(&mut h, 1);
    h.push(0); // External
    put_folder(&mut h, CODER_LZMA, props);
    h.push(K_CODERS_UNPACK_SIZE);
    put_num(&mut h, unpack_size);
    h.push(K_CRC);
    h.push(1); // AllAreDefined
    h.extend_from_slice(&unpack_crc.to_le_bytes());
    h.push(K_END);

    h.push(K_END); // StreamsInfo
    h
}

/// Raw LZMA (7z coder `030101`): returns the 5 coder property bytes and
/// the range-coded stream (no end marker — the unpack size bounds it).
fn lzma_compress(data: &[u8], level: u8) -> Result<([u8; 5], Vec<u8>)> {
    // compcol's ZIP framing is `ver(2) props_len(2) props(5) stream`; the
    // 7z coder wants the props out of band and the stream bare.
    let mut enc = compcol::lzma::Encoder::zip(compcol::lzma::EncoderConfig { level }, false);
    let mut framed = Vec::new();
    let mut out = vec![0u8; CHUNK];
    let mut input = data;
    while !input.is_empty() {
        let (p, _) = enc.encode(input, &mut out).map_err(codec_err)?;
        framed.extend_from_slice(&out[..p.written]);
        input = &input[p.consumed..];
    }
    loop {
        let (p, st) = enc.finish(&mut out).map_err(codec_err)?;
        framed.extend_from_slice(&out[..p.written]);
        if st == Status::StreamEnd {
            break;
        }
    }
    if framed.len() < 9 || framed[2..4] != [5, 0] {
        return Err(Error::InvalidImage(
            "7z: unexpected LZMA encoder framing".into(),
        ));
    }
    let mut props = [0u8; 5];
    props.copy_from_slice(&framed[4..9]);
    Ok((props, framed.split_off(9)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;

    fn num(v: u64) -> Vec<u8> {
        let mut o = Vec::new();
        put_num(&mut o, v);
        o
    }

    #[test]
    fn number_encoding() {
        assert_eq!(num(0), [0x00]);
        assert_eq!(num(0x7F), [0x7F]);
        assert_eq!(num(0x80), [0x80, 0x80]);
        assert_eq!(num(0x3FFF), [0xBF, 0xFF]);
        assert_eq!(num(0x4000), [0xC0, 0x00, 0x40]);
        assert_eq!(num(0x12_3456), [0xD2, 0x56, 0x34]);
        assert_eq!(
            num(u64::MAX),
            [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
        );
        assert_eq!(num(1 << 56), {
            let mut v = vec![0xFF];
            v.extend_from_slice(&(1u64 << 56).to_le_bytes());
            v
        });
    }

    #[test]
    fn bit_vectors_msb_first() {
        let mut o = Vec::new();
        put_bits(
            &mut o,
            &[true, false, true, false, false, false, false, false, true],
        );
        assert_eq!(o, [0xA0, 0x80]);
    }

    #[test]
    fn dict_prop() {
        assert_eq!(lzma2_dict_prop(0), 0);
        assert_eq!(lzma2_dict_prop(4096), 0);
        assert_eq!(lzma2_dict_prop(4097), 1); // 6 KiB
        assert_eq!(lzma2_dict_prop(4 << 20), 20);
        assert_eq!(lzma2_dict_prop((4 << 20) - 1), 20);
    }

    #[test]
    fn attribute_bits() {
        // What `7zz a` records on Linux.
        assert_eq!(attributes(S_IFDIR | 0o755), 0x41ED_8010);
        assert_eq!(attributes(S_IFREG | 0o644), 0x81A4_8020);
        assert_eq!(attributes(S_IFREG | 0o444), 0x8124_8021);
        assert_eq!(attributes(S_IFLNK | 0o777), 0xA1FF_8020);
    }

    #[test]
    fn options() {
        let mut o = SevenZWriteOpts::default();
        let mut bag = crate::format_opts::OptionMap::from_cli(
            "compression=copy,solid=false,solid_size=1MiB,dict_size=64KiB,header_compression=off,level=9",
        )
        .unwrap();
        o.apply_options(&mut bag).unwrap();
        assert!(bag.is_empty());
        assert_eq!(o.compression, SevenZCompression::Copy);
        assert!(!o.solid);
        assert_eq!(o.solid_size, Some(1 << 20));
        assert_eq!(o.dict_size, 64 << 10);
        assert!(!o.header_compression);
        assert_eq!(o.level, 9);

        let mut o = SevenZWriteOpts::default();
        let mut bag = crate::format_opts::OptionMap::from_cli("level=0").unwrap();
        o.apply_options(&mut bag).unwrap();
        assert_eq!(o.compression, SevenZCompression::Copy);

        for bad in [
            "level=10",
            "compression=ppmd",
            "dict_size=8MiB",
            "solid_size=0",
        ] {
            let mut bag = crate::format_opts::OptionMap::from_cli(bad).unwrap();
            assert!(
                SevenZWriteOpts::default().apply_options(&mut bag).is_err(),
                "{bad}"
            );
        }
    }

    fn build(opts: SevenZWriteOpts, files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut dev = MemoryBackend::growable();
        let mut w = SevenZWriter::new(opts);
        let meta = FileMeta {
            mtime: 1_700_000_000,
            ..FileMeta::default()
        };
        w.add_dir(&mut dev, "/", meta).unwrap();
        w.add_dir(&mut dev, "/dir", meta).unwrap();
        for (p, d) in files {
            let mut r = *d;
            w.add_file_streaming(&mut dev, p, &mut r, d.len() as u64, meta)
                .unwrap();
        }
        w.add_symlink(&mut dev, "/dir/link", "../a.txt", meta)
            .unwrap();
        w.finish(&mut dev).unwrap();
        let len = w.position() as usize;
        let mut v = dev.into_bytes();
        v.truncate(len);
        v
    }

    /// Check the signature header's CRCs and return the next header.
    fn next_header(img: &[u8]) -> &[u8] {
        assert_eq!(img[..6], SIGNATURE);
        let crc = u32::from_le_bytes(img[8..12].try_into().unwrap());
        assert_eq!(crc, crate::crc::crc32(&img[12..32]));
        let off = u64::from_le_bytes(img[12..20].try_into().unwrap()) as usize;
        let len = u64::from_le_bytes(img[20..28].try_into().unwrap()) as usize;
        let ncrc = u32::from_le_bytes(img[28..32].try_into().unwrap());
        let h = &img[32 + off..32 + off + len];
        assert_eq!(32 + off + len, img.len());
        assert_eq!(ncrc, crate::crc::crc32(h));
        h
    }

    #[test]
    fn plain_header_layout() {
        let opts = SevenZWriteOpts {
            compression: SevenZCompression::Copy,
            header_compression: false,
            ..SevenZWriteOpts::default()
        };
        let img = build(opts, &[("a.txt", b"hello\n"), ("dir/empty", b"")]);
        // Copy: the bodies sit verbatim right after the signature header.
        assert_eq!(&img[32..38], b"hello\n");
        assert_eq!(&img[38..46], b"../a.txt");
        let h = next_header(&img);
        assert_eq!(h[0], K_HEADER);
        assert_eq!(h[1], K_MAIN_STREAMS_INFO);
        assert_eq!(*h.last().unwrap(), K_END);
    }

    #[test]
    fn encoded_header_layout() {
        let names: Vec<String> = (0..50).map(|i| format!("dir/file-{i:03}.txt")).collect();
        let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
        let img = build(SevenZWriteOpts::default(), &files);
        let h = next_header(&img);
        assert_eq!(h[0], K_ENCODED_HEADER);
    }

    #[test]
    fn empty_archive() {
        let mut dev = MemoryBackend::growable();
        let mut w = SevenZWriter::new(SevenZWriteOpts::default());
        w.finish(&mut dev).unwrap();
        assert_eq!(w.position(), 32);
        let img = dev.into_bytes();
        assert_eq!(img[..6], SIGNATURE);
        assert!(img[12..32].iter().all(|&b| b == 0));
        assert_eq!(
            u32::from_le_bytes(img[8..12].try_into().unwrap()),
            crate::crc::crc32(&[0u8; 20])
        );
    }

    #[test]
    fn devices_refused() {
        let mut dev = MemoryBackend::growable();
        let mut w = SevenZWriter::new(SevenZWriteOpts::default());
        let e = w.add_device(
            &mut dev,
            "/null",
            DeviceKind::Char,
            1,
            3,
            FileMeta::default(),
        );
        assert!(matches!(e, Err(Error::Unsupported(_))));
    }

    #[test]
    fn non_solid_one_folder_per_file() {
        let mut dev = MemoryBackend::growable();
        let mut w = SevenZWriter::new(SevenZWriteOpts {
            solid: false,
            ..SevenZWriteOpts::default()
        });
        for i in 0..3 {
            let d = vec![i as u8; 1000];
            w.add_file_streaming(
                &mut dev,
                &format!("f{i}"),
                &mut &d[..],
                1000,
                FileMeta::default(),
            )
            .unwrap();
        }
        w.finish(&mut dev).unwrap();
        assert_eq!(w.folders.len(), 3);
        assert!(w.folders.iter().all(|f| f.substreams.len() == 1));
    }

    #[test]
    fn solid_size_splits_folders() {
        let mut dev = MemoryBackend::growable();
        let mut w = SevenZWriter::new(SevenZWriteOpts {
            solid_size: Some(2500),
            ..SevenZWriteOpts::default()
        });
        for i in 0..5 {
            let d = vec![i as u8; 1000];
            w.add_file_streaming(
                &mut dev,
                &format!("f{i}"),
                &mut &d[..],
                1000,
                FileMeta::default(),
            )
            .unwrap();
        }
        w.finish(&mut dev).unwrap();
        let counts: Vec<usize> = w.folders.iter().map(|f| f.substreams.len()).collect();
        assert_eq!(counts, [3, 2]);
    }

    #[test]
    fn short_body_is_an_error() {
        let mut dev = MemoryBackend::growable();
        let mut w = SevenZWriter::new(SevenZWriteOpts::default());
        let e = w.add_file_streaming(&mut dev, "f", &mut &b"abc"[..], 10, FileMeta::default());
        assert!(e.is_err());
    }

    /// Copy folders + an LZMA-packed header read back through the existing
    /// reader.
    #[test]
    fn reader_roundtrip_copy() {
        use crate::fs::Filesystem;
        use std::path::Path;
        let big: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
        for hc in [true, false] {
            for solid in [true, false] {
                let opts = SevenZWriteOpts {
                    compression: SevenZCompression::Copy,
                    header_compression: hc,
                    solid,
                    ..SevenZWriteOpts::default()
                };
                let img = build(
                    opts,
                    &[("a.txt", b"hello\n"), ("dir/big", &big), ("e", b"")],
                );
                let mut dev = MemoryBackend::new(img.len() as u64);
                dev.write_at(0, &img).unwrap();
                let mut fs = crate::fs::archive::sevenz::SevenZFs::open(&mut dev).unwrap();
                let mut got = Vec::new();
                fs.read_file(&mut dev, Path::new("/a.txt"))
                    .unwrap()
                    .read_to_end(&mut got)
                    .unwrap();
                assert_eq!(got, b"hello\n");
                got.clear();
                fs.read_file(&mut dev, Path::new("/dir/big"))
                    .unwrap()
                    .read_to_end(&mut got)
                    .unwrap();
                assert_eq!(got, big);
                let mut names: Vec<String> = fs
                    .list(&mut dev, Path::new("/dir"))
                    .unwrap()
                    .into_iter()
                    .map(|e| e.name)
                    .collect();
                names.sort();
                assert_eq!(names, ["big", "link"]);
                let root: Vec<String> = fs
                    .list(&mut dev, Path::new("/"))
                    .unwrap()
                    .into_iter()
                    .map(|e| e.name)
                    .collect();
                assert!(root.contains(&"e".to_string()));
            }
        }
    }
}
