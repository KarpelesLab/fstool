//! 7-Zip (`.7z`) writer.
//!
//! Written from the public `7zFormat.txt` description of the container.
//! The builder streams file bodies through the selected coder chain
//! straight onto the device, right after the 32-byte signature header,
//! and keeps only per-file metadata in memory. On
//! [`finish`](ArchiveBuilder::finish) it appends the end header (by
//! default LZMA-packed behind a `kEncodedHeader`, as 7-Zip does) and
//! finally fills in the signature header, whose CRCs cover the header
//! just written.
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
//! - **Filters** ([`SevenZWriteOpts::filter`]): a BCJ branch converter
//!   (x86, ARM, ARM-Thumb, ARM64, PPC, SPARC, IA-64, RISC-V) or Delta in
//!   front of the coder, as 7-Zip's `-mf=`.
//! - **AES-256** ([`SevenZWriteOpts::password`], feature `sevenz-aes`):
//!   the coder output is encrypted with 7zAES (AES-256-CBC, SHA-256 key
//!   derivation over 2^19 rounds, no salt, a random IV per folder), as
//!   7-Zip's `-p`. The key is derived once per archive. With
//!   [`SevenZWriteOpts::encrypt_header`] (the default when a password is
//!   set, like `-mhe=on`) the header is encrypted too, so even the file
//!   names need the password.
//!
//! Folders list their coders in 7-Zip's order, packed side first, each
//! coder's input bound to the previous coder's output:
//!
//! ```text
//!   [7zAES] → LZMA2 | Copy → [BCJ | Delta]  → file data
//! ```
//!
//! ## Entries
//!
//! Names are UTF-16LE with `/` separators (as 7-Zip writes them on Unix).
//! Directories and empty files are `kEmptyStream` entries (`kEmptyFile`
//! for the latter). Every entry carries `kMTime` and `kAttributes`;
//! `kCTime` / `kATime` are written for entries whose metadata has a
//! non-zero creation/change or access time. The attributes hold the
//! Windows bits in the low 16 bits and, flagged by `0x8000`, the full
//! Unix `st_mode` (type + permissions) in the high 16 bits. Symlinks are
//! stored as 7-Zip's `-snl` does: a regular stream whose data is the link
//! target, with `S_IFLNK` in the Unix mode. Device nodes, FIFOs and
//! sockets have no 7z representation and are refused.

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
const K_CTIME: u8 = 0x12;
const K_ATIME: u8 = 0x13;
const K_MTIME: u8 = 0x14;
const K_ATTRIBUTES: u8 = 0x15;
const K_ENCODED_HEADER: u8 = 0x17;

// Coder ids.
const CODER_COPY: &[u8] = &[0x00];
const CODER_LZMA2: &[u8] = &[0x21];
const CODER_LZMA: &[u8] = &[0x03, 0x01, 0x01];
const CODER_AES: &[u8] = &[0x06, 0xF1, 0x07, 0x01];
const CODER_DELTA: &[u8] = &[0x03];
const CODER_BCJ_X86: &[u8] = &[0x03, 0x03, 0x01, 0x03];
const CODER_BCJ_PPC: &[u8] = &[0x03, 0x03, 0x02, 0x05];
const CODER_BCJ_IA64: &[u8] = &[0x03, 0x03, 0x04, 0x01];
const CODER_BCJ_ARM: &[u8] = &[0x03, 0x03, 0x05, 0x01];
const CODER_BCJ_ARMT: &[u8] = &[0x03, 0x03, 0x07, 0x01];
const CODER_BCJ_SPARC: &[u8] = &[0x03, 0x03, 0x08, 0x05];
const CODER_BCJ_ARM64: &[u8] = &[0x0A];
const CODER_BCJ_RISCV: &[u8] = &[0x0B];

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

/// Filter applied to file data before the coder (7-Zip's `-mf=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SevenZFilter {
    /// No filter (default).
    None,
    /// BCJ x86 branch converter (`03030103`).
    X86,
    /// BCJ ARM (`03030501`).
    Arm,
    /// BCJ ARM-Thumb (`03030701`).
    ArmThumb,
    /// BCJ ARM64 (`0A`).
    Arm64,
    /// BCJ PowerPC, big-endian (`03030205`).
    Ppc,
    /// BCJ SPARC (`03030805`).
    Sparc,
    /// BCJ IA-64 (`03030401`).
    Ia64,
    /// BCJ RISC-V (`0B`).
    RiscV,
    /// Delta with the given byte distance, `1..=256` (`03`).
    Delta(u16),
}

impl SevenZFilter {
    /// `none`, `bcj` / `x86`, `arm`, `armt`, `arm64`, `ppc`, `sparc`,
    /// `ia64`, `riscv`, `delta` (distance 1) or `delta:N`.
    fn parse(s: &str) -> Option<Self> {
        let s = s.to_ascii_lowercase();
        if let Some(n) = s.strip_prefix("delta:") {
            let d: u16 = n.parse().ok()?;
            return (1..=256).contains(&d).then_some(Self::Delta(d));
        }
        Some(match s.as_str() {
            "none" | "off" => Self::None,
            "bcj" | "x86" => Self::X86,
            "arm" => Self::Arm,
            "armt" | "armthumb" | "thumb" => Self::ArmThumb,
            "arm64" | "aarch64" => Self::Arm64,
            "ppc" | "powerpc" => Self::Ppc,
            "sparc" => Self::Sparc,
            "ia64" => Self::Ia64,
            "riscv" => Self::RiscV,
            "delta" => Self::Delta(1),
            _ => return None,
        })
    }

    /// Coder id and properties, `None` for no filter.
    fn coder(self) -> Option<(&'static [u8], Vec<u8>)> {
        Some(match self {
            Self::None => return None,
            Self::X86 => (CODER_BCJ_X86, Vec::new()),
            Self::Arm => (CODER_BCJ_ARM, Vec::new()),
            Self::ArmThumb => (CODER_BCJ_ARMT, Vec::new()),
            Self::Arm64 => (CODER_BCJ_ARM64, Vec::new()),
            Self::Ppc => (CODER_BCJ_PPC, Vec::new()),
            Self::Sparc => (CODER_BCJ_SPARC, Vec::new()),
            Self::Ia64 => (CODER_BCJ_IA64, Vec::new()),
            Self::RiscV => (CODER_BCJ_RISCV, Vec::new()),
            Self::Delta(d) => (CODER_DELTA, vec![(d - 1) as u8]),
        })
    }

    fn encoder(self) -> Option<Box<dyn compcol::Encoder + Send>> {
        use compcol::bcj;
        let cfg = bcj::Config::default();
        Some(match self {
            Self::None => return None,
            Self::X86 => Box::new(bcj::X86Encoder::new(cfg)),
            Self::Arm => Box::new(bcj::ArmEncoder::new(cfg)),
            Self::ArmThumb => Box::new(bcj::ArmThumbEncoder::new(cfg)),
            Self::Arm64 => Box::new(bcj::Arm64Encoder::new(cfg)),
            Self::Ppc => Box::new(bcj::PpcEncoder::new(cfg)),
            Self::Sparc => Box::new(bcj::SparcEncoder::new(cfg)),
            Self::Ia64 => Box::new(bcj::Ia64Encoder::new(cfg)),
            Self::RiscV => Box::new(bcj::RiscVEncoder::new(cfg)),
            Self::Delta(d) => Box::new(compcol::delta::Encoder::new(usize::from(d))),
        })
    }
}

/// 7z creation options.
#[derive(Clone)]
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
    /// Filter in front of the coder (none by default).
    pub filter: SevenZFilter,
    /// Encrypt file data with 7zAES under this password (UTF-8; 7-Zip
    /// hashes it as UTF-16LE). Needs the `sevenz-aes` feature — without
    /// it, a password makes the writer fail with `Unsupported`.
    pub password: Option<String>,
    /// With a password, also encrypt the header (file names, sizes,
    /// times), like 7-Zip's `-mhe=on`. Default `true`; ignored without a
    /// password.
    pub encrypt_header: bool,
}

impl std::fmt::Debug for SevenZWriteOpts {
    // Never print the password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SevenZWriteOpts")
            .field("compression", &self.compression)
            .field("level", &self.level)
            .field("solid", &self.solid)
            .field("solid_size", &self.solid_size)
            .field("dict_size", &self.dict_size)
            .field("header_compression", &self.header_compression)
            .field("filter", &self.filter)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("encrypt_header", &self.encrypt_header)
            .finish()
    }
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
            filter: SevenZFilter::None,
            password: None,
            encrypt_header: true,
        }
    }
}

impl SevenZWriteOpts {
    /// Consume the 7z keys from `bag`: `compression=lzma2|copy`,
    /// `level=0..9`, `solid=bool`, `solid_size=SIZE`, `dict_size=SIZE`,
    /// `header_compression=bool`,
    /// `filter=none|bcj|arm|armt|arm64|ppc|sparc|ia64|riscv|delta[:N]`,
    /// `password=STRING`, `encrypt_header=bool`.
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
        if let Some(f) = bag.take_str("filter") {
            self.filter = SevenZFilter::parse(&f).ok_or_else(|| {
                Error::InvalidArgument(format!(
                    "7z: unknown filter {f:?} (use none, bcj, arm, armt, arm64, ppc, \
                     sparc, ia64, riscv or delta:1..256)"
                ))
            })?;
        }
        if let Some(p) = bag.take_str("password") {
            if p.is_empty() {
                return Err(Error::InvalidArgument("7z: empty password".into()));
            }
            self.password = Some(p);
        }
        if let Some(e) = bag.take_bool("encrypt_header")? {
            self.encrypt_header = e;
        }
        Ok(())
    }

    /// The header is encrypted: a password is set and `encrypt_header`.
    fn header_encrypted(&self) -> bool {
        self.password.is_some() && self.encrypt_header
    }
}

/// Write-only 7z filesystem handle: `create_*` stream into the archive,
/// `flush` writes the header. Reading goes through
/// [`SevenZFs`](super::sevenz::SevenZFs).
pub struct SevenZWriterFs(pub ArchiveFs);

impl SevenZWriterFs {
    pub fn format(_dev: &mut dyn BlockDevice, opts: &SevenZWriteOpts) -> Result<Self> {
        if opts.password.is_some() {
            seal::available()?;
        }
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
    /// Access / creation-change times; 0 = not provided.
    atime: u32,
    ctime: u32,
    attrib: u32,
}

/// One coder of a finished folder, with the size of its output stream.
struct CoderRec {
    id: &'static [u8],
    props: Vec<u8>,
    unpack_size: u64,
}

/// A finished folder: a coder chain (packed side first), one pack stream.
struct Folder {
    coders: Vec<CoderRec>,
    pack_size: u64,
    /// Per-file (size, CRC-32) of the substreams, in order.
    substreams: Vec<(u64, u32)>,
}

/// AES glue, real with `sevenz-aes` and an uninhabited stand-in without,
/// so the writer itself needs no `cfg`.
#[cfg(feature = "sevenz-aes")]
mod seal {
    use crate::Result;
    use crate::fs::archive::sevenz_aes::{AesCbcEncryptor, AesProps, derive_key};

    pub fn available() -> Result<()> {
        Ok(())
    }

    /// The archive key: derived once, shared by every folder and the
    /// header (same cycles, no salt); each stream gets its own IV.
    pub struct Key {
        base: AesProps,
        key: [u8; 32],
    }

    impl Key {
        pub fn derive(password: &str) -> Result<Self> {
            let base = AesProps::random();
            let key = derive_key(&base, password)?;
            Ok(Self { base, key })
        }

        pub fn stream(&self) -> Stream {
            let props = self.base.with_random_iv();
            Stream {
                enc: AesCbcEncryptor::new(self.key, props.iv()),
                props,
            }
        }
    }

    pub struct Stream {
        props: AesProps,
        enc: AesCbcEncryptor,
    }

    impl Stream {
        pub fn update(&mut self, data: &[u8], out: &mut Vec<u8>) {
            self.enc.update(data, out);
        }
        pub fn finish(&mut self, out: &mut Vec<u8>) {
            self.enc.finish(out);
        }
        pub fn props(&self) -> Vec<u8> {
            self.props.to_bytes()
        }
    }
}

#[cfg(not(feature = "sevenz-aes"))]
mod seal {
    use crate::{Error, Result};

    pub fn available() -> Result<()> {
        Err(Error::Unsupported(
            "7z: writing encrypted archives needs fstool built with the `sevenz-aes` feature"
                .into(),
        ))
    }

    pub enum Key {}

    impl Key {
        pub fn derive(_password: &str) -> Result<Self> {
            available().map(|()| unreachable!())
        }
        pub fn stream(&self) -> Stream {
            match *self {}
        }
    }

    pub enum Stream {}

    impl Stream {
        pub fn update(&mut self, _data: &[u8], _out: &mut Vec<u8>) {
            match *self {}
        }
        pub fn finish(&mut self, _out: &mut Vec<u8>) {
            match *self {}
        }
        pub fn props(&self) -> Vec<u8> {
            match *self {}
        }
    }
}

/// Last stage of a folder: optional encryption, then the device.
struct Sink {
    aes: Option<seal::Stream>,
    /// Bytes that entered this stage (the AES coder's unpack size).
    coded: u64,
    /// Bytes written to the device (the folder's pack size).
    packed: u64,
    scratch: Vec<u8>,
}

impl Sink {
    fn new(aes: Option<seal::Stream>) -> Self {
        Self {
            aes,
            coded: 0,
            packed: 0,
            scratch: Vec::new(),
        }
    }

    fn put(&mut self, dev: &mut dyn BlockDevice, pos: &mut u64, data: &[u8]) -> Result<()> {
        dev.write_at(*pos, data)?;
        *pos += data.len() as u64;
        self.packed += data.len() as u64;
        Ok(())
    }

    fn write(&mut self, dev: &mut dyn BlockDevice, pos: &mut u64, data: &[u8]) -> Result<()> {
        self.coded += data.len() as u64;
        let Some(aes) = self.aes.as_mut() else {
            return self.put(dev, pos, data);
        };
        let mut ct = std::mem::take(&mut self.scratch);
        ct.clear();
        aes.update(data, &mut ct);
        let r = self.put(dev, pos, &ct);
        self.scratch = ct;
        r
    }

    fn finish(&mut self, dev: &mut dyn BlockDevice, pos: &mut u64) -> Result<()> {
        let Some(aes) = self.aes.as_mut() else {
            return Ok(());
        };
        let mut ct = Vec::new();
        aes.finish(&mut ct);
        self.put(dev, pos, &ct)
    }
}

/// Middle stage: LZMA2 (with periodic dictionary resets) or Copy.
struct Compressor {
    lzma2: Option<Box<compcol::lzma2::Encoder>>,
    dict: u64,
    /// Bytes fed since the last LZMA2 dictionary reset.
    since_reset: u64,
    out: Vec<u8>,
}

impl Compressor {
    fn write(
        &mut self,
        dev: &mut dyn BlockDevice,
        pos: &mut u64,
        sink: &mut Sink,
        mut data: &[u8],
    ) -> Result<()> {
        let Some(enc) = self.lzma2.as_mut() else {
            return sink.write(dev, pos, data);
        };
        while !data.is_empty() {
            // Reset the dictionary every `dict` bytes so no match reaches
            // further back than the advertised dictionary size.
            if self.since_reset == self.dict {
                loop {
                    let (p, st) = enc.flush(&mut self.out, Flush::Full).map_err(codec_err)?;
                    sink.write(dev, pos, &self.out[..p.written])?;
                    if st == Status::InputEmpty {
                        break;
                    }
                }
                self.since_reset = 0;
            }
            let room = (self.dict - self.since_reset).min(data.len() as u64) as usize;
            let (mut part, rest) = data.split_at(room);
            data = rest;
            self.since_reset += part.len() as u64;
            while !part.is_empty() {
                let (p, _) = enc.encode(part, &mut self.out).map_err(codec_err)?;
                sink.write(dev, pos, &self.out[..p.written])?;
                part = &part[p.consumed..];
            }
        }
        Ok(())
    }

    fn finish(&mut self, dev: &mut dyn BlockDevice, pos: &mut u64, sink: &mut Sink) -> Result<()> {
        let Some(enc) = self.lzma2.as_mut() else {
            return Ok(());
        };
        loop {
            let (p, st) = enc.finish(&mut self.out).map_err(codec_err)?;
            sink.write(dev, pos, &self.out[..p.written])?;
            if st == Status::StreamEnd {
                return Ok(());
            }
        }
    }
}

/// First stage: a BCJ / Delta filter.
struct Filter {
    enc: Box<dyn compcol::Encoder + Send>,
    out: Vec<u8>,
}

/// The folder currently receiving data: filter → compressor → sink.
struct OpenFolder {
    filter: Option<Filter>,
    comp: Compressor,
    sink: Sink,
    unpack_size: u64,
    substreams: Vec<(u64, u32)>,
}

impl OpenFolder {
    fn write(&mut self, dev: &mut dyn BlockDevice, pos: &mut u64, mut data: &[u8]) -> Result<()> {
        let Some(f) = self.filter.as_mut() else {
            return self.comp.write(dev, pos, &mut self.sink, data);
        };
        while !data.is_empty() {
            let (p, _) = f.enc.encode(data, &mut f.out).map_err(codec_err)?;
            if p.consumed == 0 && p.written == 0 {
                return Err(Error::InvalidImage("7z: filter encoder stalled".into()));
            }
            self.comp
                .write(dev, pos, &mut self.sink, &f.out[..p.written])?;
            data = &data[p.consumed..];
        }
        Ok(())
    }

    fn finish(&mut self, dev: &mut dyn BlockDevice, pos: &mut u64) -> Result<()> {
        if let Some(f) = self.filter.as_mut() {
            loop {
                let (p, st) = f.enc.finish(&mut f.out).map_err(codec_err)?;
                self.comp
                    .write(dev, pos, &mut self.sink, &f.out[..p.written])?;
                if st == Status::StreamEnd {
                    break;
                }
            }
        }
        self.comp.finish(dev, pos, &mut self.sink)?;
        self.sink.finish(dev, pos)
    }
}

/// Streaming 7z builder (see the module docs).
pub struct SevenZWriter {
    opts: SevenZWriteOpts,
    /// Next free device offset.
    pos: u64,
    entries: Vec<Entry>,
    folders: Vec<Folder>,
    open: Option<OpenFolder>,
    /// Archive key, derived on first use when a password is set.
    key: Option<seal::Key>,
    buf: Vec<u8>,
}

impl SevenZWriter {
    pub fn new(opts: SevenZWriteOpts) -> Self {
        Self {
            opts,
            pos: SIGNATURE_HEADER_LEN,
            entries: Vec::new(),
            folders: Vec::new(),
            open: None,
            key: None,
            buf: vec![0; CHUNK],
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

    /// A fresh encryption stream (new IV) when a password is set; derives
    /// the archive key on first use.
    fn cipher(&mut self) -> Result<Option<seal::Stream>> {
        let Some(pw) = self.opts.password.as_deref() else {
            return Ok(None);
        };
        if self.key.is_none() {
            self.key = Some(seal::Key::derive(pw)?);
        }
        Ok(self.key.as_ref().map(seal::Key::stream))
    }

    /// Close the open folder: flush the coder chain and record the folder.
    fn close_folder(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        let Some(mut f) = self.open.take() else {
            return Ok(());
        };
        f.finish(dev, &mut self.pos)?;
        let mut coders = Vec::with_capacity(3);
        if let Some(aes) = &f.sink.aes {
            coders.push(CoderRec {
                id: CODER_AES,
                props: aes.props(),
                unpack_size: f.sink.coded,
            });
        }
        coders.push(match f.comp.lzma2 {
            None => CoderRec {
                id: CODER_COPY,
                props: Vec::new(),
                unpack_size: f.unpack_size,
            },
            // Matches never reach before the folder start or past
            // `dict_size`, so the smaller of the two suffices.
            Some(_) => CoderRec {
                id: CODER_LZMA2,
                props: vec![lzma2_dict_prop(f.unpack_size.min(self.opts.dict_size))],
                unpack_size: f.unpack_size,
            },
        });
        if f.filter.is_some()
            && let Some((id, props)) = self.opts.filter.coder()
        {
            coders.push(CoderRec {
                id,
                props,
                unpack_size: f.unpack_size,
            });
        }
        self.folders.push(Folder {
            coders,
            pack_size: f.sink.packed,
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
        let aes = self.cipher()?;
        let lzma2 = (self.opts.compression == SevenZCompression::Lzma2)
            .then(|| Box::new(compcol::lzma2::Encoder::new()));
        self.open = Some(OpenFolder {
            filter: self.opts.filter.encoder().map(|enc| Filter {
                enc,
                out: vec![0; CHUNK],
            }),
            comp: Compressor {
                lzma2,
                dict: self.opts.dict_size,
                since_reset: 0,
                out: vec![0; CHUNK],
            },
            sink: Sink::new(aes),
            unpack_size: 0,
            substreams: Vec::new(),
        });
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
            let f = self.open.as_mut().expect("folder open");
            while remaining > 0 {
                let want = remaining.min(buf.len() as u64) as usize;
                body.read_exact(&mut buf[..want]).map_err(Error::from)?;
                crc = crate::crc::crc32_append(crc, &buf[..want]);
                f.write(dev, &mut self.pos, &buf[..want])?;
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
            atime: meta.atime,
            ctime: meta.ctime,
            attrib: attributes(unix_mode),
        });
        Ok(())
    }

    /// Write the end header (plain, LZMA-packed or encrypted) after the
    /// pack streams; returns the bytes of the "next header" record.
    // Without `sevenz-aes` the encrypted branch is statically dead: the
    // stand-in cipher stream is uninhabited.
    #[cfg_attr(
        not(feature = "sevenz-aes"),
        allow(unreachable_code, unused_variables, unused_mut, unused_assignments)
    )]
    fn write_header(&mut self, dev: &mut dyn BlockDevice) -> Result<Vec<u8>> {
        let header = build_header(&self.entries, &self.folders);
        let level = self.opts.level.max(1) as u8;
        if self.opts.header_encrypted() {
            // Always a kEncodedHeader: [7zAES, LZMA] or [7zAES] alone.
            let mut stream = header.clone();
            let mut lzma = None;
            if self.opts.header_compression {
                let (props, packed) = lzma_compress(&header, level)?;
                lzma = Some(CoderRec {
                    id: CODER_LZMA,
                    props: props.to_vec(),
                    unpack_size: header.len() as u64,
                });
                stream = packed;
            }
            let mut aes = self.cipher()?.expect("password set");
            let mut ct = Vec::with_capacity(stream.len() + 16);
            aes.update(&stream, &mut ct);
            aes.finish(&mut ct);
            let mut coders = vec![CoderRec {
                id: CODER_AES,
                props: aes.props(),
                unpack_size: stream.len() as u64,
            }];
            coders.extend(lzma);
            let pack_pos = self.pos - SIGNATURE_HEADER_LEN;
            dev.write_at(self.pos, &ct)?;
            self.pos += ct.len() as u64;
            return Ok(build_encoded_header(
                pack_pos,
                ct.len() as u64,
                &coders,
                crate::crc::crc32(&header),
            ));
        }
        if self.opts.header_compression {
            let (props, packed) = lzma_compress(&header, level)?;
            let coders = [CoderRec {
                id: CODER_LZMA,
                props: props.to_vec(),
                unpack_size: header.len() as u64,
            }];
            let enc = build_encoded_header(
                self.pos - SIGNATURE_HEADER_LEN,
                packed.len() as u64,
                &coders,
                crate::crc::crc32(&header),
            );
            if packed.len() + enc.len() < header.len() {
                dev.write_at(self.pos, &packed)?;
                self.pos += packed.len() as u64;
                return Ok(enc);
            }
        }
        Ok(header)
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
            let next = self.write_header(dev)?;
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

/// A folder record for a chain of simple (one-in, one-out) coders,
/// packed side first: coder `i`'s input is bound to coder `i - 1`'s
/// output, so coder 0's input is the folder's single pack stream and the
/// last coder's output is the folder's data.
fn put_folder(out: &mut Vec<u8>, coders: &[CoderRec]) {
    put_num(out, coders.len() as u64);
    for c in coders {
        let mut flags = c.id.len() as u8;
        if !c.props.is_empty() {
            flags |= 0x20;
        }
        out.push(flags);
        out.extend_from_slice(c.id);
        if !c.props.is_empty() {
            put_num(out, c.props.len() as u64);
            out.extend_from_slice(&c.props);
        }
    }
    // Bind pairs (InIndex, OutIndex); one pack stream, so no index list.
    for i in 1..coders.len() as u64 {
        put_num(out, i);
        put_num(out, i - 1);
    }
}

/// Every coder's output size, in folder order.
fn put_unpack_sizes(out: &mut Vec<u8>, coders: &[CoderRec]) {
    for c in coders {
        put_num(out, c.unpack_size);
    }
}

/// A `kCTime` / `kATime` record; 0 means "not defined". Omitted when no
/// entry defines the time.
fn put_times(out: &mut Vec<u8>, id: u8, entries: &[Entry], time: impl Fn(&Entry) -> u32) {
    let defined: Vec<bool> = entries.iter().map(|e| time(e) != 0).collect();
    if !defined.contains(&true) {
        return;
    }
    let mut v = Vec::new();
    if defined.contains(&false) {
        v.push(0);
        put_bits(&mut v, &defined);
    } else {
        v.push(1); // AllAreDefined
    }
    v.push(0); // External
    for e in entries {
        let t = time(e);
        if t != 0 {
            let ft = (u64::from(t) + FILETIME_UNIX_OFFSET) * 10_000_000;
            v.extend_from_slice(&ft.to_le_bytes());
        }
    }
    put_prop(out, id, &v);
}

fn build_header(entries: &[Entry], folders: &[Folder]) -> Vec<u8> {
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
            put_folder(&mut h, &f.coders);
        }
        h.push(K_CODERS_UNPACK_SIZE);
        for f in folders {
            put_unpack_sizes(&mut h, &f.coders);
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

    // 7-Zip's order: creation, access, modification.
    put_times(&mut h, K_CTIME, entries, |e| e.ctime);
    put_times(&mut h, K_ATIME, entries, |e| e.atime);
    // kMTime always, all defined (a zero mtime is the Unix epoch).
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

/// `kEncodedHeader` pointing at a packed (LZMA and/or AES) copy of the
/// real header, whose CRC is `unpack_crc`.
fn build_encoded_header(
    pack_pos: u64,
    pack_size: u64,
    coders: &[CoderRec],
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
    put_folder(&mut h, coders);
    h.push(K_CODERS_UNPACK_SIZE);
    put_unpack_sizes(&mut h, coders);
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

    #[test]
    fn filter_and_password_options() {
        let mut o = SevenZWriteOpts::default();
        assert_eq!(o.filter, SevenZFilter::None);
        assert!(o.password.is_none() && o.encrypt_header);
        assert!(!o.header_encrypted());
        let mut bag = crate::format_opts::OptionMap::from_cli(
            "filter=delta:4,password=hunter2,encrypt_header=off",
        )
        .unwrap();
        o.apply_options(&mut bag).unwrap();
        assert!(bag.is_empty());
        assert_eq!(o.filter, SevenZFilter::Delta(4));
        assert_eq!(o.password.as_deref(), Some("hunter2"));
        assert!(!o.encrypt_header && !o.header_encrypted());
        assert!(!format!("{o:?}").contains("hunter2"));

        for (s, f) in [
            ("bcj", SevenZFilter::X86),
            ("ARM64", SevenZFilter::Arm64),
            ("armt", SevenZFilter::ArmThumb),
            ("riscv", SevenZFilter::RiscV),
            ("delta", SevenZFilter::Delta(1)),
            ("delta:256", SevenZFilter::Delta(256)),
            ("none", SevenZFilter::None),
        ] {
            assert_eq!(SevenZFilter::parse(s), Some(f), "{s}");
        }
        for bad in [
            "filter=delta:0",
            "filter=delta:257",
            "filter=mips",
            "password=",
        ] {
            let mut bag = crate::format_opts::OptionMap::from_cli(bad).unwrap();
            assert!(
                SevenZWriteOpts::default().apply_options(&mut bag).is_err(),
                "{bad}"
            );
        }
        assert_eq!(
            SevenZFilter::Delta(256).coder().unwrap(),
            (CODER_DELTA, vec![255])
        );
    }

    /// The folder record 7zz writes for `-mf=BCJ -p…`: coders packed side
    /// first, each input bound to the previous coder's output.
    #[test]
    fn chained_folder_record() {
        let rec = |id, props: &[u8], unpack_size| CoderRec {
            id,
            props: props.to_vec(),
            unpack_size,
        };
        let coders = [
            rec(CODER_AES, &[0x53, 0x0F], 9929),
            rec(CODER_LZMA2, &[0x08], 50_000),
            rec(CODER_BCJ_X86, &[], 50_000),
        ];
        let mut h = Vec::new();
        put_folder(&mut h, &coders);
        assert_eq!(
            h,
            [
                0x03, // NumCoders
                0x24, 0x06, 0xF1, 0x07, 0x01, 0x02, 0x53, 0x0F, // 7zAES
                0x21, 0x21, 0x01, 0x08, // LZMA2
                0x04, 0x03, 0x03, 0x01, 0x03, // BCJ
                0x01, 0x00, 0x02, 0x01, // bind pairs
            ]
        );
        h.clear();
        put_unpack_sizes(&mut h, &coders);
        assert_eq!(h, [0xA6, 0xC9, 0xC0, 0x50, 0xC3, 0xC0, 0x50, 0xC3]);
    }

    #[test]
    fn times_partly_defined() {
        let e = |atime| Entry {
            name: "x".into(),
            has_stream: false,
            empty_file: true,
            mtime: 1,
            atime,
            ctime: 0,
            attrib: 0,
        };
        let mut h = Vec::new();
        put_times(&mut h, K_CTIME, &[e(0), e(0)], |e| e.ctime);
        assert!(h.is_empty());
        put_times(&mut h, K_ATIME, &[e(0), e(10)], |e| e.atime);
        let ft = (10 + FILETIME_UNIX_OFFSET) * 10_000_000;
        let mut want = vec![K_ATIME, 11, 0, 0x40, 0];
        want.extend_from_slice(&ft.to_le_bytes());
        assert_eq!(h, want);
        h.clear();
        put_times(&mut h, K_ATIME, &[e(10)], |e| e.atime);
        assert_eq!(&h[..4], &[K_ATIME, 10, 1, 0]);
    }

    #[cfg(not(feature = "sevenz-aes"))]
    #[test]
    fn password_without_aes_is_unsupported() {
        let mut dev = MemoryBackend::growable();
        let mut w = SevenZWriter::new(SevenZWriteOpts {
            password: Some("pw".into()),
            ..SevenZWriteOpts::default()
        });
        let e = w.add_file_streaming(&mut dev, "f", &mut &b"abc"[..], 3, FileMeta::default());
        assert!(matches!(e, Err(Error::Unsupported(_))), "{e:?}");
    }

    /// Encrypted folders: pack size is the coder output padded to a block,
    /// the AES coder's unpack size the unpadded output; the key is derived
    /// once and every folder gets its own IV.
    #[cfg(feature = "sevenz-aes")]
    #[test]
    fn encrypted_folder_sizes() {
        let mut dev = MemoryBackend::growable();
        let mut w = SevenZWriter::new(SevenZWriteOpts {
            password: Some("pw".into()),
            compression: SevenZCompression::Copy,
            solid: false,
            ..SevenZWriteOpts::default()
        });
        for len in [5usize, 16, 33] {
            let d = vec![7u8; len];
            w.add_file_streaming(
                &mut dev,
                &format!("f{len}"),
                &mut &d[..],
                len as u64,
                FileMeta::default(),
            )
            .unwrap();
        }
        w.finish(&mut dev).unwrap();
        let mut ivs = Vec::new();
        for (f, len) in w.folders.iter().zip([5u64, 16, 33]) {
            assert_eq!(f.coders.len(), 2);
            assert_eq!(f.coders[0].id, CODER_AES);
            assert_eq!(f.coders[0].unpack_size, len);
            assert_eq!(f.pack_size, len.div_ceil(16) * 16);
            assert_eq!(f.coders[1].id, CODER_COPY);
            ivs.push(f.coders[0].props.clone());
        }
        ivs.dedup();
        assert_eq!(ivs.len(), 3);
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
