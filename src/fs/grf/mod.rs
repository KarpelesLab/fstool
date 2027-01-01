//! GRF (Gravity Ragnarok File) — Korean MMO archive format.
//!
//! GRF is the on-disk archive format used by *Ragnarok Online*'s
//! game client to ship art, maps, scripts, and sounds. The original
//! libgrf implementation (~2003, by the user) is the reference; the
//! port here lives under the MIT-licensed fstool crate with the
//! rights holder's permission.
//!
//! Three versions are in the wild:
//!
//! - **`0x102` / `0x103`**: file table is RAW (not zlib) and each
//!   filename inside it is encrypted with a fixed-key permutation
//!   cipher ([`crypt::decode_filename`]). The on-disk `len` /
//!   `len_aligned` fields carry magic offsets that the v0x102 decoder
//!   in the `table` module strips. File bodies can also be encrypted
//!   per-entry via the `MIXCRYPT` / `DES` flags.
//! - **`0x200`**: file table is zlib-compressed but filenames are
//!   plain CP949. Magic offsets removed. This is what the writer
//!   produces today.
//!
//! Filenames stored on disk are CP949 (Korean MS codepage); the
//! [`crate::fs::Filesystem`] surface exposes UTF-8 strings, with
//! conversion happening once at parse / write time
//! (see [`encoding`]).
//!
//! Layout on disk:
//!
//! ```text
//! offset 0     : 46-byte header
//! offset 46    : file data blocks (each compressed, optionally encrypted)
//! offset N     : file table
//! ```
//!
//! `header.table_offset` is relative to the end of the 46-byte
//! header, so the absolute file position is
//! `header.table_offset + HEADER_SIZE`. Removing files marks their
//! data wasted; flush rewrites the table; repacking compacts.
//! See [`writer`].

pub mod crypt;
pub mod encoding;
pub mod header;
pub mod table;
pub mod writer;

pub use table::{Entry, GRF_FLAG_DES, GRF_FLAG_FILE, GRF_FLAG_MIXCRYPT};

use std::collections::BTreeMap;
use std::io::Read;

use crate::Result;
use crate::block::BlockDevice;
use crate::fs::{FileMeta, FileSource, MutationCapability};

pub(crate) const HEADER_SIZE: usize = 0x2e;

/// Public format-side options for
/// [`crate::fs::FilesystemFactory::format`]. The writer always emits
/// version 0x200 today; older versions are readable but not writeable
/// (they're rarely useful outside legacy game clients).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FormatOpts {
    /// GRF version word to write. Only 0x200 is supported by the
    /// writer right now.
    pub version: u32,
    /// zlib compression level (0..=9). 0 = store, 6 = default.
    pub compression_level: u32,
}

impl Default for FormatOpts {
    fn default() -> Self {
        Self {
            version: 0x200,
            compression_level: 6,
        }
    }
}

impl FormatOpts {
    /// Apply a generic option-bag (CLI `-O key=val` / TOML
    /// `[filesystem.options]`) on top of these opts. Unknown keys are
    /// left in the map for the caller to flag.
    pub fn apply_options(&mut self, map: &mut crate::format_opts::OptionMap) -> crate::Result<()> {
        if let Some(v) = map.take_u32("version")? {
            self.version = v;
        }
        if let Some(n) = map.take_u32("compression_level")? {
            if n > 9 {
                return Err(crate::Error::InvalidImage(format!(
                    "compression_level {n} out of range (0..=9)"
                )));
            }
            self.compression_level = n;
        }
        Ok(())
    }
}

/// An opened GRF archive.
pub struct Grf {
    pub version: u32,
    pub table_offset: u32,
    pub seed: u32,
    pub encrypted_header: bool,
    /// Entries keyed by their normalised path (`/` prefix stripped).
    /// On-disk filenames are CP949; this map's keys are UTF-8.
    pub entries: BTreeMap<String, Entry>,
    /// First byte past the last file's data — where new data appends
    /// and where the table will land at flush time.
    data_end: u64,
    /// Bytes inside the data area that no longer back any entry
    /// (accumulated when files are removed). Drives the repack
    /// decision.
    wasted_space: u64,
    /// True if the in-memory state diverges from disk; flush rewrites
    /// the table + header.
    dirty: bool,
    /// `false` until [`Self::format`] or [`Self::open`] finishes. Set
    /// to mark the handle as a fresh writer (no existing file data
    /// to preserve).
    fresh: bool,
    /// Byte length of the archive after the last flush (data + table).
    /// `0` until flushed; lets a repack truncate the over-provisioned
    /// backing file to fit.
    image_end: u64,
}

impl Grf {
    /// Build a `Grf` handle that represents a freshly-formatted empty
    /// archive. The header isn't written until
    /// [`<Self as crate::fs::Filesystem>::flush`](crate::fs::Filesystem::flush).
    pub fn format_with(_dev: &mut dyn BlockDevice, opts: &FormatOpts) -> Result<Self> {
        if opts.version != 0x200 {
            return Err(crate::Error::Unsupported(format!(
                "grf: writer only emits v0x200 (asked for {:#x})",
                opts.version
            )));
        }
        Ok(Self {
            version: opts.version,
            table_offset: 0,
            seed: 0,
            encrypted_header: false,
            entries: BTreeMap::new(),
            data_end: HEADER_SIZE as u64,
            wasted_space: 0,
            dirty: true,
            fresh: true,
            image_end: 0,
        })
    }

    /// Open an existing GRF on `dev`. Parses the header + file table
    /// fully into memory.
    pub fn open_dev(dev: &mut dyn BlockDevice) -> Result<Self> {
        let mut head_buf = [0u8; HEADER_SIZE];
        dev.read_at(0, &mut head_buf)?;
        let head = header::Header::decode(&head_buf)?;

        let table_abs = head.table_offset as u64 + HEADER_SIZE as u64;
        let entries = read_table(dev, table_abs, head.version, head.filecount)?;

        // data_end = the maximum (pos + len_aligned) across all
        // entries, anchored at HEADER_SIZE so an empty archive lays
        // its first file directly after the header.
        let mut data_end = HEADER_SIZE as u64;
        for e in entries.values() {
            let end = HEADER_SIZE as u64 + e.pos as u64 + e.len_aligned as u64;
            if end > data_end {
                data_end = end;
            }
        }

        // Wasted space: the table starts at `table_abs` and runs to
        // the end of the file. If there's a gap between data_end and
        // table_abs, that gap is wasted (left over from removed
        // files in a previous lifetime of this archive).
        let wasted_space = table_abs.saturating_sub(data_end);

        Ok(Self {
            version: head.version,
            table_offset: head.table_offset,
            seed: head.seed,
            encrypted_header: head.encrypted_header,
            entries,
            data_end,
            wasted_space,
            dirty: false,
            fresh: false,
            image_end: 0,
        })
    }

    /// Read the body of `entry` into a freshly-allocated buffer.
    /// Handles per-file MIXCRYPT/DES decryption and zlib inflation.
    pub fn read_entry(&self, dev: &mut dyn BlockDevice, entry: &Entry) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.read_entry_into(dev, entry, &mut out)?;
        Ok(out)
    }

    /// [`Self::read_entry`] into a caller-kept buffer: `out` is replaced
    /// by the entry's body, keeping its allocation, so extracting many
    /// entries through one `Vec` stops allocating for the output once it
    /// has grown to the largest. The body inflates straight into `out`,
    /// capped at the entry's recorded size (a larger stream is an error).
    /// On error `out` is left empty.
    pub fn read_entry_into(
        &self,
        dev: &mut dyn BlockDevice,
        entry: &Entry,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        out.clear();
        let abs = HEADER_SIZE as u64 + entry.pos as u64;
        // `len_aligned` is an attacker-controlled u32 (up to ~4 GiB).
        // Allocating it without bounding against the device is an OOM
        // vector; a real entry's body lies within the image, so reject a
        // read that would run past the end of the device before allocating.
        let dev_size = dev.total_size();
        let end = abs.saturating_add(u64::from(entry.len_aligned));
        if end > dev_size {
            return Err(crate::Error::InvalidImage(format!(
                "grf: entry body (pos {} len_aligned {}) past end of device size {}",
                entry.pos, entry.len_aligned, dev_size
            )));
        }
        let mut comp = vec![0u8; entry.len_aligned as usize];
        if entry.len_aligned > 0 {
            dev.read_at(abs, &mut comp)?;
        }
        if let Some(cycle) = entry.crypto_cycle() {
            // flag_type is 0 for MIXCRYPT, 1 for DES — see grf.c
            // decode_des_etc(..., (cycle==0), cycle).
            let flag_type = if cycle == 0 { 1 } else { 0 };
            crypt::decode_des_etc(&mut comp, flag_type, cycle);
        }
        let comp_slice = comp.get(..entry.len as usize).ok_or_else(|| {
            crate::Error::InvalidImage(format!(
                "grf: entry compressed len {} exceeds aligned buffer {}",
                entry.len, entry.len_aligned
            ))
        })?;
        inflate_into(comp_slice, entry.size as usize, out)
    }

    /// Forward reader over an unencrypted member: inflates its zlib
    /// stream on demand, reading the compressed body off `dev` in
    /// bounded chunks. Output is capped at `entry.size`, as in
    /// [`Self::read_entry`].
    fn stream_entry<'a>(
        dev: &'a mut dyn BlockDevice,
        entry: &Entry,
    ) -> Result<impl Read + use<'a>> {
        use compcol::Algorithm;
        let abs = HEADER_SIZE as u64 + entry.pos as u64;
        // Same validation as `read_entry`: the body must lie within the
        // device and the compressed length within the aligned slot.
        let dev_size = dev.total_size();
        let end = abs.saturating_add(u64::from(entry.len_aligned));
        if end > dev_size {
            return Err(crate::Error::InvalidImage(format!(
                "grf: entry body (pos {} len_aligned {}) past end of device size {}",
                entry.pos, entry.len_aligned, dev_size
            )));
        }
        if entry.len > entry.len_aligned {
            return Err(crate::Error::InvalidImage(format!(
                "grf: entry compressed len {} exceeds aligned buffer {}",
                entry.len, entry.len_aligned
            )));
        }
        let body = DevRange {
            dev,
            pos: abs,
            remaining: u64::from(entry.len),
        };
        let dec = compcol::limit::LimitedDecoder::new(
            compcol::zlib::Zlib::decoder(),
            u64::from(entry.size),
        );
        Ok(compcol::io::DecoderReader::new(body, dec))
    }

    /// Total wasted bytes inside the data area. A nonzero value
    /// means a repack would shrink the archive.
    pub fn wasted_space(&self) -> u64 {
        self.wasted_space
    }
}

/// `Read` over a byte range of a block device, used to feed a member's
/// compressed body to the streaming decoder.
struct DevRange<'a> {
    dev: &'a mut dyn BlockDevice,
    pos: u64,
    remaining: u64,
}

impl Read for DevRange<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = (buf.len() as u64).min(self.remaining) as usize;
        if n == 0 {
            return Ok(0);
        }
        self.dev
            .read_at(self.pos, &mut buf[..n])
            .map_err(std::io::Error::other)?;
        self.pos += n as u64;
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn read_table(
    dev: &mut dyn BlockDevice,
    table_abs: u64,
    version: u32,
    filecount: u32,
) -> Result<BTreeMap<String, Entry>> {
    if filecount == 0 {
        return Ok(BTreeMap::new());
    }

    let dev_size = dev.total_size();
    if table_abs >= dev_size {
        return Err(crate::Error::InvalidImage(
            "grf: table offset past end of file".into(),
        ));
    }

    let entries = match version {
        0x102 | 0x103 => {
            // v0x102/0x103: the table layout starts with 8 bytes of
            // posinfo just like v0x200 (libgrf inflates the
            // remainder), followed by a 4-byte legacy-framing word.
            // See grf.c lines 826–910 — the only difference from
            // v0x200 is the extra 4-byte `brokenpos` field after the
            // compressed payload.
            let table = read_compressed_table(dev, table_abs, /* legacy_framing = */ true)?;
            table::decode_v102(&table)?
        }
        0x200 => {
            let table = read_compressed_table(dev, table_abs, /* legacy_framing = */ false)?;
            table::decode_v200(&table)?
        }
        other => {
            return Err(crate::Error::Unsupported(format!(
                "grf: cannot read table for version {other:#x}"
            )));
        }
    };

    let mut map = BTreeMap::new();
    for e in entries {
        map.insert(normalise_path(&e.name), e);
    }
    Ok(map)
}

fn read_compressed_table(
    dev: &mut dyn BlockDevice,
    table_abs: u64,
    legacy_framing: bool,
) -> Result<Vec<u8>> {
    let dev_size = dev.total_size();
    let mut posinfo = [0u8; 8];
    if table_abs + 8 > dev_size {
        return Err(crate::Error::InvalidImage(
            "grf: table header truncated".into(),
        ));
    }
    dev.read_at(table_abs, &mut posinfo)?;
    let comp_size = u32::from_le_bytes(posinfo[0..4].try_into().unwrap()) as usize;
    let uncomp_size = u32::from_le_bytes(posinfo[4..8].try_into().unwrap()) as usize;

    let comp_start = table_abs + 8;
    if comp_start + comp_size as u64 > dev_size {
        return Err(crate::Error::InvalidImage(
            "grf: compressed table payload past end of file".into(),
        ));
    }
    let mut comp = vec![0u8; comp_size];
    dev.read_at(comp_start, &mut comp)?;

    // Legacy framing — there's an additional 4-byte word after the
    // compressed payload in v0x102/0x103. We don't use its value
    // (libgrf calls it `brokenpos` and treats it as opaque).
    let _ = legacy_framing;

    let mut out = Vec::new();
    inflate_into(&comp, uncomp_size, &mut out)?;
    Ok(out)
}

/// Most bytes a zlib stream of `comp_len` bytes can inflate to. Deflate's
/// densest encoding is a 258-byte match in two bits (1032:1); the slack
/// covers the stored-block and header framing of tiny streams.
fn zlib_max_output(comp_len: usize) -> usize {
    comp_len.saturating_mul(1032).saturating_add(1024)
}

/// Inflate the zlib stream `comp` straight into `out` (cleared first,
/// allocation kept), refusing more than `size` bytes — the size the
/// table records. The buffer is sized once, to `size` or the most `comp`
/// could possibly inflate to if that is less, so a hostile `size` paired
/// with a tiny stream cannot drive a large allocation. On error `out` is
/// left empty.
fn inflate_into(comp: &[u8], size: usize, out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    out.resize(size.min(zlib_max_output(comp.len())), 0);
    match crate::compression::decompress_into(crate::compression::Algo::Zlib, comp, out) {
        Ok(n) => {
            out.truncate(n);
            Ok(())
        }
        Err(e) => {
            out.clear();
            Err(e)
        }
    }
}

/// Strip a leading `/` from a path string so it lines up with the
/// CP949 names libgrf writes (which never start with `/`).
fn normalise_path(s: &str) -> String {
    s.trim_start_matches('/').to_string()
}

impl crate::fs::FilesystemFactory for Grf {
    type FormatOpts = FormatOpts;

    fn format(dev: &mut dyn BlockDevice, opts: &Self::FormatOpts) -> Result<Self> {
        Self::format_with(dev, opts)
    }

    fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_dev(dev)
    }
}

impl crate::fs::Filesystem for Grf {
    fn create_file(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        src: FileSource,
        _meta: FileMeta,
    ) -> Result<()> {
        let key = normalise_path(
            path.to_str()
                .ok_or_else(|| crate::Error::InvalidArgument("grf: non-UTF-8 path".into()))?,
        );
        writer::add_file(self, dev, key, src)
    }

    /// Stream the body straight into the (zlib-compressed) data area — no
    /// temp file. GRF must hold one file in memory to deflate it as a
    /// single stream, but never more than the largest file, and never the
    /// whole tree.
    fn create_file_streaming(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        body: &mut dyn std::io::Read,
        len: u64,
        _meta: FileMeta,
    ) -> Result<()> {
        let key = normalise_path(
            path.to_str()
                .ok_or_else(|| crate::Error::InvalidArgument("grf: non-UTF-8 path".into()))?,
        );
        let mut plain = Vec::with_capacity(len.min(64 * 1024 * 1024) as usize);
        std::io::Read::take(body, len).read_to_end(&mut plain)?;
        writer::add_file_bytes(self, dev, key, plain)
    }

    fn create_dir(
        &mut self,
        _dev: &mut dyn BlockDevice,
        _path: &std::path::Path,
        _meta: FileMeta,
    ) -> Result<()> {
        // GRF has no directory entries — paths' parents are implicit
        // from the slashes. `create_dir` is a no-op so that callers
        // who emit dirs (e.g. the repack walker) don't error out.
        Ok(())
    }

    fn create_symlink(
        &mut self,
        _dev: &mut dyn BlockDevice,
        _path: &std::path::Path,
        _target: &std::path::Path,
        _meta: FileMeta,
    ) -> Result<()> {
        Err(crate::Error::Unsupported(
            "grf: symlinks are not part of the archive format".into(),
        ))
    }

    fn create_device(
        &mut self,
        _dev: &mut dyn BlockDevice,
        _path: &std::path::Path,
        _kind: crate::fs::DeviceKind,
        _major: u32,
        _minor: u32,
        _meta: FileMeta,
    ) -> Result<()> {
        Err(crate::Error::Unsupported(
            "grf: device nodes are not part of the archive format".into(),
        ))
    }

    fn remove(&mut self, _dev: &mut dyn BlockDevice, path: &std::path::Path) -> Result<()> {
        let key = normalise_path(
            path.to_str()
                .ok_or_else(|| crate::Error::InvalidArgument("grf: non-UTF-8 path".into()))?,
        );
        writer::remove(self, &key)
    }

    fn list(
        &mut self,
        _dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Vec<crate::fs::DirEntry>> {
        let prefix = {
            let s = path
                .to_str()
                .ok_or_else(|| crate::Error::InvalidArgument("grf: non-UTF-8 path".into()))?;
            let trimmed = s.trim_start_matches('/').trim_end_matches('/');
            if trimmed.is_empty() {
                String::new()
            } else {
                format!("{trimmed}/")
            }
        };

        // Collect the immediate children of `prefix`: each unique
        // first path component after the prefix. Files appear as
        // Regular, intermediate path components appear as Dir.
        use std::collections::BTreeMap as B;
        let mut children: B<String, crate::fs::EntryKind> = B::new();
        let mut sizes: B<String, u64> = B::new();
        // Keys are sorted, so every entry under `prefix` is contiguous:
        // start at the prefix and stop at the first key outside it
        // instead of scanning the whole table for each listing.
        for (name, entry) in self.entries.range(prefix.clone()..) {
            let Some(tail) = name.strip_prefix(&prefix) else {
                break;
            };
            if tail.is_empty() {
                continue;
            }
            if let Some((leaf, _)) = tail.split_once('/') {
                children.insert(leaf.to_string(), crate::fs::EntryKind::Dir);
                sizes.insert(leaf.to_string(), 0);
            } else {
                children.insert(tail.to_string(), crate::fs::EntryKind::Regular);
                sizes.insert(tail.to_string(), entry.size as u64);
            }
        }
        Ok(children
            .into_iter()
            .map(|(name, kind)| {
                let size = *sizes.get(&name).unwrap_or(&0);
                crate::fs::DirEntry {
                    name,
                    inode: 0,
                    kind,
                    size,
                }
            })
            .collect())
    }

    fn read_file<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Box<dyn Read + 'a>> {
        let key = normalise_path(
            path.to_str()
                .ok_or_else(|| crate::Error::InvalidArgument("grf: non-UTF-8 path".into()))?,
        );
        let entry =
            self.entries.get(&key).cloned().ok_or_else(|| {
                crate::Error::InvalidArgument(format!("grf: no entry at {key:?}"))
            })?;
        // A plain (unencrypted) member is one zlib stream: inflate it as
        // the caller reads, pulling compressed bytes off the device a chunk
        // at a time, so reading the head of a large member costs only the
        // head. Encrypted members are deciphered as a whole, so they still
        // go through `read_entry`.
        if entry.crypto_cycle().is_none() {
            return Ok(Box::new(Self::stream_entry(dev, &entry)?));
        }
        let bytes = self.read_entry(dev, &entry)?;
        Ok(Box::new(std::io::Cursor::new(bytes)))
    }

    fn open_file_ro<'a>(
        &'a mut self,
        _dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Box<dyn crate::fs::FileReadHandle + 'a>> {
        // GRF stores each file as a single zlib stream (optionally
        // per-block DES-encrypted). It is whole-member compressed and
        // decodes only forward from the start, so a seekable handle
        // could only be faked by inflating the entire body into RAM.
        // That's dishonest — refuse and let callers stream forward via
        // `read_file` instead.
        let key = normalise_path(
            path.to_str()
                .ok_or_else(|| crate::Error::InvalidArgument("grf: non-UTF-8 path".into()))?,
        );
        if !self.entries.contains_key(&key) {
            return Err(crate::Error::InvalidArgument(format!(
                "grf: no entry at {key:?}"
            )));
        }
        Err(crate::Error::Unsupported(format!(
            "grf: {key:?} is compressed; only forward reads are supported"
        )))
    }

    fn flush(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        writer::flush(self, dev)
    }

    /// Exact archive length after flush (data region + file table), so a
    /// repack can truncate the over-provisioned backing file to fit.
    fn image_len(&self) -> Option<u64> {
        (self.image_end > 0).then_some(self.image_end)
    }

    fn mutation_capability(&self) -> MutationCapability {
        MutationCapability::Mutable
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;
    use crate::fs::{Filesystem, FilesystemFactory};

    #[test]
    fn empty_round_trip() {
        let mut dev = MemoryBackend::new(64 * 1024);
        let mut grf = Grf::format(&mut dev, &FormatOpts::default()).unwrap();
        grf.flush(&mut dev).unwrap();

        let reopen = Grf::open(&mut dev).unwrap();
        assert_eq!(reopen.version, 0x200);
        assert_eq!(reopen.entries.len(), 0);
    }

    #[test]
    fn add_read_round_trip() {
        let mut dev = MemoryBackend::new(64 * 1024);
        let mut grf = Grf::format(&mut dev, &FormatOpts::default()).unwrap();

        let body = b"hello, world!";
        grf.create_file(
            &mut dev,
            std::path::Path::new("/data/info.txt"),
            FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(body.to_vec())),
                len: body.len() as u64,
            },
            FileMeta::default(),
        )
        .unwrap();
        grf.flush(&mut dev).unwrap();

        let mut reopen = Grf::open(&mut dev).unwrap();
        assert_eq!(reopen.entries.len(), 1);
        let entries = reopen
            .list(&mut dev, std::path::Path::new("/data"))
            .unwrap();
        assert!(entries.iter().any(|e| e.name == "info.txt"));
        let entry = reopen.entries.get("data/info.txt").cloned().unwrap();
        let bytes = reopen.read_entry(&mut dev, &entry).unwrap();
        assert_eq!(bytes, body);
    }

    #[test]
    fn empty_members_remain_visible_and_readable() {
        let mut dev = MemoryBackend::new(64 * 1024);
        let mut grf = Grf::format(&mut dev, &FormatOpts::default()).unwrap();
        let path = std::path::Path::new("/data/empty");
        grf.create_file(
            &mut dev,
            path,
            FileSource::Reader {
                reader: Box::new(std::io::empty()),
                len: 0,
            },
            FileMeta::default(),
        )
        .unwrap();
        grf.flush(&mut dev).unwrap();
        let mut reopened = Grf::open(&mut dev).unwrap();
        let entry = reopened.entries.get("data/empty").unwrap();
        assert_eq!(entry.size, 0);
        assert!(entry.len > 0);
        assert!(reopened.read_entry(&mut dev, entry).unwrap().is_empty());
        let mut body = Vec::new();
        reopened
            .read_file(&mut dev, path)
            .unwrap()
            .read_to_end(&mut body)
            .unwrap();
        assert!(body.is_empty());
        let list = reopened.list(&mut dev, "/data".as_ref()).unwrap();
        assert_eq!(list[0].name, "empty");
        assert_eq!(list[0].kind, crate::fs::EntryKind::Regular);
    }

    #[test]
    fn each_member_is_one_padded_write() {
        use crate::block::test_util::Counting;
        let mut dev = Counting::new(MemoryBackend::new(256 * 1024));
        let mut grf = Grf::format(&mut dev, &FormatOpts::default()).unwrap();
        let mut bodies = Vec::new();
        for i in 0..20u32 {
            // Odd lengths, so most compressed bodies need padding.
            let body: Vec<u8> = (0..(i * 37 + 1)).map(|j| (j * i) as u8).collect();
            dev.reset();
            grf.create_file(
                &mut dev,
                std::path::Path::new(&format!("/d/f{i}")),
                FileSource::Reader {
                    reader: Box::new(std::io::Cursor::new(body.clone())),
                    len: body.len() as u64,
                },
                FileMeta::default(),
            )
            .unwrap();
            assert_eq!(dev.writes, 1, "member {i}");
            assert_eq!(dev.written_bytes % 4, 0, "member {i} not padded");
            bodies.push(body);
        }
        grf.flush(&mut dev).unwrap();
        let reopen = Grf::open(&mut dev).unwrap();
        for (i, body) in bodies.iter().enumerate() {
            let e = reopen.entries.get(&format!("d/f{i}")).cloned().unwrap();
            assert_eq!(e.len_aligned % 4, 0);
            assert_eq!(&reopen.read_entry(&mut dev, &e).unwrap(), body);
        }
    }

    /// `read_entry_into` extracts every member through one buffer: it
    /// reads back each body, and once the buffer has grown to the largest
    /// member it is never reallocated. An entry whose recorded size is
    /// smaller than its stream inflates to is refused, leaving the buffer
    /// empty.
    #[test]
    fn read_entry_into_reuses_the_buffer_and_caps_the_size() {
        let mut dev = MemoryBackend::new(512 * 1024);
        let mut grf = Grf::format(&mut dev, &FormatOpts::default()).unwrap();
        let bodies: Vec<Vec<u8>> = [9000u32, 100, 4096, 1, 8999]
            .iter()
            .enumerate()
            .map(|(i, &n)| (0..n).map(|j| (j % (11 + i as u32)) as u8).collect())
            .collect();
        for (i, body) in bodies.iter().enumerate() {
            grf.create_file(
                &mut dev,
                std::path::Path::new(&format!("/d/f{i}")),
                FileSource::Reader {
                    reader: Box::new(std::io::Cursor::new(body.clone())),
                    len: body.len() as u64,
                },
                FileMeta::default(),
            )
            .unwrap();
        }
        grf.flush(&mut dev).unwrap();
        let reopen = Grf::open(&mut dev).unwrap();

        let mut out = Vec::new();
        let mut ptr = None;
        for (i, body) in bodies.iter().enumerate() {
            let e = reopen.entries.get(&format!("d/f{i}")).cloned().unwrap();
            reopen.read_entry_into(&mut dev, &e, &mut out).unwrap();
            assert!(out == *body, "member {i}");
            match ptr {
                None => ptr = Some(out.as_ptr()),
                Some(p) => assert_eq!(out.as_ptr(), p, "member {i} reallocated"),
            }
        }

        let mut e = reopen.entries.get("d/f0").cloned().unwrap();
        e.size -= 1;
        assert!(reopen.read_entry_into(&mut dev, &e, &mut out).is_err());
        assert!(out.is_empty());
        assert!(reopen.read_entry(&mut dev, &e).is_err());
    }

    #[test]
    fn read_file_streams_plain_member() {
        use crate::block::test_util::Counting;
        use std::io::Read;
        // 4 MiB of xorshift noise: zlib can't shrink it, so the stored
        // member is ~4 MiB of compressed bytes.
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let body: Vec<u8> = (0..4 * 1024 * 1024)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        let mut dev = Counting::new(MemoryBackend::new(10 * 1024 * 1024));
        let mut grf = Grf::format(&mut dev, &FormatOpts::default()).unwrap();
        grf.create_file(
            &mut dev,
            std::path::Path::new("/big.bin"),
            FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(body.clone())),
                len: body.len() as u64,
            },
            FileMeta::default(),
        )
        .unwrap();
        grf.flush(&mut dev).unwrap();
        let mut grf = Grf::open(&mut dev).unwrap();
        assert!(grf.entries["big.bin"].len > 4 * 1024 * 1024);

        // The first 4 KiB costs one input chunk, not the whole member.
        dev.reset();
        {
            let mut r = grf
                .read_file(&mut dev, std::path::Path::new("/big.bin"))
                .unwrap();
            let mut head = [0u8; 4096];
            r.read_exact(&mut head).unwrap();
            assert_eq!(&head[..], &body[..4096]);
        }
        assert!(dev.read_bytes <= 128 * 1024, "read {}", dev.read_bytes);

        // A full read still returns the exact body, reading each
        // compressed byte once.
        dev.reset();
        let mut got = Vec::new();
        grf.read_file(&mut dev, std::path::Path::new("/big.bin"))
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        assert_eq!(got, body);
        assert_eq!(dev.read_bytes, u64::from(grf.entries["big.bin"].len));
    }

    #[test]
    fn open_file_ro_refuses_compressed_member() {
        // GRF members are whole-file zlib streams: honestly forward-only,
        // so `open_file_ro` must refuse rather than fake Seek by buffering
        // the whole body. The forward `read_file` path still works.
        use std::io::Read;
        let mut dev = MemoryBackend::new(64 * 1024);
        let mut grf = Grf::format(&mut dev, &FormatOpts::default()).unwrap();
        let body: Vec<u8> = (0..1024u32).map(|i| (i & 0xff) as u8).collect();
        grf.create_file(
            &mut dev,
            std::path::Path::new("/blob.bin"),
            FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(body.clone())),
                len: body.len() as u64,
            },
            FileMeta::default(),
        )
        .unwrap();
        grf.flush(&mut dev).unwrap();

        let mut grf = Grf::open(&mut dev).unwrap();
        // Random-access open is refused for a compressed member.
        match grf.open_file_ro(&mut dev, std::path::Path::new("/blob.bin")) {
            Err(crate::Error::Unsupported(_)) => {}
            Ok(_) => panic!("open_file_ro must refuse a compressed grf member"),
            Err(e) => panic!("expected Unsupported, got {e:?}"),
        }
        // A missing entry still reports InvalidArgument (not Unsupported).
        match grf.open_file_ro(&mut dev, std::path::Path::new("/nope.bin")) {
            Err(crate::Error::InvalidArgument(_)) => {}
            Ok(_) => panic!("open_file_ro must fail for a missing entry"),
            Err(e) => panic!("expected InvalidArgument, got {e:?}"),
        }
        // Forward read still returns the exact bytes.
        let mut r = grf
            .read_file(&mut dev, std::path::Path::new("/blob.bin"))
            .unwrap();
        let mut got = Vec::new();
        r.read_to_end(&mut got).unwrap();
        assert_eq!(got, body);
    }

    #[test]
    fn hangul_filename_round_trip() {
        let mut dev = MemoryBackend::new(64 * 1024);
        let mut grf = Grf::format(&mut dev, &FormatOpts::default()).unwrap();
        grf.create_file(
            &mut dev,
            std::path::Path::new("/data/한글.txt"),
            FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(b"hi".to_vec())),
                len: 2,
            },
            FileMeta::default(),
        )
        .unwrap();
        grf.flush(&mut dev).unwrap();

        let reopen = Grf::open(&mut dev).unwrap();
        assert!(reopen.entries.contains_key("data/한글.txt"));
    }

    #[test]
    fn remove_marks_wasted_space() {
        let mut dev = MemoryBackend::new(64 * 1024);
        let mut grf = Grf::format(&mut dev, &FormatOpts::default()).unwrap();
        grf.create_file(
            &mut dev,
            std::path::Path::new("/a.txt"),
            FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(vec![0u8; 4096])),
                len: 4096,
            },
            FileMeta::default(),
        )
        .unwrap();
        grf.create_file(
            &mut dev,
            std::path::Path::new("/b.txt"),
            FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(vec![0u8; 4096])),
                len: 4096,
            },
            FileMeta::default(),
        )
        .unwrap();
        grf.flush(&mut dev).unwrap();

        let mut reopen = Grf::open(&mut dev).unwrap();
        reopen
            .remove(&mut dev, std::path::Path::new("/a.txt"))
            .unwrap();
        reopen.flush(&mut dev).unwrap();
        assert!(reopen.wasted_space() > 0);
    }
}
