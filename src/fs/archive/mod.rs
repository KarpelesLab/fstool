//! Shared archive core — the machinery every archive-format backend
//! plugs into.
//!
//! Archives (zip, cpio, ar, …) aren't real filesystems, but — like
//! [`tar`](crate::fs::tar) — they carry the same per-entry metadata
//! (path, mode, uid/gid, mtime, symlink target, device numbers), so
//! they slot into the [`Filesystem`](crate::fs::Filesystem) trait and
//! flow through `info` / `ls` / `cat` / `repack` on the same codepath
//! as ext4/NTFS/etc.
//!
//! Rather than copy tar's trait plumbing once per format, the formats
//! share this core:
//!
//! - [`ArchiveIndex`] — a flat list of [`ArchiveEntry`] plus a
//!   synthesised directory tree (`children`), built once by a format's
//!   *scanner* from a single pass over the device.
//! - [`ArchiveFs`] — one struct that implements the whole
//!   [`Filesystem`](crate::fs::Filesystem) surface over an
//!   `ArchiveIndex`. Reads resolve from the index and decode the
//!   located byte range through [`reader::open`]; writes (when the
//!   handle was built via `format`) flow through a format-specific
//!   [`ArchiveBuilder`].
//!
//! A concrete format therefore supplies only (a) a scanner that
//! populates an [`ArchiveIndex`] and (b) — if writable — an
//! [`ArchiveBuilder`]. The `impl_archive_fs_filesystem` macro
//! generates the one-line `Filesystem` forwarding for each format's
//! newtype so none of it is hand-written ten times.

pub mod reader;
pub mod tree;
pub mod writer;

// Fully-implemented formats (read + repack).
pub mod ar;
pub mod cpio;
pub mod zip;

// Detection + scaffold formats: recognised by `detect_fs`, but their
// readers/writers are not implemented yet and return a clean
// `Unsupported` naming the format. Filled in later behind pure-Rust,
// feature-gated decoder crates.
pub mod arc;
pub mod cab;
pub mod lha;
pub mod lzx;
pub mod rar;
pub mod sevenz;
#[cfg(feature = "sevenz-aes")]
pub mod sevenz_aes;
#[cfg(feature = "sevenz-write")]
pub mod sevenz_write;
pub mod sit;

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::Result;
use crate::block::BlockDevice;
use crate::fs::{
    DeviceKind, DirEntry, FileAttrs, FileMeta, FileReadHandle, FileSource, MutationCapability,
    SetAttrs,
};

/// File-type bucket for an archive entry. Superset of
/// [`crate::fs::EntryKind`] — adds `HardLink`, which archives express
/// but the FUSE-facing enum folds into `Regular`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Regular,
    Dir,
    Symlink,
    HardLink,
    Char,
    Block,
    Fifo,
    Socket,
}

impl EntryKind {
    /// Map to the FUSE-facing [`crate::fs::EntryKind`]. Hard links
    /// surface as regular files (their target's content is resolved at
    /// scan time).
    pub fn to_fs(self) -> crate::fs::EntryKind {
        match self {
            Self::Regular | Self::HardLink => crate::fs::EntryKind::Regular,
            Self::Dir => crate::fs::EntryKind::Dir,
            Self::Symlink => crate::fs::EntryKind::Symlink,
            Self::Char => crate::fs::EntryKind::Char,
            Self::Block => crate::fs::EntryKind::Block,
            Self::Fifo => crate::fs::EntryKind::Fifo,
            Self::Socket => crate::fs::EntryKind::Socket,
        }
    }
}

/// How one entry's body is encoded in the archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Method {
    /// No compression — the byte range is the file content verbatim.
    Stored,
    /// Raw DEFLATE (zip method 8). Decoded via `compcol::deflate` directly
    /// (the shared codec layer only exposes gzip/zlib *framing*). The
    /// `gzip` feature.
    Deflate,
    /// Raw Deflate64 (zip method 9): DEFLATE with a 64 KiB window. The
    /// `deflate64` feature.
    Deflate64,
    /// One of the streaming codecs in [`crate::compression`] — bzip2, xz
    /// and zstd members (zip methods 12 / 95 / 93) are plain `.bz2` /
    /// `.xz` / `.zst` streams and go through here.
    Codec(crate::compression::Algo),
    /// zip method 14: a 4-byte zip header (version + properties size),
    /// the 5 LZMA property bytes, then a raw LZMA stream with no size
    /// field. `eos` is general-purpose bit 1 — an end-of-stream marker
    /// terminates the body, so the decoder must not stop at the declared
    /// length alone. The `lzma` feature.
    ZipLzma { eos: bool },
    /// zip method 98: PPMd variant I, revision 1 — a 2-byte parameter
    /// word, then Shkarin's carry-less range coder over the var.I model.
    /// Recognised but not decodable: compcol's `ppmd` codec is variant H
    /// (the 7z / RAR3 flavour), a different model and coder.
    ZipPpmd,
    /// zip method 1 (PKZIP 1.x Shrink — dynamic LZW). `zip-legacy`.
    ZipShrink,
    /// zip methods 2–5 (PKZIP 1.x Reduce) with the compression factor
    /// 1..=4 (method − 1). `zip-legacy`.
    ZipReduce(u8),
    /// zip method 6 (PKZIP 1.x Implode). The two flags come from
    /// general-purpose bits 1 and 2: an 8 KiB (vs 4 KiB) window, and a
    /// Shannon–Fano tree over the literals. `zip-legacy`.
    ZipImplode { large_window: bool, lit_tree: bool },
    /// A method id we can name but not decode. Indexing still succeeds;
    /// reading the body returns `Unsupported`.
    Unsupported(u16),
}

/// How an entry's body is encrypted, if at all. Decryption happens
/// before decoding: the ciphertext covers the *compressed* body, method
/// headers included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Crypto {
    None,
    /// Traditional PKWARE encryption ("ZipCrypto", zip general-purpose
    /// bit 0 without method 99): a 12-byte header precedes the body,
    /// whose last byte must equal `check` once decrypted — the high
    /// byte of the CRC-32, or of the DOS time when bit 3 is set.
    ZipCrypto {
        check: u8,
    },
    /// WinZip AES (method 99, extra field 0x9901): a salt and a 2-byte
    /// password verifier precede the AES-CTR body, a 10-byte HMAC-SHA1
    /// follows it. `key_bits` is 128 / 192 / 256; `vendor_version` 1
    /// (AE-1, CRC present) or 2 (AE-2, CRC zeroed).
    Aes {
        key_bits: u16,
        vendor_version: u16,
    },
}

impl Crypto {
    /// Bytes the scheme adds around the ciphertext: the ZipCrypto
    /// header, or AES's salt + verifier + authentication code.
    pub fn overhead(self) -> u64 {
        match self {
            Self::None => 0,
            Self::ZipCrypto { .. } => 12,
            Self::Aes { key_bits, .. } => (key_bits as u64 / 16) + 2 + 10,
        }
    }
}

/// Where an entry's bytes live on the device and how to decode them.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DataLocator {
    /// Absolute byte offset of the (possibly compressed) body in the device.
    pub offset: u64,
    /// Bytes to read from the device (== `uncompressed_len` for `Stored`).
    pub compressed_len: u64,
    /// Logical file size — the value `list` / `getattr` report.
    pub uncompressed_len: u64,
    /// Codec used for the body.
    pub method: Method,
    /// Encryption wrapped around the (compressed) body.
    pub crypto: Crypto,
    /// CRC-32 of the decoded body when the format records one, checked
    /// at the end of a sequential read so that corrupt data, or a wrong
    /// ZipCrypto passphrase that slips past its one-byte check, is an
    /// error instead of silently wrong bytes. `None` when there is no CRC
    /// to check (most non-zip formats, and WinZip AE-2, which zeroes it and
    /// relies on its HMAC).
    pub crc32: Option<u32>,
}

/// One archived entry, fully resolved.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ArchiveEntry {
    /// Normalised path: starts with `/`, no trailing `/`.
    pub path: String,
    pub kind: EntryKind,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u64,
    /// Access and change / creation times; `0` when the format does not
    /// record them, in which case `mtime` stands in.
    pub atime: u64,
    pub ctime: u64,
    /// Symlink / hard-link target.
    pub link_target: Option<String>,
    pub device_major: u32,
    pub device_minor: u32,
    /// `Some` for regular files (and resolved hard links); `None` for
    /// dirs / symlinks / devices.
    pub data: Option<DataLocator>,
}

impl ArchiveEntry {
    /// A bare regular-file entry with default metadata; callers set the
    /// fields they carry.
    pub fn regular(path: impl Into<String>, data: DataLocator) -> Self {
        Self {
            path: path.into(),
            kind: EntryKind::Regular,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            atime: 0,
            ctime: 0,
            link_target: None,
            device_major: 0,
            device_minor: 0,
            data: Some(data),
        }
    }

    /// A directory entry with default metadata.
    pub fn dir(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            kind: EntryKind::Dir,
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
            atime: 0,
            ctime: 0,
            link_target: None,
            device_major: 0,
            device_minor: 0,
            data: None,
        }
    }

    fn logical_size(&self) -> u64 {
        match (&self.data, self.kind) {
            (Some(loc), EntryKind::Regular | EntryKind::HardLink) => loc.uncompressed_len,
            _ => 0,
        }
    }
}

/// A scanned archive resolved into memory: the flat entry list plus a
/// synthesised parent → children map so `list` works even for formats
/// (ar) that store no directory records at all.
pub struct ArchiveIndex {
    /// Short identifier (`"zip"`, `"cpio"`, …) used in error messages.
    pub kind: &'static str,
    entries: Vec<ArchiveEntry>,
    /// Every path seen (stored entries and the directories synthesised
    /// from their components); node `0` is the root. Children are node
    /// indices, so a path component is keyed into `by_path` once, when
    /// first seen, and a repeat component costs one lookup by slice with
    /// no allocation.
    nodes: Vec<Node>,
    /// Normalised path → index into `nodes`.
    by_path: HashMap<String, usize>,
}

/// One path in an [`ArchiveIndex`]'s synthesised tree.
struct Node {
    /// Last path component (empty for the root).
    name: String,
    /// Index into `entries` when an entry is stored at this path.
    entry: Option<usize>,
    /// Child node indices, in first-seen order; `Some` once the path is
    /// known to be a directory (an ancestor of an entry, a `Dir` entry,
    /// or the root) — a path with `None` does not list.
    children: Option<Vec<usize>>,
}

impl ArchiveIndex {
    /// An empty index rooted at `/`.
    pub fn new(kind: &'static str) -> Self {
        let mut by_path = HashMap::new();
        by_path.insert("/".to_string(), 0);
        Self {
            kind,
            entries: Vec::new(),
            nodes: vec![Node {
                name: String::new(),
                entry: None,
                children: Some(Vec::new()),
            }],
            by_path,
        }
    }

    /// Insert an entry, normalising its path and registering every
    /// ancestor directory (so `list("/a")` works when only
    /// `/a/b/c.txt` was stored). A later entry for the same path
    /// replaces an earlier one (last-write-wins, matching how layered
    /// archives resolve duplicates).
    pub fn push(&mut self, mut e: ArchiveEntry) {
        e.path = tree::normalise_path(&e.path);
        if e.path == "/" {
            // Root is implicit; ignore an explicit root record.
            return;
        }

        // Walk the components as prefixes of the normalised path, adding
        // each one not seen before as a child of its parent; every
        // intermediate component is a directory.
        let path = e.path.as_str();
        let mut parent = 0usize;
        let mut start = 1usize;
        let leaf = loop {
            let end = path[start..].find('/').map_or(path.len(), |i| start + i);
            let id = match self.by_path.get(&path[..end]) {
                Some(&id) => id,
                None => {
                    let id = self.nodes.len();
                    self.nodes.push(Node {
                        name: path[start..end].to_string(),
                        entry: None,
                        children: None,
                    });
                    self.by_path.insert(path[..end].to_string(), id);
                    self.nodes[parent]
                        .children
                        .get_or_insert_with(Vec::new)
                        .push(id);
                    id
                }
            };
            if end == path.len() {
                break id;
            }
            self.nodes[id].children.get_or_insert_with(Vec::new);
            parent = id;
            start = end + 1;
        };
        let node = &mut self.nodes[leaf];
        if matches!(e.kind, EntryKind::Dir) {
            node.children.get_or_insert_with(Vec::new);
        }
        match node.entry {
            Some(existing) => self.entries[existing] = e,
            None => {
                node.entry = Some(self.entries.len());
                self.entries.push(e);
            }
        }
    }

    /// All entries in insertion order.
    pub fn entries(&self) -> &[ArchiveEntry] {
        &self.entries
    }

    /// Look up an entry by path (normalised).
    pub fn lookup(&self, path: &str) -> Option<&ArchiveEntry> {
        let p = tree::normalise_path(path);
        self.entry_index(&p).map(|i| &self.entries[i])
    }

    /// Index into `entries` of the entry stored at the already-normalised
    /// path `p`.
    fn entry_index(&self, p: &str) -> Option<usize> {
        self.by_path.get(p).and_then(|&n| self.nodes[n].entry)
    }

    /// Whether the already-normalised path `p` lists as a directory.
    fn is_dir_path(&self, p: &str) -> bool {
        self.by_path
            .get(p)
            .is_some_and(|&n| self.nodes[n].children.is_some())
    }

    /// List a directory's children as [`DirEntry`]s. Intermediate
    /// directories with no stored record list as `Dir`.
    pub fn list(&self, path: &str) -> Result<Vec<DirEntry>> {
        let p = tree::normalise_path(path);
        let kids = self
            .by_path
            .get(&p)
            .and_then(|&n| self.nodes[n].children.as_ref())
            .ok_or_else(|| {
                crate::Error::InvalidArgument(format!("{}: no such directory {p:?}", self.kind))
            })?;
        let mut out = Vec::with_capacity(kids.len());
        for &k in kids {
            let node = &self.nodes[k];
            let (kind, size, inode) = match node.entry {
                Some(i) => {
                    let e = &self.entries[i];
                    (e.kind.to_fs(), e.logical_size(), i as u32 + 1)
                }
                // Synthesised intermediate directory.
                None => (crate::fs::EntryKind::Dir, 0, 0),
            };
            out.push(DirEntry {
                name: node.name.clone(),
                inode,
                kind,
                size,
            });
        }
        Ok(out)
    }
}

/// Format-specific write side. A freshly-`format`ted [`ArchiveFs`]
/// holds one of these; each `create_*` call appends to the output
/// device and `finish` lays down the trailer / central directory.
///
/// Implementors hold only a cursor + capacity + in-memory bookkeeping
/// (never a borrow of the device) — the device is passed in on every
/// call, mirroring the [`Filesystem`](crate::fs::Filesystem) methods.
pub trait ArchiveBuilder: Send {
    /// Stream one file's `len`-byte body straight to the device, reading
    /// `body` **forward once** (never seeking it). This is the primitive;
    /// the archive length is known up front so no writer needs to buffer the
    /// whole file or seek the source.
    fn add_file_streaming(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        body: &mut dyn std::io::Read,
        len: u64,
        meta: FileMeta,
    ) -> Result<()>;

    /// Adapter: open a [`FileSource`] and stream it forward via
    /// [`add_file_streaming`](Self::add_file_streaming). Never buffers the
    /// whole body.
    fn add_file(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        src: FileSource,
        meta: FileMeta,
    ) -> Result<()> {
        let (mut reader, len) = src.open()?;
        self.add_file_streaming(dev, path, &mut reader, len, meta)
    }

    fn add_dir(&mut self, dev: &mut dyn BlockDevice, path: &str, meta: FileMeta) -> Result<()>;

    fn add_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        target: &str,
        meta: FileMeta,
    ) -> Result<()>;

    fn add_device(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        kind: DeviceKind,
        major: u32,
        minor: u32,
        meta: FileMeta,
    ) -> Result<()>;

    /// Finalise the archive (trailer / central directory) and `sync`.
    fn finish(&mut self, dev: &mut dyn BlockDevice) -> Result<()>;

    /// After `finish`, for a builder that laid out several volumes back
    /// to back: their byte ranges in the device, in order. `None` for a
    /// single-volume archive (the default).
    fn volume_layout(&self) -> Option<Vec<(u64, u64)>> {
        None
    }

    /// Bytes written to the device so far (the write cursor). Read after
    /// [`finish`](Self::finish) to truncate the over-provisioned backing
    /// file to the archive's true length.
    fn position(&self) -> u64;
}

/// Generic archive filesystem: one implementation of the read side of
/// [`Filesystem`](crate::fs::Filesystem) over an [`ArchiveIndex`], plus
/// an optional [`ArchiveBuilder`] for the write (repack) path.
pub struct ArchiveFs {
    index: ArchiveIndex,
    /// For **sequential** formats (cpio, ar) that carry no on-disk index:
    /// a scanner that re-walks the device on every read op instead of
    /// consulting a persistent member list. `None` for index-backed
    /// formats (zip's central directory is authoritative) and write
    /// handles. Its presence is what makes [`access_mode`] report
    /// [`Sequential`](crate::fs::AccessMode::Sequential).
    ///
    /// [`access_mode`]: crate::fs::Filesystem::access_mode
    rescan: Option<fn(&mut dyn BlockDevice) -> Result<ArchiveIndex>>,
    /// Present only when built via a format's `format()` (write mode).
    builder: Option<Box<dyn ArchiveBuilder>>,
    cap: MutationCapability,
    /// `true` for detection-only scaffolds: reads return a clean
    /// `Unsupported` naming the format instead of an empty tree.
    scaffold: bool,
    /// Archive byte length recorded after `flush` finalises the writer.
    flushed_len: Option<u64>,
    /// Passphrase for encrypted members (zip). `None` refuses them with
    /// an error naming the need; a wrong one fails each member's check.
    password: Option<Vec<u8>>,
    /// The index produced by the first `rescan`, kept for the life of the
    /// handle. A sequential handle is read-only (no builder, every write
    /// is refused), so the device cannot change underneath it and a
    /// second walk would only rebuild the same index; without this cache
    /// every `list` / `getattr` / `read_file` re-read the whole archive.
    /// Does not affect `access_mode`, which keys off `rescan`.
    scanned: std::sync::OnceLock<ArchiveIndex>,
}

impl ArchiveFs {
    /// Read-only handle over an already-scanned index. For formats with a
    /// real on-disk index (zip's central directory) that stays
    /// authoritative — the handle reports
    /// [`RandomAccess`](crate::fs::AccessMode::RandomAccess).
    pub fn from_index(index: ArchiveIndex) -> Self {
        Self {
            index,
            rescan: None,
            builder: None,
            cap: MutationCapability::Streaming,
            scaffold: false,
            flushed_len: None,
            password: None,
            scanned: std::sync::OnceLock::new(),
        }
    }

    /// Read-only handle over a **sequential** archive (cpio, ar) that has
    /// no on-disk index: the handle holds no members and forward-scans
    /// the device via `scanner` on every read op, so it reports
    /// [`Sequential`](crate::fs::AccessMode::Sequential). `kind` is the
    /// format's short id (for errors).
    pub fn sequential(
        kind: &'static str,
        scanner: fn(&mut dyn BlockDevice) -> Result<ArchiveIndex>,
    ) -> Self {
        Self {
            index: ArchiveIndex::new(kind),
            rescan: Some(scanner),
            builder: None,
            cap: MutationCapability::Streaming,
            scaffold: false,
            flushed_len: None,
            password: None,
            scanned: std::sync::OnceLock::new(),
        }
    }

    /// Write handle: an empty index plus a format-specific builder.
    /// `kind` is the format's short id (for errors).
    pub fn writer(kind: &'static str, builder: Box<dyn ArchiveBuilder>) -> Self {
        Self {
            index: ArchiveIndex::new(kind),
            rescan: None,
            builder: Some(builder),
            cap: MutationCapability::Streaming,
            scaffold: false,
            flushed_len: None,
            password: None,
            scanned: std::sync::OnceLock::new(),
        }
    }

    /// Attach the passphrase used to read encrypted members.
    pub fn with_password(mut self, password: Option<&str>) -> Self {
        self.password = password.map(|p| p.as_bytes().to_vec());
        self
    }

    /// The passphrase attached with [`with_password`](Self::with_password).
    pub fn password(&self) -> Option<&[u8]> {
        self.password.as_deref()
    }

    /// The builder's [`ArchiveBuilder::volume_layout`], for write handles.
    pub fn volume_layout(&self) -> Option<Vec<(u64, u64)>> {
        self.builder.as_ref().and_then(|b| b.volume_layout())
    }

    /// Detection-only handle for a format whose reader isn't built yet.
    pub fn scaffold(kind: &'static str) -> Self {
        Self {
            index: ArchiveIndex::new(kind),
            rescan: None,
            builder: None,
            cap: MutationCapability::Immutable,
            scaffold: true,
            flushed_len: None,
            password: None,
            scanned: std::sync::OnceLock::new(),
        }
    }

    /// Consult the archive's index, forward-scanning the device first
    /// when the format is sequential (cpio/ar hold no persistent index),
    /// or borrowing the prebuilt index otherwise (zip). The borrow of
    /// `dev` ends when `f` returns, so callers can re-borrow it (e.g. to
    /// open a body reader) afterwards.
    fn with_index<R>(
        &self,
        dev: &mut dyn BlockDevice,
        f: impl FnOnce(&ArchiveIndex) -> Result<R>,
    ) -> Result<R> {
        match self.rescan {
            Some(scan) => {
                if let Some(idx) = self.scanned.get() {
                    return f(idx);
                }
                let idx = scan(dev)?;
                // A concurrent initialiser can only have produced the same
                // index, so losing the race is harmless.
                let _ = self.scanned.set(idx);
                f(self.scanned.get().expect("index cached above"))
            }
            None => f(&self.index),
        }
    }

    /// The format's short identifier.
    pub fn kind(&self) -> &'static str {
        self.index.kind
    }

    fn guard_scaffold(&self, op: &str) -> Result<()> {
        if self.scaffold {
            return Err(crate::Error::Unsupported(format!(
                "{}: {op} not implemented yet — this format is detection-only",
                self.index.kind
            )));
        }
        Ok(())
    }

    fn write_refused(&self, op: &'static str) -> crate::Error {
        match self.cap {
            MutationCapability::Immutable => crate::Error::Immutable {
                kind: self.index.kind,
                op,
            },
            _ => crate::Error::Streaming {
                kind: self.index.kind,
                op,
            },
        }
    }

    fn path_str<'p>(&self, path: &'p Path) -> Result<&'p str> {
        path.to_str().ok_or_else(|| {
            crate::Error::InvalidArgument(format!("{}: non-UTF-8 path", self.index.kind))
        })
    }
}

impl crate::fs::Filesystem for ArchiveFs {
    fn create_file(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
        src: FileSource,
        meta: FileMeta,
    ) -> Result<()> {
        let s = self.path_str(path)?;
        match self.builder.as_mut() {
            Some(b) => b.add_file(dev, s, src, meta),
            None => Err(self.write_refused("write")),
        }
    }

    /// Stream a borrowed body straight to the builder — the repack hot path.
    /// The body is read forward once into the archive; nothing is buffered.
    fn create_file_streaming(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
        body: &mut dyn std::io::Read,
        len: u64,
        meta: FileMeta,
    ) -> Result<()> {
        let s = self.path_str(path)?;
        match self.builder.as_mut() {
            Some(b) => b.add_file_streaming(dev, s, body, len, meta),
            None => Err(self.write_refused("write")),
        }
    }

    /// The builder writes each entry's header + body straight to the device
    /// cursor as files arrive, so the streaming repack path hands us a body
    /// with no buffering.
    fn streams_immediately(&self) -> bool {
        true
    }

    fn create_dir(&mut self, dev: &mut dyn BlockDevice, path: &Path, meta: FileMeta) -> Result<()> {
        let s = self.path_str(path)?;
        match self.builder.as_mut() {
            Some(b) => b.add_dir(dev, s, meta),
            None => Err(self.write_refused("write")),
        }
    }

    fn create_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
        target: &Path,
        meta: FileMeta,
    ) -> Result<()> {
        let s = self.path_str(path)?;
        let t = target.to_str().ok_or_else(|| {
            crate::Error::InvalidArgument(format!("{}: non-UTF-8 symlink target", self.index.kind))
        })?;
        match self.builder.as_mut() {
            Some(b) => b.add_symlink(dev, s, t, meta),
            None => Err(self.write_refused("write")),
        }
    }

    fn create_device(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
        kind: DeviceKind,
        major: u32,
        minor: u32,
        meta: FileMeta,
    ) -> Result<()> {
        let s = self.path_str(path)?;
        match self.builder.as_mut() {
            Some(b) => b.add_device(dev, s, kind, major, minor, meta),
            None => Err(self.write_refused("write")),
        }
    }

    fn remove(&mut self, _dev: &mut dyn BlockDevice, _path: &Path) -> Result<()> {
        Err(self.write_refused("rm"))
    }

    fn list(&mut self, dev: &mut dyn BlockDevice, path: &Path) -> Result<Vec<DirEntry>> {
        self.guard_scaffold("list")?;
        let s = self.path_str(path)?;
        self.with_index(dev, |idx| idx.list(s))
    }

    fn read_file<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &Path,
    ) -> Result<Box<dyn Read + 'a>> {
        self.guard_scaffold("read")?;
        let kind = self.index.kind;
        let s = self.path_str(path)?;
        // Resolve the locator (forward-scanning first for sequential
        // formats), then let the `dev` borrow end so the returned reader
        // borrows only `dev`, not `self` (the tar trick).
        let loc = self.with_index(dev, |idx| locate_body(idx, kind, s))?;
        reader::open_with_password(dev, loc, self.password.as_deref())
    }

    fn open_file_ro<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &Path,
    ) -> Result<Box<dyn FileReadHandle + 'a>> {
        self.guard_scaffold("read")?;
        let kind = self.index.kind;
        let s = self.path_str(path)?;
        let loc = self.with_index(dev, |idx| locate_body(idx, kind, s))?;
        reader::open_ro(dev, loc)
    }

    fn flush(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        if let Some(b) = self.builder.as_mut() {
            b.finish(dev)?;
            self.flushed_len = Some(b.position());
        }
        Ok(())
    }

    fn image_len(&self) -> Option<u64> {
        self.flushed_len
    }

    fn mutation_capability(&self) -> MutationCapability {
        self.cap
    }

    fn read_symlink(&mut self, dev: &mut dyn BlockDevice, path: &Path) -> Result<PathBuf> {
        self.guard_scaffold("read")?;
        let kind = self.index.kind;
        let s = self.path_str(path)?;
        self.with_index(dev, |idx| {
            let e = idx.lookup(s).ok_or_else(|| {
                crate::Error::InvalidArgument(format!("{kind}: no entry at {s:?}"))
            })?;
            if !matches!(e.kind, EntryKind::Symlink) {
                return Err(crate::Error::InvalidArgument(format!(
                    "{kind}: {s:?} is not a symlink"
                )));
            }
            e.link_target.clone().map(PathBuf::from).ok_or_else(|| {
                crate::Error::InvalidArgument(format!("{kind}: symlink {s:?} has no target"))
            })
        })
    }

    fn getattr(&mut self, dev: &mut dyn BlockDevice, path: &Path) -> Result<FileAttrs> {
        self.guard_scaffold("getattr").or_else(|e| {
            // Allow stat of the root even on a scaffold so `info` has a
            // heading to print; deeper paths surface the Unsupported.
            if path == Path::new("/") || path.as_os_str().is_empty() {
                Ok(())
            } else {
                Err(e)
            }
        })?;
        if path == Path::new("/") || path.as_os_str().is_empty() {
            return Ok(dir_attrs(1));
        }
        let s = self.path_str(path)?;
        // Resolve against the index (forward-scanning first for
        // sequential formats), reading the attributes straight off the
        // indexed entry.
        let resolved = self.with_index(dev, |idx| {
            Ok(match idx.entry_index(s) {
                Some(i) => Resolved::Entry(entry_attrs(&idx.entries[i], i as u32 + 1)),
                // A synthesised intermediate dir (path component only).
                None if idx.is_dir_path(s) => Resolved::Dir,
                None => Resolved::Missing,
            })
        })?;
        match resolved {
            Resolved::Entry(attrs) => Ok(attrs),
            Resolved::Dir => Ok(dir_attrs(0)),
            // Fall back to the trait default (list the parent).
            Resolved::Missing => default_getattr(self, dev, path),
        }
    }

    fn access_mode(&self) -> crate::fs::AccessMode {
        // Sequential formats (cpio/ar) hold no index and forward-scan per
        // read op; index-backed formats (zip) address files directly.
        if self.rescan.is_some() {
            crate::fs::AccessMode::Sequential
        } else {
            crate::fs::AccessMode::RandomAccess
        }
    }

    fn set_attrs(
        &mut self,
        _dev: &mut dyn BlockDevice,
        _path: &Path,
        _attrs: SetAttrs,
    ) -> Result<()> {
        Err(self.write_refused("set_attrs"))
    }
}

/// Outcome of resolving a path against an [`ArchiveIndex`] in `getattr`.
enum Resolved {
    /// A stored entry's attributes.
    Entry(FileAttrs),
    /// A directory present only as a path component of a deeper entry.
    Dir,
    /// Not found — `getattr` falls back to the trait default.
    Missing,
}

/// Resolve a regular-file body's [`DataLocator`] out of `idx`, cloning it
/// so the returned value borrows nothing. Errors if the path is missing
/// or isn't a regular/hard-link file.
fn locate_body(idx: &ArchiveIndex, kind: &'static str, path: &str) -> Result<DataLocator> {
    let e = idx
        .lookup(path)
        .ok_or_else(|| crate::Error::InvalidArgument(format!("{kind}: no entry at {path:?}")))?;
    match (e.kind, &e.data) {
        (EntryKind::Regular | EntryKind::HardLink, Some(loc)) => Ok(loc.clone()),
        _ => Err(crate::Error::InvalidArgument(format!(
            "{kind}: {path:?} is not a regular file"
        ))),
    }
}

/// A directory [`FileAttrs`] with the given inode.
/// Attributes of an indexed entry with synthetic inode `inode`.
fn entry_attrs(e: &ArchiveEntry, inode: u32) -> FileAttrs {
    let size = e.logical_size();
    FileAttrs {
        kind: e.kind.to_fs(),
        mode: e.mode,
        uid: e.uid,
        gid: e.gid,
        size,
        blocks: size.div_ceil(512),
        nlink: 1,
        atime: if e.atime != 0 { e.atime } else { e.mtime } as u32,
        mtime: e.mtime as u32,
        ctime: if e.ctime != 0 { e.ctime } else { e.mtime } as u32,
        rdev: 0,
        inode,
    }
}

fn dir_attrs(inode: u32) -> FileAttrs {
    FileAttrs {
        kind: crate::fs::EntryKind::Dir,
        mode: 0o755,
        uid: 0,
        gid: 0,
        size: 0,
        blocks: 0,
        nlink: 2,
        atime: 0,
        mtime: 0,
        ctime: 0,
        rdev: 0,
        inode,
    }
}

/// Reproduce the trait-default `getattr` (list the parent, find the
/// entry) for paths that aren't directly in the index.
fn default_getattr(
    fs: &mut ArchiveFs,
    dev: &mut dyn BlockDevice,
    path: &Path,
) -> Result<FileAttrs> {
    let parent = path.parent().unwrap_or(Path::new("/"));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| crate::Error::InvalidArgument("getattr: bad path".into()))?;
    let entries = crate::fs::Filesystem::list(fs, dev, parent)?;
    let entry = entries
        .into_iter()
        .find(|e| e.name == name)
        .ok_or_else(|| crate::Error::InvalidArgument(format!("getattr: {name} not found")))?;
    let mode = match entry.kind {
        crate::fs::EntryKind::Dir => 0o755,
        crate::fs::EntryKind::Symlink => 0o777,
        _ => 0o644,
    };
    Ok(FileAttrs {
        kind: entry.kind,
        mode,
        uid: 0,
        gid: 0,
        size: entry.size,
        blocks: entry.size.div_ceil(512),
        nlink: 1,
        atime: 0,
        mtime: 0,
        ctime: 0,
        rdev: 0,
        inode: entry.inode,
    })
}

/// Generate the `Filesystem` impl for a format newtype `struct Foo(ArchiveFs)`
/// by forwarding every method to the inner [`ArchiveFs`].
#[macro_export]
macro_rules! impl_archive_fs_filesystem {
    ($t:ty) => {
        impl $crate::fs::Filesystem for $t {
            fn create_file(
                &mut self,
                dev: &mut dyn $crate::block::BlockDevice,
                path: &std::path::Path,
                src: $crate::fs::FileSource,
                meta: $crate::fs::FileMeta,
            ) -> $crate::Result<()> {
                self.0.create_file(dev, path, src, meta)
            }
            fn create_file_streaming(
                &mut self,
                dev: &mut dyn $crate::block::BlockDevice,
                path: &std::path::Path,
                body: &mut dyn std::io::Read,
                len: u64,
                meta: $crate::fs::FileMeta,
            ) -> $crate::Result<()> {
                self.0.create_file_streaming(dev, path, body, len, meta)
            }
            fn create_dir(
                &mut self,
                dev: &mut dyn $crate::block::BlockDevice,
                path: &std::path::Path,
                meta: $crate::fs::FileMeta,
            ) -> $crate::Result<()> {
                self.0.create_dir(dev, path, meta)
            }
            fn create_symlink(
                &mut self,
                dev: &mut dyn $crate::block::BlockDevice,
                path: &std::path::Path,
                target: &std::path::Path,
                meta: $crate::fs::FileMeta,
            ) -> $crate::Result<()> {
                self.0.create_symlink(dev, path, target, meta)
            }
            fn create_device(
                &mut self,
                dev: &mut dyn $crate::block::BlockDevice,
                path: &std::path::Path,
                kind: $crate::fs::DeviceKind,
                major: u32,
                minor: u32,
                meta: $crate::fs::FileMeta,
            ) -> $crate::Result<()> {
                self.0.create_device(dev, path, kind, major, minor, meta)
            }
            fn remove(
                &mut self,
                dev: &mut dyn $crate::block::BlockDevice,
                path: &std::path::Path,
            ) -> $crate::Result<()> {
                self.0.remove(dev, path)
            }
            fn list(
                &mut self,
                dev: &mut dyn $crate::block::BlockDevice,
                path: &std::path::Path,
            ) -> $crate::Result<Vec<$crate::fs::DirEntry>> {
                self.0.list(dev, path)
            }
            fn read_file<'a>(
                &'a mut self,
                dev: &'a mut dyn $crate::block::BlockDevice,
                path: &std::path::Path,
            ) -> $crate::Result<Box<dyn std::io::Read + 'a>> {
                self.0.read_file(dev, path)
            }
            fn open_file_ro<'a>(
                &'a mut self,
                dev: &'a mut dyn $crate::block::BlockDevice,
                path: &std::path::Path,
            ) -> $crate::Result<Box<dyn $crate::fs::FileReadHandle + 'a>> {
                self.0.open_file_ro(dev, path)
            }
            fn flush(&mut self, dev: &mut dyn $crate::block::BlockDevice) -> $crate::Result<()> {
                self.0.flush(dev)
            }
            fn streams_immediately(&self) -> bool {
                self.0.streams_immediately()
            }
            fn image_len(&self) -> Option<u64> {
                self.0.image_len()
            }
            fn mutation_capability(&self) -> $crate::fs::MutationCapability {
                self.0.mutation_capability()
            }
            fn access_mode(&self) -> $crate::fs::AccessMode {
                self.0.access_mode()
            }
            fn read_symlink(
                &mut self,
                dev: &mut dyn $crate::block::BlockDevice,
                path: &std::path::Path,
            ) -> $crate::Result<std::path::PathBuf> {
                self.0.read_symlink(dev, path)
            }
            fn getattr(
                &mut self,
                dev: &mut dyn $crate::block::BlockDevice,
                path: &std::path::Path,
            ) -> $crate::Result<$crate::fs::FileAttrs> {
                self.0.getattr(dev, path)
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loc(len: u64) -> DataLocator {
        DataLocator {
            offset: 0,
            compressed_len: len,
            uncompressed_len: len,
            method: Method::Stored,
            crypto: Crypto::None,
            crc32: None,
        }
    }

    #[test]
    fn synthesises_intermediate_dirs() {
        // An archive that stores only a deep file must still list every
        // intermediate directory.
        let mut idx = ArchiveIndex::new("test");
        idx.push(ArchiveEntry::regular("a/b/c.txt", loc(10)));

        let root = idx.list("/").unwrap();
        assert_eq!(root.len(), 1);
        assert_eq!(root[0].name, "a");
        assert_eq!(root[0].kind, crate::fs::EntryKind::Dir);

        let a = idx.list("/a").unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].name, "b");

        let b = idx.list("/a/b").unwrap();
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].name, "c.txt");
        assert_eq!(b[0].kind, crate::fs::EntryKind::Regular);
        assert_eq!(b[0].size, 10);
    }

    #[test]
    fn last_write_wins_on_duplicate_path() {
        let mut idx = ArchiveIndex::new("test");
        idx.push(ArchiveEntry::regular("dup", loc(1)));
        idx.push(ArchiveEntry::regular("dup", loc(99)));
        assert_eq!(idx.lookup("/dup").unwrap().logical_size(), 99);
        // Not double-listed.
        assert_eq!(idx.list("/").unwrap().len(), 1);
    }

    #[test]
    fn explicit_dir_record_merges_with_synthesised() {
        let mut idx = ArchiveIndex::new("test");
        idx.push(ArchiveEntry::regular("d/f", loc(1)));
        idx.push(ArchiveEntry::dir("d"));
        // Listing root still shows a single `d` (Dir).
        let root = idx.list("/").unwrap();
        assert_eq!(root.len(), 1);
        assert_eq!(root[0].kind, crate::fs::EntryKind::Dir);
        assert_eq!(idx.list("/d").unwrap()[0].name, "f");
    }

    /// The node-table index agrees with a straightforward string-keyed
    /// model (the previous implementation) on a large synthetic archive of
    /// deep paths: duplicates, explicit dir records arriving before and
    /// after their contents, a file later shadowed by a deeper path, and
    /// un-normalised spellings.
    #[test]
    fn deep_index_matches_reference_model() {
        use std::collections::{HashMap, HashSet};

        #[derive(Default)]
        struct Model {
            entries: Vec<(String, u64, bool)>,
            by_path: HashMap<String, usize>,
            children: HashMap<String, Vec<String>>,
            registered: HashSet<String>,
        }
        impl Model {
            fn push(&mut self, raw: &str, size: u64, dir: bool) {
                let path = tree::normalise_path(raw);
                if path == "/" {
                    return;
                }
                self.children.entry("/".into()).or_default();
                let comps: Vec<&str> = path[1..].split('/').collect();
                let mut parent = String::from("/");
                for (i, comp) in comps.iter().enumerate() {
                    let child = if parent == "/" {
                        format!("/{comp}")
                    } else {
                        format!("{parent}/{comp}")
                    };
                    if self.registered.insert(child.clone()) {
                        self.children
                            .entry(parent.clone())
                            .or_default()
                            .push(comp.to_string());
                    }
                    if i + 1 != comps.len() {
                        self.children.entry(child.clone()).or_default();
                    }
                    parent = child;
                }
                if dir {
                    self.children.entry(path.clone()).or_default();
                }
                match self.by_path.get(&path) {
                    Some(&i) => self.entries[i] = (path, size, dir),
                    None => {
                        self.by_path.insert(path.clone(), self.entries.len());
                        self.entries.push((path, size, dir));
                    }
                }
            }
        }

        let mut idx = ArchiveIndex::new("test");
        let mut model = Model::default();
        let mut push = |idx: &mut ArchiveIndex, raw: &str, size: u64, dir: bool| {
            model.push(raw, size, dir);
            idx.push(if dir {
                ArchiveEntry::dir(raw)
            } else {
                ArchiveEntry::regular(raw, loc(size))
            });
        };
        let mut n = 0u64;
        for a in 0..8 {
            push(&mut idx, &format!("top{a}/"), 0, true);
            for b in 0..6 {
                for c in 0..5 {
                    for f in 0..12 {
                        n += 1;
                        let raw = format!("top{a}/m{b}/d{c}/deep/er/f{f}.dat");
                        push(&mut idx, &raw, n, false);
                    }
                    push(&mut idx, &format!("./top{a}//m{b}/d{c}"), 0, true);
                }
            }
            // A duplicate (last write wins) and a dotted spelling.
            push(&mut idx, &format!("top{a}/m0/d0/deep/er/f0.dat"), 7, false);
            push(&mut idx, &format!("/top{a}/../top{a}/m1/x"), 3, false);
        }
        // A file that later gains a child path, a root record, and a
        // dir record replaced by a file.
        push(&mut idx, "solo", 5, false);
        push(&mut idx, "solo/inner", 6, false);
        push(&mut idx, "/", 0, true);
        push(&mut idx, "flip", 0, true);
        push(&mut idx, "flip", 9, false);
        push(&mut idx, "leaf-only", 1, false);

        assert_eq!(idx.entries().len(), model.entries.len());
        for (e, (p, size, dir)) in idx.entries().iter().zip(&model.entries) {
            assert_eq!(&e.path, p);
            assert_eq!(matches!(e.kind, EntryKind::Dir), *dir);
            assert_eq!(e.logical_size(), if *dir { 0 } else { *size });
        }
        for (p, &i) in &model.by_path {
            assert_eq!(idx.lookup(p).map(|e| e.path.as_str()), Some(p.as_str()));
            assert_eq!(idx.entry_index(p), Some(i));
        }
        assert!(idx.lookup("/top0/m0").is_none());
        assert!(idx.list("/leaf-only").is_err());
        for (dir, names) in &model.children {
            let got = idx.list(dir).unwrap();
            let got_names: Vec<&str> = got.iter().map(|d| d.name.as_str()).collect();
            assert_eq!(got_names, *names, "children of {dir}");
            for d in &got {
                let child = if dir == "/" {
                    format!("/{}", d.name)
                } else {
                    format!("{dir}/{}", d.name)
                };
                match model.by_path.get(&child) {
                    Some(&i) => {
                        assert_eq!(d.inode, i as u32 + 1, "{child}");
                        let (_, size, isdir) = &model.entries[i];
                        assert_eq!(d.size, if *isdir { 0 } else { *size });
                    }
                    None => {
                        assert_eq!((d.kind, d.inode), (crate::fs::EntryKind::Dir, 0));
                    }
                }
                assert_eq!(idx.is_dir_path(&child), model.children.contains_key(&child));
            }
        }
    }

    /// `getattr` reads an indexed entry's attributes in place, reports a
    /// synthesised directory, and refuses a missing path.
    #[test]
    fn getattr_resolves_entries_and_synthesised_dirs() {
        use crate::fs::Filesystem;
        let mut idx = ArchiveIndex::new("test");
        let mut e = ArchiveEntry::regular("a/b/c.txt", loc(1000));
        e.mode = 0o640;
        e.uid = 7;
        e.mtime = 1234;
        idx.push(e);
        idx.push(ArchiveEntry::dir("d"));
        let mut fs = ArchiveFs::from_index(idx);
        let mut dev = crate::block::MemoryBackend::new(512);
        let f = fs.getattr(&mut dev, Path::new("/a/b/c.txt")).unwrap();
        assert_eq!(f.kind, crate::fs::EntryKind::Regular);
        assert_eq!((f.size, f.blocks, f.mode, f.uid), (1000, 2, 0o640, 7));
        assert_eq!((f.mtime, f.atime, f.ctime, f.inode), (1234, 1234, 1234, 1));
        let d = fs.getattr(&mut dev, Path::new("/d")).unwrap();
        assert_eq!((d.kind, d.inode), (crate::fs::EntryKind::Dir, 2));
        let ab = fs.getattr(&mut dev, Path::new("/a/b")).unwrap();
        assert_eq!((ab.kind, ab.inode), (crate::fs::EntryKind::Dir, 0));
        assert!(fs.getattr(&mut dev, Path::new("/nope")).is_err());
    }
}
