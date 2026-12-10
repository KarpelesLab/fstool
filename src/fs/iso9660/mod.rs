//! ISO 9660 — read-only support for optical-media images.
//!
//! ## Status
//!
//! Reader only on this trait surface; writing happens by repack through
//! [`writer::Iso9660Writer`] which builds a fresh image from any
//! [`Filesystem`](crate::fs::Filesystem) source.
//!
//! Supported on the read path:
//!
//! - **ISO 9660 base** per ECMA-119: Primary Volume Descriptor + path
//!   table + directory records + file extents.
//! - **Joliet** (Microsoft TR-IMSA-1999) for long Unicode names, via the
//!   Supplementary Volume Descriptor with one of escape sequences
//!   `%/@`, `%/C`, `%/E`.
//! - **Rock Ridge** (IEEE P1282) for POSIX attributes: System Use Sharing
//!   Protocol header (SP), PX (uid/gid/mode/nlink), NM (long name),
//!   SL (symlink target), TF (timestamps), and CE (continuation area).
//! - **El Torito Bootable CD-ROM Format** v1: boot record at LBA 17,
//!   validation entry, default entry, optional section headers. The
//!   catalog is exposed for `info` and preserved by `repack`.
//!
//! ## Layout reference
//!
//! ```text
//! LBA 0..15     System area (zero on most media)
//! LBA 16        Primary Volume Descriptor (type 1, magic "CD001")
//! LBA 17        Boot Record (type 0)         — only if El Torito present
//! LBA 17..N     Supplementary Volume Descriptor(s) (type 2)
//! LBA next      Volume Descriptor Set Terminator (type 255)
//! ...           Path tables, directory records, file data
//! ```
//!
//! Each LBA is 2048 bytes ("logical sector size" in ECMA-119).
//!
//! Streaming invariant: file payloads are returned through a
//! [`Read`]-implementing handle that reads from the underlying
//! [`BlockDevice`] in 64 KiB chunks. The reader never loads a whole
//! file into memory.

use std::collections::HashMap;
use std::io::Read;
use std::sync::{Arc, Mutex};

use crate::Result;
use crate::block::BlockDevice;
use crate::fs::DirEntry;

mod directory;
mod el_torito;
mod joliet;
mod rock_ridge;
mod vd;
pub mod writer;

pub use directory::{DirEntryRaw, DirRecord};
pub use el_torito::{BootCatalog, BootEntry};
pub use vd::{PrimaryVolumeDescriptor, SupplementaryVolumeDescriptor, VolumeDescriptor};
pub use writer::{FormatOpts, Iso9660Writer};

pub mod placed;

/// Logical sector size for ISO 9660 / ECMA-119. Fixed at 2 KiB.
pub const SECTOR_SIZE: u32 = 2048;

/// LBA of the Primary Volume Descriptor.
pub const PVD_LBA: u32 = 16;

/// ISO 9660 magic bytes — the standard identifier inside every volume
/// descriptor at byte offset 1. ECMA-119 §8.1.2.
pub const ISO_MAGIC: &[u8; 5] = b"CD001";

/// Probe `dev`: return `Ok(())` if the first volume descriptor at LBA 16
/// carries the ISO 9660 magic. Used by [`crate::inspect::detect_fs`].
pub fn probe(dev: &mut dyn BlockDevice) -> bool {
    let mut buf = [0u8; 7];
    if dev
        .read_at(u64::from(PVD_LBA) * u64::from(SECTOR_SIZE), &mut buf)
        .is_err()
    {
        return false;
    }
    &buf[1..6] == ISO_MAGIC
}

/// Top-level handle for an ISO 9660 volume. Holds either parsed
/// descriptors (when opened from a device) or a buffered writer (when
/// constructed via `format`) — `repack` flows through the writer side.
pub struct Iso9660 {
    /// PVD parsed from disk (defaults are zero-filled when in writer mode).
    pub pvd: PrimaryVolumeDescriptor,
    /// First Joliet SVD found, when present.
    pub joliet: Option<SupplementaryVolumeDescriptor>,
    /// El Torito boot catalog when the boot record was present.
    pub boot: Option<BootCatalog>,
    /// `true` when Rock Ridge System Use Area is detected in the PVD's
    /// root directory record. Decides whether we apply RR overrides on
    /// names / attrs during `list`.
    pub rock_ridge: bool,
    /// Present when the handle was built via `format`; absorbs all
    /// `create_*` calls until `flush()` lays out the image.
    writer: Option<Iso9660Writer>,
    /// Which directory hierarchy name lookups and listings walk; see
    /// [`Iso9660::set_read_view`].
    view: ReadView,
    /// Parsed directories, so path resolution and listings don't re-read
    /// and re-parse (Rock Ridge continuation areas included) every
    /// ancestor directory on each call.
    dirs: Mutex<DirCache>,
}

/// Most directory entries [`DirCache`] holds before starting over.
const DIR_CACHE_ENTRIES: usize = 1 << 18;

/// Parsed directories keyed by `(extent LBA, length, Rock Ridge, Joliet)`
/// — the view flags change how a directory's names are cooked. The image
/// is read-only to this handle, so entries never go stale.
#[derive(Default)]
struct DirCache {
    map: HashMap<(u32, u64, bool, bool), Arc<CachedDir>>,
    entries: usize,
}

/// One parsed directory: its entries ("." and ".." included), the Rock
/// Ridge attributes parsed with each, and a name index (first entry of a
/// name wins, matching a linear scan).
struct CachedDir {
    entries: Vec<DirEntryRaw>,
    rr: Vec<Option<rock_ridge::RockRidgeAttrs>>,
    by_name: HashMap<String, usize>,
}

/// A resolved path: its record and, unless it is the root (whose record
/// comes from the volume descriptor), the Rock Ridge attributes parsed
/// from it in its parent's listing.
struct Resolved {
    record: DirRecord,
    rr: Option<Option<rock_ridge::RockRidgeAttrs>>,
}

/// Which of the hierarchies on an ISO 9660 volume the reader walks.
///
/// A volume can carry several views of (possibly) different trees over
/// the same file data: the primary hierarchy with plain ECMA-119 names,
/// the same hierarchy with Rock Ridge names and attributes, and a Joliet
/// hierarchy of its own. [`ReadView::Auto`] picks the richest one the way
/// the Linux kernel does (Rock Ridge, else Joliet, else plain); the
/// others pin one, so each view of a hybrid image can be checked on its
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ReadView {
    /// Rock Ridge when present, else Joliet when present, else plain.
    #[default]
    Auto,
    /// The primary hierarchy with its ECMA-119 identifiers, Rock Ridge
    /// ignored.
    Primary,
    /// The primary hierarchy through Rock Ridge (`NM`, `PX`, `SL`, `TF`).
    RockRidge,
    /// The Joliet supplementary hierarchy (UCS-2 names).
    Joliet,
}

impl Iso9660 {
    /// Open `dev`. Walks the volume descriptors at LBA 16+, locating
    /// PVD, optional Joliet SVD, optional El Torito boot record, and the
    /// VDST terminator.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        let mut pvd: Option<PrimaryVolumeDescriptor> = None;
        let mut joliet: Option<SupplementaryVolumeDescriptor> = None;
        let mut boot_record_lba: Option<u32> = None;

        let mut lba = PVD_LBA;
        loop {
            let mut buf = vec![0u8; SECTOR_SIZE as usize];
            dev.read_at(u64::from(lba) * u64::from(SECTOR_SIZE), &mut buf)?;
            if &buf[1..6] != ISO_MAGIC {
                return Err(crate::Error::InvalidImage(format!(
                    "iso9660: missing CD001 magic at LBA {lba}"
                )));
            }
            match VolumeDescriptor::probe(&buf)? {
                VolumeDescriptor::Primary(p) => {
                    pvd = Some(p);
                }
                VolumeDescriptor::Supplementary(s) => {
                    if joliet.is_none() && s.is_joliet() {
                        joliet = Some(s);
                    }
                }
                VolumeDescriptor::Boot { catalog_lba } => {
                    boot_record_lba = Some(catalog_lba);
                }
                VolumeDescriptor::Partition => { /* ignored */ }
                VolumeDescriptor::Terminator => break,
            }
            lba = lba
                .checked_add(1)
                .ok_or_else(|| crate::Error::InvalidImage("iso9660: VD chain overflow".into()))?;
            if lba > 1024 {
                return Err(crate::Error::InvalidImage(
                    "iso9660: VD chain exceeds 1024 sectors without terminator".into(),
                ));
            }
        }

        let pvd = pvd.ok_or_else(|| {
            crate::Error::InvalidImage("iso9660: no Primary Volume Descriptor found".into())
        })?;

        let boot = if let Some(catalog_lba) = boot_record_lba {
            el_torito::BootCatalog::load(dev, catalog_lba).ok()
        } else {
            None
        };

        // Rock Ridge detection: parse the root directory's first entry
        // and look for an SP entry in the System Use Area.
        let rock_ridge = rock_ridge::root_has_rr(dev, &pvd).unwrap_or(false);

        Ok(Self {
            pvd,
            joliet,
            boot,
            rock_ridge,
            writer: None,
            view: ReadView::Auto,
            dirs: Mutex::default(),
        })
    }

    /// Build a fresh, writable handle. Pass options through `opts`;
    /// drive `create_*` to buffer entries; call `flush()` to lay out
    /// the image. Used by `repack --fs-type iso`.
    pub fn format(_dev: &mut dyn BlockDevice, opts: &FormatOpts) -> Result<Self> {
        Ok(Self {
            pvd: PrimaryVolumeDescriptor {
                system_id: String::new(),
                volume_id: opts.volume_id.clone(),
                volume_space_size: 0,
                logical_block_size: SECTOR_SIZE as u16,
                path_table_size: 0,
                l_path_table_lba: 0,
                m_path_table_lba: 0,
                root: DirRecord {
                    len_dr: 34,
                    extent_lba: 0,
                    length: 0,
                    flags: 0x02,
                    identifier: vec![0u8],
                    system_use: Vec::new(),
                },
            },
            joliet: None,
            boot: None,
            rock_ridge: opts.rock_ridge,
            writer: Some(Iso9660Writer::new(opts.clone())),
            view: ReadView::Auto,
            dirs: Mutex::default(),
        })
    }

    /// Pin the hierarchy that listings, lookups and reads walk. Fails
    /// (leaving the view unchanged) when the volume has no such
    /// hierarchy: no Joliet SVD for [`ReadView::Joliet`], no Rock Ridge
    /// `SP` marker for [`ReadView::RockRidge`].
    pub fn set_read_view(&mut self, view: ReadView) -> Result<()> {
        match view {
            ReadView::Joliet if self.joliet.is_none() => Err(crate::Error::InvalidArgument(
                "iso9660: volume has no Joliet hierarchy".into(),
            )),
            ReadView::RockRidge if !self.rock_ridge => Err(crate::Error::InvalidArgument(
                "iso9660: volume has no Rock Ridge extensions".into(),
            )),
            _ => {
                self.view = view;
                Ok(())
            }
        }
    }

    /// The hierarchy currently walked (see [`Self::set_read_view`]).
    pub fn read_view(&self) -> ReadView {
        self.view
    }

    /// Whether lookups apply Rock Ridge entries.
    fn use_rr(&self) -> bool {
        match self.view {
            ReadView::Auto | ReadView::RockRidge => self.rock_ridge,
            ReadView::Primary | ReadView::Joliet => false,
        }
    }

    /// Whether lookups walk the Joliet hierarchy.
    fn use_joliet(&self) -> bool {
        match self.view {
            ReadView::Auto => self.joliet.is_some() && !self.rock_ridge,
            ReadView::Joliet => self.joliet.is_some(),
            ReadView::Primary | ReadView::RockRidge => false,
        }
    }

    /// Volume identifier from the PVD (or Joliet SVD if present) — the
    /// human-readable name `info` shows.
    pub fn volume_id(&self) -> String {
        if let Some(j) = self.joliet.as_ref() {
            return j.volume_id.clone();
        }
        self.pvd.volume_id.clone()
    }

    /// List the directory at `path` ("/" for the root).
    pub fn list_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let rec = self.resolve_path(dev, path)?;
        if !rec.is_dir() {
            return Err(crate::Error::InvalidArgument(format!(
                "iso9660: {path:?} is not a directory"
            )));
        }
        let dir = self.directory(dev, &rec)?;
        Ok(dir
            .entries
            .iter()
            .filter(|e| e.name != "." && e.name != "..")
            .map(|e| e.clone().into_dir_entry())
            .collect())
    }

    fn dir_cache(&self) -> std::sync::MutexGuard<'_, DirCache> {
        self.dirs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The parsed directory `rec`, from the cache or read (and cached).
    fn directory(&self, dev: &mut dyn BlockDevice, rec: &DirRecord) -> Result<Arc<CachedDir>> {
        let use_rr = self.use_rr();
        let joliet = self.use_joliet();
        let key = (rec.extent_lba, rec.length, use_rr, joliet);
        if let Some(d) = self.dir_cache().map.get(&key) {
            return Ok(Arc::clone(d));
        }
        let listing = directory::read_directory(
            dev,
            rec,
            use_rr,
            if joliet { self.joliet.as_ref() } else { None },
        )?;
        let mut by_name = HashMap::with_capacity(listing.entries.len());
        for (i, e) in listing.entries.iter().enumerate() {
            by_name.entry(e.name.clone()).or_insert(i);
        }
        let dir = Arc::new(CachedDir {
            entries: listing.entries,
            rr: listing.rr,
            by_name,
        });
        let mut cache = self.dir_cache();
        if cache.entries + dir.entries.len() > DIR_CACHE_ENTRIES {
            cache.map.clear();
            cache.entries = 0;
        }
        cache.entries += dir.entries.len();
        cache.map.insert(key, Arc::clone(&dir));
        Ok(dir)
    }

    /// Rock Ridge attributes of a resolved path: those parsed with its
    /// parent's listing, or (for the root) parsed from its record now.
    fn rock_ridge_of(
        &self,
        dev: &mut dyn BlockDevice,
        r: &Resolved,
    ) -> Option<rock_ridge::RockRidgeAttrs> {
        match &r.rr {
            Some(rr) => rr.clone(),
            None => rock_ridge::parse_system_use(dev, &r.record.system_use),
        }
    }

    /// Resolve `path` to a directory record (file or directory).
    ///
    /// Precedence (matches the Linux kernel iso9660 driver):
    ///
    /// 1. **Rock Ridge** when present — gives us long names via the `NM`
    ///    entry, plus POSIX modes / symlinks / device numbers. RR
    ///    records live inside PVD directory records, so we walk the PVD.
    /// 2. **Joliet** when RR isn't present — Microsoft-style long names
    ///    via the Supplementary Volume Descriptor.
    /// 3. **Plain ISO 9660** otherwise — uppercased 8.3 with `;version`
    ///    stripped.
    fn resolve_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<DirRecord> {
        Ok(self.resolve(dev, path)?.record)
    }

    /// [`Self::resolve_path`], keeping the Rock Ridge attributes parsed
    /// with the final component.
    fn resolve(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Resolved> {
        let mut cur = Resolved {
            record: if self.use_joliet() {
                self.joliet.as_ref().unwrap().root.clone()
            } else {
                self.pvd.root.clone()
            },
            rr: None,
        };
        let path = path.trim_matches('/');
        if path.is_empty() {
            return Ok(cur);
        }
        for comp in path.split('/') {
            if comp.is_empty() {
                continue;
            }
            if !cur.record.is_dir() {
                return Err(crate::Error::InvalidArgument(format!(
                    "iso9660: non-directory in path before {comp:?}"
                )));
            }
            let dir = self.directory(dev, &cur.record)?;
            let &i = dir
                .by_name
                .get(comp)
                .ok_or_else(|| crate::Error::InvalidArgument(format!("iso9660: no {comp:?}")))?;
            cur = Resolved {
                record: dir.entries[i].record.clone(),
                rr: Some(dir.rr[i].clone()),
            };
        }
        Ok(cur)
    }

    /// Open a file for streaming reads.
    pub fn open_file_reader<'a>(
        &'a self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<Box<dyn Read + 'a>> {
        let rec = self.resolve_path(dev, path)?;
        if rec.is_dir() {
            return Err(crate::Error::InvalidArgument(format!(
                "iso9660: {path:?} is a directory"
            )));
        }
        Ok(Box::new(file::ExtentReader::new(
            dev,
            rec.extent_lba,
            rec.length,
        )))
    }
}

// ----------------------------------------------------------------------
// `crate::fs::Filesystem` / `FilesystemFactory` impls — bridges ISO 9660
// into the generic repack walker. ISO is repack-only on the write side:
// every `create_*` buffers an entry, `flush()` lays out the image.
// ----------------------------------------------------------------------

impl crate::fs::FilesystemFactory for Iso9660 {
    type FormatOpts = FormatOpts;

    fn format(dev: &mut dyn BlockDevice, opts: &Self::FormatOpts) -> Result<Self> {
        Self::format(dev, opts)
    }

    fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open(dev)
    }
}

impl crate::fs::Filesystem for Iso9660 {
    fn create_file(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        src: crate::fs::FileSource,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.writer
            .as_mut()
            .ok_or(crate::Error::Immutable {
                kind: "iso9660",
                op: "write",
            })?
            .add_file(dev, path, src, meta)
    }

    /// Stream the body straight into the data area — no temp file, no
    /// buffering of the whole body. The ISO writer keeps only the LBA and
    /// size per file.
    fn create_file_streaming(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        body: &mut dyn std::io::Read,
        len: u64,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.writer
            .as_mut()
            .ok_or(crate::Error::Immutable {
                kind: "iso9660",
                op: "write",
            })?
            .add_file_streaming(dev, path, body, len, meta)
    }

    fn create_dir(
        &mut self,
        _dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.writer
            .as_mut()
            .ok_or(crate::Error::Immutable {
                kind: "iso9660",
                op: "write",
            })?
            .add_dir(path, meta)
    }

    fn create_symlink(
        &mut self,
        _dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        target: &std::path::Path,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.writer
            .as_mut()
            .ok_or(crate::Error::Immutable {
                kind: "iso9660",
                op: "write",
            })?
            .add_symlink(path, target, meta)
    }

    fn create_device(
        &mut self,
        _dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        kind: crate::fs::DeviceKind,
        major: u32,
        minor: u32,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.writer
            .as_mut()
            .ok_or(crate::Error::Immutable {
                kind: "iso9660",
                op: "write",
            })?
            .add_device(path, kind, major, minor, meta)
    }

    fn remove(&mut self, _dev: &mut dyn BlockDevice, path: &std::path::Path) -> Result<()> {
        self.writer
            .as_mut()
            .ok_or(crate::Error::Immutable {
                kind: "iso9660",
                op: "write",
            })?
            .remove_entry(path)
    }

    fn list(&mut self, dev: &mut dyn BlockDevice, path: &std::path::Path) -> Result<Vec<DirEntry>> {
        let p = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("iso9660: non-UTF-8 path".into()))?;
        self.list_path(dev, p)
    }

    fn read_file<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Box<dyn std::io::Read + 'a>> {
        let p = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("iso9660: non-UTF-8 path".into()))?;
        self.open_file_reader(dev, p)
    }

    /// Symlinks exist on ISO 9660 only through Rock Ridge `SL` entries;
    /// the target is whatever the record's System Use Area spells out.
    fn read_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<std::path::PathBuf> {
        let p = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("iso9660: non-UTF-8 path".into()))?;
        let r = self.resolve(dev, p)?;
        if !self.use_rr() {
            return Err(crate::Error::Unsupported(
                "iso9660: symlinks require Rock Ridge extensions".into(),
            ));
        }
        match self.rock_ridge_of(dev, &r).and_then(|rr| rr.symlink_target) {
            Some(target) => Ok(std::path::PathBuf::from(target)),
            None => Err(crate::Error::InvalidArgument(format!(
                "iso9660: {p:?} is not a symlink"
            ))),
        }
    }

    fn getattr(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<crate::fs::FileAttrs> {
        let p = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("iso9660: non-UTF-8 path".into()))?;
        let r = self.resolve(dev, p)?;
        let rec = &r.record;
        let mut kind = if rec.is_dir() {
            crate::fs::EntryKind::Dir
        } else {
            crate::fs::EntryKind::Regular
        };
        let mut mode: u16 = if rec.is_dir() { 0o755 } else { 0o644 };
        let (mut uid, mut gid, mut mtime) = (0u32, 0u32, 0u32);
        // Rock Ridge carries POSIX mode/uid/gid (PX) + timestamps (TF);
        // plain ISO / Joliet have none, so defaults stand.
        if self.use_rr()
            && let Some(rr) = self.rock_ridge_of(dev, &r)
        {
            if let Some(m) = rr.mode {
                mode = (m & 0o7777) as u16;
                kind = match m & 0o170_000 {
                    0o040_000 => crate::fs::EntryKind::Dir,
                    0o120_000 => crate::fs::EntryKind::Symlink,
                    0o020_000 => crate::fs::EntryKind::Char,
                    0o060_000 => crate::fs::EntryKind::Block,
                    0o010_000 => crate::fs::EntryKind::Fifo,
                    0o140_000 => crate::fs::EntryKind::Socket,
                    _ => crate::fs::EntryKind::Regular,
                };
            }
            if let Some(u) = rr.uid {
                uid = u;
            }
            if let Some(g) = rr.gid {
                gid = g;
            }
            if let Some(t) = rr.mtime {
                mtime = t as u32;
            }
            if rr.symlink_target.is_some() {
                kind = crate::fs::EntryKind::Symlink;
            }
        }
        let size = if matches!(kind, crate::fs::EntryKind::Dir) {
            0
        } else {
            rec.length
        };
        Ok(crate::fs::FileAttrs {
            kind,
            mode,
            uid,
            gid,
            size,
            blocks: size.div_ceil(512),
            nlink: 1,
            atime: mtime,
            mtime,
            ctime: mtime,
            rdev: 0,
            inode: rec.extent_lba,
        })
    }

    fn open_file_ro<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Box<dyn crate::fs::FileReadHandle + 'a>> {
        let p = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("iso9660: non-UTF-8 path".into()))?;
        let rec = self.resolve_path(dev, p)?;
        if rec.is_dir() {
            return Err(crate::Error::InvalidArgument(format!(
                "iso9660: {p:?} is a directory"
            )));
        }
        Ok(Box::new(file::Iso9660FileReadHandle::new(
            dev,
            rec.extent_lba,
            rec.length,
        )))
    }

    fn image_len(&self) -> Option<u64> {
        self.writer.as_ref().and_then(|w| w.image_len())
    }

    fn flush(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        if let Some(w) = self.writer.as_mut() {
            w.flush(dev)?;
        }
        // The device now holds a new image; drop anything parsed before.
        *self
            .dirs
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = DirCache::default();
        Ok(())
    }

    fn mutation_capability(&self) -> crate::fs::MutationCapability {
        crate::fs::MutationCapability::Immutable
    }
}

mod file {
    use std::io::{Read, Seek, SeekFrom};

    use crate::block::BlockDevice;
    use crate::fs::FileReadHandle;

    use super::SECTOR_SIZE;

    /// Streaming reader for a contiguous ISO extent. ISO 9660 files use
    /// a single extent + length; multi-extent files are an extension we
    /// don't see in the wild for normal data files.
    pub struct ExtentReader<'a> {
        dev: &'a mut dyn BlockDevice,
        start_byte: u64,
        remaining: u64,
        cursor: u64,
    }

    impl<'a> ExtentReader<'a> {
        pub fn new(dev: &'a mut dyn BlockDevice, extent_lba: u32, length: u64) -> Self {
            Self {
                dev,
                start_byte: u64::from(extent_lba) * u64::from(SECTOR_SIZE),
                remaining: length,
                cursor: 0,
            }
        }
    }

    impl<'a> Read for ExtentReader<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.remaining == 0 || buf.is_empty() {
                return Ok(0);
            }
            let want = (buf.len() as u64).min(self.remaining) as usize;
            self.dev
                .read_at(self.start_byte + self.cursor, &mut buf[..want])
                .map_err(std::io::Error::other)?;
            self.cursor += want as u64;
            self.remaining -= want as u64;
            Ok(want)
        }
    }

    /// Random-access (`Read + Seek`) handle over a contiguous ISO extent.
    /// Backs [`crate::fs::Filesystem::open_file_ro`] for ISO 9660:
    /// reads come straight from `extent_lba * 2048 + position` for the
    /// remaining range; `Seek` shifts the in-extent cursor with the
    /// usual `SeekFrom` semantics, and seeking past `len` clamps the
    /// cursor at `len` so subsequent reads return EOF rather than read
    /// random sectors after the extent.
    pub struct Iso9660FileReadHandle<'a> {
        dev: &'a mut dyn BlockDevice,
        start_byte: u64,
        len: u64,
        pos: u64,
    }

    impl<'a> Iso9660FileReadHandle<'a> {
        pub fn new(dev: &'a mut dyn BlockDevice, extent_lba: u32, length: u64) -> Self {
            Self {
                dev,
                start_byte: u64::from(extent_lba) * u64::from(SECTOR_SIZE),
                len: length,
                pos: 0,
            }
        }
    }

    impl<'a> Read for Iso9660FileReadHandle<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if buf.is_empty() || self.pos >= self.len {
                return Ok(0);
            }
            let remaining = self.len - self.pos;
            let want = (buf.len() as u64).min(remaining) as usize;
            self.dev
                .read_at(self.start_byte + self.pos, &mut buf[..want])
                .map_err(std::io::Error::other)?;
            self.pos += want as u64;
            Ok(want)
        }
    }

    impl<'a> Seek for Iso9660FileReadHandle<'a> {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            // Resolve to a signed offset against the chosen anchor, then
            // clamp into `[0, len]` with `SeekFrom::End(positive)`
            // capping at len so a subsequent `read` returns EOF.
            let (anchor, offset) = match pos {
                SeekFrom::Start(n) => {
                    let new_pos = n.min(self.len);
                    self.pos = new_pos;
                    return Ok(self.pos);
                }
                SeekFrom::Current(d) => (self.pos as i128, d as i128),
                SeekFrom::End(d) => (self.len as i128, d as i128),
            };
            let target = anchor + offset;
            if target < 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "iso9660: seek to negative offset",
                ));
            }
            let target = target as u128;
            // Cap at len (matches the brief: SeekFrom::End(positive)
            // caps at len, reads return EOF). Same clamp applied
            // uniformly to Current so seeking past the end via either
            // anchor behaves identically.
            self.pos = u64::try_from(target.min(self.len as u128)).unwrap_or(self.len);
            Ok(self.pos)
        }
    }

    impl<'a> FileReadHandle for Iso9660FileReadHandle<'a> {
        fn len(&self) -> u64 {
            self.len
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;

    #[test]
    fn probe_rejects_empty_device() {
        let mut dev = MemoryBackend::new(64 * 1024);
        assert!(!probe(&mut dev));
    }

    #[test]
    fn probe_accepts_cd001_magic_at_lba_16() {
        let mut dev = MemoryBackend::new(64 * 1024);
        // Manually stamp the magic at byte 16*2048 + 1.
        let mut buf = vec![0u8; 7];
        buf[0] = 1; // PVD type
        buf[1..6].copy_from_slice(ISO_MAGIC);
        buf[6] = 1; // version
        crate::block::BlockDevice::write_at(&mut dev, 16 * 2048, &buf).unwrap();
        assert!(probe(&mut dev));
    }

    /// Verify `open_file_ro` returns a Read+Seek+len handle over an
    /// ISO file: build a small image via the writer, reopen, then
    /// open a file at random offset and read back exact bytes.
    #[test]
    fn open_file_ro_random_seek_round_trip() {
        use crate::fs::Filesystem;
        use std::io::{Read, Seek, SeekFrom};

        let body: Vec<u8> = (0..4096u32).map(|i| (i & 0xff) as u8).collect();
        let mut dev = MemoryBackend::new(4 * 1024 * 1024);
        let mut iso = Iso9660::format(&mut dev, &FormatOpts::default()).unwrap();
        iso.create_file(
            &mut dev,
            std::path::Path::new("/data.bin"),
            crate::fs::FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(body.clone())),
                len: body.len() as u64,
            },
            crate::fs::FileMeta::default(),
        )
        .unwrap();
        iso.flush(&mut dev).unwrap();

        let mut iso = Iso9660::open(&mut dev).unwrap();
        // Look up the actual name from the root listing — varies
        // depending on whether Joliet / Rock Ridge stuck the long
        // name through. Both reader paths converge in the trait
        // `list` impl above.
        let entries = iso
            .list(&mut dev, std::path::Path::new("/"))
            .expect("list root");
        let name = entries
            .iter()
            .find(|e| matches!(e.kind, crate::fs::EntryKind::Regular))
            .expect("at least one regular file in root")
            .name
            .clone();
        let path = format!("/{name}");
        let mut h = iso
            .open_file_ro(&mut dev, std::path::Path::new(&path))
            .expect("open_file_ro should succeed");

        assert_eq!(h.len(), body.len() as u64);
        // Read first 64 bytes from start.
        let mut chunk = [0u8; 64];
        h.read_exact(&mut chunk).unwrap();
        assert_eq!(&chunk[..], &body[..64]);
        // Seek to offset 1000 and read 32 bytes.
        h.seek(SeekFrom::Start(1000)).unwrap();
        let mut chunk = [0u8; 32];
        h.read_exact(&mut chunk).unwrap();
        assert_eq!(&chunk[..], &body[1000..1032]);
        // Seek relative; verify reads track.
        h.seek(SeekFrom::Current(-32)).unwrap();
        h.read_exact(&mut chunk).unwrap();
        assert_eq!(&chunk[..], &body[1000..1032]);
    }

    #[test]
    fn open_file_ro_seek_past_end_is_capped() {
        use crate::fs::Filesystem;
        use std::io::{Read, Seek, SeekFrom};

        let body = b"short".to_vec();
        let mut dev = MemoryBackend::new(2 * 1024 * 1024);
        let mut iso = Iso9660::format(&mut dev, &FormatOpts::default()).unwrap();
        iso.create_file(
            &mut dev,
            std::path::Path::new("/x"),
            crate::fs::FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(body.clone())),
                len: body.len() as u64,
            },
            crate::fs::FileMeta::default(),
        )
        .unwrap();
        iso.flush(&mut dev).unwrap();

        let mut iso = Iso9660::open(&mut dev).unwrap();
        let entries = iso
            .list(&mut dev, std::path::Path::new("/"))
            .expect("list root");
        let name = entries
            .iter()
            .find(|e| matches!(e.kind, crate::fs::EntryKind::Regular))
            .expect("at least one regular file in root")
            .name
            .clone();
        let path = format!("/{name}");
        let mut h = iso
            .open_file_ro(&mut dev, std::path::Path::new(&path))
            .expect("open_file_ro should resolve");

        // SeekFrom::End(100) — past the end — caps at len; reads
        // immediately return 0 (EOF), not random sector data.
        let where_ = h.seek(SeekFrom::End(100)).unwrap();
        assert_eq!(where_, body.len() as u64);
        let mut chunk = [0u8; 32];
        let n = h.read(&mut chunk).unwrap();
        assert_eq!(n, 0);
    }

    /// Path resolution goes through the parsed-directory cache: stat-ing
    /// every file of a 200-entry Rock Ridge directory reads the root and
    /// that directory once, not both again per file (with their
    /// continuation areas).
    #[test]
    fn getattr_walk_reads_each_directory_once() {
        use crate::block::test_util::Counting;
        use crate::fs::Filesystem;
        use std::path::Path;

        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let mut iso = Iso9660::format(&mut dev, &FormatOpts::default()).unwrap();
        let meta = crate::fs::FileMeta::default();
        iso.create_dir(&mut dev, Path::new("/d"), meta).unwrap();
        let n = 200;
        for i in 0..n {
            let body = format!("body of file {i}\n").into_bytes();
            iso.create_file(
                &mut dev,
                Path::new(&format!("/d/a-rather-long-file-name-{i:03}.txt")),
                crate::fs::FileSource::Reader {
                    len: body.len() as u64,
                    reader: Box::new(std::io::Cursor::new(body)),
                },
                meta,
            )
            .unwrap();
        }
        iso.create_symlink(
            &mut dev,
            Path::new("/d/link"),
            Path::new("a-rather-long-file-name-007.txt"),
            meta,
        )
        .unwrap();
        iso.flush(&mut dev).unwrap();

        let mut dev = Counting::new(dev);
        let mut iso = Iso9660::open(&mut dev).unwrap();
        assert!(iso.rock_ridge);
        dev.reset();
        for i in 0..n {
            let p = format!("/d/a-rather-long-file-name-{i:03}.txt");
            let a = iso.getattr(&mut dev, Path::new(&p)).unwrap();
            assert_eq!(a.kind, crate::fs::EntryKind::Regular, "{p}");
            assert_eq!(a.size, format!("body of file {i}\n").len() as u64);
        }
        assert_eq!(
            iso.read_symlink(&mut dev, Path::new("/d/link")).unwrap(),
            Path::new("a-rather-long-file-name-007.txt")
        );
        let a = iso.getattr(&mut dev, Path::new("/d/link")).unwrap();
        assert_eq!(a.kind, crate::fs::EntryKind::Symlink);
        assert_eq!(iso.list(&mut dev, Path::new("/d")).unwrap().len(), n + 1);
        // The root and `/d` extents, plus any continuation sectors they
        // point at — a few reads in all (well over 400 before).
        assert!(dev.reads <= 12, "{} reads", dev.reads);

        let mut r = iso
            .read_file(&mut dev, Path::new("/d/a-rather-long-file-name-123.txt"))
            .unwrap();
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"body of file 123\n");
    }
}
