//! HFS+ — Apple's legacy macOS filesystem (pre-2017).
//!
//! ## Status
//!
//! Read and write support.
//!
//! Read side: open, list directories, stream regular file contents,
//! read symbolic-link targets, and resolve hard links to their
//! underlying indirect-node iNodes. Files whose data fork spills
//! beyond eight inline extents are read through the extents-overflow
//! B-tree.
//!
//! Write side: format a fresh volume, create directories, regular
//! files, symbolic links, and hard links; remove empty directories
//! and files (with their forks). The writer keeps user data forks
//! streaming-only (64 KiB scratch) and spills fragmented files into
//! the extents-overflow B-tree when their run list outgrows the eight
//! inline extents in a catalog record. An optional journal stub
//! (clean, no transactions to replay) can be requested via
//! [`writer::FormatOpts::journaled`].
//!
//! Authoring metadata: 32-byte Finder info on any entry including the root
//! ([`HfsPlus::set_finder_info`]), streaming resource forks
//! ([`HfsPlus::write_resource_fork`]), extended attributes in the
//! attributes B-tree, inline or extent-based ([`HfsPlus::set_xattr`]),
//! stable CNIDs and creation dates readable before the final flush
//! ([`HfsPlus::entry_info`], [`HfsPlus::set_create_date`]), the volume
//! header's Finder info ([`HfsPlus::set_volume_finder_info`]: blessed and
//! open folders, volume UUID). Names are stored in exactly the decomposed
//! form the macOS kernel produces ([`unicode`]) and collide under the
//! catalog comparator — case-insensitive on HFS+, binary on HFSX
//! ([`writer::FormatOpts::case_sensitive`]). [`size_plan`] budgets all of
//! it.
//!
//! Implementation is based on Apple Technical Note TN1150, the
//! canonical public reference for HFS+ on-disk structures.
//!
//! ## Scope and deferred features
//!
//! * No journal replay on read — the on-disk catalog is read as-is.
//! * HFSX case-sensitive comparison is honoured at the catalog-key
//!   level, on read and write; HFS+ case folding uses Apple's tables.
//! * Extended-attribute B-tree (`attributesFile`) is read (xattrs,
//!   HFSCompression's `com.apple.decmpfs`) and rewritten on flush;
//!   the writer creates it on demand or at format time
//!   ([`writer::FormatOpts::attributes_nodes`]).
//! * HFSCompression (`UF_COMPRESSED` + `com.apple.decmpfs`) is decoded
//!   for compression types 1 and 9 (uncompressed inline), 3 and 4 (zlib,
//!   inline and in the resource fork; `gzip` feature), 7 and 8 (LZVN,
//!   what current macOS writes) and 11 and 12 (LZFSE; `lzfse` feature).
//!   Other types return [`crate::Error::Unsupported`].
//! * HFS+ name decomposition is a port of the macOS kernel's, on its own
//!   Unicode 3.2 tables (see [`unicode`]).
//!
//! ## Module layout
//!
//! * [`volume_header`] — the 512-byte `HFSPlusVolumeHeader` at offset 1024.
//! * [`btree`] — node descriptors, header records, record-offset tables.
//! * [`catalog`] — catalog keys, leaf records, lookup.
//! * [`extents`] — extents-overflow B-tree walker for spilled extents.
//! * [`attributes`] — extended-attribute B-tree walker.
//! * [`decmpfs`] — HFSCompression header / block decoder.
//! * [`verify`] — read-only, bounded consistency check (`fsck_hfs -n`).
//! * [`resize`] — typed grow / shrink plans and their application.

pub mod attributes;
pub mod btree;
pub(crate) mod case_fold;
pub mod catalog;
pub mod decmpfs;
pub mod extents;
pub mod finder;
pub mod handle;
pub(crate) mod journal;
mod meta;
pub mod resize;
pub mod size_plan;
pub mod unicode;
mod unicode_tables;
pub mod verify;
pub mod volume_header;
pub mod writer;

pub use finder::{FinderInfo, VolumeFinderInfo};
pub use meta::{EntryInfo, hfs_date_from_unix, unix_from_hfs_date};
pub use writer::FormatOpts;

use std::io::Read;

use crate::Result;
use crate::block::BlockDevice;

use attributes::Attributes;
use btree::ForkReader;
use catalog::{Catalog, CatalogFile, CatalogKey, CatalogRecord, ROOT_FOLDER_ID, UniStr, mode};
use extents::ExtentsOverflow;
use volume_header::{ForkData, VolumeHeader, read_volume_header};

/// Maximum bytes we'll ever read from a symlink's data fork; symlinks
/// are tiny path strings and a sane filesystem stays well under this.
const SYMLINK_MAX_BYTES: u64 = 4096;

/// Seconds between the HFS+ epoch (1904-01-01) and the Unix epoch
/// (1970-01-01). HFS+ stores catalog dates as seconds since 1904.
const HFS_EPOCH_OFFSET: u32 = 2_082_844_800;

/// Convert Unix epoch seconds to an HFS+ catalog date. `0` (no timestamp)
/// maps to `0`; values past the u32 range saturate.
fn unix_to_hfs_time(unix: u32) -> u32 {
    if unix == 0 {
        0
    } else {
        unix.saturating_add(HFS_EPOCH_OFFSET)
    }
}

/// Read-side node caches for the volume's three B-trees. Each is
/// cleared whenever [`HfsPlus::flush`] rewrites the trees on disk.
#[derive(Default)]
struct TreeCaches {
    catalog: btree::NodeCache,
    overflow: btree::NodeCache,
    attributes: btree::NodeCache,
}

impl TreeCaches {
    fn clear(&mut self) {
        self.catalog.clear();
        self.overflow.clear();
        self.attributes.clear();
    }
}

/// An opened HFS+ volume.
pub struct HfsPlus {
    volume_header: VolumeHeader,
    catalog: Catalog,
    /// Node caches for catalog / extents-overflow / attributes lookups.
    /// Behind a `RefCell` because the read API takes `&self`.
    caches: std::cell::RefCell<TreeCaches>,
    /// Extents-overflow B-tree, opened lazily-but-once at mount time.
    /// Absent only if the volume header has no extents-overflow file,
    /// which is unusual but technically permitted.
    overflow: Option<ExtentsOverflow>,
    /// Attributes B-tree (extended attributes), opened lazily-but-once
    /// at mount time. Absent on volumes that have never had an xattr
    /// set — including every volume produced by this writer.
    attributes: Option<Attributes>,
    /// CNID of the HFS+ private data directory (where `iNode<N>`
    /// indirect-node files live), if it exists on this volume.
    /// Resolved lazily on first hard-link encounter.
    private_dir_cnid: std::cell::Cell<Option<u32>>,
    /// `true` once we've attempted to resolve `private_dir_cnid`. We
    /// cache the absent result too so we don't re-scan every time.
    private_dir_resolved: std::cell::Cell<bool>,
    /// Cached volume name, taken from the root folder's thread record.
    volume_name: String,
    /// In-memory writer state (the whole catalog, extents-overflow and
    /// attribute records plus the allocation bitmap). [`Self::format`]
    /// and [`Self::open`] fill it up front; [`Self::open_lazy`] leaves it
    /// empty until the first call that needs it and has a device to
    /// load it from (see [`Self::load_writer_state`]). The device-taking
    /// readers of resource forks and xattrs consult it when it is there
    /// (so they see unflushed changes) and read the on-disk trees when it
    /// is not.
    writer: std::cell::OnceCell<writer::Writer>,
}

impl HfsPlus {
    /// Open an existing HFS+ volume on `dev`. The returned handle is
    /// writable: subsequent `create_*` / `remove` calls mutate the live
    /// image, and [`flush`](Self::flush) persists the rewritten catalog,
    /// extents-overflow tree, allocation bitmap, and volume header.
    ///
    /// On a journaled volume any unreplayed transaction is drained
    /// *before* we read the catalog, extents-overflow, or bitmap: the
    /// pending journal may carry the only authoritative copy of those
    /// blocks following a crash mid-`flush`. Replay is idempotent, so
    /// volumes that crashed mid-replay land in the same state.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        let mut hfs = Self::open_lazy(dev)?;
        // Reconstruct the in-memory writer state by walking the catalog
        // leaves and the extents-overflow leaves and loading the on-disk
        // bitmap. After this, create_* / remove / flush all work on the
        // live image exactly as they do post-format.
        hfs.load_writer_state(dev)?;
        Ok(hfs)
    }

    /// Open an existing HFS+ volume like [`open`](Self::open), but defer
    /// loading the in-memory writer state — which reads every catalog,
    /// extents-overflow and attributes leaf plus the whole allocation
    /// bitmap — until something needs it. Path lookups, listings, file
    /// reads and [`getattr`](crate::fs::Filesystem::getattr) never do, so
    /// a read-only user pays only for the B-tree nodes it touches.
    ///
    /// The handle is still writable: every mutating call that takes a
    /// device (`create_*`, `remove`, `set_attrs`, `set_xattr`,
    /// `open_file_rw`, …) loads the state first, so it behaves exactly as
    /// on a handle from [`open`](Self::open). The device-taking readers of
    /// xattrs and resource forks ([`get_xattr`](Self::get_xattr),
    /// [`open_resource_fork_reader`](Self::open_resource_fork_reader),
    /// [`list_xattrs`](crate::fs::Filesystem::list_xattrs), …) don't need
    /// it: they read the catalog record and the attributes B-tree
    /// directly, a few nodes per call. The accessors that take no
    /// device and read or edit that state ([`entry_info`](Self::entry_info),
    /// [`finder_info`](Self::finder_info), [`list_xattr_names`](Self::list_xattr_names),
    /// [`create_file_placed`](Self::create_file_placed), …) return an
    /// error until it is loaded: call
    /// [`load_writer_state`](Self::load_writer_state) first.
    /// [`free_bytes`](Self::free_bytes) reports the volume header's free
    /// count until then.
    ///
    /// A pending journal transaction is replayed here, as in `open`.
    pub fn open_lazy(dev: &mut dyn BlockDevice) -> Result<Self> {
        // Read the volume header first so we know whether replay is
        // applicable (journaled vs. not) and where the journal lives.
        let vh = read_volume_header(dev)?;
        journal::replay(dev, &vh)?;
        // Re-read the volume header in case replay restored it.
        let vh = read_volume_header(dev)?;
        let hfsx = vh.is_hfsx();

        // The extents-overflow tree first: a fragmented catalog or
        // attributes file keeps its ninth and later extents there.
        let overflow = open_overflow(dev, &vh)?;

        let cat_fork = open_special_fork(
            dev,
            &vh,
            &vh.catalog_file,
            CATALOG_FILE_ID,
            overflow.as_ref(),
            "catalog",
        )?;
        let catalog = Catalog::open(dev, cat_fork, hfsx)?;

        // Open the attributes B-tree if the volume carries one. This
        // is the table HFSCompression reads `com.apple.decmpfs` from;
        // images produced by our writer have an empty attributes fork
        // and so skip this path entirely.
        let attributes = open_attributes(dev, &vh, overflow.as_ref(), hfsx)?;

        // The root folder's thread record is keyed by (ROOT_FOLDER_ID, "");
        // its name field is the volume name.
        let volume_name = lookup_thread_name(dev, &catalog, ROOT_FOLDER_ID)?
            .unwrap_or_else(|| "Untitled".to_string());

        Ok(Self {
            volume_header: vh,
            catalog,
            caches: Default::default(),
            overflow,
            attributes,
            private_dir_cnid: std::cell::Cell::new(None),
            private_dir_resolved: std::cell::Cell::new(false),
            volume_name,
            writer: std::cell::OnceCell::new(),
        })
    }

    /// Format `dev` as a fresh HFS+ volume and return a handle that
    /// accepts subsequent `create_*` calls. Call [`flush`](Self::flush)
    /// when done to persist the catalog, bitmap, and volume header.
    pub fn format(dev: &mut dyn BlockDevice, opts: &writer::FormatOpts) -> Result<Self> {
        let (vh, w) = writer::format(dev, opts)?;
        let hfsx = vh.is_hfsx();
        let mut w = w;
        let mut vh_mut = vh.clone();
        writer::flush(&mut w, &mut vh_mut, dev)?;
        w.flushed = false;

        let cat_fork = ForkReader::from_inline(&vh_mut.catalog_file, vh_mut.block_size, "catalog")?;
        let catalog = Catalog::open(dev, cat_fork, hfsx)?;
        let overflow = open_overflow(dev, &vh_mut)?;
        let attributes = open_attributes(dev, &vh_mut, overflow.as_ref(), hfsx)?;
        let volume_name = w.volume_name.clone();
        Ok(Self {
            volume_header: vh_mut,
            catalog,
            caches: Default::default(),
            overflow,
            attributes,
            private_dir_cnid: std::cell::Cell::new(None),
            private_dir_resolved: std::cell::Cell::new(false),
            volume_name,
            writer: std::cell::OnceCell::from(w),
        })
    }

    /// Load the in-memory writer state from `dev` if this handle came
    /// from [`open_lazy`](Self::open_lazy) and nothing has loaded it yet;
    /// a no-op otherwise. Needed only before the device-less accessors
    /// (`entry_info`, `finder_info`, `create_file_placed`, …) on a lazily
    /// opened handle.
    pub fn load_writer_state(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        self.writer_loaded(dev).map(|_| ())
    }

    /// The writer state, loading it from `dev` first if needed.
    fn writer_loaded(&self, dev: &mut dyn BlockDevice) -> Result<&writer::Writer> {
        if let Some(w) = self.writer.get() {
            return Ok(w);
        }
        // Nothing has mutated the volume yet (every mutation loads the
        // state first), so the on-disk image is the authoritative state.
        let w = writer::open_writable(dev, &self.volume_header, self.volume_name.clone())?;
        Ok(self.writer.get_or_init(|| w))
    }

    /// The writer state, for callers without a device: errors on a lazily
    /// opened handle whose state has not been loaded yet.
    fn writer_ref(&self) -> Result<&writer::Writer> {
        self.writer.get().ok_or_else(writer_not_loaded)
    }

    /// Mutable writer state; see [`Self::writer_ref`].
    fn writer_mut(&mut self) -> Result<&mut writer::Writer> {
        self.writer.get_mut().ok_or_else(writer_not_loaded)
    }

    /// Create a directory at the given absolute path.
    #[allow(clippy::too_many_arguments)]
    pub fn create_dir(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        mode: u16,
        uid: u32,
        gid: u32,
        mtime: u32,
    ) -> Result<u32> {
        self.load_writer_state(dev)?;
        let (parent_id, name) = self.resolve_create_target(path)?;
        let w = self.writer_mut()?;
        let cnid = w.next_cnid;
        w.next_cnid = w
            .next_cnid
            .checked_add(1)
            .ok_or_else(|| crate::Error::Unsupported("hfs+: CNID space exhausted".into()))?;
        writer::insert_folder(
            w,
            parent_id,
            &name,
            cnid,
            mode,
            uid,
            gid,
            unix_to_hfs_time(mtime),
        )?;
        Ok(cnid)
    }

    /// Create a regular file at the given absolute path, streaming
    /// `len` bytes from `src` into freshly allocated allocation blocks.
    #[allow(clippy::too_many_arguments)]
    pub fn create_file<R: std::io::Read + ?Sized>(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        src: &mut R,
        len: u64,
        mode: u16,
        uid: u32,
        gid: u32,
        mtime: u32,
    ) -> Result<u32> {
        self.load_writer_state(dev)?;
        let (parent_id, name) = self.resolve_create_target(path)?;
        let w = self.writer_mut()?;
        let cnid = w.next_cnid;
        w.next_cnid = w
            .next_cnid
            .checked_add(1)
            .ok_or_else(|| crate::Error::Unsupported("hfs+: CNID space exhausted".into()))?;
        let fork = writer::stream_data_to_blocks(w, dev, src, len, cnid)?;
        writer::insert_file(
            w,
            parent_id,
            &name,
            cnid,
            mode | catalog::mode::S_IFREG,
            uid,
            gid,
            unix_to_hfs_time(mtime),
            *b"\0\0\0\0",
            *b"\0\0\0\0",
            &fork,
            0,
        )?;
        Ok(cnid)
    }

    /// Create a regular file at `path` whose data fork is `len` bytes
    /// the caller has already written (or will write) at allocation
    /// blocks `start_block .. start_block + block_count` of this volume.
    /// No data is read or written: the blocks are marked used and the
    /// catalog record points at them.
    ///
    /// This is the placement hook a planner uses when the same bytes are
    /// shared with another filesystem view over the same image (an
    /// ISO 9660 / HFS+ hybrid, see `fs::hybrid`). `block_count` must be
    /// exactly `ceil(len / block_size)`, and the range must lie inside
    /// the volume and not overlap anything already allocated — the
    /// special files (whose extent ends at
    /// [`writer::format_reserved_head_blocks`]), the alternate volume
    /// header, or another file. Violations are errors, never a silent
    /// overlap.
    #[allow(clippy::too_many_arguments)]
    pub fn create_file_placed(
        &mut self,
        path: &str,
        start_block: u32,
        block_count: u32,
        len: u64,
        mode: u16,
        uid: u32,
        gid: u32,
        mtime: u32,
    ) -> Result<u32> {
        let (parent_id, name) = self.resolve_create_target(path)?;
        let w = self.writer_mut()?;
        let bs = u64::from(w.block_size);
        if len.div_ceil(bs) != u64::from(block_count) {
            return Err(crate::Error::InvalidArgument(format!(
                "hfs+: {path:?}: {len} bytes need {} blocks of {bs}, not {block_count}",
                len.div_ceil(bs)
            )));
        }
        if block_count > 0 && start_block == 0 {
            return Err(crate::Error::InvalidArgument(format!(
                "hfs+: {path:?}: block 0 holds the volume header"
            )));
        }
        let cnid = w.next_cnid;
        let next = w
            .next_cnid
            .checked_add(1)
            .ok_or_else(|| crate::Error::Unsupported("hfs+: CNID space exhausted".into()))?;
        w.claim_range(start_block, block_count)?;
        let mut extents =
            [volume_header::ExtentDescriptor::default(); volume_header::FORK_EXTENT_COUNT];
        if block_count > 0 {
            extents[0] = volume_header::ExtentDescriptor {
                start_block,
                block_count,
            };
        }
        let fork = ForkData {
            logical_size: len,
            clump_size: w.block_size,
            total_blocks: block_count,
            extents,
        };
        if let Err(e) = writer::insert_file(
            w,
            parent_id,
            &name,
            cnid,
            mode | catalog::mode::S_IFREG,
            uid,
            gid,
            unix_to_hfs_time(mtime),
            *b"\0\0\0\0",
            *b"\0\0\0\0",
            &fork,
            0,
        ) {
            w.free(start_block, block_count);
            return Err(e);
        }
        w.next_cnid = next;
        Ok(cnid)
    }

    /// Create a symlink at `path` whose target is the UTF-8 byte string
    /// `target`. Finder type `slnk` / creator `rhap`, mode S_IFLNK.
    #[allow(clippy::too_many_arguments)]
    pub fn create_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        target: &str,
        mode: u16,
        uid: u32,
        gid: u32,
        mtime: u32,
    ) -> Result<u32> {
        self.load_writer_state(dev)?;
        let (parent_id, name) = self.resolve_create_target(path)?;
        let w = self.writer_mut()?;
        let cnid = w.next_cnid;
        w.next_cnid = w
            .next_cnid
            .checked_add(1)
            .ok_or_else(|| crate::Error::Unsupported("hfs+: CNID space exhausted".into()))?;
        let fork = writer::write_inline_data(w, dev, target.as_bytes())?;
        writer::insert_file(
            w,
            parent_id,
            &name,
            cnid,
            mode | catalog::mode::S_IFLNK,
            uid,
            gid,
            unix_to_hfs_time(mtime),
            *b"slnk",
            *b"rhap",
            &fork,
            0,
        )?;
        Ok(cnid)
    }

    /// Create a device, FIFO, or socket node. HFS+ encodes the kind
    /// through the `BSDInfo.fileMode` `S_IF*` bits, and packs the rdev
    /// for char/block devices into `BSDInfo.special` using the same
    /// Linux "new"-style encoding fstool uses elsewhere
    /// ([`crate::fs::devnum::encode_devnum`]) so a tar round-trip
    /// through HFS+ preserves `(major, minor)`. FIFOs and sockets
    /// store `special = 0`.
    ///
    /// The data fork is empty (special files have no content). Catalog
    /// `fileType` / `creator` are zero, mirroring how Apple writes
    /// these on a real volume.
    #[allow(clippy::too_many_arguments)]
    pub fn create_device(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        kind: crate::fs::DeviceKind,
        major: u32,
        minor: u32,
        mode: u16,
        uid: u32,
        gid: u32,
        mtime: u32,
    ) -> Result<u32> {
        self.load_writer_state(dev)?;
        let (parent_id, name) = self.resolve_create_target(path)?;
        let w = self.writer_mut()?;
        let cnid = w.next_cnid;
        w.next_cnid = w
            .next_cnid
            .checked_add(1)
            .ok_or_else(|| crate::Error::Unsupported("hfs+: CNID space exhausted".into()))?;
        let (kind_bits, special) = match kind {
            crate::fs::DeviceKind::Char => (
                catalog::mode::S_IFCHR,
                crate::fs::devnum::encode_devnum(major, minor),
            ),
            crate::fs::DeviceKind::Block => (
                catalog::mode::S_IFBLK,
                crate::fs::devnum::encode_devnum(major, minor),
            ),
            crate::fs::DeviceKind::Fifo => (catalog::mode::S_IFIFO, 0),
            crate::fs::DeviceKind::Socket => (catalog::mode::S_IFSOCK, 0),
        };
        writer::insert_file(
            w,
            parent_id,
            &name,
            cnid,
            mode | kind_bits,
            uid,
            gid,
            unix_to_hfs_time(mtime),
            *b"\0\0\0\0",
            *b"\0\0\0\0",
            &ForkData::default(),
            special,
        )?;
        Ok(cnid)
    }

    /// Create a hard link at `dst_path` pointing at the same on-disk
    /// content as `src_path`. After the call:
    ///
    /// * the data fork that previously lived under `src_path` is owned
    ///   by an `iNode<N>` file inside the HFS+ private-data directory;
    /// * both `src_path` and `dst_path` are `hlnk`/`hfs+` indirect-node
    ///   catalog entries with `BSDInfo.special == N`;
    /// * the read path (`open_file_reader`, `list_path`, …) follows the
    ///   hlnk pointer transparently and exposes the original bytes
    ///   under both names.
    ///
    /// Returns the link-inode number `N`. Errors if `src_path` is a
    /// directory, a symlink, or an already-existing hard link.
    pub fn create_hardlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        src_path: &str,
        dst_path: &str,
    ) -> Result<u32> {
        self.load_writer_state(dev)?;
        let (src_parent, src_name) = self.resolve_create_target(src_path)?;
        let (dst_parent, dst_name) = self.resolve_create_target(dst_path)?;
        let w = self.writer_mut()?;
        writer::promote_to_hardlink(w, src_parent, &src_name, dst_parent, &dst_name)
    }

    /// Remove a file, symlink, or empty directory at `path`.
    pub fn remove(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<()> {
        self.load_writer_state(dev)?;
        let (parent_id, name) = self.resolve_create_target(path)?;
        let w = self.writer_mut()?;
        writer::remove_entry(w, parent_id, &name)
    }

    /// Update permission / ownership / mtime metadata on the entry at
    /// `path`, in place in the in-memory writer model. Fields left
    /// `None` in `attrs` are preserved. The new mode keeps the on-disk
    /// `S_IFMT` type bits and replaces only the `0o7777` permission
    /// bits. `mtime` is written to `contentModDate` (and the mod /
    /// access dates) via the usual Unix→HFS+ conversion. The change is
    /// staged in `writer.catalog`; [`Self::flush`] serialises it.
    ///
    /// `atime` and `ctime` have no independent on-disk home in our
    /// record layout (HFS+ keeps a single `accessDate` derived from the
    /// mod date) so they are accepted but not separately stored.
    pub fn set_attrs(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        attrs: crate::fs::SetAttrs,
    ) -> Result<()> {
        // Nothing to do — avoid resolving the path for an empty request.
        if attrs.mode.is_none()
            && attrs.uid.is_none()
            && attrs.gid.is_none()
            && attrs.mtime.is_none()
        {
            return Ok(());
        }
        self.load_writer_state(dev)?;
        let (parent_id, name) = self.resolve_create_target(path)?;
        let w = self.writer_mut()?;
        let key = writer::OwnedKey {
            parent_id,
            name: name.clone(),
        };
        let body = w.catalog.get_mut(&key).ok_or_else(|| {
            crate::Error::InvalidArgument(format!(
                "hfs+: no such entry {:?} under CNID {parent_id}",
                name.to_string_lossy()
            ))
        })?;
        // Both FILE and FOLDER record bodies place the dates at offset
        // 12 (createDate, contentModDate, …) and the 16-byte
        // HFSPlusBSDInfo at offset 32: ownerID 32..36, groupID 36..40,
        // adminFlags 40, ownerFlags 41, fileMode 42..44, special 44..48.
        // A thread record has neither, so reject it.
        const BSD_OFF: usize = 32;
        const MODE_OFF: usize = BSD_OFF + 10; // 42..44
        const UID_OFF: usize = BSD_OFF; // 32..36
        const GID_OFF: usize = BSD_OFF + 4; // 36..40
        const MTIME_OFF: usize = 16; // contentModDate 16..20
        if body.len() < BSD_OFF + 16 {
            return Err(crate::Error::InvalidImage(
                "hfs+: catalog record too short for BSDInfo (thread record?)".into(),
            ));
        }
        let rec_type = i16::from_be_bytes([body[0], body[1]]);
        if rec_type != catalog::REC_FILE && rec_type != catalog::REC_FOLDER {
            return Err(crate::Error::InvalidArgument(
                "hfs+: set_attrs target is not a file or folder record".into(),
            ));
        }
        if let Some(mode) = attrs.mode {
            let old = u16::from_be_bytes([body[MODE_OFF], body[MODE_OFF + 1]]);
            let new = (old & catalog::mode::S_IFMT) | (mode & 0o7777);
            body[MODE_OFF..MODE_OFF + 2].copy_from_slice(&new.to_be_bytes());
        }
        if let Some(uid) = attrs.uid {
            body[UID_OFF..UID_OFF + 4].copy_from_slice(&uid.to_be_bytes());
        }
        if let Some(gid) = attrs.gid {
            body[GID_OFF..GID_OFF + 4].copy_from_slice(&gid.to_be_bytes());
        }
        if let Some(mtime) = attrs.mtime {
            let hfs = unix_to_hfs_time(mtime);
            // Update contentModDate, attributeModDate, and accessDate —
            // the three dates `push_catalog_dates` keeps in lock-step —
            // leaving createDate (12..16) and backupDate (28..32) alone.
            body[MTIME_OFF..MTIME_OFF + 4].copy_from_slice(&hfs.to_be_bytes()); // contentModDate
            body[20..24].copy_from_slice(&hfs.to_be_bytes()); // attributeModDate
            body[24..28].copy_from_slice(&hfs.to_be_bytes()); // accessDate
        }
        Ok(())
    }

    #[doc(hidden)]
    #[cfg(test)]
    pub fn test_writer(&self) -> Option<&writer::Writer> {
        self.writer.get()
    }

    /// Persist in-memory writer state (bitmap, catalog tree, volume
    /// header) to disk. Idempotent; no-op on read-only handles.
    pub fn flush(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        // A lazily opened handle that never loaded its writer state has
        // made no changes: there is nothing to persist.
        let Some(w) = self.writer.get_mut() else {
            return Ok(());
        };
        // The B-trees are about to be rewritten in place: cached nodes
        // from the old trees must not outlive this call (even a failed one).
        self.caches.get_mut().clear();
        writer::flush(w, &mut self.volume_header, dev)?;
        w.flushed = false;
        // The catalog was rewritten; so was the extents-overflow tree (its
        // root and leaf range move as records come and go), and the flush
        // may have created or grown the attributes B-tree. Drop every
        // stale header, or a later lookup descends from a node that is no
        // longer the root.
        self.reopen_trees(dev)
    }

    /// Re-read the catalog, extents-overflow and attributes B-tree headers
    /// from the forks in `self.volume_header`.
    fn reopen_trees(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        let vh = &self.volume_header;
        let hfsx = vh.is_hfsx();
        self.overflow = open_overflow(dev, vh)?;
        let cat_fork = open_special_fork(
            dev,
            vh,
            &vh.catalog_file,
            CATALOG_FILE_ID,
            self.overflow.as_ref(),
            "catalog",
        )?;
        self.catalog = Catalog::open(dev, cat_fork, hfsx)?;
        self.attributes = open_attributes(dev, vh, self.overflow.as_ref(), hfsx)?;
        Ok(())
    }

    /// Bring the handle back in line with the device after a journal
    /// replay rewrote blocks under it (see `open_file_rw`). Cached nodes
    /// go, and the B-tree headers are read again: a replayed transaction
    /// can move a tree's root or grow it. A handle without writer state
    /// has nothing newer than the disk, so it also re-reads the volume
    /// header (the replay may have restored it: free and next-CNID
    /// counts, fork extents) and everything derived from the catalog.
    /// A handle with writer state keeps its in-memory header, which the
    /// next flush writes out.
    pub(crate) fn reload_after_replay(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        self.caches.get_mut().clear();
        if self.writer.get().is_none() {
            self.volume_header = read_volume_header(dev)?;
            self.reopen_trees(dev)?;
            self.private_dir_cnid.set(None);
            self.private_dir_resolved.set(false);
            self.volume_name = lookup_thread_name(dev, &self.catalog, ROOT_FOLDER_ID)?
                .unwrap_or_else(|| "Untitled".to_string());
            return Ok(());
        }
        self.reopen_trees(dev)
    }

    /// Split `path` into its parent CNID and final name component,
    /// resolving all intermediates against the in-memory catalog.
    fn resolve_create_target(&self, path: &str) -> Result<(u32, UniStr)> {
        let parts = split_path(path);
        if parts.is_empty() {
            return Err(crate::Error::InvalidArgument(
                "hfs+: cannot create at the root path".into(),
            ));
        }
        let (last, prefix) = parts.split_last().unwrap();
        let mut cnid = ROOT_FOLDER_ID;
        let w = self.writer_ref()?;
        for part in prefix {
            let name = w.resolve_component(cnid, part)?;
            let (_, child_cnid, rec_type) = w.lookup(cnid, &name).ok_or_else(|| {
                crate::Error::InvalidArgument(format!(
                    "hfs+: parent component {part:?} does not exist"
                ))
            })?;
            if rec_type != catalog::REC_FOLDER {
                return Err(crate::Error::InvalidArgument(format!(
                    "hfs+: component {part:?} is not a directory"
                )));
            }
            cnid = child_cnid;
        }
        Ok((cnid, w.resolve_component(cnid, last)?))
    }

    /// Total byte capacity advertised by the volume header.
    pub fn total_bytes(&self) -> u64 {
        u64::from(self.volume_header.total_blocks) * u64::from(self.volume_header.block_size)
    }

    /// Bytes still free for new data, resource forks and extent-based
    /// xattrs, as of the in-memory state (so it reflects unflushed
    /// creates). A caller holding back a budget for generated files can
    /// check it before writing them. Metadata trees that still have to
    /// grow at flush time (an attributes B-tree created lazily, a catalog
    /// past its reserved nodes) also draw from this pool.
    pub fn free_bytes(&self) -> u64 {
        let free = match self.writer.get() {
            Some(w) => w.free_blocks,
            None => self.volume_header.free_blocks,
        };
        u64::from(free) * u64::from(self.volume_header.block_size)
    }

    /// Allocation block size in bytes.
    pub fn block_size(&self) -> u32 {
        self.volume_header.block_size
    }

    /// Cached volume name (from the root thread record).
    pub fn volume_name(&self) -> &str {
        &self.volume_name
    }

    /// List the entries of a directory by absolute path. Returns one
    /// [`crate::fs::DirEntry`] per child, with `inode` set to the
    /// HFS+ CNID (catalog node id) — which is the closest analogue
    /// to a Unix inode number on this filesystem. Hard-link source
    /// entries are reported with the underlying iNode's `kind`
    /// (typically `Regular`) so callers see a uniform view.
    pub fn list_path(
        &self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<Vec<crate::fs::DirEntry>> {
        let cnid = self.resolve_dir(dev, path)?;
        self.list_cnid(dev, cnid)
    }

    /// Open a regular file by absolute path for streaming reads.
    /// Transparently follows hard links (`hlnk`/`hfs+` indirect node
    /// entries) to the actual iNode in the HFS+ private-data directory.
    /// Returns `Unsupported` for symlinks — use
    /// [`read_symlink_target_path`](Self::read_symlink_target_path)
    /// for those.
    pub fn open_file_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<HfsPlusFileReader<'a>> {
        let file = self.resolve_regular_file(dev, path)?;
        // HFSCompression: when UF_COMPRESSED is set, the data fork is
        // empty and the logical content lives in the
        // `com.apple.decmpfs` extended attribute (with optional
        // overflow into the resource fork).
        if file.bsd.owner_flags & decmpfs::UF_COMPRESSED != 0 {
            return self.open_decmpfs_reader(dev, &file, path);
        }
        let fork = self.open_data_fork(dev, &file)?;
        Ok(HfsPlusFileReader::streaming(
            dev,
            fork,
            file.data_fork.logical_size,
        ))
    }

    /// Resolve `path` to the [`CatalogFile`] of the regular file it names,
    /// following `hlnk`/`hfs+` hard-link indirection. Errors on
    /// directories, symlinks, thread records and non-regular special
    /// nodes. Shared by [`Self::open_file_reader`] (forward reads) and
    /// [`crate::fs::Filesystem::open_file_ro`] (random access).
    fn resolve_regular_file(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<CatalogFile> {
        let rec = self.lookup_path(dev, path)?;
        let file = match rec {
            CatalogRecord::File(f) => f,
            CatalogRecord::Folder(_) => {
                return Err(crate::Error::InvalidArgument(format!(
                    "hfs+: {path:?} is a directory, not a file"
                )));
            }
            CatalogRecord::Thread(_) => {
                return Err(crate::Error::InvalidImage(format!(
                    "hfs+: path {path:?} resolved to a thread record"
                )));
            }
        };
        let file = self.resolve_hard_link(dev, file)?;
        let mode_bits = file.bsd.file_mode & mode::S_IFMT;
        if file.is_symlink() || mode_bits == mode::S_IFLNK {
            return Err(crate::Error::InvalidArgument(format!(
                "hfs+: {path:?} is a symlink; use read_symlink_target_path"
            )));
        }
        if mode_bits != 0 && mode_bits != mode::S_IFREG {
            return Err(crate::Error::Unsupported(format!(
                "hfs+: {path:?} is not a regular file (mode {:#06o})",
                file.bsd.file_mode
            )));
        }
        Ok(file)
    }

    /// Open a streaming reader over a file's **resource fork** (fork type
    /// `0xFF`), reusing the same extent machinery as the data fork. Errors if
    /// `path` isn't a regular file or has no resource fork. HFS-compressed
    /// files are rejected: their "resource fork" holds `decmpfs` compression
    /// blocks, not a user resource fork.
    pub fn open_resource_fork_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<HfsPlusFileReader<'a>> {
        let (file_id, fork) = self.rsrc_fork_on(dev, path)?.ok_or_else(|| {
            crate::Error::InvalidArgument(format!("hfs+: {path:?} has no resource fork"))
        })?;
        let reader = self.rsrc_reader(dev, &fork, file_id)?;
        Ok(HfsPlusFileReader::streaming(dev, reader, fork.logical_size))
    }

    /// Resource-fork logical size for `path`, or `None` when the file has no
    /// usable resource fork (absent, not a regular file, or HFS-compressed).
    /// Like the reader above, this sees forks written since the last flush.
    pub fn resource_fork_size(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Option<u64>> {
        Ok(self.rsrc_fork_on(dev, path)?.map(|(_, f)| f.logical_size))
    }

    /// Read a symlink's target by absolute path. Returns the raw
    /// UTF-8 bytes stored in the file's data fork as a `String`
    /// (HFS+ symlinks are conventionally stored as UTF-8 path text
    /// without a NUL terminator).
    pub fn read_symlink_target_path(
        &self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<String> {
        let rec = self.lookup_path(dev, path)?;
        let file = match rec {
            CatalogRecord::File(f) => f,
            _ => {
                return Err(crate::Error::InvalidArgument(format!(
                    "hfs+: {path:?} is not a file (cannot be a symlink)"
                )));
            }
        };
        let file = self.resolve_hard_link(dev, file)?;
        self.read_symlink_target_inner(dev, &file, path)
    }

    /// Read a symlink's target by CNID. Useful when the caller has
    /// already discovered the target file ID via [`Self::list_path`] but
    /// doesn't have a stable path (e.g. multiple parents). Returns
    /// the link target as a UTF-8 string.
    pub fn read_symlink_target(&self, dev: &mut dyn BlockDevice, cnid: u32) -> Result<String> {
        let file = self.lookup_file_by_cnid(dev, cnid)?;
        let file = self.resolve_hard_link(dev, file)?;
        self.read_symlink_target_inner(dev, &file, &format!("CNID {cnid}"))
    }

    /// Total byte length of a regular file (after hard-link resolution),
    /// for callers that want to size a buffer before streaming.
    pub fn file_size(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<u64> {
        let rec = self.lookup_path(dev, path)?;
        let file = match rec {
            CatalogRecord::File(f) => f,
            _ => {
                return Err(crate::Error::InvalidArgument(format!(
                    "hfs+: {path:?} is not a file"
                )));
            }
        };
        let file = self.resolve_hard_link(dev, file)?;
        Ok(file.data_fork.logical_size)
    }

    // -- internal helpers ----------------------------------------------

    /// Walk the path one component at a time, returning the CNID of
    /// the *directory* it names. `"/"` and `""` both name the root.
    fn resolve_dir(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<u32> {
        let parts = split_path(path);
        let mut cnid = ROOT_FOLDER_ID;
        for part in parts {
            let rec = self.lookup_component(dev, cnid, part)?;
            match rec {
                CatalogRecord::Folder(f) => {
                    cnid = f.folder_id;
                }
                CatalogRecord::File(_) => {
                    return Err(crate::Error::InvalidArgument(format!(
                        "hfs+: {part:?} is not a directory (in {path:?})"
                    )));
                }
                CatalogRecord::Thread(_) => {
                    return Err(crate::Error::InvalidImage(format!(
                        "hfs+: lookup of {part:?} returned a thread record"
                    )));
                }
            }
        }
        Ok(cnid)
    }

    /// Walk the path and return the leaf record (file or folder).
    fn lookup_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<CatalogRecord> {
        let parts = split_path(path);
        if parts.is_empty() {
            return Err(crate::Error::InvalidArgument(
                "hfs+: cannot resolve root \"/\" as a leaf entry".into(),
            ));
        }
        let (last, prefix) = parts.split_last().unwrap();
        let mut cnid = ROOT_FOLDER_ID;
        for part in prefix {
            let rec = self.lookup_component(dev, cnid, part)?;
            match rec {
                CatalogRecord::Folder(f) => cnid = f.folder_id,
                _ => {
                    return Err(crate::Error::InvalidArgument(format!(
                        "hfs+: {part:?} is not a directory (in {path:?})"
                    )));
                }
            }
        }
        self.lookup_component(dev, cnid, last)
    }

    /// Exact-key catalog lookup through the catalog node cache.
    fn cat_lookup(
        &self,
        dev: &mut dyn BlockDevice,
        key: &CatalogKey,
    ) -> Result<Option<CatalogRecord>> {
        let mut caches = self.caches.borrow_mut();
        self.catalog
            .lookup_cached(dev, key, Some(&mut caches.catalog))
    }

    /// Exact-key catalog lookup through the node cache, returning the
    /// record's raw body.
    fn cat_lookup_body(
        &self,
        dev: &mut dyn BlockDevice,
        key: &CatalogKey,
    ) -> Result<Option<Vec<u8>>> {
        let mut caches = self.caches.borrow_mut();
        self.catalog
            .lookup_body_cached(dev, key, Some(&mut caches.catalog), |b| Ok(b.to_vec()))
    }

    /// Look up the immediate child named `name` under directory `parent_id`.
    fn lookup_component(
        &self,
        dev: &mut dyn BlockDevice,
        parent_id: u32,
        name: &str,
    ) -> Result<CatalogRecord> {
        self.lookup_component_with(dev, parent_id, name, CatalogRecord::decode)
    }

    /// [`Self::lookup_component`], handing the record's raw body to `f`.
    fn lookup_component_with<R>(
        &self,
        dev: &mut dyn BlockDevice,
        parent_id: u32,
        name: &str,
        f: impl Fn(&[u8]) -> Result<R>,
    ) -> Result<R> {
        let mut lookup = |key: &CatalogKey| {
            let mut caches = self.caches.borrow_mut();
            self.catalog
                .lookup_body_cached(dev, key, Some(&mut caches.catalog), &f)
        };
        // HFS+-normalised form first (what macOS stores and looks up),
        // then the verbatim spelling for names some other writer left
        // un-normalised.
        if let Ok(normalized) = unicode::component_to_unistr(name) {
            let key = CatalogKey {
                parent_id,
                name: normalized,
                encoded_len: 0,
            };
            if let Some(rec) = lookup(&key)? {
                return Ok(rec);
            }
        }
        let key = CatalogKey {
            parent_id,
            name: UniStr::from_path_component(name),
            encoded_len: 0,
        };
        lookup(&key)?.ok_or_else(|| {
            crate::Error::InvalidArgument(format!(
                "hfs+: no such entry {name:?} under CNID {parent_id}"
            ))
        })
    }

    /// Look up a catalog *file* by its CNID. Two-step: first read the
    /// file's thread record (key = (cnid, "")) to recover its
    /// `(parent_id, name)`, then look up the actual record.
    fn lookup_file_by_cnid(&self, dev: &mut dyn BlockDevice, cnid: u32) -> Result<CatalogFile> {
        let thread_key = CatalogKey {
            parent_id: cnid,
            name: UniStr::default(),
            encoded_len: 0,
        };
        let (parent_id, name) = match self.cat_lookup(dev, &thread_key)? {
            Some(CatalogRecord::Thread(t)) => (t.parent_id, t.name),
            Some(_) => {
                return Err(crate::Error::InvalidImage(format!(
                    "hfs+: CNID {cnid} thread key did not return a thread record"
                )));
            }
            None => {
                return Err(crate::Error::InvalidArgument(format!(
                    "hfs+: no thread record for CNID {cnid}"
                )));
            }
        };
        let child_key = CatalogKey {
            parent_id,
            name,
            encoded_len: 0,
        };
        match self.cat_lookup(dev, &child_key)? {
            Some(CatalogRecord::File(f)) => Ok(f),
            Some(CatalogRecord::Folder(_)) => Err(crate::Error::InvalidArgument(format!(
                "hfs+: CNID {cnid} names a folder, not a file"
            ))),
            Some(CatalogRecord::Thread(_)) => Err(crate::Error::InvalidImage(format!(
                "hfs+: CNID {cnid} reverse-lookup returned a thread record"
            ))),
            None => Err(crate::Error::InvalidArgument(format!(
                "hfs+: no catalog file for CNID {cnid}"
            ))),
        }
    }

    /// If `file` is a hard-link indirect-node entry (`hlnk`/`hfs+`),
    /// resolve it to the underlying iNode file in the HFS+ private
    /// data directory. Otherwise return the file unchanged.
    fn resolve_hard_link(
        &self,
        dev: &mut dyn BlockDevice,
        file: CatalogFile,
    ) -> Result<CatalogFile> {
        if !file.is_hard_link() {
            return Ok(file);
        }
        let private_dir = match self.private_data_dir(dev)? {
            Some(cnid) => cnid,
            None => {
                return Err(crate::Error::InvalidImage(
                    "hfs+: hard-link record but no '\\0\\0\\0\\0HFS+ Private Data' \
                     directory found"
                        .into(),
                ));
            }
        };
        // The iNode number lives in BsdInfo.special on a hlnk record.
        let inode_id = file.bsd.special;
        let name = format!("iNode{inode_id}");
        let rec = self.lookup_component(dev, private_dir, &name)?;
        match rec {
            CatalogRecord::File(f) => {
                // Defence in depth: forbid recursive hard links.
                if f.is_hard_link() {
                    return Err(crate::Error::InvalidImage(format!(
                        "hfs+: iNode{inode_id} is itself a hard-link indirection"
                    )));
                }
                Ok(f)
            }
            _ => Err(crate::Error::InvalidImage(format!(
                "hfs+: iNode{inode_id} is not a regular file record"
            ))),
        }
    }

    /// Resolve, cache, and return the CNID of the HFS+ private data
    /// directory (Apple's well-known name with four leading NUL
    /// code units followed by "HFS+ Private Data"). Returns `None`
    /// on a volume that has no hard links — the directory only exists
    /// when at least one hard link has ever been created.
    fn private_data_dir(&self, dev: &mut dyn BlockDevice) -> Result<Option<u32>> {
        if self.private_dir_resolved.get() {
            return Ok(self.private_dir_cnid.get());
        }
        // UniStr cannot easily be built from a Rust string containing
        // null code units, so build it directly.
        let mut code_units: Vec<u16> = vec![0, 0, 0, 0];
        code_units.extend("HFS+ Private Data".encode_utf16());
        let key = CatalogKey {
            parent_id: ROOT_FOLDER_ID,
            name: UniStr { code_units },
            encoded_len: 0,
        };
        let cnid = match self.cat_lookup(dev, &key)? {
            Some(CatalogRecord::Folder(f)) => Some(f.folder_id),
            _ => None,
        };
        self.private_dir_cnid.set(cnid);
        self.private_dir_resolved.set(true);
        Ok(cnid)
    }

    /// Build a `ForkReader` for `file`'s data fork, pulling extra
    /// extents from the extents-overflow B-tree if the inline eight
    /// are insufficient.
    fn open_data_fork(&self, dev: &mut dyn BlockDevice, file: &CatalogFile) -> Result<ForkReader> {
        self.open_fork(
            dev,
            &file.data_fork,
            file.file_id,
            extents::FORK_DATA,
            "data",
        )
    }

    fn open_fork(
        &self,
        dev: &mut dyn BlockDevice,
        fork: &ForkData,
        file_id: u32,
        fork_type: u8,
        what: &str,
    ) -> Result<ForkReader> {
        if u64::from(fork.total_blocks) <= fork.inline_blocks() {
            return ForkReader::from_inline(fork, self.volume_header.block_size, what);
        }
        let overflow = self.overflow.as_ref().ok_or_else(|| {
            crate::Error::InvalidImage(
                "hfs+: fork needs overflow extents but volume has no \
                 extents-overflow file"
                    .into(),
            )
        })?;
        let first_overflow_block = u32::try_from(fork.inline_blocks()).map_err(|_| {
            crate::Error::InvalidImage("hfs+: inline fork block count overflows u32".into())
        })?;
        let extra = overflow.find_extents_cached(
            dev,
            file_id,
            fork_type,
            first_overflow_block,
            Some(&mut self.caches.borrow_mut().overflow),
        )?;
        ForkReader::from_inline_plus_overflow(fork, &extra, self.volume_header.block_size, what)
    }

    /// HFSCompression read path: look up `com.apple.decmpfs` for
    /// `file.file_id`, decode the header, and return a reader over the
    /// file's decompressed bytes. For codecs that store the payload in
    /// the resource fork (type 4 / 8 / 12) only the block table is read
    /// here; the reader then decodes one 64 KiB block at a time, straight
    /// into the caller's buffer when a read covers a whole block, so the
    /// file is never held in memory and seeks cost one block. The small
    /// inline payloads (types 1 / 3 / 7 / 9 / 11) are decoded up front.
    fn open_decmpfs_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        file: &CatalogFile,
        path: &str,
    ) -> Result<HfsPlusFileReader<'a>> {
        let attrs = self.attributes.as_ref().ok_or_else(|| {
            crate::Error::InvalidImage(format!(
                "hfs+: {path:?} has UF_COMPRESSED set but volume has no \
                 attributes file to hold com.apple.decmpfs"
            ))
        })?;
        let rec = attrs
            .lookup_cached(
                dev,
                file.file_id,
                "com.apple.decmpfs",
                Some(&mut self.caches.borrow_mut().attributes),
            )?
            .ok_or_else(|| {
                crate::Error::InvalidImage(format!(
                    "hfs+: {path:?} has UF_COMPRESSED set but no com.apple.decmpfs \
                     attribute exists for CNID {}",
                    file.file_id
                ))
            })?;
        // Inline xattr — the entire decmpfs record fits in the leaf.
        let xattr_bytes = match rec {
            attributes::AttrRecord::Inline { data } => data,
            attributes::AttrRecord::Fork { fork } => {
                // Extremely rare in practice: an xattr that itself spilled
                // into its own fork. Read the whole fork into memory and
                // continue as if it were inline.
                let what = "decmpfs-xattr-fork";
                let reader = if u64::from(fork.total_blocks) <= fork.inline_blocks() {
                    ForkReader::from_inline(&fork, self.volume_header.block_size, what)?
                } else {
                    return Err(crate::Error::Unsupported(
                        "hfs+: decmpfs xattr stored in a fork that needs overflow extents".into(),
                    ));
                };
                let len = fork_alloc_len(dev, &fork, &reader, "decmpfs xattr fork")?;
                let mut buf = vec![0u8; len];
                reader.read(dev, 0, &mut buf)?;
                buf
            }
        };
        if xattr_bytes.len() < decmpfs::DecmpfsHeader::SIZE {
            return Err(crate::Error::InvalidImage(format!(
                "hfs+: {path:?} com.apple.decmpfs is {} bytes, shorter than the 16-byte header",
                xattr_bytes.len()
            )));
        }
        let header = decmpfs::DecmpfsHeader::decode(&xattr_bytes)?;
        if header.compression_type.is_resource_fork() {
            // Type 4 / 8 / 12 — payload lives in the resource fork.
            if file.resource_fork.logical_size == 0 {
                return Err(crate::Error::InvalidImage(format!(
                    "hfs+: {path:?} decmpfs claims compression type {:?} but resource fork is empty",
                    header.compression_type
                )));
            }
            let rf_reader = self.open_fork(
                dev,
                &file.resource_fork,
                file.file_id,
                extents::FORK_RESOURCE,
                "resource",
            )?;
            // The block table lives inside the fork: bounding the fork by
            // its own extents (and the device) bounds what parsing it may
            // allocate.
            let rf_len = fork_alloc_len(
                dev,
                &file.resource_fork,
                &rf_reader,
                "decmpfs resource fork",
            )?;
            let table = decmpfs::BlockTable::parse(
                header.compression_type,
                rf_len as u64,
                header.uncompressed_size,
                &mut |off: u64, buf: &mut [u8]| rf_reader.read(&mut *dev, off, buf),
            )?;
            Ok(HfsPlusFileReader::decmpfs_blocks(dev, rf_reader, table))
        } else {
            // Inline payload follows the 16-byte header in the xattr.
            let bytes = decmpfs::decompress_inline(
                header.compression_type,
                &xattr_bytes[decmpfs::DecmpfsHeader::SIZE..],
                header.uncompressed_size,
            )?;
            Ok(HfsPlusFileReader::buffered(bytes))
        }
    }

    /// Read up to `SYMLINK_MAX_BYTES` from a symlink's data fork and
    /// return the result as a Rust string. `descriptor` is a human-
    /// readable identifier (path or CNID) used only in error text.
    fn read_symlink_target_inner(
        &self,
        dev: &mut dyn BlockDevice,
        file: &CatalogFile,
        descriptor: &str,
    ) -> Result<String> {
        let mode_bits = file.bsd.file_mode & mode::S_IFMT;
        let by_mode = mode_bits == mode::S_IFLNK;
        let by_finder = file.is_symlink();
        if !by_mode && !by_finder {
            return Err(crate::Error::InvalidArgument(format!(
                "hfs+: {descriptor} is not a symlink (mode {:#06o}, \
                 FileInfo type {:?}, creator {:?})",
                file.bsd.file_mode,
                bytes_to_osstr(&file.file_type),
                bytes_to_osstr(&file.creator),
            )));
        }
        let len = file.data_fork.logical_size;
        if len == 0 {
            return Ok(String::new());
        }
        if len > SYMLINK_MAX_BYTES {
            return Err(crate::Error::InvalidImage(format!(
                "hfs+: {descriptor} symlink target too large ({len} bytes, \
                 max {SYMLINK_MAX_BYTES})"
            )));
        }
        let fork = self.open_data_fork(dev, file)?;
        let mut buf = vec![0u8; len as usize];
        fork.read(dev, 0, &mut buf)?;
        // HFS+ symlinks are UTF-8 path strings. Accept a trailing NUL
        // (some writers add one).
        if buf.last() == Some(&0) {
            buf.pop();
        }
        String::from_utf8(buf).map_err(|e| {
            crate::Error::InvalidImage(format!(
                "hfs+: {descriptor} symlink target is not valid UTF-8: {e}"
            ))
        })
    }

    /// Enumerate the direct children of folder `cnid`.
    ///
    /// Catalog keys sort by `parentID` first, so every child of `cnid`
    /// is contiguous in the leaf chain. Descend the B-tree to the leaf
    /// that would hold `(cnid, "")` and walk forward from there,
    /// stopping at the first key with a larger parent — walking from
    /// the *first* leaf instead makes every listing cost the whole
    /// catalog.
    fn list_cnid(&self, dev: &mut dyn BlockDevice, cnid: u32) -> Result<Vec<crate::fs::DirEntry>> {
        use crate::fs::{DirEntry as FsDirEntry, EntryKind};

        let mut out = Vec::new();
        let node_size = u32::from(self.catalog.header.node_size);
        let total_nodes = self.catalog.header.total_nodes;
        let start_key = CatalogKey {
            parent_id: cnid,
            name: crate::fs::hfs_plus::catalog::UniStr::default(),
            encoded_len: 0,
        };
        let first_leaf = self.catalog.leaf_for_key_cached(
            dev,
            &start_key,
            Some(&mut self.caches.borrow_mut().catalog),
        )?;
        let mut node_idx = match first_leaf {
            Some(n) => n,
            None => return Ok(out),
        };
        // Bound the leaf-chain walk by the catalog node count: a malicious
        // `fLink` cycle would otherwise loop forever.
        let mut steps_left = total_nodes as usize;
        while node_idx != 0 {
            if steps_left == 0 {
                return Err(crate::Error::InvalidImage(
                    "hfs+: catalog leaf chain exceeded node count (cycle?)".into(),
                ));
            }
            steps_left -= 1;
            if node_idx >= total_nodes {
                return Err(crate::Error::InvalidImage(format!(
                    "hfs+: catalog leaf node {node_idx} >= total_nodes {total_nodes}"
                )));
            }
            let node = btree::read_node_cached(
                dev,
                &self.catalog.fork,
                node_idx,
                node_size,
                Some(&mut self.caches.borrow_mut().catalog),
            )?;
            let desc = btree::NodeDescriptor::decode(&node)?;
            if desc.kind != btree::KIND_LEAF {
                return Err(crate::Error::InvalidImage(format!(
                    "hfs+: leaf chain node {node_idx} has non-leaf kind {}",
                    desc.kind
                )));
            }
            let offs = btree::record_offsets(&node, desc.num_records)?;

            let mut passed_parent = false;
            for i in 0..desc.num_records as usize {
                let rec = btree::record_bytes(&node, &offs, i);
                let key = CatalogKey::decode(rec)?;
                use std::cmp::Ordering as O;
                match key.parent_id.cmp(&cnid) {
                    O::Less => continue,
                    O::Greater => {
                        passed_parent = true;
                        break;
                    }
                    O::Equal => {}
                }
                let body_start = align2(key.encoded_len);
                if body_start > rec.len() {
                    return Err(crate::Error::InvalidImage(
                        "hfs+: catalog key overruns record".into(),
                    ));
                }
                let body = &rec[body_start..];
                let record = CatalogRecord::decode(body)?;
                // Skip threads — they're metadata, not real children.
                let (kind, child_id) = match &record {
                    CatalogRecord::Folder(f) => (EntryKind::Dir, f.folder_id),
                    CatalogRecord::File(f) => {
                        // Hard-link entries: resolve the kind by
                        // peeking at the iNode so callers see a
                        // unified view. The link itself is the
                        // `child_id` we expose, matching what the
                        // catalog records.
                        if f.is_hard_link() {
                            let resolved_kind = self
                                .resolve_hard_link(dev, f.clone())
                                .map(|r| file_kind(&r))
                                .unwrap_or(EntryKind::Unknown);
                            (resolved_kind, f.file_id)
                        } else if f.is_symlink() {
                            (EntryKind::Symlink, f.file_id)
                        } else {
                            (file_kind(f), f.file_id)
                        }
                    }
                    CatalogRecord::Thread(_) => continue,
                };
                let size = match &record {
                    CatalogRecord::File(f) if matches!(kind, EntryKind::Regular) => {
                        f.data_fork.logical_size
                    }
                    _ => 0,
                };
                out.push(FsDirEntry {
                    name: key.name.to_display_name(),
                    inode: child_id,
                    kind,
                    size,
                });
            }
            if passed_parent {
                break;
            }
            node_idx = desc.f_link;
        }
        Ok(out)
    }
}

/// Reader for a regular HFS+ file. Two storage strategies sit
/// behind the same public type so callers don't have to branch:
///
/// * **Streaming** — the common case. Holds the data-fork extent
///   list in a [`ForkReader`] and walks it on demand from the
///   borrowed [`BlockDevice`].
/// * **Decmpfs blocks** — an HFS-compressed (`UF_COMPRESSED`) file
///   whose payload lives in the resource fork: 64 KiB blocks are
///   decoded on demand through the block table.
/// * **Buffered** — an HFS-compressed file whose (small) payload is
///   inline in the `com.apple.decmpfs` attribute, inflated up front
///   and served from RAM.
///
/// The variant lives in a private inner enum so the public type
/// remains a fieldless struct — matching the surface this type
/// exposed before HFSCompression support was added.
pub struct HfsPlusFileReader<'a> {
    inner: HfsPlusFileReaderInner<'a>,
}

/// Private storage for [`HfsPlusFileReader`]. Hidden behind the
/// public struct so adding / renaming variants stays a non-breaking
/// change.
enum HfsPlusFileReaderInner<'a> {
    /// On-disk data fork; reads stream from `dev`.
    Streaming {
        dev: &'a mut dyn BlockDevice,
        fork: ForkReader,
        /// Bytes of the file still to return.
        remaining: u64,
        /// Current fork-relative byte position.
        position: u64,
    },
    /// HFS-compressed file with its payload in the resource fork,
    /// decoded one 64 KiB block at a time.
    DecmpfsBlocks {
        dev: &'a mut dyn BlockDevice,
        /// The resource fork holding the block table and blocks.
        fork: ForkReader,
        table: decmpfs::BlockTable,
        /// Current position in the decompressed file.
        position: u64,
        /// Decoded copy of block `cached`, kept for reads that start or
        /// end inside a block.
        block: Vec<u8>,
        cached: Option<usize>,
        /// Compressed bytes of the block being decoded (reused).
        scratch: Vec<u8>,
    },
    /// Decompressed (or otherwise materialised) payload held in RAM.
    /// Carries the file lifetime so the public type signature is
    /// uniform regardless of variant.
    Buffered {
        bytes: Vec<u8>,
        position: u64,
        _phantom: std::marker::PhantomData<&'a ()>,
    },
}

impl<'a> HfsPlusFileReader<'a> {
    /// Build a streaming reader over the bytes of `fork`. Reads stop
    /// once `logical_size` has been returned.
    pub(crate) fn streaming(
        dev: &'a mut dyn BlockDevice,
        fork: ForkReader,
        logical_size: u64,
    ) -> Self {
        Self {
            inner: HfsPlusFileReaderInner::Streaming {
                dev,
                fork,
                remaining: logical_size,
                position: 0,
            },
        }
    }

    /// Build a block-at-a-time reader over a resource-fork decmpfs payload.
    fn decmpfs_blocks(
        dev: &'a mut dyn BlockDevice,
        fork: ForkReader,
        table: decmpfs::BlockTable,
    ) -> Self {
        Self {
            inner: HfsPlusFileReaderInner::DecmpfsBlocks {
                dev,
                fork,
                table,
                position: 0,
                block: Vec::new(),
                cached: None,
                scratch: Vec::new(),
            },
        }
    }

    /// Build a buffered reader serving `bytes` from a 0-based cursor.
    /// Used by the HFSCompression path so the public reader interface
    /// looks identical to the data-fork case.
    pub(crate) fn buffered(bytes: Vec<u8>) -> Self {
        Self {
            inner: HfsPlusFileReaderInner::Buffered {
                bytes,
                position: 0,
                _phantom: std::marker::PhantomData,
            },
        }
    }
}

impl<'a> Read for HfsPlusFileReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match &mut self.inner {
            HfsPlusFileReaderInner::Streaming {
                dev,
                fork,
                remaining,
                position,
            } => {
                if *remaining == 0 || buf.is_empty() {
                    return Ok(0);
                }
                let want = (buf.len() as u64).min(*remaining) as usize;
                fork.read(*dev, *position, &mut buf[..want])
                    .map_err(std::io::Error::other)?;
                *position += want as u64;
                *remaining -= want as u64;
                Ok(want)
            }
            HfsPlusFileReaderInner::DecmpfsBlocks {
                dev,
                fork,
                table,
                position,
                block,
                cached,
                scratch,
            } => {
                let size = table.size();
                let bs = decmpfs::HFSCOMPRESS_BLOCK_SIZE as u64;
                let mut done = 0usize;
                while done < buf.len() && *position < size {
                    let i = (*position / bs) as usize;
                    let len = table.block_len(i);
                    let off = (*position % bs) as usize;
                    let want = (buf.len() - done).min(len - off);
                    let mut read = |o: u64, b: &mut [u8]| fork.read(&mut **dev, o, b);
                    if off == 0 && want == len && *cached != Some(i) {
                        // The whole block fits: decode it in place.
                        table
                            .decode_block(i, &mut read, scratch, &mut buf[done..done + len])
                            .map_err(std::io::Error::other)?;
                    } else {
                        if *cached != Some(i) {
                            *cached = None;
                            block.resize(len, 0);
                            table
                                .decode_block(i, &mut read, scratch, &mut block[..len])
                                .map_err(std::io::Error::other)?;
                            *cached = Some(i);
                        }
                        buf[done..done + want].copy_from_slice(&block[off..off + want]);
                    }
                    done += want;
                    *position += want as u64;
                }
                Ok(done)
            }
            HfsPlusFileReaderInner::Buffered {
                bytes, position, ..
            } => {
                let len = bytes.len() as u64;
                if *position >= len || buf.is_empty() {
                    return Ok(0);
                }
                let avail = (len - *position) as usize;
                let want = buf.len().min(avail);
                let p = *position as usize;
                buf[..want].copy_from_slice(&bytes[p..p + want]);
                *position += want as u64;
                Ok(want)
            }
        }
    }
}

impl<'a> std::io::Seek for HfsPlusFileReader<'a> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        match &mut self.inner {
            HfsPlusFileReaderInner::Streaming {
                fork,
                remaining,
                position,
                ..
            } => {
                let total = fork.logical_size as i128;
                let new = match pos {
                    std::io::SeekFrom::Start(n) => n as i128,
                    std::io::SeekFrom::Current(d) => *position as i128 + d as i128,
                    std::io::SeekFrom::End(d) => total + d as i128,
                };
                if new < 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "hfs+: seek to negative offset",
                    ));
                }
                *position = new as u64;
                *remaining = fork.logical_size.saturating_sub(*position);
                Ok(*position)
            }
            HfsPlusFileReaderInner::DecmpfsBlocks {
                table, position, ..
            } => {
                let total = table.size() as i128;
                let new = match pos {
                    std::io::SeekFrom::Start(n) => n as i128,
                    std::io::SeekFrom::Current(d) => *position as i128 + d as i128,
                    std::io::SeekFrom::End(d) => total + d as i128,
                };
                if new < 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "hfs+: seek to negative offset",
                    ));
                }
                *position = new as u64;
                Ok(*position)
            }
            HfsPlusFileReaderInner::Buffered {
                bytes, position, ..
            } => {
                let total = bytes.len() as i128;
                let new = match pos {
                    std::io::SeekFrom::Start(n) => n as i128,
                    std::io::SeekFrom::Current(d) => *position as i128 + d as i128,
                    std::io::SeekFrom::End(d) => total + d as i128,
                };
                if new < 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "hfs+: seek to negative offset",
                    ));
                }
                *position = new as u64;
                Ok(*position)
            }
        }
    }
}

impl<'a> crate::fs::FileReadHandle for HfsPlusFileReader<'a> {
    fn len(&self) -> u64 {
        match &self.inner {
            HfsPlusFileReaderInner::Streaming { fork, .. } => fork.logical_size,
            HfsPlusFileReaderInner::DecmpfsBlocks { table, .. } => table.size(),
            HfsPlusFileReaderInner::Buffered { bytes, .. } => bytes.len() as u64,
        }
    }
}

/// Probe for the HFS+ volume-header signature `"H+"` (or `"HX"` for HFSX)
/// at offset 1024 of the volume.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    if dev.total_size() < 1024 + 2 {
        return Ok(false);
    }
    let mut sig = [0u8; 2];
    dev.read_at(1024, &mut sig)?;
    Ok(&sig == b"H+" || &sig == b"HX")
}

// -- helpers --------------------------------------------------------------

/// Classify a `CatalogFile` into a [`crate::fs::EntryKind`] using
/// its BSD `file_mode` bits when set, falling back to "regular".
fn file_kind(f: &CatalogFile) -> crate::fs::EntryKind {
    use crate::fs::EntryKind;
    match f.bsd.file_mode & mode::S_IFMT {
        mode::S_IFREG => EntryKind::Regular,
        mode::S_IFDIR => EntryKind::Dir, // unusual on a file record, but be defensive
        mode::S_IFLNK => EntryKind::Symlink,
        mode::S_IFCHR => EntryKind::Char,
        mode::S_IFBLK => EntryKind::Block,
        mode::S_IFIFO => EntryKind::Fifo,
        mode::S_IFSOCK => EntryKind::Socket,
        0 => EntryKind::Regular,
        _ => EntryKind::Unknown,
    }
}

/// Read the thread record for `cnid`, returning the node name. Used
/// to discover the volume name from the root folder's thread.
fn lookup_thread_name(
    dev: &mut dyn BlockDevice,
    catalog: &Catalog,
    cnid: u32,
) -> Result<Option<String>> {
    let key = CatalogKey {
        parent_id: cnid,
        name: UniStr::default(),
        encoded_len: 0,
    };
    match catalog.lookup(dev, &key)? {
        Some(CatalogRecord::Thread(t)) => Ok(Some(t.name.to_string_lossy())),
        _ => Ok(None),
    }
}

/// CNID of the catalog file: the `fileID` its extents-overflow records
/// are keyed by (TN1150, `kHFSCatalogFileID`).
pub(crate) const CATALOG_FILE_ID: u32 = 4;
/// CNID of the attributes file (TN1150, `kHFSAttributesFileID`).
pub(crate) const ATTRIBUTES_FILE_ID: u32 = 8;

/// Reader over the catalog or attributes file. The volume header holds
/// only the first eight extents of either; a file fragmented further
/// continues in the extents-overflow B-tree under its own CNID
/// (`cnid`, data fork), exactly as a user file's fork does.
fn open_special_fork(
    dev: &mut dyn BlockDevice,
    vh: &VolumeHeader,
    fork: &ForkData,
    cnid: u32,
    overflow: Option<&ExtentsOverflow>,
    what: &str,
) -> Result<ForkReader> {
    if u64::from(fork.total_blocks) <= fork.inline_blocks() {
        return ForkReader::from_inline(fork, vh.block_size, what);
    }
    let overflow = overflow.ok_or_else(|| {
        crate::Error::InvalidImage(format!(
            "hfs+: {what} fork needs overflow extents but volume has no \
             extents-overflow file"
        ))
    })?;
    let first_overflow_block = u32::try_from(fork.inline_blocks()).map_err(|_| {
        crate::Error::InvalidImage(format!(
            "hfs+: inline {what} fork block count overflows u32"
        ))
    })?;
    let extra = overflow.find_extents(dev, cnid, extents::FORK_DATA, first_overflow_block)?;
    ForkReader::from_inline_plus_overflow(fork, &extra, vh.block_size, what)
}

/// Open the extents-overflow B-tree, or return `None` when its fork has
/// no blocks (permitted, if unusual, on a fresh volume). Its own fork is
/// inline-only by definition: TN1150 gives the extents-overflow file no
/// overflow extents.
fn open_overflow(dev: &mut dyn BlockDevice, vh: &VolumeHeader) -> Result<Option<ExtentsOverflow>> {
    if vh.extents_file.total_blocks == 0 {
        return Ok(None);
    }
    let fork = ForkReader::from_inline(&vh.extents_file, vh.block_size, "extents-overflow")?;
    Ok(Some(ExtentsOverflow::open(dev, fork)?))
}

/// Open the volume's attributes B-tree (extended-attribute file), or
/// return `None` if the volume has no attributes file. Image producers
/// (including our own writer) commonly leave the attributes fork
/// empty.
fn open_attributes(
    dev: &mut dyn BlockDevice,
    vh: &VolumeHeader,
    overflow: Option<&ExtentsOverflow>,
    case_sensitive: bool,
) -> Result<Option<Attributes>> {
    if vh.attributes_file.total_blocks == 0 {
        return Ok(None);
    }
    let fork = open_special_fork(
        dev,
        vh,
        &vh.attributes_file,
        ATTRIBUTES_FILE_ID,
        overflow,
        "attributes",
    )?;
    Ok(Some(Attributes::open(dev, fork, case_sensitive)?))
}

/// Render an OSType 4-byte tag for diagnostics, preferring ASCII
/// when the tag is human-readable and falling back to hex otherwise.
fn bytes_to_osstr(b: &[u8; 4]) -> String {
    if b.iter().all(|&c| (0x20..=0x7E).contains(&c)) {
        format!("'{}'", String::from_utf8_lossy(b))
    } else {
        format!("0x{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3])
    }
}

fn align2(n: usize) -> usize {
    n + (n & 1)
}

/// Validate an allocation size derived from an untrusted `logical_size`
/// against the device's real capacity before we reserve a buffer for it.
/// A malicious image can claim a multi-gigabyte fork on a tiny device to
/// trigger an out-of-memory abort; cap the request at `dev.total_size()`
/// and reject anything larger as `InvalidImage`. Returns the size as a
/// `usize` suitable for `vec![0u8; n]`.
fn cap_alloc(dev: &dyn BlockDevice, logical_size: u64, what: &str) -> Result<usize> {
    let dev_size = dev.total_size();
    if logical_size > dev_size {
        return Err(crate::Error::InvalidImage(format!(
            "hfs+: {what} claims {logical_size} bytes but device is only {dev_size} bytes"
        )));
    }
    usize::try_from(logical_size).map_err(|_| {
        crate::Error::InvalidImage(format!("hfs+: {what} size {logical_size} exceeds usize"))
    })
}

/// Length to allocate for reading `fork` whole through `reader`.
///
/// `logical_size` is untrusted: a crafted record can claim gigabytes for
/// a fork that holds two blocks, and the read only fails after the buffer
/// has been allocated and zeroed. Refuse any size the fork's own blocks
/// cannot hold (`total_blocks` × block size, and what the extents behind
/// `reader` really map), then apply the device-size cap of [`cap_alloc`].
fn fork_alloc_len(
    dev: &dyn BlockDevice,
    fork: &ForkData,
    reader: &ForkReader,
    what: &str,
) -> Result<usize> {
    let physical =
        (u64::from(fork.total_blocks) * u64::from(reader.block_size)).min(reader.mapped_bytes());
    if fork.logical_size > physical {
        return Err(crate::Error::InvalidImage(format!(
            "hfs+: {what} claims {} bytes but its extents hold only {physical}",
            fork.logical_size
        )));
    }
    cap_alloc(dev, fork.logical_size, what)
}

/// Error for a device-less call that needs writer state a lazily opened
/// handle has not loaded yet.
fn writer_not_loaded() -> crate::Error {
    crate::Error::InvalidArgument(
        "hfs+: writer state not loaded (volume opened with HfsPlus::open_lazy); \
         call HfsPlus::load_writer_state first"
            .into(),
    )
}

fn split_path(path: &str) -> Vec<&str> {
    path.split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect()
}

// ----------------------------------------------------------------------
// `crate::fs::Filesystem` trait impl — bridges HfsPlus into the generic
// walker. `open()` returns a writable handle (the writer state is
// reconstructed from the on-disk catalog + bitmap), so the mutating
// trait methods work on already-flushed images the same way they do
// post-format.
// ----------------------------------------------------------------------

impl crate::fs::FilesystemFactory for HfsPlus {
    type FormatOpts = writer::FormatOpts;

    fn format(dev: &mut dyn BlockDevice, opts: &Self::FormatOpts) -> Result<Self> {
        Self::format(dev, opts)
    }

    /// Opens lazily ([`HfsPlus::open_lazy`]): every [`crate::fs::Filesystem`]
    /// method takes the device and loads the writer state when it needs
    /// it, so a read-only walk never reads the whole catalog.
    fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_lazy(dev)
    }

    fn size_plan(opts: &Self::FormatOpts) -> Option<Box<dyn crate::fs::FsSizePlan>> {
        Some(Box::new(size_plan::HfsPlusSizePlan::new(opts)))
    }
}

impl crate::fs::Filesystem for HfsPlus {
    // Consumes the FileSource during create_file, so let the
    // streaming repack buffer small files in memory instead of
    // spilling each to a temp file (see create_file_streaming).
    fn streams_immediately(&self) -> bool {
        true
    }

    fn create_file(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        src: crate::fs::FileSource,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("hfs+: non-UTF-8 path".into()))?;
        let len = src.len()?;
        let (mut reader, _) = src.open()?;
        let mode = meta.mode;
        self.create_file(
            dev,
            s,
            &mut reader,
            len,
            mode,
            meta.uid,
            meta.gid,
            meta.mtime,
        )
        .map(|_| ())
    }

    /// Stream a borrowed body forward into freshly-allocated blocks — no
    /// buffering; the length is known up front and the source is read once.
    fn create_file_streaming(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        body: &mut dyn std::io::Read,
        len: u64,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("hfs+: non-UTF-8 path".into()))?;
        self.create_file(dev, s, body, len, meta.mode, meta.uid, meta.gid, meta.mtime)
            .map(|_| ())
    }

    fn create_dir(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("hfs+: non-UTF-8 path".into()))?;
        let mode = meta.mode;
        self.create_dir(dev, s, mode, meta.uid, meta.gid, meta.mtime)
            .map(|_| ())
    }

    fn create_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        target: &std::path::Path,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("hfs+: non-UTF-8 path".into()))?;
        let t = target.to_str().ok_or_else(|| {
            crate::Error::InvalidArgument("hfs+: non-UTF-8 symlink target".into())
        })?;
        let mode = meta.mode;
        self.create_symlink(dev, s, t, mode, meta.uid, meta.gid, meta.mtime)
            .map(|_| ())
    }

    fn create_device(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        kind: crate::fs::DeviceKind,
        major: u32,
        minor: u32,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("hfs+: non-UTF-8 path".into()))?;
        let mode = if meta.mode != 0 { meta.mode } else { 0o644 };
        self.create_device(
            dev, s, kind, major, minor, mode, meta.uid, meta.gid, meta.mtime,
        )
        .map(|_| ())
    }

    fn remove(&mut self, dev: &mut dyn BlockDevice, path: &std::path::Path) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("hfs+: non-UTF-8 path".into()))?;
        self.remove(dev, s)
    }

    fn list(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Vec<crate::fs::DirEntry>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("hfs+: non-UTF-8 path".into()))?;
        self.list_path(dev, s)
    }

    fn set_attrs(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        attrs: crate::fs::SetAttrs,
    ) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("hfs+: non-UTF-8 path".into()))?;
        self.set_attrs(dev, s, attrs)
    }

    fn read_file<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Box<dyn std::io::Read + 'a>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("hfs+: non-UTF-8 path".into()))?;
        let r = self.open_file_reader(dev, s)?;
        Ok(Box::new(r))
    }

    /// Every extended attribute as macOS presents it: the Finder info as
    /// `com.apple.FinderInfo` (when non-zero), the resource fork as
    /// `com.apple.ResourceFork` (capped at 16 MiB, mirroring classic HFS;
    /// HFS-compressed files have none), then the attributes B-tree.
    fn list_xattrs(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Vec<crate::fs::XattrPair>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("hfs+: non-UTF-8 path".into()))?;
        // No writer state needed: a lazily opened handle reads the record
        // and the attributes B-tree through the node caches.
        let mut out = Vec::new();
        for name in self.xattr_names_on(dev, s)? {
            if name == meta::XATTR_RESOURCE_FORK {
                const CAP: u64 = 16 * 1024 * 1024;
                let Some((file_id, fork)) = self.rsrc_fork_on(dev, s)? else {
                    continue;
                };
                let reader = self.rsrc_reader(dev, &fork, file_id)?;
                let size = fork_alloc_len(dev, &fork, &reader, "resource fork")?.min(CAP as usize);
                let mut buf = vec![0u8; size];
                reader.read(dev, 0, &mut buf)?;
                out.push(crate::fs::XattrPair { name, value: buf });
                continue;
            }
            if let Some(value) = self.get_xattr(dev, s, &name)? {
                out.push(crate::fs::XattrPair { name, value });
            }
        }
        Ok(out)
    }

    /// See [`HfsPlus::set_xattr`]: `com.apple.FinderInfo` and
    /// `com.apple.ResourceFork` map onto the catalog record, everything
    /// else lands in the attributes B-tree.
    fn set_xattr(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        name: &str,
        value: &[u8],
    ) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("hfs+: non-UTF-8 path".into()))?;
        HfsPlus::set_xattr(self, dev, s, name, value)
    }

    fn remove_xattr(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        name: &str,
    ) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("hfs+: non-UTF-8 path".into()))?;
        HfsPlus::remove_xattr(self, dev, s, name).map(|_| ())
    }

    fn getattr(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<crate::fs::FileAttrs> {
        use crate::fs::hfs_plus::catalog::{CatalogRecord, mode};
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("hfs+: non-UTF-8 path".into()))?;
        let rec = self.lookup_path(dev, s)?;
        // A hard link reports its shared iNode: the size, owner, mode and
        // link count (the `hlnk` record's own `special` is the iNode
        // number, not a count).
        let rec = match rec {
            CatalogRecord::File(f) => CatalogRecord::File(self.resolve_hard_link(dev, f)?),
            other => other,
        };
        // (bsd, cnid, content_mod_date, dir?, file size)
        let (bsd, cnid, mtime_hfs, is_dir, size) = match &rec {
            CatalogRecord::Folder(f) => (f.bsd, f.folder_id, f.content_mod_date, true, 0),
            CatalogRecord::File(f) => (
                f.bsd,
                f.file_id,
                f.content_mod_date,
                false,
                f.data_fork.logical_size,
            ),
            CatalogRecord::Thread(_) => {
                return Err(crate::Error::InvalidImage(format!(
                    "hfs+: {s:?} resolved to a thread record"
                )));
            }
        };
        let kind = if is_dir {
            crate::fs::EntryKind::Dir
        } else {
            match bsd.file_mode & mode::S_IFMT {
                mode::S_IFLNK => crate::fs::EntryKind::Symlink,
                mode::S_IFCHR => crate::fs::EntryKind::Char,
                mode::S_IFBLK => crate::fs::EntryKind::Block,
                mode::S_IFIFO => crate::fs::EntryKind::Fifo,
                mode::S_IFSOCK => crate::fs::EntryKind::Socket,
                _ => crate::fs::EntryKind::Regular,
            }
        };
        let perm = bsd.file_mode & 0o7777;
        let mode = if perm != 0 {
            perm
        } else if is_dir {
            0o755
        } else {
            0o644
        };
        // `special` doubles as the device number for char/block nodes
        // and the link count for hard-linked inodes.
        let (nlink, rdev) = match kind {
            crate::fs::EntryKind::Char | crate::fs::EntryKind::Block => (1, bsd.special),
            _ if is_dir => (2, 0),
            _ => (bsd.special.max(1), 0),
        };
        // HFS+ dates are seconds since 1904-01-01; Unix is 1904 + 66 yrs.
        let mtime = mtime_hfs.saturating_sub(HFS_EPOCH_OFFSET);
        Ok(crate::fs::FileAttrs {
            kind,
            mode,
            uid: bsd.owner_id,
            gid: bsd.group_id,
            size,
            blocks: size.div_ceil(512),
            nlink,
            atime: mtime,
            mtime,
            ctime: mtime,
            rdev,
            inode: cnid,
        })
    }

    fn open_file_ro<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Box<dyn crate::fs::FileReadHandle + 'a>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("hfs+: non-UTF-8 path".into()))?;
        // An ordinary data fork is genuinely seekable (the streaming
        // reader walks extents on demand), and so is a decmpfs
        // (UF_COMPRESSED) file: its resource-fork payload is decoded one
        // 64 KiB block at a time, and an inline payload is small.
        let file = self.resolve_regular_file(dev, s)?;
        if file.bsd.owner_flags & decmpfs::UF_COMPRESSED != 0 {
            return Ok(Box::new(self.open_decmpfs_reader(dev, &file, s)?));
        }
        let fork = self.open_data_fork(dev, &file)?;
        Ok(Box::new(HfsPlusFileReader::streaming(
            dev,
            fork,
            file.data_fork.logical_size,
        )))
    }

    fn open_file_rw<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
        flags: crate::fs::OpenFlags,
        meta: Option<crate::fs::FileMeta>,
    ) -> Result<Box<dyn crate::fs::FileHandle + 'a>> {
        handle::open_file_rw(self, dev, path, flags, meta)
    }

    fn flush(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        Self::flush(self, dev)
    }

    /// The volume spans a whole number of allocation blocks
    /// (`total_blocks × block_size`), and the alternate volume header sits in
    /// its last 1 KiB. Reporting that length lets the `create` / `repack`
    /// paths truncate the output file to it — so a request whose size isn't a
    /// block multiple (the old `2× + 64 MiB` auto-size, or an arbitrary
    /// `--size`) doesn't leave a trailing partial block past the alternate VH,
    /// which `fsck.hfsplus` reads as a misplaced header. No-op when the size is
    /// already block-aligned (e.g. content-fit sizing).
    fn image_len(&self) -> Option<u64> {
        Some(self.total_bytes())
    }

    fn read_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<std::path::PathBuf> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("hfs+: non-UTF-8 path".into()))?;
        Ok(std::path::PathBuf::from(
            self.read_symlink_target_path(dev, s)?,
        ))
    }
}

// -- tests ---------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;

    #[test]
    fn probe_recognises_h_plus_signature() {
        let mut dev = MemoryBackend::new(8192);
        dev.write_at(1024, b"H+").unwrap();
        assert!(probe(&mut dev).unwrap());
    }

    #[test]
    fn probe_recognises_hx_signature() {
        let mut dev = MemoryBackend::new(8192);
        dev.write_at(1024, b"HX").unwrap();
        assert!(probe(&mut dev).unwrap());
    }

    #[test]
    fn probe_rejects_unknown_signature() {
        let mut dev = MemoryBackend::new(8192);
        dev.write_at(1024, b"NO").unwrap();
        assert!(!probe(&mut dev).unwrap());
    }

    #[test]
    fn open_fails_on_garbage() {
        let mut dev = MemoryBackend::new(8192);
        // Default zeros => signature 0x0000, not H+ or HX.
        assert!(HfsPlus::open(&mut dev).is_err());
    }

    /// Hard-link resolver invariant: the link-inode number returned by
    /// [`HfsPlus::create_hardlink`] must equal the `file_id` of the
    /// iNode catalog file that holds the data, and `BSDInfo.special`
    /// on every `hlnk` record in the chain must point at that same
    /// CNID. Cross-checks that:
    /// * both source and destination hlnk records carry the same
    ///   `special` (= `link_inode`), and neither one's `file_id`
    ///   collides with it;
    /// * `lookup_file_by_cnid(link_inode)` returns a non-hlnk file
    ///   whose `file_id == link_inode`;
    /// * the iNode owns the real data fork (logical_size matches the
    ///   payload), while the hlnk records' own data forks are empty;
    /// * the iNode's `bsd.special` carries the link count (2 here).
    ///
    /// Regression: this is the contract `resolve_hard_link` relies on
    /// to walk `hlnk -> iNode<N>`. If `create_hardlink` ever returned
    /// a non-CNID handle (e.g. a sequential counter), reads would
    /// silently mis-resolve.
    #[test]
    fn create_hardlink_returns_inode_cnid_matching_resolved_file_id() {
        let mut dev = crate::block::MemoryBackend::new(8 * 1024 * 1024);
        let opts = writer::FormatOpts::default();
        let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();

        let data = b"link-inode invariant payload\n".repeat(8);
        let mut src = std::io::Cursor::new(&data);
        hfs.create_file(
            &mut dev,
            "/src",
            &mut src,
            data.len() as u64,
            0o644,
            0,
            0,
            0,
        )
        .unwrap();
        let link_inode = hfs.create_hardlink(&mut dev, "/src", "/dst").unwrap();
        hfs.flush(&mut dev).unwrap();

        // Re-open from disk so we exercise the read-side resolver.
        let hfs = HfsPlus::open(&mut dev).unwrap();

        // The iNode CNID must be resolvable as a real file whose
        // file_id matches the link-inode handle exactly.
        let inode_file = hfs.lookup_file_by_cnid(&mut dev, link_inode).unwrap();
        assert_eq!(
            inode_file.file_id, link_inode,
            "iNode's catalog file_id must equal the link-inode CNID"
        );
        assert!(
            !inode_file.is_hard_link(),
            "iNode itself must not be an hlnk record (would recurse)"
        );
        assert_eq!(
            inode_file.data_fork.logical_size,
            data.len() as u64,
            "iNode owns the data fork; logical_size must equal payload"
        );
        assert_eq!(
            inode_file.bsd.special, 2,
            "iNode.bsd.special is the link count (2 = src + dst)"
        );

        // Both hlnk records must carry `special == link_inode` and have
        // a file_id distinct from it (their own catalog identity).
        for path in ["/src", "/dst"] {
            let rec = hfs.lookup_path(&mut dev, path).unwrap();
            let f = match rec {
                catalog::CatalogRecord::File(f) => f,
                _ => panic!("{path:?} should be a catalog file record"),
            };
            assert!(f.is_hard_link(), "{path:?} must be an hlnk record");
            assert_eq!(
                f.bsd.special, link_inode,
                "{path:?} bsd.special must point at the iNode CNID"
            );
            assert_ne!(
                f.file_id, link_inode,
                "{path:?} hlnk file_id must differ from the iNode CNID"
            );
            assert_eq!(
                f.data_fork.logical_size, 0,
                "{path:?} hlnk record's own data fork must be empty"
            );
        }
    }

    /// HFS+'s separator is `:`, so `/` is a legal filename byte. A canonical
    /// path component carries that real `/` as `:`; creating `/A:ROSE Includes`
    /// must store the on-disk name `A/ROSE Includes`, list it back as the
    /// canonical `A:ROSE Includes`, and resolve via the canonical path. (Mirror
    /// of the classic-HFS `A/B` fixture; guards the latent split-on-`/` bug.)
    #[test]
    fn slash_in_name_round_trips_through_colon() {
        let mut dev = crate::block::MemoryBackend::new(8 * 1024 * 1024);
        let opts = writer::FormatOpts::default();
        let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();

        let data = b"a-rose-by-any-other-name\n".to_vec();
        let mut src = std::io::Cursor::new(&data);
        hfs.create_file(
            &mut dev,
            "/A:ROSE Includes",
            &mut src,
            data.len() as u64,
            0o644,
            0,
            0,
            0,
        )
        .unwrap();
        hfs.flush(&mut dev).unwrap();

        // Re-open to exercise the read-side resolver + listing.
        let hfs = HfsPlus::open(&mut dev).unwrap();

        // Listing surfaces the canonical (colon) form — no raw `/` leaks.
        let names: Vec<String> = hfs
            .list_path(&mut dev, "/")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(
            names.iter().any(|n| n == "A:ROSE Includes"),
            "expected canonical 'A:ROSE Includes' in {names:?}"
        );

        // The canonical path resolves back to the file (separator-safe).
        let rec = hfs.lookup_path(&mut dev, "/A:ROSE Includes").unwrap();
        assert!(
            matches!(rec, catalog::CatalogRecord::File(_)),
            "canonical path should resolve to the created file"
        );
    }

    /// `set_attrs(mode)` must persist the new permission bits while
    /// preserving the on-disk `S_IFMT` type bits: format → reopen →
    /// create a file → chmod 0o600 → flush → reopen → getattr reports
    /// mode 0o600, kind still Regular, and the new uid/gid/mtime stick.
    #[test]
    fn set_attrs_mode_round_trips() {
        use crate::fs::{EntryKind, Filesystem, SetAttrs};
        use std::path::Path;

        let mut dev = crate::block::MemoryBackend::new(8 * 1024 * 1024);
        let opts = writer::FormatOpts::default();

        // Format, flush, and reopen so set_attrs runs against a
        // reconstructed (open_writable) writer model, not a fresh format.
        let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
        hfs.flush(&mut dev).unwrap();
        let mut hfs = HfsPlus::open(&mut dev).unwrap();

        let data = b"chmod me\n".to_vec();
        let mut src = std::io::Cursor::new(&data);
        hfs.create_file(
            &mut dev,
            "/file",
            &mut src,
            data.len() as u64,
            0o644,
            7,
            9,
            0,
        )
        .unwrap();

        // chmod 0o600 + chown 1000:1000 + set mtime through the trait API.
        Filesystem::set_attrs(
            &mut hfs,
            &mut dev,
            Path::new("/file"),
            SetAttrs {
                mode: Some(0o600),
                uid: Some(1000),
                gid: Some(1000),
                mtime: Some(1_700_000_000),
                ..Default::default()
            },
        )
        .unwrap();
        hfs.flush(&mut dev).unwrap();

        // Reopen and confirm the new metadata survived the serialise round-trip.
        let mut hfs = HfsPlus::open(&mut dev).unwrap();
        let attrs = Filesystem::getattr(&mut hfs, &mut dev, Path::new("/file")).unwrap();
        assert_eq!(attrs.mode, 0o600, "permission bits should be chmod'd");
        assert_eq!(
            attrs.kind,
            EntryKind::Regular,
            "S_IFMT type bits must be preserved"
        );
        assert_eq!(attrs.uid, 1000);
        assert_eq!(attrs.gid, 1000);
        assert_eq!(attrs.mtime, 1_700_000_000);
    }

    /// A file with an empty resource fork must not be reported as having one:
    /// `resource_fork_size` is `None`, the reader errors, and `list_xattrs`
    /// surfaces no `com.apple.ResourceFork`. (Guards the gating in
    /// `resource_fork_file`; the actual resource-fork *read* reuses the
    /// data-fork `open_fork`/`FORK_RESOURCE` machinery, covered elsewhere.)
    #[test]
    fn empty_resource_fork_is_not_surfaced() {
        let mut dev = crate::block::MemoryBackend::new(8 * 1024 * 1024);
        let opts = writer::FormatOpts::default();
        let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
        let data = b"no resources here\n".to_vec();
        let mut src = std::io::Cursor::new(&data);
        hfs.create_file(
            &mut dev,
            "/plain",
            &mut src,
            data.len() as u64,
            0o644,
            0,
            0,
            0,
        )
        .unwrap();
        hfs.flush(&mut dev).unwrap();
        let mut hfs = HfsPlus::open(&mut dev).unwrap();

        assert_eq!(hfs.resource_fork_size(&mut dev, "/plain").unwrap(), None);
        assert!(hfs.open_resource_fork_reader(&mut dev, "/plain").is_err());
        assert!(
            crate::fs::Filesystem::list_xattrs(&mut hfs, &mut dev, std::path::Path::new("/plain"))
                .unwrap()
                .is_empty()
        );
    }

    /// Round-trip: format + populate + flush, then `HfsPlus::open` the
    /// flushed image and add a *second* file via `create_file`, flush
    /// again, and reopen a third time. The second file must be visible
    /// at its path with byte-exact contents, and the original file must
    /// still be intact. Locks down the open-as-writable path used by
    /// `fstool add` on an already-flushed HFS+ image.
    /// The reserved head of an HFS+ volume is bytes 0..1024 plus the
    /// 512-byte volume header at 1024..1536 — one allocation block at
    /// 4 KiB but two at 1 KiB and three at 512 bytes. Laying the
    /// special files out from block 1 regardless put the allocation
    /// bitmap straight on top of the volume header on any volume with
    /// a sub-2-KiB block size. The tail is the mirror case: the
    /// alternate volume header's last 1 KiB spans two 512-byte blocks.
    #[test]
    fn small_block_sizes_do_not_clobber_the_volume_headers() {
        for bs in [512u32, 1024, 2048, 4096] {
            let mut dev = crate::block::MemoryBackend::new(8 * 1024 * 1024);
            let opts = writer::FormatOpts {
                block_size: bs,
                volume_name: format!("BS{bs}"),
                ..writer::FormatOpts::default()
            };
            let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
            let body = b"payload\n".repeat(100);
            hfs.create_file(
                &mut dev,
                "/f.txt",
                &mut std::io::Cursor::new(body.clone()),
                body.len() as u64,
                0o644,
                0,
                0,
                0,
            )
            .unwrap();
            hfs.flush(&mut dev).unwrap();

            let hfs = HfsPlus::open(&mut dev)
                .unwrap_or_else(|e| panic!("block_size {bs}: reopen failed: {e}"));
            assert_eq!(hfs.volume_name, format!("BS{bs}"), "block_size {bs}");
            let mut got = Vec::new();
            std::io::Read::read_to_end(
                &mut hfs.open_file_reader(&mut dev, "/f.txt").unwrap(),
                &mut got,
            )
            .unwrap();
            assert_eq!(got, body, "block_size {bs}");
        }
    }

    /// Listings descend the catalog B-tree to the leaf holding
    /// `(cnid, "")` instead of walking from the first leaf. The
    /// entries of a directory whose CNID sorts late must still come
    /// back complete — including the boundary cases of a child that is
    /// the very first record of a leaf and one that is the very last.
    #[test]
    fn list_descends_to_the_right_leaf() {
        let mut dev = crate::block::MemoryBackend::new(16 * 1024 * 1024);
        let opts = writer::FormatOpts {
            catalog_nodes: 64,
            ..writer::FormatOpts::default()
        };
        let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
        // Several sibling directories so the catalog spans many leaves
        // and the interesting parent is nowhere near the first one.
        for d in 0..8 {
            hfs.create_dir(&mut dev, &format!("/d{d}"), 0o755, 0, 0, 0)
                .unwrap();
            for i in 0..40 {
                hfs.create_file(
                    &mut dev,
                    &format!("/d{d}/f{i:03}.txt"),
                    &mut std::io::Cursor::new(b"x".to_vec()),
                    1,
                    0o644,
                    0,
                    0,
                    0,
                )
                .unwrap();
            }
        }
        hfs.flush(&mut dev).unwrap();

        let hfs = HfsPlus::open(&mut dev).unwrap();
        assert!(
            hfs.catalog.header.tree_depth >= 2,
            "test needs a multi-level catalog"
        );
        for d in 0..8 {
            let names: Vec<String> = hfs
                .list_path(&mut dev, &format!("/d{d}"))
                .unwrap()
                .into_iter()
                .map(|e| e.name)
                .collect();
            assert_eq!(names.len(), 40, "/d{d} listing is short: {names:?}");
            assert!(names.contains(&"f000.txt".to_string()));
            assert!(names.contains(&"f039.txt".to_string()));
        }
        assert_eq!(hfs.list_path(&mut dev, "/").unwrap().len(), 8);
    }

    /// Build an unjournaled volume with `dirs` directories of `files`
    /// one-byte files each, flushed, so the catalog spans many leaves.
    fn many_file_volume(dirs: usize, files: usize) -> MemoryBackend {
        let mut dev = MemoryBackend::new(32 * 1024 * 1024);
        let opts = writer::FormatOpts {
            // Small nodes: more leaves (and index levels) per record.
            node_size: 4096,
            catalog_nodes: 64,
            ..writer::FormatOpts::default()
        };
        let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
        for d in 0..dirs {
            hfs.create_dir(&mut dev, &format!("/d{d}"), 0o755, 0, 0, 0)
                .unwrap();
            for i in 0..files {
                hfs.create_file(
                    &mut dev,
                    &format!("/d{d}/f{i:03}.txt"),
                    &mut std::io::Cursor::new(vec![b'a' + (i % 26) as u8]),
                    1,
                    0o644,
                    0,
                    0,
                    0,
                )
                .unwrap();
            }
        }
        hfs.flush(&mut dev).unwrap();
        dev
    }

    /// Count the catalog's leaf nodes by walking the chain uncached.
    fn catalog_leaf_nodes(hfs: &HfsPlus, dev: &mut dyn BlockDevice) -> usize {
        let ns = u32::from(hfs.catalog.header.node_size);
        let mut idx = hfs.catalog.header.first_leaf_node;
        let mut n = 0;
        while idx != 0 {
            let node = btree::read_node(dev, &hfs.catalog.fork, idx, ns).unwrap();
            idx = btree::NodeDescriptor::decode(&node).unwrap().f_link;
            n += 1;
        }
        n
    }

    /// Path lookups descend root → index → leaf; with the catalog node
    /// cache a repeated lookup of a recently used path costs no device
    /// reads at all, and a cold lookup reads each index node only once.
    #[test]
    fn repeated_path_lookups_hit_the_node_cache() {
        use btree::counting::CountingDev;
        let mut dev = CountingDev::new(many_file_volume(8, 40));
        let hfs = HfsPlus::open(&mut dev).unwrap();
        assert!(
            hfs.catalog.header.tree_depth >= 2,
            "need a multi-level tree"
        );
        // Four paths: at most 1 + 4 distinct leaves, within the leaf ring.
        let paths: Vec<String> = (0..4).map(|d| format!("/d{d}/f017.txt")).collect();

        // Uncached baseline: every lookup reads root..leaf for each component.
        dev.reset();
        for p in &paths {
            let parts = split_path(p);
            let mut cnid = ROOT_FOLDER_ID;
            for part in parts {
                let key = CatalogKey {
                    parent_id: cnid,
                    name: unicode::component_to_unistr(part).unwrap(),
                    encoded_len: 0,
                };
                match hfs.catalog.lookup(&mut dev, &key).unwrap().unwrap() {
                    CatalogRecord::Folder(f) => cnid = f.folder_id,
                    CatalogRecord::File(f) => assert_eq!(f.data_fork.logical_size, 1),
                    CatalogRecord::Thread(_) => panic!("thread record"),
                }
            }
        }
        let uncached = dev.reads;

        dev.reset();
        for p in &paths {
            assert_eq!(hfs.file_size(&mut dev, p).unwrap(), 1);
        }
        let cold = dev.reads;
        assert!(
            cold < uncached,
            "cold cached pass ({cold} reads) should beat uncached ({uncached})"
        );

        dev.reset();
        for p in &paths {
            assert_eq!(hfs.file_size(&mut dev, p).unwrap(), 1);
        }
        assert_eq!(dev.reads, 0, "warm lookups should be served from the cache");

        // Content still reads back correctly through the cached lookups.
        let mut body = Vec::new();
        hfs.open_file_reader(&mut dev, "/d3/f017.txt")
            .unwrap()
            .read_to_end(&mut body)
            .unwrap();
        assert_eq!(body, vec![b'a' + 17]);
    }

    /// The writable open walks every catalog leaf; consecutive leaves are
    /// read in growing windows instead of one device read per node.
    #[test]
    fn open_reads_the_catalog_leaf_chain_in_windows() {
        use btree::counting::CountingDev;
        let mut dev = CountingDev::new(many_file_volume(16, 150));
        let leaves = {
            let hfs = HfsPlus::open(&mut dev).unwrap();
            catalog_leaf_nodes(&hfs, &mut dev)
        };
        assert!(leaves >= 100, "want a big catalog, got {leaves} leaves");

        dev.reset();
        let hfs = HfsPlus::open(&mut dev).unwrap();
        let reads = dev.reads;
        assert!(
            reads < 40,
            "open issued {reads} reads for a {leaves}-leaf catalog"
        );
        // Every record made it into the writer's in-memory catalog: the
        // listings (served from disk) and a write-path lookup agree.
        for d in [0usize, 7, 15] {
            assert_eq!(
                hfs.list_path(&mut dev, &format!("/d{d}")).unwrap().len(),
                150
            );
        }
        let w = hfs.writer.get().unwrap();
        let d15 = w
            .lookup(ROOT_FOLDER_ID, &UniStr::from_str_lossy("d15"))
            .unwrap()
            .1;
        assert!(w.lookup(d15, &UniStr::from_str_lossy("f149.txt")).is_some());
    }

    /// Flushing rewrites the catalog with one device write per contiguous
    /// run of nodes, not one per node; a one-block file is a single write.
    #[test]
    fn flush_coalesces_btree_writes_and_small_files_write_once() {
        use btree::counting::CountingDev;
        let mut dev = CountingDev::new(many_file_volume(16, 150));
        let mut hfs = HfsPlus::open(&mut dev).unwrap();
        let leaves = catalog_leaf_nodes(&hfs, &mut dev);
        assert!(leaves >= 100, "want a big catalog, got {leaves} leaves");

        dev.reset();
        hfs.create_file(
            &mut dev,
            "/d3/new.txt",
            &mut std::io::Cursor::new(b"hello".to_vec()),
            5,
            0o644,
            0,
            0,
            0,
        )
        .unwrap();
        assert_eq!(dev.writes, 1, "a 5-byte file should take one device write");

        dev.reset();
        hfs.flush(&mut dev).unwrap();
        let writes = dev.writes;
        assert!(
            writes < 24,
            "flush issued {writes} writes for a {leaves}-leaf catalog"
        );

        let hfs = HfsPlus::open(&mut dev).unwrap();
        let mut body = Vec::new();
        hfs.open_file_reader(&mut dev, "/d3/new.txt")
            .unwrap()
            .read_to_end(&mut body)
            .unwrap();
        assert_eq!(body, b"hello");
        assert_eq!(hfs.list_path(&mut dev, "/d3").unwrap().len(), 151);
    }

    /// `flush` rewrites the extents-overflow tree; the handle must pick
    /// up its new header. A fragmented file written after `format` needs
    /// overflow records that only exist in the flushed tree, so reading
    /// it back on the same handle fails against the stale (empty) header.
    #[test]
    fn overflow_lookup_after_flush_sees_the_rewritten_tree() {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let mut hfs = HfsPlus::format(&mut dev, &writer::FormatOpts::default()).unwrap();
        let bs = hfs.block_size() as usize;
        let mk = |hfs: &mut HfsPlus, dev: &mut MemoryBackend, p: &str, data: &[u8]| {
            hfs.create_file(
                dev,
                p,
                &mut std::io::Cursor::new(data.to_vec()),
                data.len() as u64,
                0o644,
                0,
                0,
                0,
            )
            .unwrap();
        };
        for i in 0..21 {
            mk(&mut hfs, &mut dev, &format!("/s{i:02}"), &vec![7u8; bs]);
        }
        // Use up the rest of the volume, then punch ten one-block holes:
        // a nine-block file has to take nine separate extents.
        let fill = hfs.free_bytes();
        hfs.create_file(
            &mut dev,
            "/filler",
            &mut std::io::repeat(0).take(fill),
            fill,
            0o644,
            0,
            0,
            0,
        )
        .unwrap();
        for i in (1..21).step_by(2) {
            hfs.remove(&mut dev, &format!("/s{i:02}")).unwrap();
        }
        let body: Vec<u8> = (0..9 * bs as u32).map(|i| (i % 251) as u8).collect();
        mk(&mut hfs, &mut dev, "/frag", &body);
        assert!(
            !hfs.writer.get().unwrap().overflow_extents.is_empty(),
            "the file should spill into extents-overflow records"
        );

        hfs.flush(&mut dev).unwrap();
        let mut got = Vec::new();
        hfs.open_file_reader(&mut dev, "/frag")
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        assert!(got == body, "fragmented file read back wrong after flush");

        // A second flush (tree rewritten again) and a fresh open agree.
        hfs.flush(&mut dev).unwrap();
        got.clear();
        hfs.open_file_reader(&mut dev, "/frag")
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        assert!(got == body);
        let hfs = HfsPlus::open_lazy(&mut dev).unwrap();
        got.clear();
        hfs.open_file_reader(&mut dev, "/frag")
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        assert!(got == body);
    }

    /// `open_lazy` + a few lookups reads only the nodes those lookups
    /// touch, not the whole catalog the eager `open` loads; the first
    /// mutation loads the writer state and behaves as on an eager handle.
    #[test]
    fn lazy_open_reads_only_what_lookups_need() {
        use crate::fs::Filesystem;
        use btree::counting::CountingDev;
        let mut dev = CountingDev::new(many_file_volume(16, 150));
        let (leaves, node_size) = {
            let hfs = HfsPlus::open(&mut dev).unwrap();
            (
                catalog_leaf_nodes(&hfs, &mut dev),
                u64::from(hfs.catalog.header.node_size),
            )
        };
        assert!(leaves >= 100, "want a big catalog, got {leaves} leaves");

        dev.reset();
        let _eager = HfsPlus::open(&mut dev).unwrap();
        let eager_bytes = dev.read_bytes;
        assert!(eager_bytes >= leaves as u64 * node_size);

        dev.reset();
        let mut hfs = HfsPlus::open_lazy(&mut dev).unwrap();
        assert!(hfs.writer.get().is_none());
        assert_eq!(hfs.file_size(&mut dev, "/d7/f100.txt").unwrap(), 1);
        assert_eq!(hfs.list_path(&mut dev, "/d3").unwrap().len(), 150);
        let mut body = Vec::new();
        hfs.open_file_reader(&mut dev, "/d12/f042.txt")
            .unwrap()
            .read_to_end(&mut body)
            .unwrap();
        assert_eq!(body, vec![b'a' + 42 % 26]);
        let attrs = Filesystem::getattr(&mut hfs, &mut dev, std::path::Path::new("/d5")).unwrap();
        assert_eq!(attrs.kind, crate::fs::EntryKind::Dir);
        // Trait `open` is the lazy one too.
        let _ = <HfsPlus as crate::fs::FilesystemFactory>::open(&mut dev).unwrap();
        assert!(
            hfs.writer.get().is_none(),
            "reads must not load writer state"
        );
        let (reads, bytes) = (dev.reads, dev.read_bytes);
        assert!(
            reads <= 80 && bytes <= 64 * node_size && bytes * 2 < eager_bytes,
            "lazy open + lookups: {reads} reads, {bytes} bytes \
             (eager open alone: {eager_bytes} bytes, {leaves} leaves)"
        );

        // Device-less accessors need the state; loading it makes them work.
        assert!(hfs.entry_info("/d3").is_err());
        hfs.load_writer_state(&mut dev).unwrap();
        let d3 = hfs.entry_info("/d3").unwrap().cnid;
        let dirs = hfs.list_path(&mut dev, "/").unwrap();
        assert_eq!(dirs.iter().filter(|e| e.name.starts_with('d')).count(), 16);

        // A mutation on a fresh lazy handle loads the state by itself.
        let mut hfs = HfsPlus::open_lazy(&mut dev).unwrap();
        hfs.create_file(
            &mut dev,
            "/d3/new.txt",
            &mut std::io::Cursor::new(b"hello".to_vec()),
            5,
            0o644,
            0,
            0,
            0,
        )
        .unwrap();
        assert!(hfs.writer.get().is_some());
        hfs.flush(&mut dev).unwrap();
        let hfs = HfsPlus::open(&mut dev).unwrap();
        assert_eq!(hfs.list_path(&mut dev, "/d3").unwrap().len(), 151);
        assert_eq!(hfs.entry_info("/d3").unwrap().cnid, d3);
        assert_eq!(hfs.file_size(&mut dev, "/d3/new.txt").unwrap(), 5);
    }

    /// Reading xattrs and resource forks on a lazily opened handle (what
    /// copying a tree out with its metadata does) reads the record and the
    /// attributes B-tree through the node caches, not the whole catalog.
    #[test]
    fn lazy_xattr_and_fork_reads_skip_the_catalog_load() {
        use crate::fs::Filesystem;
        use btree::counting::CountingDev;
        let mut mem = many_file_volume(16, 150);
        let rsrc: Vec<u8> = (0..5000u32).map(|i| (i % 249) as u8).collect();
        {
            let mut hfs = HfsPlus::open(&mut mem).unwrap();
            for d in 0..16 {
                let v = format!("v{d}");
                hfs.set_xattr(&mut mem, &format!("/d{d}/f007.txt"), "user.k", v.as_bytes())
                    .unwrap();
            }
            hfs.write_resource_fork(&mut mem, "/d9/f001.txt", &mut &rsrc[..], 5000)
                .unwrap();
            hfs.flush(&mut mem).unwrap();
        }
        let mut dev = CountingDev::new(mem);
        let node_size = {
            let hfs = HfsPlus::open(&mut dev).unwrap();
            assert!(catalog_leaf_nodes(&hfs, &mut dev) >= 100);
            u64::from(hfs.catalog.header.node_size)
        };
        dev.reset();
        let _eager = HfsPlus::open(&mut dev).unwrap();
        let eager_bytes = dev.read_bytes;

        dev.reset();
        let mut hfs = HfsPlus::open_lazy(&mut dev).unwrap();
        let p = std::path::Path::new("/d3/f007.txt");
        let pairs = Filesystem::list_xattrs(&mut hfs, &mut dev, p).unwrap();
        assert_eq!(pairs.len(), 1);
        assert_eq!(
            (pairs[0].name.as_str(), &pairs[0].value[..]),
            ("user.k", &b"v3"[..])
        );
        assert_eq!(
            hfs.get_xattr(&mut dev, "/d12/f007.txt", "user.k")
                .unwrap()
                .unwrap(),
            b"v12"
        );
        assert_eq!(
            hfs.get_xattr(&mut dev, "/d12/f008.txt", "user.k").unwrap(),
            None
        );
        assert!(
            Filesystem::list_xattrs(&mut hfs, &mut dev, std::path::Path::new("/d2/f100.txt"))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            hfs.resource_fork_size(&mut dev, "/d9/f001.txt").unwrap(),
            Some(5000)
        );
        let mut got = Vec::new();
        hfs.open_resource_fork_reader(&mut dev, "/d9/f001.txt")
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        assert!(got == rsrc);
        assert!(
            hfs.writer.get().is_none(),
            "reads must not load writer state"
        );
        let (reads, bytes) = (dev.reads, dev.read_bytes);
        assert!(
            reads <= 80 && bytes <= 64 * node_size && bytes * 2 < eager_bytes,
            "lazy xattr / fork reads: {reads} reads, {bytes} bytes \
             (eager open alone: {eager_bytes} bytes)"
        );
    }

    #[test]
    fn reopen_writable_round_trip_add_file() {
        let mut dev = crate::block::MemoryBackend::new(8 * 1024 * 1024);
        let opts = writer::FormatOpts::default();

        // 1. Format + write one file + flush.
        let first = b"first file from format() pass\n".repeat(4);
        {
            let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
            let mut src = std::io::Cursor::new(&first);
            hfs.create_file(
                &mut dev,
                "/first.txt",
                &mut src,
                first.len() as u64,
                0o644,
                0,
                0,
                0,
            )
            .unwrap();
            hfs.flush(&mut dev).unwrap();
        }

        // 2. Re-open the flushed image and verify the existing file is
        //    readable AND that the handle reports mutation capability.
        //    Then add a second file and flush.
        let second = b"second file added after reopen\n".repeat(7);
        {
            let mut hfs = HfsPlus::open(&mut dev).unwrap();
            // Default Filesystem::mutation_capability is Mutable; verify
            // HFS+ doesn't override to a more restrictive value.
            let cap = <HfsPlus as crate::fs::Filesystem>::mutation_capability(&hfs);
            assert_eq!(
                cap,
                crate::fs::MutationCapability::Mutable,
                "freshly-opened HFS+ must advertise Mutable"
            );

            // Existing file still readable.
            let mut r = hfs.open_file_reader(&mut dev, "/first.txt").unwrap();
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut r, &mut buf).unwrap();
            assert_eq!(buf, first, "existing file content survives reopen");
            drop(r);

            // Add a second file via the writer state reconstructed in open().
            let mut src = std::io::Cursor::new(&second);
            hfs.create_file(
                &mut dev,
                "/second.txt",
                &mut src,
                second.len() as u64,
                0o644,
                0,
                0,
                0,
            )
            .unwrap();
            hfs.flush(&mut dev).unwrap();
        }

        // 3. Re-open again and verify BOTH files exist with correct bytes.
        let hfs = HfsPlus::open(&mut dev).unwrap();
        let entries = hfs.list_path(&mut dev, "/").unwrap();
        let names: std::collections::BTreeSet<&str> =
            entries.iter().map(|e| e.name.as_str()).collect();
        assert!(
            names.contains("first.txt"),
            "first.txt missing after reopen; got {names:?}"
        );
        assert!(
            names.contains("second.txt"),
            "second.txt missing after reopen; got {names:?}"
        );

        let size = hfs.file_size(&mut dev, "/second.txt").unwrap();
        assert_eq!(size, second.len() as u64);
        let mut r = hfs.open_file_reader(&mut dev, "/second.txt").unwrap();
        let mut got = Vec::new();
        std::io::Read::read_to_end(&mut r, &mut got).unwrap();
        assert_eq!(got, second, "second.txt bytes survive a second reopen");

        let mut r = hfs.open_file_reader(&mut dev, "/first.txt").unwrap();
        let mut got = Vec::new();
        std::io::Read::read_to_end(&mut r, &mut got).unwrap();
        assert_eq!(got, first, "first.txt bytes still intact");
    }

    /// Round-trip: reopen a flushed image, `remove` an existing entry,
    /// flush, reopen — the entry must be gone and its blocks freed. Locks
    /// down the open-as-writable path used by `fstool rm`.
    #[test]
    fn reopen_writable_round_trip_remove_file() {
        let mut dev = crate::block::MemoryBackend::new(8 * 1024 * 1024);
        let opts = writer::FormatOpts::default();

        let payload = b"goodbye, cruel world\n".repeat(16);
        {
            let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
            let mut src = std::io::Cursor::new(&payload);
            hfs.create_file(
                &mut dev,
                "/doomed.txt",
                &mut src,
                payload.len() as u64,
                0o644,
                0,
                0,
                0,
            )
            .unwrap();
            hfs.create_file(
                &mut dev,
                "/keeper.txt",
                &mut std::io::Cursor::new(b"keep me\n"),
                8,
                0o644,
                0,
                0,
                0,
            )
            .unwrap();
            hfs.flush(&mut dev).unwrap();
        }

        let free_before;
        {
            let mut hfs = HfsPlus::open(&mut dev).unwrap();
            free_before = hfs.volume_header.free_blocks;
            hfs.remove(&mut dev, "/doomed.txt").unwrap();
            hfs.flush(&mut dev).unwrap();
        }

        let hfs = HfsPlus::open(&mut dev).unwrap();
        let entries = hfs.list_path(&mut dev, "/").unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(
            !names.contains(&"doomed.txt"),
            "doomed.txt should be gone after remove + reopen, got {names:?}"
        );
        assert!(
            names.contains(&"keeper.txt"),
            "keeper.txt should still exist, got {names:?}"
        );

        // The data blocks the removed file owned should be reclaimed.
        // payload is len-bytes spread across ceil(len / block_size) blocks.
        let bs = hfs.block_size() as u64;
        let freed_blocks = (payload.len() as u64).div_ceil(bs) as u32;
        assert!(
            hfs.volume_header.free_blocks >= free_before + freed_blocks,
            "expected at least {freed_blocks} more free blocks after remove \
             (before={free_before}, after={})",
            hfs.volume_header.free_blocks
        );
    }

    /// `Filesystem::open_file_rw` on a non-journaled image: full
    /// round-trip — open existing file, patch a byte range in the
    /// middle, `sync`, drop the handle, reopen, verify the patch is
    /// present and the surrounding bytes are intact.
    #[test]
    fn open_file_rw_round_trip_non_journaled() {
        use crate::fs::{Filesystem, OpenFlags};
        use std::io::{Read, Seek, SeekFrom, Write};

        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = writer::FormatOpts::default();
        let payload: Vec<u8> = (0..16 * 1024).map(|i| (i & 0xFF) as u8).collect();

        {
            let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
            let mut src = std::io::Cursor::new(&payload);
            hfs.create_file(
                &mut dev,
                "/edit.bin",
                &mut src,
                payload.len() as u64,
                0o644,
                0,
                0,
                0,
            )
            .unwrap();
            hfs.flush(&mut dev).unwrap();
        }

        // Reopen, patch.
        {
            let mut hfs = HfsPlus::open(&mut dev).unwrap();
            let mut h = hfs
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/edit.bin"),
                    OpenFlags::default(),
                    None,
                )
                .unwrap();
            assert_eq!(h.len(), payload.len() as u64);
            h.seek(SeekFrom::Start(4096)).unwrap();
            h.write_all(b"PATCHED_RANGE").unwrap();
            h.sync().unwrap();
            drop(h);
        }

        // Reopen, verify.
        {
            let hfs = HfsPlus::open(&mut dev).unwrap();
            let mut r = hfs.open_file_reader(&mut dev, "/edit.bin").unwrap();
            let mut got = Vec::new();
            r.read_to_end(&mut got).unwrap();
            assert_eq!(got.len(), payload.len());
            assert_eq!(&got[..4096], &payload[..4096], "head unchanged");
            assert_eq!(&got[4096..4096 + 13], b"PATCHED_RANGE", "patch is present");
            assert_eq!(&got[4096 + 13..], &payload[4096 + 13..], "tail unchanged");
        }
    }

    /// Same round-trip as the non-journaled test but on an image
    /// formatted with the journal stub enabled. After Path A's commit
    /// sequence (write tx → advance end → apply blocks → advance
    /// start) the journal is back to `start == end`, so a subsequent
    /// open sees no replay work and treats the volume as clean.
    #[test]
    fn open_file_rw_round_trip_journaled() {
        use crate::fs::{Filesystem, OpenFlags};
        use std::io::{Read, Seek, SeekFrom, Write};

        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = writer::FormatOpts {
            journaled: true,
            ..writer::FormatOpts::default()
        };
        let payload: Vec<u8> = (0..8 * 1024).map(|i| (i & 0xFF) as u8).collect();

        {
            let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
            let mut src = std::io::Cursor::new(&payload);
            hfs.create_file(
                &mut dev,
                "/jrnl.bin",
                &mut src,
                payload.len() as u64,
                0o644,
                0,
                0,
                0,
            )
            .unwrap();
            hfs.flush(&mut dev).unwrap();
        }

        // Reopen + patch via the FileHandle API.
        {
            let mut hfs = HfsPlus::open(&mut dev).unwrap();
            assert_ne!(
                hfs.volume_header.attributes & writer::VOL_ATTR_JOURNALED,
                0,
                "journaled bit must survive reopen"
            );
            let mut h = hfs
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/jrnl.bin"),
                    OpenFlags::default(),
                    None,
                )
                .unwrap();
            h.seek(SeekFrom::Start(2048)).unwrap();
            h.write_all(b"journal-bypass").unwrap();
            h.sync().unwrap();
        }

        // Verify the data survived and the journal header is still clean.
        {
            let hfs = HfsPlus::open(&mut dev).unwrap();
            let mut r = hfs.open_file_reader(&mut dev, "/jrnl.bin").unwrap();
            let mut got = Vec::new();
            r.read_to_end(&mut got).unwrap();
            assert_eq!(got.len(), payload.len());
            assert_eq!(&got[..2048], &payload[..2048]);
            assert_eq!(&got[2048..2048 + 14], b"journal-bypass");
            assert_eq!(&got[2048 + 14..], &payload[2048 + 14..]);
        }

        // Inspect the journal header directly: start MUST equal end
        // (Path A leaves the journal sealed once the transaction is
        // applied). The journal header lives at the start of the
        // journal buffer; the JournalInfoBlock at byte 12 of the
        // volume header tells us where the buffer starts.
        let mut vh_buf = [0u8; 512];
        dev.read_at(volume_header::VOLUME_HEADER_OFFSET, &mut vh_buf)
            .unwrap();
        let info_block = u32::from_be_bytes(vh_buf[12..16].try_into().unwrap());
        let bs = u32::from_be_bytes(vh_buf[40..44].try_into().unwrap());
        assert_ne!(info_block, 0);
        let info_off = u64::from(info_block) * u64::from(bs);
        let mut info = [0u8; 52];
        dev.read_at(info_off, &mut info).unwrap();
        let jbuf_off = u64::from_be_bytes(info[36..44].try_into().unwrap());
        let mut hdr = [0u8; 24];
        dev.read_at(jbuf_off, &mut hdr).unwrap();
        let start = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
        let end = u64::from_be_bytes(hdr[16..24].try_into().unwrap());
        assert_eq!(
            start, end,
            "Path A requires the journal to be sealed (start == end) \
             after a successful sync (start={start:#x}, end={end:#x})"
        );
    }

    /// Simulate a crash mid-sync: commit a journal transaction (so
    /// `end` is advanced and the user data is on disk), then forcibly
    /// rewind `start` so the on-disk journal claims unreplayed work,
    /// and corrupt the user data so we can confirm replay reapplies
    /// it. The next open_file_rw must drain the journal and produce
    /// the post-sync contents.
    #[test]
    fn open_file_rw_replays_dirty_journal_on_open() {
        use crate::fs::{Filesystem, OpenFlags};
        use std::io::{Read, Seek, SeekFrom, Write};

        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = writer::FormatOpts {
            journaled: true,
            ..writer::FormatOpts::default()
        };
        let payload = b"original\n".repeat(64);
        {
            let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
            let mut src = std::io::Cursor::new(&payload);
            hfs.create_file(
                &mut dev,
                "/replay.bin",
                &mut src,
                payload.len() as u64,
                0o644,
                0,
                0,
                0,
            )
            .unwrap();
            hfs.flush(&mut dev).unwrap();
        }

        // Round 1: do a journaled write — sync persists everything.
        // Capture the journal `start`/`end` afterwards so we can roll
        // `start` back to simulate a crash that lost step 4 of the
        // commit sequence.
        let (jbuf_off, sealed_start, sealed_end) = {
            let mut hfs = HfsPlus::open(&mut dev).unwrap();
            {
                let mut h = hfs
                    .open_file_rw(
                        &mut dev,
                        std::path::Path::new("/replay.bin"),
                        OpenFlags::default(),
                        None,
                    )
                    .unwrap();
                h.seek(SeekFrom::Start(64)).unwrap();
                h.write_all(b"REPLAYED-DATA-FROM-JOURNAL").unwrap();
                h.sync().unwrap();
            }
            // Sneak a peek at the journal header.
            let mut vh_buf = [0u8; 512];
            dev.read_at(volume_header::VOLUME_HEADER_OFFSET, &mut vh_buf)
                .unwrap();
            let info_block = u32::from_be_bytes(vh_buf[12..16].try_into().unwrap());
            let bs = u32::from_be_bytes(vh_buf[40..44].try_into().unwrap());
            let info_off = u64::from(info_block) * u64::from(bs);
            let mut info = [0u8; 52];
            dev.read_at(info_off, &mut info).unwrap();
            let jbuf_off = u64::from_be_bytes(info[36..44].try_into().unwrap());
            let mut hdr = [0u8; 24];
            dev.read_at(jbuf_off, &mut hdr).unwrap();
            let s = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
            let e = u64::from_be_bytes(hdr[16..24].try_into().unwrap());
            assert_eq!(s, e, "post-sync the journal must be clean");
            (jbuf_off, s, e)
        };
        assert_eq!(sealed_start, sealed_end);

        // Simulate the crash by rewinding the on-disk `start` past
        // the existing transaction. Replay must re-apply it (which is
        // a no-op since the user data is already on disk) and leave
        // the journal clean again.
        {
            let hfs = HfsPlus::open(&mut dev).unwrap();
            let mut got = Vec::new();
            hfs.open_file_reader(&mut dev, "/replay.bin")
                .unwrap()
                .read_to_end(&mut got)
                .unwrap();
            assert_eq!(&got[64..64 + 26], b"REPLAYED-DATA-FROM-JOURNAL");
        }
        // Rewind `start` to JHDR_SIZE — the journal-header size we
        // ship at format time (= 512). Now `start != end` and the
        // on-disk transaction is "unapplied" as far as the journal is
        // concerned. We rely on JournalLog::load tolerating a missing
        // checksum recompute because replay only reads start/end.
        let rewound_start: u64 = u64::from(super::journal::JHDR_SIZE);
        // Patch the header in-place (keeping its checksum valid).
        super::journal::rewind_start_for_test(&mut dev, jbuf_off, rewound_start).unwrap();

        // Reopen and open the file for writing. The replay should fire
        // and re-apply the transaction. We then close without writing
        // and confirm the contents are intact.
        {
            let mut hfs = HfsPlus::open(&mut dev).unwrap();
            let h = hfs
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/replay.bin"),
                    OpenFlags::default(),
                    None,
                )
                .unwrap();
            // Reading from the freshly-opened handle should match the
            // journaled contents. The point of the test isn't the
            // bytes — replay already wrote them to disk before we got
            // here — but the journal header itself must now be clean
            // again.
            drop(h);
            let mut hdr = [0u8; 24];
            dev.read_at(jbuf_off, &mut hdr).unwrap();
            let s = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
            let e = u64::from_be_bytes(hdr[16..24].try_into().unwrap());
            assert_eq!(s, e, "replay must leave the journal clean");
        }
    }

    /// Simulate a crash *before* the journal applies its block writes.
    /// We synthesize the state by:
    ///
    ///   1. Doing a real journaled sync (so `end > start` was reached
    ///      and re-equalised).
    ///   2. Rewinding `start` to before the transaction (so the journal
    ///      looks dirty).
    ///   3. Zeroing the user-data block (so the in-place write looks
    ///      lost).
    ///
    /// Then we reopen via [`crate::fs::Filesystem::open_file_rw`] and
    /// verify the journal contents successfully restored the bytes.
    #[test]
    fn replay_on_open_restores_lost_user_data() {
        use crate::fs::{Filesystem, OpenFlags};
        use std::io::{Seek, SeekFrom, Write};

        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = writer::FormatOpts {
            journaled: true,
            ..writer::FormatOpts::default()
        };
        let payload = vec![0xAAu8; 4096];
        {
            let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
            let mut src = std::io::Cursor::new(&payload);
            hfs.create_file(
                &mut dev,
                "/x.bin",
                &mut src,
                payload.len() as u64,
                0o644,
                0,
                0,
                0,
            )
            .unwrap();
            hfs.flush(&mut dev).unwrap();
        }

        // 1. Journaled sync.
        let (jbuf_off, sealed_end) = {
            let mut hfs = HfsPlus::open(&mut dev).unwrap();
            {
                let mut h = hfs
                    .open_file_rw(
                        &mut dev,
                        std::path::Path::new("/x.bin"),
                        OpenFlags::default(),
                        None,
                    )
                    .unwrap();
                h.seek(SeekFrom::Start(0)).unwrap();
                h.write_all(&[0xBBu8; 4096]).unwrap();
                h.sync().unwrap();
            }
            let mut vh_buf = [0u8; 512];
            dev.read_at(volume_header::VOLUME_HEADER_OFFSET, &mut vh_buf)
                .unwrap();
            let info_block = u32::from_be_bytes(vh_buf[12..16].try_into().unwrap());
            let bs = u32::from_be_bytes(vh_buf[40..44].try_into().unwrap());
            let info_off = u64::from(info_block) * u64::from(bs);
            let mut info = [0u8; 52];
            dev.read_at(info_off, &mut info).unwrap();
            let jbuf_off = u64::from_be_bytes(info[36..44].try_into().unwrap());
            let mut hdr = [0u8; 24];
            dev.read_at(jbuf_off, &mut hdr).unwrap();
            let e = u64::from_be_bytes(hdr[16..24].try_into().unwrap());
            (jbuf_off, e)
        };

        // 2. Find the file's first data block to corrupt it.
        let dev_off_block0 = {
            let hfs = HfsPlus::open(&mut dev).unwrap();
            let CatalogRecord::File(f) = hfs.lookup_path(&mut dev, "/x.bin").unwrap() else {
                panic!("expected file");
            };
            // Read the file record's first inline extent: stored at
            // raw_body[88..96] (start_block, block_count). We grab the
            // run from the writer instead — easier.
            let w = hfs.writer.get().unwrap();
            let body = w
                .catalog
                .get(&writer::OwnedKey {
                    parent_id: ROOT_FOLDER_ID,
                    name: catalog::UniStr::from_str_lossy("x.bin"),
                })
                .expect("catalog body");
            let sb = u32::from_be_bytes(body[88 + 16..88 + 20].try_into().unwrap()); // first ext start
            assert!(sb > 0, "file must have a real data block");
            let _ = f;
            u64::from(sb) * u64::from(hfs.volume_header.block_size)
        };

        // 3. Zero the user-data block on disk, and rewind start so
        //    the journal looks dirty again.
        dev.write_at(dev_off_block0, &[0u8; 4096]).unwrap();
        let rewound: u64 = u64::from(super::journal::JHDR_SIZE);
        super::journal::rewind_start_for_test(&mut dev, jbuf_off, rewound).unwrap();
        let _ = sealed_end;

        // 4. Reopen — replay should restore the 0xBB pattern.
        {
            let mut hfs = HfsPlus::open(&mut dev).unwrap();
            let h = hfs
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/x.bin"),
                    OpenFlags::default(),
                    None,
                )
                .unwrap();
            drop(h);
        }
        let mut got = [0u8; 4096];
        dev.read_at(dev_off_block0, &mut got).unwrap();
        assert!(
            got.iter().all(|&b| b == 0xBB),
            "replay must have restored the user data"
        );
    }

    /// A handle opened before a journal transaction it then replays (in
    /// `open_file_rw`) must re-read the B-tree headers and the volume
    /// header: the replay grows the catalog from one leaf to an indexed
    /// tree and bumps the next-CNID counter, so the stale root lists only
    /// part of the directory and a stale counter hands out taken CNIDs.
    #[test]
    fn open_file_rw_reloads_headers_after_a_journal_replay() {
        use crate::fs::{Filesystem, OpenFlags};
        let opts = writer::FormatOpts {
            journaled: true,
            node_size: 4096,
            ..writer::FormatOpts::default()
        };
        let mut dev = MemoryBackend::new(16 * 1024 * 1024);
        {
            let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
            hfs.create_file(
                &mut dev,
                "/a.bin",
                &mut std::io::Cursor::new(b"aaaa".to_vec()),
                4,
                0o644,
                0,
                0,
                0,
            )
            .unwrap();
            hfs.flush(&mut dev).unwrap();
        }

        // Handle A reads its headers now, before the transaction exists.
        let mut a = HfsPlus::open_lazy(&mut dev).unwrap();
        assert_eq!(
            a.catalog.header.tree_depth, 1,
            "start from a one-leaf catalog"
        );
        let n0 = a.list_path(&mut dev, "/").unwrap().len();

        // The transaction's content: what another handle's flush of 20 new
        // files leaves on disk (built on a copy of the device).
        let mut later = dev.clone();
        {
            let mut b = HfsPlus::open(&mut later).unwrap();
            for i in 0..20 {
                b.create_file(
                    &mut later,
                    &format!("/n{i:02}"),
                    &mut std::io::empty(),
                    0,
                    0o644,
                    0,
                    0,
                    0,
                )
                .unwrap();
            }
            b.flush(&mut later).unwrap();
            assert!(b.catalog.header.tree_depth >= 2, "need an indexed catalog");
        }
        let vh_later = read_volume_header(&mut later).unwrap();

        // Journal every block that differs (outside the journal buffer)
        // as one transaction, then keep only its ring copy on `dev`: the
        // in-place blocks stay as they were, the journal is dirty.
        let vh0 = read_volume_header(&mut dev).unwrap();
        let mut log = journal::JournalLog::load(&mut dev, &vh0).unwrap().unwrap();
        let (jlo, jhi) = (log.buf_off, log.buf_off + log.buf_size);
        let start0 = log.start;
        let mut journaled = 0u64;
        {
            let (old, new) = (dev.as_slice(), later.as_slice());
            for off in (0..new.len()).step_by(4096) {
                let o = off as u64;
                if o + 4096 > jlo && o < jhi {
                    continue;
                }
                if old[off..off + 4096] != new[off..off + 4096] {
                    log.add(o, new[off..off + 4096].to_vec());
                    journaled += 4096;
                }
            }
        }
        assert!(journaled > 0);
        assert!(
            journaled + u64::from(journal::BLHDR_SIZE)
                < log.buf_size - u64::from(journal::JHDR_SIZE),
            "the test transaction must fit the ring in one piece ({journaled} bytes)"
        );
        let mut scratch = dev.clone();
        log.commit(&mut scratch).unwrap();
        let ring = scratch.as_slice()[jlo as usize..jhi as usize].to_vec();
        dev.write_at(jlo, &ring).unwrap();
        journal::rewind_start_for_test(&mut dev, jlo, start0).unwrap();
        assert!(
            journal::JournalLog::load(&mut dev, &vh0)
                .unwrap()
                .unwrap()
                .is_dirty()
        );

        // open_file_rw replays it under A.
        {
            let h = a
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/a.bin"),
                    OpenFlags::default(),
                    None,
                )
                .unwrap();
            drop(h);
        }
        {
            // The replay restored `later` everywhere but the journal.
            let (d, l) = (dev.as_slice(), later.as_slice());
            assert!(d[..jlo as usize] == l[..jlo as usize]);
            assert!(d[jhi as usize..] == l[jhi as usize..]);
        }
        assert!(a.catalog.header.tree_depth >= 2, "stale catalog header");
        assert_eq!(a.volume_header.next_catalog_id, vh_later.next_catalog_id);
        let names: Vec<String> = a
            .list_path(&mut dev, "/")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names.len(), n0 + 20, "{names:?}");
        assert_eq!(a.file_size(&mut dev, "/n19").unwrap(), 0);

        // A new entry gets a fresh CNID, and everything survives a reopen.
        a.create_file(
            &mut dev,
            "/z",
            &mut std::io::Cursor::new(b"z".to_vec()),
            1,
            0o644,
            0,
            0,
            0,
        )
        .unwrap();
        a.flush(&mut dev).unwrap();
        let hfs = HfsPlus::open(&mut dev).unwrap();
        let entries = hfs.list_path(&mut dev, "/").unwrap();
        assert_eq!(entries.len(), n0 + 21);
        let cnids: std::collections::BTreeSet<u32> = entries.iter().map(|e| e.inode).collect();
        assert_eq!(cnids.len(), entries.len(), "duplicate CNIDs");
    }

    /// Round-trip on a journaled image, then run `fsck.hfsplus` on the
    /// resulting bytes. Silently skipped when the binary isn't on PATH.
    #[test]
    fn open_file_rw_journaled_passes_fsck_hfsplus() {
        use crate::fs::{Filesystem, OpenFlags};
        use std::io::{Seek, SeekFrom, Write};
        use std::process::Command;

        let fsck = match Command::new("sh")
            .arg("-c")
            .arg("command -v fsck.hfsplus")
            .output()
        {
            Ok(o) if o.status.success() && !o.stdout.is_empty() => {
                String::from_utf8_lossy(&o.stdout).trim().to_string()
            }
            _ => return, // not installed; skip
        };

        let tmp = tempfile::NamedTempFile::new().expect("tmp");
        let path = tmp.path().to_path_buf();
        let total: u64 = 8 * 1024 * 1024;
        // Truncate to the target size.
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        f.set_len(total).unwrap();
        drop(f);

        let mut dev = crate::block::FileBackend::open(&path).unwrap();
        let opts = writer::FormatOpts {
            journaled: true,
            volume_name: "fsckTestVol".into(),
            ..writer::FormatOpts::default()
        };
        let payload: Vec<u8> = (0..16 * 1024).map(|i| (i & 0xFF) as u8).collect();
        {
            let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
            let mut src = std::io::Cursor::new(&payload);
            hfs.create_file(
                &mut dev,
                "/edit.bin",
                &mut src,
                payload.len() as u64,
                0o644,
                0,
                0,
                0,
            )
            .unwrap();
            hfs.flush(&mut dev).unwrap();
        }
        {
            let mut hfs = HfsPlus::open(&mut dev).unwrap();
            let mut h = hfs
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/edit.bin"),
                    OpenFlags::default(),
                    None,
                )
                .unwrap();
            h.seek(SeekFrom::Start(8192)).unwrap();
            h.write_all(b"journal-test-payload").unwrap();
            h.sync().unwrap();
        }
        crate::block::BlockDevice::sync(&mut dev).unwrap();
        drop(dev);

        let out = Command::new(&fsck)
            .arg("-fn")
            .arg(&path)
            .output()
            .expect("run fsck.hfsplus");
        // fsck.hfsplus returns 0 on a clean volume.
        assert!(
            out.status.success(),
            "fsck.hfsplus failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }

    /// A `set_attrs` chmod must leave the on-disk image structurally
    /// clean: format → create file → chmod 0o600 + chown + mtime →
    /// flush → run `fsck.hfsplus -fn`, which must exit 0. Silently
    /// skipped when the binary isn't on PATH. (`fsck` exit 8 is the
    /// "errors found" code we must never produce.)
    #[test]
    fn set_attrs_chmod_passes_fsck_hfsplus() {
        use crate::fs::{Filesystem, SetAttrs};
        use std::process::Command;

        let fsck = match Command::new("sh")
            .arg("-c")
            .arg("command -v fsck.hfsplus")
            .output()
        {
            Ok(o) if o.status.success() && !o.stdout.is_empty() => {
                String::from_utf8_lossy(&o.stdout).trim().to_string()
            }
            _ => return, // not installed; skip
        };

        let tmp = tempfile::NamedTempFile::new().expect("tmp");
        let path = tmp.path().to_path_buf();
        let total: u64 = 8 * 1024 * 1024;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        f.set_len(total).unwrap();
        drop(f);

        let mut dev = crate::block::FileBackend::open(&path).unwrap();
        let opts = writer::FormatOpts {
            volume_name: "chmodVol".into(),
            ..writer::FormatOpts::default()
        };
        let payload: Vec<u8> = (0..4096).map(|i| (i & 0xFF) as u8).collect();
        {
            let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
            let mut src = std::io::Cursor::new(&payload);
            hfs.create_file(
                &mut dev,
                "/chmod.bin",
                &mut src,
                payload.len() as u64,
                0o644,
                0,
                0,
                0,
            )
            .unwrap();
            hfs.flush(&mut dev).unwrap();
        }
        {
            let mut hfs = HfsPlus::open(&mut dev).unwrap();
            Filesystem::set_attrs(
                &mut hfs,
                &mut dev,
                std::path::Path::new("/chmod.bin"),
                SetAttrs {
                    mode: Some(0o600),
                    uid: Some(501),
                    gid: Some(20),
                    mtime: Some(1_700_000_000),
                    ..Default::default()
                },
            )
            .unwrap();
            hfs.flush(&mut dev).unwrap();
        }
        crate::block::BlockDevice::sync(&mut dev).unwrap();
        drop(dev);

        let out = Command::new(&fsck)
            .arg("-fn")
            .arg(&path)
            .output()
            .expect("run fsck.hfsplus");
        assert!(
            out.status.success(),
            "fsck.hfsplus reported errors after chmod (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }

    /// Path A for `flush`: when a journaled HFS+ image is reopened and
    /// mutated (creating directories, files, removing files), the
    /// subsequent metadata `flush` must route its writes — catalog
    /// B-tree pages, extents-overflow pages, allocation bitmap, and the
    /// two volume headers — through `JournalLog::commit` rather than
    /// applying them in place. We verify this by:
    ///
    ///   1. Formatting a journaled image with one file.
    ///   2. Reopening it, mutating it (add a directory, add a file,
    ///      remove the original) to dirty multiple metadata regions,
    ///      then calling `flush`.
    ///   3. Snapshotting the journal header (`start == end` post-flush).
    ///   4. Reading the post-flush metadata bytes for both volume
    ///      headers so we can corrupt them on disk and prove replay
    ///      restored them.
    ///   5. Corrupting the primary volume header on disk (zeroing it)
    ///      and rewinding the journal `start` to before the flush
    ///      transaction.
    ///   6. Reopening — the journal replay in `HfsPlus::open` must
    ///      restore the volume-header bytes before the catalog open
    ///      attempts to read them. The mutated directory tree must
    ///      then be readable byte-exact.
    #[test]
    fn flush_routes_metadata_through_journal_on_reopen() {
        let mut dev = crate::block::MemoryBackend::new(8 * 1024 * 1024);
        let opts = writer::FormatOpts {
            journaled: true,
            ..writer::FormatOpts::default()
        };

        // 1. Initial format + a file + flush. The first flush after
        //    format runs through the Direct sink (no on-disk journal
        //    header yet to route through).
        let initial = b"initial-payload\n".repeat(16);
        {
            let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
            let mut src = std::io::Cursor::new(&initial);
            hfs.create_file(
                &mut dev,
                "/initial.bin",
                &mut src,
                initial.len() as u64,
                0o644,
                0,
                0,
                0,
            )
            .unwrap();
            hfs.flush(&mut dev).unwrap();
        }

        // Capture the journal-buffer offset for later poking.
        let jbuf_off = {
            let mut vh_buf = [0u8; 512];
            dev.read_at(volume_header::VOLUME_HEADER_OFFSET, &mut vh_buf)
                .unwrap();
            let info_block = u32::from_be_bytes(vh_buf[12..16].try_into().unwrap());
            let bs = u32::from_be_bytes(vh_buf[40..44].try_into().unwrap());
            assert_ne!(info_block, 0, "journaled volume must have a JIB");
            let info_off = u64::from(info_block) * u64::from(bs);
            let mut info = [0u8; 52];
            dev.read_at(info_off, &mut info).unwrap();
            u64::from_be_bytes(info[36..44].try_into().unwrap())
        };

        // 2. Reopen + mutate + flush. This flush runs through Buffered
        //    sink → JournalLog::commit.
        let new_payload = b"second\n".repeat(32);
        {
            let mut hfs = HfsPlus::open(&mut dev).unwrap();
            // A pre-flush journal must be clean (start == end). The
            // commit machinery in writer::flush relies on that.
            let mut hdr = [0u8; 24];
            dev.read_at(jbuf_off, &mut hdr).unwrap();
            let s = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
            let e = u64::from_be_bytes(hdr[16..24].try_into().unwrap());
            assert_eq!(s, e, "fresh-format flush leaves the journal clean");

            // Multiple mutations: dir + file + remove. This dirties the
            // catalog (always), the bitmap (file allocation + free), and
            // bumps next_cnid (volume header).
            hfs.create_dir(&mut dev, "/added-dir", 0o755, 0, 0, 0)
                .unwrap();
            let mut src = std::io::Cursor::new(&new_payload);
            hfs.create_file(
                &mut dev,
                "/added-file.bin",
                &mut src,
                new_payload.len() as u64,
                0o644,
                0,
                0,
                0,
            )
            .unwrap();
            hfs.remove(&mut dev, "/initial.bin").unwrap();
            hfs.flush(&mut dev).unwrap();
        }

        // 3. Post-flush, the journal must be sealed again (start == end).
        let sealed_end = {
            let mut hdr = [0u8; 24];
            dev.read_at(jbuf_off, &mut hdr).unwrap();
            let s = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
            let e = u64::from_be_bytes(hdr[16..24].try_into().unwrap());
            assert_eq!(
                s, e,
                "Path A for flush requires the journal to seal post-commit"
            );
            e
        };
        assert!(
            sealed_end > u64::from(journal::JHDR_SIZE),
            "the post-mutation flush must have advanced the journal end \
             cursor past the initial JHDR_SIZE — got {sealed_end:#x}"
        );

        // 4. Sanity check that the live image (after the flush, before
        //    corruption) reports the mutations.
        {
            let hfs = HfsPlus::open(&mut dev).unwrap();
            let entries = hfs.list_path(&mut dev, "/").unwrap();
            let names: std::collections::BTreeSet<&str> =
                entries.iter().map(|e| e.name.as_str()).collect();
            assert!(names.contains("added-dir"));
            assert!(names.contains("added-file.bin"));
            assert!(
                !names.contains("initial.bin"),
                "removed file must be gone post-flush; got {names:?}"
            );
        }

        // 5. Corrupt the catalog file's on-disk blocks and the
        //    allocation bitmap, then rewind `start` so the journal
        //    looks dirty. The journal entry from the flush above
        //    carries a copy of those bytes — replay must restore them
        //    on the next open.
        //
        // We deliberately do NOT corrupt the volume header itself: the
        // VH at offset 1024 is needed by `read_volume_header` to find
        // the JournalInfoBlock before replay can run. The VH is still
        // covered by the journal transaction (so it would be restored
        // anyway in production), but corrupting it here would block us
        // from reading the JIB pointer.
        let (cat_off, cat_len, bm_off, bm_len) = {
            let hfs = HfsPlus::open(&mut dev).unwrap();
            let bs = u64::from(hfs.volume_header.block_size);
            let cat = hfs.volume_header.catalog_file.extents[0];
            let bm = hfs.volume_header.allocation_file.extents[0];
            (
                u64::from(cat.start_block) * bs,
                u64::from(cat.block_count) * bs,
                u64::from(bm.start_block) * bs,
                u64::from(bm.block_count) * bs,
            )
        };
        // Zero the catalog and bitmap so the on-disk structures are
        // unusable without replay.
        let zeros_cat = vec![0u8; cat_len as usize];
        dev.write_at(cat_off, &zeros_cat).unwrap();
        let zeros_bm = vec![0u8; bm_len as usize];
        dev.write_at(bm_off, &zeros_bm).unwrap();
        // Rewind start.
        let rewound: u64 = u64::from(journal::JHDR_SIZE);
        journal::rewind_start_for_test(&mut dev, jbuf_off, rewound).unwrap();

        // Without replay, the catalog is unreadable. With replay, the
        // bytes come back and the catalog opens normally.
        {
            let hfs = HfsPlus::open(&mut dev).unwrap();
            let entries = hfs.list_path(&mut dev, "/").unwrap();
            let names: std::collections::BTreeSet<&str> =
                entries.iter().map(|e| e.name.as_str()).collect();
            assert!(
                names.contains("added-dir"),
                "replay must restore the catalog so the dir is visible; \
                 got {names:?}"
            );
            assert!(
                names.contains("added-file.bin"),
                "replay must restore the catalog so the file is visible; \
                 got {names:?}"
            );
            assert!(
                !names.contains("initial.bin"),
                "removed file must not reappear after replay; got {names:?}"
            );

            // The replayed file's bytes should be intact too.
            let mut r = hfs.open_file_reader(&mut dev, "/added-file.bin").unwrap();
            let mut got = Vec::new();
            std::io::Read::read_to_end(&mut r, &mut got).unwrap();
            assert_eq!(
                got, new_payload,
                "file data referenced by the replayed catalog must match"
            );

            // And the journal must be clean again after replay.
            let mut hdr = [0u8; 24];
            dev.read_at(jbuf_off, &mut hdr).unwrap();
            let s = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
            let e = u64::from_be_bytes(hdr[16..24].try_into().unwrap());
            assert_eq!(s, e, "replay leaves the journal sealed");
        }
    }

    #[test]
    fn open_file_ro_random_seek_hfs_plus() {
        use crate::fs::Filesystem;
        use std::io::{Read, Seek, SeekFrom};

        let mut dev = crate::block::MemoryBackend::new(8 * 1024 * 1024);
        let opts = writer::FormatOpts::default();
        let data: Vec<u8> = (0..6000u32).map(|i| (i & 0xFF) as u8).collect();
        {
            let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
            let mut src = std::io::Cursor::new(&data);
            hfs.create_file(
                &mut dev,
                "/ro.bin",
                &mut src,
                data.len() as u64,
                0o644,
                0,
                0,
                0,
            )
            .unwrap();
            hfs.flush(&mut dev).unwrap();
        }

        let mut hfs = HfsPlus::open(&mut dev).unwrap();
        let mut h = hfs
            .open_file_ro(&mut dev, std::path::Path::new("/ro.bin"))
            .expect("open_file_ro");
        assert_eq!(h.len(), data.len() as u64);
        assert!(!h.is_empty());

        h.seek(SeekFrom::Start(3333)).unwrap();
        let mut buf = [0u8; 96];
        h.read_exact(&mut buf).unwrap();
        assert_eq!(&buf[..], &data[3333..3429]);

        h.seek(SeekFrom::Start(40)).unwrap();
        let mut buf2 = [0u8; 64];
        h.read_exact(&mut buf2).unwrap();
        assert_eq!(&buf2[..], &data[40..104]);
    }

    // ----------------------------------------------------------------
    // HFSCompression (decmpfs) integration tests
    // ----------------------------------------------------------------
    //
    // Our writer doesn't emit an attributes B-tree, so to test the
    // read path we:
    //
    //   1. format + create_file an empty placeholder file;
    //   2. *before* flush, mutate writer state directly to:
    //      - flip UF_COMPRESSED on the file's owner_flags;
    //      - allocate blocks for the attributes file;
    //      - point writer.attributes_file / volume_header.attributes_file
    //        at those blocks;
    //      - for type-4 tests, allocate + register the resource fork's
    //        extents in the on-disk file body too;
    //   3. flush (writes a normal catalog + VH referencing the new
    //      attributes file extents);
    //   4. lay down a synthesized 2-node attributes B-tree (header +
    //      leaf) in the allocated blocks;
    //   5. for type-4 tests, lay down a synthesized resource fork in
    //      its allocated blocks;
    //   6. re-open and read the file — the read path inflates the
    //      decmpfs payload and returns logical bytes.

    /// Build the 16-byte decmpfs header for `compression_type` /
    /// `uncompressed_size` as macOS writes it: little-endian throughout,
    /// so the magic's bytes are "fpmc".
    fn make_decmpfs_header(compression_type: u32, uncompressed_size: u64) -> [u8; 16] {
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&decmpfs::DECMPFS_MAGIC.to_le_bytes());
        hdr[4..8].copy_from_slice(&compression_type.to_le_bytes());
        hdr[8..16].copy_from_slice(&uncompressed_size.to_le_bytes());
        hdr
    }

    /// Construct a single-leaf attributes B-tree containing exactly
    /// one inline-data record for (file_id, "com.apple.decmpfs"). The
    /// returned buffer is two `node_size`-byte nodes back-to-back:
    /// node 0 is the B-tree header node, node 1 is the leaf.
    fn synth_attributes_btree(node_size: u32, file_id: u32, decmpfs_value: &[u8]) -> Vec<u8> {
        use btree::{HEADER_REC_SIZE, KIND_HEADER, KIND_LEAF, NODE_DESCRIPTOR_SIZE};
        let ns = node_size as usize;
        // ----- node 0: header node.
        let mut hdr = vec![0u8; ns];
        // BTNodeDescriptor: kind = header, height = 0, numRecords = 3.
        hdr[8] = KIND_HEADER as u8;
        hdr[9] = 0;
        hdr[10..12].copy_from_slice(&3u16.to_be_bytes());
        // BTHeaderRec at offset 14.
        let h = NODE_DESCRIPTOR_SIZE;
        hdr[h..h + 2].copy_from_slice(&1u16.to_be_bytes()); // tree_depth
        hdr[h + 2..h + 6].copy_from_slice(&1u32.to_be_bytes()); // root_node = leaf
        hdr[h + 6..h + 10].copy_from_slice(&1u32.to_be_bytes()); // leaf_records
        hdr[h + 10..h + 14].copy_from_slice(&1u32.to_be_bytes()); // first_leaf
        hdr[h + 14..h + 18].copy_from_slice(&1u32.to_be_bytes()); // last_leaf
        hdr[h + 18..h + 20].copy_from_slice(&(node_size as u16).to_be_bytes());
        hdr[h + 20..h + 22].copy_from_slice(&264u16.to_be_bytes()); // maxKeyLength
        hdr[h + 22..h + 26].copy_from_slice(&2u32.to_be_bytes()); // total_nodes
        hdr[h + 26..h + 30].copy_from_slice(&0u32.to_be_bytes()); // free_nodes
        hdr[h + 32..h + 36].copy_from_slice(&node_size.to_be_bytes()); // clumpSize
        hdr[h + 36] = 0; // btreeType = HFS+
        hdr[h + 37] = 0xCF; // keyCompareType = case-fold (plain HFS+)
        hdr[h + 38..h + 42].copy_from_slice(&6u32.to_be_bytes()); // big-keys + variable-index
        // Map record fills the rest. Offset table at the tail.
        let user_off = NODE_DESCRIPTOR_SIZE + HEADER_REC_SIZE;
        let map_off = user_off + 128;
        let offsets_table = 2 * 4;
        let free_off = ns - offsets_table;
        let offs = [
            NODE_DESCRIPTOR_SIZE as u16,
            user_off as u16,
            map_off as u16,
            free_off as u16,
        ];
        for (i, &o) in offs.iter().enumerate() {
            let pos = ns - 2 * (i + 1);
            hdr[pos..pos + 2].copy_from_slice(&o.to_be_bytes());
        }
        // Map: nodes 0 and 1 both in use.
        hdr[map_off] = 0b1100_0000;

        // ----- node 1: leaf with one record.
        let name = "com.apple.decmpfs";
        let name_units: Vec<u16> = name.encode_utf16().collect();
        let name_len = name_units.len();
        // Key bytes.
        let mut key_buf = Vec::new();
        let key_payload_len = 12 + 2 * name_len;
        key_buf.extend_from_slice(&(key_payload_len as u16).to_be_bytes());
        key_buf.extend_from_slice(&0u16.to_be_bytes()); // pad
        key_buf.extend_from_slice(&file_id.to_be_bytes());
        key_buf.extend_from_slice(&0u32.to_be_bytes()); // start_block
        key_buf.extend_from_slice(&(name_len as u16).to_be_bytes());
        for u in &name_units {
            key_buf.extend_from_slice(&u.to_be_bytes());
        }
        // Pad key to even (already is — 14 + 2*N).
        // Record body: inline-data.
        let mut body = Vec::new();
        body.extend_from_slice(&attributes::REC_INLINE_DATA.to_be_bytes());
        body.extend_from_slice(&[0u8; 8]); // reserved[2]
        body.extend_from_slice(&(decmpfs_value.len() as u32).to_be_bytes());
        body.extend_from_slice(decmpfs_value);

        let rec = [key_buf.clone(), body.clone()].concat();
        let mut leaf = vec![0u8; ns];
        leaf[8] = KIND_LEAF as u8;
        leaf[9] = 1; // height
        leaf[10..12].copy_from_slice(&1u16.to_be_bytes());
        // Record at the start of the data area.
        let start = NODE_DESCRIPTOR_SIZE;
        let end = start + rec.len();
        assert!(end <= ns - 4, "attribute record overruns node");
        leaf[start..end].copy_from_slice(&rec);
        // Offset table: two entries (start of record + start of free).
        let l_offs = [start as u16, end as u16];
        for (i, &o) in l_offs.iter().enumerate() {
            let pos = ns - 2 * (i + 1);
            leaf[pos..pos + 2].copy_from_slice(&o.to_be_bytes());
        }

        let mut out = Vec::with_capacity(2 * ns);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&leaf);
        out
    }

    /// Locate the catalog file's encoded body inside `writer.catalog`
    /// by walking it to find the entry whose `(parent_id, name)` matches
    /// `path_name` under the root folder, and return a mutable handle.
    fn find_root_file_body_mut<'a>(w: &'a mut writer::Writer, file_name: &str) -> &'a mut Vec<u8> {
        // The writer keeps a BTreeMap<OwnedKey, Vec<u8>>. We need to
        // find the entry whose key is (ROOT_FOLDER_ID, file_name) and
        // is a REC_FILE. Construct the equivalent UniStr to match.
        let target = UniStr::from_str_lossy(file_name);
        for (k, body) in w.catalog.iter_mut() {
            if k.parent_id == catalog::ROOT_FOLDER_ID
                && k.name.code_units == target.code_units
                && body.len() >= 2
                && i16::from_be_bytes([body[0], body[1]]) == catalog::REC_FILE
            {
                return body;
            }
        }
        panic!("no catalog file record for /{file_name}");
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn read_decmpfs_type3_inline_zlib() {
        let mut dev = crate::block::MemoryBackend::new(8 * 1024 * 1024);
        let opts = writer::FormatOpts::default();
        let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();

        // Empty placeholder file. The actual logical content will come
        // from the decmpfs xattr we install below.
        let mut empty = std::io::Cursor::new(Vec::<u8>::new());
        let cnid = hfs
            .create_file(&mut dev, "/cmp.bin", &mut empty, 0, 0o644, 0, 0, 0)
            .unwrap();

        let plain = b"hello hfsplus decmpfs inline zlib world!\n".repeat(20);
        let compressed =
            crate::compression::compress(crate::compression::Algo::Zlib, &plain).unwrap();

        // Build the decmpfs xattr payload: 16-byte header (type 3) +
        // inline zlib bytes.
        let mut xattr = Vec::new();
        xattr.extend_from_slice(&make_decmpfs_header(3, plain.len() as u64));
        xattr.extend_from_slice(&compressed);

        // Allocate two attributes-file blocks (= 2 * node_size / block_size).
        let block_size = hfs.volume_header.block_size;
        let node_size = opts.node_size;
        let attr_bytes_needed = (2 * node_size) as u64;
        let blocks_needed = u32::try_from(attr_bytes_needed.div_ceil(u64::from(block_size)))
            .expect("attribute fork block count fits in u32");
        let w = hfs.writer.get_mut().unwrap();
        let attr_start_block = w.allocate(blocks_needed).expect("allocate attributes file");

        // Update writer + VH attributes_file ForkData.
        let mut attr_fork = ForkData {
            logical_size: attr_bytes_needed,
            clump_size: node_size,
            total_blocks: blocks_needed,
            extents: Default::default(),
        };
        attr_fork.extents[0] = volume_header::ExtentDescriptor {
            start_block: attr_start_block,
            block_count: blocks_needed,
        };
        w.attributes_file = attr_fork;
        hfs.volume_header.attributes_file = attr_fork;

        // Flip UF_COMPRESSED on the file's owner_flags (offset 41 of
        // the encoded REC_FILE body) and zero the resource fork
        // (already empty post-create_file, defensive).
        {
            let body = find_root_file_body_mut(w, "cmp.bin");
            body[41] |= decmpfs::UF_COMPRESSED;
        }

        // Flush so the on-disk catalog + volume header pick up our
        // changes.
        hfs.flush(&mut dev).unwrap();

        // Lay down the synthesized 2-node attributes B-tree at its
        // extents start.
        let attr_tree = synth_attributes_btree(node_size, cnid, &xattr);
        let attr_off = u64::from(attr_start_block) * u64::from(block_size);
        dev.write_at(attr_off, &attr_tree).unwrap();

        // Now re-open and read the file via the public reader.
        let hfs = HfsPlus::open(&mut dev).unwrap();
        let mut r = hfs.open_file_reader(&mut dev, "/cmp.bin").unwrap();
        let mut got = Vec::new();
        std::io::Read::read_to_end(&mut r, &mut got).unwrap();
        assert_eq!(got.len(), plain.len(), "decompressed length matches header");
        assert_eq!(got, plain, "decompressed bytes match original");
    }

    /// Build a volume holding `/big.bin`, an HFS-compressed type-4 file
    /// whose resource fork carries `blocks` (each `(plain, raw)`: `raw`
    /// stores the block verbatim behind a 0xFF marker, otherwise it is
    /// zlib-compressed). Returns the device, the file's logical content
    /// and the resource-fork length.
    #[cfg(feature = "gzip")]
    fn decmpfs_type4_volume(blocks: &[(Vec<u8>, bool)]) -> (MemoryBackend, Vec<u8>, usize) {
        let plain: Vec<u8> = blocks.iter().flat_map(|(b, _)| b.clone()).collect();
        let encoded: Vec<Vec<u8>> = blocks
            .iter()
            .map(|(b, raw)| {
                if *raw {
                    [&[0xFFu8][..], b].concat()
                } else {
                    crate::compression::compress(crate::compression::Algo::Zlib, b).unwrap()
                }
            })
            .collect();

        // Assemble resource-fork bytes (data area at offset 256, table
        // base at data_offset + 4).
        let block_count = blocks.len() as u32;
        let table_size = 4 + 8 * block_count as usize;
        let mut rdata = Vec::new();
        let inner_size: u32 = (table_size + encoded.iter().map(Vec::len).sum::<usize>()) as u32;
        rdata.extend_from_slice(&inner_size.to_be_bytes());
        rdata.extend_from_slice(&block_count.to_le_bytes());
        let mut off = table_size as u32;
        for c in &encoded {
            rdata.extend_from_slice(&off.to_le_bytes());
            rdata.extend_from_slice(&(c.len() as u32).to_le_bytes());
            off += c.len() as u32;
        }
        for c in &encoded {
            rdata.extend_from_slice(c);
        }

        let data_offset: u32 = 256;
        let data_length: u32 = rdata.len() as u32;
        let mut rf = Vec::new();
        rf.extend_from_slice(&data_offset.to_be_bytes());
        rf.extend_from_slice(&(data_offset + data_length).to_be_bytes());
        rf.extend_from_slice(&data_length.to_be_bytes());
        rf.extend_from_slice(&0u32.to_be_bytes());
        rf.resize(data_offset as usize, 0);
        rf.extend_from_slice(&rdata);

        let xattr = make_decmpfs_header(4, plain.len() as u64);
        (decmpfs_volume(&xattr, &rf), plain, rf.len())
    }

    /// Build a volume holding `/big.bin`, an HFS-compressed file: empty
    /// data fork, `UF_COMPRESSED`, `xattr` as its `com.apple.decmpfs`
    /// attribute and `rf` (may be empty) as its resource fork.
    fn decmpfs_volume(xattr: &[u8], rf: &[u8]) -> MemoryBackend {
        let mut dev = crate::block::MemoryBackend::new(16 * 1024 * 1024);
        let opts = writer::FormatOpts::default();
        let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();

        let mut empty = std::io::Cursor::new(Vec::<u8>::new());
        let cnid = hfs
            .create_file(&mut dev, "/big.bin", &mut empty, 0, 0o644, 0, 0, 0)
            .unwrap();

        // Layout:
        //   - allocate blocks for the attributes B-tree (2 nodes)
        //   - allocate blocks for the resource fork (covers rf.len())
        let block_size = hfs.volume_header.block_size;
        let node_size = opts.node_size;
        let attr_bytes_needed = (2 * node_size) as u64;
        let attr_blocks = u32::try_from(attr_bytes_needed.div_ceil(u64::from(block_size))).unwrap();
        let rf_blocks = u32::try_from((rf.len() as u64).div_ceil(u64::from(block_size))).unwrap();
        let w = hfs.writer.get_mut().unwrap();
        let attr_start = w.allocate(attr_blocks).unwrap();
        let rf_start = match rf_blocks {
            0 => 0,
            n => w.allocate(n).unwrap(),
        };

        // Attributes-file fork.
        let mut attr_fork = ForkData {
            logical_size: attr_bytes_needed,
            clump_size: node_size,
            total_blocks: attr_blocks,
            extents: Default::default(),
        };
        attr_fork.extents[0] = volume_header::ExtentDescriptor {
            start_block: attr_start,
            block_count: attr_blocks,
        };
        w.attributes_file = attr_fork;
        hfs.volume_header.attributes_file = attr_fork;

        // Resource fork: rewrite the file's catalog body so its
        // resourceFork ForkData (offset 168..248) points at rf_start.
        {
            let body = find_root_file_body_mut(w, "big.bin");
            body[41] |= decmpfs::UF_COMPRESSED;
            // logical_size (8 BE) = rf.len()
            body[168..176].copy_from_slice(&(rf.len() as u64).to_be_bytes());
            // clump_size (4 BE)
            body[176..180].copy_from_slice(&block_size.to_be_bytes());
            // total_blocks (4 BE)
            body[180..184].copy_from_slice(&rf_blocks.to_be_bytes());
            // extents[0]
            body[184..188].copy_from_slice(&rf_start.to_be_bytes());
            body[188..192].copy_from_slice(&rf_blocks.to_be_bytes());
        }

        hfs.flush(&mut dev).unwrap();

        // Write the synthesized attribute tree and resource-fork bytes
        // to the allocated blocks.
        let attr_tree = synth_attributes_btree(node_size, cnid, xattr);
        let attr_off = u64::from(attr_start) * u64::from(block_size);
        dev.write_at(attr_off, &attr_tree).unwrap();
        if !rf.is_empty() {
            let rf_off = u64::from(rf_start) * u64::from(block_size);
            dev.write_at(rf_off, rf).unwrap();
        }
        dev
    }

    /// `/big.bin` of a [`decmpfs_volume`], read whole.
    fn read_big(dev: &mut MemoryBackend) -> Result<Vec<u8>> {
        let hfs = HfsPlus::open(dev)?;
        let mut r = hfs.open_file_reader(dev, "/big.bin")?;
        let mut got = Vec::new();
        std::io::Read::read_to_end(&mut r, &mut got)?;
        Ok(got)
    }

    /// Issue #96: the LZVN types macOS writes today read back — type 7
    /// from the attribute, type 8 from the resource fork's offset table
    /// (one block stored as is behind the 0x06 marker), with seeks.
    #[test]
    fn read_decmpfs_lzvn() {
        use decmpfs::test_vectors::{header, lzvn_fork, lzvn_macos};
        use std::io::{Read, Seek, SeekFrom};

        let (plain, z) = lzvn_macos();
        let xattr = [header(7, plain.len() as u64), z].concat();
        assert_eq!(read_big(&mut decmpfs_volume(&xattr, &[])).unwrap(), plain);

        // Type 9: the bytes themselves after a marker byte.
        let xattr = [header(9, 5), b"\xccplain".to_vec()].concat();
        assert_eq!(
            read_big(&mut decmpfs_volume(&xattr, &[])).unwrap(),
            b"plain"
        );

        let (plain, rf) = lzvn_fork();
        let mut dev = decmpfs_volume(&header(8, plain.len() as u64), &rf);
        assert!(read_big(&mut dev).unwrap() == plain);
        let hfs = HfsPlus::open(&mut dev).unwrap();
        let mut r = hfs.open_file_reader(&mut dev, "/big.bin").unwrap();
        for pos in [131_000usize, 65_530, 0, plain.len() - 10] {
            r.seek(SeekFrom::Start(pos as u64)).unwrap();
            let want = (plain.len() - pos).min(300);
            let mut b = vec![0u8; want];
            r.read_exact(&mut b).unwrap();
            assert!(b == plain[pos..pos + want], "at {pos}");
        }

        // A stream that stops short of the file's size is an error.
        let xattr = [header(7, 4), b"\xe2ab\x06\0\0\0\0\0\0\0".to_vec()].concat();
        assert!(matches!(
            read_big(&mut decmpfs_volume(&xattr, &[])),
            Err(crate::Error::InvalidImage(_))
        ));
        // So is a fork whose offset table points past its end.
        let mut bad = rf.clone();
        bad[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(read_big(&mut decmpfs_volume(&header(8, plain.len() as u64), &bad)).is_err());
    }

    /// Issue #96: the LZFSE types, 11 (inline) and 12 (resource fork).
    /// With the `lzfse` feature they read back; without it they are
    /// `Unsupported` and the error names the feature.
    #[test]
    fn read_decmpfs_lzfse_or_names_the_feature() {
        use decmpfs::test_vectors::{LZFSE_MACOS, header, lzfse_macos_plain};

        let check = |got: Result<Vec<u8>>, plain: &[u8]| {
            if cfg!(feature = "lzfse") {
                assert!(got.unwrap() == plain);
            } else {
                match got {
                    Err(crate::Error::Unsupported(why)) => {
                        assert!(why.contains("`lzfse`"), "{why}")
                    }
                    other => panic!("expected Unsupported, got {other:?}"),
                }
            }
        };
        let plain = lzfse_macos_plain();
        let xattr = [header(11, plain.len() as u64), LZFSE_MACOS.to_vec()].concat();
        check(read_big(&mut decmpfs_volume(&xattr, &[])), &plain);

        #[cfg(feature = "lzfse")]
        let (plain, rf) = decmpfs::test_vectors::lzfse_fork();
        #[cfg(not(feature = "lzfse"))]
        let rf = decmpfs::test_vectors::offset_fork(&[LZFSE_MACOS.to_vec()]);
        let mut dev = decmpfs_volume(&header(12, plain.len() as u64), &rf);
        check(read_big(&mut dev), &plain);
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn read_decmpfs_type4_resource_fork_zlib() {
        // Two blocks: first 64 KiB, then a tail.
        let (mut dev, plain, _) = decmpfs_type4_volume(&[
            (vec![0xABu8; decmpfs::HFSCOMPRESS_BLOCK_SIZE], false),
            (b"hfscompression type-4 tail data".to_vec(), false),
        ]);
        let hfs = HfsPlus::open(&mut dev).unwrap();
        let mut r = hfs.open_file_reader(&mut dev, "/big.bin").unwrap();
        let mut got = Vec::new();
        std::io::Read::read_to_end(&mut r, &mut got).unwrap();
        assert_eq!(got.len(), plain.len());
        assert_eq!(got, plain);
    }

    /// A resource-fork decmpfs file is decoded one 64 KiB block at a
    /// time: opening it reads the block table, not the fork; a seek
    /// plus a short read decodes only the block it lands in; and reads
    /// of any size (whole blocks straight into the caller's buffer,
    /// partial ones through the block cache) return the right bytes.
    #[cfg(feature = "gzip")]
    #[test]
    fn decmpfs_resource_fork_streams_block_by_block() {
        use crate::fs::Filesystem;
        use btree::counting::CountingDev;
        use std::io::{Read as _, Seek as _, SeekFrom};
        let bs = decmpfs::HFSCOMPRESS_BLOCK_SIZE;
        // Incompressible block (stored raw), patterned zlib blocks, tail.
        let mut x = 0x2545_F491u32;
        let noise: Vec<u8> = (0..bs)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        let pattern =
            |seed: u8| -> Vec<u8> { (0..bs).map(|i| seed.wrapping_add((i / 7) as u8)).collect() };
        let (mem, plain, rf_len) = decmpfs_type4_volume(&[
            (pattern(1), false),
            (noise, true),
            (pattern(9), false),
            (pattern(42)[..1000].to_vec(), false),
        ]);
        assert_eq!(plain.len(), 3 * bs + 1000);
        let mut dev = CountingDev::new(mem);
        let mut hfs = HfsPlus::open_lazy(&mut dev).unwrap();

        // Whole-file read with a large buffer: every block is decoded in
        // place; with small reads they go through the block cache.
        for chunk in [plain.len() + 10, 1000, 65_537] {
            let mut r = hfs.open_file_reader(&mut dev, "/big.bin").unwrap();
            let mut got = Vec::new();
            let mut buf = vec![0u8; chunk];
            loop {
                let n = r.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            assert!(got == plain, "read in {chunk}-byte chunks differs");
        }

        // Opening reads the header and block table, not the fork.
        dev.reset();
        let mut f =
            Filesystem::open_file_ro(&mut hfs, &mut dev, std::path::Path::new("/big.bin")).unwrap();
        assert_eq!(f.len(), plain.len() as u64);
        f.seek(SeekFrom::Start(2 * bs as u64 + 100)).unwrap();
        let mut got = [0u8; 50];
        f.read_exact(&mut got).unwrap();
        assert_eq!(got[..], plain[2 * bs + 100..2 * bs + 150]);
        f.seek(SeekFrom::End(-10)).unwrap();
        let mut tail = Vec::new();
        f.read_to_end(&mut tail).unwrap();
        assert_eq!(tail[..], plain[plain.len() - 10..]);
        drop(f);
        // The raw 64 KiB block dominates the fork; skipping it, the
        // open + two seeks read well under half the fork.
        let bytes = dev.read_bytes;
        assert!(
            bytes < rf_len as u64 / 2,
            "seek + short reads read {bytes} bytes of a {rf_len}-byte resource fork"
        );
    }

    /// The whole-fork decoder rejects blocks that decode to the wrong
    /// size, and still accepts (empty) blocks past the end of the data.
    #[cfg(feature = "gzip")]
    #[test]
    fn decmpfs_block_table_checks_block_sizes() {
        // One 10-byte zlib block, plus a trailing empty raw block.
        let c =
            crate::compression::compress(crate::compression::Algo::Zlib, b"0123456789").unwrap();
        let mut rdata = vec![0u8; 4];
        rdata.extend_from_slice(&2u32.to_le_bytes());
        let first = 4 + 16u32;
        rdata.extend_from_slice(&first.to_le_bytes());
        rdata.extend_from_slice(&(c.len() as u32).to_le_bytes());
        rdata.extend_from_slice(&(first + c.len() as u32).to_le_bytes());
        rdata.extend_from_slice(&1u32.to_le_bytes());
        rdata.extend_from_slice(&c);
        rdata.push(0xFF);
        let mut rf = Vec::new();
        rf.extend_from_slice(&16u32.to_be_bytes());
        rf.extend_from_slice(&0u32.to_be_bytes());
        rf.extend_from_slice(&(rdata.len() as u32).to_be_bytes());
        rf.extend_from_slice(&0u32.to_be_bytes());
        rf.extend_from_slice(&rdata);
        let ty = decmpfs::CompressionType::ZlibResource;
        assert_eq!(
            decmpfs::decompress_resource_fork(ty, &rf, 10).unwrap(),
            b"0123456789"
        );
        // Header claiming 9 or 11 bytes: the block decodes to the wrong size.
        assert!(decmpfs::decompress_resource_fork(ty, &rf, 9).is_err());
        assert!(decmpfs::decompress_resource_fork(ty, &rf, 11).is_err());
        // A truncated zlib stream is an error, not short data.
        let mut cut = rf.clone();
        // Block 0's table entry length sits at fork offset 28..32.
        cut[28..32].copy_from_slice(&(c.len() as u32 - 1).to_le_bytes());
        assert!(decmpfs::decompress_resource_fork(ty, &cut, 10).is_err());
    }

    #[test]
    fn read_decmpfs_unsupported_codec_errors_clearly() {
        // A file marked UF_COMPRESSED whose xattr advertises a codec
        // there is no decoder for should produce a clear `Unsupported`
        // error rather than data corruption. Type 13 is LZBITMAP.
        let xattr = make_decmpfs_header(13, 4);
        let err = read_big(&mut decmpfs_volume(&xattr, &[])).unwrap_err();
        assert!(
            matches!(err, crate::Error::Unsupported(_)),
            "an unknown codec should surface as Unsupported, got {err:?}"
        );
    }

    fn touch(hfs: &mut HfsPlus, dev: &mut dyn BlockDevice, path: &str) -> Result<()> {
        hfs.create_file(dev, path, &mut std::io::empty(), 0, 0o644, 0, 0, 0)
            .map(|_| ())
    }

    #[test]
    fn hfsx_names_compare_binary() {
        let mut dev = crate::block::MemoryBackend::new(8 * 1024 * 1024);
        let opts = writer::FormatOpts {
            case_sensitive: true,
            ..writer::FormatOpts::default()
        };
        let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
        touch(&mut hfs, &mut dev, "/README").unwrap();
        touch(&mut hfs, &mut dev, "/readme").unwrap();
        // Normalisation-equivalent spellings are the same name on HFSX too.
        touch(&mut hfs, &mut dev, "/caf\u{e9}").unwrap();
        assert!(touch(&mut hfs, &mut dev, "/cafe\u{301}").is_err());
        hfs.flush(&mut dev).unwrap();

        let mut raw = [0u8; 4];
        dev.read_at(1024, &mut raw).unwrap();
        assert_eq!(&raw, b"HX\0\x05");
        let mut hfs = HfsPlus::open(&mut dev).unwrap();
        assert!(hfs.catalog.case_sensitive);
        let mut names: Vec<String> = hfs
            .list_path(&mut dev, "/")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        names.sort();
        assert_eq!(names, ["README", "cafe\u{301}", "readme"]);
        // Still binary after a writable re-open.
        touch(&mut hfs, &mut dev, "/Readme").unwrap();
        assert!(touch(&mut hfs, &mut dev, "/readme").is_err());
    }

    #[test]
    fn hfs_plus_names_fold_case() {
        let mut dev = crate::block::MemoryBackend::new(8 * 1024 * 1024);
        let mut hfs = HfsPlus::format(&mut dev, &writer::FormatOpts::default()).unwrap();
        touch(&mut hfs, &mut dev, "/README").unwrap();
        assert!(touch(&mut hfs, &mut dev, "/readme").is_err());
        touch(&mut hfs, &mut dev, "/caf\u{e9}").unwrap();
        assert!(touch(&mut hfs, &mut dev, "/CAFE\u{301}").is_err());
    }

    #[test]
    fn volume_finder_info_survives_flush_and_reopen() {
        let mut dev = crate::block::MemoryBackend::new(8 * 1024 * 1024);
        let mut hfs = HfsPlus::format(&mut dev, &writer::FormatOpts::default()).unwrap();
        hfs.create_dir(&mut dev, "/open", 0o755, 0, 0, 0).unwrap();
        let cnid = hfs.entry_info("/open").unwrap().cnid;
        let mut v = hfs.volume_finder_info().unwrap();
        assert_eq!(v, VolumeFinderInfo::default());
        v.set_blessed_folder(2);
        v.set_open_folder(cnid);
        v.set_volume_identifier(0xFEED_FACE_CAFE_BEEF);
        hfs.set_volume_finder_info(&v).unwrap();
        hfs.flush(&mut dev).unwrap();
        let mut raw = [0u8; 32];
        dev.read_at(1024 + 0x50, &mut raw).unwrap();
        assert_eq!(raw, v.to_bytes());
        let mut hfs = HfsPlus::open(&mut dev).unwrap();
        assert_eq!(hfs.volume_finder_info().unwrap(), v);
        // A rewrite keeps it.
        touch(&mut hfs, &mut dev, "/x").unwrap();
        hfs.flush(&mut dev).unwrap();
        dev.read_at(1024 + 0x50, &mut raw).unwrap();
        assert_eq!(raw, v.to_bytes());
    }
}
