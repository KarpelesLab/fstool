//! APFS — Apple's modern macOS / iOS filesystem. Read + best-effort
//! single-volume write support.
//!
//! ## Scope
//!
//! APFS is large. This module implements the on-disk parsers and a
//! best-effort walker plus a single-volume writer:
//!
//! 1. The **container superblock** (`nx_superblock_t`) at block 0 is
//!    decoded. The checkpoint descriptor area is then scanned for the
//!    most-recent valid NXSB copy (the live checkpoint).
//! 2. The container's **object map** (`omap_phys_t`) is loaded and its
//!    root B-tree node is read. The omap walker descends multi-level
//!    trees by binary-searching internal nodes; a small LRU node cache
//!    keeps memory bounded while honouring the streaming invariant.
//! 3. Every populated `nx_fs_oid[]` slot is resolved through the
//!    container omap to a physical block; the **APFS volume
//!    superblock** (`apfs_superblock_t`) is decoded per volume.
//! 4. The volume's own omap is loaded; the volume root tree (`fsroot`,
//!    `OBJECT_TYPE_FSTREE`) is located.
//! 5. The fsroot is walked top-down using a virtual-oid-aware
//!    multi-level B-tree walker. Directory listings and file extents
//!    are gathered via prefix range scans over the fs-tree.
//! 6. The volume's **snapshot-metadata tree** (`apfs_snap_meta_tree_oid`)
//!    is read as a physical leaf-only tree and yields a list of
//!    `(xid, name, sblock_paddr, create_time)` tuples. Snapshots can be
//!    opened via [`Apfs::open_snapshot`] / [`Apfs::open_snapshot_by_name`].
//! 7. The [`mod@write`] submodule produces minimal APFS images from
//!    scratch — see [`write::ApfsWriter`] for the library-only API.
//!    The [`crate::fs::Filesystem`] trait is also wired up via
//!    [`Apfs::format`]: `format → create_dir / create_file /
//!    create_symlink → flush` materialises an image and transitions
//!    the [`Apfs`] to read mode. After flush that handle takes no
//!    further mutation, matching the writer's single-pass model (this
//!    is unrelated to APFS *sealed volumes*, which the writer never
//!    produces).
//!
//! ## Honest limitations
//!
//! - **Drec layout detection.** The walker chooses between hashed and
//!   plain drec keys based on `APFS_INCOMPAT_NORMALIZATION_INSENSITIVE`,
//!   and falls back to the other layout on decode error. APFS's normalized
//!   hash function isn't implemented here; range scans iterate by
//!   `(parent_oid, DIR_REC)` prefix and filter by name in the caller, so
//!   correctness doesn't depend on the hash.
//! - **Snapshots** are read-only, single-leaf-tree only — multi-level
//!   snap-meta trees return `Unsupported`. Snapshot lookups use the
//!   snap-meta tree's `sblock_oid` directly and re-bind the volume's
//!   omap to the snapshot's xid.
//! - **No encryption.** Encrypted volumes are detected via `apfs_fs_flags`
//!   and refused with `Unsupported`.
//! - **No sealed volumes.** A sealed volume (`APFS_INCOMPAT_SEALED_VOLUME`,
//!   0x20) keeps its file extents in a file-extent tree and carries
//!   integrity hashes; neither is read, so such a volume is refused.
//! - **No FusionDrive tiering** (the secondary `nx_efi_jumpstart`
//!   structures, tier-2 omap, etc.).
//! - **Xattrs:** [`Apfs::read_xattrs`] surfaces embedded xattrs and
//!   dstream-backed ones (`XATTR_DATA_STREAM`, e.g. a large
//!   `com.apple.ResourceFork`), the latter up to 256 MiB per call.
//!   Writing a dstream-backed xattr is refused.
//! - **Compressed files** (`UF_COMPRESSED`, decmpfs) are decoded on read
//!   through the HFS+ decmpfs decoder: the stored types (1, 9), zlib (3,
//!   4; `gzip` feature), LZVN (7, 8 — what current macOS writes) and
//!   LZFSE (11, 12; `lzfse` feature). Other types return
//!   `Error::Unsupported`. They cannot be opened for writing.
//! - **No clones**.
//! - **Fletcher-64 checksum is computed but not enforced** by default —
//!   we accept blocks whose checksum fails and emit no warnings, because
//!   real images often disagree with the spec in subtle ways and we'd
//!   rather return data than refuse it. The checksum helper is still
//!   exposed for callers that want to enforce it.
//! - **Writer** builds multi-level fs-trees, extent-reference trees
//!   and object maps. Each individual record must fit in a leaf. See
//!   [`mod@write`] for the remaining limits.
//!
//! ## References
//!
//! All field names and constants come from Apple's public *Apple File
//! System Reference* (PDF). No GPL code from libfsapfs or other
//! reverse-engineering projects was consulted.

pub mod btree;
pub mod checksum;
pub mod fstree;
pub mod jrec;
pub mod obj;
pub mod omap;
pub(crate) mod rw;
mod size_plan;
pub mod snap;
mod space;
pub use size_plan::ApfsSizePlan;
pub(crate) mod spaceman;
pub mod superblock;
pub mod write;

use crate::Result;
use crate::block::BlockDevice;

// decmpfs is the same on APFS as on HFS+, so the decoder is shared. It
// lives with HFS+; a build with `apfs` but without `hfs-plus` compiles
// the same file here instead of going without compressed-file reads.
#[cfg(feature = "hfs-plus")]
use crate::fs::hfs_plus::decmpfs;
#[cfg(not(feature = "hfs-plus"))]
#[allow(dead_code)]
#[path = "../hfs_plus/decmpfs.rs"]
mod decmpfs;

use fstree::{DrecKeyLayout, FsKeyTarget, FsTreeCtx, RangeScan};
use jrec::{
    APFS_TYPE_DIR_REC, APFS_TYPE_FILE_EXTENT, APFS_TYPE_INODE, APFS_TYPE_XATTR, DT_DIR, DT_LNK,
    DT_REG, DrecKey, DrecVal, FileExtentVal, InodeVal, OBJ_ID_MASK, OBJ_TYPE_SHIFT,
};
use obj::{OBJECT_TYPE_MASK, ObjPhys};
use omap::{OmapKey, OmapPhys, OmapVal, lookup as omap_lookup};
use snap::{SnapMetaVal, decode_snap_meta_key};
use superblock::{ApfsSuperblock, NX_MAGIC, NxSuperblock};

/// Root inode object id in every APFS volume.
const ROOT_DIR_INO: u64 = 2;

/// In-memory state for an opened APFS container/volume.
///
/// The fs-tree caches are kept behind a `RefCell` so the public API
/// can remain `&self`-callable even though multi-level walks
/// internally mutate cache state. Callers that need read-from-multiple
/// threads should wrap the whole `Apfs` in a `Mutex` — there is no
/// internal locking.
///
/// An [`Apfs`] can be in one of three states:
///
/// - **Read state** (the default after [`Apfs::open`] / [`Apfs::open_volume`]):
///   the volume has been parsed off the device and the reader caches
///   are live.
/// - **Pending-write state** after [`Apfs::format`] or
///   [`Apfs::format_streaming`]. The latter writes file data immediately.
///   Both publish metadata on [`crate::fs::Filesystem::flush`] and
///   transition to read state.
/// - **Writable state** after [`Apfs::open_writable`] for in-place changes.
pub struct Apfs {
    /// Effective block size (`nx_block_size`).
    block_size: u32,
    /// `nx_block_count * nx_block_size`.
    total_bytes: u64,
    /// Volume name (UTF-8, trimmed of trailing NUL).
    volume_name: String,
    /// Pending format, mounted reader or writable checkpoint state.
    state: ApfsState,
}

/// Internal state machine for [`Apfs`]. See the [`Apfs`] doc-comment
/// for what each state means.
enum ApfsState {
    /// Read mode: the volume has been parsed and is ready for queries.
    Read(ReadState),
    /// Pending-write mode: buffered `create_*` ops waiting for
    /// [`crate::fs::Filesystem::flush`].
    PendingWrite(PendingWrite),
    /// Reopen-and-write mode: the volume is parsed (read state nested
    /// inside) and we additionally carry the checkpoint metadata
    /// needed to write a new NXSB at the next xp_desc slot via
    /// [`crate::fs::Filesystem::open_file_rw`] + `sync`.
    Write(WriteState),
}

/// Reopen-and-write state: a parsed read state plus enough writer
/// scaffolding to commit a fresh checkpoint.
pub(crate) struct WriteState {
    /// Underlying parsed volume — used for fs-tree reads inside the
    /// rw handle and for the read APIs.
    pub(crate) read: ReadState,
    /// Volume name (mirrors the outer [`Apfs::volume_name`]). Recomputed
    /// from the APSB at open time.
    pub(crate) volume_name: String,
    /// Container UUID from the live NXSB.
    pub(crate) container_uuid: [u8; 16],
    /// Volume UUID from the APSB.
    pub(crate) volume_uuid: [u8; 16],
    /// Total blocks in the container (`nx_block_count`).
    pub(crate) total_blocks: u64,
    /// `next_oid` to assign on the next mutation (mirrors APSB's value).
    pub(crate) next_oid: u64,
    /// `apfs_num_files` snapshotted at open time. Incremented locally
    /// on each new create — currently not used because rw is read+write
    /// on existing files only, but kept so future create paths can
    /// inherit cleanly.
    pub(crate) num_files: u64,
    /// `apfs_num_directories` (excluding root) snapshotted at open.
    pub(crate) num_directories: u64,
    /// `apfs_num_symlinks` snapshotted at open.
    pub(crate) num_symlinks: u64,
    /// Current checkpoint xid (the one driving the read view).
    pub(crate) cur_xid: u64,
    /// Next free xp_desc slot inside the xp_desc area. The new NXSB
    /// will be written here on sync; we then advance this pointer.
    pub(crate) next_xp_desc_slot: u64,
    /// High-water mark for bump allocation. Computed at open time from
    /// the spaceman's used-block count and grown by every new metadata
    /// or extent block.
    pub(crate) bump_high_water: u64,
    /// Drec key layout for this volume, picked at open time from
    /// `APFS_INCOMPAT_NORMALIZATION_INSENSITIVE` in the APSB. Plain
    /// for the volumes our own writer formats (and most case-sensitive
    /// images); Hashed for macOS-default user data volumes. Threaded
    /// into every `build_drec_record` call so writes land in the same
    /// B-tree bucket the reader's comparator expects.
    pub(crate) drec_layout: DrecKeyLayout,
    /// Whether the volume sets `APFS_INCOMPAT_CASE_INSENSITIVE`. When
    /// true, the writer applies Unicode default case folding before
    /// hashing — so "Foo.txt" and "foo.txt" sort to the same hash
    /// bucket and the kernel treats them as the same name.
    pub(crate) drec_case_fold: bool,
    /// Raw bytes of the live APSB. The checkpoint writer patches a copy
    /// of these rather than synthesising a superblock from a fixed
    /// template, so volume state we don't model — feature flags,
    /// `apfs_incompatible_features`, `apfs_extentref_tree_oid`,
    /// `apfs_snap_meta_tree_oid`, role, encryption state — survives a
    /// write instead of being zeroed.
    pub(crate) apsb_template: Vec<u8>,
    /// Raw bytes of the live NXSB, patched the same way.
    pub(crate) nxsb_template: Vec<u8>,
    /// Which `nx_fs_oid[]` slot this volume occupies, so the patched
    /// NXSB updates the right entry.
    pub(crate) volume_index: usize,
}

/// Read-mode caches: everything needed to walk the fs-tree.
pub(crate) struct ReadState {
    space: space::SpaceQuery,
    /// `apfs_snap_meta_tree_oid` — physical block of the snapshot
    /// metadata B-tree root, or zero when the volume has no snapshots.
    snap_meta_tree_oid: u64,
    /// Which slot in `nx_fs_oid[]` produced this volume. A snapshot
    /// view inherits the parent volume's slot.
    volume_index: usize,
    /// Fs-tree root block — kept around because every fs-tree walk
    /// starts here. Internal-node children are virtual oids resolved
    /// through the volume omap in `fs_ctx`.
    fsroot_block: Vec<u8>,
    /// Volume omap context (omap root block + caches + target xid).
    /// Wrapped in `RefCell` so `&self` methods can still mutate the
    /// LRU caches.
    fs_ctx: std::cell::RefCell<FsTreeCtx>,
    /// Drec layout (hashed vs plain) chosen at open time based on
    /// `apfs_incompatible_features` flags.
    drec_layout: DrecKeyLayout,
    /// Whether the volume is case-insensitive, so lookups fold case the
    /// way the volume's own comparator does.
    drec_case_fold: bool,
}

/// Pending-write buffer: an ordered list of `create_*` operations
/// plus a path → oid map. Drained by [`crate::fs::Filesystem::flush`].
struct PendingWrite {
    /// Image geometry recorded at `format()` time.
    total_blocks: u64,
    /// Map of every directory created so far to its inode oid. The
    /// root "/" maps to 2 from the start. Walking nested paths during
    /// `create_*` requires the parent to be in this map.
    dir_oid: std::collections::HashMap<std::path::PathBuf, u64>,
    /// First available data block in streaming mode. A buffered format
    /// leaves this unset and does not write to the device before flush.
    next_block: Option<u64>,
    /// Buffered create operations, replayed in order on `flush()`.
    ops: Vec<PendingOp>,
    /// Synthetic oid counter used to populate `dir_oid` for nested
    /// directories at buffer time. Mirrors the writer's
    /// `alloc_oid` sequence so flushed oids stay consistent with
    /// what callers were told to expect.
    next_oid: u64,
}

enum PendingFile {
    Buffered(Vec<u8>),
    Written(write::WrittenFile),
}

/// A single buffered create operation.
enum PendingOp {
    /// `create_dir` — `parent_oid` is the oid of the directory the
    /// new dir lives under; `name` is the leaf name.
    Dir {
        parent_oid: u64,
        name: String,
        mode: u16,
        mtime_ns: u64,
    },
    /// `create_file` with either a buffer or an already written extent.
    File {
        parent_oid: u64,
        name: String,
        mode: u16,
        mtime_ns: u64,
        data: PendingFile,
    },
    /// `create_symlink` — same shape as `Dir`, plus the link target.
    Symlink {
        parent_oid: u64,
        name: String,
        mode: u16,
        mtime_ns: u64,
        target: String,
    },
}

/// Convert a [`crate::fs::FileMeta`]'s u32 epoch-second `mtime` into
/// the u64 nanosecond timestamp APFS stores in its inode time fields.
/// Returns 0 (1970-01-01) when `meta.mtime` is 0, matching POSIX
/// "unset" semantics.
fn meta_mtime_ns(meta: &crate::fs::FileMeta) -> u64 {
    (meta.mtime as u64).saturating_mul(1_000_000_000)
}

impl std::fmt::Debug for Apfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state_name = match &self.state {
            ApfsState::Read(_) => "Read",
            ApfsState::PendingWrite(_) => "PendingWrite",
            ApfsState::Write(_) => "Write",
        };
        f.debug_struct("Apfs")
            .field("block_size", &self.block_size)
            .field("total_bytes", &self.total_bytes)
            .field("volume_name", &self.volume_name)
            .field("state", &state_name)
            .finish_non_exhaustive()
    }
}

/// `APFS_INCOMPAT_CASE_INSENSITIVE` — when set, name comparisons are
/// case-insensitive and the writer applies Unicode default case
/// folding before hashing the drec name.
const APFS_INCOMPAT_CASE_INSENSITIVE: u64 = 0x0000_0001;
/// `APFS_INCOMPAT_NORMALIZATION_INSENSITIVE` — when set (or when
/// `APFS_INCOMPAT_CASE_INSENSITIVE` is set), drec keys use the hashed
/// layout (`j_drec_hashed_key_t`); otherwise the plain
/// layout (`j_drec_key_t`) is in use.
const APFS_INCOMPAT_NORMALIZATION_INSENSITIVE: u64 = 0x0000_0008;

/// `APFS_INCOMPAT_SEALED_VOLUME` — the volume is sealed: its content is
/// covered by integrity hashes and its file extents live in the
/// file-extent tree. (0x40 is the next, reserved, bit; 0x80 is not this
/// flag.)
const APFS_INCOMPAT_SEALED_VOLUME: u64 = 0x0000_0020;

/// Whether a volume with these `apfs_incompatible_features` stores its
/// directory entries with `j_drec_hashed_key_t`. Per the Apple File
/// System Reference the hashed key is used when *either* the
/// case-insensitive or the normalization-insensitive flag is set — a
/// macOS default volume carries only `CASE_INSENSITIVE` (0x1) and is
/// hashed.
fn is_hashed_drec_layout(incompatible_features: u64) -> bool {
    incompatible_features
        & (APFS_INCOMPAT_CASE_INSENSITIVE | APFS_INCOMPAT_NORMALIZATION_INSENSITIVE)
        != 0
}

/// Compare a directory-entry name found on disk with the one a caller
/// asked for, the way the volume itself does: byte-exact on plain-key
/// volumes; on hashed-key volumes after NFD normalization, plus full
/// Unicode case folding when the volume is case-insensitive (the same
/// pipeline the on-disk hash is computed over, so names that collide
/// in the hash also compare equal here).
pub(crate) fn drec_names_match(
    stored: &str,
    wanted: &str,
    layout: DrecKeyLayout,
    case_fold: bool,
) -> bool {
    if stored == wanted {
        return true;
    }
    if layout == DrecKeyLayout::Plain {
        return false;
    }
    use intl::unicode::{case, normalize};
    if case_fold {
        case::fold(normalize::nfd(stored.chars())).eq(case::fold(normalize::nfd(wanted.chars())))
    } else {
        normalize::nfd(stored.chars()).eq(normalize::nfd(wanted.chars()))
    }
}

/// Decode a drec key in the volume's layout. Never guesses: a plain
/// decoder run over a hashed key (or vice versa) can "succeed" with a
/// garbage name, so the layout picked at open time is authoritative.
fn decode_drec_key(kb: &[u8], layout: DrecKeyLayout) -> Result<DrecKey> {
    match layout {
        DrecKeyLayout::Hashed => DrecKey::decode_hashed(kb),
        DrecKeyLayout::Plain => DrecKey::decode_plain(kb),
    }
}

/// Bundle of container-level state used by every volume opener so we
/// don't have to re-scan the checkpoint descriptor area on each call.
#[derive(Debug, Clone)]
struct ContainerCtx {
    live_sb: NxSuperblock,
    omap_root: Vec<u8>,
    omap_root_paddr: u64,
    block_size: u32,
    total_bytes: u64,
    /// Offset within the xp_desc area (0-based, relative to
    /// `live_sb.xp_desc_base`) where the live NXSB was found. Used by
    /// [`Apfs::open_writable`] to pick the next slot via ring math:
    /// the new checkpoint writes one slot past the live one, wrapping
    /// at `xp_desc_blocks` and skipping slot 0 (the chkmap). `None`
    /// when no valid NXSB was found in the xp_desc area (fresh image
    /// with only the label NXSB at block 0).
    live_xp_desc_offset: Option<u64>,
    /// Raw bytes of the live NXSB block. The checkpoint writer patches
    /// a copy of these instead of building a superblock from a fixed
    /// template, so container state we don't model (feature flags,
    /// reaper/keybag oids, the rest of `nx_fs_oid[]`) survives a write.
    live_sb_block: Vec<u8>,
}

impl ContainerCtx {
    fn first_volume(&self) -> Result<usize> {
        self.live_sb
            .fs_oid
            .iter()
            .position(|&o| o != 0)
            .ok_or_else(|| {
                crate::Error::InvalidImage("apfs: container has no volumes in nx_fs_oid".into())
            })
    }
}

/// Everything resolved while opening the volume. Keep the superblock
/// alongside the tree so a writable open can use the same checkpoint.
struct ResolvedVolume {
    read: ReadState,
    apsb: ApfsSuperblock,
    apsb_paddr: u64,
    apsb_block: Vec<u8>,
}

/// Public summary of one populated `nx_fs_oid[]` slot, returned by
/// [`Apfs::list_volumes`].
#[derive(Debug, Clone)]
pub struct VolumeInfo {
    /// Index into `nx_fs_oid[]` (0-based). Pass this to
    /// [`Apfs::open_volume`].
    pub index: usize,
    /// Virtual oid recorded in `nx_fs_oid[index]`.
    pub vol_oid: u64,
    /// Volume name from the volume's APSB (`apfs_volname`).
    pub name: String,
    /// `apfs_role` — the volume's role byte (0 = no role).
    pub role: u16,
    /// True when the volume's `APFS_FS_UNENCRYPTED` flag is clear — i.e.
    /// the volume is encrypted and won't open.
    pub encrypted: bool,
    /// Volume UUID.
    pub uuid: [u8; 16],
}

/// Public summary of one snapshot, returned by [`Apfs::list_snapshots`].
#[derive(Debug, Clone)]
pub struct SnapshotInfo {
    /// Transaction id at which the snapshot was taken.
    pub xid: u64,
    /// Snapshot name (UTF-8, trimmed of trailing NUL).
    pub name: String,
    /// Per-snapshot APSB physical block address (`sblock_oid`).
    pub sblock_paddr: u64,
    /// `j_snap_metadata_val_t.create_time` (nanoseconds since 1970-01-01).
    pub create_time: u64,
}

impl Apfs {
    /// Return `&ReadState` if in read or write mode, else an error.
    /// Used by every reader API to refuse cleanly when the [`Apfs`]
    /// is still buffering writes.
    fn read_state(&self) -> Result<&ReadState> {
        match &self.state {
            ApfsState::Read(r) => Ok(r),
            ApfsState::Write(w) => Ok(&w.read),
            ApfsState::PendingWrite(_) => Err(crate::Error::Unsupported(
                "apfs: filesystem is in pending-write mode; call flush() first".into(),
            )),
        }
    }

    /// Format an empty single-volume APFS image on `dev`. The returned
    /// [`Apfs`] is in pending-write mode: [`crate::fs::Filesystem::create_file`],
    /// [`crate::fs::Filesystem::create_dir`], and
    /// [`crate::fs::Filesystem::create_symlink`] buffer their effects
    /// in memory, and [`crate::fs::Filesystem::flush`] materialises the
    /// on-disk image and transitions the [`Apfs`] to read mode.
    ///
    /// `total_blocks * block_size` must fit inside `dev.total_size()`.
    /// `block_size` follows the same constraints as
    /// [`write::ApfsWriter::new`] (power of two between 4096 and 65 536;
    /// 4096 is the conventional value).
    ///
    /// Note: the image is only written to `dev` when `flush()` is
    /// called. Before that, `dev` is not touched (other than the
    /// size sanity-check performed inside [`write::ApfsWriter::new`],
    /// which is non-destructive).
    pub fn format(
        dev: &mut dyn BlockDevice,
        total_blocks: u64,
        block_size: u32,
        volume_name: &str,
    ) -> Result<Self> {
        // Sanity-check geometry up front by constructing (and discarding)
        // a writer. This validates the same invariants `flush()` will
        // re-check, so callers find out about a bad geometry immediately
        // instead of after a series of `create_*` calls.
        let _ = write::ApfsWriter::new(dev, total_blocks, block_size, volume_name)?;
        let mut dir_oid = std::collections::HashMap::new();
        dir_oid.insert(std::path::PathBuf::from("/"), ROOT_DIR_INO);
        Ok(Self {
            block_size,
            total_bytes: total_blocks.saturating_mul(block_size as u64),
            volume_name: volume_name.to_string(),
            state: ApfsState::PendingWrite(PendingWrite {
                total_blocks,
                dir_oid,
                next_block: None,
                ops: Vec::new(),
                // Mirror `ApfsWriter::new`: writer starts oid counter at 16.
                next_oid: 16,
            }),
        })
    }

    /// Format a fresh volume with bounded file buffers. This is the
    /// [`crate::fs::FilesystemFactory`] path used by image builds.
    /// Each successful file creation writes its data to `dev` immediately.
    /// Keep using that device until [`crate::fs::Filesystem::flush`]
    /// publishes the metadata. Use [`Self::format`] to defer all writes.
    pub fn format_streaming(
        dev: &mut dyn BlockDevice,
        total_blocks: u64,
        block_size: u32,
        volume_name: &str,
    ) -> Result<Self> {
        let mut fs = Self::format(dev, total_blocks, block_size, volume_name)?;
        let pending = pending_write_mut(&mut fs.state)?;
        pending.next_block = Some(write::data_start(total_blocks, block_size));
        Ok(fs)
    }

    /// Decode the container, find the active checkpoint, locate the
    /// first populated volume slot, and cache its fs-tree root block.
    /// Errors out with `Unsupported` when the image trips one of the
    /// explicit limitations listed at module level.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        let ctx = load_container(dev)?;
        Self::open_volume_with_ctx(dev, &ctx, ctx.first_volume()?, None)
    }

    /// Open a previously-flushed APFS container for in-place mutation.
    ///
    /// Unlike [`Apfs::open`], the returned [`Apfs`] is in **write
    /// state**: [`crate::fs::Filesystem::open_file_rw`] can be invoked
    /// on existing files, and `sync()` on the returned handle commits
    /// a new on-disk checkpoint (a fresh NXSB written into the next
    /// xp_desc slot, leaving the previous valid checkpoint intact for
    /// crash safety).
    ///
    /// Each successful `sync` on a returned handle consumes one
    /// xp_desc slot; slots are reused in ring-buffer order so the
    /// number of consecutive checkpoint commits is unbounded. The
    /// chkmap at slot 0 is preserved (we never overwrite it).
    ///
    /// In-place writes require a single volume and the checkpoint and
    /// space-manager layout produced by this writer. Other layouts can
    /// still be opened read-only via [`Apfs::open`].
    pub fn open_writable(dev: &mut dyn BlockDevice) -> Result<Self> {
        let ctx = load_container(dev)?;
        let block_size = ctx.block_size;
        let total_blocks = ctx.live_sb.block_count;
        let total_bytes = ctx.total_bytes;
        let container_uuid = ctx.live_sb.uuid;
        let cur_xid = ctx.live_sb.obj.xid;

        // Pick the next xp_desc slot via ring math: the new NXSB
        // writes one offset past the live one, wrapping at
        // `xp_desc_blocks`. Slot 0 holds the chkmap and is reserved —
        // valid NXSB slots are [1, xp_desc_blocks), so we skip slot 0
        // when wrapping. The reader's `find_live_nxsb` walks every
        // slot and picks the highest-xid valid NXSB, so ring rotation
        // round-trips through the read side without further work.
        //
        // For a fresh image with no live NXSB in the xp_desc area
        // (label NXSB at block 0 only), start at slot 1 (the
        // canonical first NXSB slot = `NXSB_LIVE_PADDR`).
        // A checkpoint spans `CHECKPOINT_DESC_SLOTS` consecutive
        // descriptor slots — its map block then its superblock — so the
        // ring advances a pair at a time and the superblock always
        // lands on an odd offset. Advancing one slot at a time would
        // put the new checkpoint's map block on top of the previous
        // checkpoint's superblock.
        let slots_per_ckpt = write::CHECKPOINT_DESC_SLOTS as u64;
        let pairs = (ctx.live_sb.xp_desc_blocks as u64 / slots_per_ckpt).max(1);
        let live_pair = match ctx.live_xp_desc_offset {
            Some(off) if off >= 1 => (off - 1) / slots_per_ckpt,
            _ => pairs - 1,
        };
        let next_pair = (live_pair + 1) % pairs;
        let next_offset = next_pair * slots_per_ckpt + 1;
        let next_xp_desc_slot = ctx.live_sb.xp_desc_base + next_offset;

        // A checkpoint rebuilds the container omap from scratch with a
        // single volume entry and reuses our own fixed xp_desc /
        // spaceman geometry. On a container laid out differently
        // (multi-volume, or a descriptor area that isn't ours) that
        // would silently drop the other volumes, so refuse instead of
        // corrupting an image we didn't format. Read access via
        // `Apfs::open` keeps working.
        let populated_volumes = ctx.live_sb.fs_oid.iter().filter(|&&o| o != 0).count();
        if populated_volumes > 1 {
            return Err(crate::Error::Unsupported(format!(
                "apfs: writing a {populated_volumes}-volume container is not supported                  (the checkpoint writer rebuilds the container omap with one volume);                  open it read-only"
            )));
        }
        if ctx.live_sb.xp_desc_base != write::CHKMAP_PADDR
            || ctx.live_sb.xp_desc_blocks != write::XP_DESC_BLOCKS
        {
            return Err(crate::Error::Unsupported(format!(
                "apfs: checkpoint descriptor area (base {}, {} blocks) isn't the layout                  fstool writes (base {}, {} blocks); this container was formatted                  elsewhere — open it read-only",
                ctx.live_sb.xp_desc_base,
                ctx.live_sb.xp_desc_blocks,
                write::CHKMAP_PADDR,
                write::XP_DESC_BLOCKS,
            )));
        }
        // Every checkpoint fstool writes keeps its ephemeral objects at
        // the start of the data area (`xp_data_index` 0, length 2) and
        // never moves the spaceman. Once macOS has mounted the
        // container read-write its checkpoints rotate through the data
        // area and its allocations live in a spaceman fstool doesn't
        // follow, so the bump allocator could hand out blocks macOS
        // already uses. Refuse rather than corrupt the container.
        {
            let nx = &ctx.live_sb_block;
            let data_index = u32::from_le_bytes(nx[144..148].try_into().unwrap());
            let data_len = u32::from_le_bytes(nx[148..152].try_into().unwrap());
            if (data_index, data_len) != (0, 2) {
                return Err(crate::Error::Unsupported(format!(
                    "apfs: the live checkpoint (xid {cur_xid}) was written by another \
                     implementation (checkpoint data at index {data_index}, {data_len} \
                     blocks), so fstool can't track its free space — open it read-only"
                )));
            }
        }

        let vol_index = ctx.first_volume()?;
        let ResolvedVolume {
            read,
            apsb,
            apsb_paddr,
            apsb_block,
        } = Self::resolve_volume(dev, &ctx, vol_index, None)?;

        // Extract next_obj_id from APSB (offset 176..184) — not on the
        // pub struct, so peek directly.
        let next_oid = u64::from_le_bytes(apsb_block[176..184].try_into().unwrap());

        let drec_layout = read.drec_layout;
        let drec_case_fold = read.drec_case_fold;

        // Use the spaceman's used-block accounting as the bump-allocator
        // high-water mark. Falling back to a conservative guess if the
        // spaceman can't be parsed: assume the whole front half of the
        // disk is in use. Honest: this means we lose half the capacity,
        // but it's safe.
        // The spaceman only ever records the *format-time* mark (a
        // checkpoint deliberately leaves the previous spaceman in
        // place), so take the larger of it and the mark derived from
        // what the live checkpoint actually references. Without that
        // second term every reopen restarts the bump allocator at the
        // same block and a second write session overwrites the first
        // session's extents.
        let spaceman_hw = read_spaceman_high_water(dev, &ctx);
        let derived_hw = derive_bump_high_water(dev, &ctx, apsb_paddr, &apsb_block);
        let bump_high_water = match spaceman_hw {
            Some(hw) => hw.max(derived_hw),
            None => derived_hw.max(total_blocks / 2),
        };

        Ok(Self {
            block_size,
            total_bytes,
            volume_name: apsb.volname.clone(),
            state: ApfsState::Write(WriteState {
                read,
                volume_name: apsb.volname,
                container_uuid,
                volume_uuid: apsb.vol_uuid,
                total_blocks,
                next_oid,
                num_files: apsb.num_files,
                num_directories: apsb.num_directories,
                num_symlinks: apsb.num_symlinks,
                cur_xid,
                next_xp_desc_slot,
                drec_layout,
                drec_case_fold,
                bump_high_water,
                apsb_template: apsb_block,
                nxsb_template: ctx.live_sb_block,
                volume_index: vol_index,
            }),
        })
    }

    /// List every populated `nx_fs_oid[]` slot. Encrypted volumes are
    /// returned with `encrypted = true` so callers can surface them in
    /// UIs even though [`Apfs::open_volume`] will refuse them.
    pub fn list_volumes(dev: &mut dyn BlockDevice) -> Result<Vec<VolumeInfo>> {
        let ctx = load_container(dev)?;
        let target_xid = ctx.live_sb.obj.xid;
        let mut out = Vec::new();
        for (i, &vol_oid) in ctx.live_sb.fs_oid.iter().enumerate() {
            if vol_oid == 0 {
                continue;
            }
            let mut dev_reader = DevReader {
                dev,
                block_size: ctx.block_size,
            };
            let vol_loc =
                match omap_lookup(&ctx.omap_root, vol_oid, target_xid, &mut |paddr, buf| {
                    dev_reader.read(paddr, buf)
                })? {
                    Some(v) => v,
                    None => continue,
                };
            let mut apsb_block = vec![0u8; ctx.block_size as usize];
            dev_reader.read(vol_loc.paddr, &mut apsb_block)?;
            let apsb = match ApfsSuperblock::decode(&apsb_block) {
                Ok(s) => s,
                Err(_) => continue,
            };
            const APFS_FS_UNENCRYPTED: u64 = 0x0000_0001;
            // `apfs_role` lives at offset 964; superblock.rs doesn't
            // capture it directly, so peek here.
            let role = if apsb_block.len() >= 966 {
                u16::from_le_bytes(apsb_block[964..966].try_into().unwrap())
            } else {
                0
            };
            out.push(VolumeInfo {
                index: i,
                vol_oid,
                name: apsb.volname.clone(),
                role,
                encrypted: apsb.fs_flags & APFS_FS_UNENCRYPTED == 0,
                uuid: apsb.vol_uuid,
            });
        }
        Ok(out)
    }

    /// Open the volume at `nx_fs_oid[index]`. Use [`Apfs::list_volumes`]
    /// to enumerate slots first.
    pub fn open_volume(dev: &mut dyn BlockDevice, index: usize) -> Result<Self> {
        let ctx = load_container(dev)?;
        Self::open_volume_with_ctx(dev, &ctx, index, None)
    }

    /// Internal: open a specific volume slot, optionally rebound to a
    /// snapshot view via `(sblock_paddr, snap_xid)`.
    fn open_volume_with_ctx(
        dev: &mut dyn BlockDevice,
        ctx: &ContainerCtx,
        index: usize,
        snapshot: Option<(u64, u64)>,
    ) -> Result<Self> {
        let volume = Self::resolve_volume(dev, ctx, index, snapshot)?;
        Ok(Self {
            block_size: ctx.block_size,
            total_bytes: ctx.total_bytes,
            volume_name: volume.apsb.volname,
            state: ApfsState::Read(volume.read),
        })
    }

    fn resolve_volume(
        dev: &mut dyn BlockDevice,
        ctx: &ContainerCtx,
        index: usize,
        snapshot: Option<(u64, u64)>,
    ) -> Result<ResolvedVolume> {
        if index >= ctx.live_sb.fs_oid.len() {
            return Err(crate::Error::InvalidArgument(format!(
                "apfs: volume index {index} out of range"
            )));
        }
        let vol_oid = ctx.live_sb.fs_oid[index];
        if vol_oid == 0 {
            return Err(crate::Error::InvalidArgument(format!(
                "apfs: nx_fs_oid[{index}] is empty"
            )));
        }
        let block_size = ctx.block_size;
        let target_xid = ctx.live_sb.obj.xid;
        let mut dev_reader = DevReader { dev, block_size };

        // Resolve the APSB physical block: either look it up live in the
        // container omap, or use a snapshot-supplied physical block.
        let apsb_paddr = match snapshot {
            Some((p, _)) => p,
            None => {
                let vol_loc =
                    omap_lookup(&ctx.omap_root, vol_oid, target_xid, &mut |paddr, buf| {
                        dev_reader.read(paddr, buf)
                    })?
                    .ok_or_else(|| {
                        crate::Error::InvalidImage(format!(
                            "apfs: container omap has no entry for volume oid {vol_oid:#x}"
                        ))
                    })?;
                vol_loc.paddr
            }
        };

        let mut apsb_block = vec![0u8; block_size as usize];
        dev_reader.read(apsb_paddr, &mut apsb_block)?;
        let apsb = ApfsSuperblock::decode(&apsb_block)?;

        // Bail early on encrypted volumes — we can't decrypt anything.
        const APFS_FS_UNENCRYPTED: u64 = 0x0000_0001;
        if apsb.fs_flags & APFS_FS_UNENCRYPTED == 0 {
            return Err(crate::Error::Unsupported(
                "apfs: encrypted volumes are not supported (read)".into(),
            ));
        }
        // A sealed volume (a signed system volume) keeps its file extents
        // in a separate file-extent tree (`apfs_fext_tree_oid`), not in
        // the fs-tree this reader walks: read as an ordinary volume, every
        // file would come back as zeros. Refuse it.
        if apsb.incompatible_features & APFS_INCOMPAT_SEALED_VOLUME != 0 {
            return Err(crate::Error::Unsupported(
                "apfs: sealed volumes (file-extent tree, integrity hashes) are not supported"
                    .into(),
            ));
        }

        // ---- Volume omap ----
        let vol_omap_phys =
            read_object::<OmapPhys>(dev_reader.dev, apsb.omap_oid, block_size, OmapPhys::decode)?;

        let mut vol_omap_root = vec![0u8; block_size as usize];
        dev_reader.read(vol_omap_phys.tree_oid, &mut vol_omap_root)?;

        // For snapshots the omap xid is the snapshot's xid; for the
        // live volume it's the APSB's own xid.
        let omap_xid = match snapshot {
            Some((_, xid)) => xid,
            None => apsb.obj.xid,
        };

        // ---- Resolve fsroot through the volume omap (multi-level safe) ----
        let fsroot_loc = omap_lookup(
            &vol_omap_root,
            apsb.root_tree_oid,
            omap_xid,
            &mut |paddr, buf| dev_reader.read(paddr, buf),
        )?
        .ok_or_else(|| {
            crate::Error::InvalidImage(format!(
                "apfs: volume omap has no entry for root_tree_oid {:#x} @ xid {omap_xid}",
                apsb.root_tree_oid
            ))
        })?;

        let mut fsroot_block = vec![0u8; block_size as usize];
        dev_reader.read(fsroot_loc.paddr, &mut fsroot_block)?;
        // Sanity-check the root is a btree (internal or leaf — both work).
        let fsroot_obj = ObjPhys::decode(&fsroot_block)?;
        let ot = fsroot_obj.type_and_flags & OBJECT_TYPE_MASK;
        if ot != obj::OBJECT_TYPE_BTREE && ot != obj::OBJECT_TYPE_BTREE_NODE {
            return Err(crate::Error::InvalidImage(format!(
                "apfs: fsroot o_type {ot:#x} is not a btree"
            )));
        }

        let drec_layout = if is_hashed_drec_layout(apsb.incompatible_features) {
            DrecKeyLayout::Hashed
        } else {
            DrecKeyLayout::Plain
        };
        let drec_case_fold = apsb.incompatible_features & APFS_INCOMPAT_CASE_INSENSITIVE != 0;

        let fs_ctx = FsTreeCtx::new(vol_omap_root, omap_xid, block_size as usize);

        Ok(ResolvedVolume {
            apsb_paddr,
            apsb_block,
            read: ReadState {
                space: space::SpaceQuery::new(ctx),
                snap_meta_tree_oid: apsb.snap_meta_tree_oid,
                volume_index: index,
                fsroot_block,
                fs_ctx: std::cell::RefCell::new(fs_ctx),
                drec_layout,
                drec_case_fold,
            },
            apsb,
        })
    }

    /// List every snapshot recorded in the volume's snapshot-metadata
    /// tree. The snap-meta tree is a physical B-tree; we read its root
    /// block directly. Multi-level snap-meta trees return `Unsupported`
    /// cleanly.
    pub fn list_snapshots(&self, dev: &mut dyn BlockDevice) -> Result<Vec<SnapshotInfo>> {
        let rs = self.read_state()?;
        if rs.snap_meta_tree_oid == 0 {
            return Ok(Vec::new());
        }
        let mut root = vec![0u8; self.block_size as usize];
        let off = rs.snap_meta_tree_oid.saturating_mul(self.block_size as u64);
        dev.read_at(off, &mut root)?;
        let node = btree::BTreeNode::decode(&root)?;
        if !node.is_leaf() {
            return Err(crate::Error::Unsupported(
                "apfs: multi-level snapshot-metadata trees are not supported".into(),
            ));
        }
        let mut out = Vec::new();
        for i in 0..node.nkeys {
            let (kb, vb) = node.entry_at(i, 0, 0)?;
            let (kind, xid) = match decode_snap_meta_key(kb) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if kind != jrec::APFS_TYPE_SNAP_METADATA {
                continue;
            }
            let meta = match SnapMetaVal::decode(vb) {
                Ok(m) => m,
                Err(_) => continue,
            };
            out.push(SnapshotInfo {
                xid,
                name: meta.name,
                sblock_paddr: meta.sblock_oid,
                create_time: meta.create_time,
            });
        }
        Ok(out)
    }

    /// Open a snapshot of this volume by transaction id.
    ///
    /// The returned [`Apfs`] reads through the same volume omap as
    /// `self` but filters lookups by the snapshot's xid, so it sees
    /// the on-disk state that existed at that xid.
    pub fn open_snapshot(&self, dev: &mut dyn BlockDevice, xid: u64) -> Result<Self> {
        let vol_index = self.read_state()?.volume_index;
        let snaps = self.list_snapshots(dev)?;
        let snap = snaps
            .iter()
            .find(|s| s.xid == xid)
            .ok_or_else(|| {
                crate::Error::InvalidArgument(format!("apfs: no snapshot with xid {xid}"))
            })?
            .clone();
        let ctx = load_container(dev)?;
        Self::open_volume_with_ctx(dev, &ctx, vol_index, Some((snap.sblock_paddr, snap.xid)))
    }

    /// Open a snapshot of this volume by name.
    pub fn open_snapshot_by_name(&self, dev: &mut dyn BlockDevice, name: &str) -> Result<Self> {
        let vol_index = self.read_state()?.volume_index;
        let snaps = self.list_snapshots(dev)?;
        let snap = snaps
            .iter()
            .find(|s| s.name == name)
            .ok_or_else(|| {
                crate::Error::InvalidArgument(format!("apfs: no snapshot named {name:?}"))
            })?
            .clone();
        let ctx = load_container(dev)?;
        Self::open_volume_with_ctx(dev, &ctx, vol_index, Some((snap.sblock_paddr, snap.xid)))
    }

    /// List the children of `path`. Only absolute paths starting at "/"
    /// are accepted; "" and "/" both resolve to the root directory.
    ///
    /// Walks the fs-tree top-down using a multi-level B-tree walker; the
    /// tree may be of any depth.
    pub fn list_path(
        &self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<Vec<crate::fs::DirEntry>> {
        let target_oid = self.resolve_path_to_oid(dev, path)?;
        self.list_dir(dev, target_oid)
    }

    /// Read every extended attribute attached to the inode at `path`.
    ///
    /// APFS xattrs are individual fs-tree records keyed by
    /// `(parent_oid, APFS_TYPE_XATTR, name)`; this walks that prefix
    /// range and returns each `(name → value)` pair as a `HashMap`.
    ///
    /// Embedded (`XATTR_DATA_EMBEDDED`) values come straight from the
    /// record. Dstream-backed values (`XATTR_DATA_STREAM`, used when a
    /// value is too large to embed — typically `com.apple.ResourceFork`)
    /// are read from the attribute's own data stream. A stream must be
    /// fully backed by extents inside the device, and one call reads at
    /// most 256 MiB of stream data: past that it returns
    /// `Error::Unsupported` rather than dropping the attribute.
    pub fn read_xattrs(
        &self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<std::collections::HashMap<String, Vec<u8>>> {
        let target_oid = self.resolve_path_to_oid(dev, path)?;
        let mut out = std::collections::HashMap::new();
        // Shared by every stream of this inode: a crafted inode can hang
        // many attributes on the same blocks.
        let mut budget = MAX_XATTR_STREAM_BYTES;
        for (name, x) in self.scan_xattrs(dev, target_oid)? {
            let value = match x {
                XattrRef::Embedded(v) => v,
                XattrRef::Stream { obj_id, size } => {
                    // Validate first, so a stream the image cannot hold is
                    // reported as malformed rather than as merely too big.
                    let stream = self.open_xattr_stream(dev, obj_id, size, &name)?;
                    if size > budget {
                        return Err(crate::Error::Unsupported(format!(
                            "apfs: xattr {name:?} of {path:?} is a {size}-byte data stream; \
                             read_xattrs reads at most {MAX_XATTR_STREAM_BYTES} bytes of \
                             stream-backed attributes per file"
                        )));
                    }
                    budget -= size;
                    stream.read_all(dev, self.block_size)?
                }
            };
            out.insert(name, value);
        }
        Ok(out)
    }

    /// Walk the `(oid, APFS_TYPE_XATTR)` records of an inode and return
    /// each attribute's name with either its embedded value or a
    /// reference to the data stream that holds it.
    fn scan_xattrs(&self, dev: &mut dyn BlockDevice, oid: u64) -> Result<Vec<(String, XattrRef)>> {
        let rs = self.read_state()?;
        let target = FsKeyTarget {
            oid,
            kind: APFS_TYPE_XATTR,
            tail: &[],
            drec_layout: rs.drec_layout,
        };
        let block_size = self.block_size;
        let mut ctx = rs.fs_ctx.borrow_mut();
        let mut out = Vec::new();
        let mut scan = RangeScan::start(&rs.fsroot_block, &target, &mut ctx, &mut |paddr, buf| {
            read_at_paddr(dev, paddr, block_size, buf)
        })?;
        while let Some((kb, vb)) = scan.next(&mut ctx, &mut |paddr, buf| {
            read_at_paddr(dev, paddr, block_size, buf)
        })? {
            // Key: j_xattr_key_t = j_key_t(8) + u16 name_len + name[name_len]
            if kb.len() < 10 {
                continue;
            }
            let nlen = u16::from_le_bytes(kb[8..10].try_into().unwrap()) as usize;
            if 10 + nlen > kb.len() || nlen == 0 {
                continue;
            }
            let raw = &kb[10..10 + nlen];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            let name = String::from_utf8_lossy(&raw[..end]).into_owned();
            // Value: j_xattr_val_t = u16 flags + u16 xdata_len + xdata
            if vb.len() < 4 {
                continue;
            }
            let flags = u16::from_le_bytes(vb[0..2].try_into().unwrap());
            let xdata_len = u16::from_le_bytes(vb[2..4].try_into().unwrap()) as usize;
            if flags & XATTR_DATA_EMBEDDED != 0 {
                if 4 + xdata_len > vb.len() {
                    continue;
                }
                out.push((name, XattrRef::Embedded(vb[4..4 + xdata_len].to_vec())));
            } else if flags & XATTR_DATA_STREAM != 0 {
                // xdata is a j_xattr_dstream_t: the stream's object id,
                // then its j_dstream_t (logical size first).
                if xdata_len < 16 || 4 + xdata_len > vb.len() {
                    return Err(crate::Error::InvalidImage(format!(
                        "apfs: xattr {name:?} of inode {oid:#x} has a truncated data-stream \
                         reference ({xdata_len} bytes)"
                    )));
                }
                let obj_id = u64::from_le_bytes(vb[4..12].try_into().unwrap());
                let size = u64::from_le_bytes(vb[12..20].try_into().unwrap());
                out.push((name, XattrRef::Stream { obj_id, size }));
            } else {
                return Err(crate::Error::InvalidImage(format!(
                    "apfs: xattr {name:?} of inode {oid:#x} is neither embedded nor a data \
                     stream (flags {flags:#06x})"
                )));
            }
        }
        Ok(out)
    }

    /// Resolve the data stream of a dstream-backed xattr into a
    /// validated extent list. The claimed size must fit the device and
    /// every byte of it must be backed by an extent that lies inside the
    /// device, so nothing sized from it can exceed what the image holds.
    fn open_xattr_stream(
        &self,
        dev: &mut dyn BlockDevice,
        obj_id: u64,
        size: u64,
        name: &str,
    ) -> Result<DataStream> {
        let dev_size = dev.total_size();
        let bad = |why: String| {
            crate::Error::InvalidImage(format!(
                "apfs: data stream {obj_id:#x} of xattr {name:?}: {why}"
            ))
        };
        if size > dev_size {
            return Err(bad(format!(
                "claims {size} bytes but the device is only {dev_size} bytes"
            )));
        }
        let mut extents = self.collect_extents(dev, obj_id)?;
        let bs = self.block_size as u64;
        let mut covered = 0u64;
        let mut used = 0usize;
        for &(la, ev) in &extents {
            if covered >= size {
                break;
            }
            if la != covered || ev.length == 0 {
                return Err(bad(format!(
                    "extent at logical offset {la} does not continue the stream at {covered}"
                )));
            }
            if ev.phys_block_num == 0 {
                return Err(bad(format!("hole at logical offset {la}")));
            }
            let inside = ev
                .phys_block_num
                .checked_mul(bs)
                .and_then(|start| start.checked_add(ev.length))
                .is_some_and(|end| end <= dev_size);
            if !inside {
                return Err(bad(format!(
                    "extent at block {} (+{} bytes) lies outside the device",
                    ev.phys_block_num, ev.length
                )));
            }
            // Cannot overflow: both terms are at most `dev_size`.
            covered = la + ev.length;
            used += 1;
        }
        if covered < size {
            return Err(bad(format!(
                "claims {size} bytes but its extents cover only {covered}"
            )));
        }
        extents.truncate(used);
        Ok(DataStream { extents, size })
    }

    /// Build the reader for a `UF_COMPRESSED` file: its content is the
    /// decmpfs payload, held in the `com.apple.decmpfs` xattr (inline
    /// types) or in `com.apple.ResourceFork` (resource-fork types), never
    /// in the inode's own data stream.
    fn open_decmpfs_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        oid: u64,
        path: &str,
    ) -> Result<ApfsFileReader<'a>> {
        let block_size = self.block_size;
        let mut header_attr = None;
        let mut fork_attr = None;
        for (name, x) in self.scan_xattrs(dev, oid)? {
            match name.as_str() {
                "com.apple.decmpfs" => header_attr = Some(x),
                "com.apple.ResourceFork" => fork_attr = Some(x),
                _ => {}
            }
        }
        let attr = match header_attr {
            Some(XattrRef::Embedded(v)) => v,
            Some(XattrRef::Stream { obj_id, size }) => {
                if size > MAX_XATTR_STREAM_BYTES {
                    return Err(crate::Error::InvalidImage(format!(
                        "apfs: {path:?} com.apple.decmpfs is a {size}-byte data stream"
                    )));
                }
                self.open_xattr_stream(dev, obj_id, size, "com.apple.decmpfs")?
                    .read_all(dev, block_size)?
            }
            None => {
                return Err(crate::Error::InvalidImage(format!(
                    "apfs: {path:?} has UF_COMPRESSED set but no com.apple.decmpfs xattr"
                )));
            }
        };
        let header = decmpfs::DecmpfsHeader::decode(&attr)?;
        let ctype = header.compression_type;
        let body = if ctype.is_resource_fork() {
            let fork = match fork_attr {
                Some(XattrRef::Embedded(v)) => ForkSource::Memory(v),
                Some(XattrRef::Stream { obj_id, size }) => ForkSource::Stream(
                    self.open_xattr_stream(dev, obj_id, size, "com.apple.ResourceFork")?,
                ),
                None => {
                    return Err(crate::Error::InvalidImage(format!(
                        "apfs: {path:?} decmpfs claims compression type {ctype:?} but the file \
                         has no com.apple.ResourceFork xattr"
                    )));
                }
            };
            // The table is validated against the fork, whose length the
            // stream checks above tied to the device: the table and each
            // compressed block are bounded by it, and the uncompressed
            // size by 64 KiB per table entry.
            let table = decmpfs::BlockTable::parse(
                ctype,
                fork.len(),
                header.uncompressed_size,
                &mut |off, buf| fork.read_at(dev, block_size, off, buf),
            )?;
            ReaderBody::Decmpfs(Box::new(DecmpfsBlocks {
                table,
                fork,
                scratch: Vec::new(),
                block: Vec::new(),
                loaded: None,
            }))
        } else {
            // `decompress_inline` refuses an uncompressed size the payload
            // could not decode to before it allocates for it.
            ReaderBody::Memory(decmpfs::decompress_inline(
                ctype,
                &attr[decmpfs::DecmpfsHeader::SIZE..],
                header.uncompressed_size,
            )?)
        };
        let size = match &body {
            ReaderBody::Memory(data) => data.len() as u64,
            ReaderBody::Decmpfs(d) => d.table.size(),
            ReaderBody::Extents => 0,
        };
        Ok(ApfsFileReader {
            dev,
            block_size,
            extents: Vec::new(),
            disjoint: true,
            size,
            cursor: 0,
            body,
        })
    }

    /// Read a symbolic link's target.
    ///
    /// APFS keeps the target in the `com.apple.fs.symlink` xattr on the
    /// link's inode, as a NUL-terminated path; the inode itself has no
    /// data stream. Images written by fstool before that was understood
    /// stored the target as a one-extent file body instead, so fall
    /// back to reading the inode's data when the xattr is absent.
    pub fn read_symlink(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let xattrs = self.read_xattrs(dev, path)?;
        if let Some(raw) = xattrs.get(write::APFS_SYMLINK_XATTR) {
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            return String::from_utf8(raw[..end].to_vec()).map_err(|e| {
                crate::Error::InvalidImage(format!(
                    "apfs: symlink target for {path:?} is not valid UTF-8: {e}"
                ))
            });
        }
        // Legacy fstool layout: the target as the inode's file body.
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut self.open_file_reader(dev, path)?, &mut buf)?;
        if buf.is_empty() {
            return Err(crate::Error::InvalidImage(format!(
                "apfs: {path:?} has no symlink target (no {} xattr and no file body)",
                write::APFS_SYMLINK_XATTR
            )));
        }
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8(buf[..end].to_vec()).map_err(|e| {
            crate::Error::InvalidImage(format!(
                "apfs: symlink target for {path:?} is not valid UTF-8: {e}"
            ))
        })
    }

    /// Open a regular file for streaming reads. The returned reader
    /// borrows `dev` so it can fetch data blocks lazily.
    ///
    /// A compressed file (`UF_COMPRESSED`) yields its uncompressed
    /// content: decmpfs types 1 / 3 (inline) are decoded up front, type 4
    /// (zlib in `com.apple.ResourceFork`) one 64 KiB block at a time.
    /// The LZVN / LZFSE types return `Error::Unsupported`.
    pub fn open_file_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<ApfsFileReader<'a>> {
        let target_oid = self.resolve_path_to_oid(dev, path)?;
        let (size, dstream_oid, compressed) = self.lookup_inode_size(dev, target_oid)?;
        if compressed {
            return self.open_decmpfs_reader(dev, target_oid, path);
        }
        let extents = self.collect_extents(dev, dstream_oid.unwrap_or(target_oid))?;
        // A malformed inode can advertise an enormous logical size (a u64
        // taken verbatim from the DSTREAM xfield) with no backing extents.
        // Reading such a file zero-fills holes up to `size`, so an exabyte-
        // sized declaration on a tiny image would make `read_to_end`
        // materialize gigabytes/exabytes of zeros. Clamp the effective file
        // size to the container byte count — no valid file can be larger
        // than the device that holds it.
        let size = size.min(dev.total_size());
        let disjoint = extents_are_disjoint(&extents);
        Ok(ApfsFileReader {
            dev,
            block_size: self.block_size,
            extents,
            disjoint,
            size,
            cursor: 0,
            body: ReaderBody::Extents,
        })
    }

    /// Change the permission bits (low 12 bits of `mode`) of the
    /// inode at `path`. Preserves the file-type bits.
    ///
    /// Writes a fresh APFS checkpoint — same COW pathway
    /// Return the drec key layout + case-fold flag for the active
    /// Write state. Used by every method that emits a fresh drec
    /// (create_*_at, rename, link) so the on-disk key matches the
    /// volume's `apfs_incompatible_features`. Panics if called
    /// outside Write state — callers always go through `commit_with_mutator`
    /// which already returns `Unsupported` for non-Write states.
    fn drec_layout_for_writes(&self) -> (DrecKeyLayout, bool) {
        match &self.state {
            ApfsState::Write(w) => (w.drec_layout, w.drec_case_fold),
            // commit_with_mutator handles the non-Write states; if we
            // got here without Write state something is very wrong.
            _ => (DrecKeyLayout::Plain, false),
        }
    }

    /// `rw::commit_with_mutator` uses for every other in-place
    /// mutation. The on-disk byte affected lives at offset 80..82
    /// of `j_inode_val_t`.
    pub fn chmod(&mut self, dev: &mut dyn BlockDevice, path: &str, mode_perms: u16) -> Result<()> {
        let target_oid = self.resolve_path_to_oid(dev, path)?;
        let new_perms = mode_perms & 0o7777;
        rw::commit_with_mutator(self, dev, |cx| {
            let records = &mut *cx.records;
            patch_inode_record(records, target_oid, |val| {
                if val.len() < jrec::J_INODE_VAL_FIXED_SIZE {
                    return;
                }
                let cur_mode = u16::from_le_bytes(val[80..82].try_into().unwrap());
                let new_mode = (cur_mode & 0xF000) | new_perms;
                val[80..82].copy_from_slice(&new_mode.to_le_bytes());
            });
            Ok(())
        })
    }

    /// Change ownership (owner/group) of the inode at `path`. POSIX
    /// `chown`. `j_inode_val_t` carries owner at offset 72..76 and
    /// group at 76..80.
    pub fn chown(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        owner: u32,
        group: u32,
    ) -> Result<()> {
        let target_oid = self.resolve_path_to_oid(dev, path)?;
        rw::commit_with_mutator(self, dev, |cx| {
            let records = &mut *cx.records;
            patch_inode_record(records, target_oid, |val| {
                if val.len() < jrec::J_INODE_VAL_FIXED_SIZE {
                    return;
                }
                val[72..76].copy_from_slice(&owner.to_le_bytes());
                val[76..80].copy_from_slice(&group.to_le_bytes());
            });
            Ok(())
        })
    }

    /// Stamp the modification / access / change timestamps on the
    /// inode at `path`. Each argument is a UNIX timestamp in
    /// nanoseconds (APFS native precision); `None` leaves the field
    /// unchanged. Layout: `mod_time` at 24..32, `change_time` at
    /// 32..40, `access_time` at 40..48 — all u64 little-endian.
    pub fn set_times(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        mtime_ns: Option<u64>,
        ctime_ns: Option<u64>,
        atime_ns: Option<u64>,
    ) -> Result<()> {
        let target_oid = self.resolve_path_to_oid(dev, path)?;
        rw::commit_with_mutator(self, dev, |cx| {
            let records = &mut *cx.records;
            patch_inode_record(records, target_oid, |val| {
                if val.len() < jrec::J_INODE_VAL_FIXED_SIZE {
                    return;
                }
                if let Some(m) = mtime_ns {
                    val[24..32].copy_from_slice(&m.to_le_bytes());
                }
                if let Some(c) = ctime_ns {
                    val[32..40].copy_from_slice(&c.to_le_bytes());
                }
                if let Some(a) = atime_ns {
                    val[40..48].copy_from_slice(&a.to_le_bytes());
                }
            });
            Ok(())
        })
    }

    /// Remove a dirent. Mirrors POSIX `unlink` for files and
    /// `rmdir` for empty directories. Decrements the target inode's
    /// link count; when the last link is gone, drops the inode +
    /// dstream + file_extent + xattr records (the bytes themselves
    /// stay on disk — the COW allocator never frees, only forgets).
    /// Refuses non-empty directories.
    pub fn remove_path(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<()> {
        let (layout, case_fold) = self.drec_layout_for_writes();
        let (parent_oid, name) = self.resolve_parent_and_name(dev, path)?;
        rw::commit_with_mutator(self, dev, |cx| {
            let records = &mut *cx.records;
            let (target_oid, dtype) = find_drec(records, parent_oid, &name, layout, case_fold)
                .ok_or_else(|| {
                    crate::Error::InvalidArgument(format!(
                        "apfs: no such entry {name:?} under inode {parent_oid}"
                    ))
                })?;
            // Empty-dir check for directories.
            if dtype == DT_DIR && drec_count_for(records, target_oid) > 0 {
                return Err(crate::Error::InvalidArgument(format!(
                    "apfs: directory {name:?} is not empty"
                )));
            }
            // Always drop the dirent.
            remove_drec(records, parent_oid, &name, layout, case_fold);
            // For dirs: drop the inode (always — POSIX dirs never
            // hardlink); decrement parent's nchildren.
            if dtype == DT_DIR {
                remove_all_records_for_oid(records, target_oid);
                patch_inode_record(records, parent_oid, |v| {
                    if v.len() >= jrec::J_INODE_VAL_FIXED_SIZE {
                        let cur = i32::from_le_bytes(v[56..60].try_into().unwrap());
                        v[56..60].copy_from_slice(&(cur - 1).to_le_bytes());
                    }
                });
                return Ok(());
            }
            // Non-dir: hardlink-aware unlink. Decrement target's
            // nlink; only purge the inode + payload when the last
            // link goes.
            let mut last_link = false;
            patch_inode_record(records, target_oid, |v| {
                if v.len() >= jrec::J_INODE_VAL_FIXED_SIZE {
                    let cur = i32::from_le_bytes(v[56..60].try_into().unwrap());
                    let new = cur.saturating_sub(1);
                    v[56..60].copy_from_slice(&new.to_le_bytes());
                    if new <= 0 {
                        last_link = true;
                    }
                }
            });
            if last_link {
                remove_all_records_for_oid(records, target_oid);
            }
            // Decrement parent nchildren for non-dir removal too.
            patch_inode_record(records, parent_oid, |v| {
                if v.len() >= jrec::J_INODE_VAL_FIXED_SIZE {
                    let cur = i32::from_le_bytes(v[56..60].try_into().unwrap());
                    v[56..60].copy_from_slice(&(cur - 1).to_le_bytes());
                }
            });
            Ok(())
        })
    }

    /// Rename a dirent. Cross-directory moves of a directory rewrite
    /// the target inode's `parent_id` and adjust both parents'
    /// nchildren. Hardlinks survive a rename (we never touch the
    /// target inode's data).
    pub fn rename(
        &mut self,
        dev: &mut dyn BlockDevice,
        old_path: &str,
        new_path: &str,
    ) -> Result<()> {
        let (old_parent, old_name) = self.resolve_parent_and_name(dev, old_path)?;
        let (new_parent, new_name) = self.resolve_parent_and_name(dev, new_path)?;
        let (layout, case_fold) = self.drec_layout_for_writes();
        rw::commit_with_mutator(self, dev, |cx| {
            let records = &mut *cx.records;
            let (target_oid, dtype) = find_drec(records, old_parent, &old_name, layout, case_fold)
                .ok_or_else(|| {
                    crate::Error::InvalidArgument(format!(
                        "apfs: rename source {old_name:?} not found"
                    ))
                })?;
            if find_drec(records, new_parent, &new_name, layout, case_fold).is_some() {
                return Err(crate::Error::InvalidArgument(format!(
                    "apfs: rename target {new_name:?} already exists"
                )));
            }
            remove_drec(records, old_parent, &old_name, layout, case_fold);
            let (k, v) = write::build_drec_record(
                new_parent, &new_name, target_oid, dtype, layout, case_fold,
            )?;
            records.push((k, v));
            if old_parent != new_parent {
                // Update both parents' nchildren.
                patch_inode_record(records, old_parent, |v| {
                    if v.len() >= jrec::J_INODE_VAL_FIXED_SIZE {
                        let cur = i32::from_le_bytes(v[56..60].try_into().unwrap());
                        v[56..60].copy_from_slice(&(cur - 1).to_le_bytes());
                    }
                });
                patch_inode_record(records, new_parent, |v| {
                    if v.len() >= jrec::J_INODE_VAL_FIXED_SIZE {
                        let cur = i32::from_le_bytes(v[56..60].try_into().unwrap());
                        v[56..60].copy_from_slice(&(cur + 1).to_le_bytes());
                    }
                });
                // Directory move also rewrites the target's parent
                // pointer at offset 0..8 of its j_inode_val_t.
                if dtype == DT_DIR {
                    patch_inode_record(records, target_oid, |v| {
                        if v.len() >= 8 {
                            v[0..8].copy_from_slice(&new_parent.to_le_bytes());
                        }
                    });
                }
            }
            Ok(())
        })
    }

    /// Create a hardlink to an existing non-directory inode. Writes
    /// a fresh drec under `new_parent_path` pointing at the target
    /// and bumps the target inode's nlink. POSIX disallows hardlinks
    /// to directories — we refuse them up front.
    pub fn link(
        &mut self,
        dev: &mut dyn BlockDevice,
        existing_path: &str,
        new_path: &str,
    ) -> Result<()> {
        let target_oid = self.resolve_path_to_oid(dev, existing_path)?;
        let (new_parent, new_name) = self.resolve_parent_and_name(dev, new_path)?;
        // Peek at the source's dtype before we commit so we can refuse
        // dir hardlinks cleanly.
        let target_dtype = self.lookup_inode_dtype(dev, target_oid)?;
        if target_dtype == DT_DIR {
            return Err(crate::Error::InvalidArgument(
                "apfs: cannot hardlink to a directory".into(),
            ));
        }
        let (layout, case_fold) = self.drec_layout_for_writes();
        rw::commit_with_mutator(self, dev, |cx| {
            let records = &mut *cx.records;
            if find_drec(records, new_parent, &new_name, layout, case_fold).is_some() {
                return Err(crate::Error::InvalidArgument(format!(
                    "apfs: link target {new_name:?} already exists"
                )));
            }
            let (k, v) = write::build_drec_record(
                new_parent,
                &new_name,
                target_oid,
                target_dtype,
                layout,
                case_fold,
            )?;
            records.push((k, v));
            patch_inode_record(records, target_oid, |v| {
                if v.len() >= jrec::J_INODE_VAL_FIXED_SIZE {
                    let cur = i32::from_le_bytes(v[56..60].try_into().unwrap());
                    v[56..60].copy_from_slice(&(cur + 1).to_le_bytes());
                }
            });
            patch_inode_record(records, new_parent, |v| {
                if v.len() >= jrec::J_INODE_VAL_FIXED_SIZE {
                    let cur = i32::from_le_bytes(v[56..60].try_into().unwrap());
                    v[56..60].copy_from_slice(&(cur + 1).to_le_bytes());
                }
            });
            Ok(())
        })
    }

    /// Create a new regular file at `path` containing `data` with the
    /// given permission bits. Writes a fresh APFS checkpoint via the
    /// same COW pathway every other Write-state mutation uses
    /// (`rw::commit_with_mutator`). Allocates a single fresh extent
    /// for the body — empty files emit only the inode + drec records.
    ///
    /// Errors when the parent directory doesn't exist, the leaf name
    /// already exists in that directory, or the device doesn't have
    /// enough free blocks for the new extent.
    pub fn create_file_at(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        data: &[u8],
        mode: u16,
        mtime_ns: u64,
    ) -> Result<()> {
        // Thin adapter over the streaming variant: an in-memory body is
        // just a `Cursor` read forward once. Kept for callers/tests that
        // already hold the bytes.
        let mut cursor = std::io::Cursor::new(data);
        self.create_file_at_streaming(dev, path, &mut cursor, data.len() as u64, mode, mtime_ns)
    }

    /// Like [`Self::create_file_at`] but streams the body forward from a
    /// borrowed reader instead of materialising it. Exactly `len` bytes
    /// are pulled from `body` and written block-at-a-time into a freshly
    /// bump-allocated extent — the whole file is never buffered in RAM.
    /// A short read is zero-padded (see
    /// `write_extent_from_reader`).
    pub fn create_file_at_streaming(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        body: &mut dyn std::io::Read,
        len: u64,
        mode: u16,
        mtime_ns: u64,
    ) -> Result<()> {
        let (parent_oid, name) = self.resolve_parent_and_name(dev, path)?;
        let (layout, case_fold) = self.drec_layout_for_writes();
        rw::commit_with_mutator(self, dev, |cx| {
            if find_drec(cx.records, parent_oid, &name, layout, case_fold).is_some() {
                return Err(crate::Error::InvalidArgument(format!(
                    "apfs: create_file: {name:?} already exists under inode {parent_oid}"
                )));
            }
            let oid = cx.alloc_oid();
            let bs = cx.block_size();
            let size = len;
            // Allocate one extent + stream the body into it. Empty files
            // skip the extent and the matching FILE_EXTENT / DSTREAM_ID
            // records — mirrors the single-pass writer's convention.
            if size > 0 {
                let paddr = cx.alloc_extent(size)?;
                cx.write_extent_from_reader(paddr, body, size)?;
                for (k, v) in write::build_file_extent_records(oid, 0, size, paddr, bs) {
                    cx.records.push((k, v));
                }
            }
            // INODE for the new file, then the DREC under the parent.
            let (ik, iv) = write::build_inode_record(
                oid,
                parent_oid,
                write::mode_reg(mode),
                size,
                bs,
                mtime_ns,
            );
            cx.records.push((ik, iv));
            let (dk, dv) =
                write::build_drec_record(parent_oid, &name, oid, DT_REG, layout, case_fold)?;
            cx.records.push((dk, dv));
            // Bump the parent dir's nchildren counter.
            patch_inode_record(cx.records, parent_oid, |v| {
                if v.len() >= jrec::J_INODE_VAL_FIXED_SIZE {
                    let cur = i32::from_le_bytes(v[56..60].try_into().unwrap());
                    v[56..60].copy_from_slice(&(cur + 1).to_le_bytes());
                }
            });
            cx.note_new_file();
            Ok(())
        })
    }

    /// Create an empty directory at `path` with the given permission
    /// bits. Writes a fresh checkpoint via `rw::commit_with_mutator`.
    /// Errors when the parent doesn't exist or the leaf name is
    /// already taken.
    pub fn create_dir_at(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        mode: u16,
        mtime_ns: u64,
    ) -> Result<()> {
        let (parent_oid, name) = self.resolve_parent_and_name(dev, path)?;
        let (layout, case_fold) = self.drec_layout_for_writes();
        rw::commit_with_mutator(self, dev, |cx| {
            if find_drec(cx.records, parent_oid, &name, layout, case_fold).is_some() {
                return Err(crate::Error::InvalidArgument(format!(
                    "apfs: create_dir: {name:?} already exists under inode {parent_oid}"
                )));
            }
            let oid = cx.alloc_oid();
            let bs = cx.block_size();
            // Directories carry no DSTREAM xfield (dstream_size = 0
            // + mode is S_IFDIR → has_dstream is false in
            // build_inode_record).
            let (ik, iv) =
                write::build_inode_record(oid, parent_oid, write::mode_dir(mode), 0, bs, mtime_ns);
            cx.records.push((ik, iv));
            let (dk, dv) =
                write::build_drec_record(parent_oid, &name, oid, DT_DIR, layout, case_fold)?;
            cx.records.push((dk, dv));
            patch_inode_record(cx.records, parent_oid, |v| {
                if v.len() >= jrec::J_INODE_VAL_FIXED_SIZE {
                    let cur = i32::from_le_bytes(v[56..60].try_into().unwrap());
                    v[56..60].copy_from_slice(&(cur + 1).to_le_bytes());
                }
            });
            cx.note_new_dir();
            Ok(())
        })
    }

    /// Create a symbolic link at `path` pointing at `target` (the
    /// raw string is stored verbatim — APFS doesn't normalise it).
    /// The target goes into the `com.apple.fs.symlink` xattr, which is
    /// where APFS keeps it and the only place macOS looks; see
    /// [`Apfs::read_symlink`].
    pub fn create_symlink_at(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        target: &str,
        mode: u16,
        mtime_ns: u64,
    ) -> Result<()> {
        let (parent_oid, name) = self.resolve_parent_and_name(dev, path)?;
        let target_bytes = target.as_bytes();
        let size = target_bytes.len() as u64;
        if size == 0 {
            return Err(crate::Error::InvalidArgument(
                "apfs: symlink target must be non-empty".into(),
            ));
        }
        let (layout, case_fold) = self.drec_layout_for_writes();
        rw::commit_with_mutator(self, dev, |cx| {
            if find_drec(cx.records, parent_oid, &name, layout, case_fold).is_some() {
                return Err(crate::Error::InvalidArgument(format!(
                    "apfs: create_symlink: {name:?} already exists under inode {parent_oid}"
                )));
            }
            let oid = cx.alloc_oid();
            let bs = cx.block_size();
            let (ik, iv) =
                write::build_inode_record(oid, parent_oid, write::mode_lnk(mode), 0, bs, mtime_ns);
            cx.records.push((ik, iv));
            let (xk, xv) = write::build_symlink_xattr_record(oid, target)?;
            cx.records.push((xk, xv));
            let (dk, dv) =
                write::build_drec_record(parent_oid, &name, oid, DT_LNK, layout, case_fold)?;
            cx.records.push((dk, dv));
            patch_inode_record(cx.records, parent_oid, |v| {
                if v.len() >= jrec::J_INODE_VAL_FIXED_SIZE {
                    let cur = i32::from_le_bytes(v[56..60].try_into().unwrap());
                    v[56..60].copy_from_slice(&(cur + 1).to_le_bytes());
                }
            });
            cx.note_new_symlink();
            Ok(())
        })
    }

    /// Set an embedded extended attribute on the inode at `path`. If
    /// the xattr already exists it's replaced; otherwise it's
    /// inserted. Refuses values larger than 3804 bytes
    /// (`APFS_XATTR_MAX_EMBEDDED_SIZE`) — dstream-backed xattrs are
    /// not yet implemented.
    pub fn set_xattr(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        name: &str,
        value: &[u8],
    ) -> Result<()> {
        let target_oid = self.resolve_path_to_oid(dev, path)?;
        rw::commit_with_mutator(self, dev, |cx| {
            // Drop any pre-existing record for the same (target_oid,
            // XATTR, name) so the replace is idempotent.
            remove_xattr_record(cx.records, target_oid, name);
            let (k, v) = write::build_xattr_record(target_oid, name, value)?;
            cx.records.push((k, v));
            Ok(())
        })
    }

    /// Remove an embedded extended attribute from the inode at
    /// `path`. No-op when the named xattr doesn't exist (mirrors
    /// `removexattr(2)` semantics on most platforms — we don't
    /// distinguish "no such attribute" from success here).
    pub fn remove_xattr(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        name: &str,
    ) -> Result<()> {
        let target_oid = self.resolve_path_to_oid(dev, path)?;
        rw::commit_with_mutator(self, dev, |cx| {
            remove_xattr_record(cx.records, target_oid, name);
            Ok(())
        })
    }

    /// Total container capacity in bytes (`nx_block_count * nx_block_size`).
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Container block size (`nx_block_size`) in bytes.
    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    /// Volume name from the volume superblock.
    pub fn volume_name(&self) -> &str {
        &self.volume_name
    }

    // ---- internal walker helpers ----

    /// Resolve the parent inode + leaf name of a path. Errors when
    /// the path is "/" (which has no parent in our model) or any
    /// intermediate component is missing.
    fn resolve_parent_and_name(
        &self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<(u64, String)> {
        let comps: Vec<&str> = split_path(path);
        if comps.is_empty() {
            return Err(crate::Error::InvalidArgument(
                "apfs: cannot operate on the root directory itself".into(),
            ));
        }
        let leaf = comps.last().unwrap().to_string();
        let mut cur = ROOT_DIR_INO;
        for part in &comps[..comps.len() - 1] {
            cur = self.find_drec_child(dev, cur, part)?.ok_or_else(|| {
                crate::Error::InvalidArgument(format!(
                    "apfs: no such entry {part:?} under {path:?}"
                ))
            })?;
        }
        Ok((cur, leaf))
    }

    /// Resolve an inode's dtype (DT_REG / DT_DIR / DT_LNK). Cheaper
    /// than a full record dump and used as a pre-flight check for
    /// link() (which refuses dirs without committing a checkpoint).
    fn lookup_inode_dtype(&self, dev: &mut dyn BlockDevice, oid: u64) -> Result<u16> {
        let rs = self.read_state()?;
        let target = FsKeyTarget {
            oid,
            kind: APFS_TYPE_INODE,
            tail: &[],
            drec_layout: rs.drec_layout,
        };
        let block_size = self.block_size;
        let mut ctx = rs.fs_ctx.borrow_mut();
        let mut scan = RangeScan::start(&rs.fsroot_block, &target, &mut ctx, &mut |paddr, buf| {
            read_at_paddr(dev, paddr, block_size, buf)
        })?;
        if let Some((_kb, vb)) = scan.next(&mut ctx, &mut |paddr, buf| {
            read_at_paddr(dev, paddr, block_size, buf)
        })? {
            let ino = InodeVal::decode(&vb)?;
            return Ok(match ino.mode & 0o170_000 {
                0o040_000 => DT_DIR,
                0o120_000 => DT_LNK,
                _ => DT_REG,
            });
        }
        Err(crate::Error::InvalidArgument(format!(
            "apfs: no inode record for oid {oid:#x}"
        )))
    }

    /// Read and decode the full inode record for `oid`.
    fn read_inode_val(&self, dev: &mut dyn BlockDevice, oid: u64) -> Result<InodeVal> {
        let rs = self.read_state()?;
        let target = FsKeyTarget {
            oid,
            kind: APFS_TYPE_INODE,
            tail: &[],
            drec_layout: rs.drec_layout,
        };
        let block_size = self.block_size;
        let mut ctx = rs.fs_ctx.borrow_mut();
        let mut scan = RangeScan::start(&rs.fsroot_block, &target, &mut ctx, &mut |paddr, buf| {
            read_at_paddr(dev, paddr, block_size, buf)
        })?;
        if let Some((_kb, vb)) = scan.next(&mut ctx, &mut |paddr, buf| {
            read_at_paddr(dev, paddr, block_size, buf)
        })? {
            return InodeVal::decode(&vb);
        }
        Err(crate::Error::InvalidArgument(format!(
            "apfs: no inode record for oid {oid:#x}"
        )))
    }

    /// Walk path components, resolving each name through its parent's
    /// directory records. Returns the target's object id.
    pub fn resolve_path_to_oid(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<u64> {
        let mut cur = ROOT_DIR_INO;
        for part in split_path(path) {
            cur = self.find_drec_child(dev, cur, part)?.ok_or_else(|| {
                crate::Error::InvalidArgument(format!(
                    "apfs: no such entry {part:?} under {path:?}"
                ))
            })?;
        }
        Ok(cur)
    }

    /// Find the child named `name` under directory inode `parent_oid`.
    ///
    /// Tries a point lookup first — the exact key on plain-key volumes,
    /// the name's hash bucket on hashed-key ones — which costs one
    /// root-to-leaf descent. On a miss it falls back to a range scan
    /// over every drec under the parent, so a name whose on-disk key we
    /// can't reproduce (a hash computed differently from the kernel's,
    /// a non-conforming writer) is still found exactly as before.
    fn find_drec_child(
        &self,
        dev: &mut dyn BlockDevice,
        parent_oid: u64,
        name: &str,
    ) -> Result<Option<u64>> {
        let rs = self.read_state()?;
        let layout = rs.drec_layout;
        let case_fold = rs.drec_case_fold;
        let block_size = self.block_size;
        let mut ctx = rs.fs_ctx.borrow_mut();
        let fast = match layout {
            DrecKeyLayout::Plain => {
                let tail = fstree::make_drec_target_tail(name, layout);
                let exact = FsKeyTarget {
                    oid: parent_oid,
                    kind: APFS_TYPE_DIR_REC,
                    tail: &tail,
                    drec_layout: layout,
                };
                fstree::lookup(&rs.fsroot_block, &exact, &mut ctx, &mut |paddr, buf| {
                    read_at_paddr(dev, paddr, block_size, buf)
                })?
                .map(|vb| DrecVal::decode(&vb).map(|v| v.file_id))
                .transpose()?
            }
            DrecKeyLayout::Hashed => {
                let nh = write::apfs_drec_name_len_and_hash(name, case_fold);
                fstree::find_hashed_drec(
                    &rs.fsroot_block,
                    parent_oid,
                    nh,
                    &mut ctx,
                    &mut |paddr, buf| read_at_paddr(dev, paddr, block_size, buf),
                    |kb, vb| {
                        let key = decode_drec_key(kb, layout)?;
                        if drec_names_match(&key.name, name, layout, case_fold) {
                            Ok(Some(DrecVal::decode(vb)?.file_id))
                        } else {
                            Ok(None)
                        }
                    },
                )?
            }
        };
        if fast.is_some() {
            return Ok(fast);
        }
        let target = FsKeyTarget {
            oid: parent_oid,
            kind: APFS_TYPE_DIR_REC,
            tail: &[],
            drec_layout: layout,
        };
        let mut scan = RangeScan::start(&rs.fsroot_block, &target, &mut ctx, &mut |paddr, buf| {
            read_at_paddr(dev, paddr, block_size, buf)
        })?;
        while let Some((kb, vb)) = scan.next(&mut ctx, &mut |paddr, buf| {
            read_at_paddr(dev, paddr, block_size, buf)
        })? {
            let key = decode_drec_key(&kb, layout)?;
            if drec_names_match(&key.name, name, layout, case_fold) {
                let val = DrecVal::decode(&vb)?;
                return Ok(Some(val.file_id));
            }
        }
        Ok(None)
    }

    /// List the entries inside `dir_oid` by range-scanning all drec
    /// records whose key shares the `(dir_oid, DIR_REC)` prefix.
    fn list_dir(
        &self,
        dev: &mut dyn BlockDevice,
        dir_oid: u64,
    ) -> Result<Vec<crate::fs::DirEntry>> {
        use crate::fs::{DirEntry as FsDirEntry, EntryKind};
        let rs = self.read_state()?;
        let layout = rs.drec_layout;
        let target = FsKeyTarget {
            oid: dir_oid,
            kind: APFS_TYPE_DIR_REC,
            tail: &[],
            drec_layout: layout,
        };
        let block_size = self.block_size;
        let mut ctx = rs.fs_ctx.borrow_mut();
        let mut out = Vec::new();
        let mut scan = RangeScan::start(&rs.fsroot_block, &target, &mut ctx, &mut |paddr, buf| {
            read_at_paddr(dev, paddr, block_size, buf)
        })?;
        while let Some((kb, vb)) = scan.next(&mut ctx, &mut |paddr, buf| {
            read_at_paddr(dev, paddr, block_size, buf)
        })? {
            let Ok(key) = decode_drec_key(&kb, layout) else {
                continue;
            };
            let val = match DrecVal::decode(&vb) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let kind = match val.dtype() {
                DT_DIR => EntryKind::Dir,
                DT_REG => EntryKind::Regular,
                DT_LNK => EntryKind::Symlink,
                jrec::DT_FIFO => EntryKind::Fifo,
                jrec::DT_CHR => EntryKind::Char,
                jrec::DT_BLK => EntryKind::Block,
                jrec::DT_SOCK => EntryKind::Socket,
                _ => EntryKind::Unknown,
            };
            out.push((
                val.file_id,
                FsDirEntry {
                    name: key.name,
                    inode: val.file_id as u32,
                    kind,
                    size: 0,
                },
            ));
        }
        // Release the scan's borrow of the shared fs-tree context before
        // the per-entry inode lookups below re-borrow it.
        drop(scan);
        drop(ctx);
        // Directory records carry no size, so a regular file's size
        // comes from its inode — the same `data_size()` that `getattr`
        // and the body reader use, so listings agree with both. One
        // inode lookup per regular file; the lookups share the fs-tree
        // / omap node caches in `fs_ctx`, so a large directory mostly
        // re-hits already-loaded nodes. A dangling drec (no inode
        // record) keeps the old size of 0 rather than failing the whole
        // listing, matching how undecodable drecs are skipped above.
        Ok(out
            .into_iter()
            .map(|(oid, mut e)| {
                if e.kind == EntryKind::Regular
                    && let Ok(ino) = self.read_inode_val(dev, oid)
                {
                    e.size = ino.data_size();
                }
                e
            })
            .collect())
    }

    /// Find the inode record for `oid` and return `(size, dstream_oid,
    /// compressed)`. `compressed` is `UF_COMPRESSED`: the content is then
    /// a decmpfs payload in the inode's xattrs, not its data stream.
    /// Inode records have an empty type-specific tail; a single
    /// `(oid, APFS_TYPE_INODE)` range scan yields exactly the one we
    /// want (at most one record per oid in a fs-tree).
    fn lookup_inode_size(
        &self,
        dev: &mut dyn BlockDevice,
        oid: u64,
    ) -> Result<(u64, Option<u64>, bool)> {
        let rs = self.read_state()?;
        let target = FsKeyTarget {
            oid,
            kind: APFS_TYPE_INODE,
            tail: &[],
            drec_layout: rs.drec_layout,
        };
        let block_size = self.block_size;
        let mut ctx = rs.fs_ctx.borrow_mut();
        let mut scan = RangeScan::start(&rs.fsroot_block, &target, &mut ctx, &mut |paddr, buf| {
            read_at_paddr(dev, paddr, block_size, buf)
        })?;
        if let Some((_kb, vb)) = scan.next(&mut ctx, &mut |paddr, buf| {
            read_at_paddr(dev, paddr, block_size, buf)
        })? {
            let ino = InodeVal::decode(&vb)?;
            const S_IFMT: u16 = 0o170_000;
            const S_IFREG: u16 = 0o100_000;
            const S_IFLNK: u16 = 0o120_000;
            let mt = ino.mode & S_IFMT;
            if mt != S_IFREG && mt != S_IFLNK {
                return Err(crate::Error::InvalidArgument(format!(
                    "apfs: oid {oid:#x} is not a regular file (mode {:#o})",
                    ino.mode
                )));
            }
            let compressed = ino.bsd_flags & jrec::UF_COMPRESSED != 0;
            let size = ino.data_size();
            let dstream_oid = if ino.private_id != 0 && ino.private_id != oid {
                Some(ino.private_id)
            } else {
                None
            };
            return Ok((size, dstream_oid, compressed));
        }
        Err(crate::Error::InvalidArgument(format!(
            "apfs: no inode record for oid {oid:#x}"
        )))
    }

    /// Range-scan all `j_file_extent` records keyed under `dstream_oid`,
    /// returning them in ascending `logical_addr` order. The B-tree
    /// itself yields entries in sorted order; we sort defensively to
    /// tolerate badly written images.
    fn collect_extents(
        &self,
        dev: &mut dyn BlockDevice,
        dstream_oid: u64,
    ) -> Result<Vec<(u64, FileExtentVal)>> {
        let rs = self.read_state()?;
        let target = FsKeyTarget {
            oid: dstream_oid,
            kind: APFS_TYPE_FILE_EXTENT,
            tail: &[],
            drec_layout: rs.drec_layout,
        };
        let block_size = self.block_size;
        let mut ctx = rs.fs_ctx.borrow_mut();
        let mut out = Vec::new();
        let mut scan = RangeScan::start(&rs.fsroot_block, &target, &mut ctx, &mut |paddr, buf| {
            read_at_paddr(dev, paddr, block_size, buf)
        })?;
        while let Some((kb, vb)) = scan.next(&mut ctx, &mut |paddr, buf| {
            read_at_paddr(dev, paddr, block_size, buf)
        })? {
            let logical_addr = if kb.len() >= 16 {
                u64::from_le_bytes(kb[8..16].try_into().unwrap())
            } else {
                continue;
            };
            let val = match FileExtentVal::decode(&vb) {
                Ok(v) => v,
                Err(_) => continue,
            };
            out.push((logical_addr, val));
        }
        out.sort_by_key(|(la, _)| *la);
        Ok(out)
    }
}

/// `Filesystem` adapter for APFS. An [`Apfs`] opened via
/// [`Apfs::open`] is read-only — mutation calls return `Unsupported`.
/// An [`Apfs`] returned by [`Apfs::format`] is in pending-write mode:
/// `create_file` / `create_dir` / `create_symlink` buffer operations
/// in memory and `flush` drains them into a fresh image through
/// [`write::ApfsWriter`]. After `flush` the [`Apfs`] is in read mode
/// and behaves like a freshly-opened image.
impl crate::fs::Filesystem for Apfs {
    /// Capacity is shared by the volumes of an APFS container. A pending
    /// format has no allocation state yet. Leave counts unknown if the
    /// mounted checkpoint has no readable space-manager mapping.
    fn statfs(&mut self, dev: &mut dyn BlockDevice) -> Result<crate::fs::StatFs> {
        let mut stats = crate::fs::StatFs {
            block_size: self.block_size,
            ..Default::default()
        };
        let blocks = self.total_bytes / u64::from(self.block_size);
        let free = match &mut self.state {
            ApfsState::PendingWrite(_) => None,
            ApfsState::Read(r) => r.space.free(dev, self.block_size, blocks),
            ApfsState::Write(w) => blocks.checked_sub(w.bump_high_water),
        };
        if let Some(free) = free {
            stats.blocks = blocks;
            stats.blocks_free = free;
            stats.blocks_avail = free;
        }
        Ok(stats)
    }

    fn read_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<std::path::PathBuf> {
        let path_str = path.to_str().ok_or_else(|| {
            crate::Error::InvalidArgument("apfs: non-UTF-8 path in read_symlink".into())
        })?;
        Ok(std::path::PathBuf::from(Apfs::read_symlink(
            self, dev, path_str,
        )?))
    }

    fn streams_immediately(&self) -> bool {
        match &self.state {
            ApfsState::PendingWrite(p) => p.next_block.is_some(),
            ApfsState::Write(_) => true,
            ApfsState::Read(_) => false,
        }
    }

    fn create_file(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        src: crate::fs::FileSource,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        // Adapter over the streaming path: open the source as a forward
        // reader and hand it to `create_file_streaming`. No whole-file
        // Vec — the Write path streams block-at-a-time, the deferred
        // PendingWrite path stages only what it must (see below).
        let (mut reader, len) = src
            .open()
            .map_err(|e| crate::Error::Io(std::io::Error::other(e)))?;
        self.create_file_streaming(dev, path, &mut reader, len, meta)
    }

    fn create_file_streaming(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        body: &mut dyn std::io::Read,
        len: u64,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        match &self.state {
            ApfsState::Read(_) => Err(crate::Error::Unsupported(
                "apfs: create_file on a read-only image (use Apfs::open_writable for re-opens)"
                    .into(),
            )),
            ApfsState::Write(_) => {
                let path_str = path
                    .to_str()
                    .ok_or_else(|| crate::Error::InvalidArgument("apfs: non-UTF-8 path".into()))?;
                // True forward streaming: the extent writer pulls exactly
                // `len` bytes from `body` and lands them block-at-a-time.
                self.create_file_at_streaming(
                    dev,
                    path_str,
                    body,
                    len,
                    meta.mode,
                    meta_mtime_ns(&meta),
                )
            }
            ApfsState::PendingWrite(_) => {
                use std::io::Read;
                let pw = pending_write_mut(&mut self.state)?;
                let (parent_oid, name) = pw.resolve_parent(path)?;
                let mut reader = body.take(len);
                let data = if let Some(start) = pw.next_block {
                    PendingFile::Written(write::WrittenFile::stream(
                        dev,
                        self.block_size,
                        pw.total_blocks,
                        start,
                        &mut reader,
                        len,
                    )?)
                } else {
                    let mut bytes = Vec::with_capacity(len.min(64 * 1024 * 1024) as usize);
                    reader.read_to_end(&mut bytes)?;
                    PendingFile::Buffered(bytes)
                };
                if reader.limit() != 0 {
                    return Err(crate::Error::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "apfs: incomplete input file",
                    )));
                }
                if let PendingFile::Written(file) = &data {
                    pw.next_block = Some(file.end());
                }
                pw.ops.push(PendingOp::File {
                    parent_oid,
                    name,
                    mode: meta.mode,
                    mtime_ns: meta_mtime_ns(&meta),
                    data,
                });
                // Consume an oid slot so future creates see the same
                // sequence the writer will use. add_file_from_reader
                // allocates one oid.
                pw.next_oid = pw.next_oid.saturating_add(1);
                Ok(())
            }
        }
    }

    fn create_dir(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        match &self.state {
            ApfsState::Read(_) => Err(crate::Error::Unsupported(
                "apfs: create_dir on a read-only image".into(),
            )),
            ApfsState::Write(_) => {
                let path_str = path
                    .to_str()
                    .ok_or_else(|| crate::Error::InvalidArgument("apfs: non-UTF-8 path".into()))?;
                self.create_dir_at(dev, path_str, meta.mode, meta_mtime_ns(&meta))
            }
            ApfsState::PendingWrite(_) => {
                let pw = pending_write_mut(&mut self.state)?;
                let (parent_oid, name) = pw.resolve_parent(path)?;
                // Assign a deterministic oid that matches what the
                // writer will hand out for this position in the call
                // sequence, and remember it so nested children of this
                // directory can resolve their parent path later.
                let new_oid = pw.next_oid;
                pw.next_oid = pw.next_oid.saturating_add(1);
                pw.dir_oid.insert(path.to_path_buf(), new_oid);
                pw.ops.push(PendingOp::Dir {
                    parent_oid,
                    name,
                    mode: meta.mode,
                    mtime_ns: meta_mtime_ns(&meta),
                });
                Ok(())
            }
        }
    }

    fn create_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        target: &std::path::Path,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        let target_str = target
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("apfs: non-UTF-8 symlink target".into()))?
            .to_string();
        match &self.state {
            ApfsState::Read(_) => Err(crate::Error::Unsupported(
                "apfs: create_symlink on a read-only image".into(),
            )),
            ApfsState::Write(_) => {
                let path_str = path
                    .to_str()
                    .ok_or_else(|| crate::Error::InvalidArgument("apfs: non-UTF-8 path".into()))?;
                self.create_symlink_at(dev, path_str, &target_str, meta.mode, meta_mtime_ns(&meta))
            }
            ApfsState::PendingWrite(_) => {
                let pw = pending_write_mut(&mut self.state)?;
                let (parent_oid, name) = pw.resolve_parent(path)?;
                pw.ops.push(PendingOp::Symlink {
                    parent_oid,
                    name,
                    mode: meta.mode,
                    mtime_ns: meta_mtime_ns(&meta),
                    target: target_str,
                });
                pw.next_oid = pw.next_oid.saturating_add(1);
                Ok(())
            }
        }
    }

    fn create_device(
        &mut self,
        _dev: &mut dyn BlockDevice,
        _path: &std::path::Path,
        _kind: crate::fs::DeviceKind,
        _major: u32,
        _minor: u32,
        _meta: crate::fs::FileMeta,
    ) -> Result<()> {
        // APFS supports DT_CHR / DT_BLK / DT_FIFO / DT_SOCK via the
        // rdev xfield, but neither the single-pass writer nor the
        // Write-state mutators emit one yet. Use cases are rare; this
        // is out of scope for the current mutation surface.
        Err(crate::Error::Unsupported(
            "apfs: device nodes are not supported by the writer".into(),
        ))
    }

    fn remove(&mut self, dev: &mut dyn BlockDevice, path: &std::path::Path) -> Result<()> {
        match &self.state {
            ApfsState::Write(_) => {
                let s = path
                    .to_str()
                    .ok_or_else(|| crate::Error::InvalidArgument("apfs: non-UTF-8 path".into()))?;
                self.remove_path(dev, s)
            }
            _ => Err(crate::Error::Unsupported(
                "apfs: remove requires Apfs::open_writable (PendingWrite is single-pass; \
                 Read is immutable)"
                    .into(),
            )),
        }
    }

    fn rename(
        &mut self,
        dev: &mut dyn BlockDevice,
        old_path: &std::path::Path,
        new_path: &std::path::Path,
    ) -> Result<()> {
        match &self.state {
            ApfsState::Write(_) => {
                let old = old_path.to_str().ok_or_else(|| {
                    crate::Error::InvalidArgument("apfs: non-UTF-8 rename source".into())
                })?;
                let new = new_path.to_str().ok_or_else(|| {
                    crate::Error::InvalidArgument("apfs: non-UTF-8 rename target".into())
                })?;
                Apfs::rename(self, dev, old, new)
            }
            _ => Err(crate::Error::Unsupported(
                "apfs: rename requires Apfs::open_writable".into(),
            )),
        }
    }

    fn hardlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        target_path: &std::path::Path,
        new_path: &std::path::Path,
    ) -> Result<()> {
        match &self.state {
            ApfsState::Write(_) => {
                let tgt = target_path.to_str().ok_or_else(|| {
                    crate::Error::InvalidArgument("apfs: non-UTF-8 hardlink target".into())
                })?;
                let new = new_path.to_str().ok_or_else(|| {
                    crate::Error::InvalidArgument("apfs: non-UTF-8 hardlink path".into())
                })?;
                self.link(dev, tgt, new)
            }
            _ => Err(crate::Error::Unsupported(
                "apfs: hardlink requires Apfs::open_writable".into(),
            )),
        }
    }

    fn set_attrs(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        attrs: crate::fs::SetAttrs,
    ) -> Result<()> {
        if !matches!(&self.state, ApfsState::Write(_)) {
            return Err(crate::Error::Unsupported(
                "apfs: set_attrs requires Apfs::open_writable".into(),
            ));
        }
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("apfs: non-UTF-8 path".into()))?;
        let target_oid = self.resolve_path_to_oid(dev, s)?;
        // Bundle every requested field into one commit_with_mutator
        // closure so the multi-field case costs one checkpoint, not
        // three. Layout offsets per j_inode_val_t: mode 80..82
        // (preserve type bits), uid 72..76, gid 76..80, mtime 24..32,
        // ctime 32..40, atime 40..48 (all u64 ns; the trait's
        // SetAttrs gives u32 epoch seconds, so multiply by 1e9).
        const NS_PER_SEC: u64 = 1_000_000_000;
        rw::commit_with_mutator(self, dev, |cx| {
            patch_inode_record(cx.records, target_oid, |v| {
                if v.len() < jrec::J_INODE_VAL_FIXED_SIZE {
                    return;
                }
                if let Some(mode) = attrs.mode {
                    let cur = u16::from_le_bytes(v[80..82].try_into().unwrap());
                    let new = (cur & 0xF000) | (mode & 0o7777);
                    v[80..82].copy_from_slice(&new.to_le_bytes());
                }
                if let Some(uid) = attrs.uid {
                    v[72..76].copy_from_slice(&uid.to_le_bytes());
                }
                if let Some(gid) = attrs.gid {
                    v[76..80].copy_from_slice(&gid.to_le_bytes());
                }
                if let Some(mtime) = attrs.mtime {
                    let ns = mtime as u64 * NS_PER_SEC;
                    v[24..32].copy_from_slice(&ns.to_le_bytes());
                }
                if let Some(ctime) = attrs.ctime {
                    let ns = ctime as u64 * NS_PER_SEC;
                    v[32..40].copy_from_slice(&ns.to_le_bytes());
                }
                if let Some(atime) = attrs.atime {
                    let ns = atime as u64 * NS_PER_SEC;
                    v[40..48].copy_from_slice(&ns.to_le_bytes());
                }
            });
            Ok(())
        })
    }

    fn truncate(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        new_size: u64,
    ) -> Result<()> {
        if !matches!(&self.state, ApfsState::Write(_)) {
            return Err(crate::Error::Unsupported(
                "apfs: truncate requires Apfs::open_writable".into(),
            ));
        }
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("apfs: non-UTF-8 path".into()))?;
        // Route through the rw handle's set_len + sync — that
        // pathway already handles the COW checkpoint, dstream
        // resize, and extent rewrite. Shrinking truncates the file
        // body; growing extends with zeros.
        let mut h = rw::ApfsFileHandle::open(self, dev, s, crate::fs::OpenFlags::default())?;
        crate::fs::FileHandle::set_len(&mut h, new_size)?;
        crate::fs::FileHandle::sync(&mut h)?;
        Ok(())
    }

    fn list_xattrs(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Vec<crate::fs::XattrPair>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("apfs: non-UTF-8 path".into()))?;
        // Apfs::read_xattrs returns a HashMap; flatten into the
        // trait's Vec<XattrPair> in lexicographic name order for
        // a stable listing.
        let map = self.read_xattrs(dev, s)?;
        let mut pairs: Vec<_> = map
            .into_iter()
            .map(|(name, value)| crate::fs::XattrPair { name, value })
            .collect();
        pairs.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(pairs)
    }

    fn set_xattr(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        name: &str,
        value: &[u8],
    ) -> Result<()> {
        if !matches!(&self.state, ApfsState::Write(_)) {
            return Err(crate::Error::Unsupported(
                "apfs: set_xattr requires Apfs::open_writable".into(),
            ));
        }
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("apfs: non-UTF-8 path".into()))?;
        Apfs::set_xattr(self, dev, s, name, value)
    }

    fn remove_xattr(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        name: &str,
    ) -> Result<()> {
        if !matches!(&self.state, ApfsState::Write(_)) {
            return Err(crate::Error::Unsupported(
                "apfs: remove_xattr requires Apfs::open_writable".into(),
            ));
        }
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("apfs: non-UTF-8 path".into()))?;
        Apfs::remove_xattr(self, dev, s, name)
    }

    fn list(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Vec<crate::fs::DirEntry>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("apfs: non-UTF-8 path".into()))?;
        Apfs::list_path(self, dev, s)
    }

    fn read_file<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Box<dyn std::io::Read + 'a>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("apfs: non-UTF-8 path".into()))?;
        let r = self.open_file_reader(dev, s)?;
        Ok(Box::new(r))
    }

    fn getattr(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<crate::fs::FileAttrs> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("apfs: non-UTF-8 path".into()))?;
        let oid = self.resolve_path_to_oid(dev, s)?;
        let ino = self.read_inode_val(dev, oid)?;
        let kind = match ino.mode & 0o170_000 {
            0o100_000 => crate::fs::EntryKind::Regular,
            0o040_000 => crate::fs::EntryKind::Dir,
            0o120_000 => crate::fs::EntryKind::Symlink,
            0o020_000 => crate::fs::EntryKind::Char,
            0o060_000 => crate::fs::EntryKind::Block,
            0o010_000 => crate::fs::EntryKind::Fifo,
            0o140_000 => crate::fs::EntryKind::Socket,
            _ => crate::fs::EntryKind::Regular,
        };
        let size = ino.data_size();
        // APFS timestamps are nanoseconds since the Unix epoch.
        let to_secs = |ns: u64| (ns / 1_000_000_000) as u32;
        let nlink = if kind == crate::fs::EntryKind::Dir {
            2
        } else {
            ino.nchildren_or_nlink.max(1) as u32
        };
        Ok(crate::fs::FileAttrs {
            kind,
            mode: ino.mode & 0o7777,
            uid: ino.owner,
            gid: ino.group,
            size,
            blocks: size.div_ceil(512),
            nlink,
            atime: to_secs(ino.access_time),
            mtime: to_secs(ino.mod_time),
            ctime: to_secs(ino.change_time),
            rdev: 0,
            inode: oid as u32,
        })
    }

    fn open_file_ro<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Box<dyn crate::fs::FileReadHandle + 'a>> {
        // `open_file_reader` already gates on `read_state()` — it
        // returns `Unsupported` when we're in PendingWrite mode.
        // The ApfsFileReader is Read+Seek+FileReadHandle by virtue
        // of the impls just above.
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("apfs: non-UTF-8 path".into()))?;
        let h = self.open_file_reader(dev, s)?;
        Ok(Box::new(h))
    }

    fn flush(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        // Retain pending operations until the new image has reopened.
        // A transient device error can then be retried with the same data.
        let ApfsState::PendingWrite(pw) = &self.state else {
            return Ok(());
        };
        let mut w =
            write::ApfsWriter::new(dev, pw.total_blocks, self.block_size, &self.volume_name)?;
        for op in &pw.ops {
            match op {
                PendingOp::Dir {
                    parent_oid,
                    name,
                    mode,
                    mtime_ns,
                } => {
                    w.add_dir_at_time(*parent_oid, name, *mode, *mtime_ns)?;
                }
                PendingOp::File {
                    parent_oid,
                    name,
                    mode,
                    mtime_ns,
                    data,
                } => match data {
                    PendingFile::Buffered(bytes) => {
                        w.add_file_from_reader_at_time(
                            *parent_oid,
                            name,
                            *mode,
                            &mut bytes.as_slice(),
                            bytes.len() as u64,
                            *mtime_ns,
                        )?;
                    }
                    PendingFile::Written(file) => {
                        w.add_written_file(*parent_oid, name, *mode, *file, *mtime_ns)?;
                    }
                },
                PendingOp::Symlink {
                    parent_oid,
                    name,
                    mode,
                    mtime_ns,
                    target,
                } => {
                    w.add_symlink_at_time(*parent_oid, name, *mode, target, *mtime_ns)?;
                }
            }
        }
        w.finish()?;
        // Re-parse the just-written image into read state. We open the
        // single volume we just wrote and adopt its state.
        let fresh = Apfs::open(dev)?;
        // Take fresh's state. fresh's other fields (block_size, etc.)
        // must already match ours since they describe the same image.
        debug_assert_eq!(fresh.block_size, self.block_size);
        debug_assert_eq!(fresh.total_bytes, self.total_bytes);
        self.state = fresh.state;
        self.volume_name = fresh.volume_name;
        Ok(())
    }

    fn mutation_capability(&self) -> crate::fs::MutationCapability {
        match &self.state {
            // In pending-write mode the writer is single-pass / append-
            // only with no remove or partial-write hooks. WholeFileOnly
            // is the closest fit ("can add whole files, can't patch").
            ApfsState::PendingWrite(_) => crate::fs::MutationCapability::WholeFileOnly,
            // A fresh format becomes a read-only view on flush.
            // Reopen with open_writable to commit subsequent edits.
            ApfsState::Read(_) => crate::fs::MutationCapability::Immutable,
            ApfsState::Write(_) => crate::fs::MutationCapability::Mutable,
        }
    }

    fn open_file_rw<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
        flags: crate::fs::OpenFlags,
        meta: Option<crate::fs::FileMeta>,
    ) -> Result<Box<dyn crate::fs::FileHandle + 'a>> {
        let _ = meta;
        if flags.create {
            return Err(crate::Error::Unsupported(
                "apfs: open_file_rw with create=true is not supported (open_writable \
                 only edits existing files)"
                    .into(),
            ));
        }
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("apfs: non-UTF-8 path".into()))?;
        let h = rw::ApfsFileHandle::open(self, dev, s, flags)?;
        Ok(Box::new(h))
    }
}

impl crate::fs::FilesystemFactory for Apfs {
    type FormatOpts = ApfsFormatOpts;

    fn format(dev: &mut dyn BlockDevice, opts: &Self::FormatOpts) -> Result<Self> {
        let blocks = if opts.total_blocks == 0 {
            dev.total_size()
                .checked_div(u64::from(opts.block_size))
                .ok_or_else(|| {
                    crate::Error::InvalidArgument("apfs: block_size cannot be zero".into())
                })?
        } else {
            opts.total_blocks
        };
        Apfs::format_streaming(dev, blocks, opts.block_size, &opts.volume_name)
    }

    fn size_plan(opts: &Self::FormatOpts) -> Option<Box<dyn crate::fs::FsSizePlan>> {
        Some(Box::new(ApfsSizePlan::new(opts).ok()?))
    }

    fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Apfs::open(dev)
    }
}

/// Format options for [`Apfs::format`] via the [`crate::fs::FilesystemFactory`]
/// surface. Mirrors the positional arguments on the inherent
/// `Apfs::format` method.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ApfsFormatOpts {
    /// Image size in blocks. Zero uses every complete block on the device.
    /// Explicit counts must satisfy
    /// `total_blocks * block_size <= dev.total_size()`.
    pub total_blocks: u64,
    /// Block size in bytes. Power of two between 4096 and 65 536.
    /// 4096 is the conventional APFS value.
    pub block_size: u32,
    /// Volume label written into the APSB.
    pub volume_name: String,
}

impl Default for ApfsFormatOpts {
    /// Use the whole device, 4096-byte blocks and the volume name "APFS".
    fn default() -> Self {
        Self {
            total_blocks: 0,
            block_size: 4096,
            volume_name: "APFS".to_string(),
        }
    }
}

impl ApfsFormatOpts {
    /// Apply a generic option-bag (CLI `-O key=val` / TOML
    /// `[filesystem.options]`) on top of these opts. Unknown keys are
    /// left in the map for the caller to flag.
    pub fn apply_options(&mut self, map: &mut crate::format_opts::OptionMap) -> crate::Result<()> {
        if let Some(sz) = map.take_size("block_size")? {
            self.block_size = u32::try_from(sz).map_err(|_| {
                crate::Error::InvalidArgument(format!("apfs: block_size {sz} is too large"))
            })?;
        }
        if let Some(n) = map.take_u64("total_blocks")? {
            self.total_blocks = n;
        }
        if let Some(s) = map.take_str("volume_name") {
            self.volume_name = s;
        }
        // Accept "volume_label" as a synonym so the same CLI key works
        // across filesystems.
        if let Some(s) = map.take_str("volume_label") {
            self.volume_name = s;
        }
        Ok(())
    }
}

/// Borrow the [`PendingWrite`] inside `state`, or return an error if
/// the [`Apfs`] is in read or write mode.
fn pending_write_mut(state: &mut ApfsState) -> Result<&mut PendingWrite> {
    match state {
        ApfsState::PendingWrite(p) => Ok(p),
        ApfsState::Read(_) => Err(crate::Error::Unsupported(
            "apfs: filesystem has already been flushed; mutation after flush is not supported"
                .into(),
        )),
        ApfsState::Write(_) => Err(crate::Error::Unsupported(
            "apfs: filesystem is open for in-place writes (open_file_rw); \
             create_* / remove are not supported in this mode"
                .into(),
        )),
    }
}

impl PendingWrite {
    /// Split `path` into `(parent_oid, leaf_name)`. The parent must
    /// already exist in `dir_oid` (created via `create_dir`, or "/")
    /// — implicit parent creation is not supported.
    fn resolve_parent(&self, path: &std::path::Path) -> Result<(u64, String)> {
        let parent = path.parent().unwrap_or_else(|| std::path::Path::new("/"));
        let parent_buf = if parent.as_os_str().is_empty() {
            std::path::PathBuf::from("/")
        } else {
            parent.to_path_buf()
        };
        let leaf = path
            .file_name()
            .ok_or_else(|| crate::Error::InvalidArgument("apfs: empty leaf name".into()))?
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("apfs: non-UTF-8 leaf name".into()))?
            .to_string();
        let parent_oid = *self.dir_oid.get(&parent_buf).ok_or_else(|| {
            crate::Error::InvalidArgument(format!(
                "apfs: parent directory {:?} not found; call create_dir() for it first",
                parent_buf
            ))
        })?;
        Ok((parent_oid, leaf))
    }
}

/// Read a physical block (by block number) from `dev` into `buf`.
fn read_at_paddr(
    dev: &mut dyn BlockDevice,
    paddr: u64,
    block_size: u32,
    buf: &mut [u8],
) -> Result<()> {
    let off = paddr.saturating_mul(block_size as u64);
    dev.read_at(off, buf)
}

/// Streaming reader over an APFS regular file. Walks the cached extent
/// list, reading one extent's bytes at a time. Sparse extents
/// (`phys_block_num == 0`) yield zero bytes.
pub struct ApfsFileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    block_size: u32,
    /// `(logical_addr, extent)` pairs sorted by logical_addr.
    extents: Vec<(u64, FileExtentVal)>,
    /// `extents` are sorted, non-overlapping and none ends past
    /// `u64::MAX` — true for every sane image — so the extent covering
    /// an offset is unique and a binary search finds it. Otherwise
    /// reads fall back to the first-match linear scan.
    disjoint: bool,
    /// Logical file size (from `j_dstream.size`; the decmpfs header's
    /// uncompressed size for a compressed file).
    size: u64,
    /// Logical cursor in the file.
    cursor: u64,
    /// Where the bytes come from: `extents`, or a decmpfs payload.
    body: ReaderBody,
}

/// `XATTR_DATA_STREAM` — the xattr's value lives in its own data stream;
/// the record holds a `j_xattr_dstream_t` naming it.
const XATTR_DATA_STREAM: u16 = 0x0001;
/// `XATTR_DATA_EMBEDDED` — the xattr's value is embedded in the record.
const XATTR_DATA_EMBEDDED: u16 = 0x0002;

/// Most stream-backed xattr data materialized for one inode (the same
/// ceiling NTFS puts on an untrusted in-memory attribute). Streamed
/// reads — a compressed file's resource fork — are not subject to it.
const MAX_XATTR_STREAM_BYTES: u64 = 256 * 1024 * 1024;

/// An xattr as found in the fs-tree: its value, or where the value is.
enum XattrRef {
    /// `XATTR_DATA_EMBEDDED`: the value itself.
    Embedded(Vec<u8>),
    /// `XATTR_DATA_STREAM`: the object id the stream's file extents are
    /// keyed under, and the stream's logical size.
    Stream { obj_id: u64, size: u64 },
}

/// A data stream checked by [`Apfs::open_xattr_stream`]: `extents` cover
/// `0..size` contiguously, without holes, inside the device.
struct DataStream {
    extents: Vec<(u64, FileExtentVal)>,
    size: u64,
}

impl DataStream {
    /// Fill `buf` from stream offset `off`. The range must lie inside the
    /// stream; anything else is an error, never a short or zeroed read.
    fn read_at(
        &self,
        dev: &mut dyn BlockDevice,
        block_size: u32,
        mut off: u64,
        mut buf: &mut [u8],
    ) -> Result<()> {
        let oob = || crate::Error::InvalidImage("apfs: read past the end of a data stream".into());
        if off
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > self.size)
        {
            return Err(oob());
        }
        while !buf.is_empty() {
            let i = self.extents.partition_point(|(la, _)| *la <= off);
            let &(la, ev) = i
                .checked_sub(1)
                .and_then(|i| self.extents.get(i))
                .ok_or_else(oob)?;
            let within = off - la;
            if within >= ev.length {
                return Err(oob());
            }
            let n = (ev.length - within).min(buf.len() as u64) as usize;
            let (head, rest) = buf.split_at_mut(n);
            // In range: `open_xattr_stream` checked the extent's end.
            dev.read_at(ev.phys_block_num * block_size as u64 + within, head)?;
            buf = rest;
            off += n as u64;
        }
        Ok(())
    }

    /// Read the whole stream. `size` was checked against the device (and
    /// by the caller against its own ceiling) before this allocates.
    fn read_all(&self, dev: &mut dyn BlockDevice, block_size: u32) -> Result<Vec<u8>> {
        let len = usize::try_from(self.size).map_err(|_| {
            crate::Error::InvalidImage(format!(
                "apfs: data stream size {} exceeds usize",
                self.size
            ))
        })?;
        let mut out = vec![0u8; len];
        self.read_at(dev, block_size, 0, &mut out)?;
        Ok(out)
    }
}

/// The `com.apple.ResourceFork` of a compressed file: embedded when it is
/// small, in a data stream otherwise.
enum ForkSource {
    Memory(Vec<u8>),
    Stream(DataStream),
}

impl ForkSource {
    fn len(&self) -> u64 {
        match self {
            Self::Memory(v) => v.len() as u64,
            Self::Stream(s) => s.size,
        }
    }

    fn read_at(
        &self,
        dev: &mut dyn BlockDevice,
        block_size: u32,
        off: u64,
        buf: &mut [u8],
    ) -> Result<()> {
        match self {
            Self::Memory(v) => {
                let src = usize::try_from(off)
                    .ok()
                    .and_then(|o| v.get(o..o.checked_add(buf.len())?))
                    .ok_or_else(|| {
                        crate::Error::InvalidImage(
                            "apfs: read past the end of an embedded resource fork".into(),
                        )
                    })?;
                buf.copy_from_slice(src);
                Ok(())
            }
            Self::Stream(s) => s.read_at(dev, block_size, off, buf),
        }
    }
}

/// Source of an [`ApfsFileReader`]'s bytes.
enum ReaderBody {
    /// An ordinary file: the reader's extent list.
    Extents,
    /// A compressed file whose decmpfs payload sits inline in the xattr,
    /// decoded when the file was opened.
    Memory(Vec<u8>),
    /// A compressed file whose payload sits in the resource fork, decoded
    /// one 64 KiB block at a time as the cursor reaches it.
    Decmpfs(Box<DecmpfsBlocks>),
}

/// Block-at-a-time state for a resource-fork decmpfs payload.
struct DecmpfsBlocks {
    table: decmpfs::BlockTable,
    fork: ForkSource,
    /// Compressed bytes of the block being decoded (reused).
    scratch: Vec<u8>,
    /// The decoded block `loaded` names.
    block: Vec<u8>,
    loaded: Option<usize>,
}

impl<'a> std::io::Seek for ApfsFileReader<'a> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        let target_i128 = match pos {
            std::io::SeekFrom::Start(n) => n as i128,
            std::io::SeekFrom::Current(d) => self.cursor as i128 + d as i128,
            std::io::SeekFrom::End(d) => self.size as i128 + d as i128,
        };
        if target_i128 < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "apfs: seek to negative offset",
            ));
        }
        // Clamp past-EOF so subsequent reads return 0 instead of
        // reading random bytes past the end of the file's extents.
        self.cursor = (target_i128 as u128).min(self.size as u128) as u64;
        Ok(self.cursor)
    }
}

impl<'a> crate::fs::FileReadHandle for ApfsFileReader<'a> {
    fn len(&self) -> u64 {
        self.size
    }
}

impl<'a> std::io::Read for ApfsFileReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cursor >= self.size || buf.is_empty() {
            return Ok(0);
        }
        match &mut self.body {
            ReaderBody::Extents => {}
            ReaderBody::Memory(data) => {
                // `cursor < size == data.len()`, so the slice is non-empty.
                let rest = &data[self.cursor as usize..];
                let n = rest.len().min(buf.len());
                buf[..n].copy_from_slice(&rest[..n]);
                self.cursor += n as u64;
                return Ok(n);
            }
            ReaderBody::Decmpfs(d) => {
                let bs = decmpfs::HFSCOMPRESS_BLOCK_SIZE as u64;
                let idx = (self.cursor / bs) as usize;
                if d.loaded != Some(idx) {
                    let DecmpfsBlocks {
                        table,
                        fork,
                        scratch,
                        block,
                        loaded,
                    } = &mut **d;
                    *loaded = None;
                    block.clear();
                    block.resize(table.block_len(idx), 0);
                    let dev = &mut *self.dev;
                    let block_size = self.block_size;
                    table
                        .decode_block(
                            idx,
                            &mut |off, b| fork.read_at(dev, block_size, off, b),
                            scratch,
                            block,
                        )
                        .map_err(std::io::Error::other)?;
                    *loaded = Some(idx);
                }
                let rest = &d.block[(self.cursor % bs) as usize..];
                let n = rest.len().min(buf.len());
                buf[..n].copy_from_slice(&rest[..n]);
                self.cursor += n as u64;
                return Ok(n);
            }
        }
        // Find the extent that covers `cursor`: a binary search over
        // disjoint extents (a heavily fragmented file has thousands, and a
        // linear scan per read made reading it quadratic).
        let mut covering: Option<(u64, FileExtentVal)> = None;
        let linear: &[(u64, FileExtentVal)] = if self.disjoint {
            let first_after = self.extents.partition_point(|(la, _)| *la <= self.cursor);
            if let Some(&(la, ev)) = first_after.checked_sub(1).map(|i| &self.extents[i])
                && self.cursor - la < ev.length
            {
                covering = Some((la, ev));
            }
            &[]
        } else {
            &self.extents
        };
        for &(la, ev) in linear {
            // `la + ev.length` is attacker-controlled (both from the on-disk
            // extent record) and can overflow u64; use a checked add so a
            // malformed extent end is simply treated as not covering rather
            // than panicking in debug / wrapping in release.
            let la_end = match la.checked_add(ev.length) {
                Some(e) => e,
                None => continue,
            };
            if la <= self.cursor && self.cursor < la_end {
                covering = Some((la, ev));
                break;
            }
        }
        // No extent covers this range — treat as a sparse hole and zero up
        // to the next extent boundary (or EOF).
        let (la, ev) = match covering {
            Some(pair) => pair,
            None => {
                let next = if self.disjoint {
                    let i = self.extents.partition_point(|(la, _)| *la <= self.cursor);
                    self.extents.get(i).map_or(self.size, |(la, _)| *la)
                } else {
                    self.extents
                        .iter()
                        .map(|(la, _)| *la)
                        .find(|&la| la > self.cursor)
                        .unwrap_or(self.size)
                };
                let want = (next.min(self.size) - self.cursor).min(buf.len() as u64) as usize;
                buf[..want].fill(0);
                self.cursor += want as u64;
                return Ok(want);
            }
        };
        let off_in_extent = self.cursor - la;
        let avail_in_extent = ev.length - off_in_extent;
        let want = avail_in_extent
            .min(buf.len() as u64)
            .min(self.size - self.cursor) as usize;
        if ev.phys_block_num == 0 {
            // Sparse extent — zero bytes.
            buf[..want].fill(0);
        } else {
            // `phys_block_num` and `off_in_extent` derive from on-disk data;
            // compute the absolute byte offset with checked arithmetic so a
            // crafted extent can't overflow u64 (panic in debug / wrap in
            // release) — surface a clean InvalidImage instead.
            let abs_off = ev
                .phys_block_num
                .checked_mul(self.block_size as u64)
                .and_then(|b| b.checked_add(off_in_extent))
                .ok_or_else(|| {
                    std::io::Error::other(crate::Error::InvalidImage(
                        "apfs: extent physical offset overflows u64".into(),
                    ))
                })?;
            self.dev
                .read_at(abs_off, &mut buf[..want])
                .map_err(std::io::Error::other)?;
        }
        self.cursor += want as u64;
        Ok(want)
    }
}

/// Whether `extents` (as collected for a file) are sorted by logical
/// address, non-overlapping and free of `u64` overflow at their ends —
/// the precondition for [`ApfsFileReader`]'s binary search.
fn extents_are_disjoint(extents: &[(u64, FileExtentVal)]) -> bool {
    let mut prev_end = 0u64;
    for &(la, ev) in extents {
        let Some(end) = la.checked_add(ev.length) else {
            return false;
        };
        if la < prev_end {
            return false;
        }
        prev_end = end;
    }
    true
}

/// Walk the dumped fs-tree record list, find the `INODE` record for
/// `target_oid`, and run `patcher` against its value bytes. The
/// patcher mutates in place — typically to flip mode bits, owner,
/// group, or timestamps. Used by [`Apfs::chmod`], [`Apfs::chown`],
/// [`Apfs::set_times`], and the dirent/hardlink mutators.
pub(crate) fn patch_inode_record<F>(records: &mut [(Vec<u8>, Vec<u8>)], target_oid: u64, patcher: F)
where
    F: FnOnce(&mut Vec<u8>),
{
    for (k, v) in records.iter_mut() {
        if k.len() < 8 {
            continue;
        }
        let hdr = u64::from_le_bytes(k[0..8].try_into().unwrap());
        let oid = hdr & OBJ_ID_MASK;
        let kind = (hdr >> OBJ_TYPE_SHIFT) as u8;
        if oid == target_oid && kind == APFS_TYPE_INODE {
            patcher(v);
            return;
        }
    }
}

/// Does raw drec key `k` sit under `parent_oid` and carry `name` (in
/// the volume's own comparison semantics)? Decodes the key in the
/// volume's `layout` — plain `hdr(8) + name_len(2) + name + NUL` or
/// hashed `hdr(8) + name_len_and_hash(4) + name + NUL`.
fn drec_key_matches(
    k: &[u8],
    parent_oid: u64,
    name: &str,
    layout: DrecKeyLayout,
    case_fold: bool,
) -> bool {
    if k.len() < 8 {
        return false;
    }
    let hdr = u64::from_le_bytes(k[0..8].try_into().unwrap());
    let oid = hdr & OBJ_ID_MASK;
    let kind = (hdr >> OBJ_TYPE_SHIFT) as u8;
    if oid != parent_oid || kind != APFS_TYPE_DIR_REC {
        return false;
    }
    match decode_drec_key(k, layout) {
        Ok(key) => drec_names_match(&key.name, name, layout, case_fold),
        Err(_) => false,
    }
}

/// Find the drec record under `parent_oid` with `name`, returning
/// `(target_oid, dtype)`. `layout` / `case_fold` come from the
/// volume's `apfs_incompatible_features` (see
/// [`Apfs::drec_layout_for_writes`]).
pub(crate) fn find_drec(
    records: &[(Vec<u8>, Vec<u8>)],
    parent_oid: u64,
    name: &str,
    layout: DrecKeyLayout,
    case_fold: bool,
) -> Option<(u64, u16)> {
    for (k, v) in records {
        if !drec_key_matches(k, parent_oid, name, layout, case_fold) {
            continue;
        }
        if v.len() < 18 {
            return None;
        }
        let target_oid = u64::from_le_bytes(v[0..8].try_into().unwrap());
        let dtype = u16::from_le_bytes(v[16..18].try_into().unwrap());
        return Some((target_oid, dtype));
    }
    None
}

/// Remove the drec under `parent_oid` matching `name`. No-op when
/// not found.
pub(crate) fn remove_drec(
    records: &mut Vec<(Vec<u8>, Vec<u8>)>,
    parent_oid: u64,
    name: &str,
    layout: DrecKeyLayout,
    case_fold: bool,
) {
    records.retain(|(k, _)| !drec_key_matches(k, parent_oid, name, layout, case_fold));
}

/// Count direct children of a directory inode by scanning drec
/// records keyed under `parent_oid`. Used by `remove_path` to
/// reject non-empty directories.
pub(crate) fn drec_count_for(records: &[(Vec<u8>, Vec<u8>)], parent_oid: u64) -> usize {
    let mut n = 0usize;
    for (k, _) in records {
        if k.len() < 8 {
            continue;
        }
        let hdr = u64::from_le_bytes(k[0..8].try_into().unwrap());
        let oid = hdr & OBJ_ID_MASK;
        let kind = (hdr >> OBJ_TYPE_SHIFT) as u8;
        if oid == parent_oid && kind == APFS_TYPE_DIR_REC {
            n += 1;
        }
    }
    n
}

/// Remove an XATTR record with key `(target_oid, XATTR, name)` if it
/// exists. The xattr's key shape (per `build_xattr_record`) is:
/// `j_key_t[0..8] | name_len:u16[8..10] | name_bytes | NUL` — so the
/// 10..(10+name.len()) range is the UTF-8 name. Used by both
/// `Apfs::set_xattr` (drop-then-replace) and `Apfs::remove_xattr`.
pub(crate) fn remove_xattr_record(
    records: &mut Vec<(Vec<u8>, Vec<u8>)>,
    target_oid: u64,
    name: &str,
) {
    let name_bytes = name.as_bytes();
    records.retain(|(k, _)| {
        if k.len() < 10 + name_bytes.len() + 1 {
            return true;
        }
        let hdr = u64::from_le_bytes(k[0..8].try_into().unwrap());
        let oid = hdr & OBJ_ID_MASK;
        let kind = (hdr >> OBJ_TYPE_SHIFT) as u8;
        if oid != target_oid || kind != APFS_TYPE_XATTR {
            return true;
        }
        // Key carries a trailing NUL; ensure the name + NUL matches.
        &k[10..10 + name_bytes.len()] != name_bytes || k[10 + name_bytes.len()] != 0
    });
}

/// Drop every record keyed on `target_oid` — inode + dstream_id +
/// file_extent + xattr — when the last hardlink to a file (or any
/// dir) has been removed. The underlying data blocks stay on disk
/// (APFS COW; nothing ever "frees"). Subsequent checkpoints will
/// re-emit the surviving record set without these.
pub(crate) fn remove_all_records_for_oid(records: &mut Vec<(Vec<u8>, Vec<u8>)>, target_oid: u64) {
    records.retain(|(k, _)| {
        if k.len() < 8 {
            return true;
        }
        let hdr = u64::from_le_bytes(k[0..8].try_into().unwrap());
        let oid = hdr & OBJ_ID_MASK;
        oid != target_oid
    });
}

/// Probe for the APFS container superblock magic `"NXSB"` at offset
/// 32 of LBA 0 (block 0 is the container superblock; its `nx_magic`
/// field lives at offset 32 in the `nx_superblock_t` layout).
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    if dev.total_size() < 64 {
        return Ok(false);
    }
    let mut head = [0u8; 64];
    dev.read_at(0, &mut head)?;
    Ok(&head[32..36] == b"NXSB")
}

// ---- small free helpers below ----

/// Load the container-level state required to (re-)open any volume on
/// `dev`: the live NXSB plus its already-loaded container omap root.
fn load_container(dev: &mut dyn BlockDevice) -> Result<ContainerCtx> {
    // ---- Container superblock at block 0 ----
    let mut block0 = vec![0u8; 4096];
    dev.read_at(0, &mut block0)?;
    let label_sb = NxSuperblock::decode(&block0)?;
    let block_size = label_sb.block_size;
    if !(NxSuperblock::MIN_SIZE as u32..=65_536).contains(&block_size)
        || !block_size.is_power_of_two()
    {
        return Err(crate::Error::InvalidImage(format!(
            "apfs: nx_block_size {block_size} is not a sensible power of two"
        )));
    }

    // The initial probe already contains the decoded fields. Retain
    // the full physical block for patching in the checkpoint writer.
    let mut live_sb_block = if block_size > 4096 {
        let mut full = vec![0; block_size as usize];
        full[..4096].copy_from_slice(&block0);
        dev.read_at(4096, &mut full[4096..])?;
        full
    } else {
        block0.truncate(block_size as usize);
        block0
    };
    let (live_sb, live_xp_desc_offset) = match find_live_nxsb(dev, &label_sb, &mut live_sb_block)? {
        Some((sb, off)) => (sb, Some(off)),
        None => (label_sb, None),
    };

    let total_bytes = live_sb.block_count.saturating_mul(block_size as u64);

    // ---- Container omap ----
    let omap_phys = read_object::<OmapPhys>(dev, live_sb.omap_oid, block_size, OmapPhys::decode)?;
    let mut omap_root_block = vec![0u8; block_size as usize];
    dev.read_at(
        omap_phys.tree_oid.saturating_mul(block_size as u64),
        &mut omap_root_block,
    )?;

    Ok(ContainerCtx {
        live_sb,
        omap_root: omap_root_block,
        omap_root_paddr: omap_phys.tree_oid,
        block_size,
        total_bytes,
        live_xp_desc_offset,
        live_sb_block,
    })
}

/// Walk every node of the omap B-tree rooted at `tree_paddr`, pushing
/// each node's own physical block and every `omap_val.paddr` it maps
/// onto `out`. Bounded by `budget` node visits so a corrupted (or
/// cyclic) tree can't spin forever; a malformed node ends the walk
/// early rather than failing the open.
fn collect_omap_paddrs(
    dev: &mut dyn BlockDevice,
    block_size: u32,
    tree_paddr: u64,
    out: &mut Vec<u64>,
) {
    let mut budget = 4096usize;
    let mut stack = vec![tree_paddr];
    let mut buf = vec![0u8; block_size as usize];
    while let Some(paddr) = stack.pop() {
        if budget == 0 {
            return;
        }
        budget -= 1;
        out.push(paddr);
        let off = match paddr.checked_mul(block_size as u64) {
            Some(o) if o + block_size as u64 <= dev.total_size() => o,
            _ => continue,
        };
        if dev.read_at(off, &mut buf).is_err() {
            continue;
        }
        let Ok(node) = btree::BTreeNode::decode(&buf) else {
            continue;
        };
        if node.is_leaf() {
            for i in 0..node.nkeys {
                let Ok((_, vb)) = node.entry_at(i, OmapKey::SIZE, OmapVal::SIZE) else {
                    break;
                };
                if let Ok(val) = OmapVal::decode(vb) {
                    out.push(val.paddr);
                }
            }
        } else {
            for i in 0..node.nkeys {
                let Ok((_, child)) = node.child_entry_at(i, OmapKey::SIZE) else {
                    break;
                };
                stack.push(child);
            }
        }
    }
}

/// Highest physical block that the live checkpoint still references,
/// plus one — i.e. the first block a new checkpoint may bump-allocate
/// without clobbering live data.
///
/// The spaceman is only rewritten at format time (a checkpoint leaves
/// the previous one in place so the older checkpoint stays bootable),
/// so [`read_spaceman_high_water`] reports the *format-time* mark
/// forever. Trusting it alone means every reopen restarts the bump
/// allocator at the same address and the second write session
/// overwrites the first session's extents. Deriving the mark from what
/// the live checkpoint actually points at keeps successive sessions
/// from colliding.
///
/// Scans, in order: the APSB block itself, the container omap tree,
/// the volume omap tree (which registers every fs-tree node), and every
/// `FILE_EXTENT` record inside the fs-tree leaves those omap entries
/// resolve to. Best-effort: unreadable or malformed blocks are skipped
/// rather than failing the open, and the caller combines the result
/// with the spaceman's value via `max`.
fn derive_bump_high_water(
    dev: &mut dyn BlockDevice,
    ctx: &ContainerCtx,
    apsb_paddr: u64,
    apsb_block: &[u8],
) -> u64 {
    let bs = ctx.block_size;
    let mut paddrs: Vec<u64> = vec![apsb_paddr];
    // Container omap: omap_phys block + its whole tree.
    let cont_omap_paddr = ctx.live_sb.omap_oid;
    paddrs.push(cont_omap_paddr);
    if let Ok(phys) = read_object(dev, cont_omap_paddr, bs, OmapPhys::decode) {
        collect_omap_paddrs(dev, bs, phys.tree_oid, &mut paddrs);
    }
    // Volume omap: `apfs_omap_oid` at offset 128 is physical for the
    // volume superblock.
    let fs_node_start = paddrs.len();
    if apsb_block.len() >= 136 {
        let vol_omap_paddr = u64::from_le_bytes(apsb_block[128..136].try_into().unwrap());
        paddrs.push(vol_omap_paddr);
        if let Ok(phys) = read_object(dev, vol_omap_paddr, bs, OmapPhys::decode) {
            collect_omap_paddrs(dev, bs, phys.tree_oid, &mut paddrs);
        }
    }
    // Every fs-tree node the volume omap maps may carry FILE_EXTENT
    // records pointing at data blocks past the last metadata block.
    let mut hw = paddrs.iter().copied().max().unwrap_or(0).saturating_add(1);
    let fs_nodes: Vec<u64> = paddrs[fs_node_start..].to_vec();
    let mut buf = vec![0u8; bs as usize];
    for paddr in fs_nodes {
        let off = match paddr.checked_mul(bs as u64) {
            Some(o) if o + bs as u64 <= dev.total_size() => o,
            _ => continue,
        };
        if dev.read_at(off, &mut buf).is_err() {
            continue;
        }
        let Ok(node) = btree::BTreeNode::decode(&buf) else {
            continue;
        };
        if !node.is_leaf() {
            continue;
        }
        for i in 0..node.nkeys {
            let Ok((kb, vb)) = node.entry_at(i, 0, 0) else {
                break;
            };
            if kb.len() < 8 {
                continue;
            }
            let hdr = u64::from_le_bytes(kb[0..8].try_into().unwrap());
            if (hdr >> OBJ_TYPE_SHIFT) as u8 != APFS_TYPE_FILE_EXTENT {
                continue;
            }
            let Ok(ext) = FileExtentVal::decode(vb) else {
                continue;
            };
            if ext.phys_block_num == 0 {
                continue; // sparse / hole
            }
            let blocks = ext.length.div_ceil(bs as u64);
            hw = hw.max(ext.phys_block_num.saturating_add(blocks));
        }
    }
    hw.min(ctx.live_sb.block_count)
}

/// Read the spaceman_phys_t and return the bump-allocator high-water mark
/// (= `total_blocks - main_free_count`). Returns `None` if the spaceman
/// can't be parsed, which is non-fatal because we have a conservative
/// fallback.
fn read_spaceman_high_water(dev: &mut dyn BlockDevice, ctx: &ContainerCtx) -> Option<u64> {
    let mut block = vec![0u8; ctx.block_size as usize];
    let off = write::SPACEMAN_PADDR * ctx.block_size as u64;
    if dev.read_at(off, &mut block).is_err() {
        return None;
    }
    // Inline decode of the relevant spaceman_phys_t fields. We avoid the
    // full `decode_spaceman()` helper because it's gated behind `cfg(test)`.
    // Verify the object type bits match spaceman before trusting the layout.
    let otype = u32::from_le_bytes(block[24..28].try_into().ok()?);
    if otype & 0x0000_ffff != spaceman::OBJECT_TYPE_SPACEMAN {
        return None;
    }
    let main_block_count = u64::from_le_bytes(block[48..56].try_into().ok()?);
    let main_free_count = u64::from_le_bytes(block[72..80].try_into().ok()?);
    // A malicious image can set main_free_count > main_block_count; fall back
    // to the conservative `total_blocks / 2` default (signalled by `None`)
    // rather than panicking on subtraction overflow.
    main_block_count.checked_sub(main_free_count)
}

/// Find the newest checksummed NXSB, including a descriptor at the
/// label's xid. Preserve the chosen bytes for the checkpoint writer.
fn find_live_nxsb(
    dev: &mut dyn BlockDevice,
    label: &NxSuperblock,
    live_bytes: &mut [u8],
) -> Result<Option<(NxSuperblock, u64)>> {
    let bs = label.block_size as u64;
    let base = label.xp_desc_base;
    let available = (dev.total_size() / bs).saturating_sub(base);
    let n = u64::from(label.xp_desc_blocks).min(available);
    if n == 0 {
        return Ok(None);
    }

    // Most containers built here have 16 contiguous descriptors.
    // Bound scratch space independently of the advertised ring size.
    let batch = n.min((64 << 10) / bs);
    let mut buf = vec![0u8; (batch * bs) as usize];
    let mut best: Option<(NxSuperblock, u64)> = None;
    for first in (0..n).step_by(batch as usize) {
        let len = (batch.min(n - first) * bs) as usize;
        dev.read_at((base + first) * bs, &mut buf[..len])?;
        for (index, slot) in buf[..len].chunks_exact(bs as usize).enumerate() {
            if slot[32..36] != NX_MAGIC.to_le_bytes() {
                continue;
            }
            // Ignore stale and torn descriptors before decoding their
            // volume tables. Only a verified block can replace the best.
            let xid = u64::from_le_bytes(slot[16..24].try_into().unwrap());
            if xid < label.obj.xid
                || best.as_ref().is_some_and(|(b, _)| xid <= b.obj.xid)
                || !checksum::verify(slot)
            {
                continue;
            }
            let Ok(sb) = NxSuperblock::decode(slot) else {
                continue;
            };
            if sb.block_size != label.block_size {
                continue;
            }
            live_bytes.copy_from_slice(slot);
            best = Some((sb, first + index as u64));
        }
    }
    Ok(best)
}

/// Read the block at physical address `paddr` and decode it via `decode`.
fn read_object<T>(
    dev: &mut dyn BlockDevice,
    paddr: u64,
    block_size: u32,
    decode: impl Fn(&[u8]) -> Result<T>,
) -> Result<T> {
    let mut buf = vec![0u8; block_size as usize];
    let off = paddr.checked_mul(block_size as u64).ok_or_else(|| {
        crate::Error::InvalidImage(format!("apfs: paddr {paddr} overflows when multiplied"))
    })?;
    let end = off.checked_add(block_size as u64).ok_or_else(|| {
        crate::Error::InvalidImage(format!("apfs: paddr {paddr} +block size overflows"))
    })?;
    if end > dev.total_size() {
        return Err(crate::Error::InvalidImage(format!(
            "apfs: object paddr {paddr} out of device bounds"
        )));
    }
    dev.read_at(off, &mut buf)?;
    decode(&buf)
}

/// Helper that wraps a `BlockDevice` + block size for the omap lookup
/// callback. Lookups are by physical block number.
struct DevReader<'a> {
    dev: &'a mut dyn BlockDevice,
    block_size: u32,
}

impl<'a> DevReader<'a> {
    fn read(&mut self, paddr: u64, buf: &mut [u8]) -> Result<()> {
        let off = paddr.saturating_mul(self.block_size as u64);
        self.dev.read_at(off, buf)
    }
}

/// Split an absolute or relative POSIX path into non-empty components,
/// ignoring `.` segments.
fn split_path(path: &str) -> Vec<&str> {
    path.split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect()
}

/// Test-only block device that counts positional reads and writes. The
/// counters are shared (`Arc`), so a test can read them while a writer
/// still holds the device borrow.
#[cfg(test)]
pub(crate) mod counting {
    use crate::Result;
    use crate::block::{BlockDevice, MemoryBackend};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    pub(crate) struct Counters {
        reads: AtomicUsize,
        writes: AtomicUsize,
    }

    impl Counters {
        pub(crate) fn reads(&self) -> usize {
            self.reads.load(Ordering::Relaxed)
        }

        pub(crate) fn writes(&self) -> usize {
            self.writes.load(Ordering::Relaxed)
        }
    }

    pub(crate) struct CountingDev {
        inner: MemoryBackend,
        counters: Arc<Counters>,
        pub(super) fail_next_write: bool,
    }

    impl CountingDev {
        pub(crate) fn new(inner: MemoryBackend) -> Self {
            Self {
                inner,
                counters: Arc::default(),
                fail_next_write: false,
            }
        }

        pub(crate) fn counters(&self) -> Arc<Counters> {
            Arc::clone(&self.counters)
        }
    }

    impl Read for CountingDev {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.counters.reads.fetch_add(1, Ordering::Relaxed);
            self.inner.read(buf)
        }
    }

    impl Write for CountingDev {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.counters.writes.fetch_add(1, Ordering::Relaxed);
            self.inner.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    impl Seek for CountingDev {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    impl BlockDevice for CountingDev {
        fn block_size(&self) -> u32 {
            self.inner.block_size()
        }

        fn total_size(&self) -> u64 {
            self.inner.total_size()
        }

        fn zero_range(&mut self, offset: u64, len: u64) -> Result<()> {
            self.counters.writes.fetch_add(1, Ordering::Relaxed);
            self.inner.zero_range(offset, len)
        }

        fn sync(&mut self) -> Result<()> {
            self.inner.sync()
        }

        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
            self.counters.reads.fetch_add(1, Ordering::Relaxed);
            self.inner.read_at(offset, buf)
        }

        fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
            self.counters.writes.fetch_add(1, Ordering::Relaxed);
            if std::mem::take(&mut self.fail_next_write) {
                return Err(std::io::Error::other("injected device failure").into());
            }
            self.inner.write_at(offset, buf)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;
    use crate::fs::apfs::obj::OBJECT_TYPE_NX_SUPERBLOCK;

    #[test]
    fn streaming_and_buffered_formats_are_byte_identical() {
        use crate::fs::{FileMeta, Filesystem, FilesystemFactory};
        use std::path::Path;
        let build = |stream: bool| {
            let mut dev = MemoryBackend::new(1024 * 4096);
            let mut fs = if stream {
                <Apfs as FilesystemFactory>::format(&mut dev, &Default::default()).unwrap()
            } else {
                Apfs::format(&mut dev, 1024, 4096, "APFS").unwrap()
            };
            assert_eq!(fs.streams_immediately(), stream);
            fs.create_dir(&mut dev, Path::new("/sub"), FileMeta::with_mode(0o755))
                .unwrap();
            for (i, len) in [0, 1, 4096, 4097, 1_500_003].into_iter().enumerate() {
                let path = format!("/sub/f{i}");
                fs.create_file_streaming(
                    &mut dev,
                    Path::new(&path),
                    &mut std::io::repeat(0xab),
                    len,
                    FileMeta::with_mode(0o644),
                )
                .unwrap();
            }
            assert_eq!(dev.as_slice().contains(&0xab), stream);
            fs.flush(&mut dev).unwrap();
            dev.into_bytes()
        };
        assert!(build(true) == build(false));
    }

    #[test]
    fn pending_format_retries_failed_writes_and_flush() {
        use crate::fs::{FileMeta, Filesystem};
        use std::io::Read;
        use std::path::Path;
        for stream in [true, false] {
            let mut dev = counting::CountingDev::new(MemoryBackend::new(128 * 4096));
            let mut fs = if stream {
                Apfs::format_streaming(&mut dev, 128, 4096, "Retry")
            } else {
                Apfs::format(&mut dev, 128, 4096, "Retry")
            }
            .unwrap();
            let mut write = |body: &[u8], len| {
                fs.create_file_streaming(
                    &mut dev,
                    Path::new("/data"),
                    &mut &body[..],
                    len,
                    FileMeta::with_mode(0o644),
                )
            };
            assert!(write(b"short", 4097).is_err());
            write(b"recovered", 9).unwrap();
            dev.fail_next_write = true;
            assert!(fs.flush(&mut dev).is_err());
            fs.flush(&mut dev).unwrap();
            let mut reopened = Apfs::open(&mut dev).unwrap();
            let mut body = Vec::new();
            reopened
                .read_file(&mut dev, Path::new("/data"))
                .unwrap()
                .read_to_end(&mut body)
                .unwrap();
            assert_eq!(body, b"recovered");
            assert_eq!(reopened.list(&mut dev, Path::new("/")).unwrap().len(), 1);
        }
    }

    #[test]
    fn factory_sizes_volume_from_complete_blocks_or_explicit_count() {
        use crate::fs::{Filesystem, FilesystemFactory};
        for (block_size, total_blocks, expected) in
            [(4096, 0, 512), (8192, 0, 256), (4096, 128, 128)]
        {
            let mut dev = MemoryBackend::new(512 * 4096 + 123);
            let opts = ApfsFormatOpts {
                block_size,
                total_blocks,
                ..Default::default()
            };
            let mut fs = <Apfs as FilesystemFactory>::format(&mut dev, &opts).unwrap();
            fs.flush(&mut dev).unwrap();
            let reopened = Apfs::open(&mut dev).unwrap();
            assert_eq!(reopened.total_bytes(), expected * u64::from(block_size));
        }
    }

    #[test]
    fn factory_rejects_invalid_geometry() {
        use crate::fs::FilesystemFactory;
        let mut dev = MemoryBackend::new(128 * 4096);
        for (block_size, total_blocks) in [(0, 0), (512, 0), (1024, 0), (4096, 129), (4096, 63)] {
            let opts = ApfsFormatOpts {
                block_size,
                total_blocks,
                ..Default::default()
            };
            assert!(<Apfs as FilesystemFactory>::format(&mut dev, &opts).is_err());
        }
        let mut opts = ApfsFormatOpts::default();
        let mut map = crate::format_opts::OptionMap::from_cli("block_size=4294971392").unwrap();
        assert!(opts.apply_options(&mut map).is_err());
    }

    /// `probe` returns false for a blank device.
    #[test]
    fn probe_blank_device_false() {
        let mut dev = MemoryBackend::new(8192);
        assert!(!probe(&mut dev).unwrap());
    }

    /// `probe` returns true when the magic is in place.
    #[test]
    fn probe_with_magic() {
        let mut dev = MemoryBackend::new(8192);
        dev.write_at(32, b"NXSB").unwrap();
        assert!(probe(&mut dev).unwrap());
    }

    /// `open` on a blank device should fail at the magic check.
    #[test]
    fn open_blank_fails() {
        let mut dev = MemoryBackend::new(64 * 1024);
        let e = Apfs::open(&mut dev).unwrap_err();
        match e {
            crate::Error::InvalidImage(_) => {}
            other => panic!("expected InvalidImage, got {other:?}"),
        }
    }

    #[test]
    fn split_path_basics() {
        assert!(split_path("/").is_empty());
        assert!(split_path("").is_empty());
        assert!(split_path(".").is_empty());
        assert_eq!(split_path("/foo/bar"), vec!["foo", "bar"]);
        assert_eq!(split_path("foo/./bar/"), vec!["foo", "bar"]);
    }

    /// Wire the lookup against a hand-rolled container that gets only as
    /// far as the NXSB; deeper structures aren't here, so we only check
    /// that the proper error is returned past the superblock layer.
    #[test]
    fn open_with_nxsb_only_errors_cleanly() {
        let mut dev = MemoryBackend::new(64 * 4096);
        // Build a minimal NXSB at block 0.
        let mut buf = vec![0u8; 4096];
        buf[24..28].copy_from_slice(&OBJECT_TYPE_NX_SUPERBLOCK.to_le_bytes());
        buf[32..36].copy_from_slice(&NX_MAGIC.to_le_bytes());
        buf[36..40].copy_from_slice(&4096u32.to_le_bytes()); // block size
        buf[40..48].copy_from_slice(&64u64.to_le_bytes()); // block count
        // xp_desc area: 0 blocks → we'll use the label.
        buf[104..108].copy_from_slice(&0u32.to_le_bytes());
        buf[112..120].copy_from_slice(&0u64.to_le_bytes());
        // omap_oid: pointing past the device.
        buf[160..168].copy_from_slice(&u64::MAX.to_le_bytes());
        // max_file_systems = 1, fs_oid[0] = 7
        buf[180..184].copy_from_slice(&1u32.to_le_bytes());
        buf[184..192].copy_from_slice(&7u64.to_le_bytes());
        dev.write_at(0, &buf).unwrap();

        let e = Apfs::open(&mut dev).unwrap_err();
        // Either InvalidImage or OutOfBounds depending on where we
        // stumble — both are acceptable "I couldn't read that block".
        assert!(matches!(
            e,
            crate::Error::InvalidImage(_) | crate::Error::OutOfBounds { .. }
        ));
    }

    /// list_volumes on a blank device fails the same way `open` does
    /// (InvalidImage at the magic check).
    #[test]
    fn list_volumes_blank_fails() {
        let mut dev = MemoryBackend::new(64 * 1024);
        let e = Apfs::list_volumes(&mut dev).unwrap_err();
        assert!(matches!(e, crate::Error::InvalidImage(_)));
    }

    /// End-to-end through the [`crate::fs::Filesystem`] trait:
    /// `format` → `create_dir` → `create_file` → `flush` → `list` /
    /// `read_file`. This is the round-trip the task brief calls out as
    /// the success bar for trait wiring.
    #[test]
    fn trait_round_trip_format_create_flush_read() {
        use crate::fs::{FileMeta, FileSource, Filesystem};
        use std::io::Read;

        let total_blocks = 128u64;
        let bs = 4096u32;
        let mut dev = MemoryBackend::new(total_blocks * bs as u64);

        let mut apfs = Apfs::format(&mut dev, total_blocks, bs, "TraitVol").unwrap();
        // Capability advertises WholeFileOnly while buffering.
        assert!(matches!(
            apfs.mutation_capability(),
            crate::fs::MutationCapability::WholeFileOnly
        ));

        // create_dir + create_file under root and under that dir.
        apfs.create_dir(
            &mut dev,
            std::path::Path::new("/sub"),
            FileMeta::with_mode(0o755),
        )
        .unwrap();
        let payload: Vec<u8> = b"hello via trait".to_vec();
        apfs.create_file(
            &mut dev,
            std::path::Path::new("/sub/hello.txt"),
            FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(payload.clone())),
                len: payload.len() as u64,
            },
            FileMeta::with_mode(0o644),
        )
        .unwrap();
        // A file at root too, to exercise the "/"-as-parent path.
        apfs.create_file(
            &mut dev,
            std::path::Path::new("/note"),
            FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(b"top-level".to_vec())),
                len: 9,
            },
            FileMeta::with_mode(0o600),
        )
        .unwrap();

        // Flush materialises the image and transitions to read mode.
        apfs.flush(&mut dev).unwrap();
        assert!(matches!(
            apfs.mutation_capability(),
            crate::fs::MutationCapability::Immutable
        ));

        // Verify by listing and reading through the same trait surface.
        let root = apfs.list(&mut dev, std::path::Path::new("/")).unwrap();
        let names: Vec<&str> = root.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"sub"), "root listing: {names:?}");
        assert!(names.contains(&"note"), "root listing: {names:?}");

        let sub = apfs.list(&mut dev, std::path::Path::new("/sub")).unwrap();
        let sub_names: Vec<&str> = sub.iter().map(|e| e.name.as_str()).collect();
        assert!(
            sub_names.contains(&"hello.txt"),
            "/sub listing: {sub_names:?}"
        );

        let mut buf = Vec::new();
        apfs.read_file(&mut dev, std::path::Path::new("/sub/hello.txt"))
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        assert_eq!(buf, payload);

        buf.clear();
        apfs.read_file(&mut dev, std::path::Path::new("/note"))
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        assert_eq!(buf, b"top-level");
    }

    #[test]
    fn compressed_file_without_payload_reports_size_and_refuses_body_access() {
        use crate::fs::{FileMeta, FileSource, Filesystem};
        use std::path::Path;

        let mut dev = MemoryBackend::new(256 * 4096);
        let mut apfs = Apfs::format(&mut dev, 256, 4096, "Compression").unwrap();
        let path = Path::new("/compressed");
        apfs.create_file(
            &mut dev,
            path,
            FileSource::Reader {
                len: 0,
                reader: Box::new(std::io::empty()),
            },
            FileMeta::with_mode(0o644),
        )
        .unwrap();
        apfs.flush(&mut dev).unwrap();
        let mut apfs = Apfs::open_writable(&mut dev).unwrap();
        let oid = apfs.resolve_path_to_oid(&mut dev, "/compressed").unwrap();
        rw::commit_with_mutator(&mut apfs, &mut dev, |cx| {
            patch_inode_record(cx.records, oid, |val| {
                val[68..72].copy_from_slice(&jrec::UF_COMPRESSED.to_le_bytes());
                val[84..92].copy_from_slice(&1234u64.to_le_bytes());
            });
            Ok(())
        })
        .unwrap();

        let listing = apfs.list(&mut dev, Path::new("/")).unwrap();
        let entry = listing.iter().find(|e| e.name == "compressed").unwrap();
        assert_eq!(entry.size, 1234);
        assert_eq!(apfs.getattr(&mut dev, path).unwrap().size, entry.size);
        // UF_COMPRESSED without a com.apple.decmpfs xattr: there is no
        // content to decode, and the data stream is not it.
        assert!(matches!(
            apfs.read_file(&mut dev, path),
            Err(crate::Error::InvalidImage(_))
        ));
        assert!(matches!(
            apfs.truncate(&mut dev, path, 0),
            Err(crate::Error::Unsupported(_))
        ));
    }

    /// Issue #58: directory listings report a regular file's data-stream
    /// size — the same value `getattr` reports and the body reader
    /// returns — rather than 0. The 53-byte file's inode is patched to the
    /// native shape (fixed `uncompressed_size` = 0, DSTREAM = 53) so the
    /// listing can't be leaning on `uncompressed_size`.
    #[test]
    fn list_sizes_match_getattr_and_body() {
        use crate::fs::{EntryKind, FileMeta, FileSource, Filesystem};
        use std::io::Read;
        use std::path::Path;

        let total_blocks = 512u64;
        let bs = 4096u32;
        let mut dev = MemoryBackend::new(total_blocks * bs as u64);
        let mut apfs = Apfs::format(&mut dev, total_blocks, bs, "Sizes").unwrap();
        let small: Vec<u8> = (0..53u8).map(|i| b'a' + i % 26).collect();
        let big: Vec<u8> = (0..(3 * 4096 + 1234u32)).map(|i| (i % 251) as u8).collect();
        for (name, body) in [
            ("/small.txt", small.clone()),
            ("/empty", Vec::new()),
            ("/big.bin", big.clone()),
        ] {
            apfs.create_file(
                &mut dev,
                Path::new(name),
                FileSource::Reader {
                    len: body.len() as u64,
                    reader: Box::new(std::io::Cursor::new(body)),
                },
                FileMeta::with_mode(0o644),
            )
            .unwrap();
        }
        apfs.create_dir(&mut dev, Path::new("/d"), FileMeta::with_mode(0o755))
            .unwrap();
        apfs.flush(&mut dev).unwrap();
        drop(apfs);

        // The writer leaves the fixed `uncompressed_size` at 0, the way
        // macOS does for an uncompressed file (and the zeroing below
        // keeps this test honest should that ever regress). The fixed
        // inode tail is `mode(u16) pad(u16) uncompressed_size(u64)`,
        // followed by the xfield blob header (1 ext, 40 bytes used).
        let mut needle = Vec::new();
        needle.extend_from_slice(&0o100_644u16.to_le_bytes());
        needle.extend_from_slice(&0u16.to_le_bytes());
        needle.extend_from_slice(&0u64.to_le_bytes());
        needle.extend_from_slice(&1u16.to_le_bytes());
        needle.extend_from_slice(&40u16.to_le_bytes());
        let mut img = vec![0u8; (total_blocks * bs as u64) as usize];
        dev.read_at(0, &mut img).unwrap();
        let hits: Vec<usize> = img
            .windows(needle.len())
            .enumerate()
            .filter(|(_, w)| *w == needle.as_slice())
            .map(|(i, _)| i)
            .collect();
        assert!(!hits.is_empty(), "regular-file inode not found in image");
        for off in hits {
            dev.write_at((off + 4) as u64, &0u64.to_le_bytes()).unwrap();
        }

        let mut apfs = Apfs::open(&mut dev).unwrap();
        let oid = apfs.resolve_path_to_oid(&mut dev, "/small.txt").unwrap();
        let ino = apfs.read_inode_val(&mut dev, oid).unwrap();
        assert_eq!(ino.uncompressed_size, 0, "patch did not land");
        assert_eq!(ino.data_size(), 53);

        let listing = apfs.list(&mut dev, Path::new("/")).unwrap();
        let listed = |n: &str| {
            listing
                .iter()
                .find(|e| e.name == n)
                .unwrap_or_else(|| panic!("{n} missing from {listing:?}"))
                .clone()
        };
        for (name, body) in [
            ("small.txt", &small),
            ("empty", &Vec::new()),
            ("big.bin", &big),
        ] {
            let path = format!("/{name}");
            let e = listed(name);
            assert_eq!(e.kind, EntryKind::Regular);
            assert_eq!(e.size, body.len() as u64, "{name}: listed size");
            let attrs = apfs.getattr(&mut dev, Path::new(&path)).unwrap();
            assert_eq!(attrs.size, e.size, "{name}: getattr vs list");
            let mut got = Vec::new();
            apfs.read_file(&mut dev, Path::new(&path))
                .unwrap()
                .read_to_end(&mut got)
                .unwrap();
            assert_eq!(&got, body, "{name}: body");
        }
        assert_eq!(listed("d").kind, EntryKind::Dir);
        assert_eq!(listed("d").size, 0);
    }

    /// `open_file_ro` returns a Read+Seek+len handle in Read state;
    /// seeking + reading lands the right bytes.
    #[test]
    fn open_file_ro_random_seek_round_trip() {
        use crate::fs::{FileMeta, FileSource, Filesystem};
        use std::io::{Read, Seek, SeekFrom};

        let total_blocks = 128u64;
        let bs = 4096u32;
        let mut dev = MemoryBackend::new(total_blocks * bs as u64);
        let body: Vec<u8> = (0..4096u32).map(|i| (i & 0xff) as u8).collect();
        let mut apfs = Apfs::format(&mut dev, total_blocks, bs, "Vol").unwrap();
        apfs.create_file(
            &mut dev,
            std::path::Path::new("/data.bin"),
            FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(body.clone())),
                len: body.len() as u64,
            },
            FileMeta::with_mode(0o644),
        )
        .unwrap();
        apfs.flush(&mut dev).unwrap();

        let mut h = apfs
            .open_file_ro(&mut dev, std::path::Path::new("/data.bin"))
            .unwrap();
        assert_eq!(h.len(), body.len() as u64);
        // Seek mid-file + read.
        h.seek(SeekFrom::Start(1000)).unwrap();
        let mut chunk = [0u8; 32];
        h.read_exact(&mut chunk).unwrap();
        assert_eq!(&chunk[..], &body[1000..1032]);
        // SeekFrom::End past EOF clamps; read returns 0.
        let where_ = h.seek(SeekFrom::End(100)).unwrap();
        assert_eq!(where_, body.len() as u64);
        let n = h.read(&mut chunk).unwrap();
        assert_eq!(n, 0);
    }

    /// `open_file_ro` in pending-write (pre-flush) mode is
    /// Unsupported.
    #[test]
    fn open_file_ro_refused_pre_flush() {
        use crate::fs::Filesystem;
        let total_blocks = 64u64;
        let bs = 4096u32;
        let mut dev = MemoryBackend::new(total_blocks * bs as u64);
        let mut apfs = Apfs::format(&mut dev, total_blocks, bs, "Vol").unwrap();
        let err = match apfs.open_file_ro(&mut dev, std::path::Path::new("/x")) {
            Ok(_) => panic!("open_file_ro must refuse in pending-write mode"),
            Err(e) => e,
        };
        assert!(matches!(err, crate::Error::Unsupported(_)));
    }

    /// Once flushed, further `create_*` calls return Unsupported (the
    /// writer doesn't support post-flush mutation).
    #[test]
    fn trait_create_after_flush_is_unsupported() {
        use crate::fs::{FileMeta, FileSource, Filesystem};
        let total_blocks = 64u64;
        let bs = 4096u32;
        let mut dev = MemoryBackend::new(total_blocks * bs as u64);
        let mut apfs = Apfs::format(&mut dev, total_blocks, bs, "Vol").unwrap();
        apfs.flush(&mut dev).unwrap();
        let e = apfs
            .create_file(
                &mut dev,
                std::path::Path::new("/late"),
                FileSource::Zero(0),
                FileMeta::default(),
            )
            .unwrap_err();
        assert!(matches!(e, crate::Error::Unsupported(_)));
    }

    /// Creating a file under a parent that hasn't been declared via
    /// `create_dir` is an InvalidArgument (no implicit-parent magic).
    #[test]
    fn trait_create_file_requires_existing_parent() {
        use crate::fs::{FileMeta, FileSource, Filesystem};
        let total_blocks = 64u64;
        let bs = 4096u32;
        let mut dev = MemoryBackend::new(total_blocks * bs as u64);
        let mut apfs = Apfs::format(&mut dev, total_blocks, bs, "Vol").unwrap();
        let e = apfs
            .create_file(
                &mut dev,
                std::path::Path::new("/nope/file"),
                FileSource::Zero(0),
                FileMeta::default(),
            )
            .unwrap_err();
        assert!(matches!(e, crate::Error::InvalidArgument(_)));
    }

    /// Reading from a freshly-formatted (still-buffering) [`Apfs`]
    /// refuses cleanly with Unsupported — the device hasn't been
    /// written yet.
    #[test]
    fn read_before_flush_is_unsupported() {
        use crate::fs::Filesystem;
        let total_blocks = 64u64;
        let bs = 4096u32;
        let mut dev = MemoryBackend::new(total_blocks * bs as u64);
        let mut apfs = Apfs::format(&mut dev, total_blocks, bs, "Vol").unwrap();
        let e = apfs.list(&mut dev, std::path::Path::new("/")).unwrap_err();
        assert!(matches!(e, crate::Error::Unsupported(_)));
    }

    #[test]
    fn descriptor_scan_keeps_the_best_complete_slot_across_batches() {
        use crate::fs::Filesystem;
        let bs = 16_384;
        let mut dev = MemoryBackend::new(256 * bs);
        let mut apfs = Apfs::format(&mut dev, 256, bs as u32, "Vol").unwrap();
        apfs.flush(&mut dev).unwrap();
        let mut slot = vec![0; bs as usize];
        dev.read_at(2 * bs, &mut slot).unwrap();
        slot[16..24].copy_from_slice(&8u64.to_le_bytes());
        let sum = checksum::fletcher64(&slot);
        slot[..8].copy_from_slice(&sum.to_le_bytes());
        dev.write_at(11 * bs, &slot).unwrap();
        let mut torn = slot.clone();
        torn[16..24].copy_from_slice(&9u64.to_le_bytes());
        dev.write_at(15 * bs, &torn).unwrap();
        let ctx = load_container(&mut dev).unwrap();
        assert_eq!(ctx.live_xp_desc_offset, Some(10));
        assert_eq!(ctx.live_sb.obj.xid, 8);
        assert!(ctx.live_sb_block == slot);
    }

    #[test]
    fn open_reads_the_descriptor_ring_in_batches_once() {
        use crate::fs::Filesystem;
        let mut dev = MemoryBackend::new(256 * 4096);
        let mut apfs = Apfs::format(&mut dev, 256, 4096, "Vol").unwrap();
        apfs.flush(&mut dev).unwrap();
        let mut dev = counting::CountingDev::new(dev);
        let counters = dev.counters();
        Apfs::open(&mut dev).unwrap();
        let first = counters.reads();
        assert!(first <= 9, "read-only open issued {first} reads");
        Apfs::open_writable(&mut dev).unwrap();
        let writable = counters.reads() - first;
        assert!(writable <= 16, "writable open issued {writable} reads");
    }

    /// Format → flush → drop → re-`open_writable` succeeds and yields a
    /// `Write`-mode `Apfs` whose capability is `Mutable`.
    #[test]
    fn open_writable_round_trip_basic() {
        use crate::fs::{FileMeta, FileSource, Filesystem};
        let total_blocks = 256u64;
        let bs = 4096u32;
        let mut dev = MemoryBackend::new(total_blocks * bs as u64);
        let mut apfs = Apfs::format(&mut dev, total_blocks, bs, "Vol").unwrap();
        apfs.create_file(
            &mut dev,
            std::path::Path::new("/note.txt"),
            FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(b"hello".to_vec())),
                len: 5,
            },
            FileMeta::with_mode(0o644),
        )
        .unwrap();
        apfs.flush(&mut dev).unwrap();
        drop(apfs);

        let apfs = Apfs::open_writable(&mut dev).unwrap();
        assert!(matches!(apfs.state, ApfsState::Write(_)));
        assert!(matches!(
            apfs.mutation_capability(),
            crate::fs::MutationCapability::Mutable
        ));
    }

    /// End-to-end: format → flush → `open_writable` → `open_file_rw` →
    /// write new bytes → `sync` → reopen → `read_file` returns identical
    /// bytes.
    #[test]
    fn rw_round_trip_overwrite_existing_file() {
        use crate::fs::{FileMeta, FileSource, Filesystem, OpenFlags};
        use std::io::{Read, Write};
        let total_blocks = 256u64;
        let bs = 4096u32;
        let mut dev = MemoryBackend::new(total_blocks * bs as u64);
        let mut apfs = Apfs::format(&mut dev, total_blocks, bs, "Vol").unwrap();
        // Original bytes.
        let original: Vec<u8> = b"original-payload".to_vec();
        apfs.create_file(
            &mut dev,
            std::path::Path::new("/note.txt"),
            FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(original.clone())),
                len: original.len() as u64,
            },
            FileMeta::with_mode(0o644),
        )
        .unwrap();
        apfs.flush(&mut dev).unwrap();
        drop(apfs);

        // Reopen for writes and overwrite via open_file_rw.
        let mut apfs = Apfs::open_writable(&mut dev).unwrap();
        let new_payload: Vec<u8> = b"REWRITTEN-PAYLOAD-DATA".to_vec();
        {
            let mut h = apfs
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/note.txt"),
                    OpenFlags {
                        truncate: true,
                        ..OpenFlags::default()
                    },
                    None,
                )
                .unwrap();
            h.write_all(&new_payload).unwrap();
            h.sync().unwrap();
        }
        drop(apfs);

        // Reopen read-only and verify.
        let mut apfs = Apfs::open(&mut dev).unwrap();
        let mut buf = Vec::new();
        apfs.read_file(&mut dev, std::path::Path::new("/note.txt"))
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        assert_eq!(buf, new_payload);
    }

    /// A checkpointed create streams the body in multi-block chunks: a
    /// 641-block file adds a handful of device writes to the commit, not
    /// one per block. Overwrites through `open_file_rw` (whole blocks
    /// written straight from the buffer, tail block padded) read back
    /// exactly, for both a ragged and a block-aligned length.
    #[test]
    fn rw_file_data_is_written_in_chunks() {
        use crate::fs::{Filesystem, OpenFlags};
        use counting::CountingDev;
        use std::io::{Read, Write};
        let total_blocks = 2048u64;
        let bs = 4096u32;
        let mut dev = CountingDev::new(MemoryBackend::new(total_blocks * bs as u64));
        let c = dev.counters();
        let mut apfs = Apfs::format(&mut dev, total_blocks, bs, "Vol").unwrap();
        apfs.flush(&mut dev).unwrap();
        drop(apfs);

        let mut apfs = Apfs::open_writable(&mut dev).unwrap();
        let before = c.writes();
        apfs.create_file_at(&mut dev, "/empty", &[], 0o644, 0)
            .unwrap();
        let metadata_only = c.writes() - before;

        let big: Vec<u8> = (0..(5 << 19) + 5).map(|i| (i % 239) as u8).collect();
        let before = c.writes();
        apfs.create_file_at_streaming(
            &mut dev,
            "/big",
            &mut std::io::Cursor::new(&big),
            big.len() as u64,
            0o644,
            0,
        )
        .unwrap();
        let with_data = c.writes() - before;
        assert!(
            with_data <= metadata_only + 12,
            "641-block create took {with_data} writes vs {metadata_only} for an empty one"
        );

        for len in [3 * bs as usize + 123, 2 * bs as usize] {
            let payload: Vec<u8> = (0..len).map(|i| (i % 233) as u8 ^ 0x5a).collect();
            {
                let mut h = apfs
                    .open_file_rw(
                        &mut dev,
                        std::path::Path::new("/empty"),
                        OpenFlags {
                            truncate: true,
                            ..OpenFlags::default()
                        },
                        None,
                    )
                    .unwrap();
                h.write_all(&payload).unwrap();
                h.sync().unwrap();
            }
            let mut buf = Vec::new();
            apfs.read_file(&mut dev, std::path::Path::new("/empty"))
                .unwrap()
                .read_to_end(&mut buf)
                .unwrap();
            assert_eq!(buf, payload, "overwrite of {len} bytes");
        }
        drop(apfs);

        let apfs = Apfs::open(&mut dev).unwrap();
        let mut out = Vec::new();
        apfs.open_file_reader(&mut dev, "/big")
            .unwrap()
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, big);
    }

    /// Path lookups find a directory entry with one root-to-leaf descent
    /// instead of scanning every entry of the directory; a name that
    /// isn't there still falls back to the full scan and reports absent.
    #[test]
    fn path_lookup_is_a_point_lookup_not_a_directory_scan() {
        use counting::CountingDev;
        let total_blocks = 1024u64;
        let bs = 4096u32;
        let mut dev = CountingDev::new(MemoryBackend::new(total_blocks * bs as u64));
        let c = dev.counters();
        let name = |i: usize| format!("a-file-with-a-fairly-long-name-{i:04}.txt");
        let mut oids = Vec::new();
        {
            let mut w = write::ApfsWriter::new(&mut dev, total_blocks, bs, "Vol").unwrap();
            let dir = w.add_dir(2, "big", 0o755).unwrap();
            for i in 0..400 {
                let oid = w
                    .add_file_from_reader(dir, &name(i), 0o644, &mut std::io::empty(), 0)
                    .unwrap();
                oids.push(oid);
            }
            w.finish().unwrap();
        }

        // Every name resolves to the oid it was created with.
        let apfs = Apfs::open(&mut dev).unwrap();
        for (i, &oid) in oids.iter().enumerate() {
            let got = apfs
                .resolve_path_to_oid(&mut dev, &format!("/big/{}", name(i)))
                .unwrap();
            assert_eq!(got, oid, "{}", name(i));
        }

        // Cold caches: a hit costs a descent per path component.
        let apfs = Apfs::open(&mut dev).unwrap();
        let before = c.reads();
        let got = apfs
            .resolve_path_to_oid(&mut dev, &format!("/big/{}", name(399)))
            .unwrap();
        assert_eq!(got, oids[399]);
        let hit = c.reads() - before;

        // Cold caches: a miss scans the whole directory.
        let apfs = Apfs::open(&mut dev).unwrap();
        let before = c.reads();
        assert!(
            apfs.resolve_path_to_oid(&mut dev, "/big/not-there.txt")
                .is_err()
        );
        let miss = c.reads() - before;

        assert!(hit <= 4, "point lookup took {hit} reads");
        assert!(
            miss >= hit + 3,
            "directory should span several leaves (miss {miss}, hit {hit})"
        );
    }

    /// Multi-session write: each `open_writable` consumes exactly one
    /// xp_desc slot, and the previous checkpoint stays intact for
    /// crash-safety.
    #[test]
    fn rw_round_trip_two_consecutive_sessions() {
        use crate::fs::{FileMeta, FileSource, Filesystem, OpenFlags};
        use std::io::{Read, Write};
        let total_blocks = 256u64;
        let bs = 4096u32;
        let mut dev = MemoryBackend::new(total_blocks * bs as u64);
        let mut apfs = Apfs::format(&mut dev, total_blocks, bs, "Vol").unwrap();
        apfs.create_file(
            &mut dev,
            std::path::Path::new("/log"),
            FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(b"v0".to_vec())),
                len: 2,
            },
            FileMeta::with_mode(0o644),
        )
        .unwrap();
        apfs.flush(&mut dev).unwrap();
        drop(apfs);

        // Session 1.
        let mut apfs = Apfs::open_writable(&mut dev).unwrap();
        {
            let mut h = apfs
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/log"),
                    OpenFlags {
                        truncate: true,
                        ..OpenFlags::default()
                    },
                    None,
                )
                .unwrap();
            h.write_all(b"v1-after-first-commit").unwrap();
            h.sync().unwrap();
        }
        drop(apfs);

        // Session 2.
        let mut apfs = Apfs::open_writable(&mut dev).unwrap();
        {
            let mut h = apfs
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/log"),
                    OpenFlags {
                        truncate: true,
                        ..OpenFlags::default()
                    },
                    None,
                )
                .unwrap();
            h.write_all(b"v2-final-payload-here").unwrap();
            h.sync().unwrap();
        }
        drop(apfs);

        // Final check.
        let mut apfs = Apfs::open(&mut dev).unwrap();
        let mut buf = Vec::new();
        apfs.read_file(&mut dev, std::path::Path::new("/log"))
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        assert_eq!(buf, b"v2-final-payload-here");
    }

    /// The reader binary-searches disjoint extents; it must return
    /// exactly what the first-match linear scan returns, for sequential
    /// reads of any size, seeks, holes, sparse extents and the tail.
    #[test]
    fn file_reader_extent_search_matches_linear_scan() {
        use std::io::{Read as _, Seek as _, SeekFrom};
        const BS: u64 = 4096;
        let mut dev = MemoryBackend::new(512 * BS);
        let mut img = vec![0u8; (512 * BS) as usize];
        for (o, b) in img.iter_mut().enumerate() {
            *b = ((o as u64 / BS) * 31 + (o as u64 % 251)) as u8;
        }
        dev.write_at(0, &img).unwrap();

        // 300 one-block extents mapped in reverse physical order, every
        // 5th logical block a hole, every 7th a sparse extent, two-block
        // extents at every 11th, and a hole after the last extent.
        let mut extents = Vec::new();
        let mut expect = Vec::new();
        let mut la = 0u64;
        for i in 0..300u64 {
            let blocks = if i % 11 == 0 { 2 } else { 1 };
            if i % 5 == 0 {
                expect.resize(expect.len() + (BS * blocks) as usize, 0);
            } else {
                let phys = if i % 7 == 0 { 0 } else { 500 - i };
                extents.push((
                    la,
                    FileExtentVal {
                        length: BS * blocks,
                        phys_block_num: phys,
                    },
                ));
                if phys == 0 {
                    expect.resize(expect.len() + (BS * blocks) as usize, 0);
                } else {
                    let s = (phys * BS) as usize;
                    expect.extend_from_slice(&img[s..s + (BS * blocks) as usize]);
                }
            }
            la += BS * blocks;
        }
        expect.resize(expect.len() + 1234, 0);
        let size = expect.len() as u64;
        assert!(extents_are_disjoint(&extents));

        for disjoint in [true, false] {
            for chunk in [1usize, 3000, 4096, 10_000, 1 << 20] {
                let mut r = ApfsFileReader {
                    dev: &mut dev,
                    block_size: BS as u32,
                    extents: extents.clone(),
                    disjoint,
                    size,
                    cursor: 0,
                    body: ReaderBody::Extents,
                };
                // One-byte reads over the whole file are slow; sample it.
                let limit = if chunk == 1 {
                    3 * BS as usize
                } else {
                    usize::MAX
                };
                let mut got = Vec::new();
                let mut buf = vec![0u8; chunk];
                while got.len() < limit {
                    let n = r.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                let n = got.len().min(expect.len());
                assert!(got[..n] == expect[..n], "chunk {chunk} disjoint {disjoint}");
                if chunk != 1 {
                    assert_eq!(got.len(), expect.len());
                }
                for pos in [0u64, 5 * BS - 1, 77 * BS + 13, size - 1300, size - 1] {
                    r.seek(SeekFrom::Start(pos)).unwrap();
                    let mut b = [0u8; 300];
                    let want = (size - pos).min(300) as usize;
                    r.read_exact(&mut b[..want]).unwrap();
                    assert!(b[..want] == expect[pos as usize..pos as usize + want]);
                }
            }
        }

        // Overlap, disorder and end overflow disable the binary search.
        let e = |la: u64, length: u64| {
            (
                la,
                FileExtentVal {
                    length,
                    phys_block_num: 1,
                },
            )
        };
        assert!(extents_are_disjoint(&[
            e(0, 10),
            e(10, 5),
            e(20, 0),
            e(20, 1)
        ]));
        assert!(!extents_are_disjoint(&[e(0, 10), e(9, 5)]));
        assert!(!extents_are_disjoint(&[e(10, 1), e(0, 1)]));
        assert!(!extents_are_disjoint(&[e(u64::MAX - 1, 5)]));
    }

    // ---- decmpfs / data-stream xattrs (issue #96) ----

    /// How a test xattr is stored.
    enum TestXattr<'a> {
        Embedded(&'a [u8]),
        /// In a data stream: the bytes, and the logical size the record
        /// claims for them (normally their length).
        Stream(&'a [u8], u64),
    }

    /// A 2 MiB volume from the crate's writer holding one file `/c`,
    /// then given `xattrs` and, when `uncompressed` is set, marked
    /// `UF_COMPRESSED` with that `uncompressed_size` — the records macOS
    /// writes for a compressed file. Returns the image reopened read-only.
    fn volume_with_xattrs(
        uncompressed: Option<u64>,
        xattrs: &[(&str, TestXattr<'_>)],
    ) -> (MemoryBackend, Apfs) {
        use crate::fs::Filesystem;

        let mut dev = MemoryBackend::new(512 * 4096);
        let mut apfs = Apfs::format(&mut dev, 512, 4096, "Decmpfs").unwrap();
        apfs.flush(&mut dev).unwrap();
        let mut apfs = Apfs::open_writable(&mut dev).unwrap();
        apfs.create_file_at(&mut dev, "/c", b"", 0o644, 0).unwrap();
        let oid = apfs.resolve_path_to_oid(&mut dev, "/c").unwrap();
        rw::commit_with_mutator(&mut apfs, &mut dev, |cx| {
            if let Some(size) = uncompressed {
                patch_inode_record(cx.records, oid, |val| {
                    val[68..72].copy_from_slice(&jrec::UF_COMPRESSED.to_le_bytes());
                    val[84..92].copy_from_slice(&size.to_le_bytes());
                });
            }
            for (name, x) in xattrs {
                match x {
                    TestXattr::Embedded(v) => {
                        cx.records.push(write::build_xattr_record(oid, name, v)?);
                    }
                    TestXattr::Stream(v, claimed) => {
                        let bs = cx.block_size();
                        let sid = cx.alloc_oid();
                        let len = v.len() as u64;
                        let paddr = cx.alloc_extent(len)?;
                        cx.write_extent_bytes(paddr, v)?;
                        if len > 0 {
                            cx.records
                                .extend(write::build_file_extent_records(sid, 0, len, paddr, bs));
                        }
                        // j_xattr_val_t: XATTR_DATA_STREAM, then a
                        // 48-byte j_xattr_dstream_t.
                        let (k, _) = write::build_xattr_record(oid, name, &[])?;
                        let mut val = Vec::new();
                        val.extend_from_slice(&XATTR_DATA_STREAM.to_le_bytes());
                        val.extend_from_slice(&48u16.to_le_bytes());
                        val.extend_from_slice(&sid.to_le_bytes());
                        val.extend_from_slice(&claimed.to_le_bytes());
                        val.extend_from_slice(&(len.div_ceil(bs as u64) * bs as u64).to_le_bytes());
                        val.extend_from_slice(&[0u8; 24]);
                        cx.records.push((k, val));
                    }
                }
            }
            Ok(())
        })
        .unwrap();
        drop(apfs);
        let apfs = Apfs::open(&mut dev).unwrap();
        (dev, apfs)
    }

    /// A decmpfs header as macOS writes it: "fpmc", type, size, all LE.
    fn decmpfs_header(ctype: u32, size: u64) -> Vec<u8> {
        let mut x = b"fpmc".to_vec();
        x.extend_from_slice(&ctype.to_le_bytes());
        x.extend_from_slice(&size.to_le_bytes());
        x
    }

    fn read_c(dev: &mut MemoryBackend, apfs: &mut Apfs) -> Result<Vec<u8>> {
        use crate::fs::Filesystem;
        use std::io::Read;
        let mut out = Vec::new();
        apfs.read_file(dev, std::path::Path::new("/c"))?
            .read_to_end(&mut out)?;
        Ok(out)
    }

    /// Issue #96: a compressed file whose payload sits inline in the
    /// `com.apple.decmpfs` xattr reads back as its uncompressed bytes
    /// (it used to be refused with `Unsupported` whatever the type).
    #[test]
    fn decmpfs_inline_payloads_read_back() {
        // Type 1: stored as is.
        let mut x = decmpfs_header(1, 11);
        x.extend_from_slice(b"hello apfs\n");
        let (mut dev, mut apfs) =
            volume_with_xattrs(Some(11), &[("com.apple.decmpfs", TestXattr::Embedded(&x))]);
        assert_eq!(read_c(&mut dev, &mut apfs).unwrap(), b"hello apfs\n");

        // Type 3 with the 0xFF "stored" marker.
        let mut x = decmpfs_header(3, 5);
        x.extend_from_slice(b"\xFFraw!\n");
        let (mut dev, mut apfs) =
            volume_with_xattrs(Some(5), &[("com.apple.decmpfs", TestXattr::Embedded(&x))]);
        assert_eq!(read_c(&mut dev, &mut apfs).unwrap(), b"raw!\n");

        // The same payload reached through a data stream.
        let (mut dev, mut apfs) = volume_with_xattrs(
            Some(5),
            &[("com.apple.decmpfs", TestXattr::Stream(&x, x.len() as u64))],
        );
        assert_eq!(read_c(&mut dev, &mut apfs).unwrap(), b"raw!\n");
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn decmpfs_inline_zlib_reads_back_and_seeks() {
        use crate::fs::Filesystem;
        use std::io::{Read, Seek, SeekFrom};

        let plain = b"hello apfs decmpfs inline zlib world!\n".repeat(40);
        let z = crate::compression::compress(crate::compression::Algo::Zlib, &plain).unwrap();
        let mut x = decmpfs_header(3, plain.len() as u64);
        x.extend_from_slice(&z);
        let (mut dev, mut apfs) = volume_with_xattrs(
            Some(plain.len() as u64),
            &[("com.apple.decmpfs", TestXattr::Embedded(&x))],
        );
        assert_eq!(read_c(&mut dev, &mut apfs).unwrap(), plain);

        let mut h = apfs
            .open_file_ro(&mut dev, std::path::Path::new("/c"))
            .unwrap();
        assert_eq!(h.len(), plain.len() as u64);
        h.seek(SeekFrom::Start(100)).unwrap();
        let mut b = [0u8; 50];
        h.read_exact(&mut b).unwrap();
        assert_eq!(b, plain[100..150]);
    }

    /// Malformed or undecodable decmpfs payloads are errors, never
    /// zeros, a panic or an allocation sized from the header alone.
    #[test]
    fn decmpfs_bad_payloads_are_errors() {
        let read = |x: &[u8]| {
            let (mut dev, mut apfs) =
                volume_with_xattrs(Some(4), &[("com.apple.decmpfs", TestXattr::Embedded(x))]);
            read_c(&mut dev, &mut apfs)
        };
        // A type with no decoder.
        let mut x = decmpfs_header(13, 4);
        x.extend_from_slice(&[0u8; 4]);
        assert!(matches!(read(&x), Err(crate::Error::Unsupported(_))));
        // An LZVN stream that stops short of the file's size.
        let mut x = decmpfs_header(7, 4);
        x.extend_from_slice(b"\xe2ab\x06\0\0\0\0\0\0\0");
        assert!(matches!(read(&x), Err(crate::Error::InvalidImage(_))));
        // "cmpf" is not the on-disk magic.
        let mut x = decmpfs_header(1, 4);
        x[0..4].copy_from_slice(b"cmpf");
        x.extend_from_slice(b"abcd");
        assert!(matches!(read(&x), Err(crate::Error::InvalidImage(_))));
        // Shorter than the header.
        assert!(matches!(read(b"fpmc"), Err(crate::Error::InvalidImage(_))));
        // Type 1 whose payload is not the size the header gives.
        let mut x = decmpfs_header(1, 5);
        x.extend_from_slice(b"abcd");
        assert!(matches!(read(&x), Err(crate::Error::InvalidImage(_))));
        // A few inline bytes cannot hold an exabyte.
        let mut x = decmpfs_header(3, 1 << 60);
        x.extend_from_slice(&[0x78, 0x9c, 0x03, 0x00]);
        assert!(matches!(read(&x), Err(crate::Error::InvalidImage(_))));
        // A resource-fork type with no resource fork.
        assert!(matches!(
            read(&decmpfs_header(4, 4)),
            Err(crate::Error::InvalidImage(_))
        ));
    }

    /// Issue #96: the LZVN types, which are what macOS writes today.
    /// Type 7 keeps the stream in the `com.apple.decmpfs` xattr, type 8
    /// in `com.apple.ResourceFork` behind a table of block offsets — one
    /// block here stored as is behind the 0x06 marker. Both used to be
    /// `Unsupported`.
    #[test]
    fn decmpfs_lzvn_reads_back_and_seeks() {
        use crate::fs::Filesystem;
        use decmpfs::test_vectors::{lzvn_fork, lzvn_macos};
        use std::io::{Read, Seek, SeekFrom};

        let (plain, z) = lzvn_macos();
        let mut x = decmpfs_header(7, plain.len() as u64);
        x.extend_from_slice(&z);
        let (mut dev, mut apfs) = volume_with_xattrs(
            Some(plain.len() as u64),
            &[("com.apple.decmpfs", TestXattr::Embedded(&x))],
        );
        assert_eq!(read_c(&mut dev, &mut apfs).unwrap(), plain);

        // Type 9: the bytes themselves after a marker byte.
        let mut x = decmpfs_header(9, 5);
        x.extend_from_slice(b"\xccplain");
        let (mut dev, mut apfs) =
            volume_with_xattrs(Some(5), &[("com.apple.decmpfs", TestXattr::Embedded(&x))]);
        assert_eq!(read_c(&mut dev, &mut apfs).unwrap(), b"plain");

        let (plain, rf) = lzvn_fork();
        assert!(rf.len() > 2 * 65536, "fork must need a data stream");
        let hdr = decmpfs_header(8, plain.len() as u64);
        let (mut dev, mut apfs) = volume_with_xattrs(
            Some(plain.len() as u64),
            &[
                ("com.apple.decmpfs", TestXattr::Embedded(&hdr)),
                (
                    "com.apple.ResourceFork",
                    TestXattr::Stream(&rf, rf.len() as u64),
                ),
            ],
        );
        assert!(read_c(&mut dev, &mut apfs).unwrap() == plain);
        let mut h = apfs
            .open_file_ro(&mut dev, std::path::Path::new("/c"))
            .unwrap();
        assert_eq!(h.len(), plain.len() as u64);
        for pos in [131_000u64, 65_530, 0, plain.len() as u64 - 10] {
            h.seek(SeekFrom::Start(pos)).unwrap();
            let want = (plain.len() as u64 - pos).min(300) as usize;
            let mut b = vec![0u8; want];
            h.read_exact(&mut b).unwrap();
            assert!(b == plain[pos as usize..pos as usize + want], "at {pos}");
        }
        drop(h);

        // A fork cut inside its offset table is an error.
        let (mut dev, mut apfs) = volume_with_xattrs(
            Some(plain.len() as u64),
            &[
                ("com.apple.decmpfs", TestXattr::Embedded(&hdr)),
                ("com.apple.ResourceFork", TestXattr::Embedded(&rf[..10])),
            ],
        );
        assert!(read_c(&mut dev, &mut apfs).is_err());
    }

    /// Issue #96: the LZFSE types, 11 (inline) and 12 (resource fork).
    /// With the `lzfse` feature they read back; without it they are
    /// `Unsupported` and the error names the feature.
    #[test]
    fn decmpfs_lzfse_reads_back_or_names_the_feature() {
        use decmpfs::test_vectors::{LZFSE_MACOS, lzfse_macos_plain};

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
        let mut x = decmpfs_header(11, plain.len() as u64);
        x.extend_from_slice(&LZFSE_MACOS);
        let (mut dev, mut apfs) = volume_with_xattrs(
            Some(plain.len() as u64),
            &[("com.apple.decmpfs", TestXattr::Embedded(&x))],
        );
        check(read_c(&mut dev, &mut apfs), &plain);

        #[cfg(feature = "lzfse")]
        let (plain, rf) = decmpfs::test_vectors::lzfse_fork();
        #[cfg(not(feature = "lzfse"))]
        let rf = decmpfs::test_vectors::offset_fork(&[LZFSE_MACOS.to_vec()]);
        let hdr = decmpfs_header(12, plain.len() as u64);
        let (mut dev, mut apfs) = volume_with_xattrs(
            Some(plain.len() as u64),
            &[
                ("com.apple.decmpfs", TestXattr::Embedded(&hdr)),
                (
                    "com.apple.ResourceFork",
                    TestXattr::Stream(&rf, rf.len() as u64),
                ),
            ],
        );
        check(read_c(&mut dev, &mut apfs), &plain);
    }

    /// A resource fork for decmpfs type 4: the 256-byte resource header,
    /// then the block table and one zlib stream per 64 KiB block.
    #[cfg(feature = "gzip")]
    fn zlib_resource_fork(plain: &[u8]) -> Vec<u8> {
        let blocks: Vec<Vec<u8>> = plain
            .chunks(decmpfs::HFSCOMPRESS_BLOCK_SIZE)
            .map(|c| crate::compression::compress(crate::compression::Algo::Zlib, c).unwrap())
            .collect();
        let table_size = 4 + 8 * blocks.len();
        let mut rdata = Vec::new();
        let inner: usize = table_size + blocks.iter().map(Vec::len).sum::<usize>();
        rdata.extend_from_slice(&(inner as u32).to_be_bytes());
        rdata.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
        let mut off = table_size;
        for b in &blocks {
            rdata.extend_from_slice(&(off as u32).to_le_bytes());
            rdata.extend_from_slice(&(b.len() as u32).to_le_bytes());
            off += b.len();
        }
        for b in &blocks {
            rdata.extend_from_slice(b);
        }
        let mut rf = Vec::new();
        rf.extend_from_slice(&256u32.to_be_bytes());
        rf.extend_from_slice(&(256 + rdata.len() as u32).to_be_bytes());
        rf.extend_from_slice(&(rdata.len() as u32).to_be_bytes());
        rf.extend_from_slice(&50u32.to_be_bytes());
        rf.resize(256, 0);
        rf.extend_from_slice(&rdata);
        rf.resize(rf.len() + 50, 0); // the resource map
        rf
    }

    /// Issue #96: a type 4 file — zlib blocks in `com.apple.ResourceFork`,
    /// which is too large to embed and so lives in a data stream — reads
    /// back whole and by seeking, and the stream-backed attribute shows
    /// up in `read_xattrs` instead of being skipped.
    #[cfg(feature = "gzip")]
    #[test]
    fn decmpfs_resource_fork_in_data_stream_reads_back() {
        use crate::fs::Filesystem;
        use std::io::{Read, Seek, SeekFrom};

        // Three blocks of poorly compressible data, so the fork spans
        // many filesystem blocks.
        let mut seed = 0x1234_5678u32;
        let plain: Vec<u8> = (0..2 * decmpfs::HFSCOMPRESS_BLOCK_SIZE + 777)
            .map(|_| {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (seed >> 24) as u8
            })
            .collect();
        let rf = zlib_resource_fork(&plain);
        assert!(rf.len() > 2 * 65536, "fork must need a data stream");
        let hdr = decmpfs_header(4, plain.len() as u64);
        let (mut dev, mut apfs) = volume_with_xattrs(
            Some(plain.len() as u64),
            &[
                ("com.apple.decmpfs", TestXattr::Embedded(&hdr)),
                (
                    "com.apple.ResourceFork",
                    TestXattr::Stream(&rf, rf.len() as u64),
                ),
            ],
        );
        assert!(read_c(&mut dev, &mut apfs).unwrap() == plain);

        let xs = apfs.read_xattrs(&mut dev, "/c").unwrap();
        assert_eq!(xs.get("com.apple.decmpfs"), Some(&hdr));
        assert!(xs.get("com.apple.ResourceFork") == Some(&rf));

        let mut h = apfs
            .open_file_ro(&mut dev, std::path::Path::new("/c"))
            .unwrap();
        assert_eq!(h.len(), plain.len() as u64);
        for pos in [131_000u64, 65_530, 0, plain.len() as u64 - 10] {
            h.seek(SeekFrom::Start(pos)).unwrap();
            let want = (plain.len() as u64 - pos).min(300) as usize;
            let mut b = vec![0u8; want];
            h.read_exact(&mut b).unwrap();
            assert!(b == plain[pos as usize..pos as usize + want], "at {pos}");
        }
        drop(h);

        // A small fork that fits in the record works the same way.
        let small = b"embedded resource fork ".repeat(20);
        let rf = zlib_resource_fork(&small);
        let hdr = decmpfs_header(4, small.len() as u64);
        let (mut dev, mut apfs) = volume_with_xattrs(
            Some(small.len() as u64),
            &[
                ("com.apple.decmpfs", TestXattr::Embedded(&hdr)),
                ("com.apple.ResourceFork", TestXattr::Embedded(&rf)),
            ],
        );
        assert_eq!(read_c(&mut dev, &mut apfs).unwrap(), small);

        // A fork cut short of its block table is an error.
        let (mut dev, mut apfs) = volume_with_xattrs(
            Some(small.len() as u64),
            &[
                ("com.apple.decmpfs", TestXattr::Embedded(&hdr)),
                ("com.apple.ResourceFork", TestXattr::Embedded(&rf[..260])),
            ],
        );
        assert!(read_c(&mut dev, &mut apfs).is_err());
    }

    /// Issue #96: `read_xattrs` returns attributes kept in a data stream
    /// (they used to be dropped without a word), and a stream that does
    /// not hold what its record claims is an error.
    #[test]
    fn read_xattrs_reads_data_stream_values() {
        use crate::fs::Filesystem;

        let big: Vec<u8> = (0..3 * 4096 + 123u32).map(|i| (i % 253) as u8).collect();
        let (mut dev, mut apfs) = volume_with_xattrs(
            None,
            &[
                ("user.small", TestXattr::Embedded(b"inline")),
                ("user.big", TestXattr::Stream(&big, big.len() as u64)),
                ("user.empty", TestXattr::Stream(b"", 0)),
            ],
        );
        let xs = apfs.read_xattrs(&mut dev, "/c").unwrap();
        assert_eq!(xs.len(), 3);
        assert_eq!(xs["user.small"], b"inline");
        assert!(xs["user.big"] == big);
        assert_eq!(xs["user.empty"], b"");
        let listed = apfs
            .list_xattrs(&mut dev, std::path::Path::new("/c"))
            .unwrap();
        assert_eq!(listed.len(), 3);

        // Claims more than its extents hold (one block past them).
        let claimed = 4 * 4096 + 1;
        let (mut dev, apfs) =
            volume_with_xattrs(None, &[("user.big", TestXattr::Stream(&big, claimed))]);
        assert!(matches!(
            apfs.read_xattrs(&mut dev, "/c"),
            Err(crate::Error::InvalidImage(_))
        ));
        // Claims far more than the device holds: refused before any
        // allocation is sized from it.
        let (mut dev, apfs) =
            volume_with_xattrs(None, &[("user.big", TestXattr::Stream(&big, 1 << 50))]);
        assert!(matches!(
            apfs.read_xattrs(&mut dev, "/c"),
            Err(crate::Error::InvalidImage(_))
        ));
        // No extents at all behind a non-empty stream.
        let (mut dev, apfs) =
            volume_with_xattrs(None, &[("user.big", TestXattr::Stream(b"", 100))]);
        assert!(matches!(
            apfs.read_xattrs(&mut dev, "/c"),
            Err(crate::Error::InvalidImage(_))
        ));
    }

    /// A compressed file cannot be opened for writing: rewriting its
    /// content as plain extents would leave the decmpfs payload behind.
    #[test]
    fn decmpfs_file_is_not_writable() {
        use crate::fs::Filesystem;

        let mut x = decmpfs_header(1, 3);
        x.extend_from_slice(b"abc");
        let (mut dev, _) =
            volume_with_xattrs(Some(3), &[("com.apple.decmpfs", TestXattr::Embedded(&x))]);
        let mut apfs = Apfs::open_writable(&mut dev).unwrap();
        let p = std::path::Path::new("/c");
        assert!(matches!(
            apfs.truncate(&mut dev, p, 0),
            Err(crate::Error::Unsupported(_))
        ));
        assert_eq!(read_c(&mut dev, &mut apfs).unwrap(), b"abc");
    }

    /// Issue #110: `APFS_INCOMPAT_SEALED_VOLUME` is 0x20. The reader
    /// tested 0x80, so a sealed volume opened and — its extents being in
    /// the file-extent tree — every file read as zeros. It is refused;
    /// the crate's own volumes carry no such flag and keep opening.
    #[test]
    fn sealed_volume_is_refused() {
        use crate::fs::Filesystem;

        let mut dev = MemoryBackend::new(512 * 4096);
        let mut apfs = Apfs::format(&mut dev, 512, 4096, "Sealed").unwrap();
        apfs.flush(&mut dev).unwrap();
        let mut apfs = Apfs::open_writable(&mut dev).unwrap();
        apfs.create_file_at(&mut dev, "/f", b"not zeros", 0o644, 0)
            .unwrap();
        drop(apfs);

        // Every volume superblock on the image, by its magic.
        let mut img = dev.as_slice().to_vec();
        let apsb: Vec<usize> = (0..img.len())
            .step_by(4096)
            .filter(|&b| img[b + 32..b + 36] == *b"APSB")
            .collect();
        assert!(!apsb.is_empty());
        for &b in &apsb {
            let incompat = u64::from_le_bytes(img[b + 56..b + 64].try_into().unwrap());
            assert_eq!(incompat & 0xe0, 0, "writer set a sealed/unknown bit");
        }
        Apfs::open(&mut dev).unwrap();

        for &b in &apsb {
            img[b + 56] |= 0x20;
        }
        let mut sealed = MemoryBackend::from_bytes(img);
        for r in [Apfs::open(&mut sealed), Apfs::open_writable(&mut sealed)] {
            match r {
                Err(crate::Error::Unsupported(why)) => assert!(why.contains("sealed"), "{why}"),
                other => panic!("sealed volume was not refused: {other:?}"),
            }
        }
    }
}
