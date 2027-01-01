//! ext2 / ext3 / ext4 filesystem implementation.
//!
//! v1 writes ext2 (no journal, no extents, no htree). Feature-flag wiring
//! for ext3/ext4 follows in P4; the on-disk format types are intentionally
//! shared so adding the deltas does not duplicate the superblock /
//! group-descriptor / inode encoders.
//!
//! ## Streaming
//!
//! Only *metadata* is kept in memory during a write — per-group bitmaps,
//! the in-progress inode table (one slot per allocated inode), and the
//! data blocks of directories being assembled. File contents are streamed
//! straight to the device through a fixed-size buffer; no file is ever
//! fully resident in memory regardless of size.
//!
//! ## Binary-exact compatibility with genext2fs
//!
//! Defaults are chosen to match `genext2fs -d <dir> -f -q` (-f = zero
//! timestamps, -q = squash uids/perms). See `tests/ext2_genext2fs_compat.rs`
//! for the diff harness once it lands.

mod autogrow;
pub mod build_plan;
pub mod constants;
pub mod csum;
pub mod dir;
pub mod extent;
pub mod extjournal;
pub mod group;
pub mod htree;
pub mod inode;
pub mod jbd2;
pub mod layout;
pub mod resize;
pub mod rw;
pub mod superblock;
pub mod verify;
pub mod xattr;

mod dirscan;
mod map;
#[cfg(test)]
mod perf_tests;
#[cfg(test)]
mod regress;
#[cfg(test)]
mod regress_open;

pub use build_plan::BuildPlan;

use std::io::Read;

use constants::{INO_ROOT_DIR, SUPERBLOCK_OFFSET};
use group::{GroupDesc, set_bit, set_first_n, test_bit};
use inode::{Inode, SpecialKind};
use layout::Layout;
use superblock::Superblock;

use crate::Result;
use crate::block::BlockDevice;
use crate::fs::rootdevs::{RootDevs, device_table};
use crate::fs::{DeviceKind, FileMeta, FileSource};

/// Name of the xattr that marks (and, past 60 bytes, holds the tail of)
/// an `EXT4_INLINE_DATA_FL` file's body.
const INLINE_DATA_XATTR: &str = "system.data";

/// Bytes of an inline-data file that live in `i_block` before the
/// `system.data` xattr value takes over.
const INLINE_DATA_IBLOCK_BYTES: usize = 60;

/// Inode flag `EXT4_EA_INODE_FL`: the inode's data is the value of an
/// extended attribute (`e_value_inum` names it).
const EXT4_EA_INODE_FL: u32 = 0x0020_0000;

/// The largest value an EA inode can hold, the kernel's
/// `EXT4_XATTR_SIZE_MAX`.
const EA_INODE_VALUE_MAX: u32 = 1 << 24;

/// Hard cap on ext4 extent-tree depth. Real ext4 trees never exceed depth 5
/// (the inline root plus on-disk index levels); a larger declared `eh_depth`
/// is a forged image and would drive recursive descent/append to overflow
/// the stack. Used to bound recursion on malformed images.
const EXT4_MAX_EXTENT_DEPTH: u16 = 5;

/// Which member of the ext family to produce. Controls which feature flags
/// are set and whether a journal is allocated. ext4-specific format work
/// (extent tree, 64-bit, flex_bg, ...) lands incrementally — v1 accepts
/// `Ext4` but currently emits the same on-disk layout as ext3, which
/// modern kernels mount as ext4 once the feature flags are set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FsKind {
    #[default]
    Ext2,
    Ext3,
    Ext4,
}

impl FsKind {
    /// Whether this kind uses a journal.
    pub fn has_journal(self) -> bool {
        matches!(self, FsKind::Ext3 | FsKind::Ext4)
    }
}

/// Options accepted by [`Ext::format_with`].
///
/// Defaults mirror `genext2fs -d <dir> -f -q -B 1024`: 1 KiB blocks, no
/// features, all-zero UUID + label, mtime 0, 5% reserved blocks, lost+found
/// pre-allocated.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FormatOpts {
    pub kind: FsKind,
    pub block_size: u32,
    pub blocks_count: u32,
    pub inodes_count: u32,
    pub uuid: [u8; 16],
    pub volume_label: [u8; 16],
    pub mtime: u32,
    pub reserved_blocks_percent: u8,
    pub create_lost_found: bool,
    /// Journal size in FS blocks. Only used when `kind.has_journal()`.
    /// 0 → pick a sensible default (256 blocks).
    pub journal_blocks: u32,
    /// When set, regular files are written sparsely: any block that is
    /// entirely zero is left unallocated (a hole) instead of consuming a
    /// data block. The file still reads back identically. Off by default
    /// so plain ext2 output stays byte-for-byte comparable with genext2fs.
    pub sparse: bool,
    /// When true, only groups 0 and 1 plus groups whose number is a power
    /// of 3, 5, or 7 hold a superblock + GDT backup; the rest skip them.
    /// Advertised on disk by `RO_COMPAT_SPARSE_SUPER`. Off by default so
    /// raw-ext2 output stays binary-exact with genext2fs (which doesn't
    /// emit sparse_super); on by default for ext3/ext4 (which match mke2fs).
    pub sparse_super: bool,
    /// Base-2 logarithm of the flex-unit size when `INCOMPAT_FLEX_BG` is
    /// enabled (0 disables the feature).
    ///
    /// With flex_bg the block bitmap, inode bitmap, and inode table of
    /// every group in a flex unit are packed contiguously into the first
    /// group of that unit; the remaining groups in the unit hold only
    /// data (and optional SB+GDT backups). Improves large-FS performance
    /// at the cost of clustered metadata.
    ///
    /// Valid range: 0..=5 (1 to 32 groups per unit). Defaults to 0
    /// (disabled) so that ext2/3/4 output stays bit-for-bit compatible
    /// with the pre-flex_bg writer; opt in by setting this to 4 (mke2fs's
    /// default for small/medium FSes, 16 groups per unit).
    pub log_groups_per_flex: u8,
    /// When true, emit 64-byte group descriptors and advertise
    /// `INCOMPAT_64BIT` in the superblock (never `INCOMPAT_META_BG` —
    /// the group descriptor table stays contiguous). Required
    /// for filesystems whose block count exceeds 2³² (≈ 16 TiB with 4 KiB
    /// blocks). The reader transparently handles either descriptor size.
    /// Off by default — the v1 writer never emits block numbers above 2³²,
    /// so the upper halves remain zero.
    pub use_64bit: bool,
    /// When true, emit the `sparse_super2` compat feature: SB+GDT backups
    /// live in exactly the two block groups listed (rather than groups 0,
    /// 1, and powers-of-3/5/7 under classic `sparse_super`). The two
    /// groups are recorded in `s_backup_bgs[2]`; the writer picks
    /// `[1, last_group]` automatically. Off by default.
    pub sparse_super2: bool,
    /// When true, advertise `INCOMPAT_INLINE_DATA` and store small
    /// regular files (≤ 60 bytes) directly in the inode's `i_block`
    /// array instead of allocating a data block. Saves one block per
    /// small file. Off by default — flipping it changes the on-disk
    /// shape of the FS so kernel/e2fsck installations older than ~3.8
    /// would refuse to mount the result.
    pub inline_data: bool,
    /// When true, advertise `INCOMPAT_CSUM_SEED` (`metadata_csum_seed`)
    /// and store the CRC32C seed in the superblock's `s_checksum_seed`
    /// field instead of deriving it from the UUID on every use. The
    /// seed is initialised to the UUID-derived value (exactly what
    /// mke2fs does), so the only on-disk difference is the flag and the
    /// field — but it lets `tune2fs -U` change the UUID later without
    /// rewriting every checksum on the filesystem. Requires ext4
    /// (`metadata_csum`); rejected for ext2/ext3. Off by default so
    /// existing output stays byte-identical.
    pub metadata_csum_seed: bool,
    /// When true, the caller guarantees the device's first
    /// `blocks_count * block_size` bytes already read back as zero
    /// (e.g. a freshly-`set_len`'d sparse file, a fresh `Qcow2Backend`,
    /// or a freshly-allocated `MemoryBackend`). The formatter skips its
    /// upfront full-device `zero_range`, which on an 8 GiB raw image is
    /// 8 GiB of writes, and on a sparse qcow2 is a no-op walk over
    /// every cluster but still pure overhead.
    ///
    /// Off by default so the formatter remains correct on a device with
    /// arbitrary prior contents — leaving stale data behind in the
    /// inode-table tail of empty groups, or in the journal data area
    /// past block 0, would produce a filesystem that e2fsck and the
    /// kernel reject. Flip it on only when you know the destination is
    /// zero.
    pub prezeroed: bool,
    /// On-disk inode size (`s_inode_size`): a power of two in
    /// `128..=block_size`. 128 (the default) is the classic ext2 layout
    /// and keeps the output byte-identical with genext2fs; 256 is what
    /// mke2fs uses for ext4 and gives every inode a 32-byte extended
    /// area (`i_extra_isize`, nanosecond timestamps, `i_checksum_hi`)
    /// plus room for in-inode xattrs — which `inline_data` needs for
    /// its `system.data` marker.
    pub inode_size: u16,
    /// When true, produce a volume that grows on demand: it starts as one
    /// partial block group just big enough for the superblock, the
    /// group's bitmaps and inode table, the root directory and
    /// `lost+found`, and extends itself (and the device, through
    /// [`BlockDevice::grow_to`]) whenever an allocation runs out of
    /// room. `blocks_count`, `inodes_count`, `sparse_super2` and the
    /// journal settings are ignored; `log_groups_per_flex` must be 0.
    ///
    /// The result is a standard ext2/ext4 the kernel and e2fsck accept:
    /// `meta_bg` from the first descriptor block on, classic
    /// `sparse_super` backups and no `resize_inode`, which is what lets
    /// a group be appended without moving anything. An autogrow volume
    /// carries no internal journal: ext4 is written without one, and
    /// ext3 is refused unless `external_journal` is set too, in which
    /// case write sessions journal into a sibling file (see
    /// [`extjournal`]) and a grow commits in the same transaction as
    /// the allocation that caused it. Off by default.
    ///
    /// With `qcow2`, a writable external snapshot made with
    /// `Qcow2Backend::create_snapshot` inherits this layout. Open the
    /// child with [`Ext::open`] and it will grow independently. End any
    /// [`extjournal`] session and sync before taking a snapshot.
    pub autogrow: bool,
    /// Blocks per group of an `autogrow` volume: a multiple of 8 in
    /// `256..=8 * block_size`; 0 (the default) means `8 * block_size`,
    /// what mke2fs uses. Ignored otherwise.
    pub blocks_per_group: u32,
    /// Inodes per group of an `autogrow` volume, rounded up to whole
    /// inode-table blocks; 0 (the default) gives one inode per 16 KiB of
    /// group, mke2fs's default ratio. Ignored otherwise.
    pub inodes_per_group: u32,
    /// External-journal mode (ext3 / ext4): allocate no journal inode.
    /// Write sessions journal into a sparse file next to the image
    /// instead (see [`extjournal`]), which is detached and deleted when
    /// the session settles, so the formatted image — like every cleanly
    /// closed one — is a journal-less, self-contained filesystem. Off by
    /// default.
    pub external_journal: bool,
}

impl Default for FormatOpts {
    fn default() -> Self {
        Self {
            kind: FsKind::Ext2,
            block_size: 1024,
            blocks_count: 1024,
            inodes_count: 16,
            uuid: [0; 16],
            volume_label: [0; 16],
            mtime: 0,
            reserved_blocks_percent: 5,
            create_lost_found: true,
            journal_blocks: 0,
            sparse: false,
            sparse_super: false,
            log_groups_per_flex: 0,
            use_64bit: false,
            sparse_super2: false,
            inline_data: false,
            metadata_csum_seed: false,
            prezeroed: false,
            inode_size: constants::INODE_SIZE_DYNAMIC,
            autogrow: false,
            blocks_per_group: 0,
            inodes_per_group: 0,
            external_journal: false,
        }
    }
}

impl FormatOpts {
    /// Recommended `log_groups_per_flex` for a filesystem with the given
    /// number of block groups. Mirrors mke2fs's heuristic: leave flex_bg
    /// off for very small FSes (it buys nothing) and use a 16-group flex
    /// unit (log 4) otherwise. The integrator is free to override.
    pub const fn default_log_groups_per_flex(num_groups: u32) -> u8 {
        if num_groups < 16 { 0 } else { 4 }
    }

    /// Pull ext-specific keys out of an [`OptionMap`] and apply them on
    /// top of `self`. Recognised keys mirror the field names of this
    /// struct verbatim (so `-O block_size=4096` does what you expect):
    ///
    /// - `block_size` (u32)
    /// - `blocks_count` (u32)
    /// - `inodes_count` (u32)
    /// - `reserved_blocks_percent` (u8)
    /// - `mtime` (u32, Unix epoch seconds)
    /// - `journal_blocks` (u32)
    /// - `sparse` (bool)
    /// - `sparse_super` (bool)
    /// - `sparse_super2` (bool)
    /// - `use_64bit` (bool)
    /// - `log_groups_per_flex` (u8, 0..=5)
    /// - `inline_data` (bool)
    /// - `metadata_csum_seed` (bool, ext4 only)
    /// - `inode_size` (u16, power of two in 128..=block_size)
    /// - `volume_label` (string, ≤ 16 bytes; longer is rejected)
    /// - `create_lost_found` (bool)
    /// - `autogrow` (bool)
    /// - `blocks_per_group` (u32, autogrow only)
    /// - `inodes_per_group` (u32, autogrow only)
    /// - `external_journal` (bool, ext3 / ext4: no journal inode; write
    ///   sessions journal into a sibling file, see [`extjournal`])
    ///
    /// Leaves `kind` and `uuid` alone — those are set by the caller
    /// (the CLI's `--type` flag drives `kind`; the spec doesn't
    /// surface a UUID knob yet).
    ///
    /// [`OptionMap`]: crate::format_opts::OptionMap
    pub fn apply_options(&mut self, map: &mut crate::format_opts::OptionMap) -> crate::Result<()> {
        if let Some(v) = map.take_u32("block_size")? {
            self.block_size = v;
        }
        if let Some(v) = map.take_u32("blocks_count")? {
            self.blocks_count = v;
        }
        if let Some(v) = map.take_u32("inodes_count")? {
            self.inodes_count = v;
        }
        if let Some(v) = map.take_u8("reserved_blocks_percent")? {
            self.reserved_blocks_percent = v;
        }
        if let Some(v) = map.take_u32("mtime")? {
            self.mtime = v;
        }
        if let Some(v) = map.take_u32("journal_blocks")? {
            self.journal_blocks = v;
        }
        if let Some(v) = map.take_bool("sparse")? {
            self.sparse = v;
        }
        if let Some(v) = map.take_bool("sparse_super")? {
            self.sparse_super = v;
        }
        if let Some(v) = map.take_bool("sparse_super2")? {
            self.sparse_super2 = v;
        }
        if let Some(v) = map.take_bool("use_64bit")? {
            self.use_64bit = v;
        }
        if let Some(v) = map.take_u8("log_groups_per_flex")? {
            self.log_groups_per_flex = v;
        }
        if let Some(v) = map.take_bool("inline_data")? {
            self.inline_data = v;
        }
        if let Some(v) = map.take_bool("metadata_csum_seed")? {
            self.metadata_csum_seed = v;
        }
        if let Some(v) = map.take_u32("inode_size")? {
            self.inode_size = u16::try_from(v).map_err(|_| {
                crate::Error::InvalidArgument(format!("ext: inode_size {v} out of range"))
            })?;
        }
        if let Some(v) = map.take_bool("create_lost_found")? {
            self.create_lost_found = v;
        }
        if let Some(v) = map.take_bool("autogrow")? {
            self.autogrow = v;
        }
        if let Some(v) = map.take_u32("blocks_per_group")? {
            self.blocks_per_group = v;
        }
        if let Some(v) = map.take_u32("inodes_per_group")? {
            self.inodes_per_group = v;
        }
        if let Some(v) = map.take_bool("external_journal")? {
            self.external_journal = v;
        }
        if let Some(label) = map.take_label::<16>("volume_label", 0)? {
            self.volume_label = label;
        }
        Ok(())
    }

    /// Validate this opts' flex_bg setting before format. Returns Ok if
    /// flex_bg is disabled or in-range; an error if `log_groups_per_flex`
    /// exceeds the 5 (32-groups) cap defined by the on-disk format.
    fn check_flex_bg(&self) -> crate::Result<()> {
        if self.log_groups_per_flex > 5 {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: log_groups_per_flex {} > 5 (max 32 groups per flex unit)",
                self.log_groups_per_flex
            )));
        }
        Ok(())
    }
}

/// In-memory state of a block group during writing.
#[derive(Debug, Clone)]
struct GroupState {
    block_bitmap: Vec<u8>,
    inode_bitmap: Vec<u8>,
    desc: GroupDesc,
    /// First bit index *possibly* free in this group's block bitmap.
    /// Advanced by [`Ext::alloc_data_block`] so it doesn't rescan the
    /// known-allocated prefix on every call — the original linear scan
    /// from bit 0 was the dominant cost (35 % of total instructions) for
    /// bulk-insert workloads, since allocations are append-only and each
    /// call walked the full set prefix before finding the next free bit.
    next_free_block_bit: u32,
    /// Set at open for groups whose descriptor lacks `BG_INODE_ZEROED`
    /// on a checksummed filesystem: the inode table past this block
    /// index (derived from the on-disk `bg_itable_unused`) has never
    /// been zeroed and holds whatever the disk held. The first flush
    /// that stages an inode into the group writes that tail as zeros
    /// (what the kernel's lazy-init thread would do) and sets the flag.
    zero_itable_from: Option<u32>,
    /// The bitmaps or descriptor changed since the last flush (or were
    /// never flushed by this handle). Only dirty groups' bitmaps — and
    /// only the GDT blocks holding a dirty group's descriptor — are
    /// written (and journaled) by the next flush; rewriting every
    /// group's metadata on every flush cost two blocks per group, which
    /// on a large image dwarfs the actual change. Set by every bitmap /
    /// descriptor mutation, cleared once a flush has landed.
    dirty: bool,
    /// `block_bitmap` as the last commit left it, copied when the open
    /// transaction first changes this group's bitmap (see
    /// [`Ext::keep_committed_bitmap`]). The blocks set in it are not
    /// handed out for file data until a flush lands, even once freed:
    /// file data is written when its blocks are allocated, ahead of the
    /// commit, so reusing a block the committed metadata still points at
    /// would overwrite a live file if that commit never happens. A block
    /// the open transaction allocated itself is not set in it, and is
    /// reusable as soon as it is freed. An operation that needs the
    /// blocks held back here commits before it starts (see
    /// [`Ext::commit_before_allocating`]).
    held: Option<Vec<u8>>,
}

/// An open / under-construction ext filesystem.
///
/// During the build phase the on-disk state may be inconsistent: bitmaps
/// and inode-table entries are only written when [`Ext::flush`] runs
/// (called automatically at the end of [`Ext::format_with`] for the empty
/// FS case, and explicitly after a batch of `add_*` calls).
#[derive(Debug)]
pub struct Ext {
    pub sb: Superblock,
    pub layout: Layout,
    /// Which ext flavour to write — controls extent-vs-indirect block
    /// pointers, FILETYPE in dirents, etc.
    pub kind: FsKind,
    /// When set, all-zero blocks in regular files are written as holes.
    pub sparse: bool,
    groups: Vec<GroupState>,
    /// Next free inode number to hand out (starts at first_ino).
    next_inode: u32,
    /// Inodes allocated so far during this build session. Written to the
    /// on-disk inode table during [`flush_metadata`].
    pub(crate) inodes: Vec<(u32, Inode)>,
    /// Data blocks staged for write (typically directory data blocks and
    /// indirect-block tables, which we assemble in memory). Regular file
    /// data is NOT staged here — it streams straight to the device.
    pub(crate) data_blocks: Vec<(u32, Vec<u8>)>,
    /// Directory data blocks staged in `data_blocks`, tagged with their
    /// owning directory inode. Used at flush time to stamp the per-block
    /// CRC32C checksum tail when `metadata_csum` is active.
    dir_blocks: Vec<(u32, u32)>,
    /// Extent-tree leaf blocks staged in `data_blocks`, tagged with their
    /// owning inode. Used at flush time to stamp the 4-byte
    /// `ext4_extent_tail` CRC32C when `metadata_csum` is active. Keyed by
    /// block so registering a leaf (once per extent append) is O(1)
    /// instead of a scan of every leaf staged since the last flush.
    extent_leaf_blocks: std::collections::HashMap<u32, u32>,
    /// HTree dx_root blocks staged in `data_blocks`. Tuple is
    /// (block, owning_inode, dx_entry_count). The CRC at flush time
    /// covers only the in-use prefix (count_offset + count * 8 bytes)
    /// plus a 4-byte dt_reserved + a 4-byte dt_checksum placeholder —
    /// distinct from both the dir-block tail csum and the extent_tail
    /// csum.
    dx_root_blocks: Vec<(u32, u32, u16)>,
    /// HTree dx_node intermediate blocks staged in `data_blocks`,
    /// used only when a directory's index has `indirect_levels = 1`.
    /// Same csum scheme as dx_root but with the smaller 12-byte
    /// fake-dirent prefix (no `.` / `..` / dx_root_info overhead).
    dx_node_blocks: Vec<(u32, u32, u16)>,
    /// `inode number -> index in `inodes`` so per-file lookups are O(1)
    /// instead of a linear scan of every staged inode (which made a
    /// many-files build O(n²)). Maintained at every `inodes` mutation;
    /// `inodes` is never cleared at flush, so neither is this.
    inode_idx: std::collections::HashMap<u32, usize>,
    /// Staged inodes changed since the last flush. `inodes` keeps every
    /// inode staged for the whole session (open handles rely on it), so
    /// writing all of them back on each flush made a session with many
    /// flushes rewrite every inode-table block it had ever touched, every
    /// time. Everything that can change a staged inode goes through
    /// [`Self::push_inode`] or [`Self::staged_inode_mut`], which record it
    /// here; a flush writes only these and then clears the set.
    dirty_inodes: std::collections::HashSet<u32>,
    /// Bytes `128..inode_size` of the on-disk slot for inodes this
    /// session *created* (or freed): `i_extra_isize` plus the extended
    /// fields and the in-inode xattr area. Inodes staged from disk have
    /// no entry, so the flush-time read-modify-write leaves their tail
    /// (nanosecond timestamps, project id, in-inode xattrs written by
    /// mke2fs / the kernel) untouched. Empty when `inode_size == 128`.
    inode_tails: std::collections::HashMap<u32, Vec<u8>>,
    /// `block number -> index in `data_blocks``, same rationale. Cleared
    /// with `data_blocks` at each flush.
    data_block_idx: std::collections::HashMap<u32, usize>,
    /// Per-directory record of blocks already found full, see
    /// [`DirFillHint`]. Lets [`Self::add_entry_to_dir_block_for`] skip
    /// re-walking every earlier block each time a directory grows (which
    /// made building a large directory O(blocks²)). Dropped for a
    /// directory by every path that frees space in, rewrites, or releases
    /// its existing blocks; see [`Self::forget_dir_fill`].
    dir_fill_hints: std::collections::HashMap<u32, DirFillHint>,
    /// Complete name index for the current destination directory. A bulk
    /// import checks each new name without rescanning earlier siblings.
    insert_index: Option<dirscan::InsertIndex>,
    /// Everything besides a group's own state that its encoded descriptor
    /// depends on (checksum seed, UUID, checksum flavour), as of the last
    /// flush. If any of it changed since — `sb` is a public field — every
    /// group is treated as dirty, since even clean descriptors would now
    /// encode differently.
    gdt_ctx: Option<GdtCtx>,
    /// Every group below this index has no free block at or past its
    /// allocation cursor, so [`Self::alloc_data_block`] starts here
    /// instead of re-checking each exhausted group on every call (O(groups)
    /// per block on a large image). Lowered by [`Self::free_block`].
    alloc_group_hint: usize,
    /// Set of block numbers present in `dir_blocks`, for O(1) membership
    /// checks. Cleared with `dir_blocks` at each flush.
    dir_block_set: std::collections::HashSet<u32>,
    /// True until the first flush after a `format_with` lands. The
    /// initial flush is a "blast everything fresh" write that doesn't
    /// ride a journal transaction (there's nothing yet to be consistent
    /// with — the journal is fresh and clean). Subsequent flushes on an
    /// image with a journal go through the JBD2 commit/checkpoint path.
    bootstrap: bool,
    /// Set when a journal replay on this handle wrote the log home and
    /// marked it clean, but the re-read of the group descriptors and
    /// bitmaps (and, for an external journal, the superblock) that has to
    /// follow failed (the error, as text). The in-memory copies then
    /// predate the replay and a later replay finds a clean log and
    /// re-reads nothing, so every later replay, journal attachment, change
    /// and flush on this handle is refused; a newly opened handle reads
    /// the replayed volume.
    stale_after_replay: Option<String>,
    /// Canonical absolute path (`/a/b`) → inode number of directories
    /// resolved or created through the path-addressed [`Filesystem`]
    /// methods. Populating an image entry by entry (repack, `add`)
    /// resolves every entry's parent path from the root; without this,
    /// each component cost a scan of its parent directory, so filling
    /// a wide directory (or one of many subdirectories of a wide one)
    /// was O(N²). Entries are only ever added while nothing can change
    /// what a path names: every unlink, inode free, `..` rewrite,
    /// truncate and journal replay clears the whole cache (see
    /// [`Ext::invalidate_path_cache`]). Bounded by
    /// [`PATH_CACHE_MAX`].
    ///
    /// [`Filesystem`]: crate::fs::Filesystem
    path_cache: std::collections::HashMap<String, u32>,
    /// The entry most recently created through a path-addressed
    /// [`crate::fs::Filesystem`] method: `(canonical path, inode)`. A
    /// writer typically follows a create with `set_xattrs` /
    /// `set_attrs` on the same path, which would otherwise re-scan the
    /// whole parent directory for the name it just appended. Cleared
    /// with [`Self::path_cache`].
    last_created: Option<(String, u32)>,
    /// Grow-on-demand state, `Some` when this volume extends itself (and
    /// its device) as allocations run out of room. See [`autogrow`].
    autogrow: Option<autogrow::AutoGrow>,
    /// External journal device every flush commits into, when attached
    /// (see [`extjournal`]).
    ext_journal: Option<extjournal::AttachedJournal>,
    /// Blocks freed since the last flush. Once that flush has put the
    /// freeing metadata on disk, the ones still free are discarded, so
    /// an image file gives their storage back to the host.
    freed_blocks: Vec<u32>,
}

/// At most how many blocks a new directory entry takes, where it does not
/// fit the directory as it is: a directory block, an HTree node, and the
/// nodes a deeper map of the directory needs. An over-estimate, used only
/// by [`Ext::commit_before_allocating`].
const NEW_ENTRY_BLOCKS: u64 = 8;

/// Most directory paths [`Ext::path_cache`] holds before it starts over.
const PATH_CACHE_MAX: usize = 1 << 16;

/// See [`Ext::gdt_ctx`]: checksum seed, UUID, metadata_csum, gdt_csum,
/// descriptor size.
type GdtCtx = (u32, [u8; 16], bool, bool, usize);

/// What [`Ext::add_entry_to_dir_block_for`] learnt the last time every
/// block of a directory was full: logical blocks `0..blocks` each had at
/// most `max_space` bytes of room for a new record (the free tail after
/// their last entry). A record longer than that cannot go into any of
/// them, as long as none has gained space since — appends only shrink
/// the room, and everything else that touches the blocks drops the hint.
#[derive(Debug, Clone, Copy)]
struct DirFillHint {
    blocks: u32,
    max_space: usize,
}

/// Outcome of appending one extent into a subtree (see
/// [`Ext::append_into_node`]). Either the insert was absorbed locally, or
/// the subtree split and produced a new sibling node the parent must link.
enum NodeAppend {
    /// Insert absorbed; payload is the count of metadata blocks allocated.
    Done(u32),
    /// The visited node was full; `idx` points at a freshly-allocated
    /// sibling node (at the same depth) that the parent must add. `meta` is
    /// the total metadata blocks allocated handling this insert.
    NewSibling { idx: extent::ExtentIdx, meta: u32 },
}

impl Ext {
    /// Format the device, returning an `Ext` handle. At return the on-disk
    /// image is a valid ext2 containing just the root directory (and
    /// `/lost+found` if requested in `opts`).
    pub fn format_with(dev: &mut dyn BlockDevice, opts: &FormatOpts) -> Result<Self> {
        opts.check_flex_bg()?;
        if opts.autogrow {
            autogrow::check_opts(opts)?;
        }
        // Pre-compute the sparse-super mode and the `s_backup_bgs` pair so
        // both the layout planner and the on-disk superblock agree on
        // which groups carry SB+GDT backups.
        //
        // For `sparse_super2` we need to know the group count to pick the
        // two backup groups (`[1, last]` matches mke2fs's default). Probe
        // the layout once with All to get `num_groups`, then replan with
        // the real mode if sparse_super2 is on.
        let (sparse_mode, backup_bgs) = if opts.sparse_super2 && !opts.autogrow {
            // First pass: just need group count.
            let probe = layout::plan_layout_sized(
                opts.block_size,
                opts.blocks_count,
                opts.inodes_count,
                layout::SparseSuperMode::All,
                opts.log_groups_per_flex,
                opts.use_64bit,
                opts.inode_size,
            )?;
            let last = probe.num_groups().saturating_sub(1);
            // For a single-group FS use [0, 0] — group 0 always carries
            // the primary SB anyway.
            let bgs = if probe.num_groups() <= 1 {
                [0, 0]
            } else {
                [1, last]
            };
            (layout::SparseSuperMode::Two(bgs), bgs)
        } else if opts.sparse_super {
            (layout::SparseSuperMode::Classic, [0, 0])
        } else {
            (layout::SparseSuperMode::All, [0, 0])
        };
        let layout = if opts.autogrow {
            autogrow::initial_layout(opts)?
        } else {
            layout::plan_layout_sized(
                opts.block_size,
                opts.blocks_count,
                opts.inodes_count,
                sparse_mode,
                opts.log_groups_per_flex,
                opts.use_64bit,
                opts.inode_size,
            )?
        };
        // `inline_data` needs the `system.data` marker xattr *inside* the
        // inode: the kernel's inline-data probe (`ext4_find_inline_data_nolock`)
        // only looks at the in-inode xattr area, so with 128-byte inodes
        // (no extended area) an inline file is unreadable on Linux.
        if opts.inline_data && layout.inode_size < 2 * inode::INODE_BASE_SIZE as u16 {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: inline_data requires inode_size >= 256 (got {}) so the \
                 system.data marker xattr fits inside the inode",
                layout.inode_size
            )));
        }
        let total_bytes = layout.blocks_count as u64 * layout.block_size as u64;
        if opts.autogrow && dev.total_size() < total_bytes && dev.can_grow() {
            dev.grow_to(total_bytes)?;
        }
        if dev.total_size() < total_bytes {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: device has {} bytes, need {total_bytes}",
                dev.total_size()
            )));
        }

        // Zero the FS region so anything we don't explicitly write back
        // — the tail of every inode-table block in a group with no
        // staged inodes, journal data blocks past the JBD2 superblock,
        // bitmap-tracked-but-untouched regions — reads back as zero.
        // Backends may treat this as a sparse hole. Callers that just
        // created the device (`block::create_image`, `MemoryBackend`)
        // set `prezeroed` to skip the pass: those devices already read
        // as zero, and an 8 GiB `zero_range` on a freshly-`set_len`'d
        // raw file is 8 GiB of pointless writes.
        if !opts.prezeroed {
            dev.zero_range(0, total_bytes)?;
        }

        // Build superblock.
        let mut sb = Superblock::ext2_default();
        sb.blocks_count = layout.blocks_count;
        sb.inodes_count = layout.inodes_count;
        sb.first_data_block = layout.first_data_block;
        sb.log_block_size = layout.block_size.trailing_zeros() - 10;
        sb.log_frag_size = sb.log_block_size;
        sb.blocks_per_group = layout.blocks_per_group;
        sb.frags_per_group = layout.blocks_per_group;
        sb.inodes_per_group = layout.inodes_per_group;
        sb.mtime = opts.mtime;
        sb.wtime = opts.mtime;
        sb.uuid = opts.uuid;
        sb.volume_name = opts.volume_label;
        sb.r_blocks_count =
            (layout.blocks_count as u64 * opts.reserved_blocks_percent as u64 / 100) as u32;
        sb.lastcheck = opts.mtime;
        sb.inode_size = layout.inode_size;
        if layout.inode_size > inode::INODE_BASE_SIZE as u16 {
            // Every inode we write carries the 32-byte extended area
            // (`i_extra_isize = 32`, what mke2fs uses for 256-byte
            // inodes); advertise it so the kernel and e2fsck expect it.
            sb.feature_ro_compat |= constants::feature::RO_COMPAT_EXTRA_ISIZE;
            sb.min_extra_isize = inode::EXTRA_ISIZE_DEFAULT;
            sb.want_extra_isize = inode::EXTRA_ISIZE_DEFAULT;
        }

        // Initialise per-group bitmaps with metadata blocks already marked
        // as used, plus padding-bit-as-used tails for short groups and small
        // inode counts.
        let bs = layout.block_size;
        let mut groups = Vec::with_capacity(layout.groups.len());
        for g in &layout.groups {
            let mut block_bitmap = vec![0u8; bs as usize];
            let mut inode_bitmap = vec![0u8; bs as usize];

            // Mark metadata blocks of this group as used.
            for blk in g.start_block..g.data_start {
                set_bit(&mut block_bitmap, blk - g.start_block);
            }
            // For 1 KiB blocks where first_data_block == 1, block 0 (boot
            // block) is outside the bitmap entirely. Higher block sizes
            // overlap the boot region with block 0 itself, which IS the
            // first block of group 0, so it must be marked used: that's
            // already covered above because block 0 lies in [start, data_start).
            let group_blocks = g.end_block - g.start_block + 1;
            // Bits past the group's last valid block are marked used so the
            // allocator never picks them.
            for bit in group_blocks..(bs * 8) {
                set_bit(&mut block_bitmap, bit);
            }
            // Same on the inode bitmap.
            for bit in layout.inodes_per_group..(bs * 8) {
                set_bit(&mut inode_bitmap, bit);
            }

            let desc = GroupDesc {
                block_bitmap: g.block_bitmap,
                inode_bitmap: g.inode_bitmap,
                inode_table: g.inode_table,
                free_blocks_count: 0,
                free_inodes_count: 0,
                used_dirs_count: 0,
                flags: 0,
                itable_unused: 0,
            };
            groups.push(GroupState {
                block_bitmap,
                inode_bitmap,
                desc,
                next_free_block_bit: 0,
                zero_itable_from: None,
                dirty: true,
                held: None,
            });
        }

        let mut ext = Self {
            sb,
            layout,
            kind: opts.kind,
            sparse: opts.sparse,
            groups,
            next_inode: 0,
            inodes: Vec::new(),
            data_blocks: Vec::new(),
            dir_blocks: Vec::new(),
            extent_leaf_blocks: std::collections::HashMap::new(),
            dx_root_blocks: Vec::new(),
            dx_node_blocks: Vec::new(),
            inode_idx: std::collections::HashMap::new(),
            dirty_inodes: std::collections::HashSet::new(),
            inode_tails: std::collections::HashMap::new(),
            data_block_idx: std::collections::HashMap::new(),
            dir_fill_hints: std::collections::HashMap::new(),
            insert_index: None,
            gdt_ctx: None,
            alloc_group_hint: 0,
            dir_block_set: std::collections::HashSet::new(),
            // During format the journal SB is staged in `data_blocks`
            // and the file system as a whole is being assembled fresh;
            // the initial flush is a "blast everything" write rather
            // than a JBD2-protected transaction. After the first flush
            // lands this is set to false so subsequent incremental
            // edits ride the journal commit/checkpoint path.
            bootstrap: true,
            stale_after_replay: None,
            path_cache: std::collections::HashMap::new(),
            last_created: None,
            autogrow: None,
            ext_journal: None,
            freed_blocks: Vec::new(),
        };

        // Set feature flags up front — before create_root / create_lost_found
        // run — so those build their directory blocks with the right layout
        // (FILETYPE dirents, metadata_csum tail). The journal feature is set
        // here too; allocate_journal itself runs further down.
        if matches!(opts.kind, FsKind::Ext4) {
            ext.sb.feature_incompat |= constants::feature::INCOMPAT_EXTENTS;
            // FILETYPE is required for metadata_csum's directory checksum
            // tail (the tail uses the dirent file_type byte as its marker),
            // and matches mke2fs ext4 anyway.
            ext.sb.feature_incompat |= constants::feature::INCOMPAT_FILETYPE;
            // Match mke2fs: a fresh ext4 carries CRC32C metadata checksums.
            ext.sb.feature_ro_compat |= constants::feature::RO_COMPAT_METADATA_CSUM;
            // Advertise DIR_INDEX (HTree) capability. Setting the bit
            // doesn't oblige every dir to be indexed — un-indexed dirs
            // are still valid; we set EXT4_INDEX_FL per-inode on the
            // ones we actually emit as HTree.
            ext.sb.feature_compat |= constants::feature::COMPAT_DIR_INDEX;
            // An HTree's `dx_root_info.hash_version` of 1 means
            // "half-MD4", not "half-MD4 unsigned": `dx_probe` resolves
            // the signedness from the *superblock*
            // (`hash_version += EXT4_SB(sb)->s_hash_unsigned`, which is
            // 3 only when `EXT2_FLAGS_UNSIGNED_HASH` is set). We emit
            // the unsigned hash, so we have to say so — otherwise an
            // x86 kernel (signed `char`) stamps `EXT2_FLAGS_SIGNED_HASH`
            // on first mount and then cannot find any indexed name
            // containing a byte ≥ 0x80.
            ext.sb.flags |= superblock::FLAGS_UNSIGNED_HASH;
            // mke2fs records the default hash for directories the
            // kernel indexes later; 0 would mean the legacy hash.
            ext.sb.def_hash_version = htree::DX_HASH_HALF_MD4;
        }
        if opts.sparse_super || opts.autogrow {
            ext.sb.feature_ro_compat |= constants::feature::RO_COMPAT_SPARSE_SUPER;
        }
        if opts.kind.has_journal() && !opts.autogrow && !opts.external_journal {
            ext.sb.feature_compat |= constants::feature::COMPAT_HAS_JOURNAL;
        }
        if opts.autogrow {
            // Every descriptor block in its meta group (`s_first_meta_bg`
            // stays 0): the layout the planner produced and the one
            // that lets groups be appended in place. See `autogrow`.
            ext.sb.feature_incompat |= constants::feature::INCOMPAT_META_BG;
            ext.autogrow = Some(
                autogrow::AutoGrow::new(dev, &ext.sb)
                    .with_reserved(opts.reserved_blocks_percent as u64, 100),
            );
        }
        // flex_bg: when log_groups_per_flex != 0 the layout planner has
        // already packed metadata into the first group of each flex unit;
        // we just record the feature flag + the log value in the
        // superblock so the kernel and e2fsck know to expect the packed
        // layout.
        if opts.log_groups_per_flex > 0 {
            ext.sb.feature_incompat |= constants::feature::INCOMPAT_FLEX_BG;
            ext.sb.log_groups_per_flex = opts.log_groups_per_flex;
        }
        // 64-bit FS: 64-byte group descriptors carry the upper half of the
        // bitmap/itable block numbers, and `s_desc_size = 64` tells the
        // reader to expect the wider descriptor.
        //
        // `INCOMPAT_META_BG` is *not* implied by 64bit and must not be
        // set here: it changes where the group descriptors live, moving
        // them out of the contiguous table after the superblock and into
        // per-meta-group copies (`ext4_group_first_block_no` /
        // `ext4_bg_has_super` in fs/ext4). mke2fs only turns it on when
        // asked (or when a resize outgrows the reserved GDT). We lay the
        // GDT out contiguously, so advertising meta_bg made the kernel
        // and e2fsck look for descriptors that were never written there.
        if opts.use_64bit {
            ext.sb.feature_incompat |= constants::feature::INCOMPAT_64BIT;
            ext.sb.desc_size = constants::GROUP_DESC_SIZE_64 as u16;
        }
        // sparse_super2: backups only in the two listed groups. Mutually
        // exclusive with `sparse_super` in semantics (the layout planner
        // gives `Two` precedence), but the kernel docs put each flag in
        // its own feature word so both bits *could* be set. We only flip
        // the sparse_super2 bit; the on-disk `s_backup_bgs` array carries
        // the actual group numbers.
        if opts.sparse_super2 && !opts.autogrow {
            ext.sb.feature_compat |= constants::feature::COMPAT_SPARSE_SUPER2;
            ext.sb.backup_bgs = backup_bgs;
        }
        if opts.inline_data {
            ext.sb.feature_incompat |= constants::feature::INCOMPAT_INLINE_DATA;
        }
        // metadata_csum_seed: pin the seed in the superblock. e2fsck
        // treats the flag without metadata_csum as an error, so only
        // allow it where we set metadata_csum (ext4). The initial value
        // is the UUID-derived seed, matching mke2fs — the flag only
        // changes *where* the seed comes from, not its value.
        if opts.metadata_csum_seed {
            if !ext.has_metadata_csum() {
                return Err(crate::Error::InvalidArgument(
                    "ext: metadata_csum_seed requires metadata_csum (ext4)".into(),
                ));
            }
            ext.sb.feature_incompat |= constants::feature::INCOMPAT_CSUM_SEED;
            ext.sb.checksum_seed = csum::fs_seed(&ext.sb.uuid, None);
        }
        // Every inode table was zeroed by the `zero_range` above (or is
        // guaranteed zero by `prezeroed`): say so, as `mke2fs -E
        // lazy_itable_init=0` does, so the kernel's lazy-init thread has
        // nothing to do. Only meaningful with group-descriptor checksums.
        if ext.has_group_desc_csum() {
            for g in &mut ext.groups {
                g.desc.flags |= group::BG_INODE_ZEROED;
            }
        }

        // Reserve inodes 1..first_ino-1 (1..=10 for dynamic rev).
        let first_ino = ext.sb.first_ino;
        set_first_n(&mut ext.groups[0].inode_bitmap, first_ino - 1);
        ext.next_inode = first_ino;

        // Create the root directory at inode 2.
        ext.create_root(opts.mtime)?;

        // Optional /lost+found.
        if opts.create_lost_found {
            ext.create_lost_found(dev, opts.mtime)?;
        }

        // Optional journal (ext3 / ext4). JBD2 requires a minimum of 1024
        // blocks; smaller journals are rejected by the kernel + e2fsck.
        if opts.kind.has_journal() && !opts.autogrow && !opts.external_journal {
            let blocks = if opts.journal_blocks == 0 {
                1024
            } else {
                opts.journal_blocks
            };
            ext.allocate_journal(blocks, opts.mtime)?;
            ext.sb.journal_inum = constants::INO_JOURNAL;
        }

        ext.recompute_free_counts();
        ext.flush_metadata(dev)?;
        Ok(ext)
    }

    /// Whether the `metadata_csum` feature is active on this filesystem.
    pub(crate) fn has_metadata_csum(&self) -> bool {
        self.sb.feature_ro_compat & constants::feature::RO_COMPAT_METADATA_CSUM != 0
    }

    /// Whether the `uninit_bg` feature (`RO_COMPAT_GDT_CSUM`) is set:
    /// CRC16 group-descriptor checksums. Superseded by `metadata_csum`
    /// when both are present.
    fn has_gdt_csum(&self) -> bool {
        self.sb.feature_ro_compat & constants::feature::RO_COMPAT_GDT_CSUM != 0
    }

    /// Whether group descriptors carry a checksum at all — and therefore
    /// whether `bg_flags` (`*_UNINIT`, `INODE_ZEROED`) and
    /// `bg_itable_unused` are meaningful. The kernel's
    /// `ext4_has_group_desc_csum`: `uninit_bg || metadata_csum`.
    fn has_group_desc_csum(&self) -> bool {
        self.has_gdt_csum() || self.has_metadata_csum()
    }

    /// Whether the `inline_data` feature is active. When true, small
    /// regular files (≤ 60 bytes) get stored in `i_block` directly
    /// instead of allocating a data block; readers honour the
    /// `EXT4_INLINE_DATA_FL` flag on the inode to decode them.
    /// Whether this filesystem's HTree hashes widen name bytes as
    /// `unsigned char`.
    ///
    /// `s_flags` carries the answer (`EXT2_FLAGS_UNSIGNED_HASH` /
    /// `EXT2_FLAGS_SIGNED_HASH`). When neither bit is set the kernel
    /// decides from its own build (`__CHAR_UNSIGNED__`) and stamps the
    /// bit on the first read-write mount, so the image itself is
    /// ambiguous; we assume unsigned, which is both the modern default
    /// and what this writer has always emitted.
    pub(crate) fn htree_hash_unsigned(&self) -> bool {
        // Unsigned unless the image explicitly says signed.
        self.sb.flags & superblock::FLAGS_SIGNED_HASH == 0
            || self.sb.flags & superblock::FLAGS_UNSIGNED_HASH != 0
    }

    /// Major HTree hash of `name` under this filesystem's seed and
    /// signedness. Used when *building* an index, where the hash
    /// version is ours to choose (always half-MD4).
    pub(crate) fn dir_hash(&self, name: &[u8]) -> u32 {
        htree::half_md4_hash_with(name, &self.sb.hash_seed, self.htree_hash_unsigned()).0
    }

    /// Major HTree hash of `name` for an *existing* index whose
    /// `dx_root_info.hash_version` is `hash_version`.
    ///
    /// Mirrors `dx_probe`: a stored version of `DX_HASH_TEA` or below
    /// is offset by the superblock's signedness before being
    /// dispatched. Anything that doesn't resolve to half-MD4 (legacy
    /// `dx_hack_hash`, TEA, SipHash for casefolded dirs) would bucket
    /// names differently than we hash them, so routing into such a
    /// directory would file entries into leaves where no reader looks
    /// for them — refuse instead.
    pub(crate) fn dir_hash_for_index(&self, hash_version: u8, name: &[u8]) -> Result<u32> {
        let effective = if hash_version <= htree::DX_HASH_TEA && self.htree_hash_unsigned() {
            hash_version + 3
        } else {
            hash_version
        };
        let unsigned = match effective {
            htree::DX_HASH_HALF_MD4 => false,
            htree::DX_HASH_HALF_MD4_UNSIGNED => true,
            other => {
                return Err(crate::Error::Unsupported(format!(
                    "ext4: indexed directory uses hash version {other}                      (stored {hash_version}); only half-MD4 is supported"
                )));
            }
        };
        Ok(htree::half_md4_hash_with(name, &self.sb.hash_seed, unsigned).0)
    }

    pub(crate) fn has_inline_data(&self) -> bool {
        self.sb.feature_incompat & constants::feature::INCOMPAT_INLINE_DATA != 0
    }

    /// If the filesystem carries a JBD2 journal with committed-but-not-
    /// checkpointed transactions, replay them onto the device. Mirrors
    /// what the Linux kernel does on first mount of an unclean ext{3,4}
    /// filesystem: walk the journal log starting at `s_start`, apply
    /// each transaction's data blocks to their target FS locations,
    /// then mark the journal clean (`s_start = 0`).
    ///
    /// No-op when the journal is clean, absent, or the FS isn't a
    /// journalled flavour.
    ///
    /// Returns `true` if any work was replayed. After a successful
    /// replay the in-memory bitmaps and group descriptors are
    /// re-read from disk (replay rewrote them) and `INCOMPAT_RECOVER`
    /// is cleared from the in-memory superblock — recovery has been
    /// completed, even if we haven't yet flushed that back to the
    /// on-disk SB (callers writing back to the source should issue a
    /// fresh flush; read-only consumers won't notice the difference).
    /// `INCOMPAT_RECOVER` set over a clean internal log is cleared from
    /// the in-memory superblock the same way, and `false` is returned.
    ///
    /// An internal log left dirty on a volume whose superblock does not
    /// carry `INCOMPAT_RECOVER` is not replayed: it is marked clean
    /// without writing any of its blocks, as Linux does on mount, and
    /// `false` is returned.
    ///
    /// If that re-read fails, the log is already marked clean, so a later
    /// call would replay and re-read nothing: every later replay, write
    /// and flush on this handle then fails, and the volume has to be
    /// opened again.
    pub fn replay_pending_journal(&mut self, dev: &mut dyn BlockDevice) -> Result<bool> {
        self.check_not_stale_after_replay()?;
        if self.sb.feature_compat & constants::feature::COMPAT_HAS_JOURNAL == 0 {
            return Ok(false);
        }
        let replayed = if let Some(mut att) = self.ext_journal.take() {
            let r = jbd2::replay_journal_from(
                self,
                dev,
                &mut jbd2::JournalTarget::Device(att.dev().as_mut()),
            );
            self.ext_journal = Some(att);
            if r? {
                // External commits carry the superblock, so the replay
                // may have changed the geometry (a grow).
                self.reload_after_replay(dev, Self::reload_after_external_replay)?;
                self.sb.feature_incompat &= !constants::feature::INCOMPAT_RECOVER;
                return Ok(true);
            }
            false
        } else if self.external_journal_uuid().is_some() {
            // The log lives in a journal device that is not attached. With
            // `needs_recovery` the image is not consistent without it.
            if self.needs_recovery() {
                return Err(self.missing_external_journal_error("it is not attached"));
            }
            false
        } else {
            // A dirty log is replayed only when the superblock says
            // `needs_recovery`, as the kernel does (`ext4_load_journal`):
            // without the flag the filesystem's own blocks are the newer
            // state and the log is a leftover, so it is discarded, not
            // written over them. The flag is looked up on disk as well as
            // in this handle: a commit of this handle that failed inside
            // its checkpoint has set it only there.
            //
            // fstool up to 0.6.1 did not set the flag around its own
            // checkpoint, so a crash of one of those versions inside a
            // checkpoint left exactly this state (flag clear, one
            // committed transaction at `s_first`) with a log that should
            // be replayed. Nothing in the log or the superblock tells it
            // from a stale one, and the kernel discards it on mount either
            // way, so it is discarded here too.
            if !self.needs_recovery() && !self.on_disk_recover_flag(dev)? {
                jbd2::wipe_internal_log(self, dev)?;
                return Ok(false);
            }
            let replayed = jbd2::replay_journal(self, dev)?;
            // A crash after the internal commit's clean mark and before
            // its final superblock write leaves `needs_recovery` over a
            // clean log. There is nothing to replay (the kernel's recovery
            // returns early there too), so recovery is complete: drop the
            // flag, and the next superblock write clears it.
            if !replayed && self.needs_recovery() && jbd2::internal_log_is_clean(self, dev)? {
                self.sb.feature_incompat &= !constants::feature::INCOMPAT_RECOVER;
            }
            replayed
        };
        if replayed {
            self.reload_after_replay(dev, Self::reload_groups_from_disk)?;
            self.sb.feature_incompat &= !constants::feature::INCOMPAT_RECOVER;
        }
        Ok(replayed)
    }

    /// Run `reload`, the re-read that must follow a replay, and mark the
    /// handle stale if it fails (see [`Self::stale_after_replay`]). Every
    /// replay path re-reads through here.
    ///
    /// A re-read that fails part-way has replaced the layout (with more
    /// groups, after a grow) but not `groups`. The old superblock and
    /// layout are put back, so that group numbers computed from the layout
    /// stay valid indices into `groups`.
    fn reload_after_replay(
        &mut self,
        dev: &mut dyn BlockDevice,
        reload: fn(&mut Self, &mut dyn BlockDevice) -> Result<()>,
    ) -> Result<()> {
        let before = (self.sb.clone(), self.layout.clone());
        let reloaded = reload(self, dev);
        if let Err(e) = &reloaded {
            (self.sb, self.layout) = before;
            self.stale_after_replay = Some(e.to_string());
        }
        reloaded
    }

    /// Refuse to go on with a handle whose post-replay re-read failed.
    /// Everything that changes the volume, or stages a change, checks this
    /// first, either itself or through [`Self::alloc_inode`] or
    /// [`Self::ensure_inode_staged`].
    fn check_not_stale_after_replay(&self) -> Result<()> {
        match &self.stale_after_replay {
            None => Ok(()),
            Some(why) => Err(crate::Error::InvalidArgument(format!(
                "ext: this handle replayed the journal but could not re-read the \
                 volume's metadata afterwards ({why}); its view of the \
                 volume predates the replay, so it does not change it: open the volume again"
            ))),
        }
    }

    /// Public accessor for `Self::has_metadata_csum`, exposed for the
    /// repack layer (which needs to mirror destination metadata_csum
    /// state when pre-sizing directories).
    pub fn has_metadata_csum_pub(&self) -> bool {
        self.has_metadata_csum()
    }

    /// Refuse to modify a volume that carries a feature the writer does
    /// not maintain, naming the features.
    ///
    /// Reading such a volume is fine, and is left alone. Writing one is
    /// not: allocating blocks without `bigalloc`'s cluster bitmaps, or
    /// files without charging `quota`, or entries in a `casefold` or
    /// `encrypt` directory with the plain name hash, leaves a volume the
    /// kernel and e2fsck find inconsistent. An unknown ro_compat bit
    /// means read-only by definition, and an unknown incompat bit means
    /// the layout itself is not understood. Every mutating entry point of
    /// the [`crate::fs::Filesystem`] implementation checks this first.
    pub fn check_writable(&self) -> Result<()> {
        use constants::feature;
        self.check_not_stale_after_replay()?;
        let incompat = self.sb.feature_incompat & !feature::WRITABLE_INCOMPAT;
        let ro_compat = self.sb.feature_ro_compat & !feature::WRITABLE_RO_COMPAT;
        if incompat == 0 && ro_compat == 0 {
            return Ok(());
        }
        let names: Vec<String> = [(incompat, false), (ro_compat, true)]
            .into_iter()
            .flat_map(|(bits, ro)| {
                (0..32)
                    .map(|i| 1u32 << i)
                    .filter(move |b| bits & b != 0)
                    .map(move |b| match feature::name(b, ro) {
                        Some(n) => n.to_string(),
                        None if ro => format!("unknown ro_compat {b:#x}"),
                        None => format!("unknown incompat {b:#x}"),
                    })
            })
            .collect();
        Err(crate::Error::Unsupported(format!(
            "ext: not modifying a volume with {}: fstool can read it but does not \
             maintain {}",
            names.join(", "),
            if names.len() == 1 {
                "that feature"
            } else {
                "those features"
            }
        )))
    }

    /// Whether directory entries carry a `file_type` byte (`INCOMPAT_FILETYPE`).
    fn has_filetype(&self) -> bool {
        self.sb.feature_incompat & constants::feature::INCOMPAT_FILETYPE != 0
    }

    /// Whether the `metadata_csum_seed` feature is active: the checksum
    /// seed is the explicit `s_checksum_seed` field rather than a
    /// function of the UUID.
    pub(crate) fn has_csum_seed(&self) -> bool {
        self.sb.feature_incompat & constants::feature::INCOMPAT_CSUM_SEED != 0
    }

    /// The filesystem-wide checksum seed. With `metadata_csum_seed` this
    /// is the superblock's `s_checksum_seed` verbatim — which, after a
    /// `tune2fs -U`, no longer matches anything derivable from the UUID.
    /// Without the feature it is `crc32c(~0, uuid)`. Mirrors the kernel's
    /// `ext4_fill_super` seed selection.
    fn csum_seed(&self) -> u32 {
        let explicit = self.has_csum_seed().then_some(self.sb.checksum_seed);
        csum::fs_seed(&self.sb.uuid, explicit)
    }

    /// Wire `data_blocks` into an inode's block-pointer array. Picks the
    /// representation based on the filesystem kind: ext4 uses an extent
    /// tree (depth 0, up to 4 leaves, no extra metadata blocks); ext2/3 use
    /// the classic direct + single-indirect + double-indirect scheme.
    /// Returns the number of metadata (indirection) blocks allocated.
    fn fill_block_pointers(&mut self, ino: u32, inode: &mut Inode, data: &[u32]) -> Result<u32> {
        if matches!(self.kind, FsKind::Ext4) {
            return self.fill_block_pointers_extent(ino, inode, data);
        }
        self.fill_block_pointers_indirect(inode, data)
    }

    /// Ext4 path: pack `data` into an extent tree stored in `i_block`
    /// and set `EXT4_EXTENTS_FL`. A run list that fits the 4-extent
    /// inline budget stays depth-0 (no metadata blocks). Beyond that
    /// [`extent::pack_extent_tree`] builds a tree of whatever depth the
    /// run count needs — leaves, then nested index levels until the top
    /// fits the 4 inline `i_block` idx slots — so the one-shot build
    /// (used by `repack`) handles arbitrarily fragmented files. Returns
    /// the count of metadata (index + leaf) blocks allocated.
    ///
    /// `ino` is needed so every staged tree block can be tracked for
    /// `ext4_extent_tail` CRC stamping at flush when `metadata_csum`
    /// is on.
    fn fill_block_pointers_extent(
        &mut self,
        ino: u32,
        inode: &mut Inode,
        data: &[u32],
    ) -> Result<u32> {
        let runs = extent::coalesce(data);
        inode.flags |= constants::EXT4_EXTENTS_FL;

        if runs.len() <= extent::MAX_EXTENTS_IN_INODE {
            let packed = extent::pack_into_iblock(&runs)?;
            inode.block = extent::bytes_to_iblock(&packed);
            return Ok(0);
        }

        // Build an extent tree of whatever depth the run count needs
        // (depth ≥ 2 for heavily fragmented files / large directories).
        let bs = self.layout.block_size;
        let csum_tail = self.has_metadata_csum();
        // A failed pack returns no tree. Keep the block numbers until
        // success so even a failure in the final index node can unwind.
        let mut allocated = Vec::new();
        let packed = extent::pack_extent_tree(&runs, bs, csum_tail, &mut || {
            let blk = self.alloc_map_block()?;
            allocated.push(blk);
            Ok(blk)
        });
        let (i_block_bytes, tree_blocks) = match packed {
            Ok(tree) => tree,
            Err(err) => {
                for blk in allocated {
                    self.free_block(blk);
                }
                return Err(err);
            }
        };
        let meta = tree_blocks.len();
        for tb in tree_blocks {
            // Stage each tree block (leaf + internal index nodes); track
            // it so the metadata_csum tail is stamped with this inode's
            // seed at flush time.
            self.push_data_block(tb.phys, tb.image);
            self.track_extent_leaf_block(tb.phys, ino);
        }
        inode.block = extent::bytes_to_iblock(&i_block_bytes);
        Ok(meta as u32)
    }

    /// Ext2 / Ext3 path: direct + single + double + triple indirection.
    /// At 4 KiB blocks that's up to 12 + 1024 + 1024² + 1024³ ≈ 4 TiB —
    /// the actual ext2 single-file cap on most setups (the `LARGE_FILE`
    /// RO-compat feature must be set when any file uses i_size_high,
    /// which the caller does in [`Self::add_file_to_streaming`]).
    ///
    /// A `0` in `data` is a hole (sparse file): the corresponding block
    /// pointer stays 0, and any indirect block whose entire range is
    /// holes is not allocated at all.
    fn fill_block_pointers_indirect(&mut self, inode: &mut Inode, data: &[u32]) -> Result<u32> {
        let mut allocated = Vec::new();
        if let Err(err) = self.build_indirect_map(inode, data, &mut allocated) {
            for blk in allocated {
                self.release_map_meta_block(blk);
            }
            return Err(err);
        }
        Ok(allocated.len() as u32)
    }

    fn build_indirect_map(
        &mut self,
        inode: &mut Inode,
        data: &[u32],
        meta: &mut Vec<u32>,
    ) -> Result<()> {
        let bs = self.layout.block_size;
        let ptrs = (bs / 4) as usize;
        let n = data.len();
        let n_direct = constants::N_DIRECT.min(n);
        inode.block[..n_direct].copy_from_slice(&data[..n_direct]);
        let mut consumed = n_direct;

        if consumed < n {
            let ind = self.build_indirect_l1(data, &mut consumed, bs, ptrs, meta)?;
            inode.block[constants::IDX_INDIRECT] = ind;
        }

        if consumed < n {
            let dind = self.build_indirect_l2(data, &mut consumed, bs, ptrs, meta)?;
            inode.block[constants::IDX_DOUBLE_INDIRECT] = dind;
        }

        if consumed < n {
            let tind = self.build_indirect_l3(data, &mut consumed, bs, ptrs, meta)?;
            inode.block[constants::IDX_TRIPLE_INDIRECT] = tind;
        }

        if consumed < n {
            return Err(crate::Error::Unsupported(
                "ext: file exceeds direct+single+double+triple indirection capacity".into(),
            ));
        }

        Ok(())
    }

    /// Build a single-indirect (level-1) block: up to `ptrs` data-block
    /// pointers laid out in a freshly-allocated block. Returns the
    /// block number, or `0` when every pointer in the range is a hole
    /// (in which case nothing is allocated). Records allocated blocks
    /// in `meta` for rollback.
    fn build_indirect_l1(
        &mut self,
        data: &[u32],
        consumed: &mut usize,
        bs: u32,
        ptrs: usize,
        meta: &mut Vec<u32>,
    ) -> Result<u32> {
        let take = (data.len() - *consumed).min(ptrs);
        let range = &data[*consumed..*consumed + take];
        *consumed += take;
        if range.iter().all(|&b| b == 0) {
            return Ok(0);
        }
        let ind = self.alloc_map_block()?;
        meta.push(ind);
        let mut buf = vec![0u8; bs as usize];
        for (i, &b) in range.iter().enumerate() {
            buf[i * 4..i * 4 + 4].copy_from_slice(&b.to_le_bytes());
        }
        self.push_data_block(ind, buf);
        Ok(ind)
    }

    /// Build a double-indirect (level-2) block: up to `ptrs` slots, each
    /// pointing at a single-indirect block built by `build_indirect_l1`.
    /// Allocates the double-indirect block only when at least one
    /// sub-block is non-empty. Returns `0` when the entire double-
    /// indirect range is holes.
    fn build_indirect_l2(
        &mut self,
        data: &[u32],
        consumed: &mut usize,
        bs: u32,
        ptrs: usize,
        meta: &mut Vec<u32>,
    ) -> Result<u32> {
        let mut dind_buf = vec![0u8; bs as usize];
        let mut any_sub = false;
        for slot in 0..ptrs {
            if *consumed >= data.len() {
                break;
            }
            let ind = self.build_indirect_l1(data, consumed, bs, ptrs, meta)?;
            if ind != 0 {
                dind_buf[slot * 4..slot * 4 + 4].copy_from_slice(&ind.to_le_bytes());
                any_sub = true;
            }
        }
        if !any_sub {
            return Ok(0);
        }
        let dind = self.alloc_map_block()?;
        meta.push(dind);
        self.push_data_block(dind, dind_buf);
        Ok(dind)
    }

    /// Build a triple-indirect (level-3) block: up to `ptrs` slots, each
    /// pointing at a double-indirect block built by `build_indirect_l2`.
    /// Same all-holes elision rule as the lower levels.
    fn build_indirect_l3(
        &mut self,
        data: &[u32],
        consumed: &mut usize,
        bs: u32,
        ptrs: usize,
        meta: &mut Vec<u32>,
    ) -> Result<u32> {
        let mut tind_buf = vec![0u8; bs as usize];
        let mut any_dind = false;
        for slot in 0..ptrs {
            if *consumed >= data.len() {
                break;
            }
            let dind = self.build_indirect_l2(data, consumed, bs, ptrs, meta)?;
            if dind != 0 {
                tind_buf[slot * 4..slot * 4 + 4].copy_from_slice(&dind.to_le_bytes());
                any_dind = true;
            }
        }
        if !any_dind {
            return Ok(0);
        }
        let tind = self.alloc_map_block()?;
        meta.push(tind);
        self.push_data_block(tind, tind_buf);
        Ok(tind)
    }

    /// Allocate the journal inode (inode 8) and its data blocks. The first
    /// data block is initialised with a JBD2 v2 journal superblock marking
    /// the journal as clean (s_start = 0, so no recovery needed). The rest
    /// of the journal is zeroed by the up-front zero_range, which JBD2
    /// reads as empty log blocks.
    fn allocate_journal(&mut self, blocks: u32, mtime: u32) -> Result<()> {
        let ino = constants::INO_JOURNAL;
        let bs = self.layout.block_size;
        let mut data = Vec::with_capacity(blocks as usize);
        for _ in 0..blocks {
            data.push(self.alloc_data_block()?);
        }
        let mut inode = Inode::regular(blocks * bs, 0o600, 0, 0, mtime);
        let meta_blocks = self.fill_block_pointers(ino, &mut inode, &data)?;
        inode.blocks_512 = (blocks + meta_blocks) * (bs / 512);

        // Build the JBD2 v2 journal superblock for block 0 of the journal.
        let jsb = build_jbd2_superblock(bs, blocks);
        self.push_data_block(data[0], jsb);

        self.push_new_inode(ino, inode);
        Ok(())
    }

    /// Allocate inode #2 (the root dir), give it a fresh data block with
    /// "." and "..", and stage both for write.
    fn create_root(&mut self, mtime: u32) -> Result<()> {
        let ino = INO_ROOT_DIR;
        set_bit(&mut self.groups[0].inode_bitmap, ino - 1);
        self.groups[0].dirty = true;

        let blk = self.alloc_data_block()?;
        let csum_tail = self.has_metadata_csum();
        let with_filetype = self.has_filetype();
        let block_bytes =
            dir::make_initial_dir_block(ino, ino, self.layout.block_size, with_filetype, csum_tail);

        let mut inode = Inode::directory(self.layout.block_size, 0o755, 0, 0, mtime);
        inode.block[0] = blk;
        inode.blocks_512 = self.layout.block_size / 512;

        self.bump_used_dirs(ino);
        self.push_new_inode(ino, inode);
        self.push_data_block(blk, block_bytes);
        self.track_dir_block(blk, ino);
        Ok(())
    }

    /// Create the conventional /lost+found directory pre-allocated to 16 KiB.
    fn create_lost_found(&mut self, dev: &mut dyn BlockDevice, mtime: u32) -> Result<()> {
        let bs = self.layout.block_size;
        let target_data_blocks: u32 = 16384u32.div_ceil(bs);

        // Allocate inode first (uses next_inode).
        let ino = self.alloc_inode()?;

        // Allocate data blocks sequentially.
        let mut data_blocks = Vec::with_capacity(target_data_blocks as usize);
        for _ in 0..target_data_blocks {
            data_blocks.push(self.alloc_data_block()?);
        }

        let mut inode = Inode::directory(16384, 0o700, 0, 0, mtime);
        let meta_blocks = self.fill_block_pointers(ino, &mut inode, &data_blocks)?;
        inode.blocks_512 = (target_data_blocks + meta_blocks) * (bs / 512);

        // First data block: "." / "..". All blocks of lost+found are
        // directory blocks owned by inode `ino`.
        let csum_tail = self.has_metadata_csum();
        let with_filetype = self.has_filetype();
        let dir_block =
            dir::make_initial_dir_block(ino, INO_ROOT_DIR, bs, with_filetype, csum_tail);
        self.push_data_block(data_blocks[0], dir_block);
        self.track_dir_block(data_blocks[0], ino);
        // All trailing data blocks: empty-placeholder entry so e2fsck reads
        // them as well-formed empty dir blocks.
        for &blk in &data_blocks[1..] {
            self.push_data_block(blk, dir::make_empty_dir_block(bs, csum_tail));
            self.track_dir_block(blk, ino);
        }

        self.bump_used_dirs(ino);
        self.push_new_inode(ino, inode);

        // Add to root dir + bump root's link count (a new subdir's ".." is
        // a fresh link to the parent).
        self.add_entry_to_dir_block_for(
            dev,
            INO_ROOT_DIR,
            b"lost+found",
            ino,
            constants::DENT_DIR,
        )?;
        self.patch_inode(dev, INO_ROOT_DIR, |i| i.links_count += 1)?;
        Ok(())
    }

    /// Append a dir entry into the data block(s) of the directory whose
    /// inode is `dir_inode`. Walks the existing data blocks (last-to-first,
    /// since appends cluster at the tail) and writes into the first one
    /// with room; if every block is full, allocates a new data block,
    /// extends the inode's block-pointer storage, and writes into the
    /// fresh block.
    /// Push a staged inode and keep [`inode_idx`](Self::inode_idx) in
    /// sync. All `inodes` growth must go through here. Used for inodes
    /// staged *from disk*: their extended area is left to the
    /// read-modify-write at flush. Newly created inodes go through
    /// [`Self::push_new_inode`] so their tail is initialised.
    fn push_inode(&mut self, ino: u32, inode: Inode) {
        self.dirty_inodes.insert(ino);
        // Replace, never duplicate. `alloc_inode` reuses a slot as soon
        // as it is freed, so the same inode number can be staged twice
        // in one session: once as the zeroed tombstone `remove` leaves
        // behind, then again as the new file. Appending a second entry
        // left the tombstone in front of it, and the callers that scan
        // `self.inodes` linearly (rather than through `inode_idx`)
        // found the zeroed one — the new file read back as "not a
        // regular file".
        if let Some(&pos) = self.inode_idx.get(&ino) {
            self.inodes[pos] = (ino, inode);
            return;
        }
        self.inode_idx.insert(ino, self.inodes.len());
        self.inodes.push((ino, inode));
    }

    /// Stage a freshly-created inode: like [`Self::push_inode`] but also
    /// records a fresh extended area (`i_extra_isize = 32`, everything
    /// else zero) so the on-disk slot never inherits stale bytes from a
    /// previous occupant.
    fn push_new_inode(&mut self, ino: u32, inode: Inode) {
        self.push_inode(ino, inode);
        self.set_inode_tail(ino, self.fresh_inode_tail());
    }

    /// Bytes `128..inode_size` for a brand-new inode. Empty for
    /// 128-byte inodes; otherwise `i_extra_isize = 32` followed by zeros.
    fn fresh_inode_tail(&self) -> Vec<u8> {
        let inode_size = self.layout.inode_size as usize;
        if inode_size <= inode::INODE_BASE_SIZE {
            return Vec::new();
        }
        let mut tail = vec![0u8; inode_size - inode::INODE_BASE_SIZE];
        tail[0..2].copy_from_slice(&inode::EXTRA_ISIZE_DEFAULT.to_le_bytes());
        tail
    }

    /// Record the extended-area bytes to write for `ino` at flush. A
    /// no-op for 128-byte inodes (the tail is empty).
    fn set_inode_tail(&mut self, ino: u32, tail: Vec<u8>) {
        if !tail.is_empty() {
            self.inode_tails.insert(ino, tail);
        }
    }

    /// Stage an all-zero inode (base *and* extended area) for a slot that
    /// was just freed, so the on-disk slot no longer looks live.
    fn stage_freed_inode(&mut self, ino: u32) {
        self.push_inode(ino, Inode::default());
        let inode_size = self.layout.inode_size as usize;
        if inode_size > inode::INODE_BASE_SIZE {
            self.inode_tails
                .insert(ino, vec![0u8; inode_size - inode::INODE_BASE_SIZE]);
        }
    }

    /// Build the extended area of a fresh inode that carries a single
    /// in-inode xattr `(name_index, suffix, value)`. Layout after
    /// `i_extra_isize` (which we always make 32): the 4-byte
    /// `0xEA020000` magic, one `ext4_xattr_entry` (16-byte header +
    /// name padded to 4), the 4-byte zero terminator, and the value
    /// packed at the end of the inode — `e_value_offs` is relative to
    /// the first entry (right after the magic), as the kernel and
    /// e2fsck expect for in-inode attributes.
    fn inode_tail_with_xattr(&self, name_index: u8, suffix: &str, value: &[u8]) -> Result<Vec<u8>> {
        let mut tail = self.fresh_inode_tail();
        let inode_size = self.layout.inode_size as usize;
        let area_start = inode::EXTRA_ISIZE_DEFAULT as usize; // relative to tail
        let entries_start = area_start + 4;
        let entry_len = (xattr::ENTRY_HEADER_SIZE + suffix.len()).next_multiple_of(xattr::PAD);
        let value_pad = value.len().next_multiple_of(xattr::PAD);
        let area_len = inode_size - inode::INODE_BASE_SIZE - entries_start;
        if suffix.len() > 255 || entry_len + 4 + value_pad > area_len {
            return Err(crate::Error::Unsupported(format!(
                "ext: in-inode xattr {suffix:?} ({} bytes) does not fit in a {inode_size}-byte inode",
                value.len()
            )));
        }
        tail[area_start..area_start + 4].copy_from_slice(&xattr::MAGIC.to_le_bytes());
        // Value sits at the very end of the inode; the offset is measured
        // from the first entry.
        let value_off_in_tail = tail.len() - value_pad;
        let value_offs = if value.is_empty() {
            0
        } else {
            (value_off_in_tail - entries_start) as u16
        };
        let e = entries_start;
        tail[e] = suffix.len() as u8;
        tail[e + 1] = name_index;
        tail[e + 2..e + 4].copy_from_slice(&value_offs.to_le_bytes());
        // e_value_inum (e+4..e+8) = 0: value lives in the inode.
        tail[e + 8..e + 12].copy_from_slice(&(value.len() as u32).to_le_bytes());
        tail[e + 12..e + 16].copy_from_slice(&xattr::entry_hash(suffix, value).to_le_bytes());
        tail[e + 16..e + 16 + suffix.len()].copy_from_slice(suffix.as_bytes());
        // Terminator (4 zero bytes) already zero after the entry.
        tail[value_off_in_tail..value_off_in_tail + value.len()].copy_from_slice(value);
        Ok(tail)
    }

    /// Rebuild `inode_idx` from scratch after a structural edit (e.g. a
    /// `retain` in the remove path) that invalidates positions.
    fn rebuild_inode_idx(&mut self) {
        self.inode_idx = self
            .inodes
            .iter()
            .enumerate()
            .map(|(i, (no, _))| (*no, i))
            .collect();
    }

    /// O(1) staged-inode position by inode number.
    fn inode_pos(&self, ino: u32) -> Option<usize> {
        self.inode_idx.get(&ino).copied()
    }

    /// The staged copy of inode `ino`, if any, found through
    /// [`inode_idx`](Self::inode_idx). `push_inode` never stages an inode
    /// twice, so this is exactly what a front-to-back scan of `inodes`
    /// used to return — without the O(staged inodes) walk per call that
    /// made every read / patch during a large build quadratic.
    pub(crate) fn staged_inode(&self, ino: u32) -> Option<&Inode> {
        self.inode_pos(ino).map(|p| &self.inodes[p].1)
    }

    /// Mutable counterpart of [`Self::staged_inode`].
    ///
    /// Marks the inode dirty: the caller may change it, so the next flush
    /// writes it back.
    pub(crate) fn staged_inode_mut(&mut self, ino: u32) -> Option<&mut Inode> {
        let p = self.inode_pos(ino)?;
        self.dirty_inodes.insert(ino);
        Some(&mut self.inodes[p].1)
    }

    /// Stage a data block, replacing any image already staged for that
    /// block number, and keep `data_block_idx` in sync. All
    /// `data_blocks` growth must go through here.
    pub(crate) fn push_data_block(&mut self, blk: u32, bytes: Vec<u8>) {
        if let Some(&pos) = self.data_block_idx.get(&blk) {
            self.data_blocks[pos] = (blk, bytes);
            return;
        }
        self.data_block_idx.insert(blk, self.data_blocks.len());
        self.data_blocks.push((blk, bytes));
    }

    /// Drop the staged image of `blk`, if any — used when the block
    /// stops belonging to the inode that staged it, so a later read
    /// sees the new owner's content instead of a stale metadata image.
    ///
    /// `swap_remove` keeps this O(1); the entry that moves into the
    /// vacated slot has its index repaired. (A `retain` here would
    /// shift every later entry and silently invalidate the whole
    /// `data_block_idx` map.)
    pub(crate) fn remove_data_block(&mut self, blk: u32) {
        let Some(pos) = self.data_block_idx.remove(&blk) else {
            return;
        };
        let last = self.data_blocks.len() - 1;
        self.data_blocks.swap_remove(pos);
        if pos != last {
            let moved = self.data_blocks[pos].0;
            self.data_block_idx.insert(moved, pos);
        }
    }

    /// O(1) staged-data-block position by block number.
    pub(crate) fn data_block_pos(&self, blk: u32) -> Option<usize> {
        self.data_block_idx.get(&blk).copied()
    }

    /// Forget the [`DirFillHint`] of directory `dir_ino`: called before
    /// anything frees room in, rewrites or releases its existing blocks.
    fn forget_dir_fill(&mut self, dir_ino: u32) {
        if self
            .insert_index
            .as_ref()
            .is_some_and(|idx| idx.ino == dir_ino)
        {
            self.insert_index = None;
        }
        if !self.dir_fill_hints.is_empty() {
            self.dir_fill_hints.remove(&dir_ino);
        }
    }

    /// Tag `blk` as a directory data block owned by `ino` (idempotent),
    /// keeping `dir_block_set` in sync for O(1) membership checks.
    fn track_dir_block(&mut self, blk: u32, ino: u32) {
        if self.dir_block_set.insert(blk) {
            self.dir_blocks.push((blk, ino));
        }
    }

    /// Refuse a parent directory whose entries are inline (see
    /// [`reject_inline_dir`]). Everything that adds an entry calls this
    /// before it allocates or stages anything: a new inode that then got
    /// no entry would be written by the next flush, owned by nothing.
    fn check_parent_dir(&self, dev: &mut dyn BlockDevice, parent_ino: u32) -> Result<()> {
        let parent = self.read_inode(dev, parent_ino)?;
        if parent.mode & constants::S_IFMT != constants::S_IFDIR {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: inode {parent_ino} is not a directory"
            )));
        }
        reject_inline_dir(&parent, parent_ino)
    }

    /// Refuse a new entry `name` that [`Self::add_entry_to_dir_block_for`]
    /// could not place in directory `dir_inode`, before the caller
    /// allocates or writes anything for it. In an HTree-indexed directory
    /// the name can only go into the leaf its hash routes to, and a full
    /// leaf is not split; a linear directory grows by a block instead, so
    /// any name fits it. Reads the leaf without staging it.
    fn check_dir_entry_fits(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_inode: u32,
        name: &[u8],
    ) -> Result<()> {
        self.ensure_inode_staged(dev, dir_inode)?;
        let dir = *self.staged_inode(dir_inode).unwrap();
        self.check_new_name(dev, dir_inode, &dir, name)?;
        if dir.flags & constants::EXT4_INDEX_FL == 0 {
            return Ok(());
        }
        let logical_leaf = self.dx_route_logical_leaf(dev, dir_inode, name)?;
        let phys = self.file_block(dev, &dir, logical_leaf)?;
        let bs = self.layout.block_size;
        let mut block = vec![0u8; bs as usize];
        self.read_block(dev, phys, &mut block)?;
        let usable = dir::usable_dir_len(bs, self.has_metadata_csum());
        let room = dir_block_append_space(&block, self.has_filetype(), usable)?;
        if room < dir::min_rec_len(name.len()) {
            return Err(crate::Error::Unsupported(format!(
                "ext: HTree leaf {phys} for dir {dir_inode} is full — bucket-split not implemented"
            )));
        }
        Ok(())
    }

    fn add_entry_to_dir_block_for(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_inode: u32,
        name: &[u8],
        child_ino: u32,
        file_type: u8,
    ) -> Result<()> {
        self.append_dir_entry(dev, dir_inode, name, child_ino, file_type)?;
        if let Some(index) = &mut self.insert_index
            && index.ino == dir_inode
        {
            index.record(name, child_ino);
        }
        Ok(())
    }

    fn append_dir_entry(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_inode: u32,
        name: &[u8],
        child_ino: u32,
        file_type: u8,
    ) -> Result<()> {
        self.ensure_inode_staged(dev, dir_inode)?;
        let bs = self.layout.block_size;
        let usable = dir::usable_dir_len(bs, self.has_metadata_csum());
        let with_filetype = self.has_filetype();

        // HTree-indexed dir? Route by hash to the right leaf instead
        // of scanning linearly. The leaf is always non-block-0 (block 0
        // is the dx_root and never holds real entries).
        let inode_copy = self.inodes[self.inode_pos(dir_inode).unwrap()].1;
        reject_inline_dir(&inode_copy, dir_inode)?;
        if inode_copy.flags & constants::EXT4_INDEX_FL != 0 {
            let logical_leaf = self.dx_route_logical_leaf(dev, dir_inode, name)?;
            let phys = self.file_block(dev, &inode_copy, logical_leaf)?;
            self.ensure_block_staged(dev, phys)?;
            self.track_dir_block(phys, dir_inode);
            let pos = self.data_block_pos(phys).unwrap();
            let block = &mut self.data_blocks[pos].1;
            if !try_append_dir_entry(block, name, child_ino, file_type, with_filetype, usable)? {
                return Err(crate::Error::Unsupported(format!(
                    "ext: HTree leaf {phys} for dir {dir_inode} is full — bucket-split not implemented"
                )));
            }
            return Ok(());
        }

        let n_blocks = inode_copy.size.div_ceil(bs);
        let needed = dir::min_rec_len(name.len());

        // Blocks below `skip_below` are known (see `DirFillHint`) to have
        // less room than `needed`: trying them would fail, so they are
        // not walked again. The placement is exactly what trying every
        // block would choose.
        let (skip_below, mut max_space) = match self.dir_fill_hints.get(&dir_inode) {
            Some(h) if h.blocks <= n_blocks && needed > h.max_space => (h.blocks, h.max_space),
            _ => (0, 0),
        };

        // Try existing blocks last-to-first: the tail block is the only
        // candidate with room under a build-only workload; falling back
        // to earlier blocks covers the cold path where deletions opened
        // slack.
        for logical in (skip_below..n_blocks).rev() {
            let blk = self.file_block(dev, &inode_copy, logical)?;
            if blk == 0 {
                // Sparse gap inside a directory — skip.
                continue;
            }
            self.ensure_block_staged(dev, blk)?;
            self.track_dir_block(blk, dir_inode);
            let pos = self.data_block_pos(blk).unwrap();
            let block = &mut self.data_blocks[pos].1;
            if try_append_dir_entry(block, name, child_ino, file_type, with_filetype, usable)? {
                return Ok(());
            }
            // Unchanged by the failed attempt; record how much room it has.
            max_space = max_space.max(dir_block_append_space(block, with_filetype, usable)?);
        }
        self.dir_fill_hints.insert(
            dir_inode,
            DirFillHint {
                blocks: n_blocks,
                max_space,
            },
        );

        // Every existing block is full (or there are none): grow the dir
        // by one block and write the entry into it.
        self.grow_dir_block_and_append(dev, dir_inode, name, child_ino, file_type)
    }

    /// Allocate one new data block for directory `dir_inode`, append it to
    /// the inode's block-pointer storage (extents for ext4, direct +
    /// single-indirect for ext2/3), initialise it as an empty dir block,
    /// and write the new entry into it.
    fn grow_dir_block_and_append(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_inode: u32,
        name: &[u8],
        child_ino: u32,
        file_type: u8,
    ) -> Result<()> {
        let bs = self.layout.block_size;
        let csum_tail = self.has_metadata_csum();
        let with_filetype = self.has_filetype();
        let usable = dir::usable_dir_len(bs, csum_tail);

        let new_blk = self.alloc_data_block()?;

        // Compute the next logical block index from the current inode size.
        let inode_copy = *self.staged_inode(dir_inode).unwrap();
        let new_logical = inode_copy.size.div_ceil(bs);

        // Wire the new block into the inode's block-pointer storage.
        let meta_blocks_added =
            match self.append_data_block_to_inode(dev, dir_inode, new_logical, new_blk) {
                Ok(count) => count,
                Err(err) => {
                    self.free_block(new_blk);
                    return Err(err);
                }
            };

        // Grow i_size by one block and account for the new data block plus
        // any indirection metadata that the append required.
        let sectors_per_block = bs / 512;
        self.patch_inode(dev, dir_inode, |i| {
            i.size += bs;
            i.blocks_512 += sectors_per_block * (1 + meta_blocks_added);
        })?;

        // Initialise the new dir block in memory (one empty placeholder
        // entry spanning the usable region; csum tail stamped at flush).
        let mut new_buf = dir::make_empty_dir_block(bs, csum_tail);
        // Write the actual entry into the placeholder.
        if !try_append_dir_entry(
            &mut new_buf,
            name,
            child_ino,
            file_type,
            with_filetype,
            usable,
        )? {
            return Err(crate::Error::Unsupported(format!(
                "ext: dir entry for {:?} doesn't fit in a fresh {bs}-byte block",
                String::from_utf8_lossy(name)
            )));
        }
        self.push_data_block(new_blk, new_buf);
        self.track_dir_block(new_blk, dir_inode);
        Ok(())
    }

    /// Append a single new data block to the block-pointer storage of
    /// inode `inode_no`. Dispatches on the extent-tree flag: extents for
    /// ext4 inodes, classic direct + single-indirect for ext2/3 inodes.
    ///
    /// Returns the number of newly allocated *metadata* blocks (indirect
    /// blocks for ext2/3, extent-tree leaves for ext4) so the caller can
    /// fold them into `blocks_512`. The data block itself is allocated by
    /// the caller and is not counted here.
    fn append_data_block_to_inode(
        &mut self,
        dev: &mut dyn BlockDevice,
        inode_no: u32,
        new_logical: u32,
        new_phys: u32,
    ) -> Result<u32> {
        let uses_extents = self
            .staged_inode(inode_no)
            .map(|x| x.flags & constants::EXT4_EXTENTS_FL != 0)
            .unwrap();
        if uses_extents {
            self.append_extent_inline(dev, inode_no, new_logical, new_phys)
        } else {
            self.append_indirect_block(dev, inode_no, new_logical, new_phys)
        }
    }

    /// Read a staged metadata block's bytes (staging it from disk first
    /// if needed). Used by the incremental extent-tree append path.
    fn staged_block_bytes(&mut self, dev: &mut dyn BlockDevice, phys: u32) -> Result<Vec<u8>> {
        self.ensure_block_staged(dev, phys)?;
        let pos = self.data_block_pos(phys).expect("just staged");
        Ok(self.data_blocks[pos].1.clone())
    }

    /// Replace (or insert) a staged metadata block's image.
    fn update_staged_block(&mut self, phys: u32, image: Vec<u8>) {
        if let Some(pos) = self.data_block_pos(phys) {
            self.data_blocks[pos].1 = image;
        } else {
            self.push_data_block(phys, image);
        }
    }

    /// Append `new_phys` (at logical block `new_logical`) to an
    /// inline-extent-tree inode. Tries to extend the last extent first
    /// (zero allocation, best for the typical contiguous case); otherwise
    /// adds a new extent. Promotes depth-0 → depth-1 when more than 4 leaf
    /// extents are needed, and deeper still (depth-1 → 2 → 3 → …) as the
    /// rightmost spine fills, via [`Self::append_extent_deep`].
    ///
    /// Returns the number of newly allocated metadata blocks (extent
    /// leaves) so the caller can fold them into `blocks_512`.
    fn append_extent_inline(
        &mut self,
        dev: &mut dyn BlockDevice,
        inode_no: u32,
        new_logical: u32,
        new_phys: u32,
    ) -> Result<u32> {
        let inode_copy = *self.staged_inode(inode_no).unwrap();
        let iblock = extent::iblock_to_bytes(&inode_copy.block);
        let header = extent::decode_header(&iblock[..12])?;
        match header.depth {
            0 => self.append_extent_depth0(dev, inode_no, &iblock, new_logical, new_phys),
            1 => self.append_extent_depth1(dev, inode_no, new_logical, new_phys),
            _ => self.append_extent_deep(dev, inode_no, new_logical, new_phys),
        }
    }

    /// Depth-0 append: try last-extent extension, fall back to adding a
    /// new extent. If that would exceed the 4-extent inline cap, promote
    /// the tree to depth-1.
    fn append_extent_depth0(
        &mut self,
        dev: &mut dyn BlockDevice,
        inode_no: u32,
        iblock: &[u8; 60],
        new_logical: u32,
        new_phys: u32,
    ) -> Result<u32> {
        let (_, mut runs) = extent::decode_depth0_iblock(iblock)?;
        let extended = if let Some(last) = runs.last_mut() {
            last.physical + last.len as u64 == new_phys as u64
                && (last.logical + last.len as u32) == new_logical
                && last.len < extent::MAX_LEN_PER_EXTENT
                && {
                    last.len += 1;
                    true
                }
        } else {
            false
        };
        if !extended {
            runs.push(extent::ExtentRun {
                logical: new_logical,
                len: 1,
                physical: new_phys as u64,
            });
        }
        if runs.len() <= extent::MAX_EXTENTS_IN_INODE {
            let packed = extent::pack_into_iblock(&runs)?;
            self.patch_inode(dev, inode_no, |i| {
                i.block = extent::bytes_to_iblock(&packed);
            })?;
            return Ok(0);
        }
        // Promote depth-0 → depth-1. With locality-favouring sequential
        // allocation, runs.len() usually stays small; we still need this
        // path when files are interleaved with directory growth.
        self.promote_extent_tree_to_depth1(dev, inode_no, runs)
    }

    /// Rebuild the inode's extent tree as a depth-1 layout: one idx node
    /// inline in `i_block`, plus N leaf blocks (each capped to `per_leaf`
    /// extents). Allocates the leaf blocks fresh, stages them in
    /// `data_blocks`, and tracks them for CRC stamping when
    /// `metadata_csum` is on.
    fn promote_extent_tree_to_depth1(
        &mut self,
        dev: &mut dyn BlockDevice,
        inode_no: u32,
        runs: Vec<extent::ExtentRun>,
    ) -> Result<u32> {
        let bs = self.layout.block_size;
        let csum_tail = self.has_metadata_csum();
        let per_leaf = extent::entries_per_leaf_block_capped(bs, csum_tail);
        let need_leaves = runs.len().div_ceil(per_leaf);
        if need_leaves > extent::MAX_INDICES_IN_INODE {
            return Err(crate::Error::Unsupported(format!(
                "ext4: depth-1 tree needs {need_leaves} leaf blocks, max {} inline (depth>1 not supported)",
                extent::MAX_INDICES_IN_INODE
            )));
        }
        let mut leaf_phys = Vec::with_capacity(need_leaves);
        for _ in 0..need_leaves {
            leaf_phys.push(self.alloc_data_block()?);
        }
        let (i_block_bytes, leaf_images) = extent::pack_depth1(&runs, bs, csum_tail, &leaf_phys)?;
        for (phys, image) in leaf_phys.iter().zip(leaf_images) {
            // Stage in data_blocks; track for CRC stamping at flush.
            self.push_data_block(*phys, image);
            self.track_extent_leaf_block(*phys, inode_no);
        }
        self.patch_inode(dev, inode_no, |i| {
            i.block = extent::bytes_to_iblock(&i_block_bytes);
        })?;
        Ok(need_leaves as u32)
    }

    /// Depth-1 append: walk the idx array, load the last leaf block,
    /// extend its last extent or add a new one; if that leaf is full,
    /// allocate another leaf and add an idx entry pointing at it (capped
    /// at 4 inline idx entries — beyond that we'd need depth-2).
    fn append_extent_depth1(
        &mut self,
        dev: &mut dyn BlockDevice,
        inode_no: u32,
        new_logical: u32,
        new_phys: u32,
    ) -> Result<u32> {
        let bs = self.layout.block_size;
        let csum_tail = self.has_metadata_csum();
        let per_leaf = extent::entries_per_leaf_block_capped(bs, csum_tail);

        let inode_copy = *self.staged_inode(inode_no).unwrap();
        let iblock = extent::iblock_to_bytes(&inode_copy.block);
        let (_, mut indices) = extent::decode_idx_iblock(&iblock)?;
        if indices.is_empty() {
            return Err(crate::Error::InvalidImage(
                "ext4: depth-1 extent tree with zero idx entries".into(),
            ));
        }
        // Append to the LAST leaf block (the only candidate with room
        // under the streaming-build workload).
        let last_idx = indices.last().copied().unwrap();
        let last_leaf_phys = last_idx.child_block()?;
        self.ensure_block_staged(dev, last_leaf_phys)?;
        self.track_extent_leaf_block(last_leaf_phys, inode_no);

        let leaf_pos = self
            .data_block_pos(last_leaf_phys)
            .expect("ensure_block_staged staged it");
        let leaf_bytes = self.data_blocks[leaf_pos].1.clone();
        let (leaf_header, mut leaf_runs) = extent::decode_leaf_block(&leaf_bytes[..bs as usize])?;
        let _ = leaf_header;

        // Try extending the last extent on the last leaf.
        let extended = if let Some(last) = leaf_runs.last_mut() {
            last.physical + last.len as u64 == new_phys as u64
                && (last.logical + last.len as u32) == new_logical
                && last.len < extent::MAX_LEN_PER_EXTENT
                && {
                    last.len += 1;
                    true
                }
        } else {
            false
        };
        let mut allocated_meta = 0u32;
        if extended {
            // Re-encode the last leaf in place.
            let new_image = extent::encode_leaf_block(&leaf_runs, bs, csum_tail)?;
            self.data_blocks[leaf_pos].1 = new_image;
            return Ok(allocated_meta);
        }
        // Try adding a new extent into the last leaf.
        if leaf_runs.len() < per_leaf {
            leaf_runs.push(extent::ExtentRun {
                logical: new_logical,
                len: 1,
                physical: new_phys as u64,
            });
            let new_image = extent::encode_leaf_block(&leaf_runs, bs, csum_tail)?;
            self.data_blocks[leaf_pos].1 = new_image;
            return Ok(allocated_meta);
        }
        // Last leaf is full. Allocate a new leaf with the single new
        // extent, and add an idx entry pointing at it.
        let new_run = extent::ExtentRun {
            logical: new_logical,
            len: 1,
            physical: new_phys as u64,
        };
        let new_leaf_phys = self.alloc_data_block()?;
        allocated_meta += 1;
        let new_leaf_image = extent::encode_leaf_block(&[new_run], bs, csum_tail)?;
        self.push_data_block(new_leaf_phys, new_leaf_image);
        self.track_extent_leaf_block(new_leaf_phys, inode_no);

        if indices.len() < extent::MAX_INDICES_IN_INODE {
            // Still room for another idx inline: stay depth-1.
            indices.push(extent::ExtentIdx {
                block: new_logical,
                leaf: new_leaf_phys as u64,
            });
            let packed = extent::encode_idx_iblock(&indices, 1);
            self.patch_inode(dev, inode_no, |i| {
                i.block = extent::bytes_to_iblock(&packed);
            })?;
            return Ok(allocated_meta);
        }

        // Inline idx slots are full → promote to depth-2: the existing
        // leaves move into one internal index block, joined by the new
        // leaf, and `i_block` holds a single idx pointing at it.
        let mut ib_indices = indices;
        ib_indices.push(extent::ExtentIdx {
            block: new_logical,
            leaf: new_leaf_phys as u64,
        });
        let ib_phys = self.alloc_data_block()?;
        allocated_meta += 1;
        let ib_image = extent::encode_idx_block(&ib_indices, bs, csum_tail, 1)?;
        self.push_data_block(ib_phys, ib_image);
        self.track_extent_leaf_block(ib_phys, inode_no);
        let top = [extent::ExtentIdx {
            block: ib_indices[0].block,
            leaf: ib_phys as u64,
        }];
        let packed = extent::encode_idx_iblock(&top, 2);
        self.patch_inode(dev, inode_no, |i| {
            i.block = extent::bytes_to_iblock(&packed);
        })?;
        Ok(allocated_meta)
    }

    /// Incrementally append one data block to an extent tree of depth ≥ 2.
    /// Walks the rightmost spine to the deepest leaf and inserts there,
    /// then propagates node splits back up: a full leaf spawns a new leaf,
    /// a full index node spawns a new sibling, and a full inline root is
    /// promoted one level deeper. Because the streaming writer only ever
    /// appends at the logical tail, only the rightmost path is touched, so
    /// each call is O(depth). Returns the count of newly allocated metadata
    /// (index + leaf) blocks for `blocks_512`.
    fn append_extent_deep(
        &mut self,
        dev: &mut dyn BlockDevice,
        inode_no: u32,
        new_logical: u32,
        new_phys: u32,
    ) -> Result<u32> {
        let bs = self.layout.block_size;
        let csum_tail = self.has_metadata_csum();

        let inode_copy = self.inodes[self.inode_pos(inode_no).unwrap()].1;
        let iblock = extent::iblock_to_bytes(&inode_copy.block);
        let header = extent::decode_header(&iblock[..12])?;
        let depth = header.depth;
        // ext4 extent trees never exceed depth 5 in practice (the inline root
        // plus on-disk index levels). A forged `eh_depth` of up to 65535 would
        // drive `append_into_node` to recurse that many frames and overflow
        // the stack. Reject implausible depths up front.
        if depth > EXT4_MAX_EXTENT_DEPTH {
            return Err(crate::Error::InvalidImage(format!(
                "ext4: extent tree depth {depth} exceeds max {EXT4_MAX_EXTENT_DEPTH}"
            )));
        }
        let (_, mut top) = extent::decode_idx_iblock(&iblock)?;
        let rightmost = top
            .last()
            .expect("depth ≥ 2 root has ≥ 1 idx")
            .child_block()?;

        // Recurse into the rightmost subtree (an on-disk index block).
        match self.append_into_node(dev, inode_no, rightmost, depth - 1, new_logical, new_phys)? {
            NodeAppend::Done(meta) => Ok(meta),
            NodeAppend::NewSibling { idx, meta } => {
                // The rightmost subtree split and handed us a fresh node at
                // depth `depth - 1` to slot into the inline root.
                if top.len() < extent::MAX_INDICES_IN_INODE {
                    top.push(idx);
                    let packed = extent::encode_idx_iblock(&top, depth);
                    self.patch_inode(dev, inode_no, |i| {
                        i.block = extent::bytes_to_iblock(&packed);
                    })?;
                    return Ok(meta);
                }
                // Root is full → promote one level. The existing entries plus
                // the new sibling (all depth-1 nodes relative to the root)
                // move into a single fresh index block at `depth`, and the
                // inline root becomes a one-entry `depth + 1` node pointing
                // at it.
                top.push(idx);
                let combined_phys = self.alloc_data_block()?;
                let combined_img = extent::encode_idx_block(&top, bs, csum_tail, depth)?;
                self.push_data_block(combined_phys, combined_img);
                self.track_extent_leaf_block(combined_phys, inode_no);
                let new_top = [extent::ExtentIdx {
                    block: top[0].block,
                    leaf: combined_phys as u64,
                }];
                let packed = extent::encode_idx_iblock(&new_top, depth + 1);
                self.patch_inode(dev, inode_no, |i| {
                    i.block = extent::bytes_to_iblock(&packed);
                })?;
                Ok(meta + 1)
            }
        }
    }

    /// Recursive helper for [`Self::append_extent_deep`]: append into the
    /// subtree rooted at on-disk index block `node_phys` (header depth
    /// `node_depth` ≥ 1), always following the rightmost child. Returns
    /// either [`NodeAppend::Done`] when the insert was absorbed without
    /// growing this node's parent, or [`NodeAppend::NewSibling`] carrying a
    /// freshly-allocated sibling node (at `node_depth`) that the caller must
    /// link into the level above.
    fn append_into_node(
        &mut self,
        dev: &mut dyn BlockDevice,
        inode_no: u32,
        node_phys: u32,
        node_depth: u16,
        new_logical: u32,
        new_phys: u32,
    ) -> Result<NodeAppend> {
        let bs = self.layout.block_size;
        let csum_tail = self.has_metadata_csum();
        let per = extent::entries_per_leaf_block_capped(bs, csum_tail);

        // Defensive depth floor: callers always pass `node_depth ≥ 1`, but a
        // forged tree reaching here at depth 0 would underflow `node_depth - 1`
        // below. Reject rather than wrap.
        if node_depth == 0 {
            return Err(crate::Error::InvalidImage(
                "ext4: append into index node at depth 0".into(),
            ));
        }
        let node_bytes = self.staged_block_bytes(dev, node_phys)?;
        let node_hdr = extent::decode_header(&node_bytes[..12])?;
        // Each idx entry reads `node_bytes[12 + i*12 .. 24 + i*12]`; bound the
        // entry count to the per-block index capacity before iterating so a
        // forged `eh_entries` can't slice out of bounds and panic.
        let max_entries = (bs.saturating_sub(12) / 12) as u16;
        if node_hdr.entries > max_entries {
            return Err(crate::Error::InvalidImage(format!(
                "ext4: extent index claims {} entries, block holds at most {max_entries}",
                node_hdr.entries
            )));
        }
        let mut indices: Vec<extent::ExtentIdx> = (0..node_hdr.entries as usize)
            .map(|i| extent::decode_idx(&node_bytes[12 + i * 12..24 + i * 12]))
            .collect();
        let rightmost = indices
            .last()
            .ok_or_else(|| {
                crate::Error::InvalidImage("ext4: extent index node has no entries".into())
            })?
            .child_block()?;

        // The new child to splice into this node (a fresh leaf when this is
        // a depth-1 node, or a fresh sibling bubbled up from below) along
        // with how many metadata blocks its creation cost.
        let (new_child, child_meta) = if node_depth == 1 {
            // Children are leaves. Try the rightmost leaf in place first.
            self.track_extent_leaf_block(rightmost, inode_no);
            let leaf_bytes = self.staged_block_bytes(dev, rightmost)?;
            let (_, mut leaf_runs) = extent::decode_leaf_block(&leaf_bytes[..bs as usize])?;
            let extended = if let Some(last) = leaf_runs.last_mut() {
                last.physical + last.len as u64 == new_phys as u64
                    && (last.logical + last.len as u32) == new_logical
                    && last.len < extent::MAX_LEN_PER_EXTENT
                    && {
                        last.len += 1;
                        true
                    }
            } else {
                false
            };
            if extended || leaf_runs.len() < per {
                if !extended {
                    leaf_runs.push(extent::ExtentRun {
                        logical: new_logical,
                        len: 1,
                        physical: new_phys as u64,
                    });
                }
                let img = extent::encode_leaf_block(&leaf_runs, bs, csum_tail)?;
                self.update_staged_block(rightmost, img);
                return Ok(NodeAppend::Done(0));
            }
            // Rightmost leaf is full → spawn a new leaf for the extent.
            let new_leaf_phys = self.alloc_data_block()?;
            let new_run = extent::ExtentRun {
                logical: new_logical,
                len: 1,
                physical: new_phys as u64,
            };
            let img = extent::encode_leaf_block(&[new_run], bs, csum_tail)?;
            self.push_data_block(new_leaf_phys, img);
            self.track_extent_leaf_block(new_leaf_phys, inode_no);
            (
                extent::ExtentIdx {
                    block: new_logical,
                    leaf: new_leaf_phys as u64,
                },
                1,
            )
        } else {
            // Children are index blocks → recurse into the rightmost one.
            match self.append_into_node(
                dev,
                inode_no,
                rightmost,
                node_depth - 1,
                new_logical,
                new_phys,
            )? {
                NodeAppend::Done(meta) => return Ok(NodeAppend::Done(meta)),
                NodeAppend::NewSibling { idx, meta } => (idx, meta),
            }
        };

        // Splice `new_child` into this node, or split it when full.
        if indices.len() < per {
            indices.push(new_child);
            let img = extent::encode_idx_block(&indices, bs, csum_tail, node_depth)?;
            self.update_staged_block(node_phys, img);
            self.track_extent_leaf_block(node_phys, inode_no);
            return Ok(NodeAppend::Done(child_meta));
        }
        // This node is full → allocate a sibling at the same depth holding
        // just the new child, and hand it up for the parent to link in.
        let sib_phys = self.alloc_data_block()?;
        let sib_img = extent::encode_idx_block(&[new_child], bs, csum_tail, node_depth)?;
        self.push_data_block(sib_phys, sib_img);
        self.track_extent_leaf_block(sib_phys, inode_no);
        Ok(NodeAppend::NewSibling {
            idx: extent::ExtentIdx {
                block: new_child.block,
                leaf: sib_phys as u64,
            },
            meta: child_meta + 1,
        })
    }

    /// Append `new_phys` (at logical block `new_logical`) to an ext2/3
    /// inode using direct + single-indirect block pointers. Allocates an
    /// indirect block on demand (returning 1 in that case so the caller
    /// folds it into `blocks_512`).
    fn append_indirect_block(
        &mut self,
        dev: &mut dyn BlockDevice,
        inode_no: u32,
        new_logical: u32,
        new_phys: u32,
    ) -> Result<u32> {
        let bs = self.layout.block_size;
        let ptrs_per_block = bs / 4;
        let n_direct = constants::N_DIRECT as u32;
        if new_logical < n_direct {
            self.patch_inode(dev, inode_no, |i| {
                i.block[new_logical as usize] = new_phys;
            })?;
            return Ok(0);
        }
        let single_off = new_logical - n_direct;
        if single_off >= ptrs_per_block {
            return Err(crate::Error::Unsupported(format!(
                "ext: directory grew past single-indirect capacity at logical block {new_logical}"
            )));
        }
        // Locate (or allocate) the single-indirect block.
        let inode_copy = *self.staged_inode(inode_no).unwrap();
        let (ind_blk, meta_added) = match inode_copy.block[constants::IDX_INDIRECT] {
            0 => {
                let blk = self.alloc_data_block()?;
                self.patch_inode(dev, inode_no, |i| {
                    i.block[constants::IDX_INDIRECT] = blk;
                })?;
                // Initialise the indirect block to all zeros (the holes
                // pattern); the slot we're about to write is the only
                // non-zero entry initially.
                self.push_data_block(blk, vec![0u8; bs as usize]);
                (blk, 1u32)
            }
            existing => {
                self.ensure_block_staged(dev, existing)?;
                (existing, 0u32)
            }
        };
        let ind_pos = self
            .data_block_pos(ind_blk)
            .expect("ensure_block_staged staged it");
        let ind_buf = &mut self.data_blocks[ind_pos].1;
        let off = single_off as usize * 4;
        ind_buf[off..off + 4].copy_from_slice(&new_phys.to_le_bytes());
        Ok(meta_added)
    }

    /// Mutate an inode in place. If the inode isn't already in the staged
    /// cache, reads it from disk first so the mutation is preserved across
    /// the next flush.
    fn patch_inode<F: FnOnce(&mut Inode)>(
        &mut self,
        dev: &mut dyn BlockDevice,
        ino: u32,
        f: F,
    ) -> Result<()> {
        self.ensure_inode_staged(dev, ino)?;
        let i = self
            .staged_inode_mut(ino)
            .expect("ensure_inode_staged guarantees the inode is present");
        f(i);
        Ok(())
    }

    /// Ensure inode `ino` is in the staged write set, fetching from disk if
    /// not. No-op if already staged. Refuses a handle left stale by
    /// a replay: most changes to an existing inode start here.
    pub(crate) fn ensure_inode_staged(
        &mut self,
        dev: &mut dyn BlockDevice,
        ino: u32,
    ) -> Result<()> {
        self.check_not_stale_after_replay()?;
        if self.inode_idx.contains_key(&ino) {
            return Ok(());
        }
        let inode = self.read_inode(dev, ino)?;
        self.push_inode(ino, inode);
        Ok(())
    }

    /// Ensure block `blk` is in the staged write set, fetching from disk
    /// if not. No-op if already staged.
    fn ensure_block_staged(&mut self, dev: &mut dyn BlockDevice, blk: u32) -> Result<()> {
        self.check_not_stale_after_replay()?;
        if self.data_block_idx.contains_key(&blk) {
            return Ok(());
        }
        let mut buf = vec![0u8; self.layout.block_size as usize];
        self.read_block(dev, blk, &mut buf)?;
        self.push_data_block(blk, buf);
        Ok(())
    }

    /// Reserve the next available inode. Inode `N` lives in group
    /// `(N-1) / inodes_per_group` at bitmap bit `(N-1) % inodes_per_group`.
    ///
    /// `next_inode` is only a scan cursor: every candidate is tested
    /// against the inode bitmap before being handed out, so an opened
    /// image whose live inodes are interleaved with freed slots (or whose
    /// later groups already hold inodes) never gets a live inode
    /// overwritten. The scan runs `next_inode..=inodes_count` first and
    /// wraps to `first_ino..next_inode` so freed slots are reused.
    fn alloc_inode(&mut self) -> Result<u32> {
        self.check_not_stale_after_replay()?;
        let first = self.sb.first_ino.max(1);
        let last = self.layout.inodes_count;
        let cursor = self.next_inode.clamp(first, last.saturating_add(1));
        if let Some(ino) = self.scan_free_inode(cursor, last) {
            return Ok(ino);
        }
        if let Some(ino) = self.scan_free_inode(first, cursor.saturating_sub(1)) {
            return Ok(ino);
        }
        // An autogrow volume appends a group (inodes come with groups)
        // and retries; the new group's inodes are all free.
        if self.autogrow_for_inodes()? {
            return self.alloc_inode();
        }
        Err(crate::Error::Unsupported(format!(
            "ext: out of inodes (max {})",
            self.layout.inodes_count
        )))
    }

    /// Find, mark and return the first inode in `lo..=hi` whose bitmap
    /// bit is clear; advances `next_inode` past it. `None` when the
    /// range is fully allocated.
    fn scan_free_inode(&mut self, lo: u32, hi: u32) -> Option<u32> {
        let ipg = self.layout.inodes_per_group;
        let mut ino = lo;
        while ino <= hi {
            let g = ((ino - 1) / ipg) as usize;
            let idx = (ino - 1) % ipg;
            let bm = &self.groups[g].inode_bitmap;
            // Skip a fully-allocated byte in one step.
            if idx.is_multiple_of(8) && bm[(idx / 8) as usize] == 0xFF && ino + 7 <= hi {
                ino += 8;
                continue;
            }
            if !test_bit(bm, idx) {
                set_bit(&mut self.groups[g].inode_bitmap, idx);
                self.groups[g].dirty = true;
                self.next_inode = ino + 1;
                return Some(ino);
            }
            ino += 1;
        }
        None
    }

    /// Which block group owns `ino`. Inode numbers are 1-based, so the
    /// group is `(ino - 1) / inodes_per_group`.
    fn inode_group(&self, ino: u32) -> usize {
        ((ino - 1) / self.layout.inodes_per_group) as usize
    }

    /// Charge one directory to `ino`'s own block group. `bg_used_dirs_count`
    /// is per-descriptor: e2fsck recounts it group by group, and the kernel
    /// reads it in the Orlov allocator when placing a new directory. Sending
    /// every directory to group 0 both fails that check and is the only way
    /// to overflow the `u16` — counted per group it is bounded by
    /// `inodes_per_group`.
    fn bump_used_dirs(&mut self, ino: u32) {
        let g = self.inode_group(ino);
        self.groups[g].desc.used_dirs_count += 1;
        self.groups[g].dirty = true;
    }

    /// Release one directory from `ino`'s own block group.
    fn drop_used_dirs(&mut self, ino: u32) {
        let g = self.inode_group(ino);
        self.groups[g].dirty = true;
        let d = &mut self.groups[g].desc;
        d.used_dirs_count = d.used_dirs_count.saturating_sub(1);
    }

    /// Allocate a single data block. Scans groups in order and returns the
    /// first free data block, so callers get contiguous runs within a group
    /// (good for extent coalescing) and spill into later groups when a group
    /// fills up.
    pub(crate) fn alloc_data_block(&mut self) -> Result<u32> {
        // A stale bitmap would hand out blocks the replay put in use.
        self.check_not_stale_after_replay()?;
        self.check_block_granular_bitmaps()?;
        let first = self.alloc_group_hint.min(self.layout.groups.len());
        for gi in first..self.layout.groups.len() {
            let layout_g = self.layout.groups[gi];
            let start_rel = layout_g.data_start - layout_g.start_block;
            let group_blocks = layout_g.end_block - layout_g.start_block + 1;
            // Resume from the per-group cursor (clamped to the data area)
            // instead of rescanning from bit 0 every call — the original
            // linear scan was O(allocated) per call and dominated the
            // 100 k-file repack profile (~35 % of total Ir).
            let cursor = self.groups[gi].next_free_block_bit.max(start_rel);
            if cursor < group_blocks {
                let g = &self.groups[gi];
                let (bitmap, held) = (&g.block_bitmap, g.held.as_deref());
                let held_byte = |i: usize| held.map_or(0, |h| h[i]);
                let mut bit = cursor;
                while bit < group_blocks {
                    // Step over a fully-allocated (or held) byte at once.
                    if bit.is_multiple_of(8)
                        && bit + 8 <= group_blocks
                        && bitmap[(bit / 8) as usize] | held_byte((bit / 8) as usize) == 0xFF
                    {
                        bit += 8;
                        continue;
                    }
                    if !test_bit(bitmap, bit) && !held.is_some_and(|h| test_bit(h, bit)) {
                        self.keep_committed_bitmap(gi);
                        let g = &mut self.groups[gi];
                        set_bit(&mut g.block_bitmap, bit);
                        g.next_free_block_bit = bit + 1;
                        g.dirty = true;
                        return Ok(layout_g.start_block + bit);
                    }
                    bit += 1;
                }
                // No free bit at-or-past the cursor — mark the group
                // exhausted so the next call skips straight past it (a
                // flush that releases held blocks rewinds it).
                self.groups[gi].next_free_block_bit = group_blocks;
            }
            if gi == self.alloc_group_hint {
                self.alloc_group_hint = gi + 1;
            }
        }
        // An autogrow volume lengthens its last group (or appends one)
        // and retries; the growth always adds free data blocks.
        if self.autogrow_for_blocks()? {
            return self.alloc_data_block();
        }
        Err(crate::Error::Unsupported(
            "ext: filesystem has no free data blocks".into(),
        ))
    }

    /// Allocate a block for a file's block map: an extent-tree node or an
    /// indirect block. Takes a free block if there is one. Only when the
    /// volume has none does it fall back to a block the open transaction
    /// freed and holds back, and only after that does it let an autogrow
    /// volume grow. A shrink frees the old map before it builds the new
    /// one, so it finds room on a full volume without growing it.
    ///
    /// A map block is staged, not written: the block's old owner keeps its
    /// contents until the flush. A flush that goes through the journal then
    /// commits both changes at once; one too large for the journal writes
    /// in place (see [`Self::commit_journal_and_checkpoint`]) and is not
    /// atomic for this block either.
    pub(crate) fn alloc_map_block(&mut self) -> Result<u32> {
        // Checked here too: the fallback below must not hand out a held
        // block when the first attempt was refused for this reason.
        self.check_not_stale_after_replay()?;
        let autogrow = self.autogrow.take();
        let free = self.alloc_data_block();
        self.autogrow = autogrow;
        if free.is_ok() {
            return free;
        }
        match self.take_held_block() {
            Some(blk) => Ok(blk),
            None => self.alloc_data_block(),
        }
    }

    /// Mark and return the first block the open transaction freed and
    /// holds back.
    fn take_held_block(&mut self) -> Option<u32> {
        for (g, layout_g) in self.groups.iter_mut().zip(&self.layout.groups) {
            let Some(held) = g.held.as_deref() else {
                continue;
            };
            let end = layout_g.end_block - layout_g.start_block + 1;
            let mut bit = layout_g.data_start - layout_g.start_block;
            while bit < end {
                let byte = (bit / 8) as usize;
                if held[byte] & !g.block_bitmap[byte] == 0 {
                    // Nothing held back in this byte: step over it.
                    bit = (bit / 8 + 1) * 8;
                } else if test_bit(held, bit) && !test_bit(&g.block_bitmap, bit) {
                    set_bit(&mut g.block_bitmap, bit);
                    g.dirty = true;
                    return Some(layout_g.start_block + bit);
                } else {
                    bit += 1;
                }
            }
        }
        None
    }

    /// Whether a block freed now must be held back from file data until
    /// the next flush: only once the volume has a committed state that a
    /// journal transaction is protecting (not during the first flush
    /// after a format, which writes everything in place).
    fn holds_freed_blocks(&self) -> bool {
        !self.bootstrap && (self.has_journal() || self.ext_journal.is_some())
    }

    /// Keep a copy of group `gi`'s block bitmap as the last commit left
    /// it. Called before each change the open transaction makes to the
    /// bitmap; only the first one after a flush copies it (see
    /// [`GroupState::held`]).
    fn keep_committed_bitmap(&mut self, gi: usize) {
        if self.groups[gi].held.is_none() && self.holds_freed_blocks() {
            let g = &mut self.groups[gi];
            g.held = Some(g.block_bitmap.clone());
        }
    }

    /// After a failed flush: its transaction may have reached the log
    /// before the error, so the blocks it allocated may be in use in the
    /// committed state. Hold them back too until a flush lands.
    fn hold_blocks_in_use(&mut self) {
        for g in &mut self.groups {
            if let Some(held) = g.held.as_mut() {
                for (h, b) in held.iter_mut().zip(&g.block_bitmap) {
                    *h |= b;
                }
            }
        }
    }

    /// How many blocks the open transaction has freed and holds back:
    /// free in the bitmap, but not handed out for file data until the
    /// next flush has landed (see [`Self::flush`]). Always 0 on a volume
    /// without a journal.
    pub fn held_block_count(&self) -> u64 {
        let mut n = 0u64;
        for g in &self.groups {
            if let Some(held) = g.held.as_deref() {
                for (h, b) in held.iter().zip(&g.block_bitmap) {
                    n += u64::from((h & !b).count_ones());
                }
            }
        }
        n
    }

    /// Count the blocks [`Self::alloc_data_block`] can hand out without
    /// growing the volume, stopping at the end of the first group in
    /// which the count reaches `want`. It looks where the allocator
    /// looks, from its cursors on, so with room ahead it reads little
    /// more of the bitmaps than `want` bits.
    fn allocatable_blocks(&self, want: u64) -> u64 {
        let mut n = 0u64;
        let first = self.alloc_group_hint.min(self.layout.groups.len());
        for gi in first..self.layout.groups.len() {
            let layout_g = self.layout.groups[gi];
            let group_blocks = layout_g.end_block - layout_g.start_block + 1;
            let g = &self.groups[gi];
            let (bitmap, held) = (&g.block_bitmap, g.held.as_deref());
            let mut bit = g
                .next_free_block_bit
                .max(layout_g.data_start - layout_g.start_block);
            while bit < group_blocks {
                if bit.is_multiple_of(8) && bit + 8 <= group_blocks {
                    let byte = (bit / 8) as usize;
                    let used = bitmap[byte] | held.map_or(0, |h| h[byte]);
                    n += u64::from(used.count_zeros());
                    bit += 8;
                } else {
                    if !test_bit(bitmap, bit) && !held.is_some_and(|h| test_bit(h, bit)) {
                        n += 1;
                    }
                    bit += 1;
                }
            }
            if n >= want {
                break;
            }
        }
        n
    }

    /// Whether an operation about to allocate up to `need` blocks should
    /// have the open transaction committed first: there are fewer than
    /// `need` blocks to hand out, and blocks this transaction freed that
    /// only a commit releases. Never true on a volume that holds nothing
    /// back (no journal, or still in the flush of its format), nor in a
    /// transaction that has freed nothing, and those two are all it
    /// looks at there.
    pub(crate) fn should_commit_before_allocating(&self, need: u64) -> bool {
        self.holds_freed_blocks()
            && !self.freed_blocks.is_empty()
            && self.allocatable_blocks(need) < need
            && self.held_block_count() > 0
    }

    /// Commit the open transaction if that is what gives an operation
    /// about to allocate up to `need` blocks its room (see
    /// [`Self::should_commit_before_allocating`]). Linux does the same
    /// when an allocation fails while a transaction holds freed blocks
    /// (`ext4_should_retry_alloc`): it forces a commit and tries again.
    ///
    /// Only for the start of an operation, before it has allocated or
    /// staged anything: the commit is then the flush its caller could
    /// have issued between two operations. In the middle of one it would
    /// commit an inode that no directory names yet, or blocks that no
    /// inode maps. On a volume that grows on demand this comes before
    /// the growth, which would otherwise leave the freed blocks unused.
    ///
    /// `need` may be more than the operation ends up allocating. The
    /// cost of that is a commit that was not needed, on a volume that
    /// is nearly full.
    fn commit_before_allocating(&mut self, dev: &mut dyn BlockDevice, need: u64) -> Result<()> {
        if self.should_commit_before_allocating(need) {
            // A handle left stale by a replay is refused by the flush.
            self.flush(dev)?;
        }
        Ok(())
    }

    /// At most how many blocks a file of `data_blocks` data blocks takes
    /// together with its block map and the directory entry naming it.
    /// The map is counted at one extent per block, which also covers the
    /// indirect blocks of an ext2/3 file.
    pub(crate) fn blocks_to_allocate_for(&self, data_blocks: u64) -> u64 {
        let per_leaf = u64::from((self.layout.block_size - 12) / 12).max(1);
        data_blocks + data_blocks.div_ceil(per_leaf) + NEW_ENTRY_BLOCKS
    }

    /// Refuse to use the block bitmaps on a `bigalloc` volume, where
    /// they (and the descriptors' free counts) are in clusters. Everything
    /// here that allocates, frees or counts indexes them by block, which
    /// on such a volume is the wrong bit or past the bitmap's end.
    /// [`Self::check_writable`] already keeps the `Filesystem` entry
    /// points off such a volume; this covers the inherent ones.
    fn check_block_granular_bitmaps(&self) -> Result<()> {
        if self.sb.is_bigalloc() {
            return Err(crate::Error::Unsupported(
                "ext: not modifying a volume with bigalloc: fstool can read it but does \
                 not maintain cluster bitmaps"
                    .into(),
            ));
        }
        Ok(())
    }

    fn recompute_free_counts(&mut self) {
        // Cluster-granular bitmaps: the counts on disk stay as they are
        // (see `check_block_granular_bitmaps`).
        if self.sb.is_bigalloc() {
            return;
        }
        let mut total_free_blocks = 0u64;
        let mut total_free_inodes = 0u64;
        for (i, g) in self.layout.groups.iter().enumerate() {
            let group_blocks = g.end_block - g.start_block + 1;
            let used_blocks = popcount_bits(&self.groups[i].block_bitmap, 0, group_blocks);
            let free_blocks = group_blocks - used_blocks;
            let used_inodes = popcount_bits(
                &self.groups[i].inode_bitmap,
                0,
                self.layout.inodes_per_group,
            );
            let free_inodes = self.layout.inodes_per_group - used_inodes;
            let d = &mut self.groups[i].desc;
            if d.free_blocks_count != free_blocks as u16
                || d.free_inodes_count != free_inodes as u16
            {
                d.free_blocks_count = free_blocks as u16;
                d.free_inodes_count = free_inodes as u16;
                self.groups[i].dirty = true;
            }
            total_free_blocks += free_blocks as u64;
            total_free_inodes += free_inodes as u64;
        }
        self.sb.free_blocks_count = total_free_blocks as u32;
        self.sb.free_inodes_count = total_free_inodes as u32;
    }

    /// Write all staged state to the device. Primary superblock is written
    /// **last** to maintain the "torn write → unmountable, not corrupt"
    /// invariant. When the filesystem has a JBD2 journal the metadata
    /// updates ride a real journal transaction (descriptor + data + commit);
    /// otherwise they go straight to the device (ext2 path).
    fn flush_metadata(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        // A volume that grew since the last flush must have its device
        // cover the new groups before their metadata lands there.
        self.autogrow_sync_dev(dev)?;
        // Stamp dir-block checksum tails into `data_blocks` before we
        // serialise the metadata image set; the journal must carry the
        // checksum-stamped versions.
        self.stamp_dir_block_checksums()?;
        self.prepare_group_descs();

        // Build the block-aligned metadata image set: every full-block
        // write that flush would emit (bitmaps, GDTs, inode-table blocks,
        // staged dir / extent leaf / indirect blocks). Excludes the
        // primary and backup superblocks: those are written outside the
        // journal as the final step.
        let images = self.collect_metadata_images(dev)?;

        // Initial format flush ("bootstrap") writes every block directly
        // — the journal SB itself is in `images` and has no prior on-disk
        // state to stay consistent with. Subsequent flushes on an image
        // that carries a journal go through the JBD2 commit/checkpoint
        // path so a crash mid-flush leaves a replayable transaction in
        // the log instead of a torn metadata block.
        if self.ext_journal.is_some() && !self.bootstrap {
            self.commit_external_journal(dev, &images)?;
        } else if self.has_journal() && !self.bootstrap {
            self.commit_journal_and_checkpoint(dev, &images)?;
        } else {
            write_block_images(dev, &images, self.layout.block_size)?;
        }

        // Backup SB copies and the primary SB. The primary SB is the very
        // last write to preserve the "torn write → unmountable, not
        // corrupt" invariant.
        self.write_superblocks(dev)?;
        dev.sync()?;

        // Subsequent flushes (e.g. from open_file_rw) ride the journal.
        self.bootstrap = false;
        // Every group's superblock backup is on disk now.
        self.autogrow_mark_flushed();

        // Inode-table tails zeroed in this flush are zeroed for good, and
        // every group's bitmaps / descriptor now match the disk.
        for g in &mut self.groups {
            if g.desc.flags & group::BG_INODE_ZEROED != 0 {
                g.zero_itable_from = None;
            }
            g.dirty = false;
        }
        // The frees are committed: their blocks may take file data now.
        for (gi, g) in self.groups.iter_mut().enumerate() {
            if g.held.take().is_some() {
                g.next_free_block_bit = 0;
                self.alloc_group_hint = self.alloc_group_hint.min(gi);
            }
        }
        self.gdt_ctx = Some(self.current_gdt_ctx());
        self.dirty_inodes.clear();

        // The staged dir / extent leaf / indirect data blocks have
        // landed on disk; drop them so the next flush only journals
        // genuine new edits (not stale snapshots from before this
        // flush). `self.inodes` is kept around — open file handles
        // assume their inode stays staged across `sync` calls.
        self.data_blocks.clear();
        self.data_block_idx.clear();
        self.dir_blocks.clear();
        self.dir_block_set.clear();
        self.extent_leaf_blocks.clear();
        self.dx_root_blocks.clear();
        self.dx_node_blocks.clear();
        Ok(())
    }

    /// Bring every group descriptor's checksum-era fields up to date
    /// before the GDT is serialised: `bg_itable_unused` (inode slots at
    /// the end of the table that have never been used — must never
    /// undercount a live inode, or e2fsck / lazy-init treat it as free)
    /// and `BG_INODE_ZEROED` for groups whose never-zeroed table tail
    /// this flush is about to write as zeros. A no-op without
    /// group-descriptor checksums, where neither field is defined.
    fn prepare_group_descs(&mut self) {
        if !self.has_group_desc_csum() {
            return;
        }
        let ipg = self.layout.inodes_per_group;
        // Groups this flush writes an inode into (the same set
        // `collect_metadata_images` emits table blocks for).
        let mut touched = vec![false; self.groups.len()];
        for ino in &self.dirty_inodes {
            let (g, _) = self.inode_location(*ino);
            touched[g as usize] = true;
        }
        for (gi, g) in self.groups.iter_mut().enumerate() {
            let before = g.desc.encode();
            let last_used = last_set_bit(&g.inode_bitmap, ipg);
            let used = last_used.map_or(0, |b| b + 1);
            g.desc.itable_unused = (ipg - used).min(u16::MAX as u32) as u16;
            if touched[gi] && g.zero_itable_from.is_some() {
                g.desc.flags |= group::BG_INODE_ZEROED;
            }
            // Never write a descriptor that still claims an uninitialised
            // bitmap: the bitmaps we flush are the real ones.
            g.desc.flags &= !(group::BG_BLOCK_UNINIT | group::BG_INODE_UNINIT);
            if g.desc.encode() != before {
                g.dirty = true;
            }
        }
    }

    /// Stamp every staged metadata block's CRC32C tail in place: regular
    /// dir blocks (12-byte trailing dirent + CRC), extent-tree leaf
    /// blocks (4-byte `ext4_extent_tail`), and HTree dx_root blocks
    /// (8-byte `dx_tail` covering only the in-use prefix). No-op when
    /// `metadata_csum` is off. Called by [`flush_metadata`] before the
    /// journal commit so the journaled image matches what the checkpoint
    /// phase writes to each block's home location.
    fn stamp_dir_block_checksums(&mut self) -> Result<()> {
        if !self.has_metadata_csum() {
            return Ok(());
        }
        let seed = self.csum_seed();
        // Index every tag list by block number once. Looking each staged
        // block up with a linear `find` over the tag lists (and then over
        // `inodes` for the owner's generation) made this flush step
        // O(staged blocks x tagged blocks): quadratic on a large build.
        // `or_insert` keeps the first tag per block, which is what the
        // old `find` returned.
        use std::collections::HashMap;
        let mut dx_roots: HashMap<u32, (u32, u16)> = HashMap::new();
        for &(b, ino, count) in &self.dx_root_blocks {
            dx_roots.entry(b).or_insert((ino, count));
        }
        let mut dx_nodes: HashMap<u32, (u32, u16)> = HashMap::new();
        for &(b, ino, count) in &self.dx_node_blocks {
            dx_nodes.entry(b).or_insert((ino, count));
        }
        let mut dirs: HashMap<u32, u32> = HashMap::with_capacity(self.dir_blocks.len());
        for &(b, ino) in &self.dir_blocks {
            dirs.entry(b).or_insert(ino);
        }
        let leaves = &self.extent_leaf_blocks;
        let inodes = &self.inodes;
        let inode_idx = &self.inode_idx;
        let generation_of = |ino: u32| -> u32 {
            inode_idx
                .get(&ino)
                .map(|&p| inodes[p].1.generation)
                .unwrap_or(0)
        };
        for (blk, bytes) in &mut self.data_blocks {
            // dx_root: distinct csum layout (dt_tail at the very end,
            // covers only `count_offset + count * 8` bytes from the
            // start). Check this BEFORE the generic dir_blocks lookup
            // because dx_root blocks aren't tagged in dir_blocks.
            if let Some(&(owner_ino, count)) = dx_roots.get(blk) {
                let c = htree::compute_dx_csum(
                    csum::raw_update,
                    seed,
                    owner_ino,
                    generation_of(owner_ino),
                    bytes,
                    htree::DX_ROOT_HEADER_LEN,
                    count as usize,
                );
                htree::stamp_dx_csum(bytes, c);
                continue;
            }
            // dx_node: same csum scheme but smaller header (12 bytes
            // for the fake dirent vs 32 for dx_root's `.`/`..`/info).
            if let Some(&(owner_ino, count)) = dx_nodes.get(blk) {
                let c = htree::compute_dx_csum(
                    csum::raw_update,
                    seed,
                    owner_ino,
                    generation_of(owner_ino),
                    bytes,
                    htree::DX_NODE_HEADER_LEN,
                    count as usize,
                );
                htree::stamp_dx_csum(bytes, c);
                continue;
            }
            if let Some(&dir_ino) = dirs.get(blk) {
                let n = bytes.len();
                let c = csum::dir_block(seed, dir_ino, generation_of(dir_ino), &bytes[..n - 12]);
                bytes[n - 4..].copy_from_slice(&c.to_le_bytes());
                continue;
            }
            if let Some(&owner_ino) = leaves.get(blk) {
                // The checksum immediately follows eh_max records.
                // A 2 KiB block has another four bytes after the CRC.
                let header = extent::decode_header(bytes)?;
                let tail = 12 + 12 * usize::from(header.max);
                if tail + 4 > bytes.len() {
                    return Err(crate::Error::InvalidImage(
                        "ext: extent header leaves no room for checksum".into(),
                    ));
                }
                let c =
                    csum::extent_tail(seed, owner_ino, generation_of(owner_ino), &bytes[..tail]);
                bytes[tail..tail + 4].copy_from_slice(&c.to_le_bytes());
            }
        }
        Ok(())
    }

    /// Register `blk` as an extent-tree leaf block owned by `inode_no`.
    /// At flush time the per-block `ext4_extent_tail` CRC32C is stamped
    /// against this inode's number + generation. Idempotent.
    pub(crate) fn track_extent_leaf_block(&mut self, blk: u32, inode_no: u32) {
        self.extent_leaf_blocks.entry(blk).or_insert(inode_no);
    }

    /// Reverse of [`track_extent_leaf_block`]: drop the record so a freed
    /// leaf block is no longer stamped on flush.
    pub(crate) fn untrack_extent_leaf_block(&mut self, blk: u32) {
        self.extent_leaf_blocks.remove(&blk);
    }

    /// Build the block-aligned metadata image set (block_no, full-block
    /// bytes). Includes bitmaps (every group), GDT blocks (every backup
    /// group + group 0), inode-table blocks (each block patched with all
    /// staged inodes whose slot falls inside it), and staged data blocks
    /// (dir / extent leaf / indirect). Does NOT include superblocks.
    fn collect_metadata_images(&self, dev: &mut dyn BlockDevice) -> Result<Vec<(u32, Vec<u8>)>> {
        let bs = self.layout.block_size as u64;
        let mut out: Vec<(u32, Vec<u8>)> = Vec::new();

        // Build encoded GDT (same content for every group's copy). With
        // metadata_csum each descriptor's bg_checksum + bitmap checksums
        // are stamped here.
        let desc_size = self.layout.desc_size;
        let with_csum = self.has_metadata_csum();
        let seed = self.csum_seed();
        let bbm_len = (self.layout.blocks_per_group / 8) as usize;
        let ibm_len = (self.layout.inodes_per_group / 8) as usize;
        let mut gdt = vec![0u8; self.layout.gdt_blocks as usize * bs as usize];
        for (i, g) in self.groups.iter().enumerate() {
            let off = i * desc_size;
            let desc = &mut gdt[off..off + desc_size];
            desc[..constants::GROUP_DESC_SIZE].copy_from_slice(&g.desc.encode());
            if with_csum {
                let bbm_full = csum::bitmap(seed, &g.block_bitmap[..bbm_len]);
                let ibm_full = csum::bitmap(seed, &g.inode_bitmap[..ibm_len]);
                let bbm_lo = bbm_full as u16;
                let ibm_lo = ibm_full as u16;
                desc[0x18..0x1A].copy_from_slice(&bbm_lo.to_le_bytes());
                desc[0x1A..0x1C].copy_from_slice(&ibm_lo.to_le_bytes());
                if desc_size >= 64 {
                    let bbm_hi = (bbm_full >> 16) as u16;
                    let ibm_hi = (ibm_full >> 16) as u16;
                    desc[0x38..0x3A].copy_from_slice(&bbm_hi.to_le_bytes());
                    desc[0x3A..0x3C].copy_from_slice(&ibm_hi.to_le_bytes());
                }
                let bg = csum::group_desc(seed, i as u32, desc);
                desc[0x1E..0x20].copy_from_slice(&bg.to_le_bytes());
            } else if self.has_gdt_csum() {
                // `uninit_bg` without `metadata_csum`: CRC16 over the
                // descriptor. Leaving it stale (as this used to) made the
                // kernel refuse the group and e2fsck rewrite every
                // descriptor on an image mke2fs made with uninit_bg.
                let bg = csum::group_desc_crc16(&self.sb.uuid, i as u32, desc);
                desc[0x1E..0x20].copy_from_slice(&bg.to_le_bytes());
            }
        }

        // Every copy of each GDT block holding a dirty group's descriptor
        // (the SB backups are handled by write_superblocks), then the
        // dirty groups' bitmaps. A clean group's descriptor and bitmaps
        // are byte-for-byte what the last flush left on disk.
        let all_dirty = self.gdt_ctx != Some(self.current_gdt_ctx());
        let descs_per_block = (bs as usize / desc_size).max(1);
        let mut gdt_dirty = vec![false; self.layout.gdt_blocks as usize];
        for (i, g) in self.groups.iter().enumerate() {
            if (all_dirty || g.dirty)
                && let Some(d) = gdt_dirty.get_mut(i / descs_per_block)
            {
                *d = true;
            }
        }
        for (i, chunk) in gdt.chunks(bs as usize).enumerate() {
            if !gdt_dirty.get(i).copied().unwrap_or(true) {
                continue;
            }
            for blk in self.layout.gdt_block_locations(i as u32) {
                out.push((blk, chunk.to_vec()));
            }
        }
        for (i, g) in self.layout.groups.iter().enumerate() {
            if !all_dirty && !self.groups[i].dirty {
                continue;
            }
            out.push((g.block_bitmap, self.groups[i].block_bitmap.clone()));
            out.push((g.inode_bitmap, self.groups[i].inode_bitmap.clone()));
        }

        // Inode-table blocks: group staged inodes by their containing
        // table block, then RMW each block.
        let inode_size = self.layout.inode_size as u64;
        let inodes_per_block = (bs / inode_size) as u32;
        let mut by_block: std::collections::BTreeMap<u32, Vec<(u32, &Inode)>> =
            std::collections::BTreeMap::new();
        // Groups whose never-zeroed inode-table tail must be written as
        // zeros in this flush (see `GroupState::zero_itable_from`): every
        // table block from the recorded index up is emitted zeroed, and
        // staged inodes in that range are laid over zeros instead of the
        // on-disk garbage.
        let mut zero_tail: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
        // Each group's tail is registered once, not once per staged inode
        // (which cost inodes x table blocks map inserts).
        let mut tail_groups: std::collections::HashSet<u32> = std::collections::HashSet::new();
        for (ino, inode) in &self.inodes {
            if !self.dirty_inodes.contains(ino) {
                // Unchanged since the last flush wrote it.
                continue;
            }
            let (group, idx_in_group) = self.inode_location(*ino);
            let table_block = self.layout.groups[group as usize].inode_table;
            let block_off = idx_in_group / inodes_per_block;
            let blk = table_block + block_off;
            by_block.entry(blk).or_default().push((*ino, inode));
            if let Some(from) = self.groups[group as usize].zero_itable_from
                && tail_groups.insert(group)
            {
                for k in from..self.layout.inode_table_blocks {
                    zero_tail.insert(table_block + k, k);
                }
            }
        }
        // RMW: each block starts from its current on-disk content — unless
        // it sits in a never-zeroed table tail, in which case it starts
        // from zeros. We avoid touching staged data_blocks here because
        // inode-table blocks are not staged in `data_blocks` (only dirs /
        // extent leaves / indirects are). Runs of consecutive table blocks
        // that need reading are fetched with one device read each.
        let blocks: Vec<(u32, Vec<(u32, &Inode)>)> = by_block.into_iter().collect();
        let needs_read: Vec<bool> = blocks
            .iter()
            .map(|(blk, _)| zero_tail.remove(blk).is_none())
            .collect();
        let bsz = bs as usize;
        let mut run_buf: Vec<u8> = Vec::new();
        let mut i = 0usize;
        while i < blocks.len() {
            let start = blocks[i].0;
            let mut j = i + 1;
            if needs_read[i] {
                while j < blocks.len()
                    && j - i < METADATA_IO_RUN_BLOCKS
                    && needs_read[j]
                    && start.checked_add((j - i) as u32) == Some(blocks[j].0)
                {
                    j += 1;
                }
                run_buf.resize((j - i) * bsz, 0);
                dev.read_at(start as u64 * bs, &mut run_buf)?;
            }
            for (k, (blk, slots)) in blocks[i..j].iter().enumerate() {
                let mut buf = if needs_read[i] {
                    run_buf[k * bsz..(k + 1) * bsz].to_vec()
                } else {
                    vec![0u8; bsz]
                };
                for &(ino, inode) in slots {
                    let (_, idx_in_group) = self.inode_location(ino);
                    let inblock_idx = idx_in_group % inodes_per_block;
                    let off = (inblock_idx as u64 * inode_size) as usize;
                    let slot = &mut buf[off..off + inode_size as usize];
                    self.encode_inode_into(ino, inode, slot);
                }
                out.push((*blk, buf));
            }
            i = j;
        }
        // Remaining never-zeroed tail blocks with no staged inode of
        // their own still get zeroed.
        for blk in zero_tail.into_keys() {
            out.push((blk, vec![0u8; bs as usize]));
        }

        // Staged data blocks (directories, extent leaves, indirect blocks).
        // These are already block-sized in `data_blocks`. Dir-block
        // checksums are already stamped (stamp_dir_block_checksums).
        for (blk, bytes) in &self.data_blocks {
            out.push((*blk, bytes.clone()));
        }

        // De-duplicate by block number, keeping the latest write per block
        // (a later entry wins). This matters when, e.g., an inode-table
        // block is also staged as a generic data block (shouldn't happen
        // today, but the guard is cheap and keeps the journal payload
        // free of duplicates).
        let mut seen: std::collections::BTreeMap<u32, Vec<u8>> = std::collections::BTreeMap::new();
        for (blk, bytes) in out {
            seen.insert(blk, bytes);
        }
        Ok(seen.into_iter().collect())
    }

    /// Write the GDT + bitmap + inode + data-block updates as a single
    /// JBD2 transaction, fsync, then checkpoint by writing the same blocks
    /// to their target FS locations.
    fn commit_journal_and_checkpoint(
        &mut self,
        dev: &mut dyn BlockDevice,
        images: &[(u32, Vec<u8>)],
    ) -> Result<()> {
        let jino = self.sb.journal_inum;
        if jino == 0 {
            return Err(self.unattached_external_journal_error());
        }
        let bs = self.layout.block_size;

        if images.is_empty() {
            // Nothing to journal; SB will still be written by the caller.
            return Ok(());
        }

        // Read journal SB and inode. The journal SB may be staged in
        // `data_blocks` (first flush after format) — consult that cache
        // before falling back to the device.
        let journal_inode = self.read_inode(dev, jino)?;
        jbd2::check_journal_map(self, dev, &journal_inode)?;
        let jsb_phys = self.file_block(dev, &journal_inode, 0)?;
        if jsb_phys == 0 {
            return Err(crate::Error::InvalidImage(
                "ext: journal block 0 unmapped".into(),
            ));
        }
        let mut jsb_buf = vec![0u8; bs as usize];
        self.read_block(dev, jsb_phys, &mut jsb_buf)?;
        let jsb = jbd2::JournalSuperblock::decode(&jsb_buf)?;
        if jsb.blocksize != bs {
            return Err(crate::Error::InvalidImage(format!(
                "ext: journal blocksize {} != FS blocksize {bs}",
                jsb.blocksize
            )));
        }
        // The transaction goes at `s_first` and must fit `s_first..s_maxlen`
        // (below); both have to describe a ring inside the journal.
        jsb.check_ring(journal_inode.file_size() / bs as u64)?;
        // `s_start != 0` means the log holds committed transactions that
        // have not been checkpointed to their home blocks — the image
        // crashed, or was detached mid-commit. We lay our transaction
        // down at `s_first` and then stamp the journal clean, which
        // destroys those records *and* leaves the half-applied metadata
        // they were going to repair. Nothing here can merge the two, so
        // refuse: `Ext::replay_pending_journal` (what the CLI and the
        // repack path call, and what `open_file_rw` does for itself)
        // recovers the log first and resets `s_start` (or, without
        // `needs_recovery`, discards a log that is only a leftover).
        if jsb.start != 0 {
            return Err(crate::Error::InvalidImage(format!(
                "ext: journal has unreplayed transactions (s_start = {}); \
                 call Ext::replay_pending_journal before flushing",
                jsb.start
            )));
        }

        // A single transaction can never exceed the journal ring. When the
        // metadata set is larger than the journal can hold — the bulk
        // build / populate case (e.g. a directory with 100k entries dirties
        // thousands of inode-table + directory blocks at once) — there is
        // no way to journal it, and no concurrent mount to stay consistent
        // with, so write the metadata directly and leave the journal clean.
        // mke2fs / genext2fs produce exactly this (empty journal) for a
        // freshly-populated image.
        let avail = jsb.maxlen.saturating_sub(jsb.first) as usize;
        // Tags per descriptor in the format the log actually has: a
        // journal the kernel switched to 64-bit / checksum-v3 fits fewer
        // than the classic 8-byte tags.
        let incompat = jbd2::LogFormat::from_jsb(&jsb_buf).incompat;
        let first_cap = jbd2::tag_capacity_for(incompat, bs, true);
        let next_cap = jbd2::tag_capacity_for(incompat, bs, false);
        let n_descs = if images.len() <= first_cap {
            1
        } else {
            1 + (images.len() - first_cap).div_ceil(next_cap)
        };
        let need = n_descs + images.len() + 1;
        if need > avail {
            write_block_images(dev, images, bs)?;
            return Ok(());
        }

        // Build payload list.
        let blocks: Vec<jbd2::JournalBlock> = images
            .iter()
            .map(|(blk, bytes)| jbd2::JournalBlock {
                fs_block: *blk,
                bytes: bytes.clone(),
            })
            .collect();

        // Pick the next tid and the start of the log ring. Path A v1 only
        // writes one transaction at a time, starting at `s_first`; the
        // ring isn't reused mid-flush.
        let tid = jsb.sequence;
        let start_idx = jsb.first;
        let _next_idx = jbd2::write_transaction(
            self,
            dev,
            &mut jbd2::JournalTarget::Inode(journal_inode),
            &mut jsb_buf,
            &jsb,
            start_idx,
            tid,
            &blocks,
            self.sb.wtime as u64,
            0,
        )?;
        dev.sync()?;

        // Now stamp s_start + s_sequence so a crash from here on yields
        // a replayable journal: replay will see this exact transaction
        // and re-apply it.
        jbd2::set_start(&mut jsb_buf, start_idx);
        jbd2::set_sequence(&mut jsb_buf, tid);
        dev.write_at(jsb_phys as u64 * bs as u64, &jsb_buf)?;
        dev.sync()?;

        // Before touching any home block, flag the image as needing
        // recovery, as the external-journal commit does: the kernel
        // replays a dirty log only when `needs_recovery` is set (without
        // it, it wipes the log), and `fstool settle` and read-only opens
        // look at the same flag. A crash in the checkpoint below would
        // otherwise leave its half-written blocks with the log that
        // repairs them thrown away.
        self.set_on_disk_recover_flag(dev)?;
        dev.sync()?;

        // Checkpoint: write each block image to its FS-home location.
        write_block_images(dev, images, bs)?;
        dev.sync()?;

        // Mark the journal clean: s_start = 0, s_sequence = tid + 1. A
        // future open sees a clean journal and skips replay. The caller's
        // superblock write clears `needs_recovery`.
        jbd2::set_start(&mut jsb_buf, 0);
        jbd2::set_sequence(&mut jsb_buf, tid.wrapping_add(1));
        dev.write_at(jsb_phys as u64 * bs as u64, &jsb_buf)?;
        self.sb.feature_incompat &= !constants::feature::INCOMPAT_RECOVER;
        Ok(())
    }

    /// The descriptor-encoding inputs [`Self::gdt_ctx`] tracks.
    fn current_gdt_ctx(&self) -> GdtCtx {
        (
            self.csum_seed(),
            self.sb.uuid,
            self.has_metadata_csum(),
            self.has_gdt_csum(),
            self.layout.desc_size,
        )
    }

    /// Write every group's superblock copy (primary and any backups).
    /// Called as the final phase of `flush_metadata` so a torn write of
    /// the primary leaves the on-disk state mountable from a backup.
    fn write_superblocks(&self, dev: &mut dyn BlockDevice) -> Result<()> {
        let bs = self.layout.block_size as u64;
        for (i, g) in self.layout.groups.iter().enumerate() {
            if g.has_superblock && i != 0 {
                let mut sb_copy = self.sb.clone();
                sb_copy.block_group_nr = i as u16;
                dev.write_at(g.start_block as u64 * bs, &self.encode_sb(&sb_copy))?;
            }
        }
        dev.write_at(SUPERBLOCK_OFFSET, &self.encode_sb(&self.sb))?;
        Ok(())
    }

    /// Whether the filesystem has a JBD2 journal (`COMPAT_HAS_JOURNAL`)
    /// AND it's not an external journal device.
    fn has_journal(&self) -> bool {
        self.sb.feature_compat & constants::feature::COMPAT_HAS_JOURNAL != 0
            && self.sb.feature_incompat & constants::feature::INCOMPAT_JOURNAL_DEV == 0
    }

    /// Encode an inode into its full on-disk slot (`inode_size` bytes,
    /// pre-filled with the current on-disk contents): the 128-byte base
    /// is always rewritten; bytes `128..` come from the recorded tail for
    /// inodes created this session and are otherwise left as read from
    /// disk. With `metadata_csum` the CRC32C is then computed the way
    /// the kernel's `ext4_inode_csum` does — over the *whole* slot with
    /// `i_checksum_lo` (0x7C) zeroed and, when `i_extra_isize` covers it,
    /// `i_checksum_hi` (0x82) zeroed too — and stored in both halves.
    /// Summing only the first 128 bytes, as this used to, produced a
    /// checksum the kernel rejects on every image with 256-byte inodes.
    fn encode_inode_into(&self, ino: u32, inode: &Inode, slot: &mut [u8]) {
        let base = inode.encode();
        slot[..inode::INODE_BASE_SIZE].copy_from_slice(&base);
        if let Some(tail) = self.inode_tails.get(&ino) {
            let n = tail.len().min(slot.len() - inode::INODE_BASE_SIZE);
            slot[inode::INODE_BASE_SIZE..inode::INODE_BASE_SIZE + n].copy_from_slice(&tail[..n]);
        }
        if self.has_metadata_csum() {
            stamp_inode_checksum(self.csum_seed(), ino, inode.generation, slot);
        }
    }

    /// Encode a superblock, stamping the CRC32C `s_checksum` field when the
    /// `metadata_csum` feature is set. Without the feature the field stays
    /// zero (the kernel ignores it).
    fn encode_sb(&self, sb: &Superblock) -> [u8; constants::SUPERBLOCK_SIZE] {
        let mut buf = sb.encode();
        if self.has_metadata_csum() {
            // s_checksum_type (offset 0x175) must be 1 (CRC32C) — the kernel
            // refuses to mount a metadata_csum FS otherwise. Set it before
            // computing the checksum so it's covered.
            buf[0x175] = 1;
            let c = csum::superblock(&buf);
            buf[1020..1024].copy_from_slice(&c.to_le_bytes());
        }
        buf
    }

    fn inode_location(&self, ino: u32) -> (u32, u32) {
        let g = (ino - 1) / self.layout.inodes_per_group;
        let idx = (ino - 1) % self.layout.inodes_per_group;
        (g, idx)
    }

    // ──────────────────────────── populate API ───────────────────────────
    //
    // These methods stage in-memory state (bitmaps, inode table, dir blocks)
    // and stream regular-file data straight to the device. Call
    // [`Ext::flush`] when done to persist the staged metadata.

    /// Create a regular file under `parent_ino` with the given name and
    /// metadata, streaming bytes from `src` straight to the device through a
    /// fixed-size buffer. The file is *never* fully resident in memory.
    pub fn add_file_to(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_ino: u32,
        name: &[u8],
        src: FileSource,
        meta: FileMeta,
    ) -> Result<u32> {
        self.check_not_stale_after_replay()?;
        let len = src.len()?;
        let (mut reader, _) = src.open()?;
        self.add_file_to_streaming(dev, parent_ino, name, &mut *reader, len, meta)
    }

    /// Like [`Self::add_file_to`] but pulls bytes from any [`std::io::Read`]
    /// instead of a [`FileSource`]. Useful when streaming from a borrowed
    /// reader (e.g. another filesystem's `open_file_reader`) where the
    /// `'static` lifetime in `FileSource::Reader` doesn't fit.
    pub fn add_file_to_streaming(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_ino: u32,
        name: &[u8],
        reader: &mut dyn std::io::Read,
        len: u64,
        meta: FileMeta,
    ) -> Result<u32> {
        self.check_parent_dir(dev, parent_ino)?;
        let bs = self.layout.block_size;
        self.check_not_stale_after_replay()?;
        // Cap at u32 logical blocks — this is well beyond the
        // triple-indirect addressing range at every block size we
        // emit (≈ 4 TiB at 4 KiB blocks), so a request past this is
        // already going to fail at `fill_block_pointers` anyway.
        // Catch it early with a clearer message.
        let n_data_blocks_u64 = len.div_ceil(bs as u64);
        if n_data_blocks_u64 > u32::MAX as u64 {
            return Err(crate::Error::Unsupported(format!(
                "ext: file of {len} bytes needs {n_data_blocks_u64} blocks (> u32::MAX)"
            )));
        }
        // The file's data is written as its blocks are allocated, before
        // the name is inserted: a name that cannot be inserted must be
        // refused first.
        self.check_dir_entry_fits(dev, parent_ino, name)?;
        // Nothing is allocated yet: the last point at which blocks freed
        // earlier in this transaction can be committed, and so reused.
        self.commit_before_allocating(dev, self.blocks_to_allocate_for(n_data_blocks_u64))?;
        // Files > 4 GiB ride the RO_COMPAT_LARGE_FILE layout: the
        // upper 32 bits of size live in i_size_high (the
        // `size_hi_or_dir_acl` field for regular files), and the
        // feature bit must be set so older readers refuse the FS
        // instead of silently truncating to the low 32 bits.
        if len > u32::MAX as u64 {
            self.sb.feature_ro_compat |= constants::feature::RO_COMPAT_LARGE_FILE;
        }

        // Inline-data fast path: files that fit in the inode's
        // i_block array don't need a data block at all. Reduces
        // small-file overhead from "1 inode + 1 data block" to "1
        // inode" — a 10-byte file goes from 4 KiB on disk to ~128.
        //
        // The on-disk contract: when `EXT4_INLINE_DATA_FL` is set
        // every such inode MUST carry a `system.data` xattr too (the
        // kernel uses its presence as the "this inode is inline-data"
        // probe; e2fsck enforces it). The xattr's value holds any
        // overflow beyond i_block's 60 bytes — for files ≤ 60 bytes
        // we stamp an empty value to satisfy the invariant.
        const INLINE_CAP: u64 = 60;
        if self.has_inline_data() && len <= INLINE_CAP {
            let mut payload = [0u8; INLINE_CAP as usize];
            reader.read_exact(&mut payload[..len as usize])?;
            let (idx, suffix) = xattr::name_index_and_suffix(INLINE_DATA_XATTR);
            let tail = self.inode_tail_with_xattr(idx, suffix, &[])?;
            let ino = self.alloc_inode()?;
            let mut inode = Inode::regular(
                len as u32,
                meta.mode & 0o7777,
                meta.uid,
                meta.gid,
                meta.mtime,
            );
            inode.flags |= constants::EXT4_INLINE_DATA_FL;
            inode.blocks_512 = 0;
            // Pack the data into i_block (60 bytes = 15 × 4-byte slots).
            for (i, slot) in inode.block.iter_mut().enumerate() {
                let off = i * 4;
                *slot = u32::from_le_bytes(payload[off..off + 4].try_into().unwrap());
            }
            if let Err(e) =
                self.add_entry_to_dir_block_for(dev, parent_ino, name, ino, constants::DENT_REG)
            {
                self.free_inode(ino);
                return Err(e);
            }
            self.push_inode(ino, inode);
            // Stamp the marker xattr *inside* the inode's extended area
            // (`format_with` guarantees `inode_size >= 256`). The kernel's
            // inline-data probe only looks at in-inode xattrs, so an
            // external xattr block would leave the file unreadable on
            // Linux. Value is empty for files that fit entirely in
            // i_block; for > 60 bytes (deferred — see the cap above) it
            // would hold bytes 60..end.
            self.set_inode_tail(ino, tail);
            self.sb.feature_compat |= constants::feature::COMPAT_EXT_ATTR;
            return Ok(ino);
        }

        let n_data_blocks = n_data_blocks_u64 as u32;

        let ino = self.alloc_inode()?;
        let mut inode = Inode::regular(
            // Low 32 bits; size_hi is stamped below for > 4 GiB files.
            len as u32,
            meta.mode & 0o7777,
            meta.uid,
            meta.gid,
            meta.mtime,
        );
        inode.set_file_size(len);

        // Stream through a fixed buffer of up to STREAM_CHUNK_BLOCKS
        // blocks (the file is never fully resident in memory). Blocks are
        // allocated one by one in file order, exactly as a block-at-a-time
        // loop would, and each run of physically consecutive blocks in a
        // chunk lands with one device write. In sparse mode an all-zero
        // block becomes a hole: `data_blocks[i] == 0` means logical block
        // i is unallocated and reads back as zero. The final partial
        // block writes only the file's bytes, as before.
        let bsz = bs as usize;
        let chunk_cap = (n_data_blocks as usize).clamp(1, STREAM_CHUNK_BLOCKS);
        let mut buf = vec![0u8; bsz * chunk_cap];
        // A short source can advertise a much larger file than it supplies.
        let mut data_blocks = Vec::with_capacity((n_data_blocks as usize).min(65536));
        let mut remaining = len;
        let mut allocated_data = 0u32;
        let mut blocks_left = n_data_blocks as usize;
        let mut stream = || -> Result<u32> {
            while blocks_left > 0 {
                let nb = blocks_left.min(chunk_cap);
                let chunk_bytes = remaining.min((nb * bsz) as u64) as usize;
                let chunk = &mut buf[..nb * bsz];
                chunk[chunk_bytes..].fill(0);
                reader.read_exact(&mut chunk[..chunk_bytes])?;
                // Pending run: (first physical block, first block index in chunk).
                let mut run: Option<(u32, usize)> = None;
                for k in 0..nb {
                    let block = &chunk[k * bsz..(k + 1) * bsz];
                    let phys = if self.sparse && block.iter().all(|&b| b == 0) {
                        0
                    } else {
                        allocated_data += 1;
                        self.alloc_data_block()?
                    };
                    data_blocks.push(phys);
                    if phys != 0 {
                        // Record the block before a fallible device grow.
                        self.autogrow_sync_dev(dev)?;
                    }
                    let extends = matches!(run, Some((p, from)) if phys != 0
                        && p.checked_add((k - from) as u32) == Some(phys));
                    if !extends {
                        if let Some((p, from)) = run.take() {
                            let end = (k * bsz).min(chunk_bytes);
                            dev.write_at(p as u64 * bs as u64, &chunk[from * bsz..end])?;
                        }
                        if phys != 0 {
                            run = Some((phys, k));
                        }
                    }
                }
                if let Some((p, from)) = run {
                    dev.write_at(p as u64 * bs as u64, &chunk[from * bsz..chunk_bytes])?;
                }
                remaining -= chunk_bytes as u64;
                blocks_left -= nb;
            }
            debug_assert_eq!(remaining, 0);
            self.fill_block_pointers(ino, &mut inode, &data_blocks)
        };
        let allocated_meta_blocks = match stream() {
            Ok(count) => count,
            Err(e) => {
                // Out of room, or out of input: give back what the file had
                // taken, so the failure leaves no block or inode in use that
                // nothing owns.
                for &blk in data_blocks.iter().filter(|&&b| b != 0) {
                    self.free_block(blk);
                }
                self.free_inode(ino);
                return Err(e);
            }
        };
        inode.blocks_512 = (allocated_data + allocated_meta_blocks) * (bs / 512);

        if let Err(e) =
            self.add_entry_to_dir_block_for(dev, parent_ino, name, ino, constants::DENT_REG)
        {
            self.free_inode_blocks(dev, &inode)?;
            self.free_inode(ino);
            return Err(e);
        }
        self.push_new_inode(ino, inode);
        Ok(ino)
    }

    /// Create a subdirectory under `parent_ino`. Allocates one data block
    /// holding "." / "..", patches the parent's link count.
    pub fn add_dir_to(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_ino: u32,
        name: &[u8],
        meta: FileMeta,
    ) -> Result<u32> {
        self.check_parent_dir(dev, parent_ino)?;
        let bs = self.layout.block_size;
        self.check_not_stale_after_replay()?;
        self.check_dir_entry_fits(dev, parent_ino, name)?;
        self.commit_before_allocating(dev, self.blocks_to_allocate_for(1))?;
        let ino = self.alloc_inode()?;
        let blk = match self.alloc_data_block() {
            Ok(b) => b,
            Err(e) => {
                self.free_inode(ino);
                return Err(e);
            }
        };
        let mut inode = Inode::directory(bs, meta.mode & 0o7777, meta.uid, meta.gid, meta.mtime);
        // For ext4, encode the single data block as an inline extent tree;
        // for ext2/3, store the block number directly in i_block[0].
        if matches!(self.kind, FsKind::Ext4) {
            self.fill_block_pointers_extent(ino, &mut inode, &[blk])?;
        } else {
            inode.block[0] = blk;
        }
        inode.blocks_512 = bs / 512;
        // Growing the parent may need a second block. Only stage the
        // child once the parent has room for its name.
        if let Err(e) =
            self.add_entry_to_dir_block_for(dev, parent_ino, name, ino, constants::DENT_DIR)
        {
            self.free_block(blk);
            self.free_inode(ino);
            return Err(e);
        }
        let csum_tail = self.has_metadata_csum();
        let with_filetype = self.has_filetype();
        let block_bytes =
            dir::make_initial_dir_block(ino, parent_ino, bs, with_filetype, csum_tail);
        self.push_data_block(blk, block_bytes);
        self.track_dir_block(blk, ino);
        self.push_new_inode(ino, inode);
        self.bump_used_dirs(ino);

        self.patch_inode(dev, parent_ino, |i| i.links_count += 1)?;
        Ok(ino)
    }

    /// Like [`Self::add_dir_to`] but pre-allocates `n_blocks` data blocks
    /// for the new directory's body, wired into the inode in one shot.
    /// Use this when the caller knows the destination directory's child
    /// count up front (e.g. repack walking a source directory): a
    /// contiguous run from the sequential allocator coalesces into a
    /// single extent, side-stepping the per-grow extent-tree mutations
    /// and keeping the dir at depth-0 even with many entries.
    ///
    /// `n_blocks` must be at least 1. If the caller under-estimates,
    /// the streaming `add_entry_to_dir_block_for` growth path takes over
    /// naturally — this is a hint, not a hard limit.
    pub fn add_dir_to_with_blocks(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_ino: u32,
        name: &[u8],
        meta: FileMeta,
        n_blocks: u32,
    ) -> Result<u32> {
        self.check_parent_dir(dev, parent_ino)?;
        self.check_dir_entry_fits(dev, parent_ino, name)?;
        let n_blocks = n_blocks.max(1);
        self.check_not_stale_after_replay()?;
        let bs = self.layout.block_size;
        let csum_tail = self.has_metadata_csum();
        let with_filetype = self.has_filetype();
        let (ino, inode, blocks) = self.reserve_directory(dev, parent_ino, name, meta, n_blocks)?;

        // First block: "." / ".."; all trailing blocks: empty placeholder
        // so the linear-scan reader sees well-formed dir blocks.
        let head = dir::make_initial_dir_block(ino, parent_ino, bs, with_filetype, csum_tail);
        self.push_data_block(blocks[0], head);
        self.track_dir_block(blocks[0], ino);
        for &blk in &blocks[1..] {
            self.push_data_block(blk, dir::make_empty_dir_block(bs, csum_tail));
            self.track_dir_block(blk, ino);
        }
        self.push_new_inode(ino, inode);
        self.bump_used_dirs(ino);

        self.patch_inode(dev, parent_ino, |i| i.links_count += 1)?;
        Ok(ino)
    }

    /// Reserve and link a multi-block directory before laying out the
    /// directory records. No fallible I/O is needed to stage them after
    /// this returns. An allocation failure leaves the parent unchanged.
    fn reserve_directory(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent: u32,
        name: &[u8],
        meta: FileMeta,
        count: u32,
    ) -> Result<(u32, Inode, Vec<u32>)> {
        let bs = self.layout.block_size;
        let size = bs.checked_mul(count).ok_or_else(|| {
            crate::Error::Unsupported("ext: directory size exceeds 32 bits".into())
        })?;
        self.commit_before_allocating(dev, self.blocks_to_allocate_for(count.into()))?;
        let ino = self.alloc_inode()?;
        let mut blocks = Vec::with_capacity(count.min(65536) as usize);
        let mut inode = Inode::directory(size, meta.mode & 0o7777, meta.uid, meta.gid, meta.mtime);
        let allocated = (|| {
            for _ in 0..count {
                blocks.push(self.alloc_data_block()?);
            }
            self.fill_block_pointers(ino, &mut inode, &blocks)
        })();
        let maps = match allocated {
            Ok(n) => n,
            Err(err) => {
                for block in blocks {
                    self.free_block(block);
                }
                self.free_inode(ino);
                return Err(err);
            }
        };
        inode.blocks_512 = (count + maps) * (bs / 512);
        if let Err(err) =
            self.add_entry_to_dir_block_for(dev, parent, name, ino, constants::DENT_DIR)
        {
            self.free_inode_blocks(dev, &inode)?;
            self.free_inode(ino);
            return Err(err);
        }
        Ok((ino, inode, blocks))
    }

    /// Like [`Self::add_dir_to_with_blocks`] but builds an HTree-indexed
    /// directory: block 0 becomes a `dx_root` pointing at K leaf
    /// blocks, the new inode carries `EXT4_INDEX_FL`, and later
    /// `add_entry_to_dir_block_for` calls hash each name and route to
    /// the matching leaf (preserving lookup-by-hash order).
    ///
    /// `expected_names` is the full list of names the caller will add
    /// under this directory — needed up front so we can hash each one
    /// and partition them into leaves. Names that don't end up being
    /// added still cost an unused tail-slack byte or two in their
    /// leaf, but the writer doesn't care; conversely, names added that
    /// weren't predicted still fit because every entry is hash-routed
    /// to a leaf with available room.
    ///
    /// Ext2/Ext3 don't support HTree; calling this on a non-ext4
    /// instance returns `Unsupported`.
    pub fn add_dir_indexed(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_ino: u32,
        name: &[u8],
        meta: FileMeta,
        expected_names: &[&[u8]],
    ) -> Result<u32> {
        self.check_not_stale_after_replay()?;
        if !matches!(self.kind, FsKind::Ext4) {
            return Err(crate::Error::Unsupported(
                "ext: HTree (DIR_INDEX) requires ext4".into(),
            ));
        }
        self.check_parent_dir(dev, parent_ino)?;
        self.check_dir_entry_fits(dev, parent_ino, name)?;
        let bs = self.layout.block_size;
        let csum_tail = self.has_metadata_csum();
        let with_filetype = self.has_filetype();
        let usable = dir::usable_dir_len(bs, csum_tail);

        // Hash every expected name, sort, then bucket by byte budget
        // (87.5% target fill so post-creation appends have slack).
        let mut hashes: Vec<(u32, usize)> = expected_names
            .iter()
            .enumerate()
            .map(|(i, n)| (self.dir_hash(n), i))
            .collect();
        hashes.sort_by_key(|(h, _)| *h);

        // Only the boundary hash of each leaf is used below. The first
        // leaf always exists, even when no names were supplied as hints.
        let mut leaf_first_hash = vec![0];
        let mut current_bytes: usize = 0;
        let cap = usable.saturating_sub(usable / 8);
        for (hash, idx) in hashes {
            let need = dir::min_rec_len(expected_names[idx].len());
            if current_bytes + need > cap && current_bytes != 0 {
                leaf_first_hash.push(hash);
                current_bytes = 0;
            }
            current_bytes += need;
        }
        let n_leaves = leaf_first_hash.len();

        let root_limit = htree::dx_root_limit(bs, csum_tail);
        let node_limit = htree::dx_node_limit(bs, csum_tail);

        // Decide tree shape:
        //   indirect_levels = 0 — dx_root entries point at leaves.
        //                         Cap: root_limit leaves.
        //   indirect_levels = 1 — dx_root entries point at dx_nodes,
        //                         dx_node entries point at leaves.
        //                         Cap: root_limit * node_limit leaves.
        let (indirect_levels, n_nodes) = if n_leaves <= root_limit {
            (0u8, 0usize)
        } else {
            // Partition leaves across as few dx_nodes as possible,
            // each holding up to `node_limit` leaves.
            let need_nodes = n_leaves.div_ceil(node_limit);
            if need_nodes > root_limit {
                return Err(crate::Error::Unsupported(format!(
                    "ext: HTree dir {:?} needs {n_leaves} leaves, exceeds the depth-1 cap \
                     (root_limit={root_limit} * node_limit={node_limit} = {}); depth >= 2 \
                     not implemented",
                    String::from_utf8_lossy(name),
                    root_limit * node_limit
                )));
            }
            (1u8, need_nodes)
        };

        let total_blocks = 1 + n_nodes + n_leaves; // dx_root + dx_nodes + leaves
        let (ino, mut inode, blocks) =
            self.reserve_directory(dev, parent_ino, name, meta, total_blocks as u32)?;
        inode.flags |= constants::EXT4_INDEX_FL;

        // Logical-block layout (for the inode's view of the dir body):
        //   [0]               dx_root
        //   [1 .. 1+n_nodes]  dx_nodes (only when indirect_levels = 1)
        //   [1+n_nodes ..]    leaves
        let nodes_start_logical: u32 = 1;
        let leaves_start_logical: u32 = (1 + n_nodes) as u32;

        if indirect_levels == 0 {
            // Single-level: dx_root entries map directly to leaves.
            // Slot 0 is the countlimit (with leftmost leaf in its
            // block field); slots 1..n carry (hash, leaf_logical_blk).
            let mut entries: Vec<htree::DxEntry> = Vec::with_capacity(n_leaves);
            entries.push(htree::DxEntry {
                hash: htree::pack_countlimit(root_limit as u16, n_leaves as u16),
                block: leaves_start_logical,
            });
            for (i, &h) in leaf_first_hash.iter().enumerate().skip(1) {
                entries.push(htree::DxEntry {
                    hash: h,
                    block: leaves_start_logical + i as u32,
                });
            }
            let dx_root_buf = htree::make_dx_root_block(
                ino,
                parent_ino,
                bs,
                htree::DX_HASH_HALF_MD4,
                0,
                &entries,
                with_filetype,
                csum_tail,
            );
            self.push_data_block(blocks[0], dx_root_buf);
            self.dx_root_blocks.push((blocks[0], ino, n_leaves as u16));
        } else {
            // Two-level: dx_root entries map to dx_nodes; dx_node
            // entries map to leaves. We chunk leaves into groups of
            // `node_limit`, one group per dx_node.
            let mut leaf_idx = 0usize;
            let mut node_first_hashes: Vec<u32> = Vec::with_capacity(n_nodes);
            for node_i in 0..n_nodes {
                let chunk_start = leaf_idx;
                let chunk_end = (chunk_start + node_limit).min(n_leaves);
                let chunk_len = chunk_end - chunk_start;
                node_first_hashes.push(leaf_first_hash[chunk_start]);

                // dx_node entries: countlimit + (chunk_len - 1) real slots.
                let mut node_entries: Vec<htree::DxEntry> = Vec::with_capacity(chunk_len);
                node_entries.push(htree::DxEntry {
                    hash: htree::pack_countlimit(node_limit as u16, chunk_len as u16),
                    block: leaves_start_logical + chunk_start as u32,
                });
                for off in 1..chunk_len {
                    node_entries.push(htree::DxEntry {
                        hash: leaf_first_hash[chunk_start + off],
                        block: leaves_start_logical + (chunk_start + off) as u32,
                    });
                }
                let node_buf = htree::make_dx_node_block(bs, &node_entries, csum_tail);
                let phys = blocks[(nodes_start_logical as usize) + node_i];
                self.push_data_block(phys, node_buf);
                self.dx_node_blocks.push((phys, ino, chunk_len as u16));

                leaf_idx = chunk_end;
            }

            // dx_root: slot 0 is countlimit pointing at the first
            // dx_node; slots 1..n point at subsequent dx_nodes.
            let mut root_entries: Vec<htree::DxEntry> = Vec::with_capacity(n_nodes);
            root_entries.push(htree::DxEntry {
                hash: htree::pack_countlimit(root_limit as u16, n_nodes as u16),
                block: nodes_start_logical,
            });
            for (i, &h) in node_first_hashes.iter().enumerate().skip(1) {
                root_entries.push(htree::DxEntry {
                    hash: h,
                    block: nodes_start_logical + i as u32,
                });
            }
            let dx_root_buf = htree::make_dx_root_block(
                ino,
                parent_ino,
                bs,
                htree::DX_HASH_HALF_MD4,
                1,
                &root_entries,
                with_filetype,
                csum_tail,
            );
            self.push_data_block(blocks[0], dx_root_buf);
            self.dx_root_blocks.push((blocks[0], ino, n_nodes as u16));
        }

        // Leaves start empty; the router fills them as entries arrive.
        for i in 0..n_leaves {
            let blk = blocks[(leaves_start_logical as usize) + i];
            self.push_data_block(blk, dir::make_empty_dir_block(bs, csum_tail));
            self.track_dir_block(blk, ino);
        }

        self.push_new_inode(ino, inode);
        self.bump_used_dirs(ino);

        self.patch_inode(dev, parent_ino, |i| i.links_count += 1)?;
        Ok(ino)
    }

    /// Resolve a name to the logical block index of its HTree leaf.
    /// Walks dx_root → (dx_node)* → leaf, picking the rightmost
    /// dx_entry whose hash is ≤ the target hash at each level (with
    /// the countlimit slot serving as the implicit "leftmost"
    /// catch-all for hashes that precede the first real boundary).
    fn dx_route_logical_leaf(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_inode: u32,
        name: &[u8],
    ) -> Result<u32> {
        let inode_copy = *self.staged_inode(dir_inode).unwrap();
        let n_blocks = inode_copy.size.div_ceil(self.layout.block_size);
        // The index is read from disk and not trusted: every block it
        // names must be a mapped block of this directory, past the root
        // (and the node it came through). A hole would otherwise resolve
        // to physical block 0 and be staged and written as a directory
        // block, and a route back to the root or a node would append the
        // entry into the index itself.
        let checked = |this: &Self, dev: &mut dyn BlockDevice, logical: u32, node: u32| {
            if logical == 0 || logical == node || logical >= n_blocks {
                return Err(crate::Error::InvalidImage(format!(
                    "ext4: HTree of dir {dir_inode} routes to logical block {logical} \
                     (directory has {n_blocks}, root 0, index node {node})"
                )));
            }
            let phys = this.file_block(dev, &inode_copy, logical)?;
            if phys == 0 {
                return Err(crate::Error::InvalidImage(format!(
                    "ext4: HTree of dir {dir_inode} routes to unmapped logical block {logical}"
                )));
            }
            Ok(phys)
        };
        // Read dx_root from logical block 0.
        let dx_root_blk = self.file_block(dev, &inode_copy, 0)?;
        if dx_root_blk == 0 {
            return Err(crate::Error::InvalidImage(format!(
                "ext4: HTree root of dir {dir_inode} is unmapped"
            )));
        }
        self.ensure_block_staged(dev, dx_root_blk)?;
        let root_buf = self.data_blocks[self
            .data_block_pos(dx_root_blk)
            .expect("ensure_block_staged staged it")]
        .1
        .clone();
        // dx_root_info: hash_version at offset 28, indirect_levels at 30.
        let indirect_levels = root_buf[30];
        let hash = self.dir_hash_for_index(root_buf[28], name)?;

        // Walk dx_root's dx_entry table to pick the child (leaf or
        // dx_node, depending on indirect_levels).
        let next_logical = dx_lookup_logical(&root_buf, htree::DX_ROOT_HEADER_LEN, hash)?;

        if indirect_levels == 0 {
            checked(self, dev, next_logical, 0)?;
            return Ok(next_logical);
        }
        if indirect_levels != 1 {
            return Err(crate::Error::Unsupported(format!(
                "ext4: HTree indirect_levels={indirect_levels} not supported (writer caps at 1)"
            )));
        }
        // Depth-1: next_logical is the logical block of a dx_node.
        // Read it and walk its dx_entry table to find the leaf.
        let dx_node_phys = checked(self, dev, next_logical, 0)?;
        self.ensure_block_staged(dev, dx_node_phys)?;
        let node_buf = self.data_blocks[self
            .data_block_pos(dx_node_phys)
            .expect("ensure_block_staged staged it")]
        .1
        .clone();
        let leaf_logical = dx_lookup_logical(&node_buf, htree::DX_NODE_HEADER_LEN, hash)?;
        checked(self, dev, leaf_logical, next_logical)?;
        Ok(leaf_logical)
    }

    /// Create a symbolic link. Targets shorter than 60 bytes are stored inline in
    /// `i_block[0..15]` (the "fast symlink" optimization — no data block
    /// allocated, blocks_512 stays at zero). Longer targets get a data block.
    pub fn add_symlink_to(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_ino: u32,
        name: &[u8],
        target: &[u8],
        meta: FileMeta,
    ) -> Result<u32> {
        self.check_parent_dir(dev, parent_ino)?;
        let bs = self.layout.block_size;
        let max = (bs as usize - 1).min(4095);
        if target.is_empty() || target.contains(&0) || target.len() > max {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: symlink target must contain 1 to {max} non-NUL bytes"
            )));
        }
        self.check_dir_entry_fits(dev, parent_ino, name)?;
        self.check_not_stale_after_replay()?;
        self.commit_before_allocating(dev, self.blocks_to_allocate_for(1))?;
        let ino = self.alloc_inode()?;
        let mut inode = Inode::symlink(
            target.len() as u32,
            meta.mode & 0o7777,
            meta.uid,
            meta.gid,
            meta.mtime,
        );

        // Fast symlink: the target lives in i_block (60 bytes = 15 × 4).
        // The bound is strict. ext stores no "inline or not" flag — the
        // reader infers it from size alone, and Linux's
        // `ext4_inode_is_fast_symlink()` tests `i_size < 60`. A 60-byte
        // target packed inline therefore reads back as a symlink with no
        // data blocks and an out-of-line size, which e2fsck rejects
        // ("Symlink … is invalid") and the kernel refuses to look up
        // ("invalid fast symlink length 60"). 59 inlines, 60 gets a block.
        const FAST_MAX: usize = 60;
        if target.len() < FAST_MAX {
            // Pack target bytes into i_block array.
            let mut packed = [0u8; FAST_MAX];
            packed[..target.len()].copy_from_slice(target);
            for (i, slot) in inode.block.iter_mut().enumerate() {
                let off = i * 4;
                *slot = u32::from_le_bytes(packed[off..off + 4].try_into().unwrap());
            }
            // blocks_512 stays 0; no data block.
        } else {
            // Slow symlink: target gets a data block.
            let blk = match self.alloc_data_block() {
                Ok(blk) => blk,
                Err(err) => {
                    self.free_inode(ino);
                    return Err(err);
                }
            };
            inode.block[0] = blk;
            inode.blocks_512 = bs / 512;
            let mut buf = vec![0u8; bs as usize];
            buf[..target.len()].copy_from_slice(target);
            if let Err(err) = self
                .autogrow_sync_dev(dev)
                .and_then(|()| dev.write_at(blk as u64 * bs as u64, &buf))
            {
                self.free_block(blk);
                self.free_inode(ino);
                return Err(err);
            }
        }

        if let Err(err) =
            self.add_entry_to_dir_block_for(dev, parent_ino, name, ino, constants::DENT_LNK)
        {
            if inode.blocks_512 != 0 {
                self.free_block(inode.block[0]);
            }
            self.free_inode(ino);
            return Err(err);
        }
        self.push_new_inode(ino, inode);
        Ok(ino)
    }

    /// Create a device node, FIFO, or socket. No data blocks are allocated;
    /// for char/block devices the major+minor are encoded into `i_block\[0\]`.
    #[allow(clippy::too_many_arguments)]
    pub fn add_device_to(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_ino: u32,
        name: &[u8],
        kind: DeviceKind,
        major: u32,
        minor: u32,
        meta: FileMeta,
    ) -> Result<u32> {
        self.check_parent_dir(dev, parent_ino)?;
        self.check_dir_entry_fits(dev, parent_ino, name)?;
        self.commit_before_allocating(dev, NEW_ENTRY_BLOCKS)?;
        let ino = self.alloc_inode()?;
        let special = match kind {
            DeviceKind::Char => SpecialKind::Char,
            DeviceKind::Block => SpecialKind::Block,
            DeviceKind::Fifo => SpecialKind::Fifo,
            DeviceKind::Socket => SpecialKind::Socket,
        };
        let inode = Inode::special(
            special,
            major,
            minor,
            meta.mode & 0o7777,
            meta.uid,
            meta.gid,
            meta.mtime,
        );
        let ft = match kind {
            DeviceKind::Char => constants::DENT_CHR,
            DeviceKind::Block => constants::DENT_BLK,
            DeviceKind::Fifo => constants::DENT_FIFO,
            DeviceKind::Socket => constants::DENT_SOCK,
        };
        if let Err(err) = self.add_entry_to_dir_block_for(dev, parent_ino, name, ino, ft) {
            self.free_inode(ino);
            return Err(err);
        }
        self.push_new_inode(ino, inode);
        Ok(ino)
    }

    /// Create a hard link to an existing inode: add `name` under
    /// `parent_ino` as a dirent pointing at `target_ino`, and bump
    /// `target_ino`'s `links_count`. No inode is allocated and no data
    /// is copied.
    ///
    /// Refuses to link a directory inode — POSIX disallows it and
    /// e2fsck would flag the result. Refuses targets whose mode is
    /// unset (already-freed or never-initialised inodes).
    pub fn add_link_to(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_ino: u32,
        name: &[u8],
        target_ino: u32,
    ) -> Result<()> {
        self.check_parent_dir(dev, parent_ino)?;
        self.ensure_inode_staged(dev, target_ino)?;
        let target = *self.staged_inode(target_ino).unwrap();
        let mode_type = target.mode & constants::S_IFMT;
        if mode_type == 0 {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: cannot hardlink to uninitialised inode {target_ino}"
            )));
        }
        if mode_type == constants::S_IFDIR {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: cannot hardlink to directory inode {target_ino} (POSIX disallows)"
            )));
        }
        let file_type = match mode_type {
            constants::S_IFREG => constants::DENT_REG,
            constants::S_IFLNK => constants::DENT_LNK,
            constants::S_IFCHR => constants::DENT_CHR,
            constants::S_IFBLK => constants::DENT_BLK,
            constants::S_IFIFO => constants::DENT_FIFO,
            constants::S_IFSOCK => constants::DENT_SOCK,
            _ => 0,
        };
        self.check_dir_entry_fits(dev, parent_ino, name)?;
        self.commit_before_allocating(dev, NEW_ENTRY_BLOCKS)?;
        if target.links_count == u16::MAX {
            return Err(crate::Error::InvalidArgument(
                "ext: too many hard links".into(),
            ));
        }
        self.add_entry_to_dir_block_for(dev, parent_ino, name, target_ino, file_type)?;
        self.patch_inode(dev, target_ino, |i| i.links_count += 1)?;
        Ok(())
    }

    /// Check whether a new file or directory could be inserted here,
    /// without allocating an inode, writing data or attaching a journal.
    /// Does not reserve space or guarantee success of the actual write.
    pub fn check_create_path(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<()> {
        self.check_writable()?;
        let (parent, name) = split_path(path.as_ref())?;
        let parent_ino = self.path_to_inode_cached(dev, parent.to_str().unwrap())?;
        self.check_parent_dir(dev, parent_ino)?;
        self.check_dir_entry_fits(dev, parent_ino, name.as_bytes())
    }

    /// Validate the target of a removal without changing the device.
    /// Useful before starting a new external-journal session.
    pub fn check_remove_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<()> {
        self.check_writable()?;
        self.removal_target(dev, path).map(|_| ())
    }

    fn removal_target(
        &self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<(u32, String, u32, Inode)> {
        self.check_not_stale_after_replay()?;
        let (parent, name) = split_path(std::path::Path::new(path))?;
        let parent_str = parent
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 path".into()))?;
        let parent_ino = self.path_to_inode(dev, parent_str)?;
        // An inline parent can be searched but not changed.
        self.check_parent_dir(dev, parent_ino)?;

        // Locate the target entry in the parent directory: a names-only
        // lookup (HTree-routed on an indexed directory), not a full
        // listing that read every sibling's inode.
        let target_ino = self
            .lookup_dir_entry(dev, parent_ino, name.as_bytes())?
            .ok_or_else(|| crate::Error::InvalidArgument(format!("ext: no such entry {name:?}")))?;
        let target = self.read_inode(dev, target_ino)?;
        let is_dir = target.mode & constants::S_IFMT == constants::S_IFDIR;
        if is_dir {
            reject_inline_dir(&target, target_ino)?;
            // Stop at the first live child. Checking for an empty
            // directory needs neither a name list nor any child inodes.
            let blocks = target
                .size
                .div_ceil(self.layout.block_size)
                .min(self.sb.blocks_count);
            let typed = self.has_filetype();
            self.for_each_dir_block(dev, &target, blocks, |_, _, mut data| {
                while !data.is_empty() {
                    let entry = dir::decode_entry(data, typed).ok_or_else(|| {
                        crate::Error::InvalidImage(format!(
                            "ext: invalid entry in directory inode {target_ino}"
                        ))
                    })?;
                    if entry.inode != 0 && !matches!(entry.name, b"." | b"..") {
                        return Err(crate::Error::InvalidArgument(format!(
                            "ext: directory {name:?} is not empty"
                        )));
                    }
                    data = &data[entry.rec_len..];
                }
                Ok(true)
            })?;
        }
        Ok((parent_ino, name, target_ino, target))
    }

    /// Remove the file / empty directory / symlink / device node at the
    /// absolute path `path`. Frees its inode and data blocks and unlinks it
    /// from its parent directory. A non-empty directory is rejected.
    pub fn remove_path(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<()> {
        let (parent_ino, name, target_ino, target) = self.removal_target(dev, path)?;
        let is_dir = target.mode & constants::S_IFMT == constants::S_IFDIR;

        // Unlink the dirent from the parent first; this is the
        // operation that's visible to other observers. Inode-side
        // cleanup follows.
        self.unlink_dir_entry(dev, parent_ino, name.as_bytes())?;

        if is_dir {
            // Removing a directory always frees its inode (POSIX dirs
            // can't be hardlinked outside ./.. so links_count is
            // always exactly 2 here). The parent's links_count drops
            // by 1 because the gone dir's ".." was a link back.
            self.free_inode_blocks(dev, &target)?;
            self.free_inode(target_ino);
            self.inodes.retain(|(i, _)| *i != target_ino);
            // `retain` shifted positions; rebuild before re-staging.
            self.rebuild_inode_idx();
            self.stage_freed_inode(target_ino);
            self.patch_inode(dev, parent_ino, |i| {
                i.links_count = i.links_count.saturating_sub(1);
            })?;
            self.drop_used_dirs(target_ino);
            return Ok(());
        }

        // Non-dir: hardlink-aware. Decrement links_count; only free
        // the inode and its data blocks when the last link is gone.
        if target.links_count > 1 {
            self.patch_inode(dev, target_ino, |i| {
                i.links_count = i.links_count.saturating_sub(1);
            })?;
        } else {
            self.free_inode_blocks(dev, &target)?;
            self.free_inode(target_ino);
            self.inodes.retain(|(i, _)| *i != target_ino);
            // `retain` shifted positions; rebuild before re-staging.
            self.rebuild_inode_idx();
            self.stage_freed_inode(target_ino);
        }
        Ok(())
    }

    /// Change the permission bits (low 12 bits of `i_mode`) of an
    /// existing inode. Preserves the file-type bits (`S_IFMT`).
    /// POSIX `chmod`.
    pub fn chmod(&mut self, dev: &mut dyn BlockDevice, ino: u32, mode_perms: u16) -> Result<()> {
        self.check_not_stale_after_replay()?;
        let new_perms = mode_perms & 0o7777;
        self.patch_inode(dev, ino, |i| {
            i.mode = (i.mode & constants::S_IFMT) | new_perms;
        })
    }

    /// Change the ownership (uid/gid) of an existing inode. POSIX
    /// `chown`. All 32 bits are kept: the high halves go to
    /// `osd2.l_i_uid_high` / `osd2.l_i_gid_high`.
    pub fn chown(&mut self, dev: &mut dyn BlockDevice, ino: u32, uid: u32, gid: u32) -> Result<()> {
        self.check_not_stale_after_replay()?;
        self.patch_inode(dev, ino, |i| {
            i.uid = uid;
            i.gid = gid;
        })
    }

    /// Stamp atime / mtime / ctime on an existing inode. POSIX
    /// `utimensat`. Each argument is a UNIX timestamp in seconds;
    /// passing `None` leaves that field unchanged. We don't yet
    /// store the nanosecond extension (`i_atime_extra` etc.).
    pub fn set_times(
        &mut self,
        dev: &mut dyn BlockDevice,
        ino: u32,
        atime: Option<u32>,
        mtime: Option<u32>,
        ctime: Option<u32>,
    ) -> Result<()> {
        self.check_not_stale_after_replay()?;
        self.patch_inode(dev, ino, |i| {
            if let Some(a) = atime {
                i.atime = a;
            }
            if let Some(m) = mtime {
                i.mtime = m;
            }
            if let Some(c) = ctime {
                i.ctime = c;
            }
        })
    }

    /// Truncate a regular file to `new_size` bytes. Grow: leaves a
    /// hole — no blocks are allocated until the file is actually
    /// written. Shrink: frees any data block past the new end and
    /// shrinks the inode's block list / extent tree to match.
    /// Only operates on regular files; returns `InvalidArgument` for
    /// dirs, symlinks, devices.
    pub fn truncate(&mut self, dev: &mut dyn BlockDevice, ino: u32, new_size: u64) -> Result<()> {
        self.check_not_stale_after_replay()?;
        self.forget_dir_fill(ino);
        self.invalidate_path_cache();
        let bs = self.layout.block_size;
        let new_blocks_u64 = new_size.div_ceil(bs as u64);
        if new_blocks_u64 > u32::MAX as u64 {
            return Err(crate::Error::Unsupported(format!(
                "ext: truncate target {new_size} bytes needs {new_blocks_u64} blocks (> u32::MAX)"
            )));
        }
        if new_size > u32::MAX as u64 {
            // Truncating an inode past 4 GiB requires LARGE_FILE; stamp
            // the feature on the SB so the result is well-formed.
            self.sb.feature_ro_compat |= constants::feature::RO_COMPAT_LARGE_FILE;
        }
        self.ensure_inode_staged(dev, ino)?;
        let inode = *self.staged_inode(ino).unwrap();
        let mode_type = inode.mode & constants::S_IFMT;
        if mode_type != constants::S_IFREG {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: truncate target inode {ino} is not a regular file (mode={:#o})",
                inode.mode
            )));
        }
        // `i_block` holds file bytes, not block pointers, for inline-data
        // inodes; walking it as a block map would free foreign blocks.
        rw::reject_inline_data(&inode, ino)?;
        let old_blocks = inode.file_size().div_ceil(bs as u64) as u32;
        let new_blocks = new_blocks_u64 as u32;
        // Shrink path: free everything past the new end.
        if new_blocks < old_blocks {
            // Rebuilding the map from a flat block list cannot express
            // an unwritten (preallocated) extent, and silently turning
            // one into initialized data would expose whatever the disk
            // still holds there. Refuse rather than lie.
            if inode.flags & constants::EXT4_EXTENTS_FL != 0
                && self
                    .extent_tree_contents(dev, &inode)?
                    .0
                    .iter()
                    .any(|r| r.is_unwritten())
            {
                return Err(crate::Error::Unsupported(format!(
                    "ext4: truncating inode {ino} would have to rewrite an \
                     unwritten (preallocated) extent"
                )));
            }
            for n in new_blocks..old_blocks {
                let phys = self.file_block(dev, &inode, n)?;
                if phys != 0 {
                    self.free_block(phys);
                }
            }
            // The simplest reliable way to rebuild the block-pointer
            // structure is to gather the surviving block list and
            // re-pack it. For ext4 extent trees this stays inline
            // (≤ 4 leaves typical for small files); for ext2/3 it
            // re-establishes a fresh indirect chain.
            let surviving: Vec<u32> = (0..new_blocks)
                .map(|n| self.file_block(dev, &inode, n).unwrap_or(0))
                .collect();
            // The rebuild hands `i_block` a brand-new structure, so
            // every block the old one used for its own bookkeeping —
            // extent-tree index and leaf nodes, indirection blocks —
            // is orphaned. Release them before the rebuild allocates,
            // so they are available for re-use and no longer counted
            // against the filesystem.
            for blk in self.collect_map_meta_blocks(dev, &inode)? {
                self.release_map_meta_block(blk);
            }
            // Clear the old block pointers so fill_block_pointers
            // starts from a known state. Preserve EXTENTS_FL — we'll
            // re-stamp it inside fill_block_pointers_extent.
            self.patch_inode(dev, ino, |i| {
                i.block = [0u32; constants::N_BLOCKS];
                i.flags &= !constants::EXT4_EXTENTS_FL;
            })?;
            let mut staged = *self.staged_inode(ino).unwrap();
            let allocated_meta = if matches!(self.kind, FsKind::Ext4) {
                self.fill_block_pointers_extent(ino, &mut staged, &surviving)?
            } else {
                self.fill_block_pointers_indirect(&mut staged, &surviving)?
            };
            let sectors_per_block = bs / 512;
            let real_blocks: u32 = surviving.iter().filter(|&&b| b != 0).count() as u32;
            // `i_blocks` counts the external xattr block too
            // (`ext4_inode_is_fast_symlink` and e2fsck both rely on
            // that); recomputing it from the data map alone dropped it.
            let ea_sectors = if inode.file_acl != 0 {
                sectors_per_block
            } else {
                0
            };
            self.patch_inode(dev, ino, |i| {
                i.block = staged.block;
                i.flags = staged.flags;
                i.set_file_size(new_size);
                i.blocks_512 = (real_blocks + allocated_meta) * sectors_per_block + ea_sectors;
            })?;
        } else {
            // Grow path (or no-op): leave block list alone, just bump
            // size. Subsequent writes will allocate as needed.
            self.patch_inode(dev, ino, |i| {
                i.set_file_size(new_size);
            })?;
        }
        Ok(())
    }

    /// Rename a single entry: remove `old_name` from `old_parent_ino`
    /// and re-add it under `new_name` in `new_parent_ino`, preserving
    /// the target inode (so all hardlinks survive). Cross-directory
    /// moves correctly update the parent's `links_count` when the
    /// target is a directory (its `..` link transfers).
    ///
    /// `new_name` must not already exist in `new_parent_ino`. Posix
    /// `rename` overwrites; we leave that to the caller
    /// (probe-then-remove-then-rename) until we're ready to make
    /// atomic-overwrite work end to end.
    pub fn rename(
        &mut self,
        dev: &mut dyn BlockDevice,
        old_parent_ino: u32,
        old_name: &[u8],
        new_parent_ino: u32,
        new_name: &[u8],
    ) -> Result<()> {
        self.check_not_stale_after_replay()?;
        // An inline directory can be searched but not changed: refuse
        // before the new entry is added, not at the removal after it.
        self.check_parent_dir(dev, old_parent_ino)?;
        self.check_parent_dir(dev, new_parent_ino)?;
        if matches!(old_name, b"." | b"..") {
            return Err(crate::Error::InvalidArgument(
                "ext: cannot rename dot entries".into(),
            ));
        }
        // Look up the source (names only: no per-sibling inode reads).
        let target_ino = self
            .lookup_dir_entry(dev, old_parent_ino, old_name)?
            .ok_or_else(|| {
                crate::Error::InvalidArgument(format!(
                    "ext: rename source {:?} not found in dir {old_parent_ino}",
                    String::from_utf8_lossy(old_name)
                ))
            })?;
        let target_inode = self.read_inode(dev, target_ino)?;
        let is_dir = target_inode.mode & constants::S_IFMT == constants::S_IFDIR;
        // A move to another parent rewrites the directory's `..`, which
        // an inline directory keeps in `i_block`, not in a block. Refused
        // before either parent is changed.
        if is_dir && old_parent_ino != new_parent_ino {
            reject_inline_dir(&target_inode, target_ino)?;
            // A directory cannot become its own ancestor. Check the new
            // parent's chain before adding or removing any entries.
            let mut ancestor = new_parent_ino;
            let mut seen = std::collections::HashSet::new();
            while ancestor != INO_ROOT_DIR {
                if ancestor == target_ino {
                    return Err(crate::Error::InvalidArgument(
                        "ext: cannot move a directory into itself or a descendant".into(),
                    ));
                }
                if !seen.insert(ancestor) {
                    return Err(crate::Error::InvalidImage(
                        "ext: cycle in parent directories".into(),
                    ));
                }
                ancestor = self
                    .lookup_dir_entry(dev, ancestor, b"..")?
                    .ok_or_else(|| {
                        crate::Error::InvalidImage("ext: missing parent directory entry".into())
                    })?;
            }
        }

        self.check_dir_entry_fits(dev, new_parent_ino, new_name)?;

        let file_type = match target_inode.mode & constants::S_IFMT {
            constants::S_IFREG => constants::DENT_REG,
            constants::S_IFDIR => constants::DENT_DIR,
            constants::S_IFLNK => constants::DENT_LNK,
            constants::S_IFCHR => constants::DENT_CHR,
            constants::S_IFBLK => constants::DENT_BLK,
            constants::S_IFIFO => constants::DENT_FIFO,
            constants::S_IFSOCK => constants::DENT_SOCK,
            _ => 0,
        };

        self.commit_before_allocating(dev, NEW_ENTRY_BLOCKS)?;
        // Add the new dirent first so a partial-success crash leaves
        // the file findable under SOME name (matches kernel rename
        // semantics — better to have a duplicate than to lose the
        // file). Then drop the old dirent.
        self.add_entry_to_dir_block_for(dev, new_parent_ino, new_name, target_ino, file_type)?;
        self.unlink_dir_entry(dev, old_parent_ino, old_name)?;

        // Cross-directory move of a directory: the target's `..` now
        // points at a different parent. Update old/new parents'
        // links_count and rewrite the moved dir's `..` dirent.
        if is_dir && old_parent_ino != new_parent_ino {
            self.patch_inode(dev, old_parent_ino, |i| {
                i.links_count = i.links_count.saturating_sub(1);
            })?;
            self.patch_inode(dev, new_parent_ino, |i| {
                i.links_count = i.links_count.saturating_add(1);
            })?;
            self.repoint_dotdot(dev, target_ino, new_parent_ino)?;
        }
        Ok(())
    }

    /// Rewrite the `..` dirent of `dir_ino` to point at `new_parent`.
    /// Called by `rename` on a cross-directory move of a directory.
    fn repoint_dotdot(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_ino: u32,
        new_parent: u32,
    ) -> Result<()> {
        self.ensure_inode_staged(dev, dir_ino)?;
        let inode_copy = *self.staged_inode(dir_ino).unwrap();
        let blk = self.file_block(dev, &inode_copy, 0)?;
        if blk == 0 {
            return Err(crate::Error::InvalidImage(format!(
                "ext: dir inode {dir_ino} has no first data block"
            )));
        }
        self.ensure_block_staged(dev, blk)?;
        // Idempotent (backed by `dir_block_set`).
        self.track_dir_block(blk, dir_ino);
        self.forget_dir_fill(dir_ino);
        self.invalidate_path_cache();
        let pos = self
            .data_block_pos(blk)
            .expect("ensure_block_staged staged it");
        let block = &mut self.data_blocks[pos].1;
        // "." at offset 0 (rec_len 12). ".." at offset 12: inode in
        // the first 4 bytes.
        block[12..16].copy_from_slice(&new_parent.to_le_bytes());
        Ok(())
    }

    /// Free every data block (and classic indirection metadata block) an
    /// inode references. No-op for inodes with no allocated blocks (fast
    /// symlinks, device nodes).
    fn free_inode_blocks(&mut self, dev: &mut dyn BlockDevice, inode: &Inode) -> Result<()> {
        // The external xattr block belongs to the inode too and was
        // never released, leaking one block per removed file that
        // carried xattrs.
        if inode.file_acl != 0 {
            self.free_block(inode.file_acl);
        }
        if !self.inode_has_block_map(inode) {
            // inline_data keeps the file body in `i_block`; a fast
            // symlink keeps the target there; device nodes, FIFOs and
            // sockets keep `rdev` there. Walking any of those as block
            // pointers frees blocks that belong to other files.
            return Ok(());
        }
        if inode.flags & constants::EXT4_EXTENTS_FL != 0 {
            self.free_extent_tree(dev, inode)
        } else {
            self.free_indirect_tree(dev, inode)
        }
    }

    /// Whether `i_block` holds block pointers (or an extent tree) as
    /// opposed to file data.
    ///
    /// `EXT4_INLINE_DATA_FL` puts the body there; a fast symlink puts
    /// the target there; character/block devices, FIFOs and sockets put
    /// `rdev` in the first words. Only regular files, directories and
    /// slow symlinks have a real block map.
    fn inode_has_block_map(&self, inode: &Inode) -> bool {
        if inode.flags & constants::EXT4_INLINE_DATA_FL != 0 {
            return false;
        }
        match inode.mode & constants::S_IFMT {
            constants::S_IFREG | constants::S_IFDIR => true,
            constants::S_IFLNK => !self.is_fast_symlink(inode),
            _ => false,
        }
    }

    /// The kernel's `ext4_inode_is_fast_symlink`: a symlink whose
    /// target sits in `i_block`, identified by having no data blocks
    /// charged beyond the one an external xattr block costs.
    fn is_fast_symlink(&self, inode: &Inode) -> bool {
        let ea_blocks_512 = if inode.file_acl != 0 {
            self.layout.block_size / 512
        } else {
            0
        };
        inode.file_size() <= 60 && inode.blocks_512.saturating_sub(ea_blocks_512) == 0
    }

    /// Walk an extent-mapped inode's tree and return every leaf extent
    /// record together with every on-disk block the tree itself
    /// occupies (index nodes and leaf nodes; a depth-0 tree lives
    /// entirely in `i_block` and occupies none).
    ///
    /// Cycles and nodes whose declared depth doesn't shrink by exactly
    /// one per level are rejected, so a forged tree can't loop.
    fn extent_tree_contents(
        &self,
        dev: &mut dyn BlockDevice,
        inode: &Inode,
    ) -> Result<(Vec<extent::ExtentRun>, Vec<u32>)> {
        let iblock = extent::iblock_to_bytes(&inode.block);
        let header = extent::decode_header(&iblock[..12])?;
        if header.depth == 0 {
            let (_, runs) = extent::decode_depth0_iblock(&iblock)?;
            extent::check_runs_32bit(&runs)?;
            return Ok((runs, Vec::new()));
        }
        let (_, indices) = extent::decode_idx_iblock(&iblock)?;
        let bs = self.layout.block_size as usize;
        let max_entries = (bs.saturating_sub(12) / 12) as u16;
        let mut runs = Vec::new();
        let mut nodes: Vec<u32> = Vec::new();
        let mut visited = std::collections::HashSet::new();
        let mut stack: Vec<(u32, u16)> = indices
            .iter()
            .rev()
            .map(|i| Ok((i.child_block()?, header.depth - 1)))
            .collect::<Result<_>>()?;
        let mut buf = vec![0u8; bs];
        while let Some((blk, depth)) = stack.pop() {
            if !visited.insert(blk) {
                return Err(crate::Error::InvalidImage(format!(
                    "ext4: extent tree cycle through physical block {blk}"
                )));
            }
            nodes.push(blk);
            self.read_block(dev, blk, &mut buf)?;
            let h = extent::decode_header(&buf[..12])?;
            if h.depth != depth {
                return Err(crate::Error::InvalidImage(format!(
                    "ext4: extent node depth {} != expected {depth}",
                    h.depth
                )));
            }
            if h.depth == 0 {
                let (_, mut leaf_runs) = extent::decode_leaf_block(&buf)?;
                extent::check_runs_32bit(&leaf_runs)?;
                runs.append(&mut leaf_runs);
                continue;
            }
            if h.entries > max_entries {
                return Err(crate::Error::InvalidImage(format!(
                    "ext4: extent index claims {} entries, block holds at most {max_entries}",
                    h.entries
                )));
            }
            for i in (0..h.entries as usize).rev() {
                let off = 12 + i * 12;
                let idx = extent::decode_idx(&buf[off..off + 12]);
                stack.push((idx.child_block()?, h.depth - 1));
            }
        }
        Ok((runs, nodes))
    }

    /// Free every block reachable from an extent-mapped inode: the data
    /// blocks of each leaf extent plus every on-disk index/leaf node of
    /// the tree.
    ///
    /// The old code walked logical blocks `0..i_size/block_size`
    /// through `file_block`, which (a) took `i_size` from the low 32
    /// bits only, so a file above 4 GiB kept most of its blocks
    /// allocated, (b) leaked every tree block of a depth >= 1 inode —
    /// the comment claiming extent inodes keep the whole tree inline is
    /// only true at depth 0 — and (c) missed the blocks behind unwritten
    /// extents, which `file_block` reports as holes.
    fn free_extent_tree(&mut self, dev: &mut dyn BlockDevice, inode: &Inode) -> Result<()> {
        let (runs, nodes) = self.extent_tree_contents(dev, inode)?;
        // Unwritten extents included: a preallocated range still owns
        // its blocks.
        for r in &runs {
            for off in 0..r.actual_len() as u64 {
                self.free_block((r.physical + off) as u32);
            }
        }
        for blk in nodes {
            self.release_map_meta_block(blk);
        }
        Ok(())
    }

    /// Free every block of a block-mapped (non-extent) inode by walking
    /// the pointer tree itself — the kernel's `ext4_free_branches`
    /// approach — rather than trusting `i_size`. Frees the indirection
    /// blocks at all three levels; the triple-indirect branch used to
    /// be skipped entirely.
    fn free_indirect_tree(&mut self, dev: &mut dyn BlockDevice, inode: &Inode) -> Result<()> {
        for b in &inode.block[..constants::N_DIRECT] {
            if *b != 0 {
                self.free_block(*b);
            }
        }
        let mut visited: Vec<u32> = Vec::new();
        for (slot, depth) in [
            (constants::IDX_INDIRECT, 1u8),
            (constants::IDX_DOUBLE_INDIRECT, 2),
            (constants::IDX_TRIPLE_INDIRECT, 3),
        ] {
            let root = inode.block[slot];
            if root != 0 {
                self.free_indirect_branch(dev, root, depth, &mut visited)?;
            }
        }
        Ok(())
    }

    /// Free the indirection block `blk` (at `depth` levels above the
    /// data blocks) and everything it points at.
    fn free_indirect_branch(
        &mut self,
        dev: &mut dyn BlockDevice,
        blk: u32,
        depth: u8,
        visited: &mut Vec<u32>,
    ) -> Result<()> {
        if visited.contains(&blk) {
            return Err(crate::Error::InvalidImage(format!(
                "ext: indirect-block tree aliases metadata block {blk}"
            )));
        }
        visited.push(blk);
        let bs = self.layout.block_size as usize;
        let mut buf = vec![0u8; bs];
        self.read_block(dev, blk, &mut buf)?;
        for i in 0..bs / 4 {
            let p = u32::from_le_bytes(buf[i * 4..i * 4 + 4].try_into().unwrap());
            if p == 0 {
                continue;
            }
            if depth > 1 {
                self.free_indirect_branch(dev, p, depth - 1, visited)?;
            } else {
                self.free_block(p);
            }
        }
        self.release_map_meta_block(blk);
        Ok(())
    }

    /// Collect every on-disk block the inode's block map uses for its
    /// own bookkeeping: the extent tree's index and leaf nodes, or the
    /// single/double/triple indirection blocks. These are the blocks
    /// that must be released when the map is rebuilt from scratch.
    fn collect_map_meta_blocks(
        &self,
        dev: &mut dyn BlockDevice,
        inode: &Inode,
    ) -> Result<Vec<u32>> {
        if inode.flags & constants::EXT4_EXTENTS_FL != 0 {
            return Ok(self.extent_tree_contents(dev, inode)?.1);
        }
        let bs = self.layout.block_size as usize;
        let mut out: Vec<u32> = Vec::new();
        let mut buf = vec![0u8; bs];
        for (slot, depth) in [
            (constants::IDX_INDIRECT, 1u8),
            (constants::IDX_DOUBLE_INDIRECT, 2),
            (constants::IDX_TRIPLE_INDIRECT, 3),
        ] {
            let root = inode.block[slot];
            if root == 0 {
                continue;
            }
            let mut stack = vec![(root, depth)];
            while let Some((blk, d)) = stack.pop() {
                if out.contains(&blk) {
                    return Err(crate::Error::InvalidImage(format!(
                        "ext: indirect-block tree aliases metadata block {blk}"
                    )));
                }
                out.push(blk);
                if d == 1 {
                    // Its entries are data blocks, not metadata.
                    continue;
                }
                self.read_block(dev, blk, &mut buf)?;
                for i in 0..bs / 4 {
                    let p = u32::from_le_bytes(buf[i * 4..i * 4 + 4].try_into().unwrap());
                    if p != 0 {
                        stack.push((p, d - 1));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Release a block that held block-map bookkeeping: clear its
    /// bitmap bit, drop any staged image of it (so a later read sees
    /// the new owner's content rather than a stale extent node) and
    /// stop tracking it for `ext4_extent_tail` CRC stamping.
    fn release_map_meta_block(&mut self, blk: u32) {
        self.free_block(blk);
        self.remove_data_block(blk);
        self.untrack_extent_leaf_block(blk);
    }

    /// Clear the block-bitmap bit for an absolute block number.
    pub(crate) fn free_block(&mut self, blk: u32) {
        // File data goes straight to the device. A stale staged image
        // (e.g. a removed directory's "." and "..") would overwrite the
        // next owner's data at flush. Drop its checksum tags too.
        if self.data_block_idx.contains_key(&blk) {
            self.remove_data_block(blk);
            if self.dir_block_set.remove(&blk) {
                self.dir_blocks.retain(|&(block, _)| block != blk);
            }
            self.dx_root_blocks.retain(|&(block, _, _)| block != blk);
            self.dx_node_blocks.retain(|&(block, _, _)| block != blk);
        }
        // Cluster-granular bitmaps are never changed (and never flushed):
        // `bit` below would be the wrong one, or past the bitmap.
        if self.sb.is_bigalloc() {
            return;
        }
        for (gi, g) in self.layout.groups.iter().enumerate() {
            if blk >= g.start_block && blk <= g.end_block {
                let bit = blk - g.start_block;
                // A block the last commit left in use stays out of file
                // data until a flush has committed this free.
                self.keep_committed_bitmap(gi);
                group::clear_bit(&mut self.groups[gi].block_bitmap, bit);
                self.groups[gi].dirty = true;
                self.freed_blocks.push(blk);
                // Rewind the per-group allocation cursor so the next
                // `alloc_data_block` can reuse this freed bit. Without
                // this, append-only workloads stay O(1) but anything
                // that frees and re-allocates (the fragmentation tests,
                // mutate paths) skips the holes entirely.
                if bit < self.groups[gi].next_free_block_bit {
                    self.groups[gi].next_free_block_bit = bit;
                }
                self.alloc_group_hint = self.alloc_group_hint.min(gi);
                return;
            }
        }
    }

    /// Clear the inode-bitmap bit for an inode number and rewind the
    /// allocation cursor so the slot is reused by the next `alloc_inode`.
    fn free_inode(&mut self, ino: u32) {
        // The number may come back as a different directory.
        self.forget_dir_fill(ino);
        self.invalidate_path_cache();
        let (g, idx) = self.inode_location(ino);
        group::clear_bit(&mut self.groups[g as usize].inode_bitmap, idx);
        self.groups[g as usize].dirty = true;
        if ino < self.next_inode {
            self.next_inode = ino;
        }
    }

    /// Remove the named entry from directory `dir_inode` by merging its
    /// `rec_len` into the preceding entry of its block.
    ///
    /// An HTree-indexed directory is asked for the one leaf the name
    /// hashes to first; only when the entry isn't there (a hash-collision
    /// continuation leaf, an entry placed by an index-unaware writer, an
    /// index that doesn't route) does it fall back to scanning every
    /// block — so removing many names from a big indexed directory no
    /// longer costs O(blocks) each.
    fn unlink_dir_entry(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_inode: u32,
        name: &[u8],
    ) -> Result<()> {
        // Removing an entry frees room in one of the directory's blocks.
        self.forget_dir_fill(dir_inode);
        self.invalidate_path_cache();
        self.ensure_inode_staged(dev, dir_inode)?;
        let inode_copy = *self.staged_inode(dir_inode).unwrap();
        reject_inline_dir(&inode_copy, dir_inode)?;
        let bs = self.layout.block_size;
        // Scan EVERY directory block, not just the first. A directory with
        // more than ~one block of names keeps entries in later blocks
        // (`create_file` appends there), so the target can live in any block;
        // looking only at block 0 made `rename`/`remove` fail for entries
        // past the first ~4 KiB. Clamp the block count to the device size so a
        // forged `i_size` can't drive a huge scan (same guard as `list_inode`).
        let device_blocks = self.sb.blocks_count as u64;
        let n_blocks = (inode_copy.size.div_ceil(bs) as u64).min(device_blocks) as u32;
        let mut hinted = None;
        if inode_copy.flags & constants::EXT4_INDEX_FL != 0
            && let Some((_, leaf)) = self.htree_leaf(dev, &inode_copy, n_blocks, name)?
        {
            if self.unlink_in_dir_block(dev, dir_inode, leaf, name)? {
                return Ok(());
            }
            hinted = Some(leaf);
        }
        for blk_idx in 0..n_blocks {
            let dir_block_num = self.file_block(dev, &inode_copy, blk_idx)?;
            if dir_block_num == 0 || Some(dir_block_num) == hinted {
                continue; // sparse hole, or the leaf already searched
            }
            if self.unlink_in_dir_block(dev, dir_inode, dir_block_num, name)? {
                return Ok(());
            }
        }
        Err(crate::Error::InvalidArgument(format!(
            "ext: entry {name:?} not found in directory"
        )))
    }

    /// Remove `name` from directory block `blk` of `dir_inode` if it is
    /// there (staging the block); `Ok(false)` when it isn't.
    fn unlink_in_dir_block(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_inode: u32,
        blk: u32,
        name: &[u8],
    ) -> Result<bool> {
        let with_filetype = self.has_filetype();
        let usable = dir::usable_dir_len(self.layout.block_size, self.has_metadata_csum());
        self.ensure_block_staged(dev, blk)?;
        self.track_dir_block(blk, dir_inode);
        let pos = self
            .data_block_pos(blk)
            .expect("ensure_block_staged staged it");
        let block = &mut self.data_blocks[pos].1;

        let mut off = 0usize;
        let mut prev_off: Option<usize> = None;
        loop {
            let entry = dir::decode_entry(&block[off..], with_filetype).ok_or_else(|| {
                crate::Error::InvalidImage("corrupt dir entry while unlinking".into())
            })?;
            let rec_len = entry.rec_len;
            if entry.inode != 0 && entry.name == name {
                match prev_off {
                    Some(p) => {
                        // Absorb this entry's rec_len into the previous one.
                        let prev = dir::decode_entry(&block[p..], with_filetype)
                            .expect("prev entry decodes");
                        let merged = (prev.rec_len + rec_len) as u16;
                        block[p + 4..p + 6].copy_from_slice(&merged.to_le_bytes());
                    }
                    None => {
                        // First entry of this block: just void the inode,
                        // leaving a free slot spanning its rec_len.
                        block[off..off + 4].fill(0);
                    }
                }
                return Ok(true);
            }
            let next = off + rec_len;
            if next >= usable {
                return Ok(false);
            }
            prev_off = Some(off);
            off = next;
        }
    }

    /// Persist all staged metadata (bitmaps, inode table, dir blocks,
    /// superblock) to the device. The primary superblock is written last.
    ///
    /// On a journalled volume this is the commit of the open transaction.
    /// It is not only run when called: blocks the transaction has freed
    /// cannot take file data before it commits (the data is written at
    /// once, and the last commit still maps those blocks), so an
    /// operation that finds too few other blocks commits first, before it
    /// changes anything, as if this had been called between it and the
    /// operation before. [`Self::held_block_count`] tells how many blocks
    /// are waiting for it.
    pub fn flush(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        self.check_not_stale_after_replay()?;
        // A flush rewrites every group's bitmap and descriptor.
        self.check_block_granular_bitmaps()?;
        self.recompute_free_counts();
        if let Err(e) = self.flush_metadata(dev) {
            self.hold_blocks_in_use();
            return Err(e);
        }
        self.discard_freed_blocks(dev)
    }

    /// Discard the blocks freed since the last flush that are still
    /// free. Runs only after the metadata that freed them is durable:
    /// discarding first, a crash could leave a file whose blocks were
    /// released but whose inode still points at them. A block freed and
    /// allocated again in between has its bitmap bit set and is kept.
    fn discard_freed_blocks(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        if self.freed_blocks.is_empty() {
            return Ok(());
        }
        let mut freed = std::mem::take(&mut self.freed_blocks);
        dev.sync()?;
        freed.sort_unstable();
        freed.dedup();
        let bs = self.layout.block_size as u64;
        let mut run: Option<(u32, u32)> = None;
        for blk in freed {
            if !self.block_is_free(blk) {
                continue;
            }
            run = match run {
                Some((start, len)) if start as u64 + len as u64 == blk as u64 => {
                    Some((start, len + 1))
                }
                Some((start, len)) => {
                    dev.discard(start as u64 * bs, len as u64 * bs)?;
                    Some((blk, 1))
                }
                None => Some((blk, 1)),
            };
        }
        if let Some((start, len)) = run {
            dev.discard(start as u64 * bs, len as u64 * bs)?;
        }
        Ok(())
    }

    /// Whether `blk`'s block-bitmap bit is clear. A block outside every
    /// group (a shrunk or bogus number) counts as not free.
    fn block_is_free(&self, blk: u32) -> bool {
        // Groups are `blocks_per_group` long from `first_data_block` on,
        // so the group is a division away (deleting a large file frees
        // millions of blocks; a scan of the groups for each would crawl).
        let Some(rel) = blk.checked_sub(self.layout.first_data_block) else {
            return false;
        };
        let gi = (rel / self.layout.blocks_per_group.max(1)) as usize;
        match self.layout.groups.get(gi) {
            _ if self.sb.is_bigalloc() => false,
            Some(g) if blk >= g.start_block && blk <= g.end_block => {
                !group::test_bit(&self.groups[gi].block_bitmap, blk - g.start_block)
            }
            _ => false,
        }
    }

    /// Recursively copy a host directory into `parent_ino`. Each file's
    /// contents are streamed via `FileSource::HostPath` (never fully loaded
    /// in memory). Mode bits are taken from host metadata; uid, gid, and
    /// timestamps are squashed to 0 to keep the output reproducible.
    /// Unix hard links between regular files in the tree share an inode.
    /// Override per-entry by populating the tree yourself.
    pub fn populate_from_host_dir(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_ino: u32,
        src: &std::path::Path,
    ) -> Result<()> {
        self.check_not_stale_after_replay()?;
        self.populate_host_tree(dev, parent_ino, src, &mut std::collections::HashMap::new())
    }

    fn populate_host_tree(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_ino: u32,
        src: &std::path::Path,
        links: &mut std::collections::HashMap<(u64, u64), u32>,
    ) -> Result<()> {
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            let meta = entry.metadata()?;
            let ft = meta.file_type();
            let name = entry.file_name();
            let name_bytes = name.as_encoded_bytes();
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                (meta.permissions().mode() & 0o7777) as u16
            };
            #[cfg(not(unix))]
            let mode: u16 = if ft.is_dir() { 0o755 } else { 0o644 };
            let fmeta = FileMeta {
                mode,
                uid: 0,
                gid: 0,
                mtime: 0,
                atime: 0,
                ctime: 0,
            };
            if ft.is_dir() {
                let child = if parent_ino == INO_ROOT_DIR
                    && name_bytes == b"lost+found"
                    && let Some(ino) = self.lookup_dir_entry(dev, parent_ino, name_bytes)?
                {
                    self.check_parent_dir(dev, ino)?;
                    self.chmod(dev, ino, fmeta.mode)?;
                    ino
                } else {
                    self.add_dir_to(dev, parent_ino, name_bytes, fmeta)?
                };
                self.populate_host_tree(dev, child, &entry.path(), links)?;
            } else if ft.is_file() {
                let key = build_plan::host_link_key(&meta);
                if let Some(ino) = key.and_then(|key| links.get(&key)) {
                    self.add_link_to(dev, parent_ino, name_bytes, *ino)?;
                    continue;
                }
                let src_path = entry.path();
                let ino = self.add_file_to(
                    dev,
                    parent_ino,
                    name_bytes,
                    FileSource::HostPath(src_path),
                    fmeta,
                )?;
                if let Some(key) = key {
                    links.insert(key, ino);
                }
            } else if ft.is_symlink() {
                let target = std::fs::read_link(entry.path())?;
                let target_str = target.to_string_lossy();
                self.add_symlink_to(dev, parent_ino, name_bytes, target_str.as_bytes(), fmeta)?;
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{FileTypeExt, MetadataExt};
                    if ft.is_block_device() || ft.is_char_device() {
                        let rdev = meta.rdev();
                        // Linux dev_t: major in bits 8..19 and 32..47, minor in 0..7 and 20..31.
                        let major = ((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff);
                        let minor = (rdev & 0xff) | ((rdev >> 12) & !0xff);
                        let kind = if ft.is_char_device() {
                            DeviceKind::Char
                        } else {
                            DeviceKind::Block
                        };
                        self.add_device_to(
                            dev,
                            parent_ino,
                            name_bytes,
                            kind,
                            major as u32,
                            minor as u32,
                            fmeta,
                        )?;
                    } else if ft.is_fifo() {
                        self.add_device_to(
                            dev,
                            parent_ino,
                            name_bytes,
                            DeviceKind::Fifo,
                            0,
                            0,
                            fmeta,
                        )?;
                    } else if ft.is_socket() {
                        self.add_device_to(
                            dev,
                            parent_ino,
                            name_bytes,
                            DeviceKind::Socket,
                            0,
                            0,
                            fmeta,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    /// One-shot: scan a host directory, compute the needed FS geometry via
    /// [`BuildPlan`], format the device, populate it, and flush. The closest
    /// analogue to `genext2fs -d <dir> img.ext2` — except sizing is exact.
    pub fn build_from_host_dir(
        dev: &mut dyn BlockDevice,
        src: &std::path::Path,
        kind: FsKind,
        block_size: u32,
    ) -> Result<Self> {
        let mut plan = BuildPlan::new(block_size, kind);
        plan.scan_host_path(src)?;
        let opts = plan.to_format_opts();
        let mut ext = Self::format_with(dev, &opts)?;
        ext.populate_from_host_dir(dev, INO_ROOT_DIR, src)?;
        ext.flush(dev)?;
        Ok(ext)
    }

    /// Create `/dev` with the standard set of device nodes for `kind` —
    /// the building block for `--rootdevs minimal | standard`. The `/dev`
    /// directory is owned by `root:root` mode 0755; each node's permissions
    /// follow the conventional Linux defaults from the device-numbers
    /// registry (e.g. `console` is 0600, `null` is 0666).
    ///
    /// Pass [`RootDevs::None`] to do nothing (returns `Ok(None)`).
    /// Returns the inode number of `/dev` on success.
    pub fn populate_rootdevs(
        &mut self,
        dev: &mut dyn BlockDevice,
        kind: RootDevs,
        owner_uid: u32,
        owner_gid: u32,
        mtime: u32,
    ) -> Result<Option<u32>> {
        self.check_not_stale_after_replay()?;
        if kind == RootDevs::None {
            return Ok(None);
        }
        let entries = device_table(kind);
        if entries.is_empty() {
            return Ok(None);
        }
        let dir_meta = FileMeta {
            mode: 0o755,
            uid: owner_uid,
            gid: owner_gid,
            mtime,
            atime: mtime,
            ctime: mtime,
        };
        let dev_ino = match self.lookup_dir_entry(dev, INO_ROOT_DIR, b"dev")? {
            Some(ino) => {
                self.check_parent_dir(dev, ino)?;
                ino
            }
            None => self.add_dir_to(dev, INO_ROOT_DIR, b"dev", dir_meta)?,
        };
        for e in entries {
            let meta = FileMeta {
                mode: e.mode,
                uid: owner_uid,
                gid: owner_gid,
                mtime,
                atime: mtime,
                ctime: mtime,
            };
            self.add_device_to(
                dev,
                dev_ino,
                e.name.as_bytes(),
                e.kind,
                e.major,
                e.minor,
                meta,
            )?;
        }
        Ok(Some(dev_ino))
    }

    // ──────────────────────────────── reader API ─────────────────────────
    //
    // These methods do NOT touch the staged write state; they read directly
    // from the device every time.

    /// Open an existing ext filesystem from `dev`. Parses the primary
    /// superblock, every group descriptor, and both bitmaps per group.
    /// Inode-table and data-block contents are read lazily.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        let mut sb_buf = [0u8; constants::SUPERBLOCK_SIZE];
        dev.read_at(constants::SUPERBLOCK_OFFSET, &mut sb_buf)?;
        let sb = Superblock::decode(&sb_buf)?;
        // When metadata_csum is set, the superblock carries a CRC32C in its
        // last 4 bytes. A mismatch means the image is corrupt — refuse it
        // rather than silently working from bad metadata.
        if sb.feature_ro_compat & constants::feature::RO_COMPAT_METADATA_CSUM != 0 {
            let stored = u32::from_le_bytes(sb_buf[1020..1024].try_into().unwrap());
            let computed = csum::superblock(&sb_buf);
            if stored != computed {
                return Err(crate::Error::InvalidImage(format!(
                    "ext: superblock checksum mismatch (stored {stored:#010x}, computed {computed:#010x})"
                )));
            }
        }
        // An incompat feature changes the layout in a way a reader has
        // to know of: one this module does not implement (or has never
        // heard of) means the structures below cannot be trusted to mean
        // what they are read as. Unknown ro_compat bits are fine to read.
        let unreadable = sb.feature_incompat & !constants::feature::READABLE_INCOMPAT;
        if unreadable != 0 {
            let names: Vec<String> = (0..32)
                .map(|i| 1u32 << i)
                .filter(|b| unreadable & b != 0)
                .map(|b| match constants::feature::name(b, false) {
                    Some(n) => n.to_string(),
                    None => format!("unknown incompat {b:#x}"),
                })
                .collect();
            return Err(crate::Error::Unsupported(format!(
                "ext: volume has incompat feature(s) fstool does not read: {}",
                names.join(", ")
            )));
        }
        // The device bounds the group count before any per-group
        // allocation is sized from the superblock.
        let mut layout = layout::from_superblock_on(&sb, dev.total_size())?;

        let bs = layout.block_size as u64;
        // Each group costs at least two bitmap blocks we read below; reject a
        // group count that can't physically fit on the device.
        let max_groups = dev.total_size() / bs.max(1);
        if layout.groups.len() as u64 > max_groups {
            return Err(crate::Error::InvalidImage(format!(
                "ext: num_groups {} exceeds device capacity {} blocks",
                layout.groups.len(),
                max_groups
            )));
        }
        let gdt = read_gdt(dev, &layout)?;

        let groups = load_group_states(dev, &mut layout, &sb, &gdt)?;

        // `next_inode` is only a scan cursor; `alloc_inode` tests the
        // bitmap of every candidate across all groups, so starting at
        // the first non-reserved inode is always safe.
        let next_inode = sb.first_ino;
        let autogrow = autogrow::AutoGrow::detect(&sb, dev);

        // Infer kind from feature flags on the parsed superblock so reads
        // post-open know whether to expect extent trees or indirect blocks.
        let kind = if sb.feature_incompat & constants::feature::INCOMPAT_EXTENTS != 0 {
            FsKind::Ext4
        } else if sb.feature_compat & constants::feature::COMPAT_HAS_JOURNAL != 0 {
            FsKind::Ext3
        } else {
            FsKind::Ext2
        };

        Ok(Self {
            sb,
            layout,
            kind,
            // Default sparse off for an opened image; the caller can flip it
            // via `set_sparse` before adding files.
            sparse: false,
            groups,
            next_inode,
            inodes: Vec::new(),
            data_blocks: Vec::new(),
            dir_blocks: Vec::new(),
            extent_leaf_blocks: std::collections::HashMap::new(),
            dx_root_blocks: Vec::new(),
            dx_node_blocks: Vec::new(),
            inode_idx: std::collections::HashMap::new(),
            dirty_inodes: std::collections::HashSet::new(),
            inode_tails: std::collections::HashMap::new(),
            data_block_idx: std::collections::HashMap::new(),
            dir_fill_hints: std::collections::HashMap::new(),
            insert_index: None,
            gdt_ctx: None,
            alloc_group_hint: 0,
            dir_block_set: std::collections::HashSet::new(),
            // Opened (vs. just-formatted) images go through the journal
            // path on flush. `open()` itself runs JBD2 replay before
            // returning, so by the time we land here the on-disk journal
            // is clean.
            bootstrap: false,
            stale_after_replay: None,
            path_cache: std::collections::HashMap::new(),
            last_created: None,
            autogrow,
            ext_journal: None,
            freed_blocks: Vec::new(),
        })
    }

    /// Enable or disable sparse-file writing for subsequent `add_file_to`
    /// calls. Useful after [`Ext::open`], which defaults it off.
    pub fn set_sparse(&mut self, sparse: bool) {
        self.sparse = sparse;
    }

    /// Re-read every group's bitmaps and group descriptor from disk into
    /// the in-memory `groups` vector. Called by the journal-replay path
    /// after applying a transaction so subsequent staged metadata
    /// writes don't shadow the just-replayed values.
    pub(crate) fn reload_groups_from_disk(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        // A replay may have rewritten directory blocks.
        self.dir_fill_hints.clear();
        self.insert_index = None;
        self.invalidate_path_cache();
        // ... and inode-table blocks: the next flush writes every staged
        // inode back over them, as it always did.
        self.dirty_inodes = self.inodes.iter().map(|(ino, _)| *ino).collect();
        let gdt = read_gdt(dev, &self.layout)?;
        // Same path as `open`, so `*_UNINIT` groups are synthesised (and
        // never trusted verbatim) after a replay too.
        self.groups = load_group_states(dev, &mut self.layout, &self.sb, &gdt)?;
        self.alloc_group_hint = 0;
        Ok(())
    }

    /// Read inode number `ino`. Consults the in-memory staged-write cache
    /// first so a caller can interleave `add_*` and read calls without an
    /// explicit flush; falls back to the on-disk inode table.
    pub fn read_inode(&self, dev: &mut dyn BlockDevice, ino: u32) -> Result<Inode> {
        if ino == 0 || ino > self.layout.inodes_count {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: inode {ino} out of range"
            )));
        }
        if let Some(staged) = self.staged_inode(ino) {
            return Ok(*staged);
        }
        let (group, idx) = self.inode_location(ino);
        if group as usize >= self.layout.groups.len() {
            return Err(crate::Error::InvalidImage(format!(
                "ext: inode {ino} maps to group {group} beyond {} groups",
                self.layout.groups.len()
            )));
        }
        let table_block = self.layout.groups[group as usize].inode_table;
        let bs = self.layout.block_size as u64;
        let off = table_block as u64 * bs + idx as u64 * self.layout.inode_size as u64;
        let mut buf = [0u8; inode::INODE_BASE_SIZE];
        dev.read_at(off, &mut buf)?;
        Ok(Inode::decode(&buf))
    }

    /// Read a single block's contents into `out`. Consults staged data
    /// blocks first (dir blocks built up during writes) and falls back to
    /// the device.
    pub(crate) fn read_block(
        &self,
        dev: &mut dyn BlockDevice,
        blk: u32,
        out: &mut [u8],
    ) -> Result<()> {
        if let Some(pos) = self.data_block_pos(blk) {
            out.copy_from_slice(&self.data_blocks[pos].1);
            return Ok(());
        }
        // A pointer past the volume (an indirect block, an extent tree
        // node) is damage, not a block to fetch from whatever follows the
        // filesystem on the device.
        if blk >= self.layout.blocks_count {
            return Err(crate::Error::InvalidImage(format!(
                "ext: block {blk} is past the volume's {} blocks",
                self.layout.blocks_count
            )));
        }
        let bs = self.layout.block_size as u64;
        dev.read_at(blk as u64 * bs, out)?;
        Ok(())
    }

    /// Return the absolute block number for the `n`-th block (0-indexed) of
    /// the file at inode `ino`. Picks the representation based on the
    /// inode flags: `EXT4_EXTENTS_FL` → walk the extent tree;
    /// otherwise → direct + single + double + triple indirect, matching
    /// the writer's `fill_block_pointers_indirect`. Returns `0` for a
    /// hole at any level (`mke2fs`-style sparse files).
    ///
    /// A mapping to a block at or past `s_blocks_count` is refused as
    /// [`crate::Error::InvalidImage`].
    pub fn file_block(&self, dev: &mut dyn BlockDevice, ino: &Inode, n: u32) -> Result<u32> {
        let phys = self.file_block_unchecked(dev, ino, n)?;
        let run = self.run_in_volume(n, map::BlockRun { phys, len: 1 })?;
        Ok(run.phys)
    }

    fn file_block_unchecked(&self, dev: &mut dyn BlockDevice, ino: &Inode, n: u32) -> Result<u32> {
        if ino.flags & constants::EXT4_EXTENTS_FL != 0 {
            return self.file_block_extent(dev, ino, n);
        }
        if (n as usize) < constants::N_DIRECT {
            return Ok(ino.block[n as usize]);
        }
        let ptrs = self.layout.block_size / 4;
        let mut n_off = n - constants::N_DIRECT as u32;
        let bs = self.layout.block_size as usize;
        let mut buf = vec![0u8; bs];
        let read_ptr = |this: &Self,
                        dev: &mut dyn BlockDevice,
                        blk: u32,
                        idx: u32,
                        buf: &mut [u8]|
         -> Result<u32> {
            this.read_block(dev, blk, buf)?;
            let off = (idx as usize) * 4;
            Ok(u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()))
        };
        // Single-indirect.
        if n_off < ptrs {
            let ind = ino.block[constants::IDX_INDIRECT];
            if ind == 0 {
                return Ok(0);
            }
            return read_ptr(self, dev, ind, n_off, &mut buf);
        }
        n_off -= ptrs;
        // Double-indirect.
        if n_off < ptrs * ptrs {
            let dind = ino.block[constants::IDX_DOUBLE_INDIRECT];
            if dind == 0 {
                return Ok(0);
            }
            let sub = read_ptr(self, dev, dind, n_off / ptrs, &mut buf)?;
            if sub == 0 {
                return Ok(0);
            }
            return read_ptr(self, dev, sub, n_off % ptrs, &mut buf);
        }
        n_off -= ptrs * ptrs;
        // Triple-indirect.
        // `ptrs³` exceeds u32 with 64 KiB blocks; logical block numbers
        // are u32, so saturating is exact.
        if n_off < ptrs.saturating_mul(ptrs).saturating_mul(ptrs) {
            let tind = ino.block[constants::IDX_TRIPLE_INDIRECT];
            if tind == 0 {
                return Ok(0);
            }
            let dind = read_ptr(self, dev, tind, n_off / (ptrs * ptrs), &mut buf)?;
            if dind == 0 {
                return Ok(0);
            }
            let rem = n_off % (ptrs * ptrs);
            let sub = read_ptr(self, dev, dind, rem / ptrs, &mut buf)?;
            if sub == 0 {
                return Ok(0);
            }
            return read_ptr(self, dev, sub, rem % ptrs, &mut buf);
        }
        Err(crate::Error::InvalidImage(format!(
            "ext: logical block {n} exceeds triple-indirect range"
        )))
    }

    /// Resolve logical block `n` against an inode that uses an ext4
    /// extent tree of any depth. Depth-0 reads the inline leaf extents;
    /// deeper trees descend index level by index level — at each level
    /// picking the last idx entry whose `ei_block <= n` — until a depth-0
    /// leaf block is reached, then resolves `n` within its extents. An
    /// *unwritten* extent (`ee_len > 32768`) is preallocated but never
    /// written: the kernel zero-fills it on read, so it resolves to a
    /// hole here too. Shares its walk (and every hardening check) with
    /// [`Self::file_block_run_extent`].
    fn file_block_extent(&self, dev: &mut dyn BlockDevice, ino: &Inode, n: u32) -> Result<u32> {
        Ok(self.file_block_run_extent(dev, ino, n)?.phys)
    }

    /// List the entries of the directory inode `ino`. Returns
    /// [`crate::Error::InvalidArgument`] if `ino` is not a directory.
    pub fn list_inode(
        &self,
        dev: &mut dyn BlockDevice,
        ino: u32,
    ) -> Result<Vec<crate::fs::DirEntry>> {
        let inode = self.read_inode(dev, ino)?;
        if inode.mode & constants::S_IFMT != constants::S_IFDIR {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: inode {ino} is not a directory"
            )));
        }
        let bs = self.layout.block_size;
        // A forged directory inode can claim a multi-gigabyte `i_size`, making
        // the scan loop iterate billions of times (CPU DoS). A directory can
        // never be larger than the device, so clamp the block count to the
        // volume size before scanning.
        let device_blocks = self.sb.blocks_count as u64;
        let n_blocks = (inode.size.div_ceil(bs) as u64).min(device_blocks) as u32;
        let mut out = Vec::new();
        let with_filetype = self.sb.feature_incompat & constants::feature::INCOMPAT_FILETYPE != 0;
        let metadata_csum =
            self.sb.feature_ro_compat & constants::feature::RO_COMPAT_METADATA_CSUM != 0;
        let indexed = inode.flags & constants::EXT4_INDEX_FL != 0;
        let mut itable = dirscan::InodeBlockCache::default();
        if inode.flags & constants::EXT4_INLINE_DATA_FL != 0 {
            // An inline directory stores neither `.` nor `..` as entries;
            // list them first, where a directory block has them.
            let inline = self.inline_dir(dev, ino, &inode)?;
            out.push(self.listed_entry(dev, &mut itable, b".", ino));
            out.push(self.listed_entry(dev, &mut itable, b"..", inline.parent));
            for region in &inline.regions {
                self.decode_directory_entries(region, with_filetype, dev, &mut itable, &mut out)?;
            }
            return Ok(out);
        }
        self.for_each_dir_block(dev, &inode, n_blocks, |dev, n, block| {
            let data = dirent_area(block, indexed && n == 0, metadata_csum);
            self.decode_directory_entries(data, with_filetype, dev, &mut itable, &mut out)?;
            Ok(true)
        })?;
        Ok(out)
    }

    fn decode_directory_entries(
        &self,
        bytes: &[u8],
        with_filetype: bool,
        dev: &mut dyn BlockDevice,
        itable: &mut dirscan::InodeBlockCache,
        out: &mut Vec<crate::fs::DirEntry>,
    ) -> Result<()> {
        let mut off = 0usize;
        while off < bytes.len() {
            let Some(entry) = dir::decode_entry(&bytes[off..], with_filetype) else {
                break;
            };
            // A slot is free when its inode is 0 — and ext leaves the name
            // bytes of a deleted entry in place, so an empty name is *not*
            // the only marker. Requiring both (as `&&` would) sends a
            // deleted-but-named slot into `read_inode(0)`, which is what
            // every rename leaves behind in a large directory.
            if entry.inode == 0 || entry.name.is_empty() {
                if entry.rec_len == 0 {
                    break;
                }
                off += entry.rec_len;
                continue;
            }
            out.push(self.listed_entry(dev, itable, entry.name, entry.inode));
            if entry.rec_len == 0 {
                break;
            }
            off += entry.rec_len;
        }
        Ok(())
    }

    /// The [`crate::fs::DirEntry`] for the name `name` of inode `inode`,
    /// with the kind and size read from that inode.
    fn listed_entry(
        &self,
        dev: &mut dyn BlockDevice,
        itable: &mut dirscan::InodeBlockCache,
        name: &[u8],
        inode: u32,
    ) -> crate::fs::DirEntry {
        // A damaged entry — an inode number past the table, or an
        // inode that cannot be read — is still listed, as `Unknown`,
        // rather than failing the listing of every sibling with it
        // (the kernel's readdir returns such names too). Opening it
        // then reports the actual problem.
        let child = if inode > self.sb.inodes_count {
            None
        } else {
            self.read_inode_cached(dev, inode, itable).ok()
        };
        let (kind, size) = match child {
            Some(child) => {
                let kind = kind_from_mode(child.mode);
                let size = if matches!(kind, crate::fs::EntryKind::Regular) {
                    child.file_size()
                } else {
                    0
                };
                (kind, size)
            }
            None => (crate::fs::EntryKind::Unknown, 0),
        };
        crate::fs::DirEntry {
            name: String::from_utf8_lossy(name).into_owned(),
            inode,
            kind,
            size,
        }
    }

    /// The parent and the entry regions of the inline directory `ino`
    /// (`EXT4_INLINE_DATA_FL`): `i_block` holds the parent's inode number
    /// in its first four bytes and entries in the other 56, and the
    /// `system.data` attribute's value, when it has one, is a second
    /// region of entries. Neither `.` nor `..` is stored as an entry.
    ///
    /// Each region must be a whole chain of entries, every `rec_len` and
    /// name inside it, as the kernel leaves them; anything else is an
    /// error, so the regions returned can be walked as directory blocks.
    fn inline_dir(&self, dev: &mut dyn BlockDevice, ino: u32, inode: &Inode) -> Result<InlineDir> {
        let body = extent::iblock_to_bytes(&inode.block);
        let parent = u32::from_le_bytes(body[0..4].try_into().unwrap());
        if parent == 0 || parent > self.sb.inodes_count {
            return Err(crate::Error::InvalidImage(format!(
                "ext: inline directory inode {ino} names parent inode {parent}, \
                 which does not exist"
            )));
        }
        let regions = [
            body[INLINE_DIR_PARENT_BYTES..].to_vec(),
            self.inline_data_tail(dev, ino)?.unwrap_or_default(),
        ];
        let with_filetype = self.has_filetype();
        for region in &regions {
            let mut off = 0usize;
            while off < region.len() {
                let Some(entry) = dir::decode_entry(&region[off..], with_filetype) else {
                    return Err(crate::Error::InvalidImage(format!(
                        "ext: inline directory inode {ino} has a malformed entry at \
                         byte {off} of a {}-byte region",
                        region.len()
                    )));
                };
                off += entry.rec_len;
            }
        }
        Ok(InlineDir { parent, regions })
    }

    /// The entries of the directory inode `ino` with each name as the
    /// bytes on disk, which need not be UTF-8: [`Self::list_inode`] turns
    /// names into `String`s lossily, so two such names can list alike
    /// and neither can be spelled back exactly. A name from here goes to
    /// [`Self::lookup_dir_entry`] as it is. `.` and `..` are included,
    /// and no entry's inode is read.
    pub fn list_inode_raw(&self, dev: &mut dyn BlockDevice, ino: u32) -> Result<Vec<RawDirEntry>> {
        let inode = self.read_inode(dev, ino)?;
        if inode.mode & constants::S_IFMT != constants::S_IFDIR {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: inode {ino} is not a directory"
            )));
        }
        let with_filetype = self.has_filetype();
        let mut out = Vec::new();
        if inode.flags & constants::EXT4_INLINE_DATA_FL != 0 {
            let inline = self.inline_dir(dev, ino, &inode)?;
            for (name, inode) in [(&b"."[..], ino), (&b".."[..], inline.parent)] {
                out.push(RawDirEntry {
                    name: name.to_vec(),
                    inode,
                });
            }
            for region in &inline.regions {
                raw_dir_entries(region, with_filetype, &mut out);
            }
            return Ok(out);
        }
        // Same clamp as `list_inode`.
        let bs = self.layout.block_size;
        let device_blocks = self.sb.blocks_count as u64;
        let n_blocks = (inode.size.div_ceil(bs) as u64).min(device_blocks) as u32;
        let metadata_csum = self.has_metadata_csum();
        let indexed = inode.flags & constants::EXT4_INDEX_FL != 0;
        self.for_each_dir_block(dev, &inode, n_blocks, |_, n, block| {
            let data = dirent_area(block, indexed && n == 0, metadata_csum);
            raw_dir_entries(data, with_filetype, &mut out);
            Ok(true)
        })?;
        Ok(out)
    }

    /// [`Self::lookup_dir_entry`] for one component of a path given as a
    /// `&str`. A name that is not UTF-8 cannot be spelled in one; it is
    /// listed with U+FFFD in place of each bad sequence
    /// ([`Self::list_inode`]). So that every listed name can be opened,
    /// a component that matches no entry exactly and contains U+FFFD
    /// also matches the entry whose name lists as it, when there is
    /// exactly one; several are an error rather than a guess.
    fn lookup_component(
        &self,
        dev: &mut dyn BlockDevice,
        dir_ino: u32,
        comp: &str,
    ) -> Result<Option<u32>> {
        if let Some(ino) = self.lookup_dir_entry(dev, dir_ino, comp.as_bytes())? {
            return Ok(Some(ino));
        }
        if !comp.contains(char::REPLACEMENT_CHARACTER) {
            return Ok(None);
        }
        let entries = self.list_inode_raw(dev, dir_ino)?;
        let mut hits = entries.iter().filter(|e| {
            std::str::from_utf8(&e.name).is_err() && String::from_utf8_lossy(&e.name) == comp
        });
        match (hits.next(), hits.next()) {
            (None, _) => Ok(None),
            (Some(e), None) if e.inode <= self.sb.inodes_count => Ok(Some(e.inode)),
            (Some(e), None) => Err(crate::Error::InvalidImage(format!(
                "ext: directory entry references inode {} beyond inode count {}",
                e.inode, self.sb.inodes_count
            ))),
            (Some(_), Some(_)) => Err(crate::Error::InvalidArgument(format!(
                "ext: {comp:?} stands for more than one non-UTF-8 name in directory \
                 {dir_ino}; use Ext::list_inode_raw and Ext::lookup_dir_entry"
            ))),
        }
    }

    /// Drop every cached path resolution ([`Self::path_cache`],
    /// [`Self::last_created`]). Called by everything that can change
    /// what an existing path names.
    pub(crate) fn invalidate_path_cache(&mut self) {
        if !self.path_cache.is_empty() {
            self.path_cache.clear();
        }
        self.last_created = None;
    }

    /// Remember that directory `key` (a canonical path, see
    /// [`canonical_path`]) is inode `ino`.
    fn cache_dir_path(&mut self, key: String, ino: u32) {
        if self.path_cache.len() >= PATH_CACHE_MAX {
            self.path_cache.clear();
        }
        self.path_cache.insert(key, ino);
    }

    /// Record a just-created entry: its path becomes
    /// [`Self::last_created`], and a directory also goes into
    /// [`Self::path_cache`] so its children resolve their parent without
    /// a scan of the grandparent.
    fn note_created(&mut self, parent: &str, name: &str, ino: u32, is_dir: bool) {
        let mut key = canonical_path(parent);
        if key.len() > 1 {
            key.push('/');
        }
        key.push_str(name);
        if is_dir {
            self.cache_dir_path(key.clone(), ino);
        }
        self.last_created = Some((key, ino));
    }

    /// [`Self::path_to_inode`] through [`Self::path_cache`] /
    /// [`Self::last_created`]: resolves from the longest cached
    /// directory prefix of `path` and caches each directory it walks
    /// through. Same answer (and same errors) as the uncached walk.
    pub(crate) fn path_to_inode_cached(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<u32> {
        if !path.starts_with('/') {
            return self.path_to_inode(dev, path);
        }
        let key = canonical_path(path);
        if let Some((k, ino)) = &self.last_created
            && *k == key
        {
            return Ok(*ino);
        }
        // Component boundaries: `key[..ends[i]]` is the path of the
        // first `i + 1` components.
        let ends: Vec<usize> = key
            .match_indices('/')
            .map(|(i, _)| i)
            .skip(1)
            .chain(std::iter::once(key.len()))
            .filter(|_| key.len() > 1)
            .collect();
        // Longest cached prefix.
        let mut cur = constants::INO_ROOT_DIR;
        let mut done = 0usize;
        for (i, &end) in ends.iter().enumerate().rev() {
            if let Some(&ino) = self.path_cache.get(&key[..end]) {
                cur = ino;
                done = i + 1;
                break;
            }
        }
        for i in done..ends.len() {
            let start = if i == 0 { 1 } else { ends[i - 1] + 1 };
            let comp = &key[start..ends[i]];
            cur = self.lookup_component(dev, cur, comp)?.ok_or_else(|| {
                crate::Error::InvalidArgument(format!("ext: no such entry {comp:?} in path"))
            })?;
            // Every component but the last is a directory the walk went
            // through; the leaf may be anything, so it isn't cached.
            if i + 1 < ends.len() {
                self.cache_dir_path(key[..ends[i]].to_string(), cur);
            }
        }
        Ok(cur)
    }

    /// Resolve an absolute path (must start with '/') to its inode number.
    /// Each component is matched exactly; symlinks are NOT followed in v1.
    pub fn path_to_inode(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<u32> {
        if !path.starts_with('/') {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: path must be absolute, got {path:?}"
            )));
        }
        let mut cur = constants::INO_ROOT_DIR;
        for comp in path.split('/').filter(|c| !c.is_empty()) {
            cur = self.lookup_component(dev, cur, comp)?.ok_or_else(|| {
                crate::Error::InvalidArgument(format!("ext: no such entry {comp:?} in path"))
            })?;
        }
        Ok(cur)
    }

    /// Resolve one path component inside the directory `dir_ino`,
    /// returning its inode number, or `None` when the name isn't there.
    ///
    /// This is the names-only counterpart to [`Self::list_inode`]:
    /// resolving a path needs nothing but the inode number, while
    /// `list_inode` builds a full [`crate::fs::DirEntry`] and therefore
    /// reads *every* child's inode to fill in its kind and size.
    /// `path_to_inode` used to go through it, so a lookup in a
    /// directory of 20 000 files cost 20 000 inode-table reads per
    /// component.
    pub fn lookup_dir_entry(
        &self,
        dev: &mut dyn BlockDevice,
        dir_ino: u32,
        name: &[u8],
    ) -> Result<Option<u32>> {
        if let Some(index) = &self.insert_index
            && index.ino == dir_ino
            && !index.full
            && !matches!(name, b"." | b"..")
        {
            return Ok(index.names.get(name).copied());
        }
        let inode = self.read_inode(dev, dir_ino)?;
        if inode.mode & constants::S_IFMT != constants::S_IFDIR {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: inode {dir_ino} is not a directory"
            )));
        }
        if inode.flags & constants::EXT4_INLINE_DATA_FL != 0 {
            let inline = self.inline_dir(dev, dir_ino, &inode)?;
            match name {
                b"." => return Ok(Some(dir_ino)),
                b".." => return Ok(Some(inline.parent)),
                _ => {}
            }
            for region in &inline.regions {
                let found = self.find_name_in_dir_block(region, self.has_filetype(), name)?;
                if found.is_some() {
                    return Ok(found);
                }
            }
            return Ok(None);
        }
        let bs = self.layout.block_size;
        // Same clamp as `list_inode`: a forged `i_size` must not send the
        // scan past the end of the volume.
        let device_blocks = self.sb.blocks_count as u64;
        let n_blocks = (inode.size.div_ceil(bs) as u64).min(device_blocks) as u32;
        let with_filetype = self.has_filetype();
        let metadata_csum = self.has_metadata_csum();
        let indexed = inode.flags & constants::EXT4_INDEX_FL != 0;
        // Indexed directory: the hash names the one leaf to search. A
        // miss there is not trusted (collision chains, entries placed
        // by an index-unaware writer); the linear scan below decides.
        if indexed && let Some(ino) = self.htree_find(dev, &inode, n_blocks, name)? {
            return Ok(Some(ino));
        }
        let mut found = None;
        self.for_each_dir_block(dev, &inode, n_blocks, |_, n, block| {
            let data = dirent_area(block, indexed && n == 0, metadata_csum);
            found = self.find_name_in_dir_block(data, with_filetype, name)?;
            Ok(found.is_none())
        })?;
        Ok(found)
    }

    /// Scan one directory block's dirent list for `name`. Skips free
    /// slots the way [`Self::decode_directory_entries`] does (inode 0 or
    /// an emptied name) and rejects an entry pointing past the inode
    /// count.
    fn find_name_in_dir_block(
        &self,
        bytes: &[u8],
        with_filetype: bool,
        name: &[u8],
    ) -> Result<Option<u32>> {
        let mut off = 0usize;
        while off < bytes.len() {
            let Some(entry) = dir::decode_entry(&bytes[off..], with_filetype) else {
                break;
            };
            if entry.inode != 0 && !entry.name.is_empty() {
                if entry.inode > self.sb.inodes_count {
                    return Err(crate::Error::InvalidImage(format!(
                        "ext: directory entry references inode {} beyond inode count {}",
                        entry.inode, self.sb.inodes_count
                    )));
                }
                if entry.name == name {
                    return Ok(Some(entry.inode));
                }
            }
            if entry.rec_len == 0 {
                break;
            }
            off += entry.rec_len;
        }
        Ok(None)
    }

    /// Open a streaming reader over the regular file at `ino`. The reader
    /// holds a mutable borrow of `dev` for its lifetime; reads pull the
    /// file's data blocks lazily through a per-block fetch.
    /// Read this inode's extended attributes. Combines two storage
    /// locations: inline xattrs in the extended inode body (when
    /// `inode_size > 128`, post-`i_extra_isize`) and external block
    /// xattrs (pointed at by `inode.file_acl`). Inline entries come
    /// first to match the kernel's ordering.
    ///
    /// The per-block CRC32C isn't validated here.
    ///
    /// A value kept in an EA inode (`ea_inode`) is read from that inode.
    /// The call is all or nothing: an attribute whose name is not UTF-8,
    /// or whose EA inode cannot be read, fails it, so that a caller
    /// copying the attributes never drops one without knowing.
    ///
    /// ext4 does not require a name to be UTF-8 (the kernel takes any
    /// bytes but NUL after the namespace prefix), while
    /// [`xattr::Xattr::name`] is a `String`: such a name is an
    /// [`crate::Error::InvalidImage`] that gives the inode and the name.
    /// [`Self::read_xattrs_raw`] returns every attribute, that one too,
    /// and [`crate::fs::Filesystem::list_xattrs`] lists it under its
    /// lossy name.
    pub fn read_xattrs(&self, dev: &mut dyn BlockDevice, ino: u32) -> Result<Vec<xattr::Xattr>> {
        let mut out = Vec::new();
        for x in self.stored_xattrs(dev, ino)? {
            let name = x.utf8_name().map_err(|_| {
                crate::Error::InvalidImage(format!(
                    "ext: inode {ino} has an xattr whose name is not valid UTF-8 (\"{}\"); \
                     Ext::read_xattrs_raw returns it with its name as bytes",
                    x.full_name().escape_ascii()
                ))
            })?;
            let value = self.xattr_value(dev, ino, x.value)?;
            out.push(xattr::Xattr { name, value });
        }
        Ok(out)
    }

    /// [`Self::read_xattrs`] with each name as the bytes on disk (a name
    /// need not be UTF-8) and each value read on its own: an attribute
    /// whose value cannot be read (a damaged EA inode) carries that
    /// error, and the others are returned with it. The call itself
    /// fails only when the attribute block or the inode's attribute area
    /// cannot be decoded.
    pub fn read_xattrs_raw(
        &self,
        dev: &mut dyn BlockDevice,
        ino: u32,
    ) -> Result<Vec<xattr::RawXattr>> {
        let mut out = Vec::new();
        for x in self.stored_xattrs(dev, ino)? {
            let name = x.full_name();
            let value = self.xattr_value(dev, ino, x.value);
            out.push(xattr::RawXattr { name, value });
        }
        Ok(out)
    }

    /// The attributes of `ino` as their entries store them: in-inode
    /// ones first, then the external block's.
    fn stored_xattrs(
        &self,
        dev: &mut dyn BlockDevice,
        ino: u32,
    ) -> Result<Vec<xattr::StoredXattr>> {
        let mut out = Vec::new();
        // Inline xattrs only exist when the on-disk inode is bigger than
        // the classic 128 bytes.
        if self.layout.inode_size > inode::INODE_BASE_SIZE as u16 {
            out.extend(self.read_inline_xattrs(dev, ino)?);
        }
        let inode = self.read_inode(dev, ino)?;
        if inode.file_acl != 0 {
            let bs = self.layout.block_size as usize;
            let mut block = vec![0u8; bs];
            dev.read_at(inode.file_acl as u64 * bs as u64, &mut block)?;
            out.extend(xattr::decode_block_stored(&block)?);
        }
        Ok(out)
    }

    /// The value of one attribute of inode `owner`, fetched from its EA
    /// inode when it is kept in one.
    fn xattr_value(
        &self,
        dev: &mut dyn BlockDevice,
        owner: u32,
        value: xattr::StoredValue,
    ) -> Result<Vec<u8>> {
        use std::io::Read as _;
        let (inum, size) = match value {
            xattr::StoredValue::Here(value) => return Ok(value),
            xattr::StoredValue::Inode { inum, size } => (inum, size),
        };
        let bad = |why: &str| {
            crate::Error::InvalidImage(format!(
                "ext: inode {owner} keeps an xattr value in EA inode {inum}: {why}"
            ))
        };
        if self.sb.feature_incompat & constants::feature::INCOMPAT_EA_INODE == 0 {
            return Err(bad("the volume does not have the ea_inode feature"));
        }
        if inum == 0 || inum > self.layout.inodes_count {
            return Err(bad("no such inode"));
        }
        // The entry's size is untrusted and sizes the buffer below: it
        // must be within the format's limit and be the EA inode's own.
        if size > EA_INODE_VALUE_MAX {
            return Err(bad("the value is larger than an xattr can be"));
        }
        let inode = self.read_inode(dev, inum)?;
        if inode.mode & constants::S_IFMT != constants::S_IFREG
            || inode.flags & EXT4_EA_INODE_FL == 0
        {
            return Err(bad("it is not an EA inode"));
        }
        if inode.file_size() != size as u64 {
            return Err(bad("its size is not the value's"));
        }
        let mut value = vec![0u8; size as usize];
        self.open_file_reader(dev, inum)?.read_exact(&mut value)?;
        Ok(value)
    }

    /// The value of the `system.data` attribute of `ino`: what an
    /// `EXT4_INLINE_DATA_FL` inode holds past its `i_block`. `None` when
    /// the inode has no such attribute. Only this attribute is resolved,
    /// so another one that cannot be read does not get in the way.
    fn inline_data_tail(&self, dev: &mut dyn BlockDevice, ino: u32) -> Result<Option<Vec<u8>>> {
        for x in self.stored_xattrs(dev, ino)? {
            if x.full_name() == INLINE_DATA_XATTR.as_bytes() {
                return match x.value {
                    xattr::StoredValue::Here(value) => Ok(Some(value)),
                    xattr::StoredValue::Inode { .. } => Err(crate::Error::InvalidImage(format!(
                        "ext: inode {ino} keeps its inline data in an EA inode"
                    ))),
                };
            }
        }
        Ok(None)
    }

    /// Read inline xattrs from the extended-inode area. `read_inode`
    /// only returns the 128-byte base struct, so this re-reads the full
    /// on-disk inode (`layout.inode_size` bytes) and walks anything past
    /// the standard fields + `i_extra_isize`.
    fn read_inline_xattrs(
        &self,
        dev: &mut dyn BlockDevice,
        ino: u32,
    ) -> Result<Vec<xattr::StoredXattr>> {
        let (group, idx) = self.inode_location(ino);
        if group as usize >= self.layout.groups.len() {
            return Err(crate::Error::InvalidImage(format!(
                "ext: inode {ino} maps to group {group} beyond {} groups",
                self.layout.groups.len()
            )));
        }
        let table_block = self.layout.groups[group as usize].inode_table;
        let bs = self.layout.block_size as u64;
        let inode_size = self.layout.inode_size as usize;
        let off = table_block as u64 * bs + idx as u64 * inode_size as u64;
        let mut buf = vec![0u8; inode_size];
        dev.read_at(off, &mut buf)?;
        // i_extra_isize is the first u16 of the extended area at offset 128.
        if buf.len() < 130 {
            return Ok(Vec::new());
        }
        let extra_isize = u16::from_le_bytes(buf[128..130].try_into().unwrap()) as usize;
        let inline_start = inode::INODE_BASE_SIZE + extra_isize;
        if inline_start >= buf.len() {
            return Ok(Vec::new());
        }
        xattr::decode_inline_stored(&buf[inline_start..])
    }

    /// Attach the given extended attributes to a freshly-staged inode.
    /// Allocates one data block, encodes the xattrs into it, stamps the
    /// CRC32C if `metadata_csum` is on, points `inode.file_acl` at the
    /// new block, and sets `COMPAT_EXT_ATTR` on the superblock.
    ///
    /// `ino` MUST refer to an inode that was just added via one of the
    /// `add_*_to` methods (i.e. it lives in `self.inodes`). Setting
    /// xattrs on a disk-resident inode is a separate code path and is
    /// not implemented in v1.
    pub fn set_xattrs(
        &mut self,
        dev: &mut dyn BlockDevice,
        ino: u32,
        xattrs: &[xattr::Xattr],
    ) -> Result<()> {
        self.check_not_stale_after_replay()?;
        if xattrs.is_empty() {
            return Ok(());
        }
        let bs = self.layout.block_size;
        let mut block = xattr::encode_block(xattrs, bs as usize)?;
        self.commit_before_allocating(dev, 1)?;
        let block_num = self.alloc_data_block()?;
        self.autogrow_sync_dev(dev)?;
        if self.has_metadata_csum() {
            xattr::stamp_checksum(&mut block, self.csum_seed(), block_num as u64);
        }
        dev.write_at(block_num as u64 * bs as u64, &block)?;

        let entry = self.staged_inode_mut(ino).ok_or_else(|| {
            crate::Error::Unsupported(format!(
                "ext: set_xattrs on disk-resident inode {ino} not yet supported"
            ))
        })?;
        entry.file_acl = block_num;
        entry.blocks_512 += bs / 512;
        self.sb.feature_compat |= constants::feature::COMPAT_EXT_ATTR;
        Ok(())
    }

    /// Read the target of the symlink at inode `ino`. Errors if the inode
    /// isn't a symlink.
    ///
    /// ext stores short symlinks (≤ 60 bytes) inline in the inode's
    /// `block` array; longer ones go through the normal block-pointer
    /// machinery and are streamed via [`Self::open_file_reader`].
    ///
    /// A target is bytes, and need not be UTF-8: each sequence that is
    /// not comes back as U+FFFD here. [`Self::read_symlink_target_raw`]
    /// returns the target as stored.
    pub fn read_symlink_target(&self, dev: &mut dyn BlockDevice, ino: u32) -> Result<String> {
        let target = self.read_symlink_target_raw(dev, ino)?;
        Ok(String::from_utf8_lossy(&target).into_owned())
    }

    /// [`Self::read_symlink_target`] with the target as the bytes on
    /// disk, which need not be UTF-8: what a copy of the symlink must
    /// carry for the copy to point where the original does.
    pub fn read_symlink_target_raw(&self, dev: &mut dyn BlockDevice, ino: u32) -> Result<Vec<u8>> {
        use std::io::Read as _;
        let inode = self.read_inode(dev, ino)?;
        if inode.mode & constants::S_IFMT != constants::S_IFLNK {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: inode {ino} is not a symlink"
            )));
        }
        // The size is attacker-controlled and feeds `Vec::with_capacity(size)`
        // below → OOM. A POSIX symlink target is bounded by PATH_MAX and
        // never exceeds a single block; reject larger as a forged image
        // before allocating. The cap is on the full 64-bit size
        // (`i_size_high` too), which is what the reader below goes by:
        // capping `i_size` alone let a symlink with a zero low half and a
        // non-zero high half be read for as many GiB as the high half said.
        let max_symlink = (self.layout.block_size as usize).max(4096);
        let size = inode.file_size();
        if size > max_symlink as u64 {
            return Err(crate::Error::InvalidImage(format!(
                "ext: symlink target size {size} exceeds max {max_symlink}"
            )));
        }
        let size = size as usize;
        // Fast (inline) symlink: target is in the 60 bytes of block[].
        // See [`Self::is_fast_symlink`] — a symlink that carries an
        // external xattr block still keeps its target in `i_block`
        // even though `i_blocks` is non-zero; requiring `i_blocks == 0`
        // made us read the xattr block as the target.
        if self.is_fast_symlink(&inode) {
            let mut bytes = [0u8; 60];
            for (i, &w) in inode.block.iter().enumerate() {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
            return Ok(bytes[..size].to_vec());
        }
        // An inline-data symlink keeps its target as an inline file keeps
        // its body: the first 60 bytes in `i_block`, the rest in the
        // `system.data` attribute. Up to 60 bytes it reads as a fast
        // symlink above; past that it is not one, and `i_block` is not a
        // block map either.
        if inode.flags & constants::EXT4_INLINE_DATA_FL != 0 {
            return self.inline_data_body(dev, ino, &inode);
        }
        // Slow symlink: stored in data blocks, same as a regular file's body.
        // Spoof the mode bits so open_file_reader accepts it.
        let mut reg_inode = inode;
        reg_inode.mode = (reg_inode.mode & !constants::S_IFMT) | constants::S_IFREG;
        let reader = FileReader {
            ext: self,
            dev,
            inode: reg_inode,
            pos: 0,
            block_buf: vec![0u8; self.layout.block_size as usize],
            cached_block: u32::MAX,
            run_start: 0,
            run: None,
            inline: None,
        };
        let mut buf = Vec::with_capacity(size);
        // Never more than the target's length, whatever the reader finds.
        let mut r = reader.take(size as u64);
        r.read_to_end(&mut buf)?;
        buf.truncate(size);
        Ok(buf)
    }

    pub fn open_file_reader<'a>(
        &'a self,
        dev: &'a mut dyn BlockDevice,
        ino: u32,
    ) -> Result<FileReader<'a>> {
        let inode = self.read_inode(dev, ino)?;
        if inode.mode & constants::S_IFMT != constants::S_IFREG {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: inode {ino} is not a regular file"
            )));
        }
        // An encrypted file's blocks hold ciphertext; handing that out as
        // the file's content would be silently wrong data.
        if inode.flags & constants::EXT4_ENCRYPT_FL != 0 {
            return Err(crate::Error::Unsupported(format!(
                "ext: inode {ino} is encrypted (fscrypt); its content cannot be read"
            )));
        }
        // Inline-data files: the body is the first 60 bytes of `i_block`
        // followed by the `system.data` xattr value. Assemble it once
        // here so `read` never indexes `i_block` past its 60 bytes.
        let inline = if inode.flags & constants::EXT4_INLINE_DATA_FL != 0 {
            Some(self.inline_data_body(dev, ino, &inode)?)
        } else {
            None
        };
        Ok(FileReader {
            ext: self,
            dev,
            inode,
            pos: 0,
            block_buf: vec![0u8; self.layout.block_size as usize],
            cached_block: u32::MAX,
            run_start: 0,
            run: None,
            inline,
        })
    }

    /// Assemble the full body of an `EXT4_INLINE_DATA_FL` inode:
    /// `i_block[..min(size, 60)]` followed by the `system.data` xattr
    /// value. Errors when the inode claims more bytes than the two
    /// locations hold (a forged or unsupported layout) instead of
    /// reading past `i_block`.
    fn inline_data_body(
        &self,
        dev: &mut dyn BlockDevice,
        ino: u32,
        inode: &Inode,
    ) -> Result<Vec<u8>> {
        let size = inode.file_size();
        let iblock = extent::iblock_to_bytes(&inode.block);
        let head = (size as usize).min(INLINE_DATA_IBLOCK_BYTES);
        let mut body = iblock[..head].to_vec();
        if size as usize > head {
            let tail = self.inline_data_tail(dev, ino)?.unwrap_or_default();
            let need = size as usize - head;
            if tail.len() < need {
                return Err(crate::Error::InvalidImage(format!(
                    "ext: inline-data inode {ino} claims {size} bytes but i_block + \
                     system.data hold only {}",
                    head + tail.len()
                )));
            }
            body.extend_from_slice(&tail[..need]);
        }
        Ok(body)
    }
}

/// Streaming reader over a regular file's data blocks. Constructed via
/// [`Ext::open_file_reader`]. A block-aligned read of at least one block
/// goes straight from the device into the caller's buffer, as one device
/// read per physically-contiguous run; unaligned and sub-block reads go
/// through an internal one-block buffer. No full-file allocation.
pub struct FileReader<'a> {
    ext: &'a Ext,
    dev: &'a mut dyn BlockDevice,
    inode: Inode,
    pos: u64,
    block_buf: Vec<u8>,
    /// Block number currently in `block_buf`, or `u32::MAX` if empty.
    cached_block: u32,
    /// Logical block `run` starts at.
    run_start: u32,
    /// The last mapping resolved, so the blocks after the first of a run
    /// need no tree walk (each walk re-reads indirect / extent blocks).
    run: Option<map::BlockRun>,
    /// The whole body of an inline-data inode (`i_block` + `system.data`),
    /// assembled at open; `None` for block-mapped files.
    inline: Option<Vec<u8>>,
}

impl<'a> Read for FileReader<'a> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let total = self.inode.file_size();
        if self.pos >= total {
            return Ok(0);
        }
        // Inline-data fast path: the body was assembled at open.
        if let Some(inline) = &self.inline {
            let pos = (self.pos as usize).min(inline.len());
            let n = out.len().min(inline.len() - pos);
            out[..n].copy_from_slice(&inline[pos..pos + n]);
            self.pos += n as u64;
            return Ok(n);
        }
        let bs = self.ext.layout.block_size as u64;
        // Logical block numbers are 32-bit on disk; a forged 64-bit size
        // can put `pos` past the last one, where a cut to 32 bits would
        // wrap around and serve the start of the file again.
        let block_idx = u32::try_from(self.pos / bs).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "ext: read past the last logical block a file can map",
            )
        })?;
        let block_off = (self.pos % bs) as usize;
        let remaining_in_file = total - self.pos;
        // Bulk path: a block-aligned read that covers at least one whole
        // block (or the whole tail of the file) is served straight into
        // `out`, one device read for as much of the contiguous run as
        // `out` holds.
        if block_off == 0 && out.len() as u64 >= bs.min(remaining_in_file) {
            let (phys, left) = self.mapped(block_idx)?;
            let n = (out.len() as u64)
                .min(remaining_in_file)
                .min(left as u64 * bs) as usize;
            if phys == 0 {
                out[..n].fill(0);
            } else {
                self.dev
                    .read_at(phys as u64 * bs, &mut out[..n])
                    .map_err(std::io::Error::other)?;
            }
            self.pos += n as u64;
            return Ok(n);
        }
        if self.cached_block != block_idx {
            let (abs, _) = self.mapped(block_idx)?;
            if abs == 0 {
                self.block_buf.fill(0);
            } else {
                self.dev
                    .read_at(abs as u64 * bs, &mut self.block_buf)
                    .map_err(std::io::Error::other)?;
            }
            self.cached_block = block_idx;
        }
        let remaining_in_block = bs as usize - block_off;
        let n = out
            .len()
            .min(remaining_in_block)
            .min(usize::try_from(remaining_in_file).unwrap_or(usize::MAX));
        out[..n].copy_from_slice(&self.block_buf[block_off..block_off + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl FileReader<'_> {
    /// Physical block of logical block `n` (0 for a hole) and how many
    /// blocks from `n` on stay contiguous with it. Served from the cached
    /// run when `n` falls inside it; otherwise one tree walk.
    fn mapped(&mut self, n: u32) -> std::io::Result<(u32, u32)> {
        if let Some(run) = self.run
            && n >= self.run_start
            && n - self.run_start < run.len
        {
            let k = n - self.run_start;
            return Ok((run.phys_at(k), run.len - k));
        }
        let run = self
            .ext
            .file_block_run(self.dev, &self.inode, n)
            .map_err(std::io::Error::other)?;
        self.run_start = n;
        self.run = Some(run);
        Ok((run.phys, run.len))
    }
}

impl<'a> std::io::Seek for FileReader<'a> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        let total = self.inode.file_size() as i128;
        let new = match pos {
            std::io::SeekFrom::Start(n) => n as i128,
            std::io::SeekFrom::Current(d) => self.pos as i128 + d as i128,
            std::io::SeekFrom::End(d) => total + d as i128,
        };
        if new < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ext: seek to negative offset",
            ));
        }
        self.pos = new as u64;
        Ok(self.pos)
    }
}

impl<'a> crate::fs::FileReadHandle for FileReader<'a> {
    fn len(&self) -> u64 {
        // `i_size_high` counts too: a > 4 GiB file used to report only
        // the low 32 bits here while `read` served the full body.
        self.inode.file_size()
    }
}

/// Decode every group descriptor in `gdt` and load (or synthesise) each
/// group's bitmaps. Shared by `open` and the post-replay reload.
///
/// On a filesystem with group-descriptor checksums (`uninit_bg` /
/// `metadata_csum`) mke2fs leaves most groups' bitmaps unwritten and
/// flags them `BG_BLOCK_UNINIT` / `BG_INODE_UNINIT`; the on-disk bitmap
/// blocks then hold garbage. Reading them verbatim (as this used to)
/// let the allocator hand out metadata blocks and "used" inodes. Such
/// groups get a synthesised bitmap here and lose the flag, so the
/// bitmap we later flush is authoritative. Groups lacking
/// `BG_INODE_ZEROED` record where their never-zeroed inode-table tail
/// starts so the flush can zero it before landing inodes there.
/// The part of directory block `buf` to walk as a dirent list.
///
/// Every block is read linearly, the way the kernel falls back to when
/// an htree is unusable, including an indexed directory's block 0 (its
/// dx_root). A sound dx_root is a `.` entry and a `..` entry whose
/// `rec_len` spans the rest of the block, so the walk sees exactly those
/// two; the index data hides inside `..`. Reading only that 24-byte
/// façade instead, as this once did, lost every entry that an
/// htree-unaware writer — the old ext2 driver, which ignores
/// `EXT2_INDEX_FL` — had placed in block 0 by splitting `..`. Interior
/// dx nodes are a single free entry spanning the block and are skipped
/// as such.
///
/// With `metadata_csum` a leaf block ends in a 12-byte checksum tail,
/// which is cut off; a dx_root keeps its own tail inside `..`, so it is
/// walked whole.
fn dirent_area(buf: &[u8], dx_root: bool, metadata_csum: bool) -> &[u8] {
    if metadata_csum && !dx_root {
        &buf[..buf.len() - dir::CSUM_TAIL_LEN]
    } else {
        buf
    }
}

/// A symlink target as the path [`crate::fs::Filesystem::read_symlink`]
/// returns. On Unix a path is bytes and holds any target exactly;
/// elsewhere one that is not UTF-8 gets U+FFFD for each bad sequence.
fn symlink_target_path(target: Vec<u8>) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        std::ffi::OsString::from_vec(target).into()
    }
    #[cfg(not(unix))]
    {
        String::from_utf8_lossy(&target).into_owned().into()
    }
}

/// The bytes to store for a symlink target given as a path: the path's
/// own bytes on Unix, where it need not be UTF-8, and its UTF-8 form
/// elsewhere.
fn symlink_target_bytes(target: &std::path::Path) -> Result<&[u8]> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        Ok(target.as_os_str().as_bytes())
    }
    #[cfg(not(unix))]
    {
        target
            .to_str()
            .map(str::as_bytes)
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 symlink target".into()))
    }
}

/// An `EXT4_INLINE_DATA_FL` directory keeps its entries in `i_block`
/// (after the parent's inode number) and the `system.data` attribute,
/// not in blocks. Walked as a block map, its entry bytes would be read
/// as block numbers, and an entry added would be written into whatever
/// block they name. Such a directory is read ([`Ext::inline_dir`]) but
/// never changed: everything that would add, remove or rewrite one of
/// its entries refuses it here.
fn reject_inline_dir(inode: &Inode, ino: u32) -> Result<()> {
    if inode.flags & constants::EXT4_INLINE_DATA_FL != 0 {
        return Err(crate::Error::Unsupported(format!(
            "ext: directory inode {ino} keeps its entries inline (inline_data); \
             changing an inline directory is not supported"
        )));
    }
    Ok(())
}

/// Bytes of an inline directory's `i_block` taken by the parent's inode
/// number, before its first entry.
const INLINE_DIR_PARENT_BYTES: usize = 4;

/// An inline directory as [`Ext::inline_dir`] reads it.
struct InlineDir {
    /// The inode `..` names.
    parent: u32,
    /// The entry regions: the rest of `i_block`, then the `system.data`
    /// value (empty when there is none). Each is a checked chain of
    /// entries.
    regions: [Vec<u8>; 2],
}

/// A directory entry with its name as the bytes on disk. See
/// [`Ext::list_inode_raw`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RawDirEntry {
    /// The name, which need not be UTF-8.
    pub name: Vec<u8>,
    /// The inode the entry names. Not checked against the inode count.
    pub inode: u32,
}

/// Append the live entries of one directory block (or inline region) to
/// `out`, skipping free slots as [`Ext::decode_directory_entries`] does.
fn raw_dir_entries(bytes: &[u8], with_filetype: bool, out: &mut Vec<RawDirEntry>) {
    let mut off = 0usize;
    while off < bytes.len() {
        let Some(entry) = dir::decode_entry(&bytes[off..], with_filetype) else {
            break;
        };
        if entry.inode != 0 && !entry.name.is_empty() {
            out.push(RawDirEntry {
                name: entry.name.to_vec(),
                inode: entry.inode,
            });
        }
        off += entry.rec_len;
    }
}

/// Read the whole group descriptor table, `gdt_blocks` blocks, each from
/// its primary location ([`layout::Layout::gdt_block_locations`]) — one
/// run after the superblock classically, one block per meta group with
/// `meta_bg`.
fn read_gdt(dev: &mut dyn BlockDevice, layout: &Layout) -> Result<Vec<u8>> {
    let bs = layout.block_size as u64;
    let total = dev.total_size();
    // Cap the allocation, sized from untrusted superblock geometry, against
    // the device before making it: a hostile image can claim a huge group
    // count / GDT, driving an unbounded `vec![]` → OOM.
    let gdt_bytes = (layout.gdt_blocks as u64)
        .checked_mul(bs)
        .filter(|&n| n <= total)
        .ok_or_else(|| {
            crate::Error::InvalidImage(format!(
                "ext: group descriptor table ({} blocks) exceeds device size {total}",
                layout.gdt_blocks
            ))
        })?;
    let mut gdt = vec![0u8; gdt_bytes as usize];
    for (i, chunk) in gdt.chunks_mut(bs as usize).enumerate() {
        let blk = *layout
            .gdt_block_locations(i as u32)
            .first()
            .ok_or_else(|| {
                crate::Error::InvalidImage(format!("ext: GDT block {i} has no location"))
            })?;
        let off = blk as u64 * bs;
        if off + bs > total {
            return Err(crate::Error::InvalidImage(format!(
                "ext: GDT block {i} at block {blk} exceeds device size {total}"
            )));
        }
        dev.read_at(off, chunk)?;
    }
    Ok(gdt)
}

fn load_group_states(
    dev: &mut dyn BlockDevice,
    layout: &mut Layout,
    sb: &Superblock,
    gdt: &[u8],
) -> Result<Vec<GroupState>> {
    let bs = layout.block_size as u64;
    let desc_size = layout.desc_size;
    let group_csum = sb.feature_ro_compat
        & (constants::feature::RO_COMPAT_GDT_CSUM | constants::feature::RO_COMPAT_METADATA_CSUM)
        != 0;
    let mut groups = Vec::with_capacity(layout.groups.len());
    for i in 0..layout.groups.len() {
        let off = i * desc_size;
        let mut desc = GroupDesc::decode(&gdt[off..off + constants::GROUP_DESC_SIZE]);
        // `GroupDesc` holds the low 32 bits of each location. A 64-byte
        // descriptor carries the upper halves at 0x20..0x2C, and the
        // volume has fewer than 2^32 blocks, so a non-zero one points
        // outside it; so does a low half at or past `blocks_count`.
        // Followed as they are, the bitmaps and inodes would be read from
        // unrelated blocks.
        let hi = desc_size >= constants::GROUP_DESC_SIZE_64
            && gdt[off + 0x20..off + 0x2C].iter().any(|&b| b != 0);
        let table_end = desc.inode_table as u64 + layout.inode_table_blocks as u64;
        if hi
            || desc.block_bitmap >= layout.blocks_count
            || desc.inode_bitmap >= layout.blocks_count
            || table_end > layout.blocks_count as u64
        {
            return Err(crate::Error::InvalidImage(format!(
                "ext: group {i} keeps its bitmaps or inode table past the volume's {} \
                 blocks (block bitmap {}, inode bitmap {}, inode table {}{})",
                layout.blocks_count,
                desc.block_bitmap,
                desc.inode_bitmap,
                desc.inode_table,
                if hi { ", upper halves set" } else { "" }
            )));
        }
        // The metadata positions in `layout.groups[i]` were *computed*
        // assuming the classic contiguous layout. With flex_bg (and in
        // general for any third-party writer) the descriptor is the
        // authoritative source — overwrite the computed positions with
        // the on-disk pointers so inode/bitmap reads land correctly.
        layout.groups[i].block_bitmap = desc.block_bitmap;
        layout.groups[i].inode_bitmap = desc.inode_bitmap;
        layout.groups[i].inode_table = desc.inode_table;
        // Likewise the computed start of the data area: it assumes our
        // own flex_bg packing, which reserves inode tables for a whole
        // flex unit even past the last group — on a one-group volume
        // mke2fs made that lands beyond the group's end, and the
        // allocator found no free block on an empty filesystem. On a
        // volume that exists, the block bitmap says what is in use (its
        // bitmaps and tables included), so only the superblock and
        // descriptor area is taken as given.
        let base = layout.base_meta_blocks(i as u32);
        let g = &mut layout.groups[i];
        g.data_start = g
            .start_block
            .saturating_add(base)
            .min(g.end_block.saturating_add(1));
        let mut block_bitmap = vec![0u8; bs as usize];
        let mut inode_bitmap = vec![0u8; bs as usize];
        let mut zero_itable_from = None;
        if group_csum && desc.flags & group::BG_BLOCK_UNINIT != 0 {
            block_bitmap = synth_block_bitmap(layout, i, &desc, sb.cluster_bits());
            desc.flags &= !group::BG_BLOCK_UNINIT;
        } else {
            dev.read_at(desc.block_bitmap as u64 * bs, &mut block_bitmap)?;
        }
        if group_csum && desc.flags & group::BG_INODE_UNINIT != 0 {
            // Never-written inode bitmap: every inode is free. Pad the
            // bits past `inodes_per_group` like the writer does.
            for bit in layout.inodes_per_group..(bs as u32 * 8) {
                set_bit(&mut inode_bitmap, bit);
            }
            desc.flags &= !group::BG_INODE_UNINIT;
        } else {
            dev.read_at(desc.inode_bitmap as u64 * bs, &mut inode_bitmap)?;
        }
        if group_csum && desc.flags & group::BG_INODE_ZEROED == 0 {
            // The inode table past the used prefix was never zeroed
            // (mke2fs's lazy_itable_init). Remember where the garbage
            // starts so the first flush that lands an inode here zeroes
            // it, exactly as the kernel's `ext4_init_inode_table` would.
            let ipg = layout.inodes_per_group;
            let used = ipg.saturating_sub(desc.itable_unused as u32);
            let used_blks = (used as u64 * layout.inode_size as u64)
                .div_ceil(bs)
                .min(u32::MAX as u64);
            zero_itable_from = Some(used_blks as u32);
        }
        groups.push(GroupState {
            block_bitmap,
            inode_bitmap,
            desc,
            next_free_block_bit: 0,
            zero_itable_from,
            // Freshly loaded (open, or reload after a journal replay):
            // what is on disk may differ from what was synthesised here.
            dirty: true,
            held: None,
        });
    }
    Ok(groups)
}

/// Synthesise the block bitmap of a `BG_BLOCK_UNINIT` group the way the
/// kernel's `ext4_init_block_bitmap` does: the group's superblock
/// backup + GDT + reserved GDT blocks (when it has a backup), its own
/// block bitmap, inode bitmap and inode table when they lie inside the
/// group (with flex_bg they may live in the flex leader, whose bitmap
/// mke2fs always writes), and every bit past the group's last block.
///
/// With `bigalloc` the bitmap has a bit per cluster of
/// `1 << cluster_bits` blocks (0 otherwise): a block marks the cluster
/// it lies in, and the padding starts after the group's last cluster.
/// Indexing the bitmap by block offset there ran past its end as soon
/// as a group's metadata lay `8 * block_size` blocks into the group.
fn synth_block_bitmap(layout: &Layout, gi: usize, desc: &GroupDesc, cluster_bits: u32) -> Vec<u8> {
    let bs = layout.block_size;
    let g = layout.groups[gi];
    let mut bm = vec![0u8; bs as usize];
    let group_blocks = g.end_block - g.start_block + 1;
    let in_group = |blk: u32| blk >= g.start_block && blk <= g.end_block;
    // The layout checks let a group hold at most `8 * bs` clusters, so a
    // block inside the group always has a bit; `min` keeps that true of
    // whatever geometry gets here.
    let mut mark = |off: u32| set_bit(&mut bm, (off >> cluster_bits).min(bs * 8 - 1));
    for off in 0..layout.base_meta_blocks(gi as u32).min(group_blocks) {
        mark(off);
    }
    for blk in [desc.block_bitmap, desc.inode_bitmap] {
        if in_group(blk) {
            mark(blk - g.start_block);
        }
    }
    for k in 0..layout.inode_table_blocks {
        let blk = desc.inode_table.saturating_add(k);
        if in_group(blk) {
            mark(blk - g.start_block);
        }
    }
    let group_clusters = group_blocks.div_ceil(1 << cluster_bits);
    for bit in group_clusters..(bs * 8) {
        set_bit(&mut bm, bit);
    }
    bm
}

/// Stamp the `metadata_csum` inode checksum into a full on-disk inode
/// slot. Mirrors the kernel's `ext4_inode_csum`: chain the filesystem
/// seed, the inode number and generation, then the slot with
/// `i_checksum_lo` zeroed and — when `i_extra_isize` reaches past
/// `i_checksum_hi` — that field zeroed too. The low 16 bits land in
/// `i_checksum_lo`; the high 16 bits in `i_checksum_hi` when it fits.
pub(crate) fn stamp_inode_checksum(seed: u32, ino: u32, generation: u32, slot: &mut [u8]) {
    let has_hi = inode::extra_isize_covers_checksum_hi(slot);
    slot[inode::CHECKSUM_LO_OFF..inode::CHECKSUM_LO_OFF + 2].fill(0);
    if has_hi {
        slot[inode::CHECKSUM_HI_OFF..inode::CHECKSUM_HI_OFF + 2].fill(0);
    }
    let c = csum::inode(seed, ino, generation, slot);
    slot[inode::CHECKSUM_LO_OFF..inode::CHECKSUM_LO_OFF + 2]
        .copy_from_slice(&((c & 0xffff) as u16).to_le_bytes());
    if has_hi {
        slot[inode::CHECKSUM_HI_OFF..inode::CHECKSUM_HI_OFF + 2]
            .copy_from_slice(&((c >> 16) as u16).to_le_bytes());
    }
}

/// Build a JBD2 v2 journal superblock for a clean (never-mounted) journal.
/// Layout per linux/include/linux/jbd2.h; note that JBD2 fields are
/// **big-endian** on disk, unlike the rest of the ext filesystem.
fn build_jbd2_superblock(block_size: u32, journal_blocks: u32) -> Vec<u8> {
    let mut buf = vec![0u8; block_size as usize];
    // journal_header_s: h_magic, h_blocktype, h_sequence (each u32 BE)
    buf[0..4].copy_from_slice(&0xC03B_3998u32.to_be_bytes()); // h_magic
    buf[4..8].copy_from_slice(&4u32.to_be_bytes()); // h_blocktype = SB v2
    // 8..12: h_sequence — zero
    // journal_superblock_s body:
    buf[12..16].copy_from_slice(&block_size.to_be_bytes()); // s_blocksize
    buf[16..20].copy_from_slice(&journal_blocks.to_be_bytes()); // s_maxlen
    buf[20..24].copy_from_slice(&1u32.to_be_bytes()); // s_first = 1
    buf[24..28].copy_from_slice(&1u32.to_be_bytes()); // s_sequence
    // 28..32: s_start = 0  →  CLEAN journal, no recovery needed
    // 32..36: s_errno = 0
    // 36..48: feature_{compat,incompat,ro_compat} = 0
    // 48..64: s_uuid = 0
    buf[64..68].copy_from_slice(&1u32.to_be_bytes()); // s_nr_users = 1
    // rest zero
    buf
}

/// `path`'s components joined as `/a/b` (`/` for the root): the key
/// [`Ext::path_cache`] uses, so `/a//b/` and `/a/b` share an entry.
fn canonical_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 1);
    for comp in path.split('/').filter(|c| !c.is_empty()) {
        out.push('/');
        out.push_str(comp);
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// Split an absolute path into (parent path, last component). Errors for
/// paths that don't start with '/', that ARE just '/', or whose last
/// component contains a slash (defensive).
pub(crate) fn split_path(path: &std::path::Path) -> Result<(std::path::PathBuf, String)> {
    let s = path
        .to_str()
        .ok_or_else(|| crate::Error::InvalidArgument(format!("ext: non-UTF-8 path {path:?}")))?;
    if !s.starts_with('/') {
        return Err(crate::Error::InvalidArgument(format!(
            "ext: path must be absolute, got {s:?}"
        )));
    }
    if s == "/" {
        return Err(crate::Error::InvalidArgument(
            "ext: cannot create or remove the root".into(),
        ));
    }
    let trimmed = s.trim_end_matches('/');
    let (parent, name) = match trimmed.rsplit_once('/') {
        Some((p, n)) => (if p.is_empty() { "/" } else { p }, n),
        None => {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: bad path {s:?}"
            )));
        }
    };
    if matches!(name, "." | "..") {
        return Err(crate::Error::InvalidArgument(
            "ext: cannot modify dot entries".into(),
        ));
    }
    Ok((std::path::PathBuf::from(parent), name.to_string()))
}

impl crate::fs::FilesystemFactory for Ext {
    type FormatOpts = FormatOpts;

    fn format(dev: &mut dyn BlockDevice, opts: &Self::FormatOpts) -> Result<Self> {
        Self::format_with(dev, opts)
    }

    fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open(dev)
    }
}

impl crate::fs::Filesystem for Ext {
    fn create_file(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        src: FileSource,
        meta: FileMeta,
    ) -> Result<()> {
        self.check_writable()?;
        let (parent, name) = split_path(path)?;
        let parent_str = parent
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 parent path".into()))?;
        let parent_ino = self.path_to_inode_cached(dev, parent_str)?;
        let ino = self.add_file_to(dev, parent_ino, name.as_bytes(), src, meta)?;
        self.note_created(parent_str, &name, ino, false);
        Ok(())
    }

    fn create_file_streaming(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        body: &mut dyn std::io::Read,
        len: u64,
        meta: FileMeta,
    ) -> Result<()> {
        self.check_writable()?;
        let (parent, name) = split_path(path)?;
        let parent_str = parent
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 parent path".into()))?;
        let parent_ino = self.path_to_inode_cached(dev, parent_str)?;
        let ino = self.add_file_to_streaming(dev, parent_ino, name.as_bytes(), body, len, meta)?;
        self.note_created(parent_str, &name, ino, false);
        Ok(())
    }

    fn create_dir(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        meta: FileMeta,
    ) -> Result<()> {
        self.check_writable()?;
        let (parent, name) = split_path(path)?;
        let parent_str = parent.to_str().unwrap();
        let parent_ino = self.path_to_inode_cached(dev, parent_str)?;
        let ino = self.add_dir_to(dev, parent_ino, name.as_bytes(), meta)?;
        self.note_created(parent_str, &name, ino, true);
        Ok(())
    }

    fn create_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        target: &std::path::Path,
        meta: FileMeta,
    ) -> Result<()> {
        self.check_writable()?;
        let (parent, name) = split_path(path)?;
        let parent_str = parent.to_str().unwrap();
        let parent_ino = self.path_to_inode_cached(dev, parent_str)?;
        let target_bytes = symlink_target_bytes(target)?;
        let ino = self.add_symlink_to(dev, parent_ino, name.as_bytes(), target_bytes, meta)?;
        self.note_created(parent_str, &name, ino, false);
        Ok(())
    }

    fn create_device(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        kind: DeviceKind,
        major: u32,
        minor: u32,
        meta: FileMeta,
    ) -> Result<()> {
        self.check_writable()?;
        let (parent, name) = split_path(path)?;
        let parent_str = parent.to_str().unwrap();
        let parent_ino = self.path_to_inode_cached(dev, parent_str)?;
        let ino = self.add_device_to(dev, parent_ino, name.as_bytes(), kind, major, minor, meta)?;
        self.note_created(parent_str, &name, ino, false);
        Ok(())
    }

    fn remove(&mut self, dev: &mut dyn BlockDevice, path: &std::path::Path) -> Result<()> {
        self.check_writable()?;
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 path".into()))?;
        self.remove_path(dev, s)
    }

    fn list(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Vec<crate::fs::DirEntry>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 path".into()))?;
        let ino = self.path_to_inode(dev, s)?;
        self.list_inode(dev, ino)
    }

    fn read_file<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Box<dyn Read + 'a>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 path".into()))?;
        let ino = self.path_to_inode(dev, s)?;
        let reader = self.open_file_reader(dev, ino)?;
        Ok(Box::new(reader))
    }

    fn open_file_ro<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Box<dyn crate::fs::FileReadHandle + 'a>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 path".into()))?;
        let ino = self.path_to_inode(dev, s)?;
        let reader = self.open_file_reader(dev, ino)?;
        Ok(Box::new(reader))
    }

    fn open_file_rw<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
        flags: crate::fs::OpenFlags,
        meta: Option<FileMeta>,
    ) -> Result<Box<dyn crate::fs::FileHandle + 'a>> {
        self.check_writable()?;
        rw::open_file_rw_ext(self, dev, path, flags, meta)
    }

    fn flush(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        Self::flush(self, dev)
    }

    fn read_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<std::path::PathBuf> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 path".into()))?;
        let ino = self.path_to_inode(dev, s)?;
        // The target as stored where a path can hold it: a copy made
        // through this trait then points where the original does.
        let target = self.read_symlink_target_raw(dev, ino)?;
        Ok(symlink_target_path(target))
    }

    fn getattr(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<crate::fs::FileAttrs> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 path".into()))?;
        let ino = self.path_to_inode_cached(dev, s)?;
        let inode = self.read_inode(dev, ino)?;
        let kind = kind_from_mode(inode.mode);
        // A char/block device's number lives in `i_block[0..2]`; `rdev`
        // is the interchange word every backend shares.
        let rdev = if matches!(
            kind,
            crate::fs::EntryKind::Char | crate::fs::EntryKind::Block
        ) {
            let (major, minor) = inode::device_from_i_block(&inode.block);
            crate::fs::devnum::encode_devnum(major, minor)
        } else {
            0
        };
        // For regular files past 4 GiB the upper 32 bits of size live
        // in i_size_high (`size_hi_or_dir_acl` for regular files);
        // `file_size()` is a no-op for the others (their size_hi is 0
        // or unused as `i_dir_acl`).
        let size = if matches!(kind, crate::fs::EntryKind::Regular) {
            inode.file_size()
        } else {
            inode.size as u64
        };
        Ok(crate::fs::FileAttrs {
            kind,
            mode: inode.mode & 0o7777,
            uid: inode.uid,
            gid: inode.gid,
            size,
            blocks: inode.blocks_512 as u64,
            nlink: inode.links_count as u32,
            atime: inode.atime,
            mtime: inode.mtime,
            ctime: inode.ctime,
            rdev,
            inode: ino,
        })
    }

    fn set_attrs(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        attrs: crate::fs::SetAttrs,
    ) -> Result<()> {
        self.check_writable()?;
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 path".into()))?;
        let ino = self.path_to_inode_cached(dev, s)?;
        if let Some(m) = attrs.mode {
            self.chmod(dev, ino, m)?;
        }
        if attrs.uid.is_some() || attrs.gid.is_some() {
            let cur = self.read_inode(dev, ino)?;
            let new_uid = attrs.uid.unwrap_or(cur.uid);
            let new_gid = attrs.gid.unwrap_or(cur.gid);
            self.chown(dev, ino, new_uid, new_gid)?;
        }
        if attrs.atime.is_some() || attrs.mtime.is_some() || attrs.ctime.is_some() {
            self.set_times(dev, ino, attrs.atime, attrs.mtime, attrs.ctime)?;
        }
        Ok(())
    }

    fn truncate(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        new_size: u64,
    ) -> Result<()> {
        self.check_writable()?;
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 path".into()))?;
        let ino = self.path_to_inode(dev, s)?;
        Self::truncate(self, dev, ino, new_size)
    }

    fn rename(
        &mut self,
        dev: &mut dyn BlockDevice,
        old_path: &std::path::Path,
        new_path: &std::path::Path,
    ) -> Result<()> {
        self.check_writable()?;
        let (op, on) = split_path(old_path)?;
        let (np, nn) = split_path(new_path)?;
        let op_s = op
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 old parent".into()))?;
        let np_s = np
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 new parent".into()))?;
        let op_ino = self.path_to_inode(dev, op_s)?;
        let np_ino = self.path_to_inode(dev, np_s)?;
        Self::rename(self, dev, op_ino, on.as_bytes(), np_ino, nn.as_bytes())
    }

    fn hardlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        target_path: &std::path::Path,
        new_path: &std::path::Path,
    ) -> Result<()> {
        self.check_writable()?;
        let target_s = target_path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 target path".into()))?;
        let target_ino = self.path_to_inode_cached(dev, target_s)?;
        let (np, nn) = split_path(new_path)?;
        let np_s = np
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 new parent".into()))?;
        let np_ino = self.path_to_inode_cached(dev, np_s)?;
        self.add_link_to(dev, np_ino, nn.as_bytes(), target_ino)
    }

    fn list_xattrs(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Vec<crate::fs::XattrPair>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 path".into()))?;
        let ino = self.path_to_inode_cached(dev, s)?;
        // A name that is not UTF-8 is listed the way `list` lists such a
        // file name, with U+FFFD for each bad sequence, rather than
        // failing the listing of every other attribute of the inode as
        // the strict `read_xattrs` does. A value that cannot be read
        // still fails the call: a list has no place for its error.
        let mut out = Vec::new();
        for x in self.read_xattrs_raw(dev, ino)? {
            out.push(crate::fs::XattrPair {
                name: String::from_utf8_lossy(&x.name).into_owned(),
                value: x.value?,
            });
        }
        Ok(out)
    }

    fn set_xattrs(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        xattrs: &[crate::fs::XattrPair],
    ) -> Result<()> {
        self.check_writable()?;
        if xattrs.is_empty() {
            return Ok(());
        }
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 path".into()))?;
        let ino = self.path_to_inode_cached(dev, s)?;
        let converted: Vec<xattr::Xattr> = xattrs
            .iter()
            .map(|x| xattr::Xattr {
                name: x.name.clone(),
                value: x.value.clone(),
            })
            .collect();
        // Inherent batch writer (one external block) — resolved over the
        // trait method by argument types.
        self.set_xattrs(dev, ino, &converted)
    }

    fn grows_on_demand(&self) -> bool {
        self.autogrow.as_ref().is_some_and(|a| a.device_can_grow())
    }

    fn growth_limit(&self) -> Option<u64> {
        self.autogrow_limit_bytes()
    }

    fn statfs(&mut self, _dev: &mut dyn BlockDevice) -> Result<crate::fs::StatFs> {
        // An autogrow volume changes size between flushes, which is when
        // the superblock counts are otherwise brought up to date: count
        // from the live bitmaps so the totals and the free figures
        // describe the same geometry.
        if self.autogrow.is_some() {
            self.recompute_free_counts();
        }
        let sb = &self.sb;
        Ok(crate::fs::StatFs {
            block_size: self.layout.block_size,
            blocks: sb.blocks_count as u64,
            blocks_free: sb.free_blocks_count as u64,
            blocks_avail: sb.free_blocks_count as u64,
            inodes: sb.inodes_count as u64,
            inodes_free: sb.free_inodes_count as u64,
            name_max: 255,
        })
    }
}

/// Translate an ext mode word into a [`crate::fs::EntryKind`].
fn kind_from_mode(mode: u16) -> crate::fs::EntryKind {
    use crate::fs::EntryKind;
    match mode & constants::S_IFMT {
        constants::S_IFREG => EntryKind::Regular,
        constants::S_IFDIR => EntryKind::Dir,
        constants::S_IFLNK => EntryKind::Symlink,
        constants::S_IFCHR => EntryKind::Char,
        constants::S_IFBLK => EntryKind::Block,
        constants::S_IFIFO => EntryKind::Fifo,
        constants::S_IFSOCK => EntryKind::Socket,
        _ => EntryKind::Unknown,
    }
}

/// Append a dir entry to a directory block by shrinking the existing last
/// entry to its natural minimum and writing the new entry into the freed
/// tail.
///
/// `usable` is the byte length available for real entries — the whole
/// block, or `block_size - 12` when `metadata_csum` reserves a checksum
/// tail. The last real entry's `rec_len` always runs up to `usable`.
///
/// Returns `Ok(true)` when the entry fits and is written, `Ok(false)`
/// when the block has insufficient trailing slack (caller should grow the
/// directory by one block and retry), and `Err` only on a corrupt block.
fn try_append_dir_entry(
    block: &mut [u8],
    name: &[u8],
    inode: u32,
    file_type: u8,
    with_filetype: bool,
    usable: usize,
) -> Result<bool> {
    let needed = dir::min_rec_len(name.len());

    // Fresh-block fast path: when the sole entry is the empty placeholder
    // produced by `make_empty_dir_block` (inode=0, name_len=0, rec_len
    // spanning the usable region), overwrite it entirely with the new
    // entry rather than leaving an 8-byte zero stub at offset 0. e2fsck
    // accepts blocks that are *entirely* empty (single placeholder) and
    // blocks whose first entry is a real one, but flags "placeholder stub
    // followed by real entries" as a corrupted block.
    if let Some(first) = dir::decode_entry(block, with_filetype)
        && first.inode == 0
        && first.name.is_empty()
        && first.rec_len >= usable
        && needed <= usable
    {
        // Wipe the usable region (the csum tail past `usable` is
        // untouched), then encode the single new entry to span it.
        for b in block[..usable].iter_mut() {
            *b = 0;
        }
        let mut tail = Vec::with_capacity(usable);
        dir::encode_entry(
            &mut tail,
            inode,
            name,
            usable as u16,
            file_type,
            with_filetype,
        );
        debug_assert_eq!(tail.len(), usable);
        block[..usable].copy_from_slice(&tail);
        return Ok(true);
    }

    let (last_off, last_min, new_entry_space) = dir_block_tail(block, with_filetype, usable)?;
    let new_entry_off = last_off + last_min;
    if new_entry_space < needed {
        return Ok(false);
    }
    // Shrink the last entry's rec_len.
    block[last_off + 4..last_off + 6].copy_from_slice(&(last_min as u16).to_le_bytes());
    // Encode the new entry into a buffer, then copy.
    let mut tail = Vec::with_capacity(new_entry_space);
    dir::encode_entry(
        &mut tail,
        inode,
        name,
        new_entry_space as u16,
        file_type,
        with_filetype,
    );
    debug_assert_eq!(tail.len(), new_entry_space);
    block[new_entry_off..new_entry_off + new_entry_space].copy_from_slice(&tail);
    Ok(true)
}

/// The last entry of a directory block's dirent chain and the room after
/// it: `(offset, min_rec_len of its name, bytes free past that minimum)`.
/// The free bytes are what [`try_append_dir_entry`] can hand a new entry
/// outside its empty-block fast path.
fn dir_block_tail(
    block: &[u8],
    with_filetype: bool,
    usable: usize,
) -> Result<(usize, usize, usize)> {
    let mut off = 0usize;
    let last_off: usize;
    loop {
        let entry = dir::decode_entry(&block[off..], with_filetype).ok_or_else(|| {
            crate::Error::InvalidImage("corrupt dir entry while appending".into())
        })?;
        let next = off + entry.rec_len;
        if next >= usable {
            last_off = off;
            break;
        }
        off = next;
    }
    let last_entry = dir::decode_entry(&block[last_off..], with_filetype).expect("decode last");
    let last_min = dir::min_rec_len(last_entry.name.len());
    let last_real_end = last_off + last_entry.rec_len;
    let new_entry_off = last_off + last_min;
    Ok((last_off, last_min, last_real_end - new_entry_off))
}

/// The longest record [`try_append_dir_entry`] would accept into `block`
/// as it stands: it succeeds exactly when `min_rec_len(name) <=` this.
/// Mirrors both of its paths — a block holding only the empty
/// placeholder takes anything up to `usable`; otherwise the room after
/// the last entry.
fn dir_block_append_space(block: &[u8], with_filetype: bool, usable: usize) -> Result<usize> {
    let tail_room = dir_block_tail(block, with_filetype, usable)?.2;
    let placeholder_only = dir::decode_entry(block, with_filetype)
        .is_some_and(|e| e.inode == 0 && e.name.is_empty() && e.rec_len >= usable);
    Ok(if placeholder_only {
        tail_room.max(usable)
    } else {
        tail_room
    })
}

/// Blocks of file data buffered per device write by
/// [`Ext::add_file_to_streaming`] (256 KiB at 4 KiB blocks).
const STREAM_CHUNK_BLOCKS: usize = 64;

/// Most blocks one coalesced metadata read or write covers.
const METADATA_IO_RUN_BLOCKS: usize = 256;

/// Write `(block, image)` pairs (sorted by block, as
/// `collect_metadata_images` returns them) to their home locations,
/// merging runs of consecutive whole-block images into one device write
/// each. Same bytes, same order; far fewer calls (bitmaps, GDT copies
/// and inode-table blocks sit next to each other).
fn write_block_images(
    dev: &mut dyn BlockDevice,
    images: &[(u32, Vec<u8>)],
    block_size: u32,
) -> Result<()> {
    let bs = block_size as usize;
    let mut buf: Vec<u8> = Vec::new();
    let mut i = 0usize;
    while i < images.len() {
        let start = images[i].0;
        let mut j = i + 1;
        while j < images.len()
            && j - i < METADATA_IO_RUN_BLOCKS
            && images[j - 1].1.len() == bs
            && images[j].1.len() == bs
            && start.checked_add((j - i) as u32) == Some(images[j].0)
        {
            j += 1;
        }
        let off = start as u64 * bs as u64;
        if j == i + 1 {
            dev.write_at(off, &images[i].1)?;
        } else {
            buf.clear();
            for (_, bytes) in &images[i..j] {
                buf.extend_from_slice(bytes);
            }
            dev.write_at(off, &buf)?;
        }
        i = j;
    }
    Ok(())
}

/// Number of set bits in `bm[start..end)` (bit `i` is `bm[i / 8] >> (i % 8)`),
/// counted a byte at a time for the whole bytes in the range.
fn popcount_bits(bm: &[u8], start: u32, end: u32) -> u32 {
    if start >= end {
        return 0;
    }
    let head_end = start.next_multiple_of(8).min(end);
    let body_end = head_end.max(end - end % 8);
    let mut count = (start..head_end).filter(|&i| test_bit(bm, i)).count() as u32;
    count += bm[(head_end / 8) as usize..(body_end / 8) as usize]
        .iter()
        .map(|b| b.count_ones())
        .sum::<u32>();
    count + (body_end..end).filter(|&i| test_bit(bm, i)).count() as u32
}

/// Highest set bit below `end` in `bm`, scanning whole bytes from the top.
fn last_set_bit(bm: &[u8], end: u32) -> Option<u32> {
    let whole = end / 8;
    if let Some(i) = (whole * 8..end).rev().find(|&i| test_bit(bm, i)) {
        return Some(i);
    }
    let k = bm[..whole as usize].iter().rposition(|&b| b != 0)?;
    Some(k as u32 * 8 + 7 - bm[k].leading_zeros())
}

/// Walk a dx_root or dx_node's dx_entry table to find the child block
/// whose hash range covers `target`. `header_len` is the byte offset
/// where the dx_entry table starts (32 for dx_root, 12 for dx_node).
/// Slot 0 is the countlimit (high half of its hash field is `count`,
/// low half is `limit`); slots 1..count carry real `(hash, block)`
/// rows sorted by ascending hash, and the rightmost slot whose hash
/// ≤ target wins. The countlimit slot's `block` field is the
/// catch-all for hashes preceding any real boundary.
fn dx_lookup_logical(buf: &[u8], header_len: usize, target: u32) -> Result<u32> {
    let cl_hash = u32::from_le_bytes(buf[header_len..header_len + 4].try_into().unwrap());
    let count = (cl_hash >> 16) as usize;
    // `count` is attacker-controlled (high half of the countlimit slot's hash
    // field). The loop reads `buf[off..off+4]` for `off = header_len +
    // slot*DX_ENTRY_LEN`; an oversized count slices past the block end and
    // panics. The dx_entry table can hold at most
    // `(block_size - header_len) / DX_ENTRY_LEN` slots — reject anything that
    // claims more.
    let max_slots = buf.len().saturating_sub(header_len) / htree::DX_ENTRY_LEN;
    if count > max_slots {
        return Err(crate::Error::InvalidImage(format!(
            "ext4: HTree dx_entry count {count} exceeds block capacity {max_slots}"
        )));
    }
    // Linux's `dx_probe` refuses an empty table (slot 0 always counts)
    // and a count above the stored limit.
    let limit = (cl_hash & 0xFFFF) as usize;
    if count == 0 || count > limit {
        return Err(crate::Error::InvalidImage(format!(
            "ext4: HTree dx_entry count {count} outside 1..={limit}"
        )));
    }
    let mut chosen_slot = 0usize;
    for slot in 1..count {
        let off = header_len + slot * htree::DX_ENTRY_LEN;
        let slot_hash = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
        if slot_hash <= target {
            chosen_slot = slot;
        } else {
            break;
        }
    }
    let block_off = header_len + chosen_slot * htree::DX_ENTRY_LEN + 4;
    // Linux's `dx_get_block` keeps the low 28 bits; the top four are
    // reserved.
    Ok(u32::from_le_bytes(buf[block_off..block_off + 4].try_into().unwrap()) & 0x0FFF_FFFF)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;

    #[test]
    fn format_creates_clean_filesystem() {
        let mut dev = MemoryBackend::new(1024 * 1024);
        let opts = FormatOpts::default();
        let ext = Ext::format_with(&mut dev, &opts).expect("format");
        assert_eq!(ext.sb.magic, constants::EXT2_MAGIC);
        assert_eq!(ext.sb.blocks_count, 1024);
        assert_eq!(ext.sb.inodes_count, 16);
        assert_eq!(ext.sb.block_size(), 1024);
    }

    #[test]
    fn flex_bg_off_by_default() {
        // The default FormatOpts must not enable flex_bg, preserving the
        // pre-flex_bg byte-exact ext2 layout.
        let mut dev = MemoryBackend::new(1024 * 1024);
        let opts = FormatOpts::default();
        let ext = Ext::format_with(&mut dev, &opts).expect("format");
        assert_eq!(ext.sb.log_groups_per_flex, 0);
        assert_eq!(
            ext.sb.feature_incompat & constants::feature::INCOMPAT_FLEX_BG,
            0
        );
        assert_eq!(ext.layout.log_groups_per_flex, 0);
    }

    #[test]
    fn flex_bg_sets_feature_and_log() {
        // bs=4096, 64 MiB FS → 2 groups of 32768 blocks. log_groups_per_flex = 1.
        let total_bytes = 64u64 * 1024 * 1024;
        let mut dev = MemoryBackend::new(total_bytes);
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 4096,
            blocks_count: 16 * 1024,
            inodes_count: 1024,
            log_groups_per_flex: 1,
            sparse_super: true,
            ..FormatOpts::default()
        };
        let ext = Ext::format_with(&mut dev, &opts).expect("format flex_bg");
        assert_eq!(ext.sb.log_groups_per_flex, 1);
        assert!(
            ext.sb.feature_incompat & constants::feature::INCOMPAT_FLEX_BG != 0,
            "INCOMPAT_FLEX_BG must be set when log_groups_per_flex > 0"
        );
        // Reopen: the parsed superblock must round-trip the flex value.
        let reopened = Ext::open(&mut dev).expect("reopen flex_bg image");
        assert_eq!(reopened.sb.log_groups_per_flex, 1);
        assert_eq!(reopened.layout.log_groups_per_flex, 1);
    }

    #[test]
    fn flex_bg_rejects_invalid_log() {
        let mut dev = MemoryBackend::new(64u64 * 1024 * 1024);
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 4096,
            blocks_count: 16 * 1024,
            inodes_count: 1024,
            log_groups_per_flex: 6,
            ..FormatOpts::default()
        };
        let err = Ext::format_with(&mut dev, &opts).expect_err("must reject log > 5");
        assert!(matches!(err, crate::Error::InvalidArgument(_)));
    }

    #[test]
    fn flex_bg_default_helper_picks_reasonable_log() {
        // Small (single-group) → 0 (off). Large → 4.
        assert_eq!(FormatOpts::default_log_groups_per_flex(1), 0);
        assert_eq!(FormatOpts::default_log_groups_per_flex(15), 0);
        assert_eq!(FormatOpts::default_log_groups_per_flex(16), 4);
        assert_eq!(FormatOpts::default_log_groups_per_flex(1024), 4);
    }

    #[test]
    fn flex_bg_metadata_packed_in_first_group() {
        // 4 groups of 32768 blocks (4 KiB blocks) with log_groups_per_flex=2
        // packs every group's bitmap + inode-table into group 0. Reopen the
        // image and assert that *every* non-leader group's bitmap_block and
        // inode_table fall strictly inside the leader's metadata extent.
        let mut dev = MemoryBackend::new(768u64 * 1024 * 1024);
        let blocks_per_group = 8 * 4096u32;
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 4096,
            blocks_count: 4 * blocks_per_group,
            inodes_count: 4096,
            log_groups_per_flex: 2,
            sparse_super: true,
            ..FormatOpts::default()
        };
        let ext = Ext::format_with(&mut dev, &opts).expect("format flex_bg");
        assert_eq!(ext.layout.num_groups(), 4, "test setup must yield 4 groups");
        let g0 = ext.layout.groups[0];
        // Leader's metadata range: [start_block + sb+gdt, data_start).
        let leader_meta_start = g0.start_block
            + if g0.has_superblock {
                1 + ext.layout.gdt_blocks
            } else {
                0
            };
        let leader_meta_end = g0.data_start;
        for gi in 1..ext.layout.num_groups() as usize {
            let g = ext.layout.groups[gi];
            assert!(
                g.block_bitmap >= leader_meta_start && g.block_bitmap < leader_meta_end,
                "group {gi} block_bitmap {} not inside leader metadata [{}, {})",
                g.block_bitmap,
                leader_meta_start,
                leader_meta_end,
            );
            assert!(
                g.inode_bitmap >= leader_meta_start && g.inode_bitmap < leader_meta_end,
                "group {gi} inode_bitmap {} not inside leader metadata [{}, {})",
                g.inode_bitmap,
                leader_meta_start,
                leader_meta_end,
            );
            assert!(
                g.inode_table >= leader_meta_start
                    && g.inode_table + ext.layout.inode_table_blocks <= leader_meta_end,
                "group {gi} inode_table {} (+{} blocks) not inside leader metadata [{}, {})",
                g.inode_table,
                ext.layout.inode_table_blocks,
                leader_meta_start,
                leader_meta_end,
            );
        }

        // Reopen and verify the same property survives an Ext::open
        // (i.e. the on-disk group-descriptor pointers, not just the planner).
        let reopened = Ext::open(&mut dev).expect("reopen flex_bg image");
        assert!(
            reopened.sb.feature_incompat & constants::feature::INCOMPAT_FLEX_BG != 0,
            "INCOMPAT_FLEX_BG must round-trip through the superblock"
        );
        for gi in 1..reopened.layout.num_groups() as usize {
            let g = reopened.layout.groups[gi];
            assert!(
                g.block_bitmap >= leader_meta_start && g.block_bitmap < leader_meta_end,
                "reopened: group {gi} block_bitmap {} not in leader metadata",
                g.block_bitmap,
            );
            assert!(
                g.inode_table >= leader_meta_start
                    && g.inode_table + reopened.layout.inode_table_blocks <= leader_meta_end,
                "reopened: group {gi} inode_table {} not in leader metadata",
                g.inode_table,
            );
        }
    }

    /// Format a small ext4 image with flex_bg enabled and run `e2fsck -fn`
    /// on it. Skipped silently when e2fsck isn't installed on the host —
    /// the in-memory checks above already pin the layout invariants.
    #[test]
    fn flex_bg_image_passes_e2fsck() {
        use std::process::Command;
        let e2fsck = match Command::new("sh")
            .arg("-c")
            .arg("command -v e2fsck")
            .output()
        {
            Ok(o) if o.status.success() && !o.stdout.is_empty() => {
                String::from_utf8(o.stdout).unwrap().trim().to_string()
            }
            _ => {
                eprintln!("skipping flex_bg_image_passes_e2fsck: e2fsck not installed");
                return;
            }
        };

        let blocks_per_group = 8 * 4096u32;
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 4096,
            blocks_count: 2 * blocks_per_group,
            inodes_count: 2048,
            log_groups_per_flex: 1,
            sparse_super: true,
            journal_blocks: 1024,
            ..FormatOpts::default()
        };
        let size = opts.blocks_count as u64 * opts.block_size as u64;
        let tmp = tempfile::NamedTempFile::new().expect("tempfile");
        let mut dev =
            crate::block::FileBackend::create(tmp.path(), size).expect("create FileBackend");
        let mut ext = Ext::format_with(&mut dev, &opts).expect("format flex_bg");

        // Plant a couple of files so e2fsck exercises the bitmaps + inode
        // table in *both* flex members (not just the leader's slot 0).
        let body = vec![b'A'; 8 * 1024];
        ext.add_file_to_streaming(
            &mut dev,
            constants::INO_ROOT_DIR,
            b"a.bin",
            &mut body.as_slice(),
            body.len() as u64,
            FileMeta {
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                atime: 0,
                ctime: 0,
            },
        )
        .expect("add file a.bin");
        ext.add_file_to_streaming(
            &mut dev,
            constants::INO_ROOT_DIR,
            b"b.bin",
            &mut body.as_slice(),
            body.len() as u64,
            FileMeta {
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                atime: 0,
                ctime: 0,
            },
        )
        .expect("add file b.bin");
        ext.flush(&mut dev).expect("flush");
        BlockDevice::sync(&mut dev).expect("sync");
        drop(dev);

        let out = Command::new(&e2fsck)
            .arg("-fn")
            .arg(tmp.path())
            .output()
            .expect("run e2fsck");
        assert!(
            out.status.success(),
            "e2fsck failed on flex_bg image:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }

    #[test]
    fn flex_bg_add_and_readback_file() {
        // Format a flex_bg image, add a file, reopen, read it back.
        let mut dev = MemoryBackend::new(64u64 * 1024 * 1024);
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 4096,
            blocks_count: 16 * 1024,
            inodes_count: 1024,
            log_groups_per_flex: 1,
            sparse_super: true,
            ..FormatOpts::default()
        };
        let mut ext = Ext::format_with(&mut dev, &opts).expect("format flex_bg");
        let payload = b"hello flex_bg".to_vec();
        ext.add_file_to_streaming(
            &mut dev,
            constants::INO_ROOT_DIR,
            b"greet.txt",
            &mut payload.as_slice(),
            payload.len() as u64,
            FileMeta {
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                atime: 0,
                ctime: 0,
            },
        )
        .expect("add file");
        ext.flush(&mut dev).expect("flush");

        // Reopen and read back.
        let reopened = Ext::open(&mut dev).expect("reopen");
        let ino = reopened
            .path_to_inode(&mut dev, "/greet.txt")
            .expect("path lookup");
        use std::io::Read as _;
        let mut buf = Vec::new();
        reopened
            .open_file_reader(&mut dev, ino)
            .expect("open reader")
            .read_to_end(&mut buf)
            .expect("read");
        assert_eq!(&buf, &payload);
    }

    #[test]
    fn use_64bit_sets_feature_and_desc_size() {
        // With `use_64bit` the writer must advertise INCOMPAT_64BIT and
        // emit 64-byte descriptors — but never INCOMPAT_META_BG.
        let mut dev = MemoryBackend::new(64u64 * 1024 * 1024);
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 4096,
            blocks_count: 16 * 1024,
            inodes_count: 1024,
            use_64bit: true,
            sparse_super: true,
            ..FormatOpts::default()
        };
        let ext = Ext::format_with(&mut dev, &opts).expect("format 64bit");
        assert_eq!(ext.sb.desc_size, constants::GROUP_DESC_SIZE_64 as u16);
        assert!(
            ext.sb.feature_incompat & constants::feature::INCOMPAT_64BIT != 0,
            "INCOMPAT_64BIT must be set"
        );
        assert_eq!(
            ext.sb.feature_incompat & constants::feature::INCOMPAT_META_BG,
            0,
            "INCOMPAT_META_BG must NOT be set: the GDT is contiguous"
        );
        assert_eq!(
            ext.layout.desc_size,
            constants::GROUP_DESC_SIZE_64,
            "layout planner must widen desc_size when use_64bit is on"
        );
    }

    #[test]
    fn use_64bit_round_trip_add_and_read() {
        // Round-trip: format with 64-byte descriptors, add a file, reopen,
        // verify the reopened image keeps the same feature set + reads back.
        let mut dev = MemoryBackend::new(64u64 * 1024 * 1024);
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 4096,
            blocks_count: 16 * 1024,
            inodes_count: 1024,
            use_64bit: true,
            sparse_super: true,
            ..FormatOpts::default()
        };
        let mut ext = Ext::format_with(&mut dev, &opts).expect("format 64bit");
        let payload = b"hello 64-bit".to_vec();
        ext.add_file_to_streaming(
            &mut dev,
            constants::INO_ROOT_DIR,
            b"big.txt",
            &mut payload.as_slice(),
            payload.len() as u64,
            FileMeta {
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                atime: 0,
                ctime: 0,
            },
        )
        .expect("add file");
        ext.flush(&mut dev).expect("flush");

        let reopened = Ext::open(&mut dev).expect("reopen 64bit");
        assert_eq!(reopened.sb.desc_size, constants::GROUP_DESC_SIZE_64 as u16);
        assert!(
            reopened.sb.feature_incompat & constants::feature::INCOMPAT_64BIT != 0,
            "round-tripped image must keep INCOMPAT_64BIT"
        );
        assert_eq!(reopened.layout.desc_size, constants::GROUP_DESC_SIZE_64);
        let ino = reopened
            .path_to_inode(&mut dev, "/big.txt")
            .expect("path lookup");
        use std::io::Read as _;
        let mut buf = Vec::new();
        reopened
            .open_file_reader(&mut dev, ino)
            .expect("open reader")
            .read_to_end(&mut buf)
            .expect("read");
        assert_eq!(&buf, &payload);
    }

    #[test]
    fn sparse_super2_off_by_default() {
        // Default opts must keep sparse_super2 off (COMPAT_SPARSE_SUPER2 = 0).
        let mut dev = MemoryBackend::new(1024 * 1024);
        let ext = Ext::format_with(&mut dev, &FormatOpts::default()).expect("format default");
        assert_eq!(
            ext.sb.feature_compat & constants::feature::COMPAT_SPARSE_SUPER2,
            0
        );
        assert_eq!(ext.sb.backup_bgs, [0, 0]);
    }

    #[test]
    fn sparse_super2_records_backup_bgs_and_skips_other_groups() {
        // 4 groups at 4 KiB blocks. With sparse_super2 only groups [1,
        // last=3] hold SB+GDT backups; group 2 must not.
        let mut dev = MemoryBackend::new(512u64 * 1024 * 1024);
        let blocks_per_group = 8 * 4096u32;
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 4096,
            blocks_count: 4 * blocks_per_group,
            inodes_count: 4096,
            sparse_super2: true,
            ..FormatOpts::default()
        };
        let ext = Ext::format_with(&mut dev, &opts).expect("format sparse_super2");
        assert_eq!(ext.layout.num_groups(), 4);
        assert!(
            ext.sb.feature_compat & constants::feature::COMPAT_SPARSE_SUPER2 != 0,
            "COMPAT_SPARSE_SUPER2 must be set"
        );
        assert_eq!(ext.sb.backup_bgs, [1, 3]);
        // Group 0 is always implicit (it holds the primary SB). Group 1
        // and group 3 (the two listed) carry backups; group 2 must not.
        assert!(ext.layout.groups[0].has_superblock);
        assert!(ext.layout.groups[1].has_superblock);
        assert!(!ext.layout.groups[2].has_superblock);
        assert!(ext.layout.groups[3].has_superblock);

        // Round-trip: reopen and verify the on-disk superblock parses the
        // same way (backup_bgs decoded, sparse_super2 honoured).
        let reopened = Ext::open(&mut dev).expect("reopen sparse_super2");
        assert_eq!(reopened.sb.backup_bgs, [1, 3]);
        assert!(reopened.sb.feature_compat & constants::feature::COMPAT_SPARSE_SUPER2 != 0);
        assert!(!reopened.layout.groups[2].has_superblock);
    }

    #[test]
    fn xattrs_round_trip_on_ext4_image() {
        // End-to-end: format an ext4 image (so metadata_csum is on),
        // add a regular file, attach a mix of xattrs spanning every
        // supported namespace, flush, reopen, and verify
        // `read_xattrs` returns the same set the writer was handed.
        //
        // This exercises the full `set_xattrs` → block alloc →
        // CRC32C-stamped block write → `decode_block` path that the
        // unit-level encode/decode tests in `xattr.rs` don't cover,
        // and pins the `COMPAT_EXT_ATTR` feature bit as a side effect.
        let mut dev = MemoryBackend::new(64u64 * 1024 * 1024);
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 4096,
            blocks_count: 16 * 1024,
            inodes_count: 1024,
            sparse_super: true,
            ..FormatOpts::default()
        };
        let mut ext = Ext::format_with(&mut dev, &opts).expect("format ext4");
        let payload = b"hello xattrs".to_vec();
        let ino = ext
            .add_file_to_streaming(
                &mut dev,
                constants::INO_ROOT_DIR,
                b"labelled.txt",
                &mut payload.as_slice(),
                payload.len() as u64,
                FileMeta {
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    mtime: 0,
                    atime: 0,
                    ctime: 0,
                },
            )
            .expect("add file");

        // One xattr per supported namespace prefix so the index-encoding
        // path is fully covered by a single round-trip.
        let xs = vec![
            xattr::Xattr::new("user.greeting", b"hello".to_vec()),
            xattr::Xattr::new(
                "security.selinux",
                b"system_u:object_r:unlabeled_t:s0\0".to_vec(),
            ),
            xattr::Xattr::new("trusted.opaque", vec![0u8, 1, 2, 3, 4]),
            xattr::Xattr::new("system.foo", b"bar".to_vec()),
        ];
        ext.set_xattrs(&mut dev, ino, &xs).expect("set_xattrs");
        ext.flush(&mut dev).expect("flush");

        // `COMPAT_EXT_ATTR` must be advertised after attaching xattrs.
        assert!(
            ext.sb.feature_compat & constants::feature::COMPAT_EXT_ATTR != 0,
            "COMPAT_EXT_ATTR must be set once xattrs are attached"
        );

        let reopened = Ext::open(&mut dev).expect("reopen ext4");
        assert!(
            reopened.sb.feature_compat & constants::feature::COMPAT_EXT_ATTR != 0,
            "round-tripped image must keep COMPAT_EXT_ATTR"
        );
        let ino2 = reopened
            .path_to_inode(&mut dev, "/labelled.txt")
            .expect("path lookup");
        let mut back = reopened.read_xattrs(&mut dev, ino2).expect("read_xattrs");

        // `read_xattrs` returns entries in the kernel's sort order
        // (name_index ASC, suffix ASC), so sort the expected set the
        // same way before comparing.
        let mut want = xs.clone();
        let key = |x: &xattr::Xattr| {
            let (idx, suffix) = xattr::name_index_and_suffix(&x.name);
            (idx, suffix.to_string())
        };
        back.sort_by_key(&key);
        want.sort_by_key(&key);
        assert_eq!(back, want);
    }

    // ───────────────────── open_file_rw (ext2 only) ─────────────────────

    use crate::fs::{Filesystem, OpenFlags};
    use std::io::{Seek as _, SeekFrom, Write as _};

    /// Build a fresh ext2 image, write one regular file via the populate
    /// API, flush, and return the live `Ext` + backing device. Block size
    /// is fixed at 1 KiB so most data lives in direct pointers; tests
    /// that want to exercise indirect blocks size the file accordingly.
    fn ext2_with_file(name: &[u8], payload: &[u8]) -> (Ext, MemoryBackend) {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = FormatOpts {
            kind: FsKind::Ext2,
            block_size: 1024,
            blocks_count: 8192,
            inodes_count: 256,
            ..FormatOpts::default()
        };
        let mut ext = Ext::format_with(&mut dev, &opts).expect("format ext2");
        if !payload.is_empty() {
            ext.add_file_to_streaming(
                &mut dev,
                constants::INO_ROOT_DIR,
                name,
                &mut std::io::Cursor::new(payload.to_vec()),
                payload.len() as u64,
                FileMeta::default(),
            )
            .expect("add file");
        }
        ext.flush(&mut dev).expect("flush");
        (ext, dev)
    }

    fn read_full_via_handle(ext: &mut Ext, dev: &mut MemoryBackend, path: &str) -> Vec<u8> {
        let p = std::path::Path::new(path);
        let mut h = ext
            .open_file_rw(dev, p, OpenFlags::default(), None)
            .expect("open_file_rw");
        let mut out = Vec::new();
        h.read_to_end(&mut out).expect("read");
        out
    }

    #[test]
    fn open_file_rw_partial_write_round_trip_ext2() {
        let payload = vec![b'a'; 4096]; // 4 blocks at 1 KiB
        let (mut ext, mut dev) = ext2_with_file(b"hello.bin", &payload);

        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/hello.bin"),
                    OpenFlags::default(),
                    None,
                )
                .expect("open_file_rw");
            assert_eq!(h.len(), 4096);
            // Patch 4 bytes at offset 1000 (block 0) and 4 bytes at
            // offset 2500 (block 2).
            h.seek(SeekFrom::Start(1000)).unwrap();
            h.write_all(b"XXXX").unwrap();
            h.seek(SeekFrom::Start(2500)).unwrap();
            h.write_all(b"YYYY").unwrap();
            h.sync().expect("sync");
        }

        // Reopen the FS from disk to verify the writes survived flush.
        let mut reopened = Ext::open(&mut dev).expect("reopen");
        let got = read_full_via_handle(&mut reopened, &mut dev, "/hello.bin");
        assert_eq!(got.len(), 4096);
        for (i, b) in got.iter().enumerate() {
            let expected = if (1000..1004).contains(&i) {
                b'X'
            } else if (2500..2504).contains(&i) {
                b'Y'
            } else {
                b'a'
            };
            assert_eq!(*b, expected, "mismatch at {i}");
        }
    }

    #[test]
    fn open_file_rw_extends_file_ext2() {
        let payload = b"abcd".to_vec();
        let (mut ext, mut dev) = ext2_with_file(b"grow.bin", &payload);
        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/grow.bin"),
                    OpenFlags::default(),
                    None,
                )
                .expect("open");
            h.seek(SeekFrom::End(0)).unwrap();
            h.write_all(b"EFGH").unwrap();
            h.sync().unwrap();
            assert_eq!(h.len(), 8);
        }
        let mut reopened = Ext::open(&mut dev).expect("reopen");
        let got = read_full_via_handle(&mut reopened, &mut dev, "/grow.bin");
        assert_eq!(got, b"abcdEFGH");
    }

    #[test]
    fn open_file_rw_set_len_grow_and_shrink_ext2() {
        // Big enough to spill into the single-indirect range (>12 KiB at
        // 1 KiB blocks). Start with a 4 KiB payload, then grow well past
        // 12 blocks, then shrink back to 100 bytes.
        let payload = vec![b'q'; 4096];
        let (mut ext, mut dev) = ext2_with_file(b"flex.bin", &payload);
        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/flex.bin"),
                    OpenFlags::default(),
                    None,
                )
                .unwrap();
            // Grow to 20 KiB (forces indirect-block allocation).
            h.set_len(20 * 1024).unwrap();
            assert_eq!(h.len(), 20 * 1024);
            // Bytes beyond the original 4 KiB must read as zero.
            let mut buf = vec![0u8; 16 * 1024];
            h.seek(SeekFrom::Start(4096)).unwrap();
            h.read_exact(&mut buf).unwrap();
            assert!(buf.iter().all(|&b| b == 0), "grown region must be zero");
            // Now shrink to 100 bytes.
            h.set_len(100).unwrap();
            assert_eq!(h.len(), 100);
            h.sync().unwrap();
        }
        let mut reopened = Ext::open(&mut dev).expect("reopen");
        let got = read_full_via_handle(&mut reopened, &mut dev, "/flex.bin");
        assert_eq!(got.len(), 100);
        assert!(got.iter().all(|&b| b == b'q'));
        // The indirect block should be freed too — free count must be
        // back where it was before the grow (or higher, since shrinking
        // past the original size also frees the data blocks we just
        // allocated). Sanity-check: at least one free block exists.
        assert!(reopened.sb.free_blocks_count > 0);
    }

    #[test]
    fn open_file_rw_append_ext2() {
        let payload = b"first".to_vec();
        let (mut ext, mut dev) = ext2_with_file(b"app.bin", &payload);
        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/app.bin"),
                    OpenFlags {
                        append: true,
                        ..OpenFlags::default()
                    },
                    None,
                )
                .unwrap();
            h.write_all(b"-second").unwrap();
            h.sync().unwrap();
        }
        let mut reopened = Ext::open(&mut dev).expect("reopen");
        let got = read_full_via_handle(&mut reopened, &mut dev, "/app.bin");
        assert_eq!(got, b"first-second");
    }

    #[test]
    fn open_file_rw_create_new_ext2() {
        let (mut ext, mut dev) = ext2_with_file(b"_unused.bin", b"x");
        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/fresh.txt"),
                    OpenFlags {
                        create: true,
                        ..OpenFlags::default()
                    },
                    Some(FileMeta::with_mode(0o644)),
                )
                .expect("open create");
            h.write_all(b"hello world").unwrap();
            h.sync().unwrap();
        }
        let mut reopened = Ext::open(&mut dev).expect("reopen");
        let got = read_full_via_handle(&mut reopened, &mut dev, "/fresh.txt");
        assert_eq!(got, b"hello world");
    }

    /// FUSE-style write: each kernel WRITE issues a fresh
    /// `open_file_rw`, seeks to the kernel-supplied offset, writes
    /// the chunk, drops the handle. A single user-space
    /// `write_all(1952 bytes)` can fragment into multiple
    /// chunks — verify that the file ends up with the full 1952
    /// bytes across re-opens.
    #[test]
    fn open_file_rw_multi_open_write_extends_ext2() {
        let (mut ext, mut dev) = ext2_with_file(b"_unused.bin", b"x");
        // Create empty file via add_file_to_streaming (mirrors
        // adapter::create's FileSource::Zero(0) path).
        ext.add_file_to_streaming(
            &mut dev,
            constants::INO_ROOT_DIR,
            b"chunked.bin",
            &mut std::io::Cursor::new(Vec::<u8>::new()),
            0,
            FileMeta::with_mode(0o644),
        )
        .expect("create empty");

        // Two separate open_file_rw cycles writing 1024 + 928 bytes.
        let chunk_a = vec![b'A'; 1024];
        let chunk_b = vec![b'B'; 928];
        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/chunked.bin"),
                    OpenFlags::default(),
                    None,
                )
                .expect("open 1");
            h.seek(SeekFrom::Start(0)).unwrap();
            h.write_all(&chunk_a).unwrap();
            // No sync — drop the handle while the inode update is
            // only staged, like the FUSE adapter does between
            // FUSE_WRITE calls.
        }
        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/chunked.bin"),
                    OpenFlags::default(),
                    None,
                )
                .expect("open 2");
            h.seek(SeekFrom::Start(1024)).unwrap();
            h.write_all(&chunk_b).unwrap();
        }

        // Read through the SAME Ext instance (no reopen) — this
        // is the path adapter::read takes after adapter::write.
        let mut expected = Vec::with_capacity(1952);
        expected.extend_from_slice(&chunk_a);
        expected.extend_from_slice(&chunk_b);
        let got = read_full_via_handle(&mut ext, &mut dev, "/chunked.bin");
        assert_eq!(
            got.len(),
            1952,
            "size after two open_file_rw cycles should be 1952, got {}",
            got.len()
        );
        assert_eq!(got, expected, "content mismatch after two-stage write");
    }

    #[test]
    fn open_file_rw_truncate_ext2() {
        let payload = vec![b'k'; 4096];
        let (mut ext, mut dev) = ext2_with_file(b"trunc.bin", &payload);
        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/trunc.bin"),
                    OpenFlags {
                        truncate: true,
                        ..OpenFlags::default()
                    },
                    None,
                )
                .unwrap();
            assert_eq!(h.len(), 0);
            h.write_all(b"short").unwrap();
            h.sync().unwrap();
        }
        let mut reopened = Ext::open(&mut dev).expect("reopen");
        let got = read_full_via_handle(&mut reopened, &mut dev, "/trunc.bin");
        assert_eq!(got, b"short");
    }

    /// Build a fresh ext3 image (1 KiB blocks, indirect-tree files) with a
    /// 1024-block clean JBD2 journal, write one regular file via the
    /// populate API, flush, and return the live `Ext` + backing device.
    /// Used by the clean-journal round-trip + dirty-journal refusal tests.
    fn ext3_with_file(name: &[u8], payload: &[u8]) -> (Ext, MemoryBackend) {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = FormatOpts {
            kind: FsKind::Ext3,
            block_size: 1024,
            blocks_count: 8192,
            inodes_count: 256,
            journal_blocks: 1024,
            sparse_super: true,
            ..FormatOpts::default()
        };
        let mut ext = Ext::format_with(&mut dev, &opts).expect("format ext3");
        if !payload.is_empty() {
            ext.add_file_to_streaming(
                &mut dev,
                constants::INO_ROOT_DIR,
                name,
                &mut std::io::Cursor::new(payload.to_vec()),
                payload.len() as u64,
                FileMeta::default(),
            )
            .expect("add file");
        }
        ext.flush(&mut dev).expect("flush");
        (ext, dev)
    }

    #[test]
    fn open_file_rw_round_trip_ext3_clean_journal() {
        // ext3 has a JBD2 journal; freshly-formatted images have
        // s_start = 0 (clean). open_file_rw must accept the image,
        // perform the partial write in place, and on sync produce a
        // filesystem that round-trips through a fresh `Ext::open`.
        let payload = vec![b'a'; 4096];
        let (mut ext, mut dev) = ext3_with_file(b"hello.bin", &payload);
        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/hello.bin"),
                    OpenFlags::default(),
                    None,
                )
                .expect("open_file_rw on clean-journal ext3");
            assert_eq!(h.len(), 4096);
            h.seek(SeekFrom::Start(1000)).unwrap();
            h.write_all(b"ZZZZ").unwrap();
            h.sync().unwrap();
        }
        let mut reopened = Ext::open(&mut dev).expect("reopen");
        let got = read_full_via_handle(&mut reopened, &mut dev, "/hello.bin");
        let mut expect = payload.clone();
        expect[1000..1004].copy_from_slice(b"ZZZZ");
        assert_eq!(got, expect);
    }

    /// Format an ext3 image, run `e2fsck -fn` on it after an in-place
    /// partial-write through `open_file_rw`. Skipped silently when
    /// e2fsck isn't installed.
    #[test]
    fn open_file_rw_ext3_clean_journal_passes_e2fsck() {
        use std::process::Command;
        let e2fsck = match Command::new("sh")
            .arg("-c")
            .arg("command -v e2fsck")
            .output()
        {
            Ok(o) if o.status.success() && !o.stdout.is_empty() => {
                String::from_utf8(o.stdout).unwrap().trim().to_string()
            }
            _ => {
                eprintln!(
                    "skipping open_file_rw_ext3_clean_journal_passes_e2fsck: e2fsck not installed"
                );
                return;
            }
        };
        let opts = FormatOpts {
            kind: FsKind::Ext3,
            block_size: 1024,
            blocks_count: 8192,
            inodes_count: 256,
            journal_blocks: 1024,
            sparse_super: true,
            ..FormatOpts::default()
        };
        let size = opts.blocks_count as u64 * opts.block_size as u64;
        let tmp = tempfile::NamedTempFile::new().expect("tempfile");
        let mut dev =
            crate::block::FileBackend::create(tmp.path(), size).expect("create FileBackend");
        let mut ext = Ext::format_with(&mut dev, &opts).expect("format ext3");
        let payload = vec![b'a'; 4096];
        ext.add_file_to_streaming(
            &mut dev,
            constants::INO_ROOT_DIR,
            b"hello.bin",
            &mut std::io::Cursor::new(payload.clone()),
            payload.len() as u64,
            FileMeta::default(),
        )
        .expect("add file");
        ext.flush(&mut dev).expect("flush");
        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/hello.bin"),
                    OpenFlags::default(),
                    None,
                )
                .expect("open_file_rw on clean-journal ext3");
            h.seek(SeekFrom::Start(1000)).unwrap();
            h.write_all(b"ZZZZ").unwrap();
            h.sync().unwrap();
        }
        BlockDevice::sync(&mut dev).expect("sync");
        drop(dev);

        let out = Command::new(&e2fsck)
            .arg("-fn")
            .arg(tmp.path())
            .output()
            .expect("run e2fsck");
        assert!(
            out.status.success(),
            "e2fsck failed on ext3 image after rw:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }

    #[test]
    fn open_file_rw_replays_dirty_journal_on_open() {
        // Synthesize a "crash between commit and checkpoint":
        //   1) Format ext3, snapshot the pre-write image (clean journal).
        //   2) Run an open_file_rw `set_len` that extends the file —
        //      this updates the inode (size, i_blocks) and the block
        //      bitmap, both of which ride the journal.
        //   3) The sync's journal-commit phase lands descriptor+data+
        //      commit in the log, then the checkpoint phase writes the
        //      same blocks to their FS homes and marks the journal
        //      clean. We snapshot the journal *log* blocks at that
        //      point — they still hold the committed transaction even
        //      though the on-disk SB now says s_start=0.
        //   4) Restore the pre-write image (rolls back the inode-table
        //      and bitmaps), restore the journal log blocks (so the
        //      committed transaction is back on disk), and stamp
        //      s_start != 0 in the journal SB.
        //   5) Open the image and confirm replay re-applies the
        //      metadata: the extended file size is visible.
        let payload = vec![b'a'; 1024];
        let (mut ext, mut dev) = ext3_with_file(b"foo.bin", &payload);
        let bs = ext.layout.block_size as usize;
        let bs64 = ext.layout.block_size as u64;
        let nblocks = ext.layout.blocks_count;

        // Snapshot the pre-write on-disk image (all rolled-back metadata
        // will come from here).
        let mut pre_image = vec![0u8; bs * nblocks as usize];
        dev.read_at(0, &mut pre_image).expect("snapshot pre-image");

        // Note the journal block layout. Journal blocks were allocated
        // at format time and don't move; mapping indices to physical
        // blocks once is sufficient. Only the leading log slots get
        // touched by a small transaction, so iterate to the lower of
        // (journal size, 64 — well within the direct-block range for
        // 1 KiB indirect-tree inodes the reader can resolve).
        let jino = ext.sb.journal_inum;
        let jinode = ext.read_inode(&mut dev, jino).expect("journal inode");
        let n_journal_blocks = (jinode.size as u64 / bs64) as u32;
        let probe = n_journal_blocks.min(64);
        let mut journal_phys: Vec<u32> = Vec::with_capacity(probe as usize);
        for i in 0..probe {
            let phys = ext.file_block(&mut dev, &jinode, i).expect("file_block");
            journal_phys.push(phys);
        }

        // Extend the file via the rw handle — purely a metadata
        // operation as far as the journal is concerned (inode-table,
        // bitmap, GDT).
        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/foo.bin"),
                    OpenFlags::default(),
                    None,
                )
                .expect("open_file_rw");
            h.set_len(4096).expect("set_len");
            h.sync().unwrap();
        }

        // Snapshot the journal log blocks (descriptor + data + commit).
        // Even though the on-disk journal SB now reads s_start=0 (clean),
        // the log payload from the just-finished commit is still on disk
        // because the post-checkpoint cleanup only rewrites the SB.
        let mut post_journal: Vec<(u32, Vec<u8>)> = Vec::new();
        for phys in &journal_phys {
            if *phys == 0 {
                continue;
            }
            let mut buf = vec![0u8; bs];
            dev.read_at(*phys as u64 * bs64, &mut buf).expect("read");
            post_journal.push((*phys, buf));
        }

        // Roll the entire image back to the pre-write snapshot.
        dev.write_at(0, &pre_image).expect("restore pre-image");
        // Restore the journal *log* blocks from the post-write snapshot.
        // Skip index 0 (the journal SB itself): pre_image already holds
        // the clean (s_sequence=1, s_start=0) journal SB, and that's the
        // baseline we need replay to use.
        let jsb_phys = journal_phys[0];
        for (phys, buf) in &post_journal {
            if *phys == jsb_phys {
                continue;
            }
            dev.write_at(*phys as u64 * bs64, buf)
                .expect("restore journal");
        }
        // Dirty the journal SB: set s_start to `s_first` so replay
        // walks the log starting at the descriptor we just restored.
        // s_sequence is already the tid the transaction was committed
        // with (the post-format value), so descriptor.tid will match.
        let mut jsb_buf = vec![0u8; bs];
        dev.read_at(jsb_phys as u64 * bs64, &mut jsb_buf)
            .expect("read jsb");
        let first = u32::from_be_bytes(jsb_buf[20..24].try_into().unwrap());
        jsb_buf[28..32].copy_from_slice(&first.to_be_bytes());
        dev.write_at(jsb_phys as u64 * bs64, &jsb_buf)
            .expect("write jsb dirty");
        // The commit sets `needs_recovery` before its checkpoint; a dirty
        // log without it is discarded rather than replayed.
        Ext::open(&mut dev)
            .expect("reopen to flag")
            .set_on_disk_recover_flag(&mut dev)
            .expect("set needs_recovery");
        BlockDevice::sync(&mut dev).expect("sync");

        // Sanity: a plain read (no replay) still sees the pre-write
        // file size — the rollback worked.
        {
            let reopened = Ext::open(&mut dev).expect("reopen pre-replay");
            let ino = reopened
                .path_to_inode(&mut dev, "/foo.bin")
                .expect("path_to_inode");
            let inode = reopened.read_inode(&mut dev, ino).expect("inode");
            assert_eq!(
                inode.size, 1024,
                "pre-replay inode should still show original size"
            );
        }

        // Open for writing: replay must apply the committed transaction
        // before the handle attaches. After replay the inode size is
        // the extended 4096.
        {
            let mut ext2 = Ext::open(&mut dev).expect("reopen");
            let _ = ext2
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/foo.bin"),
                    OpenFlags::default(),
                    None,
                )
                .expect("open_file_rw triggers replay");
        }
        let reopened = Ext::open(&mut dev).expect("reopen after replay");
        let ino = reopened
            .path_to_inode(&mut dev, "/foo.bin")
            .expect("path_to_inode");
        let inode = reopened.read_inode(&mut dev, ino).expect("inode");
        assert_eq!(
            inode.size, 4096,
            "replay should have applied the journaled inode-table block"
        );

        // And the journal is now clean.
        let mut jsb_after = vec![0u8; bs];
        dev.read_at(jsb_phys as u64 * bs64, &mut jsb_after)
            .expect("read jsb");
        let s_start_after = u32::from_be_bytes(jsb_after[28..32].try_into().unwrap());
        assert_eq!(s_start_after, 0, "journal SB s_start must be cleared");
    }

    /// The kernel replays an internal journal only when the superblock
    /// carries `needs_recovery`; with the flag clear, `ext4_load_journal`
    /// wipes a dirty log instead. So a crash anywhere between the first
    /// checkpoint write and the clean mark must leave the flag set on
    /// disk, or the half-written checkpoint stays and the log that would
    /// complete it is discarded. Crash the commit after each of its
    /// writes in turn and check every state where the log is dirty and a
    /// home block already holds the new contents.
    #[test]
    fn internal_journal_checkpoint_runs_with_needs_recovery_set() {
        let (ext, mut dev) = ext3_with_file(b"foo.bin", &[b'a'; 3 * 1024]);
        let bs = ext.layout.block_size as u64;
        // Two home blocks a block apart, so the checkpoint writes them
        // one at a time and a crash can fall between them.
        let ino = ext.path_to_inode(&mut dev, "/foo.bin").unwrap();
        let inode = ext.read_inode(&mut dev, ino).unwrap();
        let homes = [
            ext.file_block(&mut dev, &inode, 0).unwrap(),
            ext.file_block(&mut dev, &inode, 2).unwrap(),
        ];
        let images: Vec<(u32, Vec<u8>)> = homes
            .iter()
            .map(|&b| (b, vec![0xC5u8; bs as usize]))
            .collect();
        let jinode = ext.read_inode(&mut dev, ext.sb.journal_inum).unwrap();
        let jsb_phys = ext.file_block(&mut dev, &jinode, 0).unwrap() as u64;
        let mut base = vec![0u8; dev.total_size() as usize];
        dev.read_at(0, &mut base).unwrap();

        let mut checked = 0;
        for n in 0.. {
            let mut ci = crate::block::CrashInject::new(
                MemoryBackend::from_bytes(base.clone()),
                crate::block::FailAfter::Writes(n),
            );
            let mut ext = Ext::open(&mut ci).unwrap();
            ext.commit_journal_and_checkpoint(&mut ci, &images).unwrap();
            let crashed = ci.crashed();
            let mut dev = ci.into_inner();

            let mut jsb = vec![0u8; bs as usize];
            dev.read_at(jsb_phys * bs, &mut jsb).unwrap();
            let log_dirty = jbd2::JournalSuperblock::decode(&jsb).unwrap().start != 0;
            let home_written = homes.iter().any(|&b| {
                let mut buf = vec![0u8; bs as usize];
                dev.read_at(b as u64 * bs, &mut buf).unwrap();
                buf == images[0].1
            });
            if log_dirty && home_written {
                let mut raw = [0u8; constants::SUPERBLOCK_SIZE];
                dev.read_at(constants::SUPERBLOCK_OFFSET, &mut raw).unwrap();
                let sb = superblock::Superblock::decode(&raw).unwrap();
                assert_ne!(
                    sb.feature_incompat & constants::feature::INCOMPAT_RECOVER,
                    0,
                    "crash after write {n}: the checkpoint has started and the log \
                     is dirty, but needs_recovery is clear"
                );
                checked += 1;
            }
            if !crashed {
                break;
            }
        }
        assert!(checked > 0, "no crash fell inside the checkpoint");

        // A whole flush leaves the flag clear again.
        let mut re = Ext::open(&mut dev).unwrap();
        re.add_file_to_streaming(
            &mut dev,
            constants::INO_ROOT_DIR,
            b"bar.bin",
            &mut std::io::Cursor::new(b"bar".to_vec()),
            3,
            FileMeta::default(),
        )
        .unwrap();
        re.flush(&mut dev).unwrap();
        assert!(!re.needs_recovery());
        let mut raw = [0u8; constants::SUPERBLOCK_SIZE];
        dev.read_at(constants::SUPERBLOCK_OFFSET, &mut raw).unwrap();
        let sb = superblock::Superblock::decode(&raw).unwrap();
        assert_eq!(
            sb.feature_incompat & constants::feature::INCOMPAT_RECOVER,
            0
        );
    }

    /// A crash after the checkpoint's clean mark and before the caller's
    /// superblock write leaves `needs_recovery` set over a clean log. The
    /// kernel mounts that (its recovery finds nothing to do); fstool's
    /// recovery must likewise drop the flag, so a flush clears it on disk
    /// and read-only opens stop refusing the image.
    #[test]
    fn needs_recovery_over_a_clean_internal_log_is_cleared() {
        let (ext, mut dev) = ext3_with_file(b"foo.bin", &[b'a'; 1024]);
        let bs = ext.layout.block_size as u64;
        let ino = ext.path_to_inode(&mut dev, "/foo.bin").unwrap();
        let inode = ext.read_inode(&mut dev, ino).unwrap();
        let home = ext.file_block(&mut dev, &inode, 0).unwrap();
        let images = vec![(home, vec![0xC5u8; bs as usize])];
        let on_disk_flag = |dev: &mut MemoryBackend| {
            let mut raw = [0u8; constants::SUPERBLOCK_SIZE];
            dev.read_at(constants::SUPERBLOCK_OFFSET, &mut raw).unwrap();
            superblock::Superblock::decode(&raw)
                .unwrap()
                .feature_incompat
                & constants::feature::INCOMPAT_RECOVER
                != 0
        };

        // The commit runs whole; the superblock write after it does not.
        let mut ext = Ext::open(&mut dev).unwrap();
        ext.commit_journal_and_checkpoint(&mut dev, &images)
            .unwrap();
        drop(ext);
        assert!(on_disk_flag(&mut dev));
        let ext = Ext::open(&mut dev).unwrap();
        assert!(jbd2::internal_log_is_clean(&ext, &mut dev).unwrap());
        let mut snapshot = vec![0u8; dev.total_size() as usize];
        dev.read_at(0, &mut snapshot).unwrap();

        let mut ext = Ext::open(&mut dev).unwrap();
        assert!(ext.needs_recovery());
        assert!(!ext.replay_pending_journal(&mut dev).unwrap());
        assert!(
            !ext.needs_recovery(),
            "recovery over a clean log left needs_recovery set"
        );
        ext.flush(&mut dev).unwrap();
        assert!(!on_disk_flag(&mut dev));

        // `fstool settle` writes only the flag, and the image opens clean.
        let mut copy = MemoryBackend::from_bytes(snapshot.clone());
        let mut ext = Ext::open(&mut copy).unwrap();
        assert!(!ext.replay_pending_journal(&mut copy).unwrap());
        ext.clear_on_disk_recover_flag(&mut copy).unwrap();
        assert!(!on_disk_flag(&mut copy));
        assert!(!Ext::open(&mut copy).unwrap().needs_recovery());

        // A journal superblock that fails its check is not taken as clean:
        // here it claims checksum v3 with no valid checksum type.
        let mut copy = MemoryBackend::from_bytes(snapshot);
        let ext = Ext::open(&mut copy).unwrap();
        let jinode = ext.read_inode(&mut copy, ext.sb.journal_inum).unwrap();
        let jsb_at = ext.file_block(&mut copy, &jinode, 0).unwrap() as u64 * bs;
        let at = jsb_at + jbd2::JSB_OFF_FEATURE_INCOMPAT as u64;
        let mut word = [0u8; 4];
        copy.read_at(at, &mut word).unwrap();
        let incompat = u32::from_be_bytes(word) | jbd2::JBD2_FEATURE_INCOMPAT_CSUM_V3;
        copy.write_at(at, &incompat.to_be_bytes()).unwrap();
        let mut ext = Ext::open(&mut copy).unwrap();
        assert!(!ext.replay_pending_journal(&mut copy).unwrap());
        assert!(
            ext.needs_recovery(),
            "a journal superblock that fails its check was taken as clean"
        );
        // And the flag cannot be cleared on disk over such a log.
        assert!(ext.clear_on_disk_recover_flag(&mut copy).is_err());
        assert!(on_disk_flag(&mut copy));
    }

    /// Build a fresh ext4 image (4 KiB blocks, depth-0 inline extents) with
    /// a clean JBD2 journal and one regular file written via the populate
    /// API. Used by the ext4 extent-write tests below.
    fn ext4_with_file(name: &[u8], payload: &[u8]) -> (Ext, MemoryBackend) {
        let mut dev = MemoryBackend::new(64u64 * 1024 * 1024);
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 4096,
            blocks_count: 16 * 1024,
            inodes_count: 1024,
            sparse_super: true,
            ..FormatOpts::default()
        };
        let mut ext = Ext::format_with(&mut dev, &opts).expect("format ext4");
        if !payload.is_empty() {
            ext.add_file_to_streaming(
                &mut dev,
                constants::INO_ROOT_DIR,
                name,
                &mut std::io::Cursor::new(payload.to_vec()),
                payload.len() as u64,
                FileMeta::default(),
            )
            .expect("add file");
        }
        ext.flush(&mut dev).expect("flush");
        (ext, dev)
    }

    #[test]
    fn open_file_rw_round_trip_ext4_extents() {
        // Write at an offset inside an existing extent, reopen the FS,
        // and verify the modification persists. The image is built on a
        // file-backed device so we can hand it to `e2fsck -fn` at the
        // end (skipped when e2fsck isn't installed).
        use std::process::Command;
        let e2fsck = match Command::new("sh")
            .arg("-c")
            .arg("command -v e2fsck")
            .output()
        {
            Ok(o) if o.status.success() && !o.stdout.is_empty() => {
                Some(String::from_utf8(o.stdout).unwrap().trim().to_string())
            }
            _ => {
                eprintln!(
                    "open_file_rw_round_trip_ext4_extents: e2fsck not installed; skipping fsck check"
                );
                None
            }
        };

        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 4096,
            blocks_count: 16 * 1024,
            inodes_count: 1024,
            sparse_super: true,
            ..FormatOpts::default()
        };
        let size = opts.blocks_count as u64 * opts.block_size as u64;
        let tmp = tempfile::NamedTempFile::new().expect("tempfile");
        let mut dev =
            crate::block::FileBackend::create(tmp.path(), size).expect("create FileBackend");
        let mut ext = Ext::format_with(&mut dev, &opts).expect("format ext4");

        let payload = vec![b'a'; 16 * 1024]; // 4 blocks at 4 KiB
        ext.add_file_to_streaming(
            &mut dev,
            constants::INO_ROOT_DIR,
            b"hello.bin",
            &mut std::io::Cursor::new(payload.clone()),
            payload.len() as u64,
            FileMeta::default(),
        )
        .expect("add file");
        ext.flush(&mut dev).expect("flush");

        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/hello.bin"),
                    OpenFlags::default(),
                    None,
                )
                .expect("open_file_rw on ext4 extents");
            assert_eq!(h.len(), payload.len() as u64);
            // Patch 4 bytes inside block 0 and 4 bytes inside block 2.
            h.seek(SeekFrom::Start(1000)).unwrap();
            h.write_all(b"XXXX").unwrap();
            h.seek(SeekFrom::Start(8500)).unwrap();
            h.write_all(b"YYYY").unwrap();
            h.sync().expect("sync");
        }

        let mut reopened = Ext::open(&mut dev).expect("reopen");
        let got = {
            let mut h = reopened
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/hello.bin"),
                    OpenFlags::default(),
                    None,
                )
                .expect("open_file_rw");
            let mut out = Vec::new();
            h.read_to_end(&mut out).expect("read");
            out
        };
        assert_eq!(got.len(), payload.len());
        for (i, b) in got.iter().enumerate() {
            let expected = if (1000..1004).contains(&i) {
                b'X'
            } else if (8500..8504).contains(&i) {
                b'Y'
            } else {
                b'a'
            };
            assert_eq!(*b, expected, "mismatch at byte {i}");
        }

        // Hand the on-disk image to e2fsck if available. `-fn` forces a
        // full check in read-only mode.
        if let Some(e2fsck) = e2fsck {
            BlockDevice::sync(&mut dev).expect("sync");
            drop(dev);
            let out = Command::new(&e2fsck)
                .arg("-fn")
                .arg(tmp.path())
                .output()
                .expect("run e2fsck");
            assert!(
                out.status.success(),
                "e2fsck failed on ext4 image after rw:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
        }
    }

    #[test]
    fn open_file_rw_extends_ext4_file() {
        // Append past EOF; this must allocate a new physical block and
        // (depending on contiguity with the existing tail extent) either
        // grow that extent or add a new one.
        let payload = vec![b'a'; 4096]; // exactly one block
        let (mut ext, mut dev) = ext4_with_file(b"grow.bin", &payload);
        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/grow.bin"),
                    OpenFlags::default(),
                    None,
                )
                .expect("open");
            h.seek(SeekFrom::End(0)).unwrap();
            // Write 5 KiB past EOF — spans into a new block.
            let extra = vec![b'b'; 5000];
            h.write_all(&extra).unwrap();
            h.sync().unwrap();
            assert_eq!(h.len(), 4096 + 5000);
        }
        let mut reopened = Ext::open(&mut dev).expect("reopen");
        let got = read_full_via_handle(&mut reopened, &mut dev, "/grow.bin");
        assert_eq!(got.len(), 4096 + 5000);
        assert!(got[..4096].iter().all(|&b| b == b'a'));
        assert!(got[4096..].iter().all(|&b| b == b'b'));
    }

    #[test]
    fn open_file_rw_set_len_grow_and_shrink_ext4() {
        // Exercise grow + shrink via set_len on an extent inode.
        let payload = vec![b'q'; 4096]; // one block
        let (mut ext, mut dev) = ext4_with_file(b"flex.bin", &payload);
        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/flex.bin"),
                    OpenFlags::default(),
                    None,
                )
                .unwrap();
            // Grow to 5 blocks. New region must read as zero.
            h.set_len(5 * 4096).unwrap();
            assert_eq!(h.len(), 5 * 4096);
            let mut buf = vec![0u8; 4 * 4096];
            h.seek(SeekFrom::Start(4096)).unwrap();
            h.read_exact(&mut buf).unwrap();
            assert!(buf.iter().all(|&b| b == 0), "grown region must be zero");
            // Shrink back to 100 bytes.
            h.set_len(100).unwrap();
            assert_eq!(h.len(), 100);
            h.sync().unwrap();
        }
        let mut reopened = Ext::open(&mut dev).expect("reopen");
        let got = read_full_via_handle(&mut reopened, &mut dev, "/flex.bin");
        assert_eq!(got.len(), 100);
        assert!(got.iter().all(|&b| b == b'q'));
        // The trailing data blocks should have been returned to the
        // bitmap — sanity-check the FS still reports free space.
        assert!(reopened.sb.free_blocks_count > 0);
    }

    /// Build an ext4 file whose extent tree spills all the way into
    /// depth-2 through the in-place `open_file_rw` path, then reopen and
    /// confirm every marked offset round-trips. With 1 KiB blocks a leaf
    /// holds ~84 extents, so depth-1 caps at 4 × 84 = 336; ~400 sparse
    /// single-block writes overflows that and forces a second idx level.
    #[test]
    fn open_file_rw_depth2_extent_round_trip_ext4() {
        let mut dev = MemoryBackend::new(64u64 * 1024 * 1024);
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 1024,
            blocks_count: 32 * 1024,
            inodes_count: 1024,
            sparse_super: true,
            ..FormatOpts::default()
        };
        let mut ext = Ext::format_with(&mut dev, &opts).expect("format ext4");
        ext.add_file_to_streaming(
            &mut dev,
            constants::INO_ROOT_DIR,
            b"deep2.bin",
            &mut std::io::Cursor::new(Vec::<u8>::new()),
            0,
            FileMeta::default(),
        )
        .expect("add empty file");
        ext.flush(&mut dev).expect("flush");

        // 400 logically-discontiguous single-block writes. An 8-block gap
        // between each keeps the runs from coalescing, so the leaf count
        // crosses the depth-1 ceiling.
        let n = 400u64;
        let gap = 1024 * 8;
        let mark = b"D2!";
        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/deep2.bin"),
                    OpenFlags::default(),
                    None,
                )
                .expect("open_file_rw on empty extent file");
            for i in 0..n {
                h.seek(SeekFrom::Start(i * gap)).unwrap();
                h.write_all(mark).unwrap();
            }
            h.sync().expect("sync");
        }

        // The on-disk inode must now carry a depth-2 extent tree.
        let ino = ext.path_to_inode(&mut dev, "/deep2.bin").expect("ino");
        let inode = ext.read_inode(&mut dev, ino).expect("read inode");
        let iblock = extent::iblock_to_bytes(&inode.block);
        let header = extent::decode_header(&iblock[..12]).expect("header");
        assert_eq!(
            header.depth, 2,
            "expected depth-2 extent tree, got depth {}",
            header.depth
        );

        // Reopen from scratch and verify every marker survives, with an
        // untouched block reading back as a hole.
        let mut reopened = Ext::open(&mut dev).expect("reopen");
        let mut h = reopened
            .open_file_rw(
                &mut dev,
                std::path::Path::new("/deep2.bin"),
                OpenFlags::default(),
                None,
            )
            .expect("reopen rw on depth-2 file");
        for i in 0..n {
            h.seek(SeekFrom::Start(i * gap)).unwrap();
            let mut buf = vec![0u8; mark.len()];
            h.read_exact(&mut buf).unwrap();
            assert_eq!(&buf[..], mark, "marker mismatch at index {i}");
        }
        h.seek(SeekFrom::Start(gap - 1024)).unwrap();
        let mut zero = vec![0u8; 1024];
        h.read_exact(&mut zero).unwrap();
        assert!(
            zero.iter().all(|&b| b == 0),
            "untouched region must be zero"
        );
    }

    /// Drive the *streaming* incremental-append path
    /// ([`Ext::append_data_block_to_inode`], the route directory growth
    /// takes) hard enough to promote an extent tree all the way to depth-3,
    /// exercising every new branch in [`Ext::append_extent_deep`]: leaf
    /// split, index-node split (a new sibling bubbling up), and inline-root
    /// promotion. With 1 KiB blocks a node holds ~84 entries, so depth-2
    /// saturates at 4 × 84 × 84 = 28 224 extents; appending past that forces
    /// depth-3. We then walk the tree back and confirm every extent — in
    /// logical order — survived the rebuilds.
    #[test]
    fn append_extent_deep_streaming_promotes_to_depth3() {
        let mut dev = MemoryBackend::new(96u64 * 1024 * 1024);
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 1024,
            blocks_count: 80 * 1024,
            inodes_count: 1024,
            ..FormatOpts::default()
        };
        let mut ext = Ext::format_with(&mut dev, &opts).expect("format ext4");
        // A directory is the only inode that grows via the incremental
        // append path; it starts depth-0 with one block (logical 0).
        let dir = ext
            .add_dir_to(
                &mut dev,
                constants::INO_ROOT_DIR,
                b"d",
                FileMeta::with_mode(0o755),
            )
            .expect("mkdir");

        // Append sparse logical blocks so none coalesce; 28 225+ extents
        // (plus the initial one) tip the tree into depth-3.
        let n: u32 = 29_000;
        let mut expect: Vec<(u32, u64)> = Vec::with_capacity(n as usize);
        for i in 0..n {
            let logical = 2 + i * 2; // gap of 1 between each → distinct runs
            let phys = ext.alloc_data_block().expect("alloc data block");
            ext.append_data_block_to_inode(&mut dev, dir, logical, phys)
                .expect("append data block");
            expect.push((logical, phys as u64));
        }

        // Inline root must now be depth-3.
        let inode = ext
            .inodes
            .iter()
            .find(|(i, _)| *i == dir)
            .map(|(_, i)| *i)
            .expect("dir staged");
        let iblock = extent::iblock_to_bytes(&inode.block);
        let header = extent::decode_header(&iblock[..12]).expect("header");
        assert_eq!(
            header.depth, 3,
            "expected depth-3 extent tree, got depth {}",
            header.depth
        );

        // Walk the whole tree from the staged blocks and collect leaf runs.
        fn walk(
            ext: &mut Ext,
            dev: &mut dyn BlockDevice,
            phys: u32,
            out: &mut Vec<extent::ExtentRun>,
        ) {
            let buf = ext.staged_block_bytes(dev, phys).expect("staged block");
            let bs = ext.layout.block_size as usize;
            let hdr = extent::decode_header(&buf[..12]).expect("node header");
            if hdr.depth == 0 {
                let (_, mut runs) = extent::decode_leaf_block(&buf[..bs]).expect("leaf");
                out.append(&mut runs);
            } else {
                for i in 0..hdr.entries as usize {
                    let off = 12 + i * 12;
                    let idx = extent::decode_idx(&buf[off..off + 12]);
                    walk(ext, dev, idx.leaf as u32, out);
                }
            }
        }
        let (_, top) = extent::decode_idx_iblock(&iblock).expect("root idx");
        let mut runs = Vec::new();
        for idx in &top {
            walk(&mut ext, &mut dev, idx.leaf as u32, &mut runs);
        }

        // The initial dir block (logical 0) plus our n appends, all in
        // ascending logical order, every physical block intact.
        assert_eq!(runs.len(), n as usize + 1, "extent count mismatch");
        assert_eq!(runs[0].logical, 0, "initial dir block missing");
        for (run, (logical, phys)) in runs[1..].iter().zip(expect.iter()) {
            assert_eq!(run.logical, *logical, "logical mismatch");
            assert_eq!(run.len, 1, "each sparse append is a single block");
            assert_eq!(run.physical, *phys, "physical mismatch at {logical}");
        }
    }

    /// Build an ext4 file whose extent tree must spill into depth-1
    /// (more than 4 leaf extents). We force fragmentation by writing
    /// individual blocks at logically-discontiguous offsets, so each
    /// block sits in its own extent run rather than merging into a
    /// single run.
    #[test]
    fn open_file_rw_depth1_extent_round_trip_ext4() {
        let mut dev = MemoryBackend::new(64u64 * 1024 * 1024);
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 4096,
            blocks_count: 16 * 1024,
            inodes_count: 1024,
            sparse_super: true,
            ..FormatOpts::default()
        };
        let mut ext = Ext::format_with(&mut dev, &opts).expect("format ext4");
        // Start from an empty file so every alloc lands somewhere
        // chosen by the bitmap walker rather than continuing a tail.
        ext.add_file_to_streaming(
            &mut dev,
            constants::INO_ROOT_DIR,
            b"deep.bin",
            &mut std::io::Cursor::new(Vec::<u8>::new()),
            0,
            FileMeta::default(),
        )
        .expect("add empty file");
        ext.flush(&mut dev).expect("flush");

        // Six distinct sparse offsets → six logically-discontiguous
        // extents (depth-0 caps at 4, so the tree must promote to
        // depth-1).
        let offsets: &[u64] = &[0, 40_000, 80_000, 120_000, 160_000, 200_000];
        let mark = b"DEPTH1!"; // 7 bytes, well under a block

        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/deep.bin"),
                    OpenFlags::default(),
                    None,
                )
                .expect("open_file_rw on empty extent file");
            for off in offsets {
                h.seek(SeekFrom::Start(*off)).unwrap();
                h.write_all(mark).unwrap();
            }
            h.sync().expect("sync");
            assert_eq!(h.len(), 200_000 + mark.len() as u64);
        }

        // Walk the on-disk inode to verify the tree is in fact depth-1.
        let ino = ext.path_to_inode(&mut dev, "/deep.bin").expect("ino");
        let inode = ext.read_inode(&mut dev, ino).expect("read inode");
        let iblock = extent::iblock_to_bytes(&inode.block);
        let header = extent::decode_header(&iblock[..12]).expect("header");
        assert_eq!(
            header.depth, 1,
            "expected depth-1 extent tree, got depth {}",
            header.depth
        );
        assert!(
            header.entries >= 1 && header.entries <= 4,
            "expected 1..=4 idx entries, got {}",
            header.entries
        );

        // Reopen and verify the contents survive. Each marked offset
        // must read back its bytes; everything else must read as zero.
        let mut reopened = Ext::open(&mut dev).expect("reopen");
        let mut h = reopened
            .open_file_rw(
                &mut dev,
                std::path::Path::new("/deep.bin"),
                OpenFlags::default(),
                None,
            )
            .expect("reopen rw on depth-1 file");
        for off in offsets {
            h.seek(SeekFrom::Start(*off)).unwrap();
            let mut buf = vec![0u8; mark.len()];
            h.read_exact(&mut buf).unwrap();
            assert_eq!(&buf[..], mark, "marker mismatch at offset {off}");
        }
        // Pick a block we never wrote and verify it's zero (hole).
        h.seek(SeekFrom::Start(20_000)).unwrap();
        let mut zero = vec![0u8; 4096];
        h.read_exact(&mut zero).unwrap();
        assert!(
            zero.iter().all(|&b| b == 0),
            "untouched region must be zero"
        );
    }

    /// Round-trip a depth-1 tree through shrink: write enough extents to
    /// promote to depth-1, then shrink past EOF and confirm the tree
    /// drops back to depth-0 and any leaf blocks are returned to the
    /// bitmap.
    #[test]
    fn open_file_rw_depth1_shrink_back_to_depth0() {
        let mut dev = MemoryBackend::new(64u64 * 1024 * 1024);
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 4096,
            blocks_count: 16 * 1024,
            inodes_count: 1024,
            sparse_super: true,
            ..FormatOpts::default()
        };
        let mut ext = Ext::format_with(&mut dev, &opts).expect("format ext4");
        ext.add_file_to_streaming(
            &mut dev,
            constants::INO_ROOT_DIR,
            b"shrink.bin",
            &mut std::io::Cursor::new(Vec::<u8>::new()),
            0,
            FileMeta::default(),
        )
        .unwrap();
        ext.flush(&mut dev).expect("flush");

        // Snapshot free-block count before any depth-1 work.
        let free_before = ext.sb.free_blocks_count;

        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/shrink.bin"),
                    OpenFlags::default(),
                    None,
                )
                .expect("open empty");
            for &off in &[0u64, 40_000, 80_000, 120_000, 160_000] {
                h.seek(SeekFrom::Start(off)).unwrap();
                h.write_all(b"x").unwrap();
            }
            h.sync().unwrap();

            // Confirm we hit depth-1 mid-sequence.
            let ino_now = h.len(); // not used; the assert below uses inode lookup
            let _ = ino_now;
        }
        {
            // Walk the inode to confirm depth-1 reached.
            let ino = ext.path_to_inode(&mut dev, "/shrink.bin").unwrap();
            let inode = ext.read_inode(&mut dev, ino).unwrap();
            let iblock = extent::iblock_to_bytes(&inode.block);
            let header = extent::decode_header(&iblock[..12]).expect("header");
            assert_eq!(header.depth, 1, "should be depth-1 mid-shrink");
        }

        // Now truncate to 100 bytes — drops back to a single block, well
        // within depth-0.
        {
            let mut h = ext
                .open_file_rw(
                    &mut dev,
                    std::path::Path::new("/shrink.bin"),
                    OpenFlags::default(),
                    None,
                )
                .expect("reopen");
            h.set_len(100).unwrap();
            h.sync().unwrap();
        }
        {
            let ino = ext.path_to_inode(&mut dev, "/shrink.bin").unwrap();
            let inode = ext.read_inode(&mut dev, ino).unwrap();
            let iblock = extent::iblock_to_bytes(&inode.block);
            let header = extent::decode_header(&iblock[..12]).expect("header");
            assert_eq!(header.depth, 0, "should drop back to depth-0 after shrink");
        }

        // The leaf block(s) and any freed data blocks must be back in the
        // bitmap — free-blocks should be ≥ free_before − 1 (we still have
        // the one data block holding the surviving 100 bytes).
        let free_after = ext.sb.free_blocks_count;
        assert!(
            free_after + 2 >= free_before,
            "shrink leaked blocks: free was {free_before}, now {free_after}",
        );
    }

    #[test]
    fn open_file_ro_random_seek_ext() {
        // open_file_ro must work for both ext2 (indirect blocks) and ext4
        // (extents); the file_block walker handles both formats. Test on
        // ext4 to lock in the case open_file_rw can't satisfy.
        use crate::fs::Filesystem;
        use std::io::{Read, Seek, SeekFrom};

        let mut dev = MemoryBackend::new(64u64 * 1024 * 1024);
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 4096,
            blocks_count: 16 * 1024,
            inodes_count: 1024,
            sparse_super: true,
            ..FormatOpts::default()
        };
        let mut ext = Ext::format_with(&mut dev, &opts).expect("format ext4");
        // Multi-block file to exercise the extent walker.
        let data: Vec<u8> = (0..15_000u32).map(|i| (i & 0xFF) as u8).collect();
        ext.add_file_to_streaming(
            &mut dev,
            constants::INO_ROOT_DIR,
            b"ro.bin",
            &mut std::io::Cursor::new(data.clone()),
            data.len() as u64,
            FileMeta::default(),
        )
        .unwrap();
        ext.flush(&mut dev).unwrap();

        // Reopen and exercise the read-only path through the trait.
        let mut ext = Ext::open(&mut dev).expect("reopen ext4");
        let mut h = ext
            .open_file_ro(&mut dev, std::path::Path::new("/ro.bin"))
            .expect("open_file_ro on ext4 extent file");
        assert_eq!(h.len(), data.len() as u64);
        assert!(!h.is_empty());

        h.seek(SeekFrom::Start(9876)).unwrap();
        let mut buf = [0u8; 200];
        h.read_exact(&mut buf).unwrap();
        assert_eq!(&buf[..], &data[9876..10076]);

        h.seek(SeekFrom::Start(42)).unwrap();
        let mut buf2 = [0u8; 64];
        h.read_exact(&mut buf2).unwrap();
        assert_eq!(&buf2[..], &data[42..106]);
    }
}
