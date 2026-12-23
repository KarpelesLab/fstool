//! Geometry computation for an ext2 filesystem.
//!
//! Given the high-level inputs (`block_size`, `blocks_count`, `inodes_count`),
//! this module decides:
//!
//! - the value of `first_data_block` (1 for 1 KiB blocks, 0 otherwise);
//! - `blocks_per_group` and how many groups the filesystem will have;
//! - `inodes_per_group` and how many blocks each group's inode table occupies;
//! - for each group, the absolute block numbers of its bitmap, inode bitmap,
//!   inode table, and the first / last block of its data area.
//!
//! All of this is a pure function so we can unit-test the layout decisions
//! against known-good genext2fs / mke2fs outputs.

use super::constants::{GROUP_DESC_SIZE, GROUP_DESC_SIZE_64, INODE_SIZE_DYNAMIC};

/// Result of [`plan`]. Holds the choices the writer needs to lay out an
/// ext2 image; one [`GroupLayout`] per block group.
#[derive(Debug, Clone)]
pub struct Layout {
    pub block_size: u32,
    pub blocks_count: u32,
    pub inodes_count: u32,
    pub first_data_block: u32,
    pub blocks_per_group: u32,
    pub inodes_per_group: u32,
    pub inode_size: u16,
    /// On-disk size of each group descriptor: 32 (classic) or 64
    /// (`INCOMPAT_64BIT`). The writer emits 64 when
    /// `FormatOpts::use_64bit` is set; the reader picks up whichever
    /// size the on-disk `s_desc_size` advertises.
    pub desc_size: usize,
    /// Number of blocks the inode table occupies in each group.
    pub inode_table_blocks: u32,
    /// Number of GDT blocks (ceil(num_groups * desc_size / block_size)).
    pub gdt_blocks: u32,
    /// Base-2 logarithm of the number of groups per "flex unit" when the
    /// `INCOMPAT_FLEX_BG` feature is active. 0 means flex_bg is disabled.
    /// When non-zero, the first group of each flex unit packs the block
    /// bitmaps, inode bitmaps, and inode tables of all
    /// `2^log_groups_per_flex` groups in that unit contiguously; the
    /// remaining groups in the unit hold only data (and optional SB+GDT
    /// backups per `sparse_super`).
    pub log_groups_per_flex: u8,
    /// `s_reserved_gdt_blocks`: the `resize_inode` reserve after the GDT
    /// in every group that carries a superblock copy.
    pub reserved_gdt_blocks: u32,
    /// `s_first_meta_bg` when `INCOMPAT_META_BG` is set, else `None`.
    /// GDT blocks below it sit in the classic table after each
    /// superblock; each block from it on sits at the start of its own
    /// meta group (see [`Layout::gdt_block_locations`]).
    pub first_meta_bg: Option<u32>,
    /// One entry per group, in order.
    pub groups: Vec<GroupLayout>,
}

impl Layout {
    /// Total number of groups.
    pub fn num_groups(&self) -> u32 {
        self.groups.len() as u32
    }

    /// Group descriptors per GDT block — the size of a meta group.
    pub fn descs_per_block(&self) -> u32 {
        self.block_size / self.desc_size as u32
    }

    /// Blocks at the start of group `g` taken by its superblock copy and
    /// group descriptors — the kernel's `ext4_num_base_meta_clusters`.
    pub fn base_meta_blocks(&self, g: u32) -> u32 {
        base_meta_blocks(
            g,
            self.groups[g as usize].has_superblock,
            self.gdt_blocks,
            self.reserved_gdt_blocks,
            self.first_meta_bg,
            self.descs_per_block(),
        ) + self.superblock_block_in_group(g)
    }

    /// Offset of group `g`'s superblock copy from the group's first
    /// block. 0, except in group 0 of a volume with 1 KiB blocks whose
    /// `s_first_data_block` is 0, which is what `bigalloc` makes of 1 KiB
    /// blocks: the primary superblock is at byte 1024 whatever the block
    /// size, so there it is block 1, and group 0's descriptors start at
    /// block 2 (`ext2fs_super_and_bgd_loc2`; the kernel takes the
    /// descriptors from `logical_sb_block + 1`).
    fn superblock_block_in_group(&self, g: u32) -> u32 {
        (g == 0 && self.block_size == 1024 && self.first_data_block == 0) as u32
    }

    /// Every block holding a copy of GDT block `i`, primary first.
    ///
    /// Classically (and with meta_bg, for `i < s_first_meta_bg`) block `i`
    /// of the table follows the superblock in every group that has one.
    /// Under meta_bg, block `i` from `s_first_meta_bg` on describes meta
    /// group `i` — groups `i * descs_per_block ..` — and lives in that
    /// meta group's first group, with backups in its second and last, just
    /// past the superblock copy when the group has one
    /// (`ext4_descriptor_loc`, `ext2fs_descriptor_block_loc2`).
    pub fn gdt_block_locations(&self, i: u32) -> Vec<u32> {
        match self.first_meta_bg {
            Some(first) if i >= first => {
                let dpb = self.descs_per_block();
                let g0 = i * dpb;
                let mut out = Vec::with_capacity(3);
                for g in [g0, g0 + 1, g0 + dpb - 1] {
                    if let Some(gl) = self.groups.get(g as usize) {
                        let blk = gl.start_block
                            + self.superblock_block_in_group(g)
                            + gl.has_superblock as u32;
                        if !out.contains(&blk) {
                            out.push(blk);
                        }
                    }
                }
                out
            }
            _ => self
                .groups
                .iter()
                .enumerate()
                .filter(|(_, g)| g.has_superblock)
                .map(|(n, g)| g.start_block + self.superblock_block_in_group(n as u32) + 1 + i)
                .collect(),
        }
    }

    /// Number of groups per flex unit, or 1 when flex_bg is disabled.
    pub fn flex_size(&self) -> u32 {
        if self.log_groups_per_flex == 0 {
            1
        } else {
            1u32 << self.log_groups_per_flex
        }
    }

    /// Blocks a group `g` appended by [`Self::push_group`] spends on
    /// metadata: its superblock copy and descriptor block (when it has
    /// them), both bitmaps and its inode table.
    pub fn appended_group_meta_blocks(&self, g: u32, has_sb: bool) -> u32 {
        base_meta_blocks(
            g,
            has_sb,
            self.gdt_blocks,
            self.reserved_gdt_blocks,
            self.first_meta_bg,
            self.descs_per_block(),
        ) + 2
            + self.inode_table_blocks
    }

    /// Append a group of `len` blocks right after the current last one,
    /// which must be full (`blocks_per_group` long). The group keeps its
    /// own metadata at its start, the classic non-flex_bg order:
    /// superblock copy and descriptor block when it carries them, block
    /// bitmap, inode bitmap, inode table, then data. Updates the block,
    /// inode and descriptor-block counts.
    ///
    /// Only meaningful under `meta_bg` with `s_first_meta_bg == 0`: there
    /// every descriptor block lives in its own meta group, so a new group
    /// never needs room in an earlier group's table. The caller checks
    /// that `len` covers [`Self::appended_group_meta_blocks`] and that
    /// the counts stay within `u32`.
    pub fn push_group(&mut self, has_sb: bool, len: u32) -> GroupLayout {
        let g = self.num_groups();
        debug_assert!(
            self.groups
                .last()
                .is_none_or(|l| { l.end_block + 1 - l.start_block == self.blocks_per_group })
        );
        let start = self.first_data_block + g * self.blocks_per_group;
        let base = base_meta_blocks(
            g,
            has_sb,
            self.gdt_blocks,
            self.reserved_gdt_blocks,
            self.first_meta_bg,
            self.descs_per_block(),
        );
        let block_bitmap = start + base;
        let inode_bitmap = block_bitmap + 1;
        let inode_table = block_bitmap + 2;
        let data_start = inode_table + self.inode_table_blocks;
        let gl = GroupLayout {
            start_block: start,
            end_block: start + len - 1,
            has_superblock: has_sb,
            block_bitmap,
            inode_bitmap,
            inode_table,
            data_start,
            meta_blocks: data_start - start,
        };
        self.groups.push(gl);
        self.blocks_count = gl.end_block + 1;
        self.inodes_count = self.inodes_per_group * self.num_groups();
        self.gdt_blocks = (self.num_groups() as u64 * self.desc_size as u64)
            .div_ceil(self.block_size as u64) as u32;
        gl
    }

    /// Lengthen the last group to `new_len` blocks (at most
    /// `blocks_per_group`), moving the end of the volume with it.
    pub fn extend_last_group(&mut self, new_len: u32) {
        let bpg = self.blocks_per_group;
        if let Some(last) = self.groups.last_mut() {
            let len = new_len.min(bpg);
            last.end_block = last.start_block + len - 1;
            self.blocks_count = last.end_block + 1;
        }
    }
}

/// Plan the initial layout of a volume that grows on demand: a single,
/// partial group of `blocks_per_group` nominal blocks holding the
/// superblock, its descriptor block, both bitmaps, an inode table of
/// `inodes_per_group` inodes and `data_blocks` blocks of data.
///
/// The layout is `meta_bg` from the first descriptor block on
/// (`s_first_meta_bg == 0`) with classic `sparse_super` backups and no
/// reserved GDT: groups appended later (see [`Layout::push_group`])
/// carry their descriptor block, when they need one, inside themselves,
/// so the volume grows without moving anything already written.
pub fn plan_autogrow(
    block_size: u32,
    blocks_per_group: u32,
    inodes_per_group: u32,
    inode_size: u16,
    use_64bit: bool,
    data_blocks: u32,
) -> crate::Result<Layout> {
    if !block_size.is_power_of_two() || !(1024..=65536).contains(&block_size) {
        return Err(crate::Error::InvalidArgument(format!(
            "ext: block_size must be a power of two in 1024..=65536, got {block_size}"
        )));
    }
    if inode_size < INODE_SIZE_DYNAMIC
        || inode_size as u32 > block_size
        || !inode_size.is_power_of_two()
    {
        return Err(crate::Error::InvalidArgument(format!(
            "ext: inode_size must be a power of two in 128..={block_size}, got {inode_size}"
        )));
    }
    // mke2fs's bounds (`-g`): a multiple of 8, 256 ..= 8 * block_size.
    if !blocks_per_group.is_multiple_of(8)
        || blocks_per_group < 256
        || blocks_per_group > 8 * block_size
    {
        return Err(crate::Error::InvalidArgument(format!(
            "ext: blocks_per_group must be a multiple of 8 in 256..={}, got {blocks_per_group}",
            8 * block_size
        )));
    }
    let inodes_per_block = block_size / inode_size as u32;
    if inodes_per_group < 16
        || inodes_per_group > 8 * block_size
        || !inodes_per_group.is_multiple_of(8)
        || !inodes_per_group.is_multiple_of(inodes_per_block)
    {
        return Err(crate::Error::InvalidArgument(format!(
            "ext: inodes_per_group {inodes_per_group} must be 16..={} and fill whole \
             inode-table blocks ({inodes_per_block} inodes each)",
            8 * block_size
        )));
    }
    let inode_table_blocks = inodes_per_group / inodes_per_block;
    let desc_size = if use_64bit {
        GROUP_DESC_SIZE_64
    } else {
        GROUP_DESC_SIZE
    };
    let mut layout = Layout {
        block_size,
        blocks_count: 0,
        inodes_count: 0,
        first_data_block: if block_size == 1024 { 1 } else { 0 },
        blocks_per_group,
        inodes_per_group,
        inode_size,
        desc_size,
        inode_table_blocks,
        gdt_blocks: 0,
        log_groups_per_flex: 0,
        reserved_gdt_blocks: 0,
        first_meta_bg: Some(0),
        groups: Vec::new(),
    };
    // The densest group carries a superblock and a descriptor block;
    // every group, the last one included, must hold that plus some data.
    let meta = layout.appended_group_meta_blocks(1, true);
    if meta + 16 > blocks_per_group {
        return Err(crate::Error::InvalidArgument(format!(
            "ext: blocks_per_group {blocks_per_group} leaves no room for data next to \
             {meta} blocks of per-group metadata; lower inodes_per_group"
        )));
    }
    let len =
        (layout.appended_group_meta_blocks(0, true) + data_blocks.max(1)).min(blocks_per_group);
    layout.push_group(true, len);
    Ok(layout)
}

/// Per-group layout (absolute block numbers).
#[derive(Debug, Clone, Copy)]
pub struct GroupLayout {
    /// First block (absolute) of this group.
    pub start_block: u32,
    /// Last block (absolute, inclusive) of this group.
    pub end_block: u32,
    /// Whether this group holds a superblock + GDT image (primary in
    /// group 0, backup elsewhere). The defaulting depends on
    /// [`SparseSuperMode`]: every group under `All`, the sparse rule
    /// under `Classic`, or just the two listed groups (plus group 0)
    /// under `Two`.
    pub has_superblock: bool,
    /// Absolute block number of this group's block bitmap.
    pub block_bitmap: u32,
    /// Absolute block number of this group's inode bitmap.
    pub inode_bitmap: u32,
    /// Absolute block number of the first block of this group's inode table.
    pub inode_table: u32,
    /// First absolute data block in this group (after all metadata).
    pub data_start: u32,
    /// Number of metadata blocks occupied in this group (superblock + GDT +
    /// bitmaps + inode table).
    pub meta_blocks: u32,
}

/// See [`Layout::base_meta_blocks`]; split out so the layout can be
/// computed before the [`Layout`] exists.
fn base_meta_blocks(
    g: u32,
    has_sb: bool,
    gdt_blocks: u32,
    reserved_gdt_blocks: u32,
    first_meta_bg: Option<u32>,
    descs_per_block: u32,
) -> u32 {
    match first_meta_bg {
        Some(first) if g as u64 >= first as u64 * descs_per_block as u64 => {
            // A meta group's first, second and last groups each hold one
            // copy of its descriptor block.
            let rel = g % descs_per_block;
            has_sb as u32 + (rel == 0 || rel == 1 || rel == descs_per_block - 1) as u32
        }
        _ if has_sb => {
            let classic = first_meta_bg.map_or(gdt_blocks, |f| f.min(gdt_blocks));
            1u32.saturating_add(classic)
                .saturating_add(reserved_gdt_blocks)
        }
        _ => 0,
    }
}

/// Whether group `g` (out of `num_groups`) holds a superblock + GDT
/// backup when `RO_COMPAT_SPARSE_SUPER` is active. The rule (from the
/// ext kernel docs): groups 0 and 1 always; otherwise only groups whose
/// number is a power of 3, 5, or 7.
pub fn group_has_sparse_super(g: u32) -> bool {
    if g <= 1 {
        return true;
    }
    is_power_of(g, 3) || is_power_of(g, 5) || is_power_of(g, 7)
}

fn is_power_of(mut n: u32, base: u32) -> bool {
    if n == 0 {
        return false;
    }
    while n.is_multiple_of(base) {
        n /= base;
    }
    n == 1
}

/// Compute a layout for `(block_size, blocks_count, inodes_count)`.
///
/// Returns [`crate::Error::InvalidArgument`] if the requested geometry cannot fit
/// the metadata overhead.
pub fn plan(block_size: u32, blocks_count: u32, inodes_count: u32) -> crate::Result<Layout> {
    plan_with(block_size, blocks_count, inodes_count, false)
}

/// Compute a layout, optionally enabling `RO_COMPAT_SPARSE_SUPER` — groups
/// 0, 1, and powers-of-3/5/7 hold backups; the rest skip them.
pub fn plan_with(
    block_size: u32,
    blocks_count: u32,
    inodes_count: u32,
    sparse_super: bool,
) -> crate::Result<Layout> {
    plan_full(block_size, blocks_count, inodes_count, sparse_super, 0)
}

/// Selects which (if any) groups carry SB+GDT backups, beyond the classic
/// "every group" / `RO_COMPAT_SPARSE_SUPER` rules.
#[derive(Debug, Clone, Copy, Default)]
pub enum SparseSuperMode {
    /// Backups in every group (classic ext2).
    #[default]
    All,
    /// `RO_COMPAT_SPARSE_SUPER`: groups 0, 1, and powers of 3/5/7.
    Classic,
    /// `sparse_super2`: backups in exactly the two groups listed
    /// (typically `[group 1, last group]`).
    Two([u32; 2]),
}

impl SparseSuperMode {
    /// Whether group `g` carries a SB+GDT image (primary or backup). Group
    /// 0 always does — it holds the *primary* superblock + GDT, regardless
    /// of `sparse_super` / `sparse_super2` settings. Other groups only
    /// carry the SB+GDT if the rules say so.
    pub fn group_has_backup(self, g: u32) -> bool {
        if g == 0 {
            return true;
        }
        match self {
            SparseSuperMode::All => true,
            SparseSuperMode::Classic => group_has_sparse_super(g),
            SparseSuperMode::Two([a, b]) => g == a || g == b,
        }
    }
}

/// Full layout planner with optional `INCOMPAT_FLEX_BG` packing.
///
/// `log_groups_per_flex == 0` disables flex_bg (classic per-group metadata
/// placement). Otherwise `2^log_groups_per_flex` groups form a flex unit;
/// the first group of each unit packs the bitmaps and inode tables of
/// every group in the unit contiguously, while the rest of the unit holds
/// only data (and, optionally, SB+GDT backups per `sparse_super`). The
/// on-disk format caps `log_groups_per_flex` at 5 (32 groups per unit).
pub fn plan_full(
    block_size: u32,
    blocks_count: u32,
    inodes_count: u32,
    sparse_super: bool,
    log_groups_per_flex: u8,
) -> crate::Result<Layout> {
    let mode = if sparse_super {
        SparseSuperMode::Classic
    } else {
        SparseSuperMode::All
    };
    plan_layout(
        block_size,
        blocks_count,
        inodes_count,
        mode,
        log_groups_per_flex,
        false,
    )
}

/// Layout planner with full opt-in feature surface: choice of sparse-super
/// mode, optional `INCOMPAT_FLEX_BG` packing, and optional `INCOMPAT_64BIT`
/// (which only affects `desc_size`/`gdt_blocks` — the on-disk layout itself
/// is otherwise unchanged for sub-2³² block filesystems).
pub fn plan_layout(
    block_size: u32,
    blocks_count: u32,
    inodes_count: u32,
    sparse_super_mode: SparseSuperMode,
    log_groups_per_flex: u8,
    use_64bit: bool,
) -> crate::Result<Layout> {
    plan_layout_sized(
        block_size,
        blocks_count,
        inodes_count,
        sparse_super_mode,
        log_groups_per_flex,
        use_64bit,
        INODE_SIZE_DYNAMIC,
    )
}

/// [`plan_layout`] with an explicit on-disk inode size. `inode_size`
/// must be a power of two in `128..=block_size` (the kernel's rule);
/// larger inodes widen every inode table and give each inode an
/// extended area (`i_extra_isize` + in-inode xattrs).
pub fn plan_layout_sized(
    block_size: u32,
    blocks_count: u32,
    inodes_count: u32,
    sparse_super_mode: SparseSuperMode,
    log_groups_per_flex: u8,
    use_64bit: bool,
    inode_size: u16,
) -> crate::Result<Layout> {
    if !block_size.is_power_of_two() || block_size < 1024 {
        return Err(crate::Error::InvalidArgument(format!(
            "ext: block_size must be a power of two ≥ 1024, got {block_size}"
        )));
    }
    if blocks_count < 32 {
        return Err(crate::Error::InvalidArgument(format!(
            "ext: blocks_count {blocks_count} too small"
        )));
    }
    if inodes_count < 11 {
        return Err(crate::Error::InvalidArgument(format!(
            "ext: inodes_count must include the reserved range (≥ 11), got {inodes_count}"
        )));
    }
    if log_groups_per_flex > 5 {
        return Err(crate::Error::InvalidArgument(format!(
            "ext: log_groups_per_flex {log_groups_per_flex} > 5 (max flex unit = 32 groups)"
        )));
    }
    if inode_size < INODE_SIZE_DYNAMIC
        || inode_size as u32 > block_size
        || !inode_size.is_power_of_two()
    {
        return Err(crate::Error::InvalidArgument(format!(
            "ext: inode_size must be a power of two in 128..={block_size}, got {inode_size}"
        )));
    }

    // first_data_block: where the bitmap-tracked region begins.
    // For 1 KiB blocks the boot block 0 is outside the filesystem proper; for
    // larger block sizes block 0 contains both the boot region and the
    // superblock (the SB lives at offset 1024 of block 0).
    let first_data_block: u32 = if block_size == 1024 { 1 } else { 0 };

    // The bitmap covers up to 8 * block_size blocks. genext2fs reports
    // blocks_per_group = min(8 * block_size, blocks_count) — note: NOT
    // subtracting first_data_block. The bit past the actual end of the disk
    // is marked used as a sentinel.
    let max_per_group = 8 * block_size;
    let blocks_per_group = max_per_group.min(blocks_count);

    // blocks_per_group MUST be a multiple of 8: the block bitmap is checked
    // byte-aligned per group, and e2fsck rejects a non-byte-aligned group
    // size ("Padding at end of block bitmap is not set"). The multi-group
    // case uses 8*block_size which is always a multiple of 8; the small
    // single-group case uses blocks_count directly, so blocks_count must be
    // a multiple of 8 there.
    if !blocks_per_group.is_multiple_of(8) {
        return Err(crate::Error::InvalidArgument(format!(
            "ext: blocks_count {blocks_count} must be a multiple of 8 for a \
             single-group filesystem (blocks_per_group must be byte-aligned)"
        )));
    }

    // Group 0 covers [first_data_block, first_data_block + blocks_per_group)
    // intersected with [0, blocks_count). Subsequent groups follow.
    let group_input_blocks = blocks_count - first_data_block;
    let num_groups = group_input_blocks.div_ceil(blocks_per_group);

    // Round inodes_count up so each group has a whole multiple of 8 inodes
    // (the bitmap needs full bytes).
    let mut inodes_per_group = inodes_count.div_ceil(num_groups);
    // Bitmap fits 8 * block_size inodes max per group.
    let max_inodes_per_group = 8 * block_size;
    if inodes_per_group > max_inodes_per_group {
        return Err(crate::Error::InvalidArgument(format!(
            "ext: too many inodes per group ({inodes_per_group}, max {max_inodes_per_group})"
        )));
    }
    // Round up to multiple of 8 (genext2fs uses this).
    inodes_per_group = inodes_per_group.div_ceil(8) * 8;
    // Recompute total inodes_count from per_group * num_groups so the
    // bitmaps are exactly full.
    let inodes_count = inodes_per_group * num_groups;

    let inode_table_bytes = inodes_per_group as u64 * inode_size as u64;
    let inode_table_blocks = inode_table_bytes.div_ceil(block_size as u64) as u32;

    // GDT size: 32 bytes per descriptor in the classic layout, 64 with
    // `INCOMPAT_64BIT`. The wider descriptor pulls in the upper-half
    // bitmap/itable pointers and the bg_checksum_hi field.
    let desc_size = if use_64bit {
        GROUP_DESC_SIZE_64
    } else {
        GROUP_DESC_SIZE
    };
    let gdt_bytes = num_groups as u64 * desc_size as u64;
    let gdt_blocks = gdt_bytes.div_ceil(block_size as u64) as u32;

    // Cap the flex unit so the first group of each unit can hold the
    // packed bitmaps + inode tables of all `flex_size` members. With
    // small blocks and many inodes the per-group inode table is large, so
    // a nominal `log_groups_per_flex` of 4 (16 groups) would overflow the
    // first group; shrink it to the largest power of two that fits.
    let mut log_groups_per_flex = log_groups_per_flex;
    if log_groups_per_flex != 0 {
        // Worst case the unit's first group also carries a SB + GDT backup.
        let reserve = 1 + gdt_blocks;
        let per_member = 2 + inode_table_blocks; // block bitmap + inode bitmap + inode table
        let budget = blocks_per_group.saturating_sub(reserve);
        let max_members = (budget / per_member.max(1)).max(1);
        while (1u32 << log_groups_per_flex) > max_members && log_groups_per_flex > 0 {
            log_groups_per_flex -= 1;
        }
    }

    let flex_size: u32 = if log_groups_per_flex == 0 {
        1
    } else {
        1u32 << log_groups_per_flex
    };

    let mut groups: Vec<GroupLayout> = Vec::with_capacity(num_groups as usize);
    for g in 0..num_groups {
        let start = first_data_block + g * blocks_per_group;
        let nominal_end = start + blocks_per_group - 1;
        let end = nominal_end.min(blocks_count - 1);

        // Whether this group carries a SB+GDT backup. The classic ext2
        // case is "every group"; `sparse_super` keeps only groups 0, 1, and
        // powers of 3/5/7; `sparse_super2` keeps only the two listed groups.
        let has_sb = sparse_super_mode.group_has_backup(g);
        let sb_gdt_blocks: u32 = if has_sb { 1 + gdt_blocks } else { 0 };
        let local_meta_start = start + sb_gdt_blocks;

        let (block_bitmap, inode_bitmap, inode_table, data_start, meta_blocks);

        if log_groups_per_flex == 0 {
            // Classic per-group layout: SB?+GDT? -> bbm -> ibm -> itable -> data.
            block_bitmap = local_meta_start;
            inode_bitmap = local_meta_start + 1;
            inode_table = local_meta_start + 2;
            data_start = inode_table + inode_table_blocks;
            meta_blocks = data_start - start;
        } else {
            // flex_bg: per-group bitmap + inode-table live in flex_first.
            let flex_first = (g / flex_size) * flex_size;
            let pos_in_flex = g - flex_first;
            // Resolve the packed-region base for this flex unit. When g is
            // itself flex_first the first-of-flex layout isn't in `groups`
            // yet, so derive it from local state; otherwise look it up.
            let (first_start, first_has_sb) = if pos_in_flex == 0 {
                (start, has_sb)
            } else {
                let prev = &groups[flex_first as usize];
                (prev.start_block, prev.has_superblock)
            };
            let packed_base = first_start + if first_has_sb { 1 + gdt_blocks } else { 0 };
            // Layout inside `flex_first`:
            //   [SB?+GDT?] bbm[0..flex_size] ibm[0..flex_size] itable[0..flex_size] data
            let bbm_base = packed_base;
            let ibm_base = bbm_base + flex_size;
            let table_base = ibm_base + flex_size;
            block_bitmap = bbm_base + pos_in_flex;
            inode_bitmap = ibm_base + pos_in_flex;
            inode_table = table_base + pos_in_flex * inode_table_blocks;

            if pos_in_flex == 0 {
                // First-of-flex group owns the packed area.
                let packed_end = table_base + flex_size * inode_table_blocks;
                data_start = packed_end;
                meta_blocks = data_start - start;
            } else {
                // Non-first member: only its own SB+GDT backup (if any)
                // sits at the start; everything else is data.
                data_start = local_meta_start;
                meta_blocks = sb_gdt_blocks;
            }
        }

        groups.push(GroupLayout {
            start_block: start,
            end_block: end,
            has_superblock: has_sb,
            block_bitmap,
            inode_bitmap,
            inode_table,
            data_start,
            meta_blocks,
        });
    }

    // Sanity check: with flex_bg the packed metadata of each flex unit
    // must fit within the first group's address range. Otherwise e2fsck
    // would reject the image (and the writer would overflow the bitmap).
    if log_groups_per_flex != 0 {
        for first in (0..num_groups).step_by(flex_size as usize) {
            let g0 = &groups[first as usize];
            if g0.data_start > g0.end_block + 1 {
                return Err(crate::Error::InvalidArgument(format!(
                    "ext: flex_bg metadata for unit starting at group {} \
                     ({} blocks) exceeds its capacity ({} blocks); try a \
                     smaller log_groups_per_flex.",
                    first,
                    g0.data_start - g0.start_block,
                    g0.end_block + 1 - g0.start_block,
                )));
            }
        }
    }

    Ok(Layout {
        block_size,
        blocks_count,
        inodes_count,
        first_data_block,
        blocks_per_group,
        inodes_per_group,
        inode_size,
        desc_size,
        inode_table_blocks,
        gdt_blocks,
        log_groups_per_flex,
        reserved_gdt_blocks: 0,
        first_meta_bg: None,
        groups,
    })
}

/// Build a [`Layout`] from a parsed [`super::superblock::Superblock`]. Used
/// by [`super::Ext::open`] to reconstruct the geometry of an existing image
/// without re-running the planner's defaulting heuristics.
///
/// Nothing here knows how large the device is, so the group count is
/// bounded only by what the superblock says of itself. A caller holding
/// the device should use [`from_superblock_on`].
pub fn from_superblock(sb: &super::superblock::Superblock) -> crate::Result<Layout> {
    layout_from_superblock(sb, None)
}

/// [`from_superblock`] for a volume on a device of `device_size` bytes:
/// the group descriptor table the superblock implies must fit on the
/// device, and so must two bitmap blocks per group. Both are checked before
/// anything is allocated per group, so a superblock claiming billions
/// of groups on a small image is refused rather than sized for.
///
/// The device may still be shorter than `blocks_count` blocks (a
/// truncated image, or a volume whose device is about to be grown).
pub fn from_superblock_on(
    sb: &super::superblock::Superblock,
    device_size: u64,
) -> crate::Result<Layout> {
    layout_from_superblock(sb, Some(device_size))
}

fn layout_from_superblock(
    sb: &super::superblock::Superblock,
    device_size: Option<u64>,
) -> crate::Result<Layout> {
    // `block_size()` shifts `1024 << log_block_size`; a hostile value would
    // overflow the shift (panic in debug, wrap in release). The on-disk max
    // is 6 (64 KiB). Reject anything that can't yield a sane block size.
    if sb.log_block_size > 6 {
        return Err(crate::Error::InvalidImage(format!(
            "ext: bad log_block_size {}",
            sb.log_block_size
        )));
    }
    let block_size = sb.block_size();
    if !block_size.is_power_of_two() || block_size < 1024 {
        return Err(crate::Error::InvalidImage(format!(
            "ext: bad block_size {block_size}"
        )));
    }

    // Validate untrusted geometry fields BEFORE any division/allocation that
    // is sized from them. A malicious image can set these to 0 (divide-by-
    // zero) or to values that underflow/overflow the group arithmetic below.
    if sb.blocks_per_group == 0 {
        return Err(crate::Error::InvalidImage(
            "ext: blocks_per_group is zero".into(),
        ));
    }
    if sb.is_bigalloc() {
        // The block bitmap has a bit per cluster, so it is the clusters
        // per group (`s_clusters_per_group`, where `s_frags_per_group`
        // used to be) that one bitmap block bounds; a group's blocks are
        // that many whole clusters. A cluster is a power-of-two number of
        // blocks, at most 1 GiB (`EXT4_MAX_CLUSTER_LOG_SIZE`).
        let clusters_per_group = sb.frags_per_group;
        if sb.log_frag_size < sb.log_block_size || sb.log_frag_size > 20 {
            return Err(crate::Error::InvalidImage(format!(
                "ext: bad log_cluster_size {} (log_block_size {})",
                sb.log_frag_size, sb.log_block_size
            )));
        }
        if clusters_per_group == 0 || clusters_per_group > 8 * block_size {
            return Err(crate::Error::InvalidImage(format!(
                "ext: clusters_per_group {clusters_per_group} is zero or exceeds bitmap \
                 capacity {}",
                8 * block_size
            )));
        }
        if sb.blocks_per_group as u64 != (clusters_per_group as u64) << sb.cluster_bits() {
            return Err(crate::Error::InvalidImage(format!(
                "ext: blocks_per_group {} is not clusters_per_group {clusters_per_group} \
                 times the {} blocks of a cluster",
                sb.blocks_per_group,
                1u64 << sb.cluster_bits()
            )));
        }
    } else if sb.blocks_per_group > 8 * block_size {
        return Err(crate::Error::InvalidImage(format!(
            "ext: blocks_per_group {} exceeds bitmap capacity {}",
            sb.blocks_per_group,
            8 * block_size
        )));
    }
    if sb.inodes_per_group == 0 {
        return Err(crate::Error::InvalidImage(
            "ext: inodes_per_group is zero".into(),
        ));
    }
    // The inode bitmap is one block per group; `inodes_per_group` bits must
    // fit in it, otherwise bitmap indexing reads out of bounds.
    if sb.inodes_per_group as u64 > 8 * block_size as u64 {
        return Err(crate::Error::InvalidImage(format!(
            "ext: inodes_per_group {} exceeds bitmap capacity {}",
            sb.inodes_per_group,
            8 * block_size
        )));
    }
    // `s_desc_size` must be 0 (classic 32-byte), 32, or 64 (64-byte form,
    // only valid with INCOMPAT_64BIT). Anything else mis-aligns descriptor
    // slicing in the GDT and reads out of bounds.
    let is_64bit = sb.feature_incompat & super::constants::feature::INCOMPAT_64BIT != 0;
    match sb.desc_size {
        0 | 32 => {}
        64 if is_64bit => {}
        other => {
            return Err(crate::Error::InvalidImage(format!(
                "ext: bad s_desc_size {other}"
            )));
        }
    }
    // Block numbers are 32-bit throughout this implementation. A 64bit
    // volume of 2^32 blocks or more keeps the rest of its count in
    // `s_blocks_count_hi`; going by the low half alone would read it as a
    // much smaller volume with the same first groups.
    if sb.blocks_count_hi() != 0 {
        return Err(crate::Error::Unsupported(format!(
            "ext: volume has {} blocks; volumes of 2^32 blocks or more are not supported",
            ((sb.blocks_count_hi() as u64) << 32) | sb.blocks_count as u64
        )));
    }
    // `first_data_block` must lie strictly within the volume; otherwise the
    // subtraction below underflows and yields a huge group count → OOM.
    let group_input_blocks = sb
        .blocks_count
        .checked_sub(sb.first_data_block)
        .filter(|_| sb.first_data_block < sb.blocks_count)
        .ok_or_else(|| {
            crate::Error::InvalidImage(format!(
                "ext: first_data_block {} >= blocks_count {}",
                sb.first_data_block, sb.blocks_count
            ))
        })?;
    let num_groups = group_input_blocks.div_ceil(sb.blocks_per_group);

    // `num_groups` feeds `Vec::with_capacity(num_groups)` plus a push loop;
    // it is derived from attacker-controlled fields and can claim billions of
    // groups from a tiny image → OOM/abort before any real read. Each group
    // must occupy at least its SB-relative slice of the volume, so a sane
    // image always satisfies `num_groups <= blocks_count`. Reject anything
    // that can't plausibly fit before allocating.
    if num_groups == 0 || num_groups as u64 > sb.blocks_count as u64 {
        return Err(crate::Error::InvalidImage(format!(
            "ext: implausible group count {} for blocks_count {}",
            num_groups, sb.blocks_count
        )));
    }

    // `inodes_count` must not claim more inodes than the group geometry can
    // hold; otherwise `read_inode` derives a group index past `groups.len()`.
    let max_inodes = sb.inodes_per_group as u64 * num_groups as u64;
    if sb.inodes_count as u64 > max_inodes {
        return Err(crate::Error::InvalidImage(format!(
            "ext: inodes_count {} exceeds inodes_per_group*num_groups {}",
            sb.inodes_count, max_inodes
        )));
    }
    // `s_first_ino` seeds the inode allocator and the reserved-inode
    // bitmap prefix; the kernel requires `11 <= first_ino <= inodes_count`
    // (`ext4_fill_super`). A zero value used to underflow `first_ino - 1`.
    if sb.first_ino < super::constants::FIRST_INO_DYNAMIC || sb.first_ino > sb.inodes_count {
        return Err(crate::Error::InvalidImage(format!(
            "ext: bad s_first_ino {} (inodes_count {})",
            sb.first_ino, sb.inodes_count
        )));
    }
    // `s_inode_size` sizes every inode-table read; the kernel accepts only
    // a power of two in `128..=block_size`.
    let inode_size = sb.inode_size;
    if inode_size < super::constants::INODE_SIZE_GOOD_OLD
        || inode_size as u32 > block_size
        || !inode_size.is_power_of_two()
    {
        return Err(crate::Error::InvalidImage(format!(
            "ext: bad s_inode_size {inode_size} (block size {block_size})"
        )));
    }

    let inode_table_blocks =
        (sb.inodes_per_group as u64 * sb.inode_size as u64).div_ceil(block_size as u64) as u32;
    let desc_size = sb.group_desc_size();
    let gdt_blocks = (num_groups as u64 * desc_size as u64).div_ceil(block_size as u64) as u32;

    // `num_groups <= blocks_count` above still lets `blocks_per_group` 1
    // claim 2^32 groups, and the per-group vector below would then ask
    // for 128 GiB. Every group has two bitmap blocks and an inode table
    // of its own somewhere on the volume, and the descriptor table is
    // there too, so a real volume has room for all of them.
    let meta_blocks = num_groups as u64 * (2 + inode_table_blocks as u64) + gdt_blocks as u64;
    if meta_blocks > sb.blocks_count as u64 {
        return Err(crate::Error::InvalidImage(format!(
            "ext: {num_groups} groups need {meta_blocks} blocks of bitmaps, inode tables \
             and descriptors, more than blocks_count {}",
            sb.blocks_count
        )));
    }
    // That bounds the groups by the volume the superblock claims, which
    // costs an image nothing. The device is what was actually supplied:
    // the descriptor table is read from it whole, and so are two bitmap
    // blocks for each group.
    if let Some(device_size) = device_size {
        let gdt_bytes = num_groups as u64 * desc_size as u64;
        if gdt_bytes > device_size || 2 * num_groups as u64 > device_size / block_size as u64 {
            return Err(crate::Error::InvalidImage(format!(
                "ext: {num_groups} groups ({gdt_bytes} bytes of descriptors) cannot fit \
                 on a device of {device_size} bytes"
            )));
        }
    }
    // Reserved GDT blocks (`resize_inode`) sit right after the live GDT in
    // every group that carries a superblock backup; they are metadata,
    // not data. Saturate: the field is untrusted and only bounds
    // `data_start`, which the allocator clamps to the group anyway.
    let reserved_gdt_blocks = sb.reserved_gdt_blocks as u32;
    let first_meta_bg = sb.first_meta_bg();
    let descs_per_block = block_size / desc_size as u32;

    // `sparse_super2` (compat 0x200) takes precedence over `sparse_super`:
    // it pins backups to the two listed groups regardless. Otherwise fall
    // back to the classic sparse-super rule, or "every group" if neither.
    let sparse_super2_on = sb.feature_compat & super::constants::feature::COMPAT_SPARSE_SUPER2 != 0;
    let sparse_super_on =
        sb.feature_ro_compat & super::constants::feature::RO_COMPAT_SPARSE_SUPER != 0;
    let sparse_super_mode = if sparse_super2_on {
        SparseSuperMode::Two(sb.backup_bgs)
    } else if sparse_super_on {
        SparseSuperMode::Classic
    } else {
        SparseSuperMode::All
    };
    let flex_bg_on = sb.feature_incompat & super::constants::feature::INCOMPAT_FLEX_BG != 0;
    let log_groups_per_flex = if flex_bg_on {
        sb.log_groups_per_flex
    } else {
        0
    };
    let flex_size = 1u32
        .checked_shl(log_groups_per_flex.into())
        .ok_or_else(|| {
            crate::Error::InvalidImage(format!(
                "ext: bad log_groups_per_flex {log_groups_per_flex}"
            ))
        })?;

    // Without a device the count is bounded by `blocks_count` alone,
    // which an image sets freely: fail the reservation instead of
    // aborting on it.
    let mut groups: Vec<GroupLayout> = Vec::new();
    groups.try_reserve_exact(num_groups as usize).map_err(|_| {
        crate::Error::InvalidImage(format!(
            "ext: cannot hold the layout of {num_groups} groups in memory"
        ))
    })?;
    for g in 0..num_groups {
        // Group bounds in u64: `first_data_block + g * blocks_per_group`
        // and `+ blocks_per_group - 1` overflow u32 when `blocks_count`
        // sits near `u32::MAX`. `g < num_groups` guarantees the start is
        // inside the volume; only the nominal end needs clamping.
        let start64 = sb.first_data_block as u64 + g as u64 * sb.blocks_per_group as u64;
        let end64 = (start64 + sb.blocks_per_group as u64 - 1).min(sb.blocks_count as u64 - 1);
        let start = start64 as u32;
        let end = end64 as u32;
        // Whether this group is expected to carry a SB+GDT backup. The
        // on-disk descriptor pointers (read by `Ext::open` and patched into
        // `layout.groups`) remain the source of truth for actual block
        // locations; `has_superblock` only controls where we *write* SB+GDT
        // backups on flush.
        let has_sb = sparse_super_mode.group_has_backup(g);
        let base = |g: u32, has_sb: bool| {
            base_meta_blocks(
                g,
                has_sb,
                gdt_blocks,
                reserved_gdt_blocks,
                first_meta_bg,
                descs_per_block,
            )
        };
        let sb_gdt_blocks: u32 = base(g, has_sb);
        let local_meta_start = start.saturating_add(sb_gdt_blocks);

        let (block_bitmap, inode_bitmap, inode_table, data_start, meta_blocks);
        if log_groups_per_flex == 0 {
            block_bitmap = local_meta_start;
            inode_bitmap = local_meta_start.saturating_add(1);
            inode_table = local_meta_start.saturating_add(2);
            data_start = inode_table.saturating_add(inode_table_blocks);
            meta_blocks = data_start - start;
        } else {
            let flex_first = (g / flex_size) * flex_size;
            let pos_in_flex = g - flex_first;
            let (first_start, first_has_sb) = if pos_in_flex == 0 {
                (start, has_sb)
            } else {
                let prev = &groups[flex_first as usize];
                (prev.start_block, prev.has_superblock)
            };
            let packed_base = first_start.saturating_add(base(flex_first, first_has_sb));
            let bbm_base = packed_base;
            let ibm_base = bbm_base.saturating_add(flex_size);
            let table_base = ibm_base.saturating_add(flex_size);
            block_bitmap = bbm_base.saturating_add(pos_in_flex);
            inode_bitmap = ibm_base.saturating_add(pos_in_flex);
            inode_table = table_base.saturating_add(pos_in_flex.saturating_mul(inode_table_blocks));
            if pos_in_flex == 0 {
                let packed_end =
                    table_base.saturating_add(flex_size.saturating_mul(inode_table_blocks));
                data_start = packed_end;
                meta_blocks = data_start - start;
            } else {
                data_start = local_meta_start;
                meta_blocks = sb_gdt_blocks;
            }
        }

        groups.push(GroupLayout {
            start_block: start,
            end_block: end,
            has_superblock: has_sb,
            block_bitmap,
            inode_bitmap,
            inode_table,
            data_start,
            meta_blocks,
        });
    }

    Ok(Layout {
        block_size,
        blocks_count: sb.blocks_count,
        inodes_count: sb.inodes_count,
        first_data_block: sb.first_data_block,
        blocks_per_group: sb.blocks_per_group,
        inodes_per_group: sb.inodes_per_group,
        inode_size: sb.inode_size,
        desc_size,
        inode_table_blocks,
        gdt_blocks,
        log_groups_per_flex,
        reserved_gdt_blocks,
        first_meta_bg,
        groups,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Matches the genext2fs reference: -B 1024 -b 1024 with auto inode count.
    #[test]
    fn single_group_1kib() {
        let layout = plan(1024, 1024, 16).unwrap();
        assert_eq!(layout.first_data_block, 1);
        // genext2fs sets blocks_per_group = blocks_count for a short
        // single-group FS (NOT blocks_count - first_data_block).
        assert_eq!(layout.blocks_per_group, 1024);
        assert_eq!(layout.num_groups(), 1);
        assert_eq!(layout.inodes_per_group, 16);
        assert_eq!(layout.inode_size, 128);
        assert_eq!(layout.inode_table_blocks, 2);
        assert_eq!(layout.gdt_blocks, 1);

        let g0 = &layout.groups[0];
        assert_eq!(g0.start_block, 1);
        assert_eq!(g0.end_block, 1023);
        assert!(g0.has_superblock);
        assert_eq!(g0.block_bitmap, 3); // SB(1) + GDT(2) → bitmap at 3
        assert_eq!(g0.inode_bitmap, 4);
        assert_eq!(g0.inode_table, 5);
        assert_eq!(g0.data_start, 7); // inode table = 2 blocks, ends at 6
        assert_eq!(g0.meta_blocks, 6);
    }

    #[test]
    fn multiple_groups_1kib() {
        // 32 MiB FS with 1 KiB blocks → 4 groups of 8192 blocks each.
        let layout = plan(1024, 32 * 1024, 256).unwrap();
        assert_eq!(layout.num_groups(), 4);
        assert_eq!(layout.blocks_per_group, 8192);

        let g0 = &layout.groups[0];
        let g1 = &layout.groups[1];
        assert_eq!(g0.start_block, 1);
        assert_eq!(g0.end_block, 8192);
        assert_eq!(g1.start_block, 8193);
        assert_eq!(g1.end_block, 16384);
    }

    #[test]
    fn block_size_4096() {
        // 4 KiB blocks: first_data_block = 0; SB lives at offset 1024 of
        // block 0; GDT starts at block 1.
        let layout = plan(4096, 1024, 64).unwrap();
        assert_eq!(layout.first_data_block, 0);
        // 1024 blocks < max (32768), so blocks_per_group = blocks_count.
        assert_eq!(layout.blocks_per_group, 1024);
        assert_eq!(layout.num_groups(), 1);
    }

    #[test]
    fn rejects_invalid_block_size() {
        assert!(plan(512, 1024, 16).is_err());
        assert!(plan(3000, 1024, 16).is_err()); // not a power of two
    }

    #[test]
    fn rejects_too_few_blocks() {
        assert!(plan(1024, 8, 16).is_err());
    }

    #[test]
    fn inodes_round_up_to_multiple_of_8() {
        let layout = plan(1024, 1024, 11).unwrap();
        assert_eq!(layout.inodes_per_group % 8, 0);
        assert!(layout.inodes_per_group >= 11);
    }

    #[test]
    fn flex_bg_packs_metadata_into_first_group() {
        // bs=4096, 4 groups of 32768 blocks; log_groups_per_flex = 2 →
        // one flex unit covers all 4 groups.
        let blocks_per_group = 32768u32;
        let total_blocks = 4 * blocks_per_group; // first_data_block = 0 for bs=4096
        let layout = plan_full(4096, total_blocks, 1024, false, 2).unwrap();
        assert_eq!(layout.num_groups(), 4);
        assert_eq!(layout.log_groups_per_flex, 2);
        assert_eq!(layout.flex_size(), 4);

        let g0 = &layout.groups[0];
        let g1 = &layout.groups[1];
        let g2 = &layout.groups[2];
        let g3 = &layout.groups[3];

        // Group 0 owns the packed bitmaps + inode tables for all 4 groups.
        let gdt = layout.gdt_blocks;
        let packed_base = 1 + gdt; // SB + GDT for bs=4096
        assert_eq!(g0.block_bitmap, packed_base);
        assert_eq!(g1.block_bitmap, packed_base + 1);
        assert_eq!(g2.block_bitmap, packed_base + 2);
        assert_eq!(g3.block_bitmap, packed_base + 3);
        assert_eq!(g0.inode_bitmap, packed_base + 4);
        assert_eq!(g1.inode_bitmap, packed_base + 5);
        assert_eq!(g2.inode_bitmap, packed_base + 6);
        assert_eq!(g3.inode_bitmap, packed_base + 7);
        let table_base = packed_base + 8;
        assert_eq!(g0.inode_table, table_base);
        assert_eq!(g1.inode_table, table_base + layout.inode_table_blocks);
        assert_eq!(g2.inode_table, table_base + 2 * layout.inode_table_blocks);
        assert_eq!(g3.inode_table, table_base + 3 * layout.inode_table_blocks);

        // sparse_super off ⇒ every group has SB+GDT in its own range; the
        // non-first flex member then has data_start = start + 1 + gdt.
        assert_eq!(g1.meta_blocks, 1 + gdt);
        assert_eq!(g1.data_start, g1.start_block + 1 + gdt);
        assert_eq!(g2.meta_blocks, 1 + gdt);
        assert_eq!(g3.meta_blocks, 1 + gdt);
    }

    #[test]
    fn flex_bg_with_sparse_super_skips_backups() {
        // With sparse_super, group 2 of flex unit 0 has no SB+GDT — only
        // its bitmap+table live elsewhere (in group 0); its data_start
        // equals its start_block. Group 3 IS a power of 3, so it carries
        // a backup.
        let blocks_per_group = 32768u32;
        let total_blocks = 4 * blocks_per_group;
        let layout = plan_full(4096, total_blocks, 1024, true, 2).unwrap();
        let g2 = &layout.groups[2];
        let g3 = &layout.groups[3];
        assert!(!g2.has_superblock);
        assert!(g3.has_superblock);
        assert_eq!(g2.meta_blocks, 0);
        assert_eq!(g2.data_start, g2.start_block);
        assert_eq!(g3.meta_blocks, 1 + layout.gdt_blocks);
    }

    #[test]
    fn flex_bg_rejects_too_large_log() {
        // 2^6 = 64, exceeds the spec cap of 32.
        let err = plan_full(4096, 32 * 1024, 256, false, 6).unwrap_err();
        assert!(matches!(err, crate::Error::InvalidArgument(_)));
    }

    #[test]
    fn flex_bg_off_matches_classic_plan() {
        // log_groups_per_flex = 0 → identical to plan_with(.., false).
        let a = plan_full(1024, 32 * 1024, 256, false, 0).unwrap();
        let b = plan_with(1024, 32 * 1024, 256, false).unwrap();
        assert_eq!(a.num_groups(), b.num_groups());
        for i in 0..a.groups.len() {
            assert_eq!(a.groups[i].block_bitmap, b.groups[i].block_bitmap);
            assert_eq!(a.groups[i].inode_bitmap, b.groups[i].inode_bitmap);
            assert_eq!(a.groups[i].inode_table, b.groups[i].inode_table);
            assert_eq!(a.groups[i].data_start, b.groups[i].data_start);
            assert_eq!(a.groups[i].meta_blocks, b.groups[i].meta_blocks);
        }
    }

    #[test]
    fn use_64bit_widens_desc_size_and_gdt() {
        // INCOMPAT_64BIT moves the on-disk descriptor from 32 → 64 bytes,
        // which doubles the GDT footprint in blocks.
        let a = plan_layout(4096, 4 * 32768, 1024, SparseSuperMode::All, 0, false).unwrap();
        let b = plan_layout(4096, 4 * 32768, 1024, SparseSuperMode::All, 0, true).unwrap();
        assert_eq!(a.desc_size, GROUP_DESC_SIZE);
        assert_eq!(b.desc_size, GROUP_DESC_SIZE_64);
        // Both planners agree on num_groups; GDT byte count doubles.
        assert_eq!(a.num_groups(), b.num_groups());
    }

    #[test]
    fn sparse_super_mode_two_keeps_only_listed_groups() {
        // SparseSuperMode::Two([1, 3]) keeps backups in group 0 (primary),
        // 1, and 3. Group 2 must skip the SB+GDT prefix and start data
        // right at its first block.
        let layout = plan_layout(
            4096,
            4 * 32768,
            1024,
            SparseSuperMode::Two([1, 3]),
            0,
            false,
        )
        .unwrap();
        assert!(layout.groups[0].has_superblock);
        assert!(layout.groups[1].has_superblock);
        assert!(!layout.groups[2].has_superblock);
        assert!(layout.groups[3].has_superblock);
        // Even without SB+GDT, group 2 still owns its own bitmap +
        // inode-table prefix. The invariant we *can* check is that
        // group 2 saves exactly `1 + gdt_blocks` of metadata vs group 1
        // (which carries the backup).
        let sb_gdt = 1 + layout.gdt_blocks;
        assert_eq!(
            layout.groups[1].meta_blocks - layout.groups[2].meta_blocks,
            sb_gdt,
            "group 2 saves exactly 1 + gdt_blocks of metadata vs a group with a backup",
        );
    }

    #[test]
    fn sparse_super_mode_group_zero_is_always_primary() {
        // Even when group 0 isn't in the [a, b] backup list, group 0
        // always carries the primary SB+GDT.
        let mode = SparseSuperMode::Two([5, 9]);
        assert!(mode.group_has_backup(0));
        assert!(!mode.group_has_backup(2));
        assert!(mode.group_has_backup(5));
        assert!(mode.group_has_backup(9));
    }

    // ── Hardening: from_superblock must reject malicious geometry ──

    /// A minimal but internally consistent superblock (single 1 KiB group).
    fn valid_sb() -> super::super::superblock::Superblock {
        let mut sb = super::super::superblock::Superblock::ext2_default();
        sb.inodes_count = 16;
        sb.blocks_count = 1024;
        sb.first_data_block = 1;
        sb.log_block_size = 0; // 1 KiB
        sb.blocks_per_group = 1024;
        sb.frags_per_group = 1024;
        sb.inodes_per_group = 16;
        sb.inode_size = 128;
        sb
    }

    #[test]
    fn from_superblock_accepts_valid() {
        assert!(from_superblock(&valid_sb()).is_ok());
    }

    #[test]
    fn rejects_zero_blocks_per_group() {
        let mut sb = valid_sb();
        sb.blocks_per_group = 0;
        assert!(matches!(
            from_superblock(&sb),
            Err(crate::Error::InvalidImage(_))
        ));
    }

    #[test]
    fn rejects_oversized_bitmap_and_flex_geometry() {
        let mut sb = valid_sb();
        sb.blocks_per_group = 8 * 1024 + 1;
        assert!(from_superblock(&sb).is_err());
        let mut sb = valid_sb();
        sb.feature_incompat |= super::super::constants::feature::INCOMPAT_FLEX_BG;
        sb.log_groups_per_flex = 32;
        assert!(from_superblock(&sb).is_err());
    }

    #[test]
    fn rejects_zero_inodes_per_group() {
        let mut sb = valid_sb();
        sb.inodes_per_group = 0;
        assert!(matches!(
            from_superblock(&sb),
            Err(crate::Error::InvalidImage(_))
        ));
    }

    #[test]
    fn rejects_first_data_block_past_end() {
        let mut sb = valid_sb();
        sb.first_data_block = sb.blocks_count; // underflow → huge num_groups
        assert!(matches!(
            from_superblock(&sb),
            Err(crate::Error::InvalidImage(_))
        ));
    }

    #[test]
    fn rejects_inodes_per_group_exceeding_bitmap() {
        let mut sb = valid_sb();
        // 1 KiB block → bitmap holds 8192 bits.
        sb.inodes_per_group = 8 * 1024 + 1;
        assert!(matches!(
            from_superblock(&sb),
            Err(crate::Error::InvalidImage(_))
        ));
    }

    #[test]
    fn rejects_inodes_count_exceeding_capacity() {
        let mut sb = valid_sb();
        sb.inodes_count = u32::MAX; // far more than inodes_per_group*num_groups
        assert!(matches!(
            from_superblock(&sb),
            Err(crate::Error::InvalidImage(_))
        ));
    }

    #[test]
    fn rejects_bad_desc_size() {
        let mut sb = valid_sb();
        sb.desc_size = 48; // not 0/32/64
        assert!(matches!(
            from_superblock(&sb),
            Err(crate::Error::InvalidImage(_))
        ));
        // 64 without INCOMPAT_64BIT is also rejected.
        sb.desc_size = 64;
        sb.feature_incompat = 0;
        assert!(matches!(
            from_superblock(&sb),
            Err(crate::Error::InvalidImage(_))
        ));
    }

    #[test]
    fn rejects_bad_first_ino() {
        let mut sb = valid_sb();
        sb.first_ino = 0; // used to underflow `first_ino - 1` in open()
        assert!(matches!(
            from_superblock(&sb),
            Err(crate::Error::InvalidImage(_))
        ));
        sb.first_ino = sb.inodes_count + 1;
        assert!(matches!(
            from_superblock(&sb),
            Err(crate::Error::InvalidImage(_))
        ));
        sb.first_ino = 11;
        assert!(from_superblock(&sb).is_ok());
    }

    #[test]
    fn rejects_bad_inode_size() {
        let mut sb = valid_sb();
        for bad in [0u16, 64, 100, 192, 2048] {
            sb.inode_size = bad; // 2048 > 1 KiB block size
            assert!(
                matches!(from_superblock(&sb), Err(crate::Error::InvalidImage(_))),
                "inode_size {bad} must be rejected"
            );
        }
        sb.inode_size = 256;
        assert!(from_superblock(&sb).is_ok());
    }

    #[test]
    fn group_bounds_do_not_overflow_near_u32_max() {
        // 4 KiB blocks, blocks_count = u32::MAX: the last group's nominal
        // end (`start + blocks_per_group - 1`) exceeds u32::MAX.
        let mut sb = valid_sb();
        sb.log_block_size = 2;
        sb.first_data_block = 0;
        sb.blocks_count = u32::MAX;
        sb.blocks_per_group = 32768;
        sb.inodes_per_group = 8;
        sb.inodes_count = 8 * u32::MAX.div_ceil(32768);
        let layout = from_superblock(&sb).expect("must not overflow");
        let last = layout.groups.last().unwrap();
        assert_eq!(last.end_block, u32::MAX - 1);
        assert!(last.start_block <= last.end_block);
    }

    /// `blocks_per_group` 1 with `blocks_count` near 2^32 is four billion
    /// groups: it passed `num_groups <= blocks_count` and the layout then
    /// reserved 128 GiB for them. No group can be smaller than its own
    /// bitmaps and inode table.
    #[test]
    fn rejects_more_groups_than_the_volume_has_room_for() {
        let mut sb = valid_sb();
        sb.blocks_count = u32::MAX;
        sb.blocks_per_group = 1;
        assert!(matches!(
            from_superblock(&sb),
            Err(crate::Error::InvalidImage(_))
        ));
    }

    /// A superblock consistent with itself can still claim far more
    /// groups than the device it sits on could describe.
    #[test]
    fn rejects_more_groups_than_the_device_has_room_for() {
        let mut sb = valid_sb();
        assert!(from_superblock_on(&sb, 1024 * 1024).is_ok());
        // A device shorter than the volume is not, by itself, refused.
        assert!(from_superblock_on(&sb, 512 * 1024).is_ok());
        sb.blocks_count = u32::MAX;
        sb.blocks_per_group = 8;
        sb.inodes_per_group = 8;
        // 2^29 groups: 16 GiB of descriptors on a 256 KiB device.
        assert!(matches!(
            from_superblock_on(&sb, 256 * 1024),
            Err(crate::Error::InvalidImage(_))
        ));
    }

    /// With `bigalloc` a bitmap block bounds the clusters per group, not
    /// the blocks: 0.6 applied the block bound to every volume and so
    /// refused each bigalloc one whose clusters are larger than a block.
    #[test]
    fn bigalloc_bounds_clusters_per_group_not_blocks() {
        let bigalloc = super::super::constants::feature::RO_COMPAT_BIGALLOC;
        // What `mke2fs -O bigalloc -C 65536 -b 4096` writes for 64 MiB.
        let mut sb = valid_sb();
        sb.feature_ro_compat = bigalloc;
        sb.log_block_size = 2;
        sb.log_frag_size = 6; // s_log_cluster_size: 64 KiB
        sb.first_data_block = 0;
        sb.blocks_count = 16384;
        sb.blocks_per_group = 524_288;
        sb.frags_per_group = 32768; // s_clusters_per_group
        sb.inodes_per_group = 4096;
        sb.inodes_count = 4096;
        sb.inode_size = 256;
        let layout = from_superblock(&sb).expect("a bigalloc geometry is accepted");
        assert_eq!(layout.num_groups(), 1);
        assert_eq!(layout.groups[0].end_block, 16383);

        let bad = |patch: fn(&mut super::super::superblock::Superblock)| {
            let mut sb = sb.clone();
            patch(&mut sb);
            matches!(from_superblock(&sb), Err(crate::Error::InvalidImage(_)))
        };
        // More clusters than the bitmap has bits.
        assert!(bad(|sb| {
            sb.frags_per_group = 32769;
            sb.blocks_per_group = 32769 << 4;
        }));
        assert!(bad(|sb| sb.frags_per_group = 0));
        // A group that is not a whole number of clusters.
        assert!(bad(|sb| sb.blocks_per_group = 524_288 - 16));
        assert!(bad(|sb| sb.blocks_per_group = 32768));
        // A cluster smaller than a block, or absurdly large.
        assert!(bad(|sb| sb.log_frag_size = 1));
        assert!(bad(|sb| sb.log_frag_size = 21));
        // Without the feature the block bound is what it was.
        assert!(bad(|sb| sb.feature_ro_compat = 0));
    }

    /// With 1 KiB blocks bigalloc sets `s_first_data_block` to 0, but
    /// the primary superblock stays at byte 1024: block 1, with group
    /// 0's descriptors from block 2 on, not block 1.
    #[test]
    fn bigalloc_with_1k_blocks_keeps_group_0_descriptors_after_block_1() {
        let mut sb = valid_sb();
        sb.feature_ro_compat = super::super::constants::feature::RO_COMPAT_BIGALLOC
            | super::super::constants::feature::RO_COMPAT_SPARSE_SUPER;
        sb.log_frag_size = 4; // 16 KiB clusters
        sb.first_data_block = 0;
        sb.frags_per_group = 8192;
        sb.blocks_per_group = 131_072;
        sb.blocks_count = 2 * 131_072;
        sb.inodes_per_group = 16;
        sb.inodes_count = 32;
        let layout = from_superblock(&sb).unwrap();
        assert_eq!(layout.num_groups(), 2);
        // Primary after the superblock in block 1; the backup right after
        // its superblock copy at the start of group 1.
        assert_eq!(layout.gdt_block_locations(0), vec![2, 131_072 + 1]);
        assert_eq!(layout.base_meta_blocks(0), 3);
        assert_eq!(layout.base_meta_blocks(1), 2);
        // 1 KiB blocks without bigalloc start at block 1 as ever.
        assert_eq!(
            from_superblock(&valid_sb()).unwrap().gdt_block_locations(0),
            vec![1 + 1]
        );
    }

    #[test]
    fn reserved_gdt_blocks_push_data_start() {
        let mut sb = valid_sb();
        let base = from_superblock(&sb).unwrap();
        sb.reserved_gdt_blocks = 7;
        let with = from_superblock(&sb).unwrap();
        assert_eq!(
            with.groups[0].data_start,
            base.groups[0].data_start + 7,
            "reserved GDT blocks are metadata that precede the bitmaps"
        );
        assert_eq!(with.groups[0].block_bitmap, base.groups[0].block_bitmap + 7);
    }

    #[test]
    fn rejects_oversized_log_block_size() {
        let mut sb = valid_sb();
        sb.log_block_size = 31; // would overflow `1024 << 31`
        assert!(matches!(
            from_superblock(&sb),
            Err(crate::Error::InvalidImage(_))
        ));
    }
}
