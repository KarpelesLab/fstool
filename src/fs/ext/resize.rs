//! Offline ext filesystem resizing with optional ext4 extent relocation.
//!
//! [`plan_resize`] checks a clean, unmounted volume and reports whether
//! the exact byte size is reachable. [`apply_resize`] rechecks the plan
//! before changing anything. Keep exclusive access and a backup during
//! application. An interrupted metadata write can require e2fsck.
//!
//! The autogrow layout can add groups and drop empty trailing groups.
//! A classic layout with local group metadata can change the length of
//! its last group. By default shrinking requires free trailing blocks.
//! To move live ext4 extents into retained groups, set
//! [`ResizeOpts::relocate`]. Inode numbers and tables never move.
//! A grow can extend a growable device. Shrink leaves the device size
//! alone, so a caller can truncate a raw file after a successful apply.

mod relocate;

use std::hash::{DefaultHasher, Hash, Hasher};

struct Prepared {
    ext: Ext,
    moves: relocate::Moves,
}

use super::constants::{self, feature};
use super::{Ext, autogrow, group, jbd2, last_set_bit, popcount_bits};
use crate::block::{BlockDevice, SlicedBackend};
use crate::fs::resize::{ResizeDirection, ResizeRefusal, refusal_error};
use crate::fs::verify::VerifyOpts;
use crate::part::resize::{self as part, PartitionResizePlan};
use crate::{Error, Result};

/// Bounds on allocation and verification work for an offline resize.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ResizeOpts {
    /// Verification limits. The bitmap memory budget also bounds the
    /// block and inode bitmaps needed to represent the resized volume.
    pub verify_opts: VerifyOpts,
    /// Permit relocating ext4 file, symlink and directory extents during
    /// shrink. Requires sufficient space below the cut for the data and
    /// any new extent tree nodes. Defaults to false.
    pub relocate: bool,
}

/// Plan for one ext filesystem. Sizes are in bytes.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ExtResizePlan {
    /// Whether to grow, shrink or leave the filesystem unchanged.
    pub direction: ResizeDirection,
    /// Device length when planning.
    pub device_size: u64,
    /// Current filesystem length.
    pub old_size: u64,
    /// Requested length.
    pub new_size: u64,
    /// Required size alignment.
    pub block_size: u32,
    /// Current number of block groups.
    pub old_groups: u32,
    /// Number of groups at the requested size, when feasible.
    pub new_groups: u32,
    /// Lower bound retaining this plan's chosen destinations, existing
    /// allocations below the cut and occupied inode tables.
    pub min_size: u64,
    /// Largest size allowed by the layout and bitmap memory budget.
    pub max_size: u64,
    /// Allocated data and extent tree blocks to evacuate above the new end.
    pub moved_blocks: u64,
    /// Reasons the request cannot be applied.
    pub refusals: Vec<ResizeRefusal>,
    opts: ResizeOpts,
    fingerprint: u64,
}

impl ExtResizePlan {
    /// Whether the filesystem can reach the requested size. The device
    /// must have enough room at apply time or support growth.
    pub fn is_feasible(&self) -> bool {
        self.refusals.is_empty()
    }
}

/// Check the volume and plan a resize without writing or replaying a
/// journal. A refused request returns a plan listing the reasons.
///
/// ```no_run
/// use fstool::block::FileBackend;
/// use fstool::fs::ext::resize::{plan_resize, apply_resize};
/// # fn main() -> fstool::Result<()> {
/// let mut disk = FileBackend::open("work.img")?;
/// let plan = plan_resize(&mut disk, 64 << 20, &Default::default())?;
/// if plan.is_feasible() {
///     apply_resize(&mut disk, &plan)?;
/// }
/// # Ok(()) }
/// ```
pub fn plan_resize(
    dev: &mut dyn BlockDevice,
    new_size: u64,
    opts: &ResizeOpts,
) -> Result<ExtResizePlan> {
    inspect(dev, new_size, opts).map(|(plan, _)| plan)
}

fn inspect(
    dev: &mut dyn BlockDevice,
    new_size: u64,
    opts: &ResizeOpts,
) -> Result<(ExtResizePlan, Option<Prepared>)> {
    // Verify geometry, memory bounds and metadata before the writer
    // allocates its own bitmap cache or trusts any group pointers.
    let mut raw = [0; constants::SUPERBLOCK_SIZE];
    dev.read_at(constants::SUPERBLOCK_OFFSET, &mut raw)?;
    let sb = super::Superblock::decode(&raw)?;
    if sb.log_block_size > 6 || sb.blocks_per_group == 0 {
        return Err(Error::InvalidImage(
            "ext: invalid block group geometry".into(),
        ));
    }
    let bs = u64::from(sb.block_size());
    let old_size = u64::from(sb.blocks_count) * bs;
    let old_groups = sb
        .blocks_count
        .saturating_sub(sb.first_data_block)
        .div_ceil(sb.blocks_per_group);
    let bpg = u64::from(sb.blocks_per_group);
    let first = u64::from(sb.first_data_block);
    let target = new_size / bs;
    let new_groups = target
        .saturating_sub(first)
        .div_ceil(bpg)
        .min(u32::MAX as u64) as u32;
    let direction = match new_size.cmp(&old_size) {
        std::cmp::Ordering::Less => ResizeDirection::Shrink,
        std::cmp::Ordering::Greater => ResizeDirection::Grow,
        std::cmp::Ordering::Equal => ResizeDirection::Unchanged,
    };
    let mut refusals = Vec::new();
    if !new_size.is_multiple_of(bs) {
        refusals.push(ResizeRefusal::NotAligned {
            size: new_size,
            unit: bs,
        });
    }
    if sb.state & constants::FS_VALID == 0 {
        refusals.push(ResizeRefusal::VolumeDirty);
    }
    if sb.state & !constants::FS_VALID != 0 || old_size > dev.total_size() {
        refusals.push(ResizeRefusal::VolumeInconsistent);
    }
    let journaled = sb.feature_compat & feature::COMPAT_HAS_JOURNAL != 0;
    if sb.feature_incompat & feature::INCOMPAT_RECOVER != 0 {
        refusals.push(ResizeRefusal::JournalNotEmpty);
    } else if journaled && sb.journal_inum == 0 {
        refusals.push(ResizeRefusal::JournalUnsupported {
            reason: "settle the external journal first".into(),
        });
    }
    let mut tail =
        (opts.relocate && direction == ResizeDirection::Shrink).then(|| super::verify::Tail {
            cut: target,
            inodes: Vec::new(),
        });
    if refusals.is_empty() {
        let report = super::verify::verify_inner(dev, &opts.verify_opts, tail.as_mut())?;
        if report.error_count > 0 {
            refusals.push(ResizeRefusal::VerificationFailed {
                errors: report.error_count,
                first: report.errors().take(3).map(|d| d.message.clone()).collect(),
            });
        }
        if !report.is_complete() {
            refusals.push(ResizeRefusal::VerificationIncomplete);
        }
    }
    let mut plan = ExtResizePlan {
        direction,
        device_size: dev.total_size(),
        old_size,
        new_size,
        block_size: sb.block_size(),
        old_groups,
        new_groups,
        min_size: old_size,
        max_size: old_size,
        moved_blocks: 0,
        refusals,
        opts: opts.clone(),
        fingerprint: 0,
    };
    if !plan.is_feasible() {
        return Ok((plan, None));
    }
    let mut ext = Ext::open(dev)?;
    let layout = &ext.layout;
    let refusals = &mut plan.refusals;
    if let Err(e) = ext.check_writable() {
        refusals.push(ResizeRefusal::Unsupported {
            reason: e.to_string(),
        });
    }
    if journaled {
        let inode = ext.read_inode(dev, sb.journal_inum)?;
        let data = jbd2::JournalTarget::Inode(inode).read_block(&ext, dev, 0)?;
        if jbd2::JournalSuperblock::decode(&data)?.start != 0 {
            refusals.push(ResizeRefusal::JournalNotEmpty);
        }
    }

    // A fixed table can change only its last group's length. Under
    // meta_bg, descriptor blocks move with the groups they describe.
    let limit = ext.layout_growth_limit();
    // A newly grown volume must still be verifiable with this budget.
    let max_groups =
        opts.verify_opts.max_bitmap_bytes.saturating_sub(first) / (2 * bs + 512 + bpg.div_ceil(8));
    let max_blocks = limit
        .map_or(first + bpg * u64::from(old_groups), |n| n / bs)
        .min(first.saturating_add(max_groups.saturating_mul(bpg)))
        .min(u32::MAX as u64)
        .max(u64::from(layout.blocks_count));
    if target > max_blocks {
        refusals.push(ResizeRefusal::AboveMaximum {
            max_size: max_blocks * bs,
        });
    }
    let mut min_blocks = first + 1;
    let mut lost = 0;
    let mut first_lost = None;
    let mut hash = DefaultHasher::new();
    new_size.hash(&mut hash);
    raw.hash(&mut hash);
    super::read_gdt(dev, layout)?.hash(&mut hash);
    for (i, (g, state)) in layout.groups.iter().zip(&ext.groups).enumerate() {
        let base = layout.base_meta_blocks(i as u32);
        let meta = base + 2 + layout.inode_table_blocks;
        let len = g.end_block + 1 - g.start_block;
        let start = u64::from(g.start_block);
        // Only ignore metadata in discarded groups if all their tables
        // occupy the known local prefix. Never treat flex_bg packing or
        // a relocated bitmap as free space.
        if g.block_bitmap != g.start_block + base
            || g.inode_bitmap != g.block_bitmap + 1
            || g.inode_table != g.block_bitmap + 2
            || meta > len
            || popcount_bits(&state.block_bitmap, 0, meta) != meta
        {
            refusals.push(ResizeRefusal::Unsupported {
                reason: format!("group {i} lacks the expected local metadata prefix"),
            });
            break;
        }
        state.block_bitmap.hash(&mut hash);
        state.inode_bitmap.hash(&mut hash);
        let occupied = last_set_bit(&state.inode_bitmap, layout.inodes_per_group).is_some();
        if i == 0 || occupied || limit.is_none() {
            min_blocks = min_blocks.max(start + u64::from(meta) + 1);
        }
        if let Some(last) = last_set_bit(&state.block_bitmap, len)
            && last >= meta
        {
            let cut = target.saturating_sub(start).max(u64::from(meta));
            let retained = if tail.is_some() && cut <= u64::from(last) {
                last_set_bit(&state.block_bitmap, cut as u32).filter(|&n| n >= meta)
            } else {
                Some(last)
            };
            if let Some(high) = retained {
                min_blocks = min_blocks.max(start + u64::from(high) + 1);
            }
            if cut <= u64::from(last) {
                let cut = cut as u32;
                lost += u64::from(popcount_bits(&state.block_bitmap, cut, len));
                if first_lost.is_none() {
                    first_lost = (cut..=last)
                        .find(|&bit| group::test_bit(&state.block_bitmap, bit))
                        .map(|bit| start + u64::from(bit));
                }
            }
        }
    }
    if let Some(first_block) = first_lost
        && tail.is_none()
    {
        refusals.push(ResizeRefusal::AllocatedBeyondEnd {
            first_block,
            blocks: lost,
        });
    }
    if target < min_blocks {
        refusals.push(ResizeRefusal::BelowMinimum {
            min_size: min_blocks * bs,
        });
    }
    if target <= max_blocks && new_groups > 0 {
        let last = new_groups - 1;
        let start = first + u64::from(last) * bpg;
        let need = if new_groups > old_groups {
            layout.appended_group_meta_blocks(last, ext.group_gets_backup(last))
                + autogrow::MIN_GROUP_DATA_BLOCKS
        } else {
            layout.base_meta_blocks(last) + 2 + layout.inode_table_blocks + 1
        };
        if target < start + u64::from(need) && target >= min_blocks {
            refusals.push(ResizeRefusal::Unsupported {
                reason: format!("last group needs at least {need} blocks; end at block {start} or reach block {}", start + u64::from(need)),
            });
        }
    }
    let mut moves = relocate::Moves::default();
    if let Some(tail) = tail
        && lost > 0
        && refusals.is_empty()
    {
        let budget = opts
            .verify_opts
            .max_bitmap_bytes
            .saturating_sub(u64::from(old_groups) * (2 * bs + 512));
        match relocate::Moves::prepare(dev, &mut ext, tail, lost, budget, &mut hash) {
            Ok(actions) => {
                min_blocks = min_blocks.max(actions.end);
                plan.moved_blocks = lost;
                moves = actions;
            }
            Err(Error::Unsupported(reason)) => refusals.push(ResizeRefusal::Unsupported { reason }),
            Err(err) => return Err(err),
        }
    }
    plan.min_size = min_blocks * bs;
    plan.max_size = max_blocks * bs;
    plan.fingerprint = hash.finish();
    Ok((plan, Some(Prepared { ext, moves })))
}

/// Recheck the metadata and apply a plan. Grows the device if necessary
/// and supported. The caller retains any space past the filesystem end.
pub fn apply_resize(dev: &mut dyn BlockDevice, plan: &ExtResizePlan) -> Result<()> {
    let ext = checked_volume(dev, plan)?;
    resize_checked(dev, ext, plan.new_size)
}

fn checked_volume(dev: &mut dyn BlockDevice, plan: &ExtResizePlan) -> Result<Prepared> {
    if !plan.is_feasible() {
        return Err(refusal_error("ext", &plan.refusals));
    }
    let (now, ext) = inspect(dev, plan.new_size, &plan.opts)?;
    if !now.is_feasible()
        || now.fingerprint != plan.fingerprint
        || now.moved_blocks != plan.moved_blocks
        || (dev.total_size() != plan.device_size
            && !(plan.new_size > plan.device_size && dev.total_size() >= plan.new_size))
    {
        return Err(Error::InvalidArgument("ext: stale resize plan".into()));
    }
    ext.ok_or_else(|| Error::InvalidArgument("ext: volume verification failed".into()))
}

fn resize_checked(dev: &mut dyn BlockDevice, prepared: Prepared, new_size: u64) -> Result<()> {
    let Prepared { mut ext, moves } = prepared;
    let blocks = (new_size / u64::from(ext.layout.block_size)) as u32;
    let old = ext.layout.blocks_count;
    if blocks == old {
        return Ok(());
    }
    if blocks > old {
        if new_size > dev.total_size() && !dev.can_grow() {
            return Err(Error::InvalidArgument(
                "ext: grow the device before resizing".into(),
            ));
        }
        ext.grow_exact(dev, blocks)?;
    } else {
        moves.copy_data(dev, ext.layout.block_size)?;
        let layout = &mut ext.layout;
        let groups = (blocks - layout.first_data_block).div_ceil(layout.blocks_per_group);
        layout.groups.truncate(groups as usize);
        ext.groups.truncate(groups as usize);
        let last = &layout.groups[groups as usize - 1];
        let len = blocks - last.start_block;
        let end = last.end_block + 1 - last.start_block;
        let state = &mut ext.groups[groups as usize - 1];
        for bit in len..end {
            group::set_bit(&mut state.block_bitmap, bit);
        }
        state.dirty = true;
        layout.extend_last_group(len);
        layout.gdt_blocks = groups.div_ceil(layout.descs_per_block());
        layout.inodes_count = layout.inodes_per_group * groups;
        ext.sb.inodes_count = layout.inodes_count;
        ext.sb.blocks_count = blocks;
        ext.sb.r_blocks_count =
            (u64::from(ext.sb.r_blocks_count) * u64::from(blocks) / u64::from(old)) as u32;
    }
    ext.flush(dev)
}

/// A coordinated partition-table and ext filesystem resize.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ExtPartitionResizePlan {
    /// Partition-table changes, including a disk size change if requested.
    pub partition: PartitionResizePlan,
    /// Filesystem change planned inside the original partition.
    pub filesystem: ExtResizePlan,
}

impl ExtPartitionResizePlan {
    /// True if neither half of this resize was refused.
    pub fn is_feasible(&self) -> bool {
        self.partition.is_feasible() && self.filesystem.is_feasible()
    }
}

/// Plan to resize a partition (zero-based index) and its ext volume
/// together. All sizes are in bytes. See [`part::plan_partition_resize`]
/// for the effect of supplying `new_disk_size`.
pub fn plan_resize_in_partition(
    disk: &mut dyn BlockDevice,
    index: usize,
    new_size: u64,
    new_disk_size: Option<u64>,
    opts: &ResizeOpts,
) -> Result<ExtPartitionResizePlan> {
    let partition = part::plan_partition_resize(disk, index, new_size / 512, new_disk_size)?;
    let mut dev = SlicedBackend::new(disk, partition.offset(), partition.old_size_lba * 512)?;
    let filesystem = plan_resize(&mut dev, new_size, opts)?;
    Ok(ExtPartitionResizePlan {
        partition,
        filesystem,
    })
}

/// Revalidate both plans, then enlarge the partition before growing the
/// filesystem, or trim the partition only after shrinking its filesystem.
/// Extend the disk first when needed and truncate it last when shrinking.
pub fn apply_resize_in_partition(
    disk: &mut dyn BlockDevice,
    plan: &ExtPartitionResizePlan,
) -> Result<()> {
    let part = &plan.partition;
    part::check_partition_plan(disk, part)?;
    let offset = part.offset();
    let old_len = part.old_size_lba * 512;
    let new_len = part.new_size_lba * 512;
    if new_len != plan.filesystem.new_size {
        return Err(Error::InvalidArgument(
            "ext: inconsistent resize plans".into(),
        ));
    }
    let mut dev = SlicedBackend::new(disk, offset, old_len)?;
    let ext = checked_volume(&mut dev, &plan.filesystem)?;
    if new_len > old_len {
        part::apply_partition_resize(disk, part)?;
        let mut dev = SlicedBackend::new(disk, offset, new_len)?;
        resize_checked(&mut dev, ext, new_len)
    } else {
        resize_checked(&mut dev, ext, new_len)?;
        part::apply_partition_resize(disk, part)
    }
}
