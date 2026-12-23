//! ext volumes that grow on demand ([`super::FormatOpts::autogrow`]).
//!
//! ## Layout
//!
//! An autogrow volume starts as a single partial block group and only
//! ever grows at its end, so nothing already written has to move. That
//! rules out the classic contiguous group descriptor table (it would
//! outgrow the space after group 0's superblock) and the `resize_inode`
//! reserve (finite). Instead the volume is `meta_bg` from the first
//! descriptor block on (`s_first_meta_bg = 0`): the descriptors of meta
//! group `m` — groups `m * D .. (m + 1) * D` with `D = block_size /
//! desc_size` — live in one block kept in that meta group's first,
//! second and last groups. Superblock backups follow classic
//! `sparse_super` (groups 1 and powers of 3, 5, 7), a rule that does not
//! depend on the group count, so appending a group never moves a backup.
//! Every group holds its own bitmaps and inode table (no `flex_bg`).
//!
//! ## Growing
//!
//! The two allocation choke points ([`Ext::alloc_data_block`] and
//! [`Ext::alloc_inode`]) call in here when they run out. Blocks are
//! added by lengthening the last group, up to `blocks_per_group`, and
//! then by appending groups, in steps of a sixteenth of the volume
//! (1 MiB to 64 MiB) to keep metadata churn down. Inodes only come with
//! new groups, so running out of them fills the last group and appends
//! one; the filled range is a sparse hole until used, but it does count
//! towards the image's apparent size, so a volume meant for many small
//! files wants a generous `inodes_per_group`. The in-memory geometry changes at once; the device is extended
//! lazily by [`Ext::autogrow_sync_dev`], which every path that writes a
//! freshly allocated block (and every flush) calls first.
//!
//! A new group's inode table lands on space the device did not have
//! before, which reads as zeros, so its descriptor says
//! `ITABLE_ZEROED` honestly. Where the device was already larger (a
//! fixed-size device the volume grows inside, or a file left longer by
//! an earlier session), the table is zeroed explicitly first.
//!
//! ## Journaling
//!
//! An autogrow volume has no internal journal (a fixed-size inode near
//! the start would be outgrown), but it can journal its write sessions
//! into an external one ([`super::extjournal`], `external_journal`;
//! ext3 or ext4). A grow is then part of the transaction of the flush
//! that follows the allocation that caused it: the superblock (block and
//! inode counts), the descriptor blocks (a new meta group's included),
//! the new groups' bitmaps and their superblock backups are all
//! journaled, and the on-disk superblock keeps the old size until the
//! checkpoint has written everything else. The device is extended, and
//! that made durable, before the commit; should a crash still leave it
//! shorter than the replayed blocks, replay extends it again (or, on a
//! device that cannot grow, fails saying so).
//!
//! ## Recognising an autogrow volume on reopen
//!
//! No marker is stored. Any free superblock byte the kernel ignores
//! today may be claimed by a future feature, and the fields it tolerates
//! (`s_last_mounted`, `s_mount_opts`) are rewritten or parsed by it.
//! Instead [`Ext::open`] treats the layout itself as the signature:
//! `meta_bg` with `s_first_meta_bg == 0`, no `resize_inode` reserve, no
//! `flex_bg` and no `sparse_super2` is exactly the shape this module
//! can append groups to, and a device that can grow is the other half
//! of the condition. A volume mke2fs made that way (`-O
//! meta_bg,^resize_inode,^flex_bg`) is grown just as correctly; a
//! caller that wants a fixed size uses [`Ext::set_autogrow`] to turn
//! growth off (or on, for a device that cannot grow but has room).

use super::group::{BG_INODE_ZEROED, GroupDesc, clear_bit, set_bit};
use super::layout::{self, Layout};
use super::{Ext, FormatOpts, FsKind, GroupState, constants};
use crate::Result;
use crate::block::BlockDevice;

/// Bytes of group per inode when `inodes_per_group` is left at 0:
/// mke2fs's default `inode_ratio`.
const INODE_RATIO: u64 = 16 * 1024;
/// Growth step bounds: a sixteenth of the current size, within these.
const MIN_STEP_BYTES: u64 = 1 << 20;
const MAX_STEP_BYTES: u64 = 64 << 20;
/// Data blocks an appended group holds at the least, besides its
/// metadata.
pub(super) const MIN_GROUP_DATA_BLOCKS: u32 = 16;

/// Grow-on-demand state of an open volume.
#[derive(Debug, Clone)]
pub(crate) struct AutoGrow {
    /// Bytes the device is known to have: the size the last
    /// [`Ext::autogrow_sync_dev`] left it at.
    dev_bytes: u64,
    /// Whether the device itself can be extended. When not, the volume
    /// only grows into room the device already has.
    can_grow: bool,
    /// Largest `s_blocks_count` the volume may reach.
    limit_blocks: u64,
    /// `s_r_blocks_count / s_blocks_count` when growth was enabled,
    /// kept as a fraction so the reserve scales without drifting.
    reserved: (u64, u64),
    /// Inode tables `(first block, blocks)` of groups appended since the
    /// last device sync, which must read as zeros before the next flush.
    unzeroed_itables: Vec<(u32, u32)>,
    /// Groups whose superblock backup is on disk: the group count of the
    /// last flush. A journaled commit carries the backups of groups past
    /// it, so a replayed grow leaves no group without its backup.
    flushed_groups: u32,
}

impl AutoGrow {
    /// Growth state for a volume of `sb`'s geometry on `dev`.
    pub(crate) fn new(dev: &dyn BlockDevice, sb: &super::superblock::Superblock) -> Self {
        let bs = sb.block_size() as u64;
        let dev_bytes = dev.total_size();
        let can_grow = dev.can_grow();
        let dev_blocks = if can_grow {
            dev.max_size().map_or(u64::MAX, |m| m / bs)
        } else {
            dev_bytes / bs
        };
        let bpg = sb.blocks_per_group.max(1) as u64;
        let groups = (sb.blocks_count.saturating_sub(sb.first_data_block) as u64).div_ceil(bpg);
        Self {
            dev_bytes,
            can_grow,
            limit_blocks: format_limit_blocks(sb).min(dev_blocks),
            reserved: (sb.r_blocks_count as u64, (sb.blocks_count as u64).max(1)),
            unzeroed_itables: Vec::new(),
            flushed_groups: groups as u32,
        }
    }

    /// Growth state for an opened volume, when its layout is one this
    /// module can append to and its device can grow (see the module
    /// docs for why the layout is the signature).
    pub(crate) fn detect(
        sb: &super::superblock::Superblock,
        dev: &dyn BlockDevice,
    ) -> Option<Self> {
        (layout_can_grow(sb) && dev.can_grow()).then(|| Self::new(dev, sb))
    }

    /// Keep the reserve at exactly `num / den` of the volume as it grows
    /// (the format-time percentage), rather than the ratio of the
    /// rounded-down initial counts.
    pub(crate) fn with_reserved(mut self, num: u64, den: u64) -> Self {
        self.reserved = (num, den.max(1));
        self
    }

    /// Whether the device extends itself as the volume grows.
    pub(crate) fn device_can_grow(&self) -> bool {
        self.can_grow
    }

    /// Largest `s_blocks_count` the volume may reach.
    pub(crate) fn limit_blocks(&self) -> u64 {
        self.limit_blocks
    }
}

/// The most blocks a volume of `sb`'s geometry can have, whatever the
/// device: the format allows 2^32 blocks without `64bit` and 2^48 with
/// it, but this writer keeps block numbers (and `s_blocks_count`) in 32
/// bits, so 2^32 - 1 is the bound that bites first. Inode numbers are
/// 32-bit too, which caps the group count at `2^32 / inodes_per_group`.
/// `meta_bg` adds no limit of its own: its descriptor blocks are placed
/// by group number, which stays 32-bit.
fn format_limit_blocks(sb: &super::superblock::Superblock) -> u64 {
    let format = if sb.feature_incompat & constants::feature::INCOMPAT_64BIT != 0 {
        1u64 << 48
    } else {
        1u64 << 32
    };
    let ours = u32::MAX as u64;
    let max_groups = u32::MAX as u64 / sb.inodes_per_group.max(1) as u64;
    let by_inodes = max_groups * sb.blocks_per_group as u64 + sb.first_data_block as u64;
    format.min(ours).min(by_inodes)
}

/// Whether `sb` describes a layout groups can be appended to in place:
/// every descriptor block in its own meta group, no reserved GDT, every
/// group's metadata inside the group, backups fixed by group number.
fn layout_can_grow(sb: &super::superblock::Superblock) -> bool {
    use constants::feature as f;
    sb.first_meta_bg() == Some(0)
        && sb.feature_compat & (f::COMPAT_RESIZE_INODE | f::COMPAT_SPARSE_SUPER2) == 0
        && sb.feature_incompat & f::INCOMPAT_FLEX_BG == 0
        && sb.reserved_gdt_blocks == 0
        && sb.blocks_per_group.is_multiple_of(8)
        && sb.blocks_per_group <= 8 * sb.block_size()
}

/// Reject option combinations an autogrow volume cannot honour.
pub(crate) fn check_opts(opts: &FormatOpts) -> Result<()> {
    // An internal journal is a fixed-size inode near the start that a
    // growing volume would outgrow; an external journal lives in its own
    // file and is sized per session, so ext3 is fine with one.
    if opts.kind == FsKind::Ext3 && !opts.external_journal {
        return Err(crate::Error::InvalidArgument(
            "ext: an autogrow volume carries no internal journal; use ext2 or ext4, \
             or ext3 with external_journal"
                .into(),
        ));
    }
    if opts.log_groups_per_flex != 0 {
        return Err(crate::Error::InvalidArgument(
            "ext: autogrow keeps each group's metadata inside the group; \
             log_groups_per_flex must be 0"
                .into(),
        ));
    }
    Ok(())
}

/// The initial layout of an autogrow volume: one partial group with
/// room for the root directory and (if asked for) `lost+found`.
pub(crate) fn initial_layout(opts: &FormatOpts) -> Result<Layout> {
    let bs = opts.block_size;
    let bpg = if opts.blocks_per_group == 0 {
        bs.saturating_mul(8)
    } else {
        opts.blocks_per_group
    };
    // Inodes fill whole table blocks and whole bitmap bytes.
    let per_block = (bs / (opts.inode_size as u32).max(1)).max(1);
    let unit = per_block.max(8);
    let ipg = if opts.inodes_per_group == 0 {
        let by_ratio = (bpg as u64 * bs as u64 / INODE_RATIO) as u32;
        let cap = bs.saturating_mul(8) / unit * unit;
        by_ratio.clamp(16, cap.max(16)).div_ceil(unit) * unit
    } else {
        opts.inodes_per_group.div_ceil(unit).saturating_mul(unit)
    };
    // Root's one block, and lost+found's 16 KiB plus a possible
    // indirect block; anything more is grown into.
    let mut data = 1;
    if opts.create_lost_found {
        data += 16384u32.div_ceil(bs) + 1;
    }
    layout::plan_autogrow(bs, bpg, ipg, opts.inode_size, opts.use_64bit, data)
}

impl Ext {
    /// Whether this volume grows on demand: allocations that run out of
    /// room extend the volume (and, when it can, the device) instead of
    /// failing.
    pub fn is_autogrow(&self) -> bool {
        self.autogrow.is_some()
    }

    /// A read-only inspector still needs to report what the layout
    /// would allow on a growable backend reopened for writing.
    pub fn layout_growth_limit(&self) -> Option<u64> {
        layout_can_grow(&self.sb)
            .then(|| format_limit_blocks(&self.sb) * u64::from(self.layout.block_size))
    }

    /// Further restrict this session's allocation ceiling. Apply it to
    /// the allocator so the last growth step can stop at the requested
    /// block, before any new blocks have been promised to a caller.
    /// The limit rounds down to whole filesystem blocks. It never
    /// shrinks the volume and is forgotten when the volume is closed.
    pub fn limit_autogrow(&mut self, max_bytes: u64) {
        if let Some(ag) = &mut self.autogrow {
            ag.limit_blocks = ag
                .limit_blocks
                .min(max_bytes / u64::from(self.layout.block_size));
        }
    }

    /// Turn growing on demand on or off for this open volume.
    ///
    /// [`Ext::open`] turns it on by itself for a volume laid out the way
    /// [`FormatOpts::autogrow`] lays it out, on a device that can grow;
    /// this overrides that. Enabled on a device that cannot grow, the
    /// volume grows only into the room the device already has. Enabling
    /// fails with [`crate::Error::Unsupported`] for any other layout
    /// (classic descriptor table, `resize_inode`, `flex_bg`,
    /// `sparse_super2`), where appending a group would mean moving
    /// metadata.
    pub fn set_autogrow(&mut self, dev: &mut dyn BlockDevice, enable: bool) -> Result<()> {
        self.check_not_stale_after_replay()?;
        if !enable {
            self.autogrow = None;
            return Ok(());
        }
        if !layout_can_grow(&self.sb) {
            return Err(crate::Error::Unsupported(
                "ext: only a meta_bg volume with s_first_meta_bg = 0 and no resize_inode, \
                 flex_bg or sparse_super2 can grow in place"
                    .into(),
            ));
        }
        if self.autogrow.is_none() {
            self.autogrow = Some(AutoGrow::new(dev, &self.sb));
        }
        Ok(())
    }

    /// The largest size, in bytes, this volume can grow to: the format
    /// and implementation limits of [`format_limit_blocks`], and the
    /// device's own (its [`BlockDevice::max_size`], or its current size
    /// when it cannot grow). `None` when the volume does not grow on
    /// demand.
    pub(crate) fn autogrow_limit_bytes(&self) -> Option<u64> {
        let ag = self.autogrow.as_ref()?;
        Some(ag.limit_blocks() * self.layout.block_size as u64)
    }

    /// Groups appended since the last flush, whose superblock backups
    /// are not on disk yet (empty for a volume that does not grow).
    pub(crate) fn autogrow_unflushed_groups(&self) -> core::ops::Range<usize> {
        let n = self.layout.groups.len();
        match &self.autogrow {
            Some(ag) => (ag.flushed_groups as usize).min(n)..n,
            None => n..n,
        }
    }

    /// Record that a flush wrote every group's superblock backup.
    pub(crate) fn autogrow_mark_flushed(&mut self) {
        let n = self.layout.groups.len() as u32;
        if let Some(ag) = self.autogrow.as_mut() {
            ag.flushed_groups = n;
        }
    }

    /// After a journal replay rewrote the superblock: take the device's
    /// size as it is now (the replay may have grown it) and forget the
    /// pending inode-table zeroing of groups the replay has superseded.
    pub(crate) fn autogrow_after_replay(&mut self, dev: &dyn BlockDevice) {
        let n = self.layout.groups.len() as u32;
        if let Some(ag) = self.autogrow.as_mut() {
            ag.dev_bytes = dev.total_size();
            ag.unzeroed_itables.clear();
            ag.flushed_groups = n;
        }
    }

    /// Make the device cover the volume's current geometry, and zero
    /// the inode tables of groups appended since the last call where
    /// they overlap what the device held before. Cheap when nothing
    /// grew; a no-op for a volume that does not grow on demand.
    pub(crate) fn autogrow_sync_dev(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        let Some(ag) = self.autogrow.as_mut() else {
            return Ok(());
        };
        let bs = self.layout.block_size as u64;
        let need = self.layout.blocks_count as u64 * bs;
        if need <= ag.dev_bytes && ag.unzeroed_itables.is_empty() {
            return Ok(());
        }
        let before = dev.total_size();
        if need > before {
            dev.grow_to(need)?;
        }
        for &(start, blocks) in &ag.unzeroed_itables {
            let off = start as u64 * bs;
            let stale_end = (off + blocks as u64 * bs).min(before);
            if stale_end > off {
                dev.zero_range(off, stale_end - off)?;
            }
        }
        ag.unzeroed_itables.clear();
        ag.dev_bytes = before.max(need);
        Ok(())
    }

    /// Room for at least one more data block, if this volume grows on
    /// demand and has not reached its limit: lengthen the last group, or
    /// append one when it is full. `Ok(false)` leaves the caller's
    /// out-of-space error standing.
    pub(super) fn autogrow_for_blocks(&mut self) -> Result<bool> {
        let Some(room) = self.autogrow_room() else {
            return Ok(false);
        };
        let bpg = self.layout.blocks_per_group;
        let last_len = self.last_group_len();
        let step = self.grow_step_blocks();
        if last_len < bpg {
            let add = step.min((bpg - last_len) as u64).min(room) as u32;
            if add == 0 {
                return Ok(false);
            }
            self.extend_last_group(last_len + add);
            return Ok(true);
        }
        Ok(self.append_group(step, room))
    }

    /// Room for at least one more inode, if this volume grows on demand:
    /// fill the last group out to `blocks_per_group` and append a group,
    /// whose inodes are all free.
    pub(super) fn autogrow_for_inodes(&mut self) -> Result<bool> {
        let Some(room) = self.autogrow_room() else {
            return Ok(false);
        };
        let bpg = self.layout.blocks_per_group;
        let fill = (bpg - self.last_group_len()) as u64;
        let g = self.layout.num_groups();
        let meta = self
            .layout
            .appended_group_meta_blocks(g, self.group_gets_backup(g)) as u64;
        // Check the whole move fits before making any of it.
        if room < fill + meta + MIN_GROUP_DATA_BLOCKS as u64 {
            return Ok(false);
        }
        if fill > 0 {
            self.extend_last_group(bpg);
        }
        let step = self.grow_step_blocks();
        Ok(self.append_group(step, room - fill))
    }

    /// Blocks the volume may still grow by, or `None` when it does not
    /// grow on demand.
    fn autogrow_room(&self) -> Option<u64> {
        let ag = self.autogrow.as_ref()?;
        Some(
            ag.limit_blocks
                .saturating_sub(self.layout.blocks_count as u64),
        )
    }

    fn last_group_len(&self) -> u32 {
        self.layout
            .groups
            .last()
            .map_or(0, |g| g.end_block + 1 - g.start_block)
    }

    /// How far one growth step goes: a sixteenth of the volume, at least
    /// 1 MiB and at most 64 MiB.
    fn grow_step_blocks(&self) -> u64 {
        let bs = self.layout.block_size as u64;
        let size = self.layout.blocks_count as u64 * bs;
        ((size / 16).clamp(MIN_STEP_BYTES, MAX_STEP_BYTES) / bs).max(1)
    }

    /// Whether group `g` carries a superblock backup: group 0 always;
    /// with `sparse_super` groups 1 and powers of 3, 5 and 7, otherwise
    /// every group. Neither rule depends on the group count.
    pub(super) fn group_gets_backup(&self, g: u32) -> bool {
        let sparse = self.sb.feature_ro_compat & constants::feature::RO_COMPAT_SPARSE_SUPER != 0;
        g == 0 || !sparse || layout::group_has_sparse_super(g)
    }

    /// Lengthen the last group to `new_len` blocks. The bits for the new
    /// blocks were padding (set); clearing them makes the blocks free,
    /// while the bits past the new end stay set, as e2fsck requires.
    fn extend_last_group(&mut self, new_len: u32) {
        let old_len = self.last_group_len();
        let old_blocks = self.layout.blocks_count;
        self.layout.extend_last_group(new_len);
        let gi = self.groups.len() - 1;
        let g = &mut self.groups[gi];
        for bit in old_len..new_len {
            clear_bit(&mut g.block_bitmap, bit);
            // The new blocks were never in use: nothing to hold back.
            if let Some(held) = g.held.as_mut() {
                clear_bit(held, bit);
            }
        }
        g.dirty = true;
        self.alloc_group_hint = self.alloc_group_hint.min(gi);
        self.after_grow(old_blocks);
    }

    /// Append a group of `step` data blocks (within its metadata,
    /// `blocks_per_group` and `room`) after the full last group.
    /// `false` when the counts would overflow or there is no room.
    fn append_group(&mut self, step: u64, room: u64) -> bool {
        let g = self.layout.num_groups();
        let ipg = self.layout.inodes_per_group;
        if (g as u64 + 1) * ipg as u64 > u32::MAX as u64 {
            return false;
        }
        let has_sb = self.group_gets_backup(g);
        let meta = self.layout.appended_group_meta_blocks(g, has_sb) as u64;
        let min_len = meta + MIN_GROUP_DATA_BLOCKS as u64;
        let len = (meta + step)
            .max(min_len)
            .min(self.layout.blocks_per_group as u64)
            .min(room);
        if len < min_len {
            return false;
        }
        let old_blocks = self.layout.blocks_count;
        let gl = self.layout.push_group(has_sb, len as u32);

        let bs = self.layout.block_size;
        let mut block_bitmap = vec![0u8; bs as usize];
        for bit in 0..gl.data_start - gl.start_block {
            set_bit(&mut block_bitmap, bit);
        }
        for bit in len as u32..bs * 8 {
            set_bit(&mut block_bitmap, bit);
        }
        let mut inode_bitmap = vec![0u8; bs as usize];
        for bit in ipg..bs * 8 {
            set_bit(&mut inode_bitmap, bit);
        }
        let mut desc = GroupDesc {
            block_bitmap: gl.block_bitmap,
            inode_bitmap: gl.inode_bitmap,
            inode_table: gl.inode_table,
            ..GroupDesc::default()
        };
        if self.has_group_desc_csum() {
            // Zero once `autogrow_sync_dev` has run, which every flush
            // does before it writes this descriptor.
            desc.flags |= BG_INODE_ZEROED;
        }
        self.groups.push(GroupState {
            block_bitmap,
            inode_bitmap,
            desc,
            next_free_block_bit: 0,
            zero_itable_from: None,
            dirty: true,
            held: None,
        });
        self.sb.inodes_count = self.layout.inodes_count;
        if let Some(ag) = self.autogrow.as_mut() {
            ag.unzeroed_itables
                .push((gl.inode_table, self.layout.inode_table_blocks));
        }
        self.after_grow(old_blocks);
        true
    }

    /// Grow exactly to a checked offline resize target. Use the normal
    /// allocator's bitmap updates and inode-table initialization, without
    /// its heuristic growth step.
    pub(super) fn grow_exact(&mut self, dev: &dyn BlockDevice, blocks: u32) -> Result<()> {
        self.autogrow = Some(AutoGrow::new(dev, &self.sb));
        let bpg = self.layout.blocks_per_group;
        let last = self.last_group_len();
        if last < bpg {
            self.extend_last_group(last + (blocks - self.layout.blocks_count).min(bpg - last));
        }
        while self.layout.blocks_count < blocks {
            let room = u64::from(blocks - self.layout.blocks_count);
            if !self.append_group(room, room) {
                return Err(crate::Error::InvalidArgument(
                    "ext: resize target leaves too little room for a group".into(),
                ));
            }
        }
        Ok(())
    }

    /// Superblock bookkeeping common to both kinds of growth: the new
    /// block count and the reserve scaled to it.
    fn after_grow(&mut self, old_blocks: u32) {
        debug_assert!(self.layout.blocks_count > old_blocks);
        self.sb.blocks_count = self.layout.blocks_count;
        if let Some(ag) = &self.autogrow {
            let (num, den) = ag.reserved;
            self.sb.r_blocks_count = (self.layout.blocks_count as u64 * num / den) as u32;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::FileMeta;
    use crate::io::{self, Read, Seek, SeekFrom, Write};

    /// In-memory device that grows only through `grow_to`, like a file
    /// would through `set_len`: writes and reads past the end fail, so
    /// a missed device sync shows up as an error.
    #[derive(Debug, Default, Clone)]
    struct GrowDev {
        buf: Vec<u8>,
        pos: u64,
        grows: u32,
        /// `max_size`, when set: growth past it fails.
        max: Option<u64>,
    }

    impl Read for GrowDev {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let start = (self.pos as usize).min(self.buf.len());
            let n = out.len().min(self.buf.len() - start);
            out[..n].copy_from_slice(&self.buf[start..start + n]);
            self.pos += n as u64;
            Ok(n)
        }
    }

    impl Write for GrowDev {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let start = self.pos as usize;
            if start + data.len() > self.buf.len() {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "past end"));
            }
            self.buf[start..start + data.len()].copy_from_slice(data);
            self.pos += data.len() as u64;
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Seek for GrowDev {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.pos = match pos {
                SeekFrom::Start(n) => n,
                SeekFrom::End(d) => (self.buf.len() as i64 + d) as u64,
                SeekFrom::Current(d) => (self.pos as i64 + d) as u64,
            };
            Ok(self.pos)
        }
    }

    impl BlockDevice for GrowDev {
        fn block_size(&self) -> u32 {
            512
        }
        fn total_size(&self) -> u64 {
            self.buf.len() as u64
        }
        fn sync(&mut self) -> Result<()> {
            Ok(())
        }
        fn can_grow(&self) -> bool {
            true
        }
        fn max_size(&self) -> Option<u64> {
            self.max
        }
        fn grow_to(&mut self, new_size: u64) -> Result<()> {
            if self.max.is_some_and(|m| new_size > m) {
                return Err(crate::Error::Unsupported("past max_size".into()));
            }
            if new_size > self.buf.len() as u64 {
                self.buf.resize(new_size as usize, 0);
                self.grows += 1;
            }
            Ok(())
        }
    }

    fn meta() -> FileMeta {
        FileMeta {
            mode: 0o644,
            ..FileMeta::default()
        }
    }

    /// 1 KiB blocks, 256-block groups, 16 inodes per group: a meta
    /// group is 32 groups (8 MiB), so tests cross it cheaply.
    fn small_opts(kind: FsKind) -> FormatOpts {
        FormatOpts {
            kind,
            block_size: 1024,
            autogrow: true,
            blocks_per_group: 256,
            inodes_per_group: 16,
            prezeroed: true,
            ..FormatOpts::default()
        }
    }

    fn read_all(ext: &Ext, dev: &mut dyn BlockDevice, path: &str) -> Vec<u8> {
        let ino = ext.path_to_inode(dev, path).unwrap();
        let mut r = ext.open_file_reader(dev, ino).unwrap();
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        out
    }

    /// Free counts and totals agree with the bitmaps, and the device
    /// covers the volume.
    fn check_consistent(ext: &mut Ext, dev: &GrowDev) {
        let bs = ext.layout.block_size as u64;
        assert_eq!(dev.total_size(), ext.sb.blocks_count as u64 * bs);
        assert_eq!(ext.sb.blocks_count, ext.layout.blocks_count);
        assert_eq!(
            ext.sb.inodes_count,
            ext.layout.inodes_per_group * ext.layout.num_groups()
        );
        assert_eq!(ext.groups.len(), ext.layout.groups.len());
        let free_before = ext.sb.free_blocks_count;
        ext.recompute_free_counts();
        assert_eq!(free_before, ext.sb.free_blocks_count);
    }

    #[test]
    fn format_is_small_and_meta_bg() {
        let mut dev = GrowDev::default();
        let ext = Ext::format_with(&mut dev, &small_opts(FsKind::Ext4)).unwrap();
        let f = constants::feature::INCOMPAT_META_BG;
        assert_ne!(ext.sb.feature_incompat & f, 0);
        assert_eq!(ext.sb.first_meta_bg(), Some(0));
        assert_eq!(
            ext.sb.feature_compat & constants::feature::COMPAT_HAS_JOURNAL,
            0
        );
        assert_eq!(ext.layout.num_groups(), 1);
        assert!(ext.sb.blocks_count < 64, "{}", ext.sb.blocks_count);
        assert_eq!(dev.total_size(), ext.sb.blocks_count as u64 * 1024);
        assert!(ext.is_autogrow());
        assert!(crate::fs::Filesystem::grows_on_demand(&ext));
    }

    #[test]
    fn default_geometry_is_small() {
        let mut dev = GrowDev::default();
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 4096,
            inode_size: 256,
            autogrow: true,
            prezeroed: true,
            ..FormatOpts::default()
        };
        let ext = Ext::format_with(&mut dev, &opts).unwrap();
        assert_eq!(ext.sb.blocks_per_group, 32768);
        assert_eq!(ext.sb.inodes_per_group, 8192);
        // Superblock + descriptor + bitmaps + 512-block inode table +
        // a few directory blocks.
        assert!(dev.total_size() < 3 << 20, "{}", dev.total_size());
    }

    #[test]
    fn rejects_ext3_and_flex_bg() {
        let mut dev = GrowDev::default();
        assert!(Ext::format_with(&mut dev, &small_opts(FsKind::Ext3)).is_err());
        // ext3 is fine with its journal in a sibling file.
        let opts = FormatOpts {
            external_journal: true,
            ..small_opts(FsKind::Ext3)
        };
        let mut dev = GrowDev::default();
        let ext = Ext::format_with(&mut dev, &opts).unwrap();
        assert!(ext.is_autogrow());
        assert_eq!(
            ext.sb.feature_compat & constants::feature::COMPAT_HAS_JOURNAL,
            0
        );
        let mut dev = GrowDev::default();
        let opts = FormatOpts {
            log_groups_per_flex: 2,
            ..small_opts(FsKind::Ext4)
        };
        assert!(Ext::format_with(&mut dev, &opts).is_err());
    }

    #[test]
    fn grows_across_meta_group_and_reopens() {
        for kind in [FsKind::Ext2, FsKind::Ext4] {
            let mut dev = GrowDev::default();
            let mut ext = Ext::format_with(&mut dev, &small_opts(kind)).unwrap();
            let initial = dev.total_size();

            // Many small files: inodes run out every 16, forcing
            // groups to be filled and appended.
            for i in 0..60u32 {
                let body = format!("file {i}\n").into_bytes();
                ext.add_file_to_streaming(
                    &mut dev,
                    constants::INO_ROOT_DIR,
                    format!("f{i}").as_bytes(),
                    &mut body.as_slice(),
                    body.len() as u64,
                    meta(),
                )
                .unwrap();
            }
            // A 9 MiB file: more than one 32-group meta group of
            // 256 KiB groups.
            let big: Vec<u8> = (0..9u32 << 20).map(|i| (i % 251) as u8).collect();
            ext.add_file_to_streaming(
                &mut dev,
                constants::INO_ROOT_DIR,
                b"big",
                &mut big.as_slice(),
                big.len() as u64,
                meta(),
            )
            .unwrap();
            // Inode growth alone filled whole groups.
            assert!(ext.layout.num_groups() >= 4);
            ext.flush(&mut dev).unwrap();
            assert!(dev.total_size() > initial);
            assert!(ext.layout.num_groups() > 33, "{}", ext.layout.num_groups());
            assert!(ext.layout.gdt_blocks >= 2);
            check_consistent(&mut ext, &dev);

            // Reopen: still autogrow, contents intact, keeps growing.
            let mut ext = Ext::open(&mut dev).unwrap();
            assert!(ext.is_autogrow());
            assert_eq!(read_all(&ext, &mut dev, "/big"), big);
            assert_eq!(read_all(&ext, &mut dev, "/f59"), b"file 59\n");
            let groups_before = ext.layout.num_groups();
            for i in 0..40u32 {
                let body = vec![i as u8; 3000];
                ext.add_file_to_streaming(
                    &mut dev,
                    constants::INO_ROOT_DIR,
                    format!("g{i}").as_bytes(),
                    &mut body.as_slice(),
                    body.len() as u64,
                    meta(),
                )
                .unwrap();
            }
            // Those may well fit in what the first phase left free, so
            // force growth deterministically: one more file than there
            // are free inodes (empty, so they take no blocks) ...
            ext.recompute_free_counts();
            for i in 0..=ext.sb.free_inodes_count {
                ext.add_file_to_streaming(
                    &mut dev,
                    constants::INO_ROOT_DIR,
                    format!("e{i}").as_bytes(),
                    &mut &[0u8; 0][..],
                    0,
                    meta(),
                )
                .unwrap();
            }
            assert!(ext.layout.num_groups() > groups_before);
            // ... and a file larger than the free blocks.
            ext.recompute_free_counts();
            let blocks_before = ext.sb.blocks_count;
            let fill = vec![0xC3u8; (ext.sb.free_blocks_count as usize + 64) * 1024];
            ext.add_file_to_streaming(
                &mut dev,
                constants::INO_ROOT_DIR,
                b"fill",
                &mut fill.as_slice(),
                fill.len() as u64,
                meta(),
            )
            .unwrap();
            assert!(ext.layout.blocks_count > blocks_before);
            ext.flush(&mut dev).unwrap();
            check_consistent(&mut ext, &dev);
            let ext = Ext::open(&mut dev).unwrap();
            assert_eq!(read_all(&ext, &mut dev, "/g39"), vec![39u8; 3000]);
            assert_eq!(read_all(&ext, &mut dev, "/fill"), fill);
            assert_eq!(read_all(&ext, &mut dev, "/big"), big);
        }
    }

    #[test]
    fn grows_through_file_handles() {
        use crate::fs::Filesystem;
        let mut dev = GrowDev::default();
        let mut ext = Ext::format_with(&mut dev, &small_opts(FsKind::Ext4)).unwrap();
        let path = std::path::Path::new("/h");
        let chunk = vec![0x5Au8; 64 * 1024];
        {
            let flags = crate::fs::OpenFlags {
                create: true,
                ..crate::fs::OpenFlags::default()
            };
            let mut h = ext
                .open_file_rw(&mut dev, path, flags, Some(meta()))
                .unwrap();
            for _ in 0..40 {
                h.write_all(&chunk).unwrap();
            }
        }
        ext.flush(&mut dev).unwrap();
        check_consistent(&mut ext, &dev);
        let ext = Ext::open(&mut dev).unwrap();
        let data = read_all(&ext, &mut dev, "/h");
        assert_eq!(data.len(), 40 * chunk.len());
        assert!(data.iter().all(|&b| b == 0x5A));
    }

    #[test]
    fn statfs_tracks_growth() {
        use crate::fs::Filesystem;
        let mut dev = GrowDev::default();
        let mut ext = Ext::format_with(&mut dev, &small_opts(FsKind::Ext4)).unwrap();
        let before = ext.statfs(&mut dev).unwrap();
        let body = vec![1u8; 2 << 20];
        ext.add_file_to_streaming(
            &mut dev,
            constants::INO_ROOT_DIR,
            b"x",
            &mut body.as_slice(),
            body.len() as u64,
            meta(),
        )
        .unwrap();
        let after = ext.statfs(&mut dev).unwrap();
        assert!(after.blocks > before.blocks);
        assert!(after.blocks_free < after.blocks);
        assert!(after.blocks - after.blocks_free >= 2048);
    }

    #[test]
    fn fixed_device_grows_only_into_its_room() {
        // A device that cannot grow: autogrow is not detected on open,
        // and an explicit opt-in grows only up to the device's end.
        let mut grow = GrowDev::default();
        Ext::format_with(&mut grow, &small_opts(FsKind::Ext2)).unwrap();
        let mut bytes = grow.buf.clone();
        bytes.resize(2 << 20, 0xEE); // stale bytes past the volume
        let mut dev = crate::block::MemoryBackend::from_bytes(bytes);
        let mut ext = Ext::open(&mut dev).unwrap();
        assert!(!ext.is_autogrow());
        ext.set_autogrow(&mut dev, true).unwrap();
        assert!(!crate::fs::Filesystem::grows_on_demand(&ext));
        let mut n = 0u32;
        loop {
            let body = vec![7u8; 4096];
            let r = ext.add_file_to_streaming(
                &mut dev,
                constants::INO_ROOT_DIR,
                format!("f{n}").as_bytes(),
                &mut body.as_slice(),
                body.len() as u64,
                meta(),
            );
            if r.is_err() {
                break;
            }
            n += 1;
            assert!(n < 10_000);
        }
        assert!(n > 60, "{n}");
        assert!(ext.sb.blocks_count as u64 * 1024 <= 2 << 20);
        ext.flush(&mut dev).unwrap();
        // Inode tables of appended groups were zeroed over the stale
        // bytes: every free slot reads as zeros.
        let isz = ext.layout.inode_size as u64;
        for (gi, g) in ext.layout.groups.iter().enumerate().skip(1) {
            for idx in 0..ext.layout.inodes_per_group {
                if crate::fs::ext::group::test_bit(&ext.groups[gi].inode_bitmap, idx) {
                    continue;
                }
                let mut slot = vec![0xFFu8; isz as usize];
                dev.read_at(g.inode_table as u64 * 1024 + idx as u64 * isz, &mut slot)
                    .unwrap();
                assert!(slot.iter().all(|&b| b == 0), "group {gi} slot {idx}");
            }
        }
        let ext = Ext::open(&mut dev).unwrap();
        assert_eq!(read_all(&ext, &mut dev, "/f0"), vec![7u8; 4096]);
    }

    #[test]
    fn growth_limit_reports_the_format_and_device_limits() {
        use crate::fs::Filesystem;
        // A device without a limit of its own: 32-bit block numbers.
        let mut dev = GrowDev::default();
        let ext = Ext::format_with(&mut dev, &small_opts(FsKind::Ext4)).unwrap();
        assert_eq!(ext.growth_limit(), Some(u32::MAX as u64 * 1024));
        // 64bit changes nothing: this writer keeps 32-bit block numbers.
        let opts = FormatOpts {
            use_64bit: true,
            ..small_opts(FsKind::Ext4)
        };
        let mut dev = GrowDev::default();
        let ext = Ext::format_with(&mut dev, &opts).unwrap();
        assert_eq!(ext.growth_limit(), Some(u32::MAX as u64 * 1024));

        // Inode numbers bite first with many inodes per group: 2^16
        // inodes per 2^16-block group allows 2^16 - 1 groups.
        let sb = {
            let mut sb = ext.sb.clone();
            sb.inodes_per_group = 1 << 16;
            sb.blocks_per_group = 1 << 16;
            sb.first_data_block = 0;
            sb
        };
        assert_eq!(format_limit_blocks(&sb), ((1u64 << 16) - 1) << 16);

        // A device with a size cap: growth stops there, and says so.
        let mut dev = GrowDev {
            max: Some(3 << 20),
            ..GrowDev::default()
        };
        let mut ext = Ext::format_with(&mut dev, &small_opts(FsKind::Ext4)).unwrap();
        assert_eq!(ext.growth_limit(), Some(3 << 20));
        let body = vec![3u8; 4 << 20];
        let r = ext.add_file_to_streaming(
            &mut dev,
            constants::INO_ROOT_DIR,
            b"too-big",
            &mut body.as_slice(),
            body.len() as u64,
            meta(),
        );
        assert!(r.is_err());
        assert!(ext.sb.blocks_count as u64 * 1024 <= 3 << 20);

        // A fixed-size device: its own size; not autogrow: no limit.
        let mut grow = GrowDev::default();
        Ext::format_with(&mut grow, &small_opts(FsKind::Ext2)).unwrap();
        let mut bytes = grow.buf.clone();
        bytes.resize(2 << 20, 0);
        let mut fixed = crate::block::MemoryBackend::from_bytes(bytes);
        let mut ext = Ext::open(&mut fixed).unwrap();
        assert_eq!(ext.growth_limit(), None);
        ext.set_autogrow(&mut fixed, true).unwrap();
        assert_eq!(ext.growth_limit(), Some(2 << 20));
    }

    // ---- autogrow + external journal --------------------------------

    use crate::block::MemoryBackend;
    use crate::fs::ext::extjournal;
    use crate::fs::ext::extjournal::crash_pair::{Linked, snapshot};

    fn journaled_opts(kind: FsKind) -> FormatOpts {
        FormatOpts {
            external_journal: true,
            uuid: [0x3C; 16],
            ..small_opts(kind)
        }
    }

    /// A journal device of `blocks` 1 KiB blocks.
    fn jdev(blocks: u64, uuid: u8) -> Box<dyn BlockDevice> {
        let mut j = MemoryBackend::new(blocks * 1024);
        extjournal::format_journal_device(&mut j, 1024, [uuid; 16]).unwrap();
        Box::new(j)
    }

    fn on_disk_sb(dev: &mut dyn BlockDevice) -> super::super::superblock::Superblock {
        let mut buf = [0u8; constants::SUPERBLOCK_SIZE];
        dev.read_at(constants::SUPERBLOCK_OFFSET, &mut buf).unwrap();
        super::super::superblock::Superblock::decode(&buf).unwrap()
    }

    fn put(ext: &mut Ext, dev: &mut dyn BlockDevice, name: &str, body: &[u8]) {
        ext.add_file_to_streaming(
            dev,
            constants::INO_ROOT_DIR,
            name.as_bytes(),
            &mut &body[..],
            body.len() as u64,
            meta(),
        )
        .unwrap();
    }

    fn big_body() -> Vec<u8> {
        (0..9u32 << 20).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn grows_across_meta_group_with_external_journal() {
        for kind in [FsKind::Ext3, FsKind::Ext4] {
            let mut dev = GrowDev::default();
            let mut ext = Ext::format_with(&mut dev, &journaled_opts(kind)).unwrap();
            ext.attach_external_journal(&mut dev, jdev(4096, 0x41))
                .unwrap();
            for i in 0..40u32 {
                put(&mut ext, &mut dev, &format!("f{i}"), &[i as u8; 700]);
            }
            let big = big_body();
            put(&mut ext, &mut dev, "big", &big);
            ext.flush(&mut dev).unwrap();
            assert!(ext.layout.num_groups() > 33, "{kind:?}");
            assert!(ext.layout.gdt_blocks >= 2);
            // The grow went through the journal, which is clean again.
            assert_eq!(on_disk_sb(&mut dev).feature_incompat & feature_recover(), 0);
            check_consistent(&mut ext, &dev);

            let j = ext.detach_external_journal(&mut dev).unwrap().unwrap();
            drop(j);
            let ext = Ext::open(&mut dev).unwrap();
            assert!(ext.is_autogrow());
            assert_eq!(read_all(&ext, &mut dev, "/big"), big);
            assert_eq!(read_all(&ext, &mut dev, "/f39"), vec![39u8; 700]);
        }
    }

    /// A free keeps a copy of its group's bitmap to hold blocks back
    /// until the next flush; growing that group afterwards must still
    /// make the new blocks usable, or the volume grows until it runs out
    /// of room.
    #[test]
    fn a_grow_after_a_free_makes_its_blocks_usable() {
        let mut dev = GrowDev {
            max: Some(4 << 20),
            ..GrowDev::default()
        };
        let opts = FormatOpts {
            blocks_per_group: 8192,
            inodes_per_group: 64,
            ..journaled_opts(FsKind::Ext4)
        };
        let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
        ext.attach_external_journal(&mut dev, jdev(4096, 0x42))
            .unwrap();
        put(&mut ext, &mut dev, "small", &[1u8; 700]);
        ext.flush(&mut dev).unwrap();
        assert_eq!(ext.layout.num_groups(), 1);
        ext.remove_path(&mut dev, "/small").unwrap();
        let body = vec![7u8; 1 << 20];
        put(&mut ext, &mut dev, "big", &body);
        ext.flush(&mut dev).unwrap();
        check_consistent(&mut ext, &dev);
        assert_eq!(read_all(&ext, &mut dev, "/big"), body);
    }

    /// A volume that grows on demand is always as good as full, so a
    /// file written after a removal in the same transaction finds no
    /// block but the ones held back. It commits and takes those, rather
    /// than growing the volume past blocks it is about to have free.
    #[test]
    fn a_create_reuses_blocks_freed_in_the_open_transaction_before_growing() {
        use super::super::regress::assert_e2fsck_clean;
        use crate::fs::{Filesystem, OpenFlags};
        use std::path::Path;
        for (kind, through_handle) in [
            (FsKind::Ext3, false),
            (FsKind::Ext3, true),
            (FsKind::Ext4, false),
            (FsKind::Ext4, true),
        ] {
            let case = format!("{kind:?}, through a handle: {through_handle}");
            let mut dev = GrowDev::default();
            let mut ext = Ext::format_with(&mut dev, &journaled_opts(kind)).unwrap();
            ext.attach_external_journal(&mut dev, jdev(4096, 0x44))
                .unwrap();
            put(&mut ext, &mut dev, "keep", &[0x4B; 5000]);
            let old = vec![0x11u8; 3 << 20];
            put(&mut ext, &mut dev, "big", &old);
            ext.flush(&mut dev).unwrap();
            let (blocks, bytes) = (ext.sb.blocks_count, dev.total_size());

            let new: Vec<u8> = (0..3u32 << 20).map(|i| (i % 253) as u8).collect();
            if through_handle {
                let flags = OpenFlags {
                    truncate: true,
                    ..OpenFlags::default()
                };
                let mut h = ext
                    .open_file_rw(&mut dev, Path::new("/big"), flags, None)
                    .unwrap();
                for chunk in new.chunks(100_000) {
                    h.write_all(chunk).unwrap();
                }
            } else {
                Filesystem::remove(&mut ext, &mut dev, Path::new("/big")).unwrap();
                put(&mut ext, &mut dev, "big", &new);
            }
            assert_eq!(
                (ext.layout.blocks_count, dev.total_size()),
                (blocks, bytes),
                "{case}: the volume grew past the blocks it had just freed"
            );
            ext.flush(&mut dev).unwrap();
            assert_eq!((ext.sb.blocks_count, dev.total_size()), (blocks, bytes));
            check_consistent(&mut ext, &dev);
            drop(ext.detach_external_journal(&mut dev).unwrap());
            let mut re = Ext::open(&mut dev).unwrap();
            assert!(read_all(&re, &mut dev, "/big") == new, "{case}");
            assert_eq!(read_all(&re, &mut dev, "/keep"), vec![0x4B; 5000]);
            assert_e2fsck_clean(&mut dev, &case);

            // With nothing freed, a write still grows the volume.
            put(&mut re, &mut dev, "more", &[0x21; 2 << 20]);
            re.flush(&mut dev).unwrap();
            assert!(re.sb.blocks_count > blocks, "{case}");
            check_consistent(&mut re, &dev);
        }
    }

    /// Shrinking a file frees its old block map and builds a new one. On
    /// a full volume that grows on demand the new map takes a block the
    /// shrink freed: the volume must not grow.
    #[test]
    fn a_shrink_on_a_full_volume_does_not_grow_it() {
        use super::super::regress::{
            assert_e2fsck_clean, fill_volume, put_striped, shrink, striped,
        };
        for (kind, through_handle) in [
            (FsKind::Ext3, false),
            (FsKind::Ext3, true),
            (FsKind::Ext4, false),
            (FsKind::Ext4, true),
        ] {
            let case = format!("{kind:?}, through a handle: {through_handle}");
            let mut dev = GrowDev::default();
            let mut ext = Ext::format_with(&mut dev, &journaled_opts(kind)).unwrap();
            ext.attach_external_journal(&mut dev, jdev(4096, 0x43))
                .unwrap();
            put_striped(&mut ext, &mut dev, "/f", 40);
            ext.set_autogrow(&mut dev, false).unwrap();
            fill_volume(&mut ext, &mut dev);
            ext.set_autogrow(&mut dev, true).unwrap();
            let (blocks, bytes) = (ext.sb.blocks_count, dev.total_size());

            shrink(&mut ext, &mut dev, "/f", 30 * 1024, through_handle);
            ext.flush(&mut dev).unwrap();
            assert_eq!(
                (ext.sb.blocks_count, dev.total_size()),
                (blocks, bytes),
                "{case}: the shrink grew the volume"
            );
            check_consistent(&mut ext, &dev);
            drop(ext.detach_external_journal(&mut dev).unwrap());
            let mut re = Ext::open(&mut dev).unwrap();
            assert_eq!(read_all(&re, &mut dev, "/f"), striped(30, 1024), "{case}");
            assert_e2fsck_clean(&mut dev, &case);

            // A write that needs a new block still grows the volume.
            put(&mut re, &mut dev, "more", &[0x21; 64 * 1024]);
            re.flush(&mut dev).unwrap();
            assert!(re.sb.blocks_count > blocks);
            check_consistent(&mut re, &dev);
        }
    }

    fn feature_recover() -> u32 {
        constants::feature::INCOMPAT_RECOVER
    }

    /// An attached autogrow volume that crashed between committing a
    /// grow across a meta-group boundary and checkpointing it. Returns
    /// the image, its journal, and the block and group counts before
    /// and after the grow.
    fn crashed_grow() -> (GrowDev, MemoryBackend, (u32, u32), (u32, u32)) {
        let mut dev = GrowDev::default();
        let mut ext = Ext::format_with(&mut dev, &journaled_opts(FsKind::Ext4)).unwrap();
        let crashed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut j = MemoryBackend::new(4096 * 1024);
        extjournal::format_journal_device(&mut j, 1024, [0x42; 16]).unwrap();
        ext.attach_external_journal(&mut dev, Box::new(Linked::follower(j, crashed.clone())))
            .unwrap();
        put(&mut ext, &mut dev, "small", b"before the grow");
        ext.flush(&mut dev).unwrap();
        let before = (ext.sb.blocks_count, ext.layout.num_groups());

        put(&mut ext, &mut dev, "big", &big_body());
        // The machine stops right after the first write of the flush (the
        // superblock flagging needs_recovery), journal device included.
        let mut cdev = Linked::leader(dev, 1, crashed.clone());
        ext.flush(&mut cdev).unwrap();
        assert!(crashed.load(std::sync::atomic::Ordering::SeqCst));
        let after = (ext.sb.blocks_count, ext.layout.num_groups());
        // Group 25 (a superblock backup) is among the new ones.
        assert!(after.1 > 33 && before.1 < 25, "{before:?} {after:?}");
        let mut j = ext.ext_journal.take().unwrap().into_dev();
        (cdev.into_inner(), snapshot(j.as_mut()), before, after)
    }

    #[test]
    fn crashed_grow_is_replayed_whole() {
        let (mut dev, j, before, after) = crashed_grow();
        // On disk, the volume still has its old size: only the
        // needs_recovery flag landed.
        let sb = on_disk_sb(&mut dev);
        assert_eq!(sb.blocks_count, before.0);
        assert_ne!(sb.feature_incompat & feature_recover(), 0);
        // A new group's backup superblock is not on disk yet.
        let g25: usize = 1 + 25 * 256;
        assert!(
            dev.buf[g25 * 1024..g25 * 1024 + 1024]
                .iter()
                .all(|&b| b == 0)
        );

        let mut ext = Ext::open(&mut dev).unwrap();
        assert_eq!(ext.layout.num_groups(), before.1);
        assert!(ext.attach_external_journal(&mut dev, Box::new(j)).unwrap());
        // The replay brought the whole grow: geometry, descriptors of the
        // new meta group, bitmaps and the new groups' backups.
        assert_eq!(ext.sb.blocks_count, after.0);
        assert_eq!(ext.layout.num_groups(), after.1);
        assert!(!ext.needs_recovery());
        let backup = super::super::superblock::Superblock::decode(
            dev.buf[g25 * 1024..g25 * 1024 + 1024].try_into().unwrap(),
        )
        .unwrap();
        assert_eq!(backup.blocks_count, after.0);
        assert_eq!(read_all(&ext, &mut dev, "/big"), big_body());
        assert_eq!(read_all(&ext, &mut dev, "/small"), b"before the grow");
        check_consistent(&mut ext, &dev);

        // It keeps growing, journaled, and settles cleanly.
        put(&mut ext, &mut dev, "later", &vec![9u8; 600_000]);
        ext.flush(&mut dev).unwrap();
        assert!(ext.sb.blocks_count > after.0);
        drop(ext.detach_external_journal(&mut dev).unwrap());
        check_consistent(&mut ext, &dev);
        let ext = Ext::open(&mut dev).unwrap();
        assert_eq!(read_all(&ext, &mut dev, "/later"), vec![9u8; 600_000]);
        assert_eq!(read_all(&ext, &mut dev, "/big"), big_body());
    }

    /// The replay of a grow changes the geometry. When the re-read after
    /// it fails, the handle must not be left with the new layout and the
    /// old groups: removing a file would index past the groups it has.
    #[test]
    fn a_failed_reread_after_a_replayed_grow_refuses_the_handle() {
        use crate::fs::ext::regress::{FailRead, changes_not_refused_as_stale};
        let (dev, j, before, after) = crashed_grow();
        let mut dev = FailRead {
            inner: dev,
            bytes: 0..0,
        };
        let mut ext = Ext::open(&mut dev).unwrap();
        let gdt = ext.layout.gdt_block_locations(0)[0] as u64 * 1024;
        dev.bytes = gdt..gdt + 1024;
        let err = ext
            .attach_external_journal(&mut dev, Box::new(j.clone()))
            .unwrap_err();
        assert!(err.to_string().contains("injected read error"), "{err}");
        dev.bytes = 0..0;
        assert_eq!(on_disk_sb(&mut dev.inner).blocks_count, after.0);

        let accepted = changes_not_refused_as_stale(&mut ext, &mut dev, "/big");
        assert!(accepted.is_empty(), "not refused: {accepted:#?}");
        assert_eq!(ext.layout.groups.len(), ext.groups.len());
        let st = crate::fs::Filesystem::statfs(&mut ext, &mut dev).unwrap();
        assert_eq!(st.blocks, before.0 as u64);

        // A new handle reads the grown volume and writes to it.
        let mut dev = dev.inner;
        let mut re = Ext::open(&mut dev).unwrap();
        re.attach_external_journal(&mut dev, Box::new(j)).unwrap();
        assert_eq!(re.sb.blocks_count, after.0);
        re.remove_path(&mut dev, "/small").unwrap();
        re.flush(&mut dev).unwrap();
        assert_eq!(read_all(&re, &mut dev, "/big"), big_body());
        check_consistent(&mut re, &dev);
    }

    #[test]
    fn replay_grows_a_device_that_lost_its_length() {
        let (mut dev, j, before, after) = crashed_grow();
        // The crash also lost the device's length change.
        let grows = dev.grows;
        dev.buf.truncate(before.0 as usize * 1024);

        let mut ext = Ext::open(&mut dev).unwrap();
        assert!(ext.attach_external_journal(&mut dev, Box::new(j)).unwrap());
        assert!(dev.grows > grows);
        assert!(dev.total_size() >= after.0 as u64 * 1024);
        assert_eq!(ext.layout.num_groups(), after.1);
        // The file's data went with the lost length; its metadata and the
        // volume's are whole.
        let ino = ext.path_to_inode(&mut dev, "/big").unwrap();
        assert_eq!(ext.read_inode(&mut dev, ino).unwrap().size, 9 << 20);
        check_consistent(&mut ext, &dev);
    }

    #[test]
    fn replay_past_the_end_of_a_fixed_device_fails_clearly() {
        let (dev, j, before, _) = crashed_grow();
        let mut bytes = dev.buf;
        bytes.truncate(before.0 as usize * 1024);
        let mut fixed = MemoryBackend::from_bytes(bytes);
        let mut ext = Ext::open(&mut fixed).unwrap();
        let err = ext
            .attach_external_journal(&mut fixed, Box::new(j))
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("cannot grow"), "{msg}");
        assert!(msg.contains("truncate"), "{msg}");
        // Nothing was half-applied: still waiting for recovery.
        assert_eq!(fixed.total_size(), before.0 as u64 * 1024);
        assert_ne!(
            on_disk_sb(&mut fixed).feature_incompat & feature_recover(),
            0
        );
    }

    #[test]
    fn autogrow_session_gets_a_generous_journal() {
        let dir = tempfile::tempdir().unwrap();
        let jpath = dir.path().join("img.journal");
        let mut dev = GrowDev::default();
        let mut ext = Ext::format_with(&mut dev, &journaled_opts(FsKind::Ext4)).unwrap();
        assert!(ext.sb.blocks_count < 1024);
        extjournal::begin_session(&mut ext, &mut dev, &jpath).unwrap();
        let len = std::fs::metadata(&jpath).unwrap().len();
        assert!(len >= (1 << 16) * 1024, "{len}");
        put(&mut ext, &mut dev, "big", &big_body());
        extjournal::end_session(&mut ext, &mut dev, &jpath).unwrap();
        assert!(!jpath.exists());
        let ext = Ext::open(&mut dev).unwrap();
        assert_eq!(read_all(&ext, &mut dev, "/big"), big_body());
    }
}
