//! Bounded, read-only ext2/3/4 verification.
//!
//! Checks the primary superblock, group descriptors, block and inode
//! allocation bitmaps, allocated inodes, file block maps and directory
//! entries. Checks backup geometry and descriptor locations, xattr storage,
//! link counts and directory reachability. Checksums are verified where
//! present. Reserved implementation inodes (except root and journal)
//! and journal contents are outside this pass. It never repairs or replays
//! a journal. Use e2fsck for a full offline check.

mod attrs;
mod backup;
mod links;

use super::constants::{self as k, feature as f};
use super::{
    GroupDesc, GroupState, Inode, Layout, Superblock, csum, dir, extent, group, htree, inode,
    layout,
};
use crate::block::BlockDevice;
use crate::fs::verify::{
    Collector, DiagCode as Code, Location, Truncation, VerifyOpts, VerifyReport,
};
use crate::{Error, Result};

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

/// Check the ext volume at offset zero. Invalid metadata is reported as
/// diagnostics. Device I/O errors are returned directly. Check
/// [`VerifyReport::is_clean`] as a truncated report is inconclusive.
pub fn verify(dev: &mut dyn BlockDevice, opts: &VerifyOpts) -> Result<VerifyReport> {
    verify_inner(dev, opts, None)
}

/// Extent-mapped inodes affected by a requested shrink. Collect during
/// the bounded verification walk instead of rescanning all inodes.
pub(super) struct Tail {
    pub cut: u64,
    pub inodes: Vec<(u32, u32, u32)>,
}

pub(super) fn verify_inner(
    dev: &mut dyn BlockDevice,
    opts: &VerifyOpts,
    tail: Option<&mut Tail>,
) -> Result<VerifyReport> {
    let mut c = Collector::new("ext", opts);
    let sb_loc = Location::structure("superblock").at_byte(k::SUPERBLOCK_OFFSET);
    if dev.total_size() < 2048 {
        c.error(
            Code::HeaderUnreadable,
            sb_loc,
            "device ends before the ext superblock",
        );
        return Ok(c.finish());
    }
    let mut raw = [0; k::SUPERBLOCK_SIZE];
    dev.read_at(k::SUPERBLOCK_OFFSET, &mut raw)?;
    let sb = match Superblock::decode(&raw) {
        Ok(sb) => sb,
        Err(e) => {
            c.error(Code::HeaderUnreadable, sb_loc, e.to_string());
            return Ok(c.finish());
        }
    };
    let has_journal = sb.feature_compat & f::COMPAT_HAS_JOURNAL != 0;
    c.report.fs = if sb.feature_incompat & f::INCOMPAT_EXTENTS != 0 {
        "ext4"
    } else if has_journal {
        "ext3"
    } else {
        "ext2"
    };
    let checksums = sb.feature_ro_compat & f::RO_COMPAT_METADATA_CSUM != 0;
    if checksums && le32(&raw, 1020) != csum::superblock(&raw) {
        c.error(
            Code::ChecksumMismatch,
            sb_loc,
            "superblock checksum mismatch",
        );
        return Ok(c.finish());
    }
    if sb.feature_incompat & f::INCOMPAT_RECOVER != 0
        || sb.feature_ro_compat & f::RO_COMPAT_ORPHAN_PRESENT != 0
    {
        c.error(
            Code::JournalNotEmpty,
            sb_loc,
            "journal recovery required before checking",
        );
        return Ok(c.finish());
    }
    if sb.state & k::FS_VALID == 0 {
        c.error(
            Code::VolumeDirty,
            sb_loc.clone(),
            "filesystem is not marked clean",
        );
    }
    if sb.state & 2 != 0 {
        c.error(
            Code::VolumeInconsistent,
            sb_loc.clone(),
            "filesystem has recorded errors",
        );
    }
    if sb.feature_incompat & !f::WRITABLE_INCOMPAT != 0
        || sb.feature_ro_compat & (f::RO_COMPAT_BIGALLOC | f::RO_COMPAT_SHARED_BLOCKS) != 0
        || (sb.feature_incompat & f::INCOMPAT_64BIT != 0 && le32(&raw, 0x150) != 0)
        || (checksums && raw[0x175] != 1)
    {
        c.error(
            Code::Unsupported,
            sb_loc,
            "unsupported ext features or block count above 32 bits",
        );
        return Ok(c.finish());
    }
    if sb.feature_ro_compat & !f::WRITABLE_RO_COMPAT != 0 {
        c.warn(
            Code::Unsupported,
            sb_loc.clone(),
            "additional read-only feature metadata is not verified",
        );
    }
    if sb.log_block_size > 6
        || sb.first_ino < k::FIRST_INO_DYNAMIC
        || sb.first_ino > sb.inodes_count.saturating_add(1)
        || sb.blocks_per_group == 0
        || sb.first_data_block != u32::from(sb.block_size() == 1024)
        || sb.first_data_block >= sb.blocks_count
        || sb.r_blocks_count > sb.blocks_count
        || (sb.feature_incompat & f::INCOMPAT_64BIT != 0
            && (le32(&raw, 0x154) != 0 || le32(&raw, 0x158) != 0 || sb.desc_size != 64))
    {
        c.error(
            Code::HeaderFieldInvalid,
            sb_loc,
            "invalid block or group geometry",
        );
        return Ok(c.finish());
    }
    c.report.stats.total_blocks = u64::from(sb.blocks_count);
    let bs = u64::from(sb.block_size());
    if u64::from(sb.blocks_count) * bs > dev.total_size() {
        c.error(
            Code::VolumeLargerThanDevice,
            sb_loc,
            "ext volume extends past the device",
        );
        return Ok(c.finish());
    }

    // Bound geometry before asking the shared layout and bitmap loaders
    // to allocate. Include both bitmaps, descriptors and the ownership map.
    let count = u64::from((sb.blocks_count - sb.first_data_block).div_ceil(sb.blocks_per_group));
    let map_bytes = u64::from(sb.blocks_count).div_ceil(8);
    let memory = map_bytes + count * (2 * bs + 512);
    if memory > opts.max_bitmap_bytes || memory > isize::MAX as u64 {
        c.report.truncate(Truncation::Memory);
        return Ok(c.finish());
    }
    if count * u64::from(sb.inodes_per_group) != u64::from(sb.inodes_count) {
        c.error(
            Code::CountMismatch,
            sb_loc,
            "inode count does not match group geometry",
        );
        return Ok(c.finish());
    }
    let mut layout = match layout::from_superblock_on(&sb, dev.total_size()) {
        Ok(layout) => layout,
        Err(e) => {
            c.error(Code::HeaderFieldInvalid, sb_loc, e.to_string());
            return Ok(c.finish());
        }
    };
    let nodes = count * 2 + u64::from(layout.gdt_blocks);
    if nodes > opts.max_nodes {
        c.report.truncate(Truncation::Nodes);
        return Ok(c.finish());
    }
    c.report.stats.nodes = nodes;
    // Check each group prefix before computing the complete list of
    // descriptor copies. A short last group may not fit those blocks.
    for (i, g) in layout.groups.iter().enumerate() {
        if layout.base_meta_blocks(i as u32) > g.end_block - g.start_block + 1 {
            c.error(
                Code::HeaderFieldInvalid,
                Location::structure("group-prefix").object(i as u64),
                "group cannot hold its own superblock and descriptor copies",
            );
            return Ok(c.finish());
        }
    }
    let mut gdt = match super::read_gdt(dev, &layout) {
        Ok(bytes) => bytes,
        Err(e @ Error::Io(_)) => return Err(e),
        Err(e) => {
            c.error(
                Code::HeaderFieldInvalid,
                Location::structure("group-descriptors"),
                e.to_string(),
            );
            return Ok(c.finish());
        }
    };
    let seed = csum::fs_seed(
        &sb.uuid,
        (sb.feature_incompat & f::INCOMPAT_CSUM_SEED != 0).then_some(sb.checksum_seed),
    );
    // Validate every pointer before load_group_states follows it. Flex
    // groups can place a bitmap or table outside the group it describes.
    for (i, g) in layout.groups.iter().enumerate() {
        let off = i * layout.desc_size;
        let d = &mut gdt[off..off + layout.desc_size];
        let loc = Location::structure("group-descriptor").object(i as u64);
        let stored = le16(d, 0x1e);
        d[0x1e..0x20].fill(0);
        let computed = if checksums {
            csum::group_desc(seed, i as u32, d)
        } else if sb.feature_ro_compat & f::RO_COMPAT_GDT_CSUM != 0 {
            csum::group_desc_crc16(&sb.uuid, i as u32, d)
        } else {
            stored
        };
        if computed != stored {
            c.error(
                Code::ChecksumMismatch,
                loc.clone(),
                "group descriptor checksum mismatch",
            );
        }
        let desc = GroupDesc::decode(d);
        if d.len() == 64 && d[32..44].iter().any(|&x| x != 0) {
            c.error(
                Code::ExtentOutOfRange,
                loc.clone(),
                "metadata pointer exceeds 32-bit volume",
            );
        }
        let flex = sb.feature_incompat & f::INCOMPAT_FLEX_BG != 0;
        let outside = |b: u32, len: u32| {
            b == 0
                || u64::from(b) + u64::from(len) > u64::from(sb.blocks_count)
                || (!flex && (b < g.start_block || b.saturating_add(len - 1) > g.end_block))
        };
        if outside(desc.block_bitmap, 1)
            || outside(desc.inode_bitmap, 1)
            || outside(desc.inode_table, layout.inode_table_blocks)
        {
            c.error(
                Code::BitmapInvalid,
                loc,
                "bitmap, inode table or group prefix outside valid range",
            );
        }
    }
    if c.report.error_count > 0 {
        return Ok(c.finish());
    }
    let groups = super::load_group_states(dev, &mut layout, &sb, &gdt)?;
    let mut walk = Walk {
        dev,
        c,
        sb,
        layout,
        groups,
        seed: checksums.then_some(seed),
        seen: vec![0; map_bytes as usize],
        links: links::Links::default(),
        shared_attrs: std::collections::BTreeMap::new(),
        names: Default::default(),
        name_bytes: 0,
        budget: 0,
        tail,
    };
    walk.bitmaps(&gdt);
    if walk.c.report.error_count == 0 {
        walk.backups(&gdt, seed)?;
    }
    if walk.c.report.is_complete()
        && walk.c.report.error_count == 0
        && walk.prepare_links(opts.max_bitmap_bytes - memory, opts.max_records)
    {
        walk.inodes(&gdt)?;
        if walk.c.report.is_complete() {
            walk.links.check(
                &mut walk.c,
                walk.sb.feature_ro_compat & f::RO_COMPAT_DIR_NLINK != 0,
            );
            for (block, remaining) in walk.shared_attrs {
                if remaining != 0 {
                    walk.c.error(
                        Code::LinkCountMismatch,
                        Location::structure("xattrs").blocks(block, 1),
                        "fewer references to xattr block than its header records",
                    );
                }
            }
        }
    }
    Ok(walk.c.finish())
}

struct Walk<'a> {
    dev: &'a mut dyn BlockDevice,
    c: Collector,
    sb: Superblock,
    layout: Layout,
    groups: Vec<GroupState>,
    seed: Option<u32>,
    seen: Vec<u8>,
    links: links::Links,
    shared_attrs: std::collections::BTreeMap<u64, u32>,
    // A directory can span many blocks (or two inline regions).
    names: std::collections::BTreeSet<Box<[u8]>>,
    name_bytes: u64,
    budget: u64,
    tail: Option<&'a mut Tail>,
}

fn free_bits(map: &[u8], count: u32) -> u64 {
    let bytes = (count / 8) as usize;
    let used: u64 = map[..bytes].iter().map(|b| u64::from(b.count_ones())).sum();
    let tail = (count / 8 * 8..count)
        .filter(|&bit| group::test_bit(map, bit))
        .count();
    u64::from(count) - used - tail as u64
}

fn padding_used(map: &[u8], count: u32) -> bool {
    let whole_bytes = count.div_ceil(8);
    (count..whole_bytes * 8).all(|b| group::test_bit(map, b))
        && map[whole_bytes as usize..].iter().all(|&b| b == 0xff)
}

fn desc_count(d: &[u8], lo: usize, hi: usize) -> u32 {
    let count = u32::from(le16(d, lo));
    if d.len() < 64 {
        count
    } else {
        count | (u32::from(le16(d, hi)) << 16)
    }
}

impl Walk<'_> {
    fn bitmaps(&mut self, gdt: &[u8]) {
        let mut free_inodes = 0;
        for i in 0..self.groups.len() {
            let g = self.layout.groups[i];
            let state = &self.groups[i];
            let off = i * self.layout.desc_size;
            let d = &gdt[off..off + self.layout.desc_size];
            let desc = state.desc;
            let flags = le16(d, 18);
            let loc = Location::structure("group-descriptor").object(i as u64);
            let blocks = g.end_block - g.start_block + 1;
            let free_blocks = free_bits(&state.block_bitmap, blocks);
            let free = free_bits(&state.inode_bitmap, self.sb.inodes_per_group);
            self.c.report.stats.free_blocks += free_blocks;
            free_inodes += free;
            let desc_blocks = desc_count(d, 12, 44);
            let desc_inodes = desc_count(d, 14, 46);
            if u64::from(desc_blocks) != free_blocks || u64::from(desc_inodes) != free {
                self.c.error(
                    Code::FreeCountMismatch, loc.clone(),
                    format!("bitmap has {free_blocks} free blocks and {free} free inodes, descriptor has {desc_blocks} and {desc_inodes}"),
                );
            }
            if !padding_used(&state.block_bitmap, blocks)
                || !padding_used(&state.inode_bitmap, self.sb.inodes_per_group)
            {
                self.c.error(
                    Code::BitmapInvalid,
                    loc.clone(),
                    "bits past the end of a group are free",
                );
            }
            if self.sb.feature_ro_compat & (f::RO_COMPAT_METADATA_CSUM | f::RO_COMPAT_GDT_CSUM) != 0
            {
                let ipg = self.sb.inodes_per_group;
                let used = super::last_set_bit(&state.inode_bitmap, ipg).map_or(0, |b| b + 1);
                if desc_count(d, 28, 50) > ipg - used {
                    self.c.error(
                        Code::BitmapInvalid,
                        loc,
                        "unused inode table tail contains a live inode",
                    );
                }
            }
            if let Some(seed) = self.seed {
                for (map, skip, len, off, name, block) in [
                    (
                        &state.block_bitmap,
                        group::BG_BLOCK_UNINIT,
                        self.sb.blocks_per_group,
                        24,
                        "block-bitmap",
                        desc.block_bitmap,
                    ),
                    (
                        &state.inode_bitmap,
                        group::BG_INODE_UNINIT,
                        self.sb.inodes_per_group,
                        26,
                        "inode-bitmap",
                        desc.inode_bitmap,
                    ),
                ] {
                    if flags & skip == 0 {
                        let crc = csum::bitmap(seed, &map[..(len / 8) as usize]);
                        if le16(d, off) != crc as u16
                            || (d.len() >= 64 && le16(d, off + 32) != (crc >> 16) as u16)
                        {
                            self.c.error(
                                Code::ChecksumMismatch,
                                Location::structure(name).blocks(block.into(), 1),
                                "bitmap checksum mismatch",
                            );
                        }
                    }
                }
            }
            for (block, count, name) in [
                (
                    g.start_block,
                    self.layout.base_meta_blocks(i as u32),
                    "group-prefix",
                ),
                (desc.block_bitmap, 1, "block-bitmap"),
                (desc.inode_bitmap, 1, "inode-bitmap"),
                (
                    desc.inode_table,
                    self.layout.inode_table_blocks,
                    "inode-table",
                ),
            ] {
                if count > 0 {
                    self.claim(block.into(), count, Location::structure(name), true);
                }
            }
        }
        if free_inodes != u64::from(self.sb.free_inodes_count)
            || self.c.report.stats.free_blocks != u64::from(self.sb.free_blocks_count)
        {
            self.c.error(
                Code::FreeCountMismatch,
                Location::structure("superblock"),
                "free inode or block totals disagree with bitmaps",
            );
        }
        if !self.allocated(k::INO_ROOT_DIR) {
            self.c.error(
                Code::RootMissing,
                Location::structure("inode-bitmap"),
                "root inode is free",
            );
        }
        for ino in 1..k::FIRST_INO_DYNAMIC {
            if !self.allocated(ino) {
                self.c.error(
                    Code::BitmapInvalid,
                    Location::structure("inode-bitmap").object(ino.into()),
                    "reserved inode is free",
                );
            }
        }
        if self.sb.feature_compat & f::COMPAT_HAS_JOURNAL != 0 {
            if self.sb.journal_inum == 0 {
                self.c.info(
                    Code::Unsupported,
                    Location::structure("journal"),
                    "external journal contents are not checked",
                );
            } else if !self.allocated(self.sb.journal_inum) {
                self.c.error(
                    Code::JournalInvalid,
                    Location::structure("journal"),
                    "journal inode is not allocated",
                );
            }
        }
    }

    fn allocated(&self, ino: u32) -> bool {
        if ino == 0 || ino > self.sb.inodes_count {
            return false;
        }
        let ipg = self.sb.inodes_per_group;
        let state = &self.groups[((ino - 1) / ipg) as usize];
        group::test_bit(&state.inode_bitmap, (ino - 1) % ipg)
    }

    // Check each physical block at most once, breaking on the first
    // overlap so repeating a large range cannot amplify the work.
    fn claim(&mut self, start: u64, len: u32, loc: Location, reserved: bool) -> bool {
        let loc = loc.blocks(start, u64::from(len));
        if start < u64::from(self.sb.first_data_block)
            || len == 0
            || start + u64::from(len) > u64::from(self.sb.blocks_count)
        {
            self.c
                .error(Code::ExtentOutOfRange, loc, "invalid block range");
            return false;
        }
        for block in start as u32..start as u32 + len {
            if group::test_bit(&self.seen, block) {
                self.c.error(
                    Code::ExtentOverlap,
                    loc,
                    format!("block {block} already claimed"),
                );
                return false;
            }
            group::set_bit(&mut self.seen, block);
            let b = block - self.sb.first_data_block;
            let group = &self.groups[(b / self.sb.blocks_per_group) as usize];
            if !group::test_bit(&group.block_bitmap, b % self.sb.blocks_per_group) {
                self.c.error(
                    if reserved {
                        Code::ReservedBlockFree
                    } else {
                        Code::BitmapMissingAllocation
                    },
                    loc,
                    format!("block {block} marked free"),
                );
                return false;
            }
        }
        true
    }

    fn inodes(&mut self, gdt: &[u8]) -> Result<()> {
        let bs = self.layout.block_size;
        let slots = bs / u32::from(self.sb.inode_size);
        let mut buf = vec![0; bs as usize];
        for i in 0..self.groups.len() {
            let desc = self.groups[i].desc;
            let mut cached = None;
            let mut dirs = 0;
            let end = super::last_set_bit(&self.groups[i].inode_bitmap, self.sb.inodes_per_group)
                .map_or(0, |b| b + 1);
            for index in 0..end {
                let ino = i as u32 * self.sb.inodes_per_group + index + 1;
                if !group::test_bit(&self.groups[i].inode_bitmap, index)
                    || (ino < self.sb.first_ino
                        && ino != k::INO_ROOT_DIR
                        && ino != self.sb.journal_inum)
                {
                    continue;
                }
                if !self.c.take_record() {
                    return Ok(());
                }
                let block = desc.inode_table + index / slots;
                if cached != Some(block) {
                    if !self.c.take_node() {
                        return Ok(());
                    }
                    self.dev
                        .read_at(u64::from(block) * u64::from(bs), &mut buf)?;
                    cached = Some(block);
                }
                let len = usize::from(self.sb.inode_size);
                let off = (index % slots) as usize * len;
                let slot = &mut buf[off..off + len];
                let item = Inode::decode(slot[..inode::INODE_BASE_SIZE].try_into().unwrap());
                let loc = Location::structure("inode").object(ino.into());
                if let Some(seed) = self.seed {
                    let lo = le16(slot, inode::CHECKSUM_LO_OFF);
                    let hi = inode::extra_isize_covers_checksum_hi(slot)
                        .then(|| le16(slot, inode::CHECKSUM_HI_OFF));
                    super::stamp_inode_checksum(seed, ino, item.generation, slot);
                    if le16(slot, inode::CHECKSUM_LO_OFF) != lo
                        || hi.is_some_and(|h| h != le16(slot, inode::CHECKSUM_HI_OFF))
                    {
                        self.c.error(
                            Code::ChecksumMismatch,
                            loc.clone(),
                            "inode checksum mismatch",
                        );
                    }
                }
                self.names.clear();
                self.budget += std::mem::take(&mut self.name_bytes);
                let kind = item.mode & k::S_IFMT;
                self.links.inode(ino, item.links_count, kind == k::S_IFDIR);
                let inline = self.attributes(ino, &item, slot)?;
                if !self.c.report.is_complete() {
                    return Ok(());
                }
                if ino == k::INO_ROOT_DIR && (kind != k::S_IFDIR || item.file_size() == 0) {
                    self.c
                        .error(Code::RootMissing, loc.clone(), "invalid root directory");
                }
                if kind == k::S_IFDIR {
                    dirs += 1;
                    self.c.report.stats.folders += 1;
                } else if ino >= self.sb.first_ino {
                    self.c.report.stats.files += 1;
                }
                if !matches!(
                    kind,
                    k::S_IFREG
                        | k::S_IFDIR
                        | k::S_IFLNK
                        | k::S_IFIFO
                        | k::S_IFCHR
                        | k::S_IFBLK
                        | k::S_IFSOCK
                ) || item.links_count == 0
                {
                    self.c.error(
                        Code::RecordInvalid,
                        loc.clone(),
                        "invalid inode type or zero links",
                    );
                }
                if item.flags & k::EXT4_INLINE_DATA_FL != 0 {
                    if self.sb.feature_incompat & f::INCOMPAT_INLINE_DATA == 0
                        || item.flags & k::EXT4_EXTENTS_FL != 0
                    {
                        self.c
                            .error(Code::RecordInvalid, loc, "invalid inline data flags");
                    } else if kind == k::S_IFDIR {
                        let body = extent::iblock_to_bytes(&item.block);
                        let parent = le32(&body, 0);
                        if !self.allocated(parent) || (ino == k::INO_ROOT_DIR && parent != ino) {
                            self.c.error(
                                Code::RecordInvalid,
                                loc.clone(),
                                "invalid inline directory parent",
                            );
                        }
                        self.links.entry(ino, ino, b".");
                        self.links.entry(ino, parent, b"..");
                        self.directory_entries(ino, loc.clone(), &body[4..], false);
                        if let Some(extra) = inline {
                            self.directory_entries(ino, loc, extra, false);
                        }
                    }
                    continue;
                }
                if item.flags & k::EXT4_EXTENTS_FL != 0
                    && self.sb.feature_incompat & f::INCOMPAT_EXTENTS == 0
                {
                    self.c.error(
                        Code::RecordInvalid,
                        loc,
                        "extent tree on volume without extents",
                    );
                    continue;
                }
                let ea_sectors = if item.file_acl == 0 {
                    0
                } else {
                    self.layout.block_size / 512
                };
                let mapped = matches!(kind, k::S_IFREG | k::S_IFDIR)
                    || (kind == k::S_IFLNK
                        && (item.file_size() > 60 || item.blocks_512 > ea_sectors));
                if mapped {
                    self.inode_map(ino, &item)?;
                    if !self.c.report.is_complete() {
                        return Ok(());
                    }
                }
            }
            let off = i * self.layout.desc_size;
            if dirs != desc_count(&gdt[off..off + self.layout.desc_size], 16, 48) {
                self.c.error(
                    Code::CountMismatch,
                    Location::structure("group-descriptor").object(i as u64),
                    "directory count disagrees with inode table",
                );
            }
        }
        Ok(())
    }

    fn inode_map(&mut self, ino: u32, item: &Inode) -> Result<()> {
        let mut owner = Owner {
            ino,
            item,
            end: 0,
            mapped: 0,
            highest: 0,
            runs: 0,
            nodes: 0,
        };
        if item.flags & k::EXT4_EXTENTS_FL != 0 {
            self.extents(&mut owner, &extent::iblock_to_bytes(&item.block), None)?;
            if let Some(tail) = &mut self.tail
                && owner.highest > tail.cut
                // Special files need format-specific updates when moved.
                // For example, orphan file checksums include block addresses.
                && self.links.contains(ino)
            {
                if self.budget < 32 {
                    self.c.report.truncate(Truncation::Memory);
                    return Ok(());
                }
                self.budget -= 32;
                tail.inodes.push((ino, owner.runs, owner.nodes));
            }
        } else {
            let mut logical = 0;
            for (i, &block) in item.block.iter().enumerate() {
                let depth = (i + 1).saturating_sub(k::N_DIRECT) as u32;
                if block != 0 {
                    self.indirect(&mut owner, block, depth, logical)?;
                }
                if !self.c.report.is_complete() {
                    return Ok(());
                }
                logical += u64::from(self.sb.block_size() / 4).pow(depth);
            }
        }
        if owner.is_dir()
            && self.c.report.is_complete()
            && owner.mapped * u64::from(self.sb.block_size()) != u64::from(item.size)
        {
            self.c.error(
                Code::ForkSizeMismatch,
                owner.loc("directory"),
                "directory size disagrees with mapped blocks",
            );
        }
        Ok(())
    }

    fn read_node(&mut self, block: u64) -> Result<Vec<u8>> {
        let mut buf = vec![0; self.layout.block_size as usize];
        self.dev
            .read_at(block * u64::from(self.layout.block_size), &mut buf)?;
        Ok(buf)
    }

    fn indirect(
        &mut self,
        owner: &mut Owner<'_>,
        block: u32,
        depth: u32,
        logical: u64,
    ) -> Result<()> {
        if !self.c.take_extent() {
            return Ok(());
        }
        if depth == 0 {
            return self.data(owner, logical, block.into(), 1);
        }
        if !self.claim(block.into(), 1, owner.loc("indirect"), false) || !self.c.take_node() {
            return Ok(());
        }
        let buf = self.read_node(block.into())?;
        let stride = u64::from(self.layout.block_size / 4).pow(depth - 1);
        for (i, entry) in buf.as_chunks::<4>().0.iter().enumerate() {
            let child = le32(entry, 0);
            if child != 0 {
                self.indirect(owner, child, depth - 1, logical + i as u64 * stride)?;
                if !self.c.report.is_complete() {
                    break;
                }
            }
        }
        Ok(())
    }

    fn extents(&mut self, owner: &mut Owner<'_>, bytes: &[u8], depth: Option<u16>) -> Result<()> {
        let loc = owner.loc("extent-tree");
        let h = match extent::decode_header(bytes) {
            Ok(h)
                if h.depth <= super::EXT4_MAX_EXTENT_DEPTH
                    && h.entries <= h.max
                    && h.max > 0
                    && 12 + usize::from(h.max) * 12 <= bytes.len()
                    && depth.is_none_or(|d| d == h.depth) =>
            {
                h
            }
            _ => {
                self.c.error(
                    Code::ForkExtentsInvalid,
                    loc,
                    "invalid extent header, depth or entry count",
                );
                return Ok(());
            }
        };
        if depth.is_some()
            && let Some(seed) = self.seed
        {
            let tail = 12 + usize::from(h.max) * 12;
            if tail + 4 > bytes.len()
                || le32(bytes, tail)
                    != csum::extent_tail(seed, owner.ino, owner.item.generation, &bytes[..tail])
            {
                self.c.error(
                    Code::ChecksumMismatch,
                    loc.clone(),
                    "extent node checksum mismatch",
                );
            }
        }
        let mut last_key = None;
        for entry in bytes[12..]
            .as_chunks::<12>()
            .0
            .iter()
            .take(usize::from(h.entries))
        {
            if !self.c.take_extent() {
                break;
            }
            let key = le32(entry, 0);
            if last_key.is_some_and(|prev| key <= prev) {
                self.c.error(
                    Code::ForkExtentsInvalid,
                    loc.clone(),
                    "unordered extent keys",
                );
            }
            last_key = Some(key);
            if h.depth == 0 {
                let run = extent::decode_leaf(entry);
                owner.highest = owner
                    .highest
                    .max(run.physical + u64::from(run.actual_len()));
                owner.runs += 1;
                self.data(
                    owner,
                    run.logical.into(),
                    run.physical,
                    run.actual_len().into(),
                )?;
            } else {
                let child = extent::decode_idx(entry).leaf;
                owner.highest = owner.highest.max(child + 1);
                owner.nodes += 1;
                if self.claim(child, 1, loc.clone(), false) && self.c.take_node() {
                    let bytes = self.read_node(child)?;
                    self.extents(owner, &bytes, Some(h.depth - 1))?;
                }
            }
            if !self.c.report.is_complete() {
                break;
            }
        }
        Ok(())
    }

    fn data(&mut self, owner: &mut Owner<'_>, logical: u64, start: u64, count: u32) -> Result<()> {
        if logical < owner.end || (owner.is_dir() && logical != owner.end) {
            self.c.error(
                Code::ForkExtentsInvalid,
                owner.loc("inode"),
                "overlapping logical blocks or a directory hole",
            );
        }
        owner.end = logical + u64::from(count);
        owner.mapped += u64::from(count);
        if self.claim(start, count, owner.loc("data"), false) && owner.is_dir() {
            for offset in 0..u64::from(count) {
                if !self.c.take_node() {
                    break;
                }
                let bytes = self.read_node(start + offset)?;
                self.directory(owner, logical + offset, start + offset, &bytes);
                if !self.c.report.is_complete() {
                    break;
                }
            }
        }
        Ok(())
    }

    fn directory(&mut self, owner: &Owner<'_>, logical: u64, block: u64, buf: &[u8]) {
        let loc = owner.loc("directory").blocks(block, 1);
        let mut entries = buf;
        let indexed = owner.item.flags & k::EXT4_INDEX_FL != 0;
        // HTree roots hide the index in "..". Interior index nodes
        // look like one unused directory entry spanning the entire block.
        let dx_node = indexed
            && logical != 0
            && le32(buf, 0) == 0
            && dir::decode_entry(buf, true).is_some_and(|e| e.rec_len == buf.len());
        if let Some(seed) = self.seed {
            let generation = owner.item.generation;
            let crc = if indexed && (logical == 0 || dx_node) {
                let off = if logical == 0 {
                    htree::DX_ROOT_HEADER_LEN
                } else {
                    htree::DX_NODE_HEADER_LEN
                };
                let count = usize::from(le16(buf, off + 2));
                let max = usize::from(le16(buf, off));
                if count == 0
                    || count > max
                    || off + max * htree::DX_ENTRY_LEN + htree::DX_TAIL_LEN > buf.len()
                {
                    self.c
                        .error(Code::RecordInvalid, loc, "invalid directory index count");
                    return;
                }
                htree::compute_dx_csum(
                    csum::raw_update,
                    seed,
                    owner.ino,
                    generation,
                    buf,
                    off,
                    count,
                )
            } else {
                let end = buf.len() - dir::CSUM_TAIL_LEN;
                if buf[end..end + 8] != [0, 0, 0, 0, 12, 0, 0, dir::DENT_CHECKSUM] {
                    self.c.error(
                        Code::RecordInvalid,
                        loc.clone(),
                        "invalid directory checksum tail",
                    );
                }
                entries = &buf[..end];
                csum::dir_block(seed, owner.ino, generation, entries)
            };
            if le32(buf, buf.len() - 4) != crc {
                self.c.error(
                    Code::ChecksumMismatch,
                    loc.clone(),
                    "directory checksum mismatch",
                );
            }
        }
        self.directory_entries(owner.ino, loc, entries, logical == 0);
    }

    fn directory_entries(&mut self, ino: u32, loc: Location, mut entries: &[u8], first: bool) {
        let mut dots = [false; 2];
        let typed = self.sb.feature_incompat & f::INCOMPAT_FILETYPE != 0;
        while !entries.is_empty() {
            if !self.c.take_record() {
                return;
            }
            let Some(entry) = dir::decode_entry(entries, typed) else {
                self.c
                    .error(Code::RecordInvalid, loc, "invalid directory record length");
                return;
            };
            if !entry.rec_len.is_multiple_of(4) {
                self.c
                    .error(Code::RecordInvalid, loc, "unaligned directory record");
                return;
            }
            entries = &entries[entry.rec_len..];
            if entry.inode == 0 {
                continue;
            }
            if !self.allocated(entry.inode) {
                self.c.error(
                    Code::OrphanRecord,
                    loc.clone(),
                    format!("entry references missing inode {}", entry.inode),
                );
            }
            if entry.name.is_empty()
                || entry.name.len() > 255
                || entry.name.contains(&0)
                || entry.name.contains(&b'/')
            {
                self.c
                    .error(Code::RecordInvalid, loc.clone(), "invalid entry name");
            }
            if matches!(entry.name, b"." | b"..") {
                let index = entry.name.len() - 1;
                if !first || dots[index] {
                    self.c.error(
                        Code::RecordInvalid,
                        loc.clone(),
                        "duplicate or misplaced dot entry",
                    );
                }
                dots[index] = if index == 0 {
                    entry.inode == ino
                } else {
                    ino != k::INO_ROOT_DIR || entry.inode == ino
                };
            } else {
                // Include tree-node and allocation overhead in the same
                // working-memory limit as the inode and link tables.
                let bytes = 64 + entry.name.len() as u64;
                if self.budget < bytes {
                    self.c.report.truncate(Truncation::Memory);
                    return;
                }
                if self.names.insert(entry.name.into()) {
                    self.budget -= bytes;
                    self.name_bytes += bytes;
                } else {
                    self.c.error(
                        Code::RecordInvalid,
                        loc.clone(),
                        format!(
                            "duplicate directory entry {:?}",
                            String::from_utf8_lossy(entry.name)
                        ),
                    );
                }
            }
            self.links.entry(ino, entry.inode, entry.name);
        }
        if first && dots != [true, true] {
            self.c.error(
                Code::RecordInvalid,
                loc,
                "missing or invalid '.' or '..' entry",
            );
        }
    }
}

struct Owner<'a> {
    ino: u32,
    item: &'a Inode,
    end: u64,
    mapped: u64,
    highest: u64,
    runs: u32,
    nodes: u32,
}

impl Owner<'_> {
    fn loc(&self, name: &'static str) -> Location {
        Location::structure(name).object(self.ino.into())
    }

    fn is_dir(&self) -> bool {
        self.item.mode & k::S_IFMT == k::S_IFDIR
    }
}
