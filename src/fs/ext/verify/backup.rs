//! Backup headers and descriptor blocks may retain old mount-time
//! counters. Check their own checksums and the stable layout fields.

use super::{Code, Location, Result, Superblock, Walk, csum, f, k, le16, le32};

impl Walk<'_> {
    pub(super) fn backups(&mut self, gdt: &[u8], seed: u32) -> Result<()> {
        let bs = u64::from(self.sb.block_size());
        for (i, group) in self.layout.groups.iter().enumerate().skip(1) {
            if !group.has_superblock {
                continue;
            }
            if !self.c.take_node() {
                return Ok(());
            }
            let at = u64::from(group.start_block) * bs;
            let loc = Location::structure("backup-superblock")
                .at_byte(at)
                .object(i as u64);
            let mut raw = [0; k::SUPERBLOCK_SIZE];
            self.dev.read_at(at, &mut raw)?;
            let Ok(copy) = Superblock::decode(&raw) else {
                self.c.error(
                    Code::AlternateHeaderMissing,
                    loc,
                    "invalid backup superblock",
                );
                continue;
            };
            if self.seed.is_some() && le32(&raw, 1020) != csum::superblock(&raw) {
                self.c.error(
                    Code::ChecksumMismatch,
                    loc.clone(),
                    "backup superblock checksum mismatch",
                );
            }
            if copy.uuid != self.sb.uuid
                || copy.blocks_count != self.sb.blocks_count
                || copy.inodes_count != self.sb.inodes_count
                || copy.inode_size != self.sb.inode_size
                || copy.log_block_size != self.sb.log_block_size
                || copy.first_data_block != self.sb.first_data_block
                || copy.inodes_per_group != self.sb.inodes_per_group
                || copy.blocks_per_group != self.sb.blocks_per_group
                || copy.group_desc_size() != self.sb.group_desc_size()
                || copy.block_group_nr != i as u16
                || copy.first_meta_bg() != self.sb.first_meta_bg()
            {
                self.c.error(
                    Code::AlternateHeaderMismatch,
                    loc,
                    "backup geometry or UUID differs from the primary",
                );
            }
        }
        let size = self.layout.desc_size;
        let mut buf = vec![0; bs as usize];
        for i in 0..self.layout.gdt_blocks {
            for block in self.layout.gdt_block_locations(i).into_iter().skip(1) {
                if !self.c.take_node() {
                    return Ok(());
                }
                self.dev.read_at(u64::from(block) * bs, &mut buf)?;
                for (slot, d) in buf.chunks_exact_mut(size).enumerate() {
                    let group = i as usize * self.layout.descs_per_block() as usize + slot;
                    if group >= self.groups.len() {
                        break;
                    }
                    if !self.c.take_record() {
                        return Ok(());
                    }
                    let loc = Location::structure("backup-group-descriptor")
                        .blocks(block.into(), 1)
                        .object(group as u64);
                    let primary = &gdt[group * size..][..size];
                    if d[..12] != primary[..12] || (size == 64 && d[32..44] != primary[32..44]) {
                        self.c.error(
                            Code::AlternateHeaderMismatch,
                            loc.clone(),
                            "backup group metadata addresses differ from the primary",
                        );
                    }
                    let stored = le16(d, 30);
                    d[30..32].fill(0);
                    let computed = if self.seed.is_some() {
                        csum::group_desc(seed, group as u32, d)
                    } else if self.sb.feature_ro_compat & f::RO_COMPAT_GDT_CSUM != 0 {
                        csum::group_desc_crc16(&self.sb.uuid, group as u32, d)
                    } else {
                        stored
                    };
                    if stored != computed {
                        self.c.error(
                            Code::ChecksumMismatch,
                            loc,
                            "backup group descriptor checksum mismatch",
                        );
                    }
                }
            }
        }
        Ok(())
    }
}
