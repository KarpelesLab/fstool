//! APFS container space accounting for the mounted checkpoint.
//!
//! The space manager is an ephemeral object. Resolve its physical address
//! through the checkpoint's maps only when a caller requests capacity.
//! A listing or file read does not need to load these blocks.

use super::{ContainerCtx, ObjPhys, checksum, obj, spaceman, write};
use crate::block::BlockDevice;

#[derive(Debug)]
pub(super) struct SpaceQuery {
    desc_base: u64,
    desc_blocks: u32,
    desc_index: u32,
    desc_len: u32,
    xid: u64,
    sm_oid: u64,
    writer_end: Option<u64>,
    cached: Option<u64>,
}

impl SpaceQuery {
    pub(super) fn new(ctx: &ContainerCtx) -> Self {
        let sb = &ctx.live_sb;
        let bytes = &ctx.live_sb_block;
        // Our single-volume checkpoint writer keeps the format-time
        // space manager. It appends all new allocations contiguously,
        // ending at the container omap root. Account for the entire
        // prefix including blocks held by previous checkpoints.
        let writer_layout = sb.xp_desc_base == write::CHKMAP_PADDR
            && sb.xp_desc_blocks == write::XP_DESC_BLOCKS
            && bytes[120..128] == write::SPACEMAN_PADDR.to_le_bytes()
            && bytes[144..148] == 0u32.to_le_bytes()
            && bytes[148..152] == 2u32.to_le_bytes()
            && sb.fs_oid.iter().filter(|&&id| id != 0).count() == 1;
        Self {
            desc_base: sb.xp_desc_base,
            desc_blocks: sb.xp_desc_blocks,
            desc_index: sb.xp_desc_index,
            desc_len: sb.xp_desc_len,
            xid: sb.obj.xid,
            sm_oid: u64::from_le_bytes(bytes[152..160].try_into().unwrap()),
            writer_end: writer_layout.then(|| ctx.omap_root_paddr.saturating_add(1)),
            cached: None,
        }
    }

    pub(super) fn free(&mut self, dev: &mut dyn BlockDevice, bs: u32, blocks: u64) -> Option<u64> {
        if let Some(free) = self.cached {
            return Some(free);
        }
        if self.desc_len < 2
            || self.desc_len > self.desc_blocks
            || self.desc_index >= self.desc_blocks
            || self.desc_base.checked_add(u64::from(self.desc_blocks))? > blocks
        {
            return None;
        }
        let mut buf = vec![0u8; bs as usize];
        for i in 0..self.desc_len - 1 {
            let slot = (u64::from(self.desc_index) + u64::from(i)) % u64::from(self.desc_blocks);
            let off = (self.desc_base + slot).checked_mul(u64::from(bs))?;
            dev.read_at(off, &mut buf).ok()?;
            let header = ObjPhys::decode(&buf).ok()?;
            if header.obj_type() != obj::OBJECT_TYPE_CHECKPOINT_MAP
                || header.xid != self.xid
                || !checksum::verify(&buf)
            {
                return None;
            }
            let n = u32::from_le_bytes(buf[36..40].try_into().unwrap()) as usize;
            let entries = buf[40..].as_chunks::<40>().0.get(..n)?;
            let Some(sm) = entries.iter().find(|entry| {
                let kind = u32::from_le_bytes(entry[..4].try_into().unwrap());
                kind & obj::OBJECT_TYPE_MASK == spaceman::OBJECT_TYPE_SPACEMAN
                    && entry[24..32] == self.sm_oid.to_le_bytes()
            }) else {
                continue;
            };
            let object_size = u32::from_le_bytes(sm[8..12].try_into().unwrap());
            let paddr = u64::from_le_bytes(sm[32..40].try_into().unwrap());
            if paddr >= blocks || object_size < bs {
                return None;
            }
            dev.read_at(paddr.checked_mul(u64::from(bs))?, &mut buf)
                .ok()?;
            let sm = ObjPhys::decode(&buf).ok()?;
            if sm.obj_type() != spaceman::OBJECT_TYPE_SPACEMAN
                || sm.oid != self.sm_oid
                || sm.xid > self.xid
                || (object_size == bs && !checksum::verify(&buf))
                || buf[32..36] != bs.to_le_bytes()
                || buf[48..56] != blocks.to_le_bytes()
            {
                return None;
            }
            let mut free = u64::from_le_bytes(buf[72..80].try_into().unwrap());
            if free > blocks {
                return None;
            }
            if let Some(end) = self.writer_end
                && paddr == write::SPACEMAN_PADDR
            {
                free = free.min(blocks.checked_sub(end)?);
            }
            self.cached = Some(free);
            return Some(free);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;
    use crate::fs::Filesystem;
    use crate::fs::apfs::{Apfs, counting::CountingDev};

    #[test]
    fn accounting_survives_reopen_and_checkpoint_wrap() {
        for bs in [4096, 8192] {
            let blocks = 1024;
            let mut dev = MemoryBackend::new(blocks * u64::from(bs));
            let mut fs = Apfs::format(&mut dev, blocks, bs, "Volume").unwrap();
            assert_eq!(fs.statfs(&mut dev).unwrap().blocks, 0);
            fs.flush(&mut dev).unwrap();
            let mut before = fs.statfs(&mut dev).unwrap();
            assert_eq!(before.block_size, bs);
            assert_eq!(before.blocks, blocks);
            assert!(before.blocks_free > 0 && before.blocks_free < blocks);
            let mut writer = Apfs::open_writable(&mut dev).unwrap();
            assert_eq!(before, writer.statfs(&mut dev).unwrap());
            for i in 0..20 {
                writer
                    .create_file_at(&mut dev, &format!("/file{i}"), &[1; 4097], 0o644, 0)
                    .unwrap();
                let after = writer.statfs(&mut dev).unwrap();
                assert!(after.blocks_free < before.blocks_free);
                assert_eq!(after.blocks_free, after.blocks_avail);
                let mut reopened = Apfs::open(&mut dev).unwrap();
                assert_eq!(after, reopened.statfs(&mut dev).unwrap());
                before = after;
            }
        }
    }

    #[test]
    fn space_manager_is_looked_up_lazily_and_cached() {
        let mut dev = CountingDev::new(MemoryBackend::new(128 * 4096));
        let mut fs = Apfs::format(&mut dev, 128, 4096, "Volume").unwrap();
        fs.flush(&mut dev).unwrap();
        let counters = dev.counters();
        let before = counters.reads();
        let stats = fs.statfs(&mut dev).unwrap();
        assert_eq!(stats.blocks, 128);
        assert_eq!(counters.reads() - before, 2);
        assert_eq!(stats, fs.statfs(&mut dev).unwrap());
        assert_eq!(counters.reads() - before, 2);
    }

    #[test]
    fn read_follows_a_relocated_space_manager() {
        let mut dev = MemoryBackend::new(128 * 4096);
        let mut fs = Apfs::format(&mut dev, 128, 4096, "Vol").unwrap();
        fs.flush(&mut dev).unwrap();
        let mut block = [0; 4096];
        dev.read_at(write::SPACEMAN_PADDR * 4096, &mut block)
            .unwrap();
        block[72..80].copy_from_slice(&40u64.to_le_bytes());
        let sum = checksum::fletcher64(&block);
        block[..8].copy_from_slice(&sum.to_le_bytes());
        dev.write_at(70 * 4096, &block).unwrap();
        dev.read_at(write::CHKMAP_PADDR * 4096, &mut block).unwrap();
        block[72..80].copy_from_slice(&70u64.to_le_bytes());
        let sum = checksum::fletcher64(&block);
        block[..8].copy_from_slice(&sum.to_le_bytes());
        dev.write_at(write::CHKMAP_PADDR * 4096, &block).unwrap();
        let mut reader = Apfs::open(&mut dev).unwrap();
        assert_eq!(reader.statfs(&mut dev).unwrap().blocks_free, 40);
    }

    #[test]
    fn missing_mapping_does_not_invent_free_space() {
        let mut dev = MemoryBackend::new(128 * 4096);
        let mut fs = Apfs::format(&mut dev, 128, 4096, "Vol").unwrap();
        fs.flush(&mut dev).unwrap();
        dev.write_at(write::CHKMAP_PADDR * 4096, &[0; 4096])
            .unwrap();
        let mut reader = Apfs::open(&mut dev).unwrap();
        assert_eq!(reader.statfs(&mut dev).unwrap().blocks, 0);
    }
}
