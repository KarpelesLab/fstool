//! F2FS sizing uses the writer's hash buckets, indirect addressing and
//! metadata geometry. Node and data logs each need space for their own
//! partial segment in addition to the four idle current segments.

use std::collections::{BTreeMap, HashMap};

use super::constants::{ADDRS_PER_BLOCK, ADDRS_PER_INODE, F2FS_BLKSIZE, NIDS_PER_BLOCK};
use super::dir::{INLINE_DENTRY_NR, f2fs_dentry_hash};
use super::format::{FormatOpts, main_floor, metadata_segments};
use super::write::{MAX_INLINE_DATA, insert_dentry};
use crate::fs::{FsSizePlan, split_parent_name};

const BLOCK: u64 = F2FS_BLKSIZE as u64;

struct Dir {
    blocks: BTreeMap<u64, (Vec<()>, usize)>,
}

impl Default for Dir {
    fn default() -> Self {
        // The first two slots of data block zero hold "." and "..".
        Self {
            blocks: BTreeMap::from([(0, (Vec::new(), 2))]),
        }
    }
}

/// Size accumulator for a fresh F2FS image.
pub struct F2fsSizePlan {
    bps: u32,
    section: u32,
    node_blocks: u64,
    data_blocks: u64,
    dirs: HashMap<String, Dir>,
}

impl Default for F2fsSizePlan {
    fn default() -> Self {
        Self::new()
    }
}

impl F2fsSizePlan {
    #[must_use]
    pub fn new() -> Self {
        Self::with_options(&FormatOpts::default())
    }

    #[must_use]
    pub fn with_options(opts: &FormatOpts) -> Self {
        Self {
            bps: 1 << opts.log_blocks_per_seg.clamp(1, 9),
            section: opts.segs_per_sec.max(1),
            node_blocks: 1,
            data_blocks: 0,
            dirs: HashMap::from([("/".to_string(), Dir::default())]),
        }
    }

    fn charge_parent(&mut self, path: &str) {
        let (parent, name) = split_parent_name(path);
        let d = self.dirs.entry(parent.to_string()).or_default();
        // Invalid names or an impossible hash depth are reported by the writer.
        let _ = insert_dentry(
            &mut d.blocks,
            f2fs_dentry_hash(name.as_bytes()),
            name.len(),
            (),
        );
    }

    /// Count the direct nodes, then the indirect nodes above the two
    /// direct pointers and the double-indirect node above those.
    fn indirect_nodes(data: u64) -> u64 {
        let direct = data
            .saturating_sub(ADDRS_PER_INODE as u64)
            .div_ceil(ADDRS_PER_BLOCK as u64);
        let indirect = direct.saturating_sub(2).div_ceil(NIDS_PER_BLOCK as u64);
        direct + indirect + u64::from(indirect > 2)
    }

    fn dir_data_blocks(d: &Dir) -> u64 {
        if d.blocks.len() == 1 && d.blocks[&0].1 <= INLINE_DENTRY_NR {
            0
        } else {
            d.blocks.len() as u64
        }
    }
}

impl FsSizePlan for F2fsSizePlan {
    fn needs_link_lengths(&self) -> bool {
        true
    }

    fn add_dir(&mut self, path: &str) {
        self.charge_parent(path);
        self.node_blocks += 1;
        self.dirs.entry(path.to_string()).or_default();
    }

    fn add_file(&mut self, path: &str, len: u64) {
        self.charge_parent(path);
        self.node_blocks += 1;
        if len > MAX_INLINE_DATA as u64 {
            let d = len.div_ceil(BLOCK);
            self.data_blocks += d;
            self.node_blocks += Self::indirect_nodes(d);
        }
    }

    fn add_symlink(&mut self, path: &str, _target: &str) {
        // The writer accepts only inline symlink targets.
        self.charge_parent(path);
        self.node_blocks += 1;
    }

    fn add_device(&mut self, path: &str) {
        self.charge_parent(path);
        self.node_blocks += 1; // inode-only
    }

    fn total_size(&self) -> u64 {
        let mut data = self.data_blocks;
        let mut nodes = self.node_blocks;
        for dir in self.dirs.values() {
            let blocks = Self::dir_data_blocks(dir);
            data += blocks;
            if blocks > 0 {
                // Charge index nodes through the highest occupied hash
                // bucket, even when earlier buckets have holes.
                nodes += Self::indirect_nodes(dir.blocks.last_key_value().unwrap().0 + 1);
            }
        }
        let bps = u64::from(self.bps);
        let section = u64::from(self.section);
        let main = (6 + nodes / bps + data / bps)
            .max(5 + (nodes + data).div_ceil(bps))
            .max(u64::from(main_floor(self.bps)));
        let main = main.div_ceil(section) * section;
        let mut segments = main;
        loop {
            let Ok(count) = u32::try_from(segments) else {
                return u64::MAX;
            };
            let meta: u32 = metadata_segments(count, self.bps).iter().sum();
            let required = main + u64::from(meta);
            if required <= segments {
                return (2 + segments * bps).max(64) * BLOCK;
            }
            segments = required;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_is_meta_plus_floor() {
        let p = F2fsSizePlan::new();
        assert_eq!(p.total_size(), (2 + 16 * 512) * BLOCK);
    }

    #[test]
    fn small_files_and_dirs_inline() {
        let mut p = F2fsSizePlan::new();
        for i in 0..50 {
            p.add_file(&format!("/f{i}"), 100);
        }
        assert_eq!(p.data_blocks, 0);
        assert_eq!(F2fsSizePlan::dir_data_blocks(p.dirs.get("/").unwrap()), 0);
    }

    #[test]
    fn large_file_adds_data_and_indirect_nodes() {
        let mut p = F2fsSizePlan::new();
        // 8 MiB file → 2048 data blocks > 923 inline → direct node(s).
        p.add_file("/big", 8 * 1024 * 1024);
        assert_eq!(p.data_blocks, (8 * 1024 * 1024u64).div_ceil(BLOCK));
        assert!(p.node_blocks > 2); // root + inode + indirect
    }

    #[test]
    fn big_directory_needs_dentry_blocks() {
        let mut p = F2fsSizePlan::new();
        for i in 0..300 {
            p.add_file(&format!("/file_{i:04}"), 10);
        }
        assert!(F2fsSizePlan::dir_data_blocks(p.dirs.get("/").unwrap()) > 0);
    }

    #[test]
    fn two_slot_names_and_inline_boundary_match_the_writer() {
        let mut p = F2fsSizePlan::new();
        for i in 0..90 {
            p.add_file(&format!("/name-{i:04}"), MAX_INLINE_DATA as u64);
        }
        assert_eq!(F2fsSizePlan::dir_data_blocks(&p.dirs["/"]), 0);
        p.add_file("/name-0090", MAX_INLINE_DATA as u64 + 1);
        assert_eq!(F2fsSizePlan::dir_data_blocks(&p.dirs["/"]), 1);
        assert_eq!(p.data_blocks, 1);
    }

    #[test]
    fn tables_and_sections_scale_with_geometry() {
        for log in [2, 3, 6, 9] {
            let opts = FormatOpts {
                log_blocks_per_seg: log,
                segs_per_sec: 3,
                ..Default::default()
            };
            let mut plan = F2fsSizePlan::with_options(&opts);
            plan.add_file("/big", 2 << 30);
            let g = super::super::format::plan_geometry(plan.total_size() / BLOCK, &opts).unwrap();
            assert_eq!(g.segment_count_main % 3, 0);
            assert!(g.segment_count_ssa * g.blocks_per_seg >= g.segment_count_main);
            assert!(g.segment_count_sit / 2 * g.blocks_per_seg * 55 >= g.segment_count_main);
        }
    }
}
