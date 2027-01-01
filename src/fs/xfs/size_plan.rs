//! Content-fit size plan for the v5 XFS batch writer.
//!
//! File data and directories use extents, even for one-byte files and
//! empty directories. Only symlink contents can live in a local fork.
//! Track directory packing in insertion order and reserve alignment
//! space for each new inode chunk.

use std::collections::HashMap;

use super::dir::V5_DATA_HDR_SIZE;
use super::dir_build::{bests_per_free, entries_per_leaf, entry_record_len, fits_leaf};
use super::format::{
    AG0_METADATA_BLOCKS, INODE_CHUNK_ALIGN, XFS_BLOCKSIZE, XFS_INODES_PER_CHUNK, XFS_INODESIZE,
    XFS_INOPBLOCK, choose_agcount,
};
use super::inode::V3_CORE_SIZE;
use super::journal::DEFAULT_LOG_BLOCKS;
use crate::fs::{FsSizePlan, split_parent_name};

const BS: u64 = XFS_BLOCKSIZE as u64;
const LITERAL: usize = XFS_INODESIZE as usize - V3_CORE_SIZE;
const BLOCKS_PER_CHUNK: u64 = (XFS_INODES_PER_CHUNK / XFS_INOPBLOCK as u32) as u64;
const LOG_BLOCKS: u64 = DEFAULT_LOG_BLOCKS as u64;
/// Per-AG headroom for the AGFL and B+tree growth.
const AG_HEADROOM: u64 = 16;

struct Dir {
    entries: usize,
    blocks: usize,
    used: usize,
}

impl Default for Dir {
    fn default() -> Self {
        Self {
            entries: 2,
            blocks: 1,
            used: V5_DATA_HDR_SIZE + entry_record_len(1) + entry_record_len(2),
        }
    }
}

impl Dir {
    fn add(&mut self, name_len: usize) {
        let size = entry_record_len(name_len);
        if self.used + size > BS as usize {
            self.blocks += 1;
            self.used = V5_DATA_HDR_SIZE;
        }
        self.used += size;
        self.entries += 1;
    }

    fn allocation(&self) -> u64 {
        let bs = BS as usize;
        if self.blocks == 1 && self.used + self.entries * 8 + 8 <= bs {
            return 1;
        }
        // A promotion allocates a contiguous replacement. The initial
        // block may not be reusable in any of the new runs.
        let index = if fits_leaf(self.entries, self.blocks, bs) {
            1
        } else {
            1 + self.entries.div_ceil(entries_per_leaf(bs))
                + self.blocks.div_ceil(bests_per_free(bs))
        };
        (1 + self.blocks + index) as u64
    }
}

/// Size accumulator for a freshly formatted XFS image.
pub struct XfsSizePlan {
    /// inode count (entries); the root inode is added in `total_size`.
    inodes: u64,
    /// File data + remote-symlink blocks (size-independent).
    data_blocks: u64,
    /// Per-directory child accounting, keyed by directory path.
    dirs: HashMap<String, Dir>,
}

impl Default for XfsSizePlan {
    fn default() -> Self {
        Self::new()
    }
}

impl XfsSizePlan {
    #[must_use]
    pub fn new() -> Self {
        let mut dirs = HashMap::new();
        dirs.insert("/".to_string(), Dir::default()); // the root directory
        Self {
            inodes: 0,
            data_blocks: 0,
            dirs,
        }
    }

    /// Charge `path`'s parent directory for one child entry named `name`.
    fn charge_parent(&mut self, path: &str) {
        let (parent, name) = split_parent_name(path);
        let d = self.dirs.entry(parent.to_string()).or_default();
        d.add(name.len());
    }
}

impl FsSizePlan for XfsSizePlan {
    fn needs_link_lengths(&self) -> bool {
        true
    }

    fn add_dir(&mut self, path: &str) {
        self.charge_parent(path);
        self.inodes += 1;
        self.dirs.entry(path.to_string()).or_default();
    }

    fn add_file(&mut self, path: &str, len: u64) {
        self.charge_parent(path);
        self.inodes += 1;
        self.data_blocks += len.div_ceil(BS);
    }

    fn add_symlink(&mut self, path: &str, target: &str) {
        self.charge_parent(path);
        self.inodes += 1;
        if target.len() > LITERAL {
            self.data_blocks += (target.len() as u64).div_ceil(BS);
        }
    }

    fn add_device(&mut self, path: &str) {
        self.charge_parent(path);
        self.inodes += 1; // device nodes are inode-only
    }

    fn total_size(&self) -> u64 {
        let dir_blocks: u64 = self.dirs.values().map(Dir::allocation).sum();
        // Root plus the two realtime metadata inodes occupy the first chunk.
        let chunks = (self.inodes + 3).div_ceil(XFS_INODES_PER_CHUNK as u64);
        let inode_blocks =
            chunks * BLOCKS_PER_CHUNK + (chunks - 1) * u64::from(INODE_CHUNK_ALIGN - 1);
        let content = LOG_BLOCKS + inode_blocks + dir_blocks + self.data_blocks;

        // Resolve the AG-count fixed point: per-AG static metadata scales with
        // the volume size, which depends on the AG count.
        let mut total_blocks = content + AG0_METADATA_BLOCKS as u64 + AG_HEADROOM;
        for _ in 0..8 {
            let agcount = u64::from(choose_agcount(total_blocks * BS));
            let ag_overhead = agcount * (AG0_METADATA_BLOCKS as u64 + AG_HEADROOM);
            let next = content + ag_overhead;
            if next <= total_blocks {
                break;
            }
            total_blocks = next;
        }
        total_blocks * BS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_is_log_plus_root_overhead() {
        let p = XfsSizePlan::new();
        // log(512) + root inode chunk(8) + 1 AG (8 + headroom).
        let blocks = p.total_size() / BS;
        assert!(blocks >= LOG_BLOCKS + BLOCKS_PER_CHUNK);
        assert!(blocks < LOG_BLOCKS + 64); // small, single-AG
    }

    #[test]
    fn small_files_allocate_one_block_each() {
        let mut p = XfsSizePlan::new();
        for i in 0..10 {
            p.add_file(&format!("/f{i}"), 100);
        }
        p.add_file("/empty", 0);
        assert_eq!(p.data_blocks, 10);
    }

    #[test]
    fn large_file_adds_extent_blocks() {
        let mut p = XfsSizePlan::new();
        p.add_file("/big", 1_000_000);
        assert_eq!(p.data_blocks, 1_000_000u64.div_ceil(BS));
    }

    #[test]
    fn many_children_force_block_dir() {
        let mut p = XfsSizePlan::new();
        for i in 0..500 {
            p.add_file(&format!("/longish_name_{i:03}"), 10);
        }
        assert!(p.dirs["/"].allocation() > 1);
    }

    #[test]
    fn planned_image_fits_tiny_files_and_empty_directories() {
        use crate::block::MemoryBackend;
        use crate::fs::xfs::{FormatOpts, format};
        let mut plan = XfsSizePlan::default();
        for i in 0..768 {
            plan.add_file(&format!("/f{i}"), 1);
            plan.add_dir(&format!("/d{i}"));
        }
        let mut dev = MemoryBackend::new(plan.total_size());
        let mut xfs = format(&mut dev, &FormatOpts::default()).unwrap();
        let root = xfs.superblock().rootino;
        for i in 0..768 {
            xfs.add_file(
                &mut dev,
                root,
                &format!("f{i}"),
                Default::default(),
                1,
                &mut &b"a"[..],
            )
            .unwrap();
            xfs.add_dir(&mut dev, root, &format!("d{i}"), Default::default())
                .unwrap();
        }
        xfs.flush_writes(&mut dev).unwrap();
        assert_eq!(xfs.list_path(&mut dev, "/").unwrap().len(), 1538);
    }
}
