//! Geometry for a freshly built, single-volume APFS image.
//!
//! The writer allocates each nonempty file in one rounded extent.
//! Its record order is by inode, then record type, then child name.
//! Reproduce this order using lengths only, including separator keys
//! at each tree level, so planning never reads a file body.

use super::ApfsFormatOpts;
use super::jrec::J_INODE_VAL_FIXED_SIZE;
use super::write::{self, APFS_SYMLINK_XATTR, NodeSpace};
use crate::fs::{FsSizePlan, split_parent_name};
use std::collections::HashMap;

#[derive(Debug)]
enum Entry {
    Directory(Vec<String>),
    File { has_extent: bool },
    Symlink(usize),
}

/// Content-fit planner for the APFS factory. Feed entries in creation
/// order. Directories must precede their children.
#[derive(Debug)]
pub struct ApfsSizePlan {
    block_size: u32,
    explicit_blocks: u64,
    data_blocks: u64,
    directories: HashMap<String, usize>,
    entries: Vec<Entry>,
}

impl ApfsSizePlan {
    /// An empty volume with the formatter's root and private directory.
    /// Invalid block sizes are rejected before any size arithmetic.
    pub fn new(options: &ApfsFormatOpts) -> crate::Result<Self> {
        write::check_block_size(options.block_size)?;
        Ok(Self {
            block_size: options.block_size,
            explicit_blocks: options.total_blocks,
            data_blocks: 0,
            directories: HashMap::from([("/".to_owned(), 0)]),
            entries: vec![Entry::Directory(Vec::new()), Entry::Directory(Vec::new())],
        })
    }

    fn add(&mut self, path: &str, entry: Entry) {
        let (parent, name) = split_parent_name(path);
        let dir = self.directories.get(parent).copied().unwrap_or(0);
        if let Entry::Directory(children) = &mut self.entries[dir] {
            children.push(name.to_owned());
        }
        if matches!(entry, Entry::Directory(_)) {
            self.directories.insert(path.to_owned(), self.entries.len());
        }
        self.entries.push(entry);
    }

    fn metadata_blocks(&self) -> u64 {
        let bs = self.block_size as usize;
        let mut files = Tree::new(bs);
        let mut refs = Tree::new(bs);
        files.directory_record("private-dir");
        files.directory_record("root");
        for entry in &self.entries {
            match entry {
                Entry::Directory(children) => {
                    files.record(8, J_INODE_VAL_FIXED_SIZE);
                    let mut names: Vec<_> = children.iter().collect();
                    names.sort_unstable();
                    for name in names {
                        files.directory_record(name);
                    }
                }
                Entry::Symlink(len) => {
                    files.record(8, J_INODE_VAL_FIXED_SIZE);
                    // System-owned embedded xattr, including both NULs.
                    files.record(11 + APFS_SYMLINK_XATTR.len(), 5 + len);
                }
                Entry::File { has_extent } => {
                    // Inode plus xfield header and j_dstream_t. Even
                    // empty files receive a DSTREAM_ID record.
                    files.record(8, J_INODE_VAL_FIXED_SIZE + 48);
                    files.record(8, 4);
                    if *has_extent {
                        files.record(16, 24);
                        refs.record(8, 20);
                    }
                }
            }
        }
        let fs_nodes = files.nodes();
        let mut level = fs_nodes.div_ceil(write::omap_capacity(bs, true) as u64);
        let mut map_nodes = level;
        while level > 1 {
            level = level.div_ceil(write::omap_capacity(bs, false) as u64);
            map_nodes += level;
        }
        // One snapshot metadata root and one container object map leaf.
        fs_nodes + refs.nodes() + map_nodes + 2
    }
}

impl FsSizePlan for ApfsSizePlan {
    fn add_dir(&mut self, path: &str) {
        self.add(path, Entry::Directory(Vec::new()));
    }

    fn add_file(&mut self, path: &str, len: u64) {
        self.data_blocks = self
            .data_blocks
            .saturating_add(len.div_ceil(u64::from(self.block_size)));
        self.add(
            path,
            Entry::File {
                has_extent: len > 0,
            },
        );
    }

    fn needs_link_lengths(&self) -> bool {
        true
    }

    fn add_symlink(&mut self, path: &str, target: &str) {
        self.add(path, Entry::Symlink(target.len()));
    }

    fn add_device(&mut self, _path: &str) {
        // The fresh writer does not create device nodes.
    }

    fn total_size(&self) -> u64 {
        self.layout(false)
    }

    fn default_size(&self) -> u64 {
        self.layout(true)
    }
}

impl ApfsSizePlan {
    fn layout(&self, editable: bool) -> u64 {
        let bs = u64::from(self.block_size);
        if self.explicit_blocks != 0 {
            return self.explicit_blocks.saturating_mul(bs);
        }
        // The checkpoint data area and the space manager's internal
        // pool both depend on the final geometry. Iterate upwards to
        // the first size containing the reserved prefix and all data.
        let metadata = self.metadata_blocks();
        // An edit writes new trees while the previous ones are live.
        // Budget one copy and 1 MiB for small additions and node splits.
        let spare = if editable {
            metadata + (1 << 20) / bs
        } else {
            0
        };
        let used = self
            .data_blocks
            .saturating_add(metadata)
            .saturating_add(spare);
        let mut blocks = used.max(write::MIN_BLOCKS);
        loop {
            let required = used.saturating_add(write::data_start(blocks, self.block_size));
            if required <= blocks {
                return blocks.saturating_mul(bs);
            }
            blocks = required;
        }
    }
}

/// Only the length of the first key in a group is needed at the next level.
struct Tree {
    bs: usize,
    space: NodeSpace,
    first_keys: Vec<usize>,
}

impl Tree {
    fn new(bs: usize) -> Self {
        Self {
            bs,
            space: NodeSpace::new(write::leaf_payload_capacity(bs)),
            first_keys: Vec::new(),
        }
    }

    fn record(&mut self, key: usize, value: usize) {
        if self.space.starts_node(key + value) {
            self.first_keys.push(key);
        }
    }

    fn directory_record(&mut self, name: &str) {
        self.record(11 + name.len(), 18);
    }

    fn nodes(mut self) -> u64 {
        let mut nodes = self.first_keys.len().max(1) as u64;
        while self.first_keys.len() > 1 {
            let mut parent = Self::new(self.bs);
            for &key in &self.first_keys {
                parent.record(key, 8);
            }
            if parent.first_keys.len() == self.first_keys.len() {
                // The writer will reject oversized separator keys.
                break;
            }
            nodes += parent.first_keys.len() as u64;
            self = parent;
        }
        nodes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;
    use crate::fs::{FileMeta, Filesystem, FilesystemFactory, apfs::Apfs};
    use std::path::Path;

    #[test]
    fn planned_volume_matches_written_blocks_at_all_block_sizes() {
        for block_size in [4096, 8192, 16384, 32768, 65536] {
            let opts = ApfsFormatOpts {
                block_size,
                ..Default::default()
            };
            let mut plan = ApfsSizePlan::new(&opts).unwrap();
            assert_eq!(plan.total_size(), 64 * u64::from(block_size));
            plan.add_dir("/sub");
            plan.add_symlink("/alias", "sub/target");
            let files: Vec<_> = (0..169)
                .rev()
                .map(|i| {
                    let parent = if i % 2 == 0 { "/sub" } else { "" };
                    let name = format!("{parent}/{}-{i:03}", "ñ".repeat(i % 50));
                    let size = [0, 1, 8192, 16385][i % 4];
                    plan.add_file(&name, size);
                    (name, size)
                })
                .collect();
            let size = plan.total_size();
            let mut dev = MemoryBackend::new(size);
            let mut fs = <Apfs as FilesystemFactory>::format(&mut dev, &opts).unwrap();
            fs.create_dir(&mut dev, Path::new("/sub"), FileMeta::with_mode(0o755))
                .unwrap();
            fs.create_symlink(
                &mut dev,
                Path::new("/alias"),
                Path::new("sub/target"),
                FileMeta::with_mode(0o777),
            )
            .unwrap();
            for (name, len) in files {
                fs.create_file_streaming(
                    &mut dev,
                    Path::new(&name),
                    &mut std::io::repeat(7),
                    len,
                    FileMeta::with_mode(0o644),
                )
                .unwrap();
            }
            fs.flush(&mut dev).unwrap();
            let actual = fs.statfs(&mut dev).unwrap();
            assert_eq!(actual.blocks * u64::from(block_size), size);
            assert_eq!(actual.blocks_free, 0, "block size {block_size}");
        }
    }

    #[test]
    fn explicit_geometry_and_extreme_lengths() {
        let mut opts = ApfsFormatOpts {
            total_blocks: 999,
            ..Default::default()
        };
        assert_eq!(ApfsSizePlan::new(&opts).unwrap().total_size(), 999 * 4096);
        opts.total_blocks = 0;
        let mut plan = ApfsSizePlan::new(&opts).unwrap();
        plan.add_file("/large", u64::MAX);
        assert_eq!(plan.total_size(), u64::MAX);
        opts.block_size = 0;
        assert!(ApfsSizePlan::new(&opts).is_err());
    }

    #[test]
    fn accounts_for_checkpoint_and_chunk_boundary_growth() {
        for payload_blocks in [372, 4544, 9088, 32_767, 262_143, 1_048_576] {
            let mut plan = ApfsSizePlan::new(&Default::default()).unwrap();
            plan.add_file("/single", payload_blocks * 4096);
            let blocks = plan.total_size() / 4096;
            assert_eq!(blocks, write::data_start(blocks, 4096) + payload_blocks + 5);
        }
    }
}
