//! In-place read/write file handle for ext2/3/4 images.
//!
//! Backs [`crate::fs::Filesystem::open_file_rw`] for any ext family image
//! whose journal (if present) is either clean or carries only committed
//! work that this open replays. File data blocks stream straight to the
//! device; metadata updates (inode, bitmaps, group descriptors,
//! extent leaf blocks) ride the existing staging vectors and become
//! durable on [`FileHandle::sync`] / [`Ext::flush`].
//!
//! ## Journal handling (Path A: real JBD2 transactions)
//!
//! ext3 and ext4 carry a JBD2 journal (`COMPAT_HAS_JOURNAL`). On
//! [`FileHandle::sync`] the flush path emits one JBD2 transaction
//! covering every metadata block image that would otherwise be written
//! directly: bitmaps, GDT, inode-table blocks containing patched inodes,
//! and staged dir / extent-leaf / indirect blocks. The transaction
//! ordering is descriptor → data payload → commit → journal-SB
//! `s_start` update → checkpoint (write blocks to their FS-home
//! locations) → journal-SB `s_start = 0`. A crash after the commit
//! block lands but before checkpoint completes is caught at the next
//! open: `jbd2::replay_journal` re-applies the committed transaction.
//!
//! On open, if `s_start != 0` we replay the log before attaching the
//! handle; a clean journal opens with no replay work. The primary
//! superblock is written outside the journal (the kernel does this too
//! for many of its SB updates); free-block / free-inode counters in the
//! SB are recomputed from the on-disk bitmaps each [`Ext::flush`].
//!
//! ## Extent-tree support
//!
//! Inodes with `EXT4_EXTENTS_FL` are read/written through a depth-0
//! inline extent tree (up to 4 leaves stored directly in `i_block`) or a
//! depth-1 tree (up to 4 idx entries in `i_block`, each pointing at a
//! single leaf block holding the actual extent records). The writer
//! flattens the on-disk representation into a single list of runs on
//! read, mutates that list in memory, and partitions it back out across
//! leaf blocks on writeback — promoting from depth-0 to depth-1
//! automatically when more than 4 leaves are needed. Depth-2 and deeper
//! trees are still refused at open time; the writer rejects requests
//! that would need a second level of index blocks.

use std::io::{self, Read, Seek, SeekFrom, Write};

use super::Ext;
use super::constants::{
    self, EXT4_EXTENTS_FL, IDX_DOUBLE_INDIRECT, IDX_INDIRECT, IDX_TRIPLE_INDIRECT, N_DIRECT,
    S_IFMT, S_IFREG,
};
use super::extent::{self, ExtentRun, MAX_LEN_PER_EXTENT};
use crate::Result;
use crate::block::BlockDevice;
use crate::fs::FileHandle;

/// Snapshot of the inode's extent tree: the flat list of leaf extents,
/// plus the physical block numbers of every on-disk tree block (internal
/// index nodes at any depth *and* leaf blocks) the inode currently
/// references. The inline root lives in `i_block`, so it is never listed.
/// The `meta_blocks` list is empty for a depth-0 inline tree.
#[derive(Clone)]
struct ExtentTreeState {
    runs: Vec<ExtentRun>,
    meta_blocks: Vec<u32>,
}

/// Read/write file handle on an ext family image. Drives the
/// indirect-block tree (no extents). Implements [`FileHandle`] via
/// [`Read`] + [`Write`] + [`Seek`].
pub struct Ext2FileHandle<'a> {
    ext: &'a mut Ext,
    dev: &'a mut dyn BlockDevice,
    ino: u32,
    pos: u64,
    /// Logical file length tracked locally so successive writes / seeks
    /// see the latest size without re-reading the inode.
    len: u64,
    /// The inode's extent tree, walked from disk on first use and then
    /// kept here for the life of the handle. See
    /// [`Self::extent_state`].
    extent_cache: Option<ExtentTreeState>,
    /// Set when `extent_cache.runs` has been changed but not yet packed
    /// back into `i_block` / the on-disk tree.
    extent_dirty: bool,
    /// Set by [`Self::write_at_pos`] while allocating a data block it is
    /// about to overwrite whole: zero-filling it first would only be
    /// overwritten. Tree (indirect / index) blocks are zeroed regardless.
    skip_data_zero: bool,
}

/// Most blocks [`Ext2FileHandle::write_at_pos`] /
/// [`Ext2FileHandle::read_at_pos`] move in one device call.
const MAX_IO_RUN_BLOCKS: u64 = 256;

impl<'a> Ext2FileHandle<'a> {
    /// Construct from an existing regular-file inode. Caller is
    /// responsible for `truncate` / `append` handling.
    pub(crate) fn new(
        ext: &'a mut Ext,
        dev: &'a mut dyn BlockDevice,
        ino: u32,
        len: u64,
    ) -> Result<Self> {
        // Make sure the inode is staged so subsequent mutations bypass
        // the read-only on-disk slot. This is what `patch_inode` does
        // internally for the small mutations elsewhere in the writer.
        ext.ensure_inode_staged(dev, ino)?;
        Ok(Self {
            ext,
            dev,
            ino,
            pos: 0,
            len,
            extent_cache: None,
            extent_dirty: false,
            skip_data_zero: false,
        })
    }

    /// Move the local file length and patch the staged inode's
    /// `i_size` / `i_size_high`. `blocks_512` stays in sync via
    /// [`Self::recompute_blocks_512`]. For files > 4 GiB the
    /// `RO_COMPAT_LARGE_FILE` feature is stamped on the superblock so
    /// the high half of the size is honoured by readers.
    fn set_inode_size(&mut self, new_len: u64) -> Result<()> {
        let bs = self.ext.layout.block_size;
        let blocks_needed = new_len.div_ceil(bs as u64);
        if blocks_needed > u32::MAX as u64 {
            return Err(crate::Error::Unsupported(format!(
                "ext: file of {new_len} bytes needs {blocks_needed} blocks (> u32::MAX)"
            )));
        }
        if new_len > u32::MAX as u64 {
            self.ext.sb.feature_ro_compat |=
                crate::fs::ext::constants::feature::RO_COMPAT_LARGE_FILE;
        }
        self.len = new_len;
        let inode = self.staged_inode_mut();
        inode.set_file_size(new_len);
        Ok(())
    }

    /// Blocks charged to the inode for its external xattr block (0 or
    /// 1). `i_blocks` covers it — `ext4_inode_is_fast_symlink` and
    /// e2fsck both rely on that — but recomputing `i_blocks` from the
    /// data map alone dropped it, so every rw write to a file carrying
    /// xattrs under-reported `i_blocks` by one block.
    fn xattr_blocks(&self) -> u64 {
        u64::from(self.staged_inode().file_acl != 0)
    }

    /// True if the underlying inode uses an ext4 extent tree.
    fn is_extent(&self) -> bool {
        self.staged_inode().flags & EXT4_EXTENTS_FL != 0
    }

    /// Recompute `i_blocks_512` from the current set of allocated blocks
    /// (direct + indirect tree). Walks the tree, counts every populated
    /// pointer (data) and every indirection-metadata block, multiplies by
    /// `block_size / 512`.
    fn recompute_blocks_512(&mut self) -> Result<()> {
        if self.is_extent() {
            return self.recompute_blocks_512_extent();
        }
        let bs = self.ext.layout.block_size;
        let ptrs = (bs / 4) as u64;
        let inode = *self.staged_inode();

        let mut data = 0u64;
        let mut meta = 0u64;

        // A forged inode can alias the same metadata block across multiple
        // indirect slots, so a handful of pointers fan out into ~1e9 reads.
        // Track every metadata (indirection) block we descend into and reject
        // any repeat: a well-formed tree never points at the same metadata
        // block twice.
        let mut visited: Vec<u32> = Vec::new();
        let mut visit = |blk: u32| -> Result<()> {
            if visited.contains(&blk) {
                return Err(crate::Error::InvalidImage(format!(
                    "ext: indirect-block tree aliases metadata block {blk}"
                )));
            }
            visited.push(blk);
            Ok(())
        };

        // Direct.
        for b in &inode.block[..N_DIRECT] {
            if *b != 0 {
                data += 1;
            }
        }
        // Single-indirect.
        let ind = inode.block[IDX_INDIRECT];
        if ind != 0 {
            visit(ind)?;
            meta += 1;
            let buf = self.read_indirect_block(ind)?;
            for i in 0..ptrs as usize {
                let p = read_u32_le(&buf, i * 4);
                if p != 0 {
                    data += 1;
                }
            }
        }
        // Double-indirect.
        let dind = inode.block[IDX_DOUBLE_INDIRECT];
        if dind != 0 {
            visit(dind)?;
            meta += 1;
            let outer = self.read_indirect_block(dind)?;
            for i in 0..ptrs as usize {
                let sub = read_u32_le(&outer, i * 4);
                if sub != 0 {
                    visit(sub)?;
                    meta += 1;
                    let inner = self.read_indirect_block(sub)?;
                    for j in 0..ptrs as usize {
                        let p = read_u32_le(&inner, j * 4);
                        if p != 0 {
                            data += 1;
                        }
                    }
                }
            }
        }
        // Triple-indirect (rarely used, but support for completeness).
        let tind = inode.block[IDX_TRIPLE_INDIRECT];
        if tind != 0 {
            visit(tind)?;
            meta += 1;
            let l1 = self.read_indirect_block(tind)?;
            for i in 0..ptrs as usize {
                let dind2 = read_u32_le(&l1, i * 4);
                if dind2 != 0 {
                    visit(dind2)?;
                    meta += 1;
                    let l2 = self.read_indirect_block(dind2)?;
                    for j in 0..ptrs as usize {
                        let sub = read_u32_le(&l2, j * 4);
                        if sub != 0 {
                            visit(sub)?;
                            meta += 1;
                            let inner = self.read_indirect_block(sub)?;
                            for k in 0..ptrs as usize {
                                let p = read_u32_le(&inner, k * 4);
                                if p != 0 {
                                    data += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        let total_sectors = (data + meta + self.xattr_blocks()) * (bs as u64 / 512);
        self.staged_inode_mut().blocks_512 = total_sectors as u32;
        Ok(())
    }

    /// Snapshot of the inode's current extent tree layout. Used by
    /// [`Self::write_extent_runs_with_state`] to figure out which old tree
    /// blocks need to be freed when the tree is re-packed. Walks trees of
    /// any depth: the inline root is decoded here, then every subtree is
    /// gathered recursively by [`Self::collect_extent_tree`].
    fn load_extent_tree_state(&mut self) -> Result<ExtentTreeState> {
        let inode = *self.staged_inode();
        let bytes = extent::iblock_to_bytes(&inode.block);
        let header = extent::decode_header(&bytes[..12])?;
        if header.depth == 0 {
            let (_, runs) = extent::decode_depth0_iblock(&bytes)?;
            extent::check_runs_32bit(&runs)?;
            return Ok(ExtentTreeState {
                runs,
                meta_blocks: Vec::new(),
            });
        }
        // Depth ≥ 1: the inline root holds idx entries pointing at on-disk
        // subtrees (internal index blocks for depth ≥ 2, leaf blocks for
        // depth 1). Recurse into each, collecting runs in logical order
        // and every on-disk tree block.
        let (_, indices) = extent::decode_idx_iblock(&bytes)?;
        let mut runs = Vec::new();
        let mut meta_blocks = Vec::with_capacity(indices.len());
        // The inline root's children sit at `header.depth - 1`. Pass the
        // expected child depth down so each recursion can verify the tree
        // strictly shrinks toward the leaves; visited tracking rejects cycles.
        let child_depth = header.depth.checked_sub(1).ok_or_else(|| {
            crate::Error::InvalidImage("ext4: depth ≥ 1 root with depth 0 header".into())
        })?;
        for idx in &indices {
            self.collect_extent_tree(idx.child_block()?, child_depth, &mut runs, &mut meta_blocks)?;
        }
        Ok(ExtentTreeState { runs, meta_blocks })
    }

    /// Recursively gather the subtree rooted at on-disk block `blk`:
    /// append its leaf extents to `runs` and record every block it spans
    /// (itself plus any descendants) in `meta_blocks`. A block whose
    /// header claims depth 0 is a leaf; otherwise it is an internal index
    /// node and its idx entries are followed.
    fn collect_extent_tree(
        &mut self,
        blk: u32,
        expected_depth: u16,
        runs: &mut Vec<ExtentRun>,
        meta_blocks: &mut Vec<u32>,
    ) -> Result<()> {
        let bs = self.ext.layout.block_size as usize;
        // Reject cycles: a forged index entry pointing back at an ancestor
        // (or any already-walked tree block) would recurse forever and
        // overflow the stack. `meta_blocks` records every block visited so
        // far in this walk, so it doubles as the visited-set.
        if meta_blocks.contains(&blk) {
            return Err(crate::Error::InvalidImage(format!(
                "ext4: extent tree cycle through physical block {blk}"
            )));
        }
        let buf = self.read_indirect_block(blk)?;
        let header = extent::decode_header(&buf[..12])?;
        // The header's declared depth must match what the parent expected;
        // anything else means the tree doesn't strictly shrink toward the
        // leaves (a forged or circular tree that could recurse unboundedly).
        if header.depth != expected_depth {
            return Err(crate::Error::InvalidImage(format!(
                "ext4: extent node depth {} != expected {expected_depth}",
                header.depth
            )));
        }
        meta_blocks.push(blk);
        if header.depth == 0 {
            let (_, mut leaf_runs) = extent::decode_leaf_block(&buf[..bs])?;
            extent::check_runs_32bit(&leaf_runs)?;
            runs.append(&mut leaf_runs);
        } else {
            // Each idx entry reads `buf[off..off+12]`; bound the count to the
            // per-block index capacity before iterating to avoid OOB slicing.
            let max_entries = (bs.saturating_sub(12) / 12) as u16;
            if header.entries > max_entries {
                return Err(crate::Error::InvalidImage(format!(
                    "ext4: extent index claims {} entries, block holds at most {max_entries}",
                    header.entries
                )));
            }
            let child_depth = header.depth - 1;
            for i in 0..header.entries as usize {
                let off = 12 + i * 12;
                let idx = extent::decode_idx(&buf[off..off + 12]);
                self.collect_extent_tree(idx.child_block()?, child_depth, runs, meta_blocks)?;
            }
        }
        Ok(())
    }

    /// The inode's extent-tree state, walked from disk on first use and
    /// cached thereafter.
    ///
    /// Every write used to re-walk the whole tree (one device read per
    /// leaf and index node) and then immediately re-pack and rewrite
    /// it. On a fragmented file — where the run list grows with every
    /// block written — that made a sequence of `n` writes cost O(n²)
    /// tree traffic. The cache makes the walk once; [`Self::stage_runs`]
    /// keeps the run list in memory and
    /// [`Self::pack_extent_tree_if_dirty`] packs it exactly once, at
    /// `sync` / `set_len` / drop.
    fn extent_state(&mut self) -> Result<&ExtentTreeState> {
        if self.extent_cache.is_none() {
            let mut state = self.load_extent_tree_state()?;
            // A well-formed tree already walks in logical order, but a
            // forged one need not; the insert path below relies on the
            // ordering, so establish it once here.
            state.runs.sort_by_key(|r| r.logical);
            self.extent_cache = Some(state);
        }
        Ok(self.extent_cache.as_ref().expect("just populated"))
    }

    /// The cached run list. Only valid after [`Self::extent_state`] has
    /// populated the cache.
    fn runs(&self) -> &[ExtentRun] {
        &self
            .extent_cache
            .as_ref()
            .expect("extent cache populated")
            .runs
    }

    /// Mutable view of the cached run list. Callers must set
    /// `extent_dirty` themselves.
    fn runs_mut(&mut self) -> &mut Vec<ExtentRun> {
        &mut self
            .extent_cache
            .as_mut()
            .expect("extent cache populated")
            .runs
    }

    /// Record a new leaf-run list without touching the on-disk tree.
    fn stage_runs(&mut self, runs: Vec<ExtentRun>) -> Result<()> {
        self.extent_state()?;
        self.extent_cache
            .as_mut()
            .expect("populated by extent_state")
            .runs = runs;
        self.extent_dirty = true;
        Ok(())
    }

    /// Pack the staged run list back into `i_block` plus fresh on-disk
    /// tree blocks, if anything changed since the last pack.
    fn pack_extent_tree_if_dirty(&mut self) -> Result<()> {
        if !self.extent_dirty {
            return Ok(());
        }
        let state = self
            .extent_cache
            .as_ref()
            .expect("dirty implies populated")
            .clone();
        let new_meta = self.write_extent_runs_with_state(&state.runs, &state)?;
        self.extent_cache = Some(ExtentTreeState {
            runs: state.runs,
            meta_blocks: new_meta,
        });
        self.extent_dirty = false;
        Ok(())
    }

    /// Stamp a new extent run list onto the staged inode, re-packing the
    /// tree into whatever depth the run count requires:
    ///   - ≤ 4 runs → depth-0 inline (no on-disk tree blocks).
    ///   - more → an [`extent::pack_extent_tree`] of depth ≥ 1: leaves,
    ///     then internal index levels, until the top fits the 4 inline
    ///     `i_block` idx slots.
    ///
    /// Every old on-disk tree block is freed first so `alloc_map_block`
    /// can fall back on it on a full volume; the fresh blocks are staged
    /// and tracked for `ext4_extent_tail` CRC stamping at flush.
    fn write_extent_runs_with_state(
        &mut self,
        runs: &[ExtentRun],
        old_state: &ExtentTreeState,
    ) -> Result<Vec<u32>> {
        let bs = self.ext.layout.block_size;
        let csum_tail = self.ext.has_metadata_csum();
        let ino = self.ino;

        // Free old tree blocks first so that alloc_map_block can re-use
        // them if no other block is free (and so the bitmap accounting
        // stays accurate if a later allocation fails).
        for &b in &old_state.meta_blocks {
            self.free_leaf_block(b);
        }

        // Build the tree bottom-up. For ≤ 4 runs this returns an inline
        // depth-0 tree and never touches the allocator.
        let (i_block_bytes, tree_blocks) = {
            let mut alloc = || self.ext.alloc_map_block();
            extent::pack_extent_tree(runs, bs, csum_tail, &mut alloc)?
        };
        let mut new_meta = Vec::with_capacity(tree_blocks.len());
        for tb in tree_blocks {
            self.write_indirect_block(tb.phys, &tb.image)?;
            // Index nodes carry the same `ext4_extent_tail` CRC as leaves;
            // track every staged block for stamping at flush time.
            self.ext.track_extent_leaf_block(tb.phys, ino);
            new_meta.push(tb.phys);
        }
        self.staged_inode_mut().block = extent::bytes_to_iblock(&i_block_bytes);
        Ok(new_meta)
    }

    /// Free a leaf block (depth-1 internal node). Also evicts the staged
    /// copy from `ext.data_blocks` so a future read of that block number
    /// hits the (now-unowned) on-disk content instead of the stale leaf,
    /// and drops the metadata_csum tracking record so no stale CRC is
    /// stamped at flush.
    fn free_leaf_block(&mut self, blk: u32) {
        self.ext.free_block(blk);
        self.ext.remove_data_block(blk);
        self.ext.untrack_extent_leaf_block(blk);
    }

    /// Sum the lengths of every leaf extent in the tree, then add the
    /// number of allocated leaf/idx metadata blocks. Used to update
    /// `blocks_512`.
    fn recompute_blocks_512_extent(&mut self) -> Result<()> {
        // The sector count has to describe the tree as it will land on
        // disk, so settle any pending run-list change first.
        self.pack_extent_tree_if_dirty()?;
        let state = self.extent_state()?.clone();
        let bs = self.ext.layout.block_size as u64;
        let mut data = 0u64;
        for r in &state.runs {
            // Unwritten extents are preallocated, so their blocks still
            // count toward i_blocks; `actual_len` undoes the ee_len bias.
            data += r.actual_len() as u64;
        }
        let meta = state.meta_blocks.len() as u64;
        let sectors = (data + meta + self.xattr_blocks()) * (bs / 512);
        self.staged_inode_mut().blocks_512 = sectors as u32;
        Ok(())
    }

    /// Resolve logical block `n` against the extent tree without
    /// allocating. Returns 0 for a sparse hole (no extent covers `n`)
    /// and — like the kernel — for an *unwritten* extent, whose
    /// preallocated blocks read back as zeroes rather than as whatever
    /// the disk still holds there.
    /// Reads the leaf block on demand when the tree is depth-1.
    ///
    /// The cached run list is sorted by `logical`, so this is a binary
    /// search, the same lookup [`Self::get_or_alloc_block_extent`] uses.
    /// It used to clone the whole run list and scan it for every block
    /// read.
    fn read_logical_block_extent(&mut self, n: u32) -> Result<u32> {
        self.extent_state()?;
        let runs = self.runs();
        let Some(i) = runs.partition_point(|r| r.logical <= n).checked_sub(1) else {
            return Ok(0);
        };
        let r = runs[i];
        if (n as u64) < r.logical as u64 + r.actual_len() as u64 && !r.is_unwritten() {
            Ok((r.physical + (n - r.logical) as u64) as u32)
        } else {
            Ok(0)
        }
    }

    /// Resolve logical block `n` against the extent tree, allocating a
    /// new physical block if `n` is uncovered. Merges with an adjacent
    /// extent when the freshly-allocated block lies right before / after
    /// one; otherwise inserts a new run. The packed tree gains whatever
    /// depth the run count needs, but only once, at
    /// [`Self::pack_extent_tree_if_dirty`].
    ///
    /// The run list is kept sorted by `logical`, so every step here is a
    /// binary search plus a local splice. It used to clone the whole
    /// list, scan it linearly, re-sort it and coalesce it end-to-end on
    /// every single block — O(n log n) per write, so writing a
    /// fragmented file of n blocks cost O(n² log n).
    fn get_or_alloc_block_extent(&mut self, n: u32) -> Result<u32> {
        self.extent_state()?;

        // Index of the last run whose `logical` is <= n, if any.
        let at = {
            let runs = &self.runs();
            runs.partition_point(|r| r.logical <= n).checked_sub(1)
        };

        // Already mapped?
        if let Some(i) = at {
            let r = self.runs()[i];
            if n < r.logical + r.actual_len() as u32 {
                if !r.is_unwritten() {
                    return Ok((r.physical + (n - r.logical) as u64) as u32);
                }
                // The block sits inside a preallocated (unwritten)
                // extent. Its physical block is already ours, but the
                // range reads as zeroes until the extent is marked
                // initialized, so a write through it would be invisible
                // to Linux. Split it the way `ext4_split_extent_at`
                // does — unwritten head, one initialized block,
                // unwritten tail — and zero the block first, since what
                // is on disk there is stale data the old owner freed.
                let len = r.actual_len() as u32;
                let off = n - r.logical;
                let phys = r.physical + off as u64;
                self.zero_new_data_block(phys as u32)?;
                let mut repl: Vec<ExtentRun> = Vec::with_capacity(3);
                if off > 0 {
                    repl.push(ExtentRun {
                        logical: r.logical,
                        len: off as u16 + MAX_LEN_PER_EXTENT,
                        physical: r.physical,
                    });
                }
                repl.push(ExtentRun {
                    logical: n,
                    len: 1,
                    physical: phys,
                });
                if off + 1 < len {
                    repl.push(ExtentRun {
                        logical: n + 1,
                        len: (len - off - 1) as u16 + MAX_LEN_PER_EXTENT,
                        physical: phys + 1,
                    });
                }
                self.runs_mut().splice(i..=i, repl);
                self.extent_dirty = true;
                return Ok(phys as u32);
            }
        }

        // Need a fresh physical block.
        let new_phys = self.ext.alloc_data_block()? as u64;
        self.zero_new_data_block(new_phys as u32)?;

        // `at` is the run immediately before `n`; `at + 1` (or 0) the
        // one immediately after. Only those two can possibly absorb the
        // new block, and only when they are initialized extents with
        // room left.
        let before = at;
        let after = at.map_or(0, |i| i + 1);
        let extendable = |r: &ExtentRun| r.len < MAX_LEN_PER_EXTENT;

        let mut merged_at = None;
        if let Some(i) = before {
            let r = self.runs()[i];
            if extendable(&r)
                && r.logical + r.len as u32 == n
                && r.physical + r.len as u64 == new_phys
            {
                self.runs_mut()[i].len += 1;
                merged_at = Some(i);
            }
        }
        if merged_at.is_none() && after < self.runs().len() {
            let r = self.runs()[after];
            if extendable(&r) && n + 1 == r.logical && new_phys + 1 == r.physical {
                let slot = &mut self.runs_mut()[after];
                slot.logical = n;
                slot.physical = new_phys;
                slot.len += 1;
                merged_at = Some(after);
            }
        }
        let merged_at = match merged_at {
            Some(i) => i,
            None => {
                self.runs_mut().insert(
                    after,
                    ExtentRun {
                        logical: n,
                        len: 1,
                        physical: new_phys,
                    },
                );
                after
            }
        };

        // A merge can make the run meet its right-hand neighbour; only
        // that one pair can have become joinable.
        if merged_at + 1 < self.runs().len() {
            let a = self.runs()[merged_at];
            let b = self.runs()[merged_at + 1];
            let a_len = a.actual_len();
            if a.len < MAX_LEN_PER_EXTENT
                && a.logical + a_len as u32 == b.logical
                && a.physical + a_len as u64 == b.physical
                && a.len.saturating_add(b.len) <= MAX_LEN_PER_EXTENT
            {
                self.runs_mut()[merged_at].len += b.len;
                self.runs_mut().remove(merged_at + 1);
            }
        }

        self.extent_dirty = true;
        Ok(new_phys as u32)
    }

    /// Free every block at logical index >= `from` from the extent tree.
    /// Updates the leaf list, freeing trailing extents entirely and
    /// shrinking the one (if any) that straddles `from`. Re-partitions
    /// the surviving runs across depth-0 or depth-1 as appropriate.
    fn free_blocks_from_extent(&mut self, from: u32) -> Result<()> {
        let runs = self.extent_state()?.runs.clone();
        let mut kept: Vec<ExtentRun> = Vec::with_capacity(runs.len());
        for r in &runs {
            let r = *r;
            let len = r.actual_len();
            if r.logical >= from {
                // Entirely beyond the new EOF — free the whole run.
                for off in 0..len as u32 {
                    self.ext.free_block((r.physical + off as u64) as u32);
                }
            } else if r.logical + len as u32 > from {
                // Straddles `from`. Keep [logical .. from), free the rest.
                let new_len = from - r.logical;
                for off in new_len..len as u32 {
                    self.ext.free_block((r.physical + off as u64) as u32);
                }
                let mut shortened = r;
                // Keep the unwritten bias: truncating a preallocated
                // extent must not turn its surviving head into
                // initialized data.
                shortened.len = new_len as u16
                    + if r.is_unwritten() {
                        MAX_LEN_PER_EXTENT
                    } else {
                        0
                    };
                kept.push(shortened);
            } else {
                // Entirely below `from` — keep as is.
                kept.push(r);
            }
        }
        self.stage_runs(kept)?;
        Ok(())
    }

    fn staged_inode(&self) -> &super::Inode {
        self.ext
            .staged_inode(self.ino)
            .expect("inode is staged at handle construction")
    }

    fn staged_inode_mut(&mut self) -> &mut super::Inode {
        self.ext
            .staged_inode_mut(self.ino)
            .expect("inode is staged at handle construction")
    }

    /// Read a single indirect-tree block. Returns a fresh `Vec`; checks
    /// the staged-block cache first so newly-allocated indirect blocks
    /// (which are not yet flushed to disk) are read from memory.
    fn read_indirect_block(&mut self, blk: u32) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; self.ext.layout.block_size as usize];
        self.ext.read_block(self.dev, blk, &mut buf)?;
        Ok(buf)
    }

    /// Stage a write to an indirect-tree block. Updates the staged copy
    /// only: the block reaches the device with the rest of the staged
    /// metadata at the next [`Ext::flush`] (inside the JBD2 transaction
    /// on a journalled image). Writing it through on every update cost
    /// one whole-block device write per allocated data block — and put
    /// metadata in place ahead of its journal commit. The pointer it
    /// carries is useless without the inode and block bitmap, which are
    /// themselves staged until the flush, so nothing is lost by waiting.
    fn write_indirect_block(&mut self, blk: u32, bytes: &[u8]) -> Result<()> {
        // `push_data_block` replaces any image already staged for this
        // block and keeps `data_block_idx` in sync — pushing straight
        // onto `data_blocks` (as this did) left the index stale and
        // cost a linear scan of every staged block per write.
        self.ext.push_data_block(blk, bytes.to_vec());
        Ok(())
    }

    /// Free an indirect-tree block and drop its staged image: the flush
    /// must not write a stale pointer block over whatever the freed block
    /// is reused for (file data goes straight to the device).
    fn free_tree_block(&mut self, blk: u32) {
        self.ext.free_block(blk);
        self.ext.remove_data_block(blk);
    }

    /// Start a freshly allocated tree (indirect) block as all zeros. The
    /// image is staged, not written: the caller links a pointer into it
    /// at once, and the flush persists it. (The block is new to this
    /// session, so nothing on disk may be read through it before then —
    /// reads go through the staged copy.)
    fn stage_new_tree_block(&mut self, blk: u32) {
        let bs = self.ext.layout.block_size as usize;
        self.ext.push_data_block(blk, vec![0u8; bs]);
    }

    /// Resolve logical block `n` to its physical block number, allocating
    /// missing entries along the path. The newly-allocated indirect /
    /// data blocks are zeroed on disk before being returned so a
    /// partial-block write can RMW safely.
    fn get_or_alloc_block(&mut self, n: u32) -> Result<u32> {
        if self.is_extent() {
            return self.get_or_alloc_block_extent(n);
        }
        let bs = self.ext.layout.block_size;
        let ptrs = bs / 4;

        if (n as usize) < N_DIRECT {
            let mut blk = self.staged_inode().block[n as usize];
            if blk == 0 {
                blk = self.ext.alloc_data_block()?;
                self.zero_new_data_block(blk)?;
                self.staged_inode_mut().block[n as usize] = blk;
            }
            return Ok(blk);
        }

        // Indirect ranges.
        let n_off = n - N_DIRECT as u32;
        if n_off < ptrs {
            // Single-indirect.
            let mut ind = self.staged_inode().block[IDX_INDIRECT];
            if ind == 0 {
                ind = self.ext.alloc_data_block()?;
                self.stage_new_tree_block(ind);
                self.staged_inode_mut().block[IDX_INDIRECT] = ind;
            }
            let mut buf = self.read_indirect_block(ind)?;
            let slot = n_off as usize * 4;
            let mut blk = read_u32_le(&buf, slot);
            if blk == 0 {
                blk = self.ext.alloc_data_block()?;
                self.zero_new_data_block(blk)?;
                write_u32_le(&mut buf, slot, blk);
                self.write_indirect_block(ind, &buf)?;
            }
            return Ok(blk);
        }

        let n_off = n_off - ptrs;
        if n_off < ptrs * ptrs {
            // Double-indirect.
            let mut dind = self.staged_inode().block[IDX_DOUBLE_INDIRECT];
            if dind == 0 {
                dind = self.ext.alloc_data_block()?;
                self.stage_new_tree_block(dind);
                self.staged_inode_mut().block[IDX_DOUBLE_INDIRECT] = dind;
            }
            let mut outer = self.read_indirect_block(dind)?;
            let outer_slot = (n_off / ptrs) as usize * 4;
            let mut sub = read_u32_le(&outer, outer_slot);
            if sub == 0 {
                sub = self.ext.alloc_data_block()?;
                self.stage_new_tree_block(sub);
                write_u32_le(&mut outer, outer_slot, sub);
                self.write_indirect_block(dind, &outer)?;
            }
            let mut inner = self.read_indirect_block(sub)?;
            let inner_slot = ((n_off % ptrs) as usize) * 4;
            let mut blk = read_u32_le(&inner, inner_slot);
            if blk == 0 {
                blk = self.ext.alloc_data_block()?;
                self.zero_new_data_block(blk)?;
                write_u32_le(&mut inner, inner_slot, blk);
                self.write_indirect_block(sub, &inner)?;
            }
            return Ok(blk);
        }

        let n_off = n_off - ptrs * ptrs;
        // `ptrs³` exceeds u32 with 64 KiB blocks; logical block numbers
        // are u32, so saturating is exact.
        if n_off < ptrs.saturating_mul(ptrs).saturating_mul(ptrs) {
            // Triple-indirect.
            let mut tind = self.staged_inode().block[IDX_TRIPLE_INDIRECT];
            if tind == 0 {
                tind = self.ext.alloc_data_block()?;
                self.stage_new_tree_block(tind);
                self.staged_inode_mut().block[IDX_TRIPLE_INDIRECT] = tind;
            }
            let mut l1 = self.read_indirect_block(tind)?;
            let l1_slot = (n_off / (ptrs * ptrs)) as usize * 4;
            let mut dind = read_u32_le(&l1, l1_slot);
            if dind == 0 {
                dind = self.ext.alloc_data_block()?;
                self.stage_new_tree_block(dind);
                write_u32_le(&mut l1, l1_slot, dind);
                self.write_indirect_block(tind, &l1)?;
            }
            let rem = n_off % (ptrs * ptrs);
            let mut l2 = self.read_indirect_block(dind)?;
            let l2_slot = (rem / ptrs) as usize * 4;
            let mut sub = read_u32_le(&l2, l2_slot);
            if sub == 0 {
                sub = self.ext.alloc_data_block()?;
                self.stage_new_tree_block(sub);
                write_u32_le(&mut l2, l2_slot, sub);
                self.write_indirect_block(dind, &l2)?;
            }
            let mut inner = self.read_indirect_block(sub)?;
            let inner_slot = ((rem % ptrs) as usize) * 4;
            let mut blk = read_u32_le(&inner, inner_slot);
            if blk == 0 {
                blk = self.ext.alloc_data_block()?;
                self.zero_new_data_block(blk)?;
                write_u32_le(&mut inner, inner_slot, blk);
                self.write_indirect_block(sub, &inner)?;
            }
            return Ok(blk);
        }

        Err(crate::Error::Unsupported(
            "ext2: logical block exceeds triple-indirect range".into(),
        ))
    }

    /// Resolve logical block `n` without allocating. Returns 0 for an
    /// unallocated (hole) block. Mirrors [`Ext::file_block`] but supports
    /// double/triple-indirect on the read path so writes that allocated
    /// deep blocks can be read back through the same handle.
    fn read_logical_block(&mut self, n: u32) -> Result<u32> {
        if self.is_extent() {
            return self.read_logical_block_extent(n);
        }
        let bs = self.ext.layout.block_size;
        let ptrs = bs / 4;
        let inode = *self.staged_inode();
        if (n as usize) < N_DIRECT {
            return Ok(inode.block[n as usize]);
        }
        let n_off = n - N_DIRECT as u32;
        if n_off < ptrs {
            let ind = inode.block[IDX_INDIRECT];
            if ind == 0 {
                return Ok(0);
            }
            let buf = self.read_indirect_block(ind)?;
            return Ok(read_u32_le(&buf, n_off as usize * 4));
        }
        let n_off = n_off - ptrs;
        if n_off < ptrs * ptrs {
            let dind = inode.block[IDX_DOUBLE_INDIRECT];
            if dind == 0 {
                return Ok(0);
            }
            let outer = self.read_indirect_block(dind)?;
            let sub = read_u32_le(&outer, (n_off / ptrs) as usize * 4);
            if sub == 0 {
                return Ok(0);
            }
            let inner = self.read_indirect_block(sub)?;
            return Ok(read_u32_le(&inner, (n_off % ptrs) as usize * 4));
        }
        let n_off = n_off - ptrs * ptrs;
        // `ptrs³` exceeds u32 with 64 KiB blocks; logical block numbers
        // are u32, so saturating is exact.
        if n_off < ptrs.saturating_mul(ptrs).saturating_mul(ptrs) {
            let tind = inode.block[IDX_TRIPLE_INDIRECT];
            if tind == 0 {
                return Ok(0);
            }
            let l1 = self.read_indirect_block(tind)?;
            let dind = read_u32_le(&l1, (n_off / (ptrs * ptrs)) as usize * 4);
            if dind == 0 {
                return Ok(0);
            }
            let rem = n_off % (ptrs * ptrs);
            let l2 = self.read_indirect_block(dind)?;
            let sub = read_u32_le(&l2, (rem / ptrs) as usize * 4);
            if sub == 0 {
                return Ok(0);
            }
            let inner = self.read_indirect_block(sub)?;
            return Ok(read_u32_le(&inner, (rem % ptrs) as usize * 4));
        }
        Ok(0)
    }

    /// Free every block allocated at logical index >= `from`. Frees data
    /// blocks via the bitmap, and contracts the indirect tree by zeroing
    /// or freeing indirect blocks that no longer have any populated
    /// entries.
    fn free_blocks_from(&mut self, from: u32) -> Result<()> {
        if self.is_extent() {
            return self.free_blocks_from_extent(from);
        }
        let bs = self.ext.layout.block_size;
        let ptrs = bs / 4;
        let inode = *self.staged_inode();

        // 1. Direct pointers.
        for (n, &b) in inode
            .block
            .iter()
            .enumerate()
            .take(N_DIRECT)
            .skip(from as usize)
        {
            if b != 0 {
                self.ext.free_block(b);
                self.staged_inode_mut().block[n] = 0;
            }
        }

        // 2. Single-indirect.
        let direct_end = N_DIRECT as u32;
        let single_end = direct_end + ptrs;
        if from < single_end {
            let ind = self.staged_inode().block[IDX_INDIRECT];
            if ind != 0 {
                let mut buf = self.read_indirect_block(ind)?;
                let first = from.saturating_sub(direct_end) as usize;
                let mut any_remaining = false;
                for i in 0..ptrs as usize {
                    let p = read_u32_le(&buf, i * 4);
                    if i >= first {
                        if p != 0 {
                            self.ext.free_block(p);
                            write_u32_le(&mut buf, i * 4, 0);
                        }
                    } else if p != 0 {
                        any_remaining = true;
                    }
                }
                if any_remaining {
                    self.write_indirect_block(ind, &buf)?;
                } else {
                    // Indirect block no longer needed.
                    self.free_tree_block(ind);
                    self.staged_inode_mut().block[IDX_INDIRECT] = 0;
                }
            }
        }

        // 3. Double-indirect.
        let double_end = single_end + ptrs * ptrs;
        if from < double_end {
            let dind = self.staged_inode().block[IDX_DOUBLE_INDIRECT];
            if dind != 0 {
                let mut outer = self.read_indirect_block(dind)?;
                let base = single_end;
                let mut any_outer = false;
                for i in 0..ptrs as usize {
                    let sub = read_u32_le(&outer, i * 4);
                    if sub == 0 {
                        continue;
                    }
                    let sub_start = base + (i as u32) * ptrs;
                    let sub_end = sub_start + ptrs;
                    if from >= sub_end {
                        any_outer = true;
                        continue;
                    }
                    let first = if from > sub_start {
                        (from - sub_start) as usize
                    } else {
                        0
                    };
                    let mut inner = self.read_indirect_block(sub)?;
                    let mut any_inner = false;
                    for j in 0..ptrs as usize {
                        let p = read_u32_le(&inner, j * 4);
                        if j >= first {
                            if p != 0 {
                                self.ext.free_block(p);
                                write_u32_le(&mut inner, j * 4, 0);
                            }
                        } else if p != 0 {
                            any_inner = true;
                        }
                    }
                    if any_inner {
                        self.write_indirect_block(sub, &inner)?;
                        any_outer = true;
                    } else {
                        self.free_tree_block(sub);
                        write_u32_le(&mut outer, i * 4, 0);
                    }
                }
                if any_outer {
                    self.write_indirect_block(dind, &outer)?;
                } else {
                    self.free_tree_block(dind);
                    self.staged_inode_mut().block[IDX_DOUBLE_INDIRECT] = 0;
                }
            }
        }

        // 4. Triple-indirect.
        // `ptrs³` exceeds u32 with 64 KiB blocks; logical block numbers
        // are u32, so saturating is exact.
        let triple_end = double_end.saturating_add(ptrs.saturating_mul(ptrs).saturating_mul(ptrs));
        if from < triple_end {
            let tind = self.staged_inode().block[IDX_TRIPLE_INDIRECT];
            if tind != 0 {
                let mut l1 = self.read_indirect_block(tind)?;
                let base = double_end;
                let mut any_l1 = false;
                for i in 0..ptrs as usize {
                    let dind = read_u32_le(&l1, i * 4);
                    if dind == 0 {
                        continue;
                    }
                    let dind_start = base.saturating_add((i as u32).saturating_mul(ptrs * ptrs));
                    let dind_end = dind_start.saturating_add(ptrs * ptrs);
                    if from >= dind_end {
                        any_l1 = true;
                        continue;
                    }
                    let mut l2 = self.read_indirect_block(dind)?;
                    let mut any_l2 = false;
                    for j in 0..ptrs as usize {
                        let sub = read_u32_le(&l2, j * 4);
                        if sub == 0 {
                            continue;
                        }
                        let sub_start = dind_start + (j as u32) * ptrs;
                        let sub_end = sub_start + ptrs;
                        if from >= sub_end {
                            any_l2 = true;
                            continue;
                        }
                        let first = if from > sub_start {
                            (from - sub_start) as usize
                        } else {
                            0
                        };
                        let mut inner = self.read_indirect_block(sub)?;
                        let mut any_inner = false;
                        for k in 0..ptrs as usize {
                            let p = read_u32_le(&inner, k * 4);
                            if k >= first {
                                if p != 0 {
                                    self.ext.free_block(p);
                                    write_u32_le(&mut inner, k * 4, 0);
                                }
                            } else if p != 0 {
                                any_inner = true;
                            }
                        }
                        if any_inner {
                            self.write_indirect_block(sub, &inner)?;
                            any_l2 = true;
                        } else {
                            self.free_tree_block(sub);
                            write_u32_le(&mut l2, j * 4, 0);
                        }
                    }
                    if any_l2 {
                        self.write_indirect_block(dind, &l2)?;
                        any_l1 = true;
                    } else {
                        self.free_tree_block(dind);
                        write_u32_le(&mut l1, i * 4, 0);
                    }
                }
                if any_l1 {
                    self.write_indirect_block(tind, &l1)?;
                } else {
                    self.free_tree_block(tind);
                    self.staged_inode_mut().block[IDX_TRIPLE_INDIRECT] = 0;
                }
            }
        }
        Ok(())
    }

    /// Before a write or a grow that may allocate up to `data_blocks`
    /// data blocks: if the volume is short of them and the open
    /// transaction holds freed blocks back, commit it, as
    /// [`Ext::flush`] describes. Between two calls on the handle the
    /// file is whole once its extent tree is packed, which
    /// [`FileHandle::sync`] does first; in the middle of one, blocks
    /// would be committed that the inode does not map yet.
    fn commit_before_allocating(&mut self, data_blocks: u64) -> Result<()> {
        let need = self.ext.blocks_to_allocate_for(data_blocks);
        if self.ext.should_commit_before_allocating(need) {
            self.sync()?;
        }
        Ok(())
    }

    /// Overwrite an entire data block with zeros. Used right after
    /// alloc_data_block so the next RMW reads a deterministic value.
    fn zero_block_on_disk(&mut self, blk: u32) -> Result<()> {
        // A freshly allocated block may lie past the device's old end.
        self.ext.autogrow_sync_dev(self.dev)?;
        let bs = self.ext.layout.block_size as u64;
        let zeros = vec![0u8; bs as usize];
        self.dev.write_at(blk as u64 * bs, &zeros)?;
        Ok(())
    }

    /// [`Self::zero_block_on_disk`] for a newly allocated *data* block,
    /// skipped while [`Self::skip_data_zero`] says the caller is about to
    /// overwrite the whole block anyway.
    fn zero_new_data_block(&mut self, blk: u32) -> Result<()> {
        if self.skip_data_zero {
            return Ok(());
        }
        self.zero_block_on_disk(blk)
    }

    /// Write a pending run of whole blocks gathered by
    /// [`Self::write_at_pos`]: `(device offset, data offset, length)`.
    fn write_pending(&mut self, data: &[u8], run: &mut Option<(u64, usize, usize)>) -> Result<()> {
        if let Some((abs, from, len)) = run.take() {
            self.ext.autogrow_sync_dev(self.dev)?;
            self.dev.write_at(abs, &data[from..from + len])?;
        }
        Ok(())
    }

    /// Write `data` at byte offset `pos` of the file. Performs RMW on
    /// blocks where the write doesn't cover the whole block; whole-block
    /// writes go straight to the device. Allocates missing blocks via
    /// the indirect tree.
    fn write_at_pos(&mut self, pos: u64, data: &[u8]) -> Result<u64> {
        if data.is_empty() {
            return Ok(0);
        }
        let bs = self.ext.layout.block_size as u64;
        // Logical block indexes and the file length in blocks are u32.
        // Check before casting and touching an existing block.
        if data.len() as u64 > (u64::from(u32::MAX) * bs).saturating_sub(pos) {
            return Err(crate::Error::Unsupported(
                "ext: write exceeds maximum file length".into(),
            ));
        }
        let blocks = (pos + data.len() as u64).div_ceil(bs) - pos / bs;
        self.commit_before_allocating(blocks)?;
        let mut written = 0u64;
        let mut cur_pos = pos;
        // Whole blocks landing on consecutive physical blocks are merged
        // into one device write; `pending` is that run.
        let mut pending: Option<(u64, usize, usize)> = None;
        let mut rmw: Vec<u8> = Vec::new();
        while written < data.len() as u64 {
            let n = (cur_pos / bs) as u32;
            let off_in_block = (cur_pos % bs) as usize;
            let space = bs as usize - off_in_block;
            let to_write = (data.len() - written as usize).min(space);
            let from = written as usize;
            let whole = off_in_block == 0 && to_write == bs as usize;

            // A block about to be overwritten whole needn't be zeroed
            // first. If allocation stops partway through (e.g. ENOSPC),
            // land the successful prefix and advance i_size below. Write
            // reports a short count and write_all retries the remainder.
            self.skip_data_zero = whole;
            let alloc = self.get_or_alloc_block(n);
            self.skip_data_zero = false;
            let blk = match alloc {
                Ok(b) => b,
                Err(_) if written > 0 => break,
                Err(e) => return Err(e),
            };
            let abs = blk as u64 * bs;

            if whole {
                match pending {
                    Some((start, _, len))
                        if start + len as u64 == abs && (len as u64) < MAX_IO_RUN_BLOCKS * bs =>
                    {
                        pending = pending.map(|(a, f, l)| (a, f, l + to_write));
                    }
                    _ => {
                        self.write_pending(data, &mut pending)?;
                        pending = Some((abs, from, to_write));
                    }
                }
            } else {
                self.write_pending(data, &mut pending)?;
                // RMW.
                self.ext.autogrow_sync_dev(self.dev)?;
                rmw.resize(bs as usize, 0);
                self.dev.read_at(abs, &mut rmw)?;
                rmw[off_in_block..off_in_block + to_write]
                    .copy_from_slice(&data[from..from + to_write]);
                self.dev.write_at(abs, &rmw)?;
            }
            written += to_write as u64;
            cur_pos += to_write as u64;
        }
        self.write_pending(data, &mut pending)?;
        // Update inode size if we extended past the previous EOF.
        if cur_pos > self.len {
            self.set_inode_size(cur_pos)?;
        }
        Ok(written)
    }

    /// Read up to `out.len()` bytes from `pos`. Holes read back as zeros.
    fn read_at_pos(&mut self, pos: u64, out: &mut [u8]) -> Result<usize> {
        if pos >= self.len {
            return Ok(0);
        }
        let bs = self.ext.layout.block_size as u64;
        let remaining_in_file = self.len - pos;
        let mut read = 0usize;
        let max = (out.len() as u64).min(remaining_in_file) as usize;
        let mut cur_pos = pos;
        while read < max {
            let n = (cur_pos / bs) as u32;
            let off_in_block = (cur_pos % bs) as usize;
            let space = bs as usize - off_in_block;
            let mut to_read = (max - read).min(space);

            // Extend over following blocks that are physically
            // consecutive (or, for a hole, also holes) and read the lot
            // straight into `out` — no bounce buffer, one device call.
            let blk = self.read_logical_block(n)?;
            let mut blocks = 1u64;
            while read + to_read < max && blocks < MAX_IO_RUN_BLOCKS {
                let next = self.read_logical_block(n + blocks as u32)?;
                let continues = if blk == 0 {
                    next == 0
                } else {
                    blk.checked_add(blocks as u32) == Some(next)
                };
                if !continues {
                    break;
                }
                to_read += (max - read - to_read).min(bs as usize);
                blocks += 1;
            }
            if blk == 0 {
                // Hole → zeros.
                out[read..read + to_read].fill(0);
            } else {
                self.dev.read_at(
                    blk as u64 * bs + off_in_block as u64,
                    &mut out[read..read + to_read],
                )?;
            }
            read += to_read;
            cur_pos += to_read as u64;
        }
        Ok(read)
    }

    /// Grow the file to `new_len`, allocating new blocks (zero-filled) as
    /// needed. Existing content is preserved. Updates `i_size`.
    fn grow_to(&mut self, new_len: u64) -> Result<()> {
        let bs = self.ext.layout.block_size as u64;
        let old_len = self.len;
        if new_len <= old_len {
            return Ok(());
        }
        if new_len > u64::from(u32::MAX) * bs {
            return Err(crate::Error::Unsupported(
                "ext: resize exceeds maximum file length".into(),
            ));
        }
        self.commit_before_allocating(new_len.div_ceil(bs) - old_len.div_ceil(bs))?;
        // If the old length didn't fill its last block, the trailing
        // bytes of that block must read as zero. The freshly-allocated
        // tail blocks are already zeroed by `zero_block_on_disk`, but
        // the *existing* tail block needs a partial zero-fill.
        if !old_len.is_multiple_of(bs) {
            let last_n = (old_len / bs) as u32;
            let blk = self.read_logical_block(last_n)?;
            if blk != 0 {
                let off = (old_len % bs) as usize;
                let mut buf = vec![0u8; bs as usize];
                self.dev.read_at(blk as u64 * bs, &mut buf)?;
                for b in &mut buf[off..] {
                    *b = 0;
                }
                self.dev.write_at(blk as u64 * bs, &buf)?;
            }
        }
        // Make sure all logical blocks up through new_len-1 exist.
        let last_needed = if new_len == 0 {
            0
        } else {
            ((new_len - 1) / bs) as u32
        };
        let first_to_alloc = old_len.div_ceil(bs) as u32;
        for n in first_to_alloc..=last_needed {
            // Allocate (and zero) the block. We don't care about its
            // physical number — the indirect tree records it.
            if let Err(e) = self.get_or_alloc_block(n) {
                // A failed set_len leaves i_size unchanged. Undo the
                // partial extension so no allocated tail remains past EOF.
                self.free_blocks_from(first_to_alloc)?;
                return Err(e);
            }
        }
        self.set_inode_size(new_len)?;
        Ok(())
    }

    /// Shrink the file to `new_len`. Frees blocks past the new tail.
    fn shrink_to(&mut self, new_len: u64) -> Result<()> {
        let bs = self.ext.layout.block_size as u64;
        if new_len >= self.len {
            return Ok(());
        }
        // First block whose logical index is wholly outside the new
        // length, i.e. `ceil(new_len / bs)`.
        let from = new_len.div_ceil(bs) as u32;
        self.free_blocks_from(from)?;
        self.set_inode_size(new_len)?;
        Ok(())
    }
}

impl<'a> Read for Ext2FileHandle<'a> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.read_at_pos(self.pos, buf).map_err(io::Error::other)?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl<'a> Write for Ext2FileHandle<'a> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.write_at_pos(self.pos, buf).map_err(io::Error::other)?;
        self.pos += n;
        Ok(n as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        // Settle the extent tree and `i_blocks`: writes stage the run
        // list in memory, so without this a `flush` would leave the
        // inode describing the pre-write tree.
        self.recompute_blocks_512().map_err(io::Error::other)
    }
}

impl<'a> Seek for Ext2FileHandle<'a> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new_pos = match pos {
            SeekFrom::Start(p) => p as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
            SeekFrom::End(d) => self.len as i128 + d as i128,
        };
        self.pos = u64::try_from(new_pos)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seek outside u64 range"))?;
        Ok(self.pos)
    }
}

impl<'a> FileHandle for Ext2FileHandle<'a> {
    fn len(&self) -> u64 {
        self.len
    }

    fn set_len(&mut self, new_len: u64) -> Result<()> {
        if new_len > self.len {
            self.grow_to(new_len)?;
        } else if new_len < self.len {
            self.shrink_to(new_len)?;
        }
        self.recompute_blocks_512()?;
        Ok(())
    }

    fn sync(&mut self) -> Result<()> {
        self.recompute_blocks_512()?;
        self.ext.flush(self.dev)
    }
}

impl<'a> Drop for Ext2FileHandle<'a> {
    fn drop(&mut self) {
        // Best-effort: refresh blocks_512 so a subsequent flush sees the
        // right sector count. Don't propagate errors from Drop.
        let _ = self.recompute_blocks_512();
    }
}

/// Open a regular file for read/write at `path`. Accepts ext2/3/4 images.
/// If the image has a JBD2 journal with committed-but-not-checkpointed
/// transactions (`s_start != 0`), they are replayed onto the filesystem
/// before the handle attaches. Returns [`crate::Error::Unsupported`] if:
/// - the image is a journal device (`INCOMPAT_JOURNAL_DEV`)
/// - the inode's extent tree has `depth > 1` (depth-0 and depth-1 are
///   supported; multi-level trees with two or more idx levels are not
///   yet implemented).
pub(crate) fn open_file_rw_ext<'a>(
    ext: &'a mut Ext,
    dev: &'a mut dyn BlockDevice,
    path: &std::path::Path,
    flags: crate::fs::OpenFlags,
    meta: Option<crate::fs::FileMeta>,
) -> Result<Box<dyn FileHandle + 'a>> {
    let fi = ext.sb.feature_incompat;
    if fi & constants::feature::INCOMPAT_JOURNAL_DEV != 0 {
        return Err(crate::Error::Unsupported(
            "ext: image is an external journal device — partial writes not applicable".into(),
        ));
    }
    // Replay any committed-but-not-checkpointed transactions before we
    // start mutating in-place. A clean journal (s_start == 0) is a
    // no-op replay; an interrupted commit leaves data blocks in the log
    // ring that we apply here.
    // `replay_pending_journal` reads an attached external journal as
    // well as the internal one, and reloads the bitmaps and group
    // descriptors from disk after a replay (our in-memory copy may have
    // been stamped by an earlier flush).
    ext.replay_pending_journal(dev)?;

    let path_str = path
        .to_str()
        .ok_or_else(|| crate::Error::InvalidArgument(format!("ext: non-UTF-8 path {path:?}")))?;

    // Only a missing leaf is creatable. A failed lookup (including a
    // non-directory parent) must never be treated as an empty slot.
    let ino = if flags.create {
        let (parent, name) = super::split_path(path)?;
        let parent_str = parent
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ext: non-UTF-8 parent path".into()))?;
        let parent_ino = ext.path_to_inode(dev, parent_str)?;
        if let Some(ino) = ext.lookup_dir_entry(dev, parent_ino, name.as_bytes())? {
            ino
        } else {
            let meta = meta.ok_or_else(|| {
                crate::Error::InvalidArgument(
                    "ext: open_file_rw with create=true requires meta".into(),
                )
            })?;
            // Create an empty file via add_file_to_streaming, which
            // wires up the dir entry and stages the inode.
            let mut empty = std::io::empty();
            ext.add_file_to_streaming(dev, parent_ino, name.as_bytes(), &mut empty, 0, meta)?
        }
    } else {
        ext.path_to_inode(dev, path_str)?
    };

    let inode = ext.read_inode(dev, ino)?;
    if inode.mode & S_IFMT != S_IFREG {
        return Err(crate::Error::InvalidArgument(format!(
            "ext: {path_str} is not a regular file"
        )));
    }
    reject_inline_data(&inode, ino)?;
    let mut len = inode.file_size();

    let mut handle = Ext2FileHandle::new(ext, dev, ino, len)?;
    if flags.truncate && len > 0 {
        handle.shrink_to(0)?;
        handle.recompute_blocks_512()?;
        len = 0;
    }
    if flags.append {
        handle.pos = len;
    }
    Ok(Box::new(handle))
}

/// Open an already-resolved inode for read/write without traversing
/// the path namespace. Used by the FUSE adapter (which receives inode
/// numbers from the kernel) and by other consumers that already know
/// the inode. Same journal-replay + extent-depth gating as
/// `open_file_rw_ext`.
pub fn open_file_rw_ext_by_inode<'a>(
    ext: &'a mut Ext,
    dev: &'a mut dyn BlockDevice,
    ino: u32,
) -> Result<Ext2FileHandle<'a>> {
    let fi = ext.sb.feature_incompat;
    if fi & constants::feature::INCOMPAT_JOURNAL_DEV != 0 {
        return Err(crate::Error::Unsupported(
            "ext: image is an external journal device — partial writes not applicable".into(),
        ));
    }
    ext.replay_pending_journal(dev)?;
    let inode = ext.read_inode(dev, ino)?;
    if inode.mode & S_IFMT != S_IFREG {
        return Err(crate::Error::InvalidArgument(format!(
            "ext: inode {ino} is not a regular file (mode={:#o})",
            inode.mode
        )));
    }
    reject_inline_data(&inode, ino)?;
    let len = inode.file_size();
    Ext2FileHandle::new(ext, dev, ino, len)
}

/// The rw handle addresses file bytes through `i_block` as block
/// pointers / an extent tree. On an `EXT4_INLINE_DATA_FL` inode those 60
/// bytes *are* the file body, so a write would treat file contents as
/// block numbers and scribble over unrelated blocks. Refuse cleanly.
pub(crate) fn reject_inline_data(inode: &super::Inode, ino: u32) -> Result<()> {
    if inode.flags & constants::EXT4_INLINE_DATA_FL != 0 {
        return Err(crate::Error::Unsupported(format!(
            "ext: inode {ino} stores its data inline (EXT4_INLINE_DATA_FL); in-place \
             writes and truncation of inline-data files are not supported"
        )));
    }
    Ok(())
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

#[inline]
fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}
