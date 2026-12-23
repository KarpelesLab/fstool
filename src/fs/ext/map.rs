//! Run-at-a-time logical → physical block mapping.
//!
//! [`Ext::file_block`] answers "where is logical block `n`?" one block at
//! a time, re-walking the indirect chain or extent tree (one device read
//! per tree level) on every call. Readers that walk a file front to back
//! want the whole contiguous stretch instead: [`Ext::file_block_run`]
//! returns, from one walk, how many blocks from `n` on are physically
//! contiguous (or all holes), so the caller can fetch them with a single
//! device read and skip the tree walk for every block after the first.

use super::constants;
use super::extent;
use super::inode::Inode;
use super::{BlockDevice, Ext};
use crate::Result;

/// A stretch of a file's logical blocks that maps to consecutive physical
/// blocks: logical block `n + k` lives at `phys + k` for every `k < len`.
/// `phys == 0` means the whole stretch is a hole (reads as zeroes).
/// `len` is always at least 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BlockRun {
    pub phys: u32,
    pub len: u32,
}

impl BlockRun {
    fn hole(len: u64) -> Self {
        Self {
            phys: 0,
            len: len.clamp(1, u32::MAX as u64) as u32,
        }
    }

    /// Physical block of the `k`-th block of the run (`k < len`).
    pub(crate) fn phys_at(&self, k: u32) -> u32 {
        if self.phys == 0 { 0 } else { self.phys + k }
    }
}

/// Run of block pointers starting with `first`: consecutive zeroes (a
/// hole) or consecutive physical numbers.
fn ptr_run(first: u32, rest: impl Iterator<Item = u32>) -> BlockRun {
    let mut len = 1u32;
    for p in rest {
        let continues = if first == 0 {
            p == 0
        } else {
            first.checked_add(len) == Some(p)
        };
        if !continues {
            break;
        }
        len += 1;
    }
    BlockRun { phys: first, len }
}

/// Pointer run inside an indirect block, starting at slot `idx`.
fn ptr_block_run(buf: &[u8], idx: u32) -> BlockRun {
    let mut it = buf[idx as usize * 4..]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c));
    let first = it.next().unwrap_or(0);
    ptr_run(first, it)
}

fn read_ptr(buf: &[u8], idx: u32) -> u32 {
    let off = idx as usize * 4;
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

/// Resolve the run starting at `n` within one extent leaf. `limit` is the
/// exclusive logical end of the subtree the leaf was reached through (the
/// next index entry's first block): past it a lookup routes elsewhere.
///
/// Matches a per-block lookup block for block: the first extent
/// covering `n` wins and an unwritten extent reads as a hole. The run is
/// cut at the start of every other extent beginning after `n` so that a
/// forged, overlapping extent list cannot make a later block resolve
/// differently from what a per-block lookup would return.
///
/// Block numbers here are 32-bit (`s_blocks_count_lo`). An extent whose
/// 48-bit start puts `n` past that points outside any filesystem this
/// reads, as the kernel's extent checks (`ext4_inode_block_valid`) find;
/// it is refused rather than cut to its low 32 bits, which would land on
/// an unrelated block.
pub(crate) fn run_in_extents(runs: &[extent::ExtentRun], n: u32, limit: u64) -> Result<BlockRun> {
    let n64 = n as u64;
    let mut cap = limit;
    let mut hit: Option<&extent::ExtentRun> = None;
    for r in runs {
        let start = r.logical as u64;
        let end = start + r.actual_len() as u64;
        if hit.is_none() && n64 >= start && n64 < end {
            hit = Some(r);
            cap = cap.min(end);
            continue;
        }
        if start > n64 {
            cap = cap.min(start);
        }
    }
    let len = cap.saturating_sub(n64);
    match hit {
        Some(r) if !r.is_unwritten() => {
            let phys = r.physical + (n64 - r.logical as u64);
            let Ok(phys) = u32::try_from(phys) else {
                return Err(crate::Error::InvalidImage(format!(
                    "ext4: extent maps logical block {n} to block {phys}, past 32-bit \
                     block numbers"
                )));
            };
            if phys == 0 {
                return Ok(BlockRun::hole(1));
            }
            // Never let `phys + k` wrap: the run stops at the last 32-bit
            // block, and a lookup past it refuses the rest.
            let room = u32::MAX as u64 - phys as u64 + 1;
            Ok(BlockRun {
                phys,
                len: len.min(room).clamp(1, u32::MAX as u64) as u32,
            })
        }
        _ => Ok(BlockRun::hole(len)),
    }
}

/// Pick the child of an index node covering `n`: the last entry whose
/// first block is `<= n`, scanning in on-disk order and stopping at the
/// first entry past `n` (exactly as the per-block lookup does). Returns
/// the child and the first block of that stopping entry, which bounds
/// the child's logical range.
fn pick_child(
    entries: impl Iterator<Item = extent::ExtentIdx>,
    n: u32,
) -> (Option<extent::ExtentIdx>, u64) {
    let mut chosen = None;
    for idx in entries {
        if idx.block <= n {
            chosen = Some(idx);
        } else {
            return (chosen, idx.block as u64);
        }
    }
    (chosen, u32::MAX as u64 + 1)
}

impl Ext {
    /// The contiguous mapping that starts at logical block `n` of `ino`:
    /// [`Ext::file_block`]`(n + k)` is [`BlockRun::phys_at`]`(k)` for every
    /// `k < len`. Costs one tree walk, like a single `file_block` call.
    pub(crate) fn file_block_run(
        &self,
        dev: &mut dyn BlockDevice,
        ino: &Inode,
        n: u32,
    ) -> Result<BlockRun> {
        let run = self.file_block_run_unchecked(dev, ino, n)?;
        self.run_in_volume(n, run)
    }

    /// Refuse a mapping that leaves the volume, and cut a run at its
    /// last block. A block pointer or extent at or past `s_blocks_count`
    /// is damage (the kernel's `ext4_inode_block_valid` refuses it too);
    /// followed, it would read whatever lies after the filesystem on the
    /// device, or fail with a bare I/O error.
    pub(crate) fn run_in_volume(&self, n: u32, run: BlockRun) -> Result<BlockRun> {
        if run.phys == 0 {
            return Ok(run);
        }
        let blocks = self.layout.blocks_count;
        if run.phys >= blocks {
            return Err(crate::Error::InvalidImage(format!(
                "ext: logical block {n} maps to block {}, past the volume's {blocks} blocks",
                run.phys
            )));
        }
        Ok(BlockRun {
            phys: run.phys,
            len: run.len.min(blocks - run.phys),
        })
    }

    fn file_block_run_unchecked(
        &self,
        dev: &mut dyn BlockDevice,
        ino: &Inode,
        n: u32,
    ) -> Result<BlockRun> {
        if ino.flags & constants::EXT4_EXTENTS_FL != 0 {
            return self.file_block_run_extent(dev, ino, n);
        }
        let direct = constants::N_DIRECT as u32;
        if n < direct {
            let slots = &ino.block[n as usize..constants::N_DIRECT];
            return Ok(ptr_run(slots[0], slots[1..].iter().copied()));
        }
        let ptrs = self.layout.block_size / 4;
        let mut buf = vec![0u8; self.layout.block_size as usize];
        let mut n_off = n - direct;
        // Single-indirect.
        if n_off < ptrs {
            let ind = ino.block[constants::IDX_INDIRECT];
            if ind == 0 {
                return Ok(BlockRun::hole((ptrs - n_off) as u64));
            }
            self.read_block(dev, ind, &mut buf)?;
            return Ok(ptr_block_run(&buf, n_off));
        }
        n_off -= ptrs;
        // Double-indirect.
        if n_off < ptrs * ptrs {
            let dind = ino.block[constants::IDX_DOUBLE_INDIRECT];
            if dind == 0 {
                return Ok(BlockRun::hole((ptrs * ptrs - n_off) as u64));
            }
            self.read_block(dev, dind, &mut buf)?;
            let sub = read_ptr(&buf, n_off / ptrs);
            if sub == 0 {
                return Ok(BlockRun::hole((ptrs - n_off % ptrs) as u64));
            }
            self.read_block(dev, sub, &mut buf)?;
            return Ok(ptr_block_run(&buf, n_off % ptrs));
        }
        n_off -= ptrs * ptrs;
        // Triple-indirect (`ptrs³` saturates exactly as in `file_block`).
        let cap = ptrs.saturating_mul(ptrs).saturating_mul(ptrs);
        if n_off < cap {
            let tind = ino.block[constants::IDX_TRIPLE_INDIRECT];
            if tind == 0 {
                return Ok(BlockRun::hole((cap - n_off) as u64));
            }
            self.read_block(dev, tind, &mut buf)?;
            let dind = read_ptr(&buf, n_off / (ptrs * ptrs));
            let rem = n_off % (ptrs * ptrs);
            if dind == 0 {
                return Ok(BlockRun::hole((ptrs * ptrs - rem) as u64));
            }
            self.read_block(dev, dind, &mut buf)?;
            let sub = read_ptr(&buf, rem / ptrs);
            if sub == 0 {
                return Ok(BlockRun::hole((ptrs - rem % ptrs) as u64));
            }
            self.read_block(dev, sub, &mut buf)?;
            return Ok(ptr_block_run(&buf, rem % ptrs));
        }
        Err(crate::Error::InvalidImage(format!(
            "ext: logical block {n} exceeds triple-indirect range"
        )))
    }

    /// Extent-tree flavour of [`Self::file_block_run`]. Descends exactly
    /// like the per-block lookup (same depth, cycle and entry-count
    /// checks), narrowing the logical window at each index level so the
    /// returned run never crosses into a sibling subtree.
    pub(crate) fn file_block_run_extent(
        &self,
        dev: &mut dyn BlockDevice,
        ino: &Inode,
        n: u32,
    ) -> Result<BlockRun> {
        let iblock = extent::iblock_to_bytes(&ino.block);
        let header = extent::decode_header(&iblock[..12])?;
        if header.depth == 0 {
            let (_, runs) = extent::decode_depth0_iblock(&iblock)?;
            return run_in_extents(&runs, n, u32::MAX as u64 + 1);
        }
        // The descent below reads one block per level and checks each
        // against every block seen so far, so a forged `eh_depth` (up to
        // 65535) would cost that many reads, and quadratic work, on every
        // lookup. ext4 trees are never deeper than
        // `EXT4_MAX_EXTENT_DEPTH`; the kernel refuses a deeper one before
        // reading any of it (`ext4_find_extent`), as the writer here does.
        if header.depth > super::EXT4_MAX_EXTENT_DEPTH {
            return Err(crate::Error::InvalidImage(format!(
                "ext4: extent tree depth {} exceeds max {}",
                header.depth,
                super::EXT4_MAX_EXTENT_DEPTH
            )));
        }
        // Pick the child subtree from the inline (`i_block`) index node.
        let (_, indices) = extent::decode_idx_iblock(&iblock)?;
        let (chosen, mut limit) = pick_child(indices.iter().copied(), n);
        let Some(chosen) = chosen else {
            return Ok(BlockRun::hole(limit - n as u64));
        };
        let mut child = chosen.child_block()?;

        // A malicious image can craft an extent tree whose internal nodes
        // don't decrease in depth (or that points back at an ancestor
        // block), producing an unbounded loop. Bound the descent by the
        // declared inline depth, require each child's depth to be strictly
        // one less than its parent's, validate the entry count against the
        // per-block index capacity before iterating, and track visited
        // physical blocks to reject cycles.
        let bs = self.layout.block_size as usize;
        let max_entries_per_block = (bs.saturating_sub(12) / 12) as u16;
        let mut parent_depth = header.depth;
        let mut visited: Vec<u32> = Vec::new();
        let mut buf = vec![0u8; bs];
        loop {
            if visited.len() > header.depth as usize {
                return Err(crate::Error::InvalidImage(
                    "ext4: extent tree deeper than declared depth".into(),
                ));
            }
            if visited.contains(&child) {
                return Err(crate::Error::InvalidImage(format!(
                    "ext4: extent tree cycle through physical block {child}"
                )));
            }
            visited.push(child);

            self.read_block(dev, child, &mut buf)?;
            let h = extent::decode_header(&buf[..12])?;
            if parent_depth == 0 || h.depth != parent_depth - 1 {
                return Err(crate::Error::InvalidImage(format!(
                    "ext4: extent node depth {} not one less than parent {parent_depth}",
                    h.depth
                )));
            }
            if h.depth == 0 {
                let (_, runs) = extent::decode_leaf_block(&buf)?;
                return run_in_extents(&runs, n, limit);
            }
            if h.entries > max_entries_per_block {
                return Err(crate::Error::InvalidImage(format!(
                    "ext4: extent index claims {} entries, block holds at most {max_entries_per_block}",
                    h.entries
                )));
            }
            let entries = (0..h.entries as usize).map(|i| {
                let off = 12 + i * 12;
                extent::decode_idx(&buf[off..off + 12])
            });
            let (chosen, node_limit) = pick_child(entries, n);
            limit = limit.min(node_limit);
            match chosen {
                Some(c) => child = c.child_block()?,
                None => return Ok(BlockRun::hole(limit - n as u64)),
            }
            parent_depth = h.depth;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn er(logical: u32, len: u16, physical: u64) -> extent::ExtentRun {
        extent::ExtentRun {
            logical,
            len,
            physical,
        }
    }

    #[test]
    fn ptr_runs() {
        assert_eq!(
            ptr_run(10, [11, 12, 20].into_iter()),
            BlockRun { phys: 10, len: 3 }
        );
        assert_eq!(
            ptr_run(0, [0, 0, 5].into_iter()),
            BlockRun { phys: 0, len: 3 }
        );
        assert_eq!(
            ptr_run(u32::MAX, [0].into_iter()),
            BlockRun {
                phys: u32::MAX,
                len: 1
            }
        );
    }

    #[test]
    fn extent_runs_match_per_block_resolution() {
        let runs = [er(0, 4, 100), er(4, 2, 200), er(10, 3, 300)];
        assert_eq!(
            run_in_extents(&runs, 1, u32::MAX as u64 + 1).unwrap(),
            BlockRun { phys: 101, len: 3 }
        );
        // Gap between extents is a hole up to the next extent.
        assert_eq!(
            run_in_extents(&runs, 6, u32::MAX as u64 + 1).unwrap(),
            BlockRun { phys: 0, len: 4 }
        );
        // Bounded by the subtree limit.
        assert_eq!(
            run_in_extents(&runs, 10, 12).unwrap(),
            BlockRun { phys: 300, len: 2 }
        );
        // Overlapping forged extents: the run stops where a different
        // extent would take over in a per-block lookup.
        let forged = [er(5, 10, 500), er(0, 20, 1000)];
        let r = run_in_extents(&forged, 2, u32::MAX as u64 + 1).unwrap();
        assert_eq!(r, BlockRun { phys: 1002, len: 3 });
        // Unwritten extent (len > 32768) reads as a hole.
        let unwritten = [er(0, 32768 + 5, 100)];
        assert_eq!(
            run_in_extents(&unwritten, 0, u32::MAX as u64 + 1).unwrap(),
            BlockRun { phys: 0, len: 5 }
        );
    }

    /// A 48-bit extent start past 32-bit block numbers used to be cut to
    /// its low 32 bits (here: block 7), sending reads and writes of the
    /// file to an unrelated block. It is refused, and an extent that
    /// crosses the limit maps only up to it.
    #[test]
    fn extent_past_32_bit_block_numbers_is_refused() {
        let high = [er(0, 4, (1u64 << 32) + 7)];
        assert!(run_in_extents(&high, 1, u32::MAX as u64 + 1).is_err());
        let crossing = [er(0, 4, u32::MAX as u64 - 1)];
        assert_eq!(
            run_in_extents(&crossing, 0, u32::MAX as u64 + 1).unwrap(),
            BlockRun {
                phys: u32::MAX - 1,
                len: 2
            }
        );
        assert!(run_in_extents(&crossing, 2, u32::MAX as u64 + 1).is_err());
    }
}
