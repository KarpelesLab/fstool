//! CTZ skip-lists — how littlefs stores files too large to inline.
//!
//! The arithmetic lives in [`super::index`]; this module is the device
//! I/O built on it: walking a skip-list, traversing one for the allocator,
//! and writing a file's blocks out.

use crate::io::Read;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use crate::block::BlockDevice;
use crate::{Error, Result};

use super::alloc::Alloc;
use super::mdir::Geom;

/// Number of skip pointers stored at the start of block `index`.
pub use super::index::pointers;

/// Bytes of file data block `index` can hold.
pub fn payload(geom: &Geom, index: u32) -> u32 {
    super::index::payload(geom.block_size, index)
}

/// Map a file offset to `(block index, offset within that block)` — see
/// [`super::index::index_of`].
pub fn index_of(geom: &Geom, off: u32) -> (u32, u32) {
    super::index::index_of(geom.block_size, off)
}

/// Read one skip pointer out of a block.
fn read_pointer(dev: &mut dyn BlockDevice, geom: &Geom, block: u32, slot: u32) -> Result<u32> {
    if block >= geom.block_count {
        return Err(Error::InvalidImage(format!(
            "littlefs: file block {block} beyond block count {}",
            geom.block_count
        )));
    }
    let mut b = [0u8; 4];
    dev.read_at(geom.offset(block) + 4 * slot as u64, &mut b)?;
    Ok(u32::from_le_bytes(b))
}

/// Read the first `count` (1 or 2) skip pointers of a block in one device
/// read.
fn read_pointers(
    dev: &mut dyn BlockDevice,
    geom: &Geom,
    block: u32,
    count: u32,
) -> Result<[u32; 2]> {
    if block >= geom.block_count {
        return Err(Error::InvalidImage(format!(
            "littlefs: file block {block} beyond block count {}",
            geom.block_count
        )));
    }
    let mut b = [0u8; 8];
    let n = 4 * count.clamp(1, 2) as usize;
    dev.read_at(geom.offset(block), &mut b[..n])?;
    Ok([
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
    ])
}

/// Largest file, in blocks, [`block_map`] will index — 4 MiB of table.
/// Bigger files fall back to walking the skip-list per block.
pub const MAX_MAPPED_BLOCKS: u32 = 1 << 20;

/// Every block of a file, in file order (`map[i]` is block index `i`).
///
/// The skip-list only points backwards, so reading a file front to back
/// would otherwise cost an O(log n) walk from the head for every block.
/// One traversal — about one small read per 1.5 blocks — indexes the whole
/// file instead. Returns `None` when the file is empty or larger than
/// [`MAX_MAPPED_BLOCKS`].
pub fn block_map(
    dev: &mut dyn BlockDevice,
    geom: &Geom,
    head: u32,
    size: u32,
) -> Result<Option<Vec<u32>>> {
    if size == 0 {
        return Ok(None);
    }
    let (last, _) = index_of(geom, size - 1);
    if last >= MAX_MAPPED_BLOCKS {
        return Ok(None);
    }
    let mut map = Vec::with_capacity(last as usize + 1);
    traverse(dev, geom, head, size, &mut |b| map.push(b))?;
    map.reverse();
    if map.len() != last as usize + 1 {
        return Err(Error::InvalidImage(
            "littlefs: skip-list length disagrees with the file size".into(),
        ));
    }
    if let Some(b) = map.iter().find(|&&b| b >= geom.block_count) {
        return Err(Error::InvalidImage(format!(
            "littlefs: file block {b} beyond block count {}",
            geom.block_count
        )));
    }
    Ok(Some(map))
}

/// Walk the skip-list to the block holding file offset `pos`, returning it
/// and the byte offset to read from inside it.
pub fn find(
    dev: &mut dyn BlockDevice,
    geom: &Geom,
    head: u32,
    size: u32,
    pos: u32,
) -> Result<(u32, u32)> {
    if size == 0 {
        return Err(Error::InvalidArgument(
            "littlefs: seek inside an empty file".into(),
        ));
    }
    let (mut current, _) = index_of(geom, size - 1);
    let (target, off) = index_of(geom, pos);
    let mut head = head;
    // Each hop follows the largest pointer that doesn't overshoot, so the
    // walk costs O(log n) reads rather than O(n). `current` strictly
    // decreases, so a corrupt pointer can't spin here.
    while current > target {
        let (skip, step) = super::index::hop(current, target);
        head = read_pointer(dev, geom, head, skip)?;
        current -= step;
    }
    Ok((head, off))
}

/// Call `cb` once for every block of the file, from the head backwards.
pub fn traverse(
    dev: &mut dyn BlockDevice,
    geom: &Geom,
    head: u32,
    size: u32,
    cb: &mut dyn FnMut(u32),
) -> Result<()> {
    traverse_from(dev, geom, head, size, 0, cb)
}

/// Visit only the rewritten suffix, newest block first. Appending a
/// partial block should not rescan every preceding block of the file.
pub(super) fn traverse_from(
    dev: &mut dyn BlockDevice,
    geom: &Geom,
    head: u32,
    size: u32,
    from: u32,
    cb: &mut dyn FnMut(u32),
) -> Result<()> {
    if size == 0 {
        return Ok(());
    }
    let (mut index, _) = index_of(geom, size - 1);
    let mut head = head;
    while index >= from {
        cb(head);
        if index == from {
            break;
        }
        let count = (2 - (index & 1)).min(index - from);
        let heads = read_pointers(dev, geom, head, count)?;
        if count == 2 {
            cb(heads[0]);
        }
        head = heads[count as usize - 1];
        index -= count;
    }
    Ok(())
}

/// File offset the data in block `index` starts at — see
/// [`super::index::block_start`].
pub fn block_start(geom: &Geom, index: u32) -> u32 {
    super::index::block_start(geom.block_size, index)
}

/// Where the bytes written into a CTZ block come from.
///
/// Rewriting part of a file has to interleave data the caller supplies with
/// data still living in the old skip-list, and reading the latter needs the
/// same block device the writer is using — hence `dev` is threaded through
/// rather than captured.
pub trait ChunkSource {
    /// Fill `buf` with the file's contents starting at file offset `off`.
    fn fill(&mut self, dev: &mut dyn BlockDevice, off: u64, buf: &mut [u8]) -> Result<()>;
}

/// A source that simply streams from a reader.
pub struct ReaderSource<'r> {
    pub body: &'r mut dyn Read,
}

impl ChunkSource for ReaderSource<'_> {
    fn fill(&mut self, _dev: &mut dyn BlockDevice, _off: u64, buf: &mut [u8]) -> Result<()> {
        self.body.read_exact(buf).map_err(Error::from)
    }
}

/// Write file data as CTZ blocks.
///
/// Blocks are emitted starting at `index`, whose predecessor block is
/// `prev` (`None` only when `index` is 0) and whose first byte is at file
/// offset `file_off`. Returns the new head — the last block written — or
/// `prev` when there is nothing to write.
///
/// Exactly `len` bytes are pulled from `src`; nothing larger than one block
/// is ever held in memory.
#[allow(clippy::too_many_arguments)]
pub fn write_blocks(
    dev: &mut dyn BlockDevice,
    geom: &Geom,
    alloc: &mut Alloc,
    mut index: u32,
    mut prev: Option<u32>,
    mut file_off: u64,
    src: &mut dyn ChunkSource,
    len: u64,
) -> Result<Option<u32>> {
    let bs = geom.block_size as usize;
    let mut remaining = len;
    let mut image = vec![0xffu8; bs];
    let first = index;
    // `level[j]` is the block of the most recent index divisible by `2^j`
    // written by this call. Skip pointer `j` of block `i` targets index
    // `i - 2^j`, which is exactly that block whenever it is not older than
    // `first` — so a sequential write needs no pointer reads at all, and a
    // rebuild only reads the ones reaching back before its first block.
    let mut level = [0u32; 32];

    while remaining > 0 {
        let block = alloc.take()?;
        let skips = pointers(index);
        image.fill(0xff);

        // Skip pointers: the first is our predecessor, and each subsequent
        // one is found by following the previous pointer's own skip list.
        if skips > 0 {
            let mut p = prev.ok_or_else(|| {
                Error::InvalidArgument("littlefs: skip-list continuation without a head".into())
            })?;
            for j in 0..skips {
                if j > 0 {
                    let target = index - (1u32 << j);
                    p = if target >= first {
                        level[j as usize]
                    } else {
                        // `p` is block `index - 2^(j-1)`; its pointer `j-1`
                        // lands on `index - 2^j`.
                        read_pointer(dev, geom, p, j - 1)?
                    };
                }
                let o = 4 * j as usize;
                image[o..o + 4].copy_from_slice(&p.to_le_bytes());
            }
        }

        let cap = payload(geom, index) as u64;
        let n = cap.min(remaining) as usize;
        let start = 4 * skips as usize;
        src.fill(dev, file_off, &mut image[start..start + n])?;
        dev.write_at(geom.offset(block), &image)?;

        let divides = if index == 0 {
            32
        } else {
            index.trailing_zeros() + 1
        };
        for l in level.iter_mut().take(divides as usize) {
            *l = block;
        }
        prev = Some(block);
        index += 1;
        file_off += n as u64;
        remaining -= n as u64;
    }

    Ok(prev)
}
