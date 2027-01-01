//! XFS write path — per-AG bump-pointer allocator + inode helpers.
//!
//! After [`super::format::format`] returns, the on-disk image is a
//! valid v5 filesystem with the root inode chunk allocated in AG 0
//! (root + rbmino + rsumino) and the kernel journal stub already
//! written. This module adds methods on [`Xfs`] for populating the
//! volume with files, directories, symlinks, special files, and
//! extended attributes — plus the `remove` companion for tearing
//! entries down.
//!
//! - **Allocator.** Per-AG bump pointer + per-AG freed-extent list.
//!   `alloc_blocks_in_any_ag` round-robins across AGs, preferring a
//!   freed extent of exact size before bumping the pointer. Freed
//!   space comes from [`Xfs::remove`]. The BNO / CNT trees are
//!   re-emitted with all the AG's current extents at
//!   [`Xfs::flush_writes`] time, coalescing adjacent ranges.
//!
//! - **Inodes.** Multi-chunk INOBT, multi-AG hopping. Allocation tries
//!   every existing chunk across AGs in round-robin order; if every
//!   chunk is full, it allocates a fresh 64-inode chunk in the next AG
//!   with space. [`Xfs::remove`] frees its inode back to the chunk
//!   bitmap and zeroes the on-disk slot.
//!
//! - **Directories.** Start in block format, then promote to leaf and
//!   node format. The name index covers both staged and existing children.
//!
//! - **Symlinks.** ≤ 336 bytes → local (inline). 337 .. 4096 → remote,
//!   one v5 XSLM-headered block. Longer is `Error::Unsupported`.
//!
//! - **Files.** Streamed through a 64 KiB scratch buffer across one
//!   or more extents. The last write includes zero padding.
//!
//! - **Xattrs.** [`Xfs::add_xattr`] / [`Xfs::remove_xattr`] /
//!   [`Xfs::read_xattrs`] support both **shortform** (inline LOCAL
//!   attribute fork) and **leaf form** (one full FS-block leaf, via
//!   [`super::xattr_leaf`]). The writer picks the cheapest form that
//!   fits; promotion shortform → leaf happens transparently when the
//!   inline area overflows. Node-form (multi-leaf dabtree) is not
//!   implemented and surfaces `Error::Unsupported`.
//!
//! ## What's not done
//!
//! - Reverse-mapping B+tree, reference-count B+tree, FINOBT — disabled.
//! - Sparse inodes — disabled.
//! - Journal — only the empty-unmount-record stub is written; the
//!   kernel may emit a `dirty log` warning on first mount because we
//!   don't stamp `h_crc` in the record header. Mounts still succeed.
//! - Directory removal requires a block-format parent.
//! - Hard links — every directory entry points at a freshly allocated
//!   inode; calling `add_file` twice with the same target creates two
//!   independent inodes.

use std::io::Read;

use crate::Result;
use crate::block::BlockDevice;
use crate::fs::dir_batch::{DEFAULT_CAPACITY, DirBatch};

use super::Xfs;
use super::bmbt::Extent;
use super::dir::{
    XFS_DIR3_FT_BLKDEV, XFS_DIR3_FT_CHRDEV, XFS_DIR3_FT_DIR, XFS_DIR3_FT_FIFO,
    XFS_DIR3_FT_REG_FILE, XFS_DIR3_FT_SOCK, XFS_DIR3_FT_SYMLINK, encode_v5_block_dir,
    stamp_v5_dir_block_crc,
};
use super::format::{
    AG0_FREE_START, AG0_METADATA_BLOCKS, INODE_CHUNK_ALIGN, ROOT_CHUNK_AGBLOCK, XFS_ABTB_CRC_MAGIC,
    XFS_ABTC_CRC_MAGIC, XFS_BLOCKSIZE, XFS_BTREE_SBLOCK_V5_SIZE, XFS_IBT_CRC_MAGIC,
    XFS_INODES_PER_CHUNK, XFS_INODESIZE, XFS_INOPBLOCK, stamp_v5_btree_block_crc,
};
use super::inode::{
    S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFREG, S_IFSOCK, V3DinodeBuilder, XfsTimestamp,
    stamp_v3_inode_crc,
};
use super::rw::MAX_INLINE_EXTENTS;
use super::symlink::XFS_SYMLINK_HDR_SIZE;

/// Streaming-write scratch buffer size — never grow this above 64 KiB.
pub const SCRATCH_SIZE: usize = 64 * 1024;

/// INOBT leaf capacity: records of 16 B (`ir_startino` 4 + `ir_freecount`
/// 4 + `ir_free` 8) after the 56 B v5 short-form btree header.
const INOBT_RECS_PER_LEAF: usize = (XFS_BLOCKSIZE as usize - XFS_BTREE_SBLOCK_V5_SIZE) / 16;
/// INOBT node fan-out (= node `maxrecs`): each child costs a 4 B key plus a
/// 4 B pointer. The pointer array begins at `header + maxrecs * 4`.
const INOBT_PTRS_PER_NODE: usize = (XFS_BLOCKSIZE as usize - XFS_BTREE_SBLOCK_V5_SIZE) / 8;

/// Free-space B+tree fan-out: each BNO / CNT leaf record is a 4-byte
/// start block plus a 4-byte length, so one leaf holds 505 records at
/// the writer's 4 KiB block size. The writer emits single-leaf
/// free-space trees only, which caps how fragmented an AG may get.
const ABT_RECS_PER_LEAF: usize = (XFS_BLOCKSIZE as usize - XFS_BTREE_SBLOCK_V5_SIZE) / 8;

/// Special-file kind for [`Xfs::add_device`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    Char,
    Block,
    Fifo,
    Socket,
}

impl DeviceKind {
    fn s_ifmt(self) -> u16 {
        match self {
            Self::Char => S_IFCHR,
            Self::Block => S_IFBLK,
            Self::Fifo => S_IFIFO,
            Self::Socket => S_IFSOCK,
        }
    }
    fn ftype(self) -> u8 {
        match self {
            Self::Char => XFS_DIR3_FT_CHRDEV,
            Self::Block => XFS_DIR3_FT_BLKDEV,
            Self::Fifo => XFS_DIR3_FT_FIFO,
            Self::Socket => XFS_DIR3_FT_SOCK,
        }
    }
}

/// Per-entry metadata supplied with each write call. Mirrors the shape
/// of the crate-wide `FileMeta`, but kept module-local so this writer
/// is self-contained.
#[derive(Debug, Clone, Copy)]
pub struct EntryMeta {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u32,
    pub atime: u32,
    pub ctime: u32,
}

impl Default for EntryMeta {
    fn default() -> Self {
        Self {
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            atime: 0,
            ctime: 0,
        }
    }
}

impl EntryMeta {
    fn ts(&self) -> (XfsTimestamp, XfsTimestamp, XfsTimestamp) {
        (
            XfsTimestamp {
                sec: self.atime as i64,
                nsec: 0,
            },
            XfsTimestamp {
                sec: self.mtime as i64,
                nsec: 0,
            },
            XfsTimestamp {
                sec: self.ctime as i64,
                nsec: 0,
            },
        )
    }
}

/// In-memory state of an active inode chunk within a single AG.
/// An inode's attribute fork, lifted off disk so a rebuild of the data
/// fork can write it back unchanged. See
/// [`Xfs::attr_fork_copy`](super::Xfs::attr_fork_copy).
#[derive(Debug, Clone)]
struct AttrFork {
    /// `di_aformat` to restore.
    aformat: u8,
    /// `di_anextents` to restore.
    anextents: u16,
    /// The fork payload, exactly `bytes.len()` bytes long.
    bytes: Vec<u8>,
}

impl AttrFork {
    /// Pick the `di_forkoff` (in 8-byte words) for a rebuilt inode whose
    /// data fork now needs `data_len` bytes. Never shrinks below the
    /// inode's previous boundary — an unchanged fork layout is the common
    /// case and keeps the rewrite byte-stable.
    fn forkoff_for(&self, data_len: usize, prev_forkoff: u8, lit_size: usize) -> Result<u8> {
        let want = data_len.div_ceil(8).max(prev_forkoff as usize).max(1);
        if want * 8 + self.bytes.len() > lit_size {
            return Err(crate::Error::Unsupported(format!(
                "xfs: data fork ({data_len} bytes) and attribute fork ({} bytes) \
                 do not both fit in the {lit_size}-byte inode literal area",
                self.bytes.len()
            )));
        }
        Ok(want as u8)
    }
}

#[derive(Debug, Clone)]
struct InodeChunk {
    /// AG-relative inode number of slot 0.
    startino_ag: u32,
    /// Bitmap: bit i = inode i is free.
    ir_free: u64,
    /// AG-relative block where the chunk lives (`startino_ag >>
    /// inopblog`). Currently informational — kept so future code that
    /// physically zeroes the chunk on allocation can find it.
    #[allow(dead_code)]
    agblock: u32,
}

impl InodeChunk {
    /// Take the lowest free slot.
    fn alloc(&mut self) -> Option<u32> {
        if self.ir_free == 0 {
            return None;
        }
        let i = self.ir_free.trailing_zeros();
        self.ir_free &= !(1u64 << i);
        Some(self.startino_ag + i)
    }

    fn freecount(&self) -> u32 {
        self.ir_free.count_ones()
    }

    fn free_slot(&mut self, slot: u32) -> bool {
        if slot >= 64 {
            return false;
        }
        let mask = 1u64 << slot;
        if self.ir_free & mask != 0 {
            return false; // already free
        }
        self.ir_free |= mask;
        true
    }
}

/// Per-AG slice of the write state. Each AG has its own bump pointer,
/// inode-chunk list, and freed-extent list (returned to BNO/CNT on
/// flush).
#[derive(Debug, Clone)]
struct AgState {
    /// Bump pointer (AG-relative block); points at the next FS block
    /// the linear allocator hasn't handed out yet.
    next_agblock: u32,
    /// All inode chunks ever allocated in this AG.
    chunks: Vec<InodeChunk>,
    /// `(startblock, blockcount)` pairs of extents that were released
    /// by [`Xfs::remove`] and are available for reuse by future
    /// allocations in the same AG. Reclaim order is "newest first" —
    /// a fresh allocation tries the most recently freed extent before
    /// bumping the pointer.
    freed_extents: FreedExtents,
    /// AG-relative blocks reserved for the INOBT's leaf blocks when the
    /// tree needs two levels (block 6 becomes the root node). Held in
    /// the persistent state — and therefore excluded from the free-space
    /// B+trees and from further allocation — so a flush cannot hand the
    /// same blocks out twice. Empty for a single-leaf INOBT, whose leaf
    /// is the pre-reserved block 6.
    inobt_leaves: Vec<u32>,
    /// Every chunk before this index is full, so inode allocation starts
    /// its first-fit scan here instead of at chunk 0 (which made a bulk
    /// build quadratic in the number of chunks). Only ever a lower
    /// bound: `0` is always valid.
    first_free_chunk: usize,
    /// `startino_ag` → index into `chunks`, so freeing an inode finds its
    /// chunk with an ordered-map probe instead of a scan of every chunk
    /// (which made a bulk remove quadratic). Kept in step by
    /// [`AgState::new`] / [`AgState::push_chunk`], the only ways chunks
    /// are added; chunks are never removed.
    chunk_at: std::collections::BTreeMap<u32, usize>,
    /// No two chunks' 64-inode spans overlap, so the chunk starting at or
    /// just below an inode is the only one that can own it. Always true
    /// for chunks this writer allocates; a hostile INOBT can break it,
    /// and `chunk_of` then falls back to the first-match scan.
    chunks_disjoint: bool,
}

/// An AG's list of explicitly freed extents, `(startblock, blockcount)`.
///
/// The allocator's choices are defined by positions in this list (the
/// first exact-size match; the first of the longest), and the list is
/// edited with `push` / `swap_remove`. Those choices are kept exactly,
/// but answered through ordered `(blockcount, position)` indexes rather
/// than a scan of the whole list, which made many removes followed by
/// many adds quadratic.
#[derive(Debug, Clone, Default)]
struct FreedExtents {
    list: Vec<(u32, u32)>,
    /// `(blockcount, position)` of every entry.
    by_len: std::collections::BTreeSet<(u32, usize)>,
    /// `(blockcount, position)` of the entries whose start is a multiple
    /// of [`INODE_CHUNK_ALIGN`] (where inode chunks may go).
    by_len_aligned: std::collections::BTreeSet<(u32, usize)>,
}

impl FreedExtents {
    fn from_vec(list: Vec<(u32, u32)>) -> Self {
        let mut out = Self {
            list: Vec::with_capacity(list.len()),
            ..Self::default()
        };
        for e in list {
            out.push(e);
        }
        out
    }

    fn as_slice(&self) -> &[(u32, u32)] {
        &self.list
    }

    fn index(&mut self, pos: usize) {
        let (s, c) = self.list[pos];
        self.by_len.insert((c, pos));
        if s.is_multiple_of(INODE_CHUNK_ALIGN) {
            self.by_len_aligned.insert((c, pos));
        }
    }

    fn unindex(&mut self, pos: usize) {
        let (_, c) = self.list[pos];
        self.by_len.remove(&(c, pos));
        self.by_len_aligned.remove(&(c, pos));
    }

    fn push(&mut self, e: (u32, u32)) {
        self.list.push(e);
        self.index(self.list.len() - 1);
    }

    /// `Vec::swap_remove`, keeping the indexes in step.
    fn swap_remove(&mut self, pos: usize) -> (u32, u32) {
        let last = self.list.len() - 1;
        self.unindex(pos);
        if pos != last {
            self.unindex(last);
        }
        let out = self.list.swap_remove(pos);
        if pos != last {
            self.index(pos);
        }
        out
    }

    /// Position of the first entry of exactly `n` blocks whose start is a
    /// multiple of `align` — what
    /// `list.iter().position(|(s, c)| *c == n && s % align == 0)` gives.
    fn find_exact(&self, n: u32, align: u32) -> Option<usize> {
        let set = match align {
            1 => &self.by_len,
            INODE_CHUNK_ALIGN => &self.by_len_aligned,
            _ => {
                return self
                    .list
                    .iter()
                    .position(|(s, c)| *c == n && s.is_multiple_of(align));
            }
        };
        set.range((n, 0)..=(n, usize::MAX)).next().map(|&(_, p)| p)
    }

    /// `(position, start, blockcount)` of the first longest entry — what
    /// a scan keeping the first strictly-longer entry picks.
    fn first_longest(&self) -> Option<(usize, u32, u32)> {
        let &(len, _) = self.by_len.last()?;
        let &(_, pos) = self.by_len.range((len, 0)..).next()?;
        Some((pos, self.list[pos].0, len))
    }
}

/// The AG's free space as BNO/CNT leaf records: every explicitly freed
/// extent plus whatever the bump pointer has not handed out yet, sorted
/// by start block and coalesced.
fn coalesce_free_extents(st: &AgState, this_ag_blocks: u32) -> Vec<(u32, u32)> {
    let mut extents: Vec<(u32, u32)> = st.freed_extents.as_slice().to_vec();
    let tail = this_ag_blocks.saturating_sub(st.next_agblock);
    if tail > 0 {
        extents.push((st.next_agblock, tail));
    }
    extents.sort_by_key(|(s, _)| *s);
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(extents.len());
    for (s, c) in extents {
        if let Some((ls, lc)) = out.last_mut()
            && *ls + *lc == s
        {
            *lc += c;
            continue;
        }
        out.push((s, c));
    }
    out
}

impl AgState {
    fn new(next_agblock: u32, chunks: Vec<InodeChunk>, freed_extents: Vec<(u32, u32)>) -> Self {
        let mut st = Self {
            next_agblock,
            chunks: Vec::with_capacity(chunks.len()),
            freed_extents: FreedExtents::from_vec(freed_extents),
            inobt_leaves: Vec::new(),
            first_free_chunk: 0,
            chunk_at: std::collections::BTreeMap::new(),
            chunks_disjoint: true,
        };
        for c in chunks {
            st.push_chunk(c);
        }
        st
    }

    fn push_chunk(&mut self, chunk: InodeChunk) {
        let start = chunk.startino_ag;
        let below = self.chunk_at.range(..=start).next_back();
        let above = self.chunk_at.range(start..).next();
        let overlaps = below.is_some_and(|(&s, _)| start - s < 64)
            || above.is_some_and(|(&s, _)| s - start < 64);
        if overlaps {
            // Keep the first chunk at a given start, like the scan does.
            self.chunks_disjoint = false;
            self.chunk_at.entry(start).or_insert(self.chunks.len());
        } else {
            self.chunk_at.insert(start, self.chunks.len());
        }
        self.chunks.push(chunk);
    }

    /// Index of the chunk holding AG-relative inode `agrel_ino`: the
    /// first chunk (in `chunks` order) whose 64-inode span covers it.
    fn chunk_of(&self, agrel_ino: u32) -> Option<usize> {
        let covers = |c: &InodeChunk| agrel_ino >= c.startino_ag && agrel_ino - c.startino_ag < 64;
        if self.chunks_disjoint {
            return self
                .chunk_at
                .range(..=agrel_ino)
                .next_back()
                .map(|(_, &i)| i)
                .filter(|&i| covers(&self.chunks[i]));
        }
        self.chunks.iter().position(covers)
    }

    fn freecount_inodes(&self) -> u32 {
        self.chunks.iter().map(|c| c.freecount()).sum()
    }
    fn usedcount_inodes(&self) -> u32 {
        self.chunks.iter().map(|c| 64 - c.freecount()).sum()
    }
}

/// Side-table of write-only state. Lives in [`Xfs`] behind an `Option`
/// because read-only opens don't need it.
#[derive(Debug, Clone)]
pub struct WriteState {
    /// One [`AgState`] per allocation group.
    ags: Vec<AgState>,
    /// AG index to try first on the next inode allocation
    /// (round-robin).
    next_inode_ag: u32,
    /// AG index to try first on the next block allocation
    /// (round-robin).
    next_block_ag: u32,
    /// Default 16-byte UUID stamped into new metadata blocks. We pull
    /// the canonical UUID from the superblock at write-time instead,
    /// so this field is informational. Kept for future per-AG UUIDs.
    #[allow(dead_code)]
    uuid: [u8; 16],
    /// Total inodes allocated so far across all AGs.
    inodes_used: u64,
    /// Outstanding inodes free across all chunks across all AGs.
    inodes_free: u64,
    /// Pending directory entries `(name, child_ino, ftype)` keyed by
    /// parent directory inode. Staged instead of rewriting the parent's
    /// single dir block + inode on every child (O(N²) for a directory of
    /// N children). Serialized once on eviction or at flush; path lookups
    /// read it as an in-memory overlay so staged children stay visible.
    dir_batch: DirBatch<u64, (String, u64, u8)>,
    /// Name index for each directory currently being edited. Includes
    /// existing children and staged additions and expires with the batch.
    pending_names: std::collections::HashMap<u64, std::collections::HashMap<String, u64>>,
}

impl WriteState {
    /// Build the write state corresponding to a freshly-formatted
    /// `agcount`-AG image. AG 0 starts with the root inode chunk and
    /// the bump pointer right after the log + first dir block; every
    /// other AG starts with no inode chunks and the bump pointer at
    /// the end of static metadata.
    pub fn initial(uuid: [u8; 16], agcount: u32) -> Self {
        let mut ags = Vec::with_capacity(agcount as usize);
        for ag in 0..agcount {
            let (next_agblock, chunks) = if ag == 0 {
                (
                    AG0_FREE_START,
                    vec![InodeChunk {
                        startino_ag: ROOT_CHUNK_AGBLOCK * (XFS_INOPBLOCK as u32),
                        // Slots 0 (root), 1 (rbmino), 2 (rsumino) are
                        // pre-allocated by the formatter; the rest are
                        // free.
                        ir_free: !0b111u64,
                        agblock: ROOT_CHUNK_AGBLOCK,
                    }],
                )
            } else {
                (AG0_METADATA_BLOCKS, Vec::new())
            };
            ags.push(AgState::new(next_agblock, chunks, Vec::new()));
        }
        Self {
            ags,
            next_inode_ag: 0,
            next_block_ag: 0,
            uuid,
            inodes_used: 3,
            inodes_free: 61,
            dir_batch: DirBatch::new(DEFAULT_CAPACITY),
            pending_names: std::collections::HashMap::new(),
        }
    }

    /// Single-AG convenience wrapper (back-compat with previous API).
    pub fn initial_single_ag(uuid: [u8; 16]) -> Self {
        Self::initial(uuid, 1)
    }
}

impl Xfs {
    /// Initialise the in-memory write state assuming a freshly-formatted
    /// image (AG 0 has the root inode chunk pre-allocated; no other
    /// chunks anywhere; bump pointer right after the log in AG 0 and
    /// right after static metadata in every other AG). For images that
    /// already contain files, use [`Self::resume_writes`] instead — it
    /// reconstructs the write state by reading the on-disk AGF / AGI /
    /// INOBT / BNO headers.
    pub fn begin_writes(&mut self, uuid: [u8; 16]) {
        let agcount = self.sb.agcount.max(1);
        self.write_state = Some(WriteState::initial(uuid, agcount));
    }

    /// Reconstruct the in-memory write state from the on-disk AG
    /// headers — the inverse of [`Self::flush_writes`]. Reads each AG's
    /// AGI (for the INOBT root pointer + free-inode count), the INOBT
    /// leaf (for the list of inode chunks + each chunk's `ir_free`
    /// bitmap), the AGF (for the BNO root pointer + freeblks), and the
    /// BNO leaf (for the list of free-space extents). The free extent
    /// whose end abuts `agf_length` becomes the bump pointer's tail;
    /// all other free extents are re-attached to the AG's
    /// `freed_extents` list so future allocations may reuse them.
    ///
    /// **Limitations.** Single-leaf B+trees only (level == 0): if any
    /// AGI's INOBT has a `level != 0` root, or any AGF's BNO does, the
    /// image was produced by something other than this writer and we
    /// refuse with [`crate::Error::Unsupported`]. The classic 16-byte
    /// inobt record (no sparse-inode `holemask`/`count` half-words) is
    /// what the writer emits, so that's what we decode.
    pub fn resume_writes(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        let agblocks = self.sb.agblocks;
        let bs = self.sb.blocksize as u64;
        let sect = super::format::XFS_SECTSIZE as u64;
        let agcount = self.sb.agcount.max(1);
        let uuid = self.sb.uuid;

        let mut ags = Vec::with_capacity(agcount as usize);
        let mut inodes_used: u64 = 0;
        let mut inodes_free: u64 = 0;

        for ag in 0..agcount {
            let ag_byte = (ag as u64) * (agblocks as u64) * bs;
            let this_ag_blocks = self.ag_block_count(ag);

            // -- AGI (sector 2): pull the INOBT root pointer + sanity-check magic.
            let mut agi = vec![0u8; sect as usize];
            dev.read_at(ag_byte + 2 * sect, &mut agi)?;
            let agi_magic = u32::from_be_bytes(agi[0..4].try_into().unwrap());
            if agi_magic != super::format::XFS_AGI_MAGIC {
                return Err(crate::Error::InvalidImage(format!(
                    "xfs: resume_writes: ag {ag} AGI magic {agi_magic:#010x} (expected XAGI)"
                )));
            }
            let inobt_root = u32::from_be_bytes(agi[20..24].try_into().unwrap());
            let inobt_level = u32::from_be_bytes(agi[24..28].try_into().unwrap());
            // Some flush_writes paths stamp `level = 1` even when the
            // leaf is empty (matches the formatter's behaviour). The
            // root we read is still a leaf; the "level" field in AGI is
            // really "number of B+tree levels above the root". Accept
            // values <= 1.
            if inobt_level > 1 {
                return Err(crate::Error::Unsupported(format!(
                    "xfs: resume_writes: ag {ag} INOBT has {inobt_level} levels (writer only emits level 0)"
                )));
            }

            // -- INOBT leaf: read every chunk record.
            let mut inobt = vec![0u8; bs as usize];
            dev.read_at(ag_byte + (inobt_root as u64) * bs, &mut inobt)?;
            let inobt_magic = u32::from_be_bytes(inobt[0..4].try_into().unwrap());
            if inobt_magic != super::format::XFS_IBT_CRC_MAGIC {
                return Err(crate::Error::InvalidImage(format!(
                    "xfs: resume_writes: ag {ag} INOBT magic {inobt_magic:#010x} (expected IAB3)"
                )));
            }
            let inobt_block_level = u16::from_be_bytes(inobt[4..6].try_into().unwrap());
            if inobt_block_level != 0 {
                return Err(crate::Error::Unsupported(format!(
                    "xfs: resume_writes: ag {ag} INOBT root block is level {inobt_block_level} (need leaf, level 0)"
                )));
            }
            let inobt_numrecs = u16::from_be_bytes(inobt[6..8].try_into().unwrap());
            let mut chunks = Vec::with_capacity(inobt_numrecs as usize);
            for i in 0..inobt_numrecs as usize {
                let off = XFS_BTREE_SBLOCK_V5_SIZE + i * 16;
                if off + 16 > inobt.len() {
                    return Err(crate::Error::InvalidImage(format!(
                        "xfs: resume_writes: ag {ag} INOBT record {i} overflows leaf block"
                    )));
                }
                let startino_ag = u32::from_be_bytes(inobt[off..off + 4].try_into().unwrap());
                let freecount = u32::from_be_bytes(inobt[off + 4..off + 8].try_into().unwrap());
                let ir_free = u64::from_be_bytes(inobt[off + 8..off + 16].try_into().unwrap());
                if ir_free.count_ones() != freecount {
                    return Err(crate::Error::InvalidImage(format!(
                        "xfs: resume_writes: ag {ag} chunk @ {startino_ag}: freecount {freecount} disagrees with ir_free popcount {}",
                        ir_free.count_ones()
                    )));
                }
                let inopblog = self.sb.inopblog as u32;
                let agblock = startino_ag >> inopblog;
                inodes_used += (64 - freecount) as u64;
                inodes_free += freecount as u64;
                chunks.push(InodeChunk {
                    startino_ag,
                    ir_free,
                    agblock,
                });
            }

            // -- AGF (sector 1): pull the BNO root pointer.
            let mut agf = vec![0u8; sect as usize];
            dev.read_at(ag_byte + sect, &mut agf)?;
            let agf_magic = u32::from_be_bytes(agf[0..4].try_into().unwrap());
            if agf_magic != super::format::XFS_AGF_MAGIC {
                return Err(crate::Error::InvalidImage(format!(
                    "xfs: resume_writes: ag {ag} AGF magic {agf_magic:#010x} (expected XAGF)"
                )));
            }
            let bno_root = u32::from_be_bytes(agf[16..20].try_into().unwrap());
            let bno_level = u32::from_be_bytes(agf[28..32].try_into().unwrap());
            if bno_level > 1 {
                return Err(crate::Error::Unsupported(format!(
                    "xfs: resume_writes: ag {ag} BNO has {bno_level} levels (writer only emits level 0)"
                )));
            }

            // -- BNO leaf: read every free-extent record.
            let mut bno = vec![0u8; bs as usize];
            dev.read_at(ag_byte + (bno_root as u64) * bs, &mut bno)?;
            let bno_magic = u32::from_be_bytes(bno[0..4].try_into().unwrap());
            if bno_magic != super::format::XFS_ABTB_CRC_MAGIC {
                return Err(crate::Error::InvalidImage(format!(
                    "xfs: resume_writes: ag {ag} BNO magic {bno_magic:#010x} (expected AB3B)"
                )));
            }
            let bno_block_level = u16::from_be_bytes(bno[4..6].try_into().unwrap());
            if bno_block_level != 0 {
                return Err(crate::Error::Unsupported(format!(
                    "xfs: resume_writes: ag {ag} BNO root block is level {bno_block_level} (need leaf, level 0)"
                )));
            }
            let bno_numrecs = u16::from_be_bytes(bno[6..8].try_into().unwrap());
            let mut free_extents: Vec<(u32, u32)> = Vec::with_capacity(bno_numrecs as usize);
            for i in 0..bno_numrecs as usize {
                let off = XFS_BTREE_SBLOCK_V5_SIZE + i * 8;
                if off + 8 > bno.len() {
                    return Err(crate::Error::InvalidImage(format!(
                        "xfs: resume_writes: ag {ag} BNO record {i} overflows leaf block"
                    )));
                }
                let startblock = u32::from_be_bytes(bno[off..off + 4].try_into().unwrap());
                let blockcount = u32::from_be_bytes(bno[off + 4..off + 8].try_into().unwrap());
                free_extents.push((startblock, blockcount));
            }

            // The tail-end free extent (one whose end abuts this AG's
            // length) is the bump-pointer tail; everything else is
            // recoverable through freed_extents. If no tail extent
            // exists the AG is full to the brim — pin next_agblock at
            // `this_ag_blocks`.
            let mut next_agblock = this_ag_blocks;
            let mut freed_extents: Vec<(u32, u32)> = Vec::new();
            for (s, c) in &free_extents {
                let end = s.saturating_add(*c);
                if end == this_ag_blocks {
                    next_agblock = *s;
                } else {
                    freed_extents.push((*s, *c));
                }
            }
            // If we never found a tail-aligned extent but there were
            // free extents, every one of them is a recoverable hole.
            // `next_agblock = this_ag_blocks` is still correct in that
            // case (no room past the last allocation).
            ags.push(AgState::new(next_agblock, chunks, freed_extents));
        }

        self.write_state = Some(WriteState {
            ags,
            next_inode_ag: 0,
            next_block_ag: 0,
            uuid,
            inodes_used,
            inodes_free,
            dir_batch: DirBatch::new(DEFAULT_CAPACITY),
            pending_names: std::collections::HashMap::new(),
        });
        Ok(())
    }

    /// Ensure `write_state` is populated. If a previous [`format()`] or
    /// [`begin_writes`](Self::begin_writes)/[`resume_writes`](Self::resume_writes)
    /// call set it up already, this is a no-op; otherwise it reads the
    /// on-disk AG headers via [`Self::resume_writes`]. Called from the
    /// path-based mutators so that `Xfs::open` followed by `create_file`
    /// works without an explicit kickoff call.
    fn ensure_write_state(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        if self.write_state.is_none() {
            self.resume_writes(dev)?;
        }
        Ok(())
    }

    fn ws_mut(&mut self) -> Result<&mut WriteState> {
        self.write_state.as_mut().ok_or_else(|| {
            crate::Error::InvalidArgument(
                "xfs: write methods called before begin_writes() / format()".into(),
            )
        })
    }

    /// Allocate `n` contiguous AG blocks. Picks the next AG in
    /// round-robin order; falls back to other AGs if the current one
    /// is full. Reuses a recently-freed extent of the exact size if
    /// available. Returns `(ag, agblock_start)` — the caller is
    /// responsible for translating to FSB / device byte.
    fn alloc_blocks_in_any_ag(&mut self, n: u32) -> Result<(u32, u32)> {
        self.alloc_blocks_in_any_ag_aligned(n, 1)
    }

    /// Like [`alloc_blocks_in_any_ag`] but forces the start block to a
    /// multiple of `align` FS blocks. The skipped alignment gap is returned
    /// to the AG's freed-extent list so it stays accounted as free (and
    /// reusable). Used for inode chunks, which must satisfy `sb_inoalignmt`.
    fn alloc_blocks_in_any_ag_aligned(&mut self, n: u32, align: u32) -> Result<(u32, u32)> {
        let agblocks = u64::from(self.sb.agblocks);
        let dblocks = self.sb.dblocks;
        let ws = self.ws_mut()?;
        let agcount = ws.ags.len() as u32;
        // Try each AG starting at `next_block_ag`, round-robin.
        for offset in 0..agcount {
            let ag = (ws.next_block_ag + offset) % agcount;
            let ag_state = &mut ws.ags[ag as usize];
            // Prefer a freed extent of exact size that satisfies alignment.
            if let Some(idx) = ag_state.freed_extents.find_exact(n, align) {
                let (start, _) = ag_state.freed_extents.swap_remove(idx);
                ws.next_block_ag = (ag + 1) % agcount;
                return Ok((ag, start));
            }
            // Otherwise bump-allocate, rounding the start up to `align`.
            let next = ag_state.next_agblock;
            let Some(aligned) = next.checked_next_multiple_of(align) else {
                continue;
            };
            let limit = dblocks
                .saturating_sub(u64::from(ag) * agblocks)
                .min(agblocks);
            if u64::from(aligned) + u64::from(n) <= limit {
                if aligned > next {
                    // Reclaim the alignment gap as free space.
                    ag_state.freed_extents.push((next, aligned - next));
                }
                ag_state.next_agblock = aligned + n;
                ws.next_block_ag = (ag + 1) % agcount;
                return Ok((ag, aligned));
            }
        }
        Err(crate::Error::InvalidArgument(format!(
            "xfs: out of space across all {agcount} AGs (requested {n} blocks)"
        )))
    }

    /// Allocate `n` contiguous AG blocks and return the **FSB** of the
    /// first allocated block (encodes the AG in the high bits via
    /// `agblklog`). All write-path callers funnel through this so
    /// `fsb_to_byte` yields the right device offset regardless of
    /// which AG was picked.
    pub(super) fn alloc_blocks_fsb(&mut self, n: u32) -> Result<u64> {
        let (ag, agblk) = self.alloc_blocks_in_any_ag(n)?;
        Ok(self.ag_agblock_to_fsb(ag, agblk))
    }

    /// `(ag, agblock)` → FSB.
    fn ag_agblock_to_fsb(&self, ag: u32, agblk: u32) -> u64 {
        ((ag as u64) << self.sb.agblklog as u32) | (agblk as u64)
    }

    /// Real block count of AG `ag` — the last AG is usually short of
    /// `sb_agblocks`, and handing out blocks past `sb_dblocks` would
    /// address bytes beyond the end of the volume.
    fn ag_block_count(&self, ag: u32) -> u32 {
        let agblocks = self.sb.agblocks as u64;
        let start = (ag as u64) * agblocks;
        self.sb.dblocks.saturating_sub(start).min(agblocks) as u32
    }

    /// Allocate **up to** `want` contiguous blocks for file data, and
    /// report how many were actually taken. Tries for the whole run
    /// first (so a file that fits stays a single extent, and the
    /// freed-extent reuse in [`alloc_blocks_in_any_ag`] still applies);
    /// otherwise falls back to the largest contiguous run any AG can
    /// offer. Never returns zero blocks — it errors instead.
    ///
    /// This is what lets a file larger than one AG's longest free run
    /// be written as several extents rather than failing with
    /// "out of space".
    pub(super) fn alloc_file_blocks_fsb(&mut self, want: u32) -> Result<(u64, u32)> {
        let want = want.clamp(1, super::bmbt::MAX_EXTENT_BLOCKS);
        if let Ok((ag, agblk)) = self.alloc_blocks_in_any_ag(want) {
            return Ok((self.ag_agblock_to_fsb(ag, agblk), want));
        }
        let (ag, agblk, got) = self.alloc_largest_run(want)?;
        Ok((self.ag_agblock_to_fsb(ag, agblk), got))
    }

    /// Take the longest contiguous free run available across every AG,
    /// clamped to `want` blocks. Returns `(ag, agblock, count)`.
    fn alloc_largest_run(&mut self, want: u32) -> Result<(u32, u32, u32)> {
        let agcount = self.ws_mut()?.ags.len() as u32;
        // Per-AG usable size, computed before the mutable borrow below.
        let ag_sizes: Vec<u32> = (0..agcount).map(|ag| self.ag_block_count(ag)).collect();
        let ws = self.ws_mut()?;
        // (ag, index into freed_extents or None for the bump region,
        //  start agblock, run length)
        let mut best: Option<(u32, Option<usize>, u32, u32)> = None;
        for offset in 0..agcount {
            let ag = (ws.next_block_ag + offset) % agcount;
            let st = &ws.ags[ag as usize];
            // The first longest freed extent is what a scan keeping the
            // first strictly-longer one would end on.
            if let Some((i, start, len)) = st.freed_extents.first_longest()
                && best.is_none_or(|b| b.3 < len)
            {
                best = Some((ag, Some(i), start, len));
            }
            let tail = ag_sizes[ag as usize].saturating_sub(st.next_agblock);
            if tail > 0 && best.is_none_or(|b| b.3 < tail) {
                best = Some((ag, None, st.next_agblock, tail));
            }
        }
        let (ag, freed_idx, start, len) = best.ok_or_else(|| {
            crate::Error::InvalidArgument(format!(
                "xfs: out of space across all {agcount} AGs (requested {want} blocks)"
            ))
        })?;
        let take = len.min(want);
        let st = &mut ws.ags[ag as usize];
        match freed_idx {
            Some(i) => {
                st.freed_extents.swap_remove(i);
                if len > take {
                    st.freed_extents.push((start + take, len - take));
                }
            }
            None => st.next_agblock = start + take,
        }
        ws.next_block_ag = (ag + 1) % agcount;
        Ok((ag, start, take))
    }

    /// Allocate `nblocks` blocks of file data as a list of extents,
    /// merging runs that happen to be physically adjacent. Rolls the
    /// whole allocation back when the extent list outgrows what the
    /// inline data fork can describe (bmbt promotion is not
    /// implemented), so a failure leaves no leaked blocks behind.
    fn alloc_file_extents(&mut self, nblocks: u64) -> Result<Vec<Extent>> {
        let mut extents: Vec<Extent> = Vec::new();
        let mut remaining = nblocks;
        let mut logical = 0u64;
        while remaining > 0 {
            let want = remaining.min(super::bmbt::MAX_EXTENT_BLOCKS as u64) as u32;
            let got = match self.alloc_file_blocks_fsb(want) {
                Ok(v) => v,
                Err(e) => {
                    self.free_extent_list(&extents);
                    return Err(e);
                }
            };
            let (fsb, count) = got;
            // Merge with the previous run when the allocator happened to
            // hand back the physically-next blocks.
            let merged = match extents.last_mut() {
                Some(tail)
                    if tail.startblock + tail.blockcount as u64 == fsb
                        && tail.offset + tail.blockcount as u64 == logical
                        && (tail.blockcount as u64) + (count as u64)
                            <= super::bmbt::MAX_EXTENT_BLOCKS as u64 =>
                {
                    tail.blockcount += count;
                    true
                }
                _ => false,
            };
            if !merged {
                extents.push(Extent {
                    offset: logical,
                    startblock: fsb,
                    blockcount: count,
                    unwritten: false,
                });
                if extents.len() > MAX_INLINE_EXTENTS {
                    self.free_extent_list(&extents);
                    return Err(crate::Error::Unsupported(format!(
                        "xfs: file needs more than {MAX_INLINE_EXTENTS} extents \
                         (free space is too fragmented, or the file spans too many \
                         allocation groups) — bmbt promotion is not implemented"
                    )));
                }
            }
            logical += count as u64;
            remaining -= count as u64;
        }
        Ok(extents)
    }

    /// Give every extent in `list` back to the allocator. Used to roll a
    /// partial file allocation back; errors are swallowed because the
    /// caller is already returning one.
    fn free_extent_list(&mut self, list: &[Extent]) {
        for e in list {
            let _ = self.free_blocks_fsb(e.startblock, e.blockcount);
        }
    }

    /// Allocate one inode. Tries existing chunks across AGs in
    /// round-robin order; falls back to allocating a fresh 64-inode
    /// chunk when every existing chunk is full. Returns the absolute
    /// inode number.
    fn alloc_inode(&mut self, dev: &mut dyn BlockDevice) -> Result<u64> {
        let inopblog = self.sb.inopblog as u32;
        let agblklog = self.sb.agblklog as u32;
        // Round-robin across AGs, trying existing chunks first.
        let agcount = {
            let ws = self.ws_mut()?;
            ws.ags.len() as u32
        };
        for offset in 0..agcount {
            let try_result = {
                let ws = self.ws_mut()?;
                let ag = (ws.next_inode_ag + offset) % agcount;
                let ag_state = &mut ws.ags[ag as usize];
                let mut found = None;
                let from = ag_state.first_free_chunk.min(ag_state.chunks.len());
                for (i, chunk) in ag_state.chunks.iter_mut().enumerate().skip(from) {
                    if let Some(rel) = chunk.alloc() {
                        found = Some(rel);
                        ag_state.first_free_chunk = i;
                        break;
                    }
                }
                if found.is_none() {
                    ag_state.first_free_chunk = ag_state.chunks.len();
                }
                found.map(|rel| (ag, rel))
            };
            if let Some((ag, rel)) = try_result {
                let ws = self.ws_mut()?;
                ws.inodes_used += 1;
                ws.inodes_free -= 1;
                ws.next_inode_ag = (ag + 1) % agcount;
                return Ok(((ag as u64) << (inopblog + agblklog)) | (rel as u64));
            }
        }
        // No existing chunk had room. Allocate a new chunk in the next
        // AG with space.
        let chunk_blocks = XFS_INODES_PER_CHUNK / (XFS_INOPBLOCK as u32);
        let (ag, agblk) = self.alloc_blocks_in_any_ag_aligned(chunk_blocks, INODE_CHUNK_ALIGN)?;
        let startino_ag = agblk * (XFS_INOPBLOCK as u32);
        // Publish this chunk after writing every CRC-stamped free inode.
        if let Err(err) = self.init_inode_chunk(dev, ag, startino_ag) {
            self.ws_mut()?.ags[ag as usize]
                .freed_extents
                .push((agblk, chunk_blocks));
            return Err(err);
        }
        let mut chunk = InodeChunk {
            startino_ag,
            ir_free: !0u64,
            agblock: agblk,
        };
        let rel = chunk.alloc().expect("fresh chunk has 64 free inodes");
        {
            let ws = self.ws_mut()?;
            ws.ags[ag as usize].push_chunk(chunk);
            ws.inodes_used += 1;
            ws.inodes_free += 63;
            ws.next_inode_ag = (ag + 1) % (ws.ags.len() as u32);
        }
        Ok(((ag as u64) << (inopblog + agblklog)) | (rel as u64))
    }

    /// Stamp all 64 slots of a freshly allocated inode chunk with valid
    /// free (mode-0) v3 inodes in one 32 KiB write, so every inode in the
    /// chunk carries a correct magic, version, `di_next_unlinked` and CRC.
    fn init_inode_chunk(
        &mut self,
        dev: &mut dyn BlockDevice,
        ag: u32,
        startino_ag: u32,
    ) -> Result<()> {
        let inopblog = self.sb.inopblog as u32;
        let agblklog = self.sb.agblklog as u32;
        let isize = XFS_INODESIZE as usize;
        let uuid = self.uuid_for_writes();
        let zero = XfsTimestamp { sec: 0, nsec: 0 };
        let mut buf = vec![0u8; XFS_INODES_PER_CHUNK as usize * isize];
        for slot in 0..XFS_INODES_PER_CHUNK {
            let rel = startino_ag + slot;
            let ino = ((ag as u64) << (inopblog + agblklog)) | (rel as u64);
            let builder = V3DinodeBuilder {
                nrext64: self.sb.has_nrext64(),
                inodesize: isize,
                mode: 0, // free
                format: 0,
                uid: 0,
                gid: 0,
                nlink: 0,
                atime: zero,
                mtime: zero,
                ctime: zero,
                crtime: zero,
                size: 0,
                nblocks: 0,
                extsize: 0,
                nextents: 0,
                anextents: 0,
                forkoff: 0,
                aformat: 0,
                flags: 0,
                generation: 0,
                di_ino: ino,
                uuid,
                flags2: 0,
            };
            let mut inode = builder.build();
            stamp_v3_inode_crc(&mut inode);
            let base = slot as usize * isize;
            buf[base..base + isize].copy_from_slice(&inode);
        }
        let first_ino = ((ag as u64) << (inopblog + agblklog)) | (startino_ag as u64);
        let off = self.ino_byte_offset(first_ino)?;
        dev.write_at(off, &buf)?;
        Ok(())
    }

    /// Free `n` blocks starting at FSB `start_fsb` back to its AG's
    /// freed-extent list. The next allocator pass may reuse them.
    pub(super) fn free_blocks_fsb(&mut self, start_fsb: u64, n: u32) -> Result<()> {
        let agblklog = self.sb.agblklog as u32;
        let ag = (start_fsb >> agblklog) as u32;
        let agblk = (start_fsb & ((1u64 << agblklog) - 1)) as u32;
        let ws = self.ws_mut()?;
        if (ag as usize) >= ws.ags.len() {
            return Err(crate::Error::InvalidImage(format!(
                "xfs: free_blocks_fsb: ag {ag} out of range"
            )));
        }
        ws.ags[ag as usize].freed_extents.push((agblk, n));
        Ok(())
    }

    /// Free a previously allocated inode. Returns its (ag, slot)
    /// position for the caller's convenience.
    fn free_inode(&mut self, ino: u64) -> Result<(u32, u32)> {
        let inopblog = self.sb.inopblog as u32;
        let agblklog = self.sb.agblklog as u32;
        let slot_mask = (1u64 << inopblog) - 1;
        let agblk_mask = (1u64 << agblklog) - 1;
        let slot = (ino & slot_mask) as u32;
        let agrel_ino = ino & ((1u64 << (inopblog + agblklog)) - 1);
        let agrel_ino = agrel_ino as u32;
        let ag = (ino >> (inopblog + agblklog)) as u32;
        let _ = agblk_mask;
        let ws = self.ws_mut()?;
        if (ag as usize) >= ws.ags.len() {
            return Err(crate::Error::InvalidImage(format!(
                "xfs: free_inode: ag {ag} out of range"
            )));
        }
        // Find the chunk that owns this ino (relative to AG).
        let ag_state = &mut ws.ags[ag as usize];
        let Some(i) = ag_state.chunk_of(agrel_ino) else {
            return Err(crate::Error::InvalidImage(format!(
                "xfs: free_inode {ino}: no chunk owns this inode"
            )));
        };
        let chunk = &mut ag_state.chunks[i];
        let slot_in_chunk = agrel_ino - chunk.startino_ag;
        if chunk.free_slot(slot_in_chunk) {
            ag_state.first_free_chunk = ag_state.first_free_chunk.min(i);
            ws.inodes_used -= 1;
            ws.inodes_free += 1;
            return Ok((ag, slot));
        }
        Err(crate::Error::InvalidArgument(format!(
            "xfs: free_inode {ino}: slot already free"
        )))
    }

    /// Write a v3 inode at `ino`'s slot, stamping the CRC. `literal` is
    /// the literal-area bytes (≤ inodesize - 176).
    fn write_inode(
        &mut self,
        dev: &mut dyn BlockDevice,
        ino: u64,
        builder: V3DinodeBuilder,
        literal: &[u8],
    ) -> Result<()> {
        self.write_inode_forks(dev, ino, builder, literal, &[])
    }

    /// Like [`write_inode`](Self::write_inode) but also lays an attribute
    /// fork down at the `di_forkoff` boundary the builder carries. Used by
    /// the rebuild paths so an inode that already had xattrs keeps them.
    fn write_inode_forks(
        &mut self,
        dev: &mut dyn BlockDevice,
        ino: u64,
        builder: V3DinodeBuilder,
        data_fork: &[u8],
        attr_fork: &[u8],
    ) -> Result<()> {
        let off = self.ino_byte_offset(ino)?;
        let forkoff = builder.forkoff as usize;
        let mut buf = builder.build();
        let lit_max = (XFS_INODESIZE as usize) - 176;
        // With an attribute fork present the data fork may only use the
        // first `di_forkoff * 8` bytes of the literal area.
        let data_max = if forkoff == 0 { lit_max } else { forkoff * 8 };
        if data_fork.len() > data_max {
            return Err(crate::Error::Unsupported(format!(
                "xfs: data fork {} bytes > {data_max} available (di_forkoff = {forkoff})",
                data_fork.len()
            )));
        }
        buf[176..176 + data_fork.len()].copy_from_slice(data_fork);
        if !attr_fork.is_empty() {
            let attr_off = 176 + forkoff * 8;
            if forkoff == 0 || attr_off + attr_fork.len() > XFS_INODESIZE as usize {
                return Err(crate::Error::Unsupported(format!(
                    "xfs: attribute fork ({} bytes at di_forkoff = {forkoff}) overruns the inode",
                    attr_fork.len()
                )));
            }
            buf[attr_off..attr_off + attr_fork.len()].copy_from_slice(attr_fork);
        }
        stamp_v3_inode_crc(&mut buf);
        dev.write_at(off, &buf)?;
        Ok(())
    }

    /// Copy an inode's attribute fork out of its on-disk bytes so a
    /// rebuild of the *data* fork can put it back untouched. Returns
    /// `None` when the inode carries no attribute fork (`di_forkoff == 0`).
    ///
    /// The payload length is derived from `di_aformat`: a shortform
    /// (LOCAL) fork states its own `totsize` in its first two bytes, an
    /// EXTENTS fork is `di_anextents` packed 16-byte records. A BTREE
    /// attr fork is refused rather than silently mangled.
    fn attr_fork_copy(
        &self,
        ino_buf: &[u8],
        core: &super::inode::DinodeCore,
    ) -> Result<Option<AttrFork>> {
        if core.forkoff == 0 {
            return Ok(None);
        }
        let inodesize = self.sb.inodesize as usize;
        let attr_off = core.literal_offset + (core.forkoff as usize) * 8;
        if attr_off >= inodesize || attr_off >= ino_buf.len() {
            return Ok(None);
        }
        let avail = &ino_buf[attr_off..inodesize.min(ino_buf.len())];
        let len = match core.aformat {
            // LOCAL — shortform attribute area, self-describing.
            1 => {
                if avail.len() < 2 {
                    return Ok(None);
                }
                (u16::from_be_bytes(avail[0..2].try_into().unwrap()) as usize).min(avail.len())
            }
            // EXTENTS — packed bmbt records pointing at leaf blocks.
            2 => ((core.anextents as usize) * 16).min(avail.len()),
            // BTREE — we cannot size (or relocate) this safely.
            3 => {
                return Err(crate::Error::Unsupported(
                    "xfs: inode has a BTREE-format attribute fork; rebuild would drop it".into(),
                ));
            }
            _ => 0,
        };
        if len == 0 {
            return Ok(None);
        }
        Ok(Some(AttrFork {
            aformat: core.aformat,
            anextents: core.anextents,
            bytes: avail[..len].to_vec(),
        }))
    }

    /// Validate before allocating. Read the on-disk directory once per
    /// batch so duplicate detection remains linear over a large import.
    fn prepare_child(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_ino: u64,
        name: &str,
    ) -> Result<()> {
        if matches!(name, "" | "." | "..") || name.len() > 255 || name.contains(['/', '\0']) {
            return Err(crate::Error::InvalidArgument(format!(
                "xfs: invalid directory entry name {name:?}"
            )));
        }
        self.ensure_write_state(dev)?;
        if !self.ws_mut()?.pending_names.contains_key(&parent_ino) {
            let (buf, core) = self.read_inode(dev, parent_ino)?;
            if !core.is_dir() {
                return Err(crate::Error::InvalidArgument(format!(
                    "xfs: parent inode {parent_ino} is not a directory"
                )));
            }
            let names = self
                .read_dir_entries(dev, &buf, &core)?
                .into_iter()
                .map(|e| (e.name, e.inumber))
                .collect();
            if let Some(&oldest) = self.ws_mut()?.dir_batch.eviction_candidate(&parent_ino) {
                self.flush_one_dir_batch(dev, oldest)?;
            }
            let ws = self.ws_mut()?;
            ws.dir_batch.insert_batch(parent_ino, Vec::new());
            ws.pending_names.insert(parent_ino, names);
        }
        if self.pending_child_ino(parent_ino, name).is_some() {
            return Err(crate::Error::InvalidArgument(format!(
                "xfs: entry {name:?} already exists under inode {parent_ino}"
            )));
        }
        Ok(())
    }

    /// Stage in the directory reserved by prepare_child. No I/O remains.
    fn append_dir_entry(
        &mut self,
        parent_ino: u64,
        name: &str,
        child_ino: u64,
        ftype: u8,
    ) -> Result<()> {
        let ws = self.ws_mut()?;
        let evicted = ws
            .dir_batch
            .stage(parent_ino, (name.to_string(), child_ino, ftype));
        debug_assert!(evicted.is_none());
        ws.pending_names
            .entry(parent_ino)
            .or_default()
            .insert(name.to_string(), child_ino);
        Ok(())
    }

    /// Apply a directory's whole pending batch to its single on-disk dir
    /// block in one pass: decode the existing entries, append every
    /// staged entry, re-encode the block once, and rewrite the parent
    /// inode once (size + `nlink` bumped by the number of staged
    /// subdirectories). Equivalent to the old per-entry append repeated,
    /// but O(1) block rewrites instead of O(N).
    fn serialize_dir(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_ino: u64,
        staged: &[(String, u64, u8)],
    ) -> Result<()> {
        if staged.is_empty() {
            return Ok(());
        }
        let (parent_buf, parent_core) = self.read_inode(dev, parent_ino)?;
        if !parent_core.is_dir() {
            return Err(crate::Error::InvalidArgument(format!(
                "xfs: parent inode {parent_ino} is not a directory"
            )));
        }
        let dir_block_size = self.sb.dir_block_size() as usize;

        // Existing on-disk extents (data + any leaf/free runs) and the
        // current entries (format-agnostic: block / leaf / node).
        let existing_extents = self.read_extent_list(dev, &parent_buf, &parent_core)?;
        let existing = self.read_dir_entries(dev, &parent_buf, &parent_core)?;
        let mut parent_parent = parent_ino;
        let mut all = Vec::with_capacity(existing.len() + staged.len());
        all.push((".".to_string(), parent_ino, XFS_DIR3_FT_DIR));
        all.push(("..".to_string(), parent_parent, XFS_DIR3_FT_DIR));
        for e in existing {
            match e.name.as_str() {
                "." => {}
                ".." => parent_parent = e.inumber,
                _ => all.push((e.name, e.inumber, e.ftype)),
            }
        }
        all[1].1 = parent_parent;
        all.extend(staged.iter().cloned());
        let plan = super::dir_build::plan_owned_layout(all, dir_block_size)?;

        let new_subdirs = staged
            .iter()
            .filter(|(_, _, ft)| *ft == XFS_DIR3_FT_DIR)
            .count() as u32;
        let nlink = parent_core.nlink + new_subdirs;
        let (atime, mtime, ctime) = (parent_core.atime, parent_core.mtime, parent_core.ctime);
        let uuid = self.uuid_for_writes();

        // ---- Block format: reuse the existing single dir block. ----
        if plan.format == super::dir_build::DirFormat::Block {
            if existing_extents.len() != 1 || existing_extents[0].blockcount != 1 {
                return Err(crate::Error::Unsupported(
                    "xfs: shrinking a promoted directory back to block format is unsupported"
                        .into(),
                ));
            }
            let self_extent = existing_extents[0];
            let phys_byte = self.fsb_to_byte(self_extent.startblock);
            let new_block = encode_v5_block_dir(
                dir_block_size,
                parent_ino,
                parent_parent,
                &plan.data_blocks[0][2..],
                &uuid,
                phys_byte / 512,
            )?;
            dev.write_at(phys_byte, &new_block)?;
            if new_subdirs == 0 {
                // The single-block layout and link count are unchanged.
                return Ok(());
            }
            self.rebuild_dir_inode(
                dev,
                parent_ino,
                &parent_buf,
                &parent_core,
                nlink,
                atime,
                mtime,
                ctime,
                dir_block_size as u64,
                1,
                &[self_extent],
                &uuid,
            )?;
            return Ok(());
        }

        // Keep old runs live until the new data and index are complete.
        // A failed allocation or write leaves the old directory readable.
        let n_data = plan.n_data();
        let n_leaf = plan.n_leafspace();
        let n_free = plan.free_blocks_for(dir_block_size);
        let leaf_db0 = super::dir_build::leaf_firstdb(dir_block_size);
        let free_db0 = super::dir_build::free_firstdb(dir_block_size);
        let mut extents = Vec::with_capacity(3);
        for (offset, blocks) in [(0, n_data), (leaf_db0, n_leaf), (free_db0, n_free)] {
            if blocks == 0 {
                continue;
            }
            let startblock = match self.alloc_blocks_fsb(blocks as u32) {
                Ok(block) => block,
                Err(err) => {
                    self.free_extent_list(&extents);
                    return Err(err);
                }
            };
            extents.push(Extent {
                offset,
                startblock,
                blockcount: blocks as u32,
                unwritten: false,
            });
        }
        let data_fsb = extents[0].startblock;
        let leaf_fsb = extents[1].startblock;
        let result = (|| -> Result<()> {
            // Data blocks at logical 0..n_data.
            for (i, ents) in plan.data_blocks.iter().enumerate() {
                let phys = data_fsb + i as u64;
                let byte = self.fsb_to_byte(phys);
                let block = super::dir_build::build_data_block(
                    ents,
                    dir_block_size,
                    parent_ino,
                    &uuid,
                    byte / 512,
                )?;
                dev.write_at(byte, &block)?;
            }

            match plan.format {
                super::dir_build::DirFormat::Leaf => {
                    let byte = self.fsb_to_byte(leaf_fsb);
                    let block = super::dir_build::build_leaf1_block(
                        &plan.leaf_ents,
                        &plan.bests,
                        dir_block_size,
                        parent_ino,
                        &uuid,
                        byte / 512,
                    )?;
                    dev.write_at(byte, &block)?;
                }
                super::dir_build::DirFormat::Node => {
                    // Node root lives at the first leaf-space block (leaf_db0);
                    // the M leafn blocks follow at leaf_db0 + 1 + j.
                    let m = plan.leafn_counts.len();
                    let mut node_children: Vec<(u32, u32)> = Vec::with_capacity(m);
                    let mut start = 0usize;
                    for (j, &cnt) in plan.leafn_counts.iter().enumerate() {
                        let slice = &plan.leaf_ents[start..start + cnt];
                        let leaf_db = leaf_db0 + 1 + j as u64;
                        let phys = leaf_fsb + 1 + j as u64;
                        let byte = self.fsb_to_byte(phys);
                        let forw = if j + 1 < m { (leaf_db + 1) as u32 } else { 0 };
                        let back = if j > 0 { (leaf_db - 1) as u32 } else { 0 };
                        let block = super::dir_build::build_leafn_block(
                            slice,
                            dir_block_size,
                            parent_ino,
                            &uuid,
                            byte / 512,
                            forw,
                            back,
                        )?;
                        dev.write_at(byte, &block)?;
                        let max_hash = slice.last().map(|(h, _)| *h).unwrap_or(0);
                        node_children.push((max_hash, leaf_db as u32));
                        start += cnt;
                    }
                    // Node root.
                    let nbyte = self.fsb_to_byte(leaf_fsb);
                    let node = super::dir_build::build_da_node_block(
                        &node_children,
                        dir_block_size,
                        parent_ino,
                        &uuid,
                        nbyte / 512,
                    )?;
                    dev.write_at(nbyte, &node)?;
                    // Each free block describes the next range of data blocks.
                    let per_free = super::dir_build::bests_per_free(dir_block_size);
                    for (idx, bests) in plan.bests.chunks(per_free).enumerate() {
                        let fbyte = self.fsb_to_byte(extents[2].startblock + idx as u64);
                        let freeb = super::dir_build::build_free_block(
                            bests,
                            (idx * per_free) as u32,
                            dir_block_size,
                            parent_ino,
                            &uuid,
                            fbyte / 512,
                        )?;
                        dev.write_at(fbyte, &freeb)?;
                    }
                }
                super::dir_build::DirFormat::Block => unreachable!("handled above"),
            }

            let total_blocks = (n_data + n_leaf + n_free) as u64;
            let di_size = (n_data as u64) * dir_block_size as u64;
            self.rebuild_dir_inode(
                dev,
                parent_ino,
                &parent_buf,
                &parent_core,
                nlink,
                atime,
                mtime,
                ctime,
                di_size,
                total_blocks,
                &extents,
                &uuid,
            )
        })();
        if result.is_ok() {
            self.free_extent_list(&existing_extents);
        } else {
            self.free_extent_list(&extents);
        }
        result
    }

    /// Rewrite a directory inode in EXTENTS format with the given extent
    /// list and metadata. `extents` must be sorted by logical offset.
    #[allow(clippy::too_many_arguments)]
    fn rebuild_dir_inode(
        &mut self,
        dev: &mut dyn BlockDevice,
        ino: u64,
        ino_buf: &[u8],
        core: &super::inode::DinodeCore,
        nlink: u32,
        atime: XfsTimestamp,
        mtime: XfsTimestamp,
        ctime: XfsTimestamp,
        di_size: u64,
        nblocks: u64,
        extents: &[Extent],
        uuid: &[u8; 16],
    ) -> Result<()> {
        let mut lit = Vec::with_capacity(extents.len() * 16);
        for ext in extents {
            lit.extend_from_slice(&ext.encode()?);
        }
        // A directory can carry xattrs too; the rebuild must not drop
        // them. Lift the attribute fork off the inode we just read and
        // put it back at (at least) the same di_forkoff boundary.
        let attr = self.attr_fork_copy(ino_buf, core)?;
        let lit_size = (XFS_INODESIZE as usize) - 176;
        let (forkoff, aformat, anextents, attr_bytes) = match &attr {
            Some(a) => (
                a.forkoff_for(lit.len(), core.forkoff, lit_size)?,
                a.aformat,
                a.anextents,
                a.bytes.as_slice(),
            ),
            None => (0u8, 2u8, 0u16, &[][..]),
        };
        let builder = V3DinodeBuilder {
            nrext64: self.sb.has_nrext64(),
            inodesize: XFS_INODESIZE as usize,
            mode: core.mode,
            format: 2, // EXTENTS
            uid: core.uid,
            gid: core.gid,
            nlink,
            atime,
            mtime,
            ctime,
            crtime: mtime,
            size: di_size,
            nblocks,
            extsize: 0,
            nextents: extents.len() as u32,
            anextents,
            forkoff,
            aformat,
            flags: core.flags,
            generation: core.generation,
            di_ino: ino,
            uuid: *uuid,
            flags2: core.flags2,
        };
        self.write_inode_forks(dev, ino, builder, &lit, attr_bytes)
    }

    /// Serialize every pending directory batch (at flush, or before a
    /// read that needs the on-disk blocks current). No-op without write
    /// state.
    pub(crate) fn flush_dir_batches(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        let Some(ws) = &self.write_state else {
            return Ok(());
        };
        let dirs: Vec<_> = ws.dir_batch.keys().copied().collect();
        for dir in dirs {
            self.flush_one_dir_batch(dev, dir)?;
        }
        Ok(())
    }

    /// Remove the batch and its index only when serialization succeeds.
    pub(crate) fn flush_one_dir_batch(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_ino: u64,
    ) -> Result<()> {
        let Some(entries) = self
            .write_state
            .as_mut()
            .and_then(|ws| ws.dir_batch.take(&dir_ino))
        else {
            return Ok(());
        };
        if let Err(err) = self.serialize_dir(dev, dir_ino, &entries) {
            self.ws_mut()?.dir_batch.insert_batch(dir_ino, entries);
            return Err(err);
        }
        self.ws_mut()?.pending_names.remove(&dir_ino);
        Ok(())
    }

    /// Look up a child inode indexed under `dir_ino`
    /// by name. Lets [`resolve_path`](super::Xfs::resolve_path) see
    /// batched children as an in-memory overlay.
    pub(crate) fn pending_child_ino(&self, dir_ino: u64, name: &str) -> Option<u64> {
        self.write_state
            .as_ref()?
            .pending_names
            .get(&dir_ino)?
            .get(name)
            .copied()
    }

    /// Convenience: return the UUID we use for new metadata blocks.
    fn uuid_for_writes(&self) -> [u8; 16] {
        self.sb.uuid
    }

    /// Return both the inode slot and any unpublished data runs on
    /// initialization failure. No directory entry is staged until success.
    fn init_child(
        &mut self,
        dev: &mut dyn BlockDevice,
        extents: &[Extent],
        write: impl FnOnce(&mut Self, &mut dyn BlockDevice, u64) -> Result<()>,
    ) -> Result<u64> {
        let ino = match self.alloc_inode(dev) {
            Ok(ino) => ino,
            Err(err) => {
                self.free_extent_list(extents);
                return Err(err);
            }
        };
        if let Err(err) = write(self, dev, ino) {
            let _ = self.free_inode(ino);
            self.free_extent_list(extents);
            return Err(err);
        }
        Ok(ino)
    }

    /// Create a regular file at `name` under the directory inode
    /// `parent_ino`, streaming up to `size` bytes from `src` (which
    /// reads in 64 KiB chunks). Returns the new inode number.
    pub fn add_file<R: Read + ?Sized>(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_ino: u64,
        name: &str,
        meta: EntryMeta,
        size: u64,
        src: &mut R,
    ) -> Result<u64> {
        self.prepare_child(dev, parent_ino, name)?;
        let bs = self.sb.blocksize as u64;
        let nblocks = if size == 0 { 0 } else { size.div_ceil(bs) };

        // Allocate the file's data blocks. A file that does not fit in
        // one contiguous run inside one AG is spread over several
        // extents rather than refused.
        let extents = self.alloc_file_extents(nblocks)?;

        let ino = self.init_child(dev, &extents, |fs, dev, ino| {
            if nblocks > 0 {
                let mut scratch = [0u8; SCRATCH_SIZE];
                let mut remaining = size;
                for ext in &extents {
                    let mut dev_offset = fs.fsb_to_byte(ext.startblock);
                    let mut ext_left = u64::from(ext.blockcount) * bs;
                    while ext_left > 0 {
                        let span = ext_left.min(SCRATCH_SIZE as u64) as usize;
                        let want = remaining.min(span as u64) as usize;
                        src.read_exact(&mut scratch[..want]).map_err(|err| {
                            if err.kind() == std::io::ErrorKind::UnexpectedEof {
                                crate::Error::InvalidArgument(format!(
                                    "xfs: source for {name:?} returned EOF before {size} bytes"
                                ))
                            } else {
                                err.into()
                            }
                        })?;
                        scratch[want..span].fill(0);
                        dev.write_at(dev_offset, &scratch[..span])?;
                        dev_offset += span as u64;
                        ext_left -= span as u64;
                        remaining -= want as u64;
                    }
                }
            }
            let (atime, mtime, ctime) = meta.ts();
            let builder = V3DinodeBuilder {
                nrext64: fs.sb.has_nrext64(),
                inodesize: XFS_INODESIZE as usize,
                mode: S_IFREG | (meta.mode & 0o7777),
                format: 2, // EXTENTS
                uid: meta.uid,
                gid: meta.gid,
                nlink: 1,
                atime,
                mtime,
                ctime,
                crtime: mtime,
                size,
                nblocks,
                extsize: 0,
                nextents: extents.len() as u32,
                anextents: 0,
                forkoff: 0,
                aformat: 2,
                flags: 0,
                generation: 1,
                di_ino: ino,
                uuid: fs.uuid_for_writes(),
                flags2: 0,
            };
            let mut lit = Vec::with_capacity(extents.len() * 16);
            for ext in &extents {
                lit.extend_from_slice(&ext.encode()?);
            }
            fs.write_inode(dev, ino, builder, &lit)
        })?;
        self.append_dir_entry(parent_ino, name, ino, XFS_DIR3_FT_REG_FILE)?;
        Ok(ino)
    }

    /// Create a new directory `name` under `parent_ino`. The new
    /// directory is empty (block-format with just "." and "..") and
    /// occupies one freshly-allocated FS block.
    pub fn add_dir(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_ino: u64,
        name: &str,
        meta: EntryMeta,
    ) -> Result<u64> {
        self.prepare_child(dev, parent_ino, name)?;
        let dir_block_size = self.sb.dir_block_size() as usize;
        let dir_block_fsb = self.alloc_blocks_fsb(1)?;
        let ext = Extent {
            offset: 0,
            startblock: dir_block_fsb,
            blockcount: 1,
            unwritten: false,
        };
        let ino = self.init_child(dev, &[ext], |fs, dev, ino| {
            let uuid = fs.uuid_for_writes();
            let phys_byte = fs.fsb_to_byte(dir_block_fsb);
            let basic_blkno = phys_byte / 512;
            let block =
                encode_v5_block_dir(dir_block_size, ino, parent_ino, &[], &uuid, basic_blkno)?;
            dev.write_at(phys_byte, &block)?;

            let (atime, mtime, ctime) = meta.ts();
            let builder = V3DinodeBuilder {
                nrext64: fs.sb.has_nrext64(),
                inodesize: XFS_INODESIZE as usize,
                mode: S_IFDIR | (meta.mode & 0o7777),
                format: 2, // EXTENTS
                uid: meta.uid,
                gid: meta.gid,
                nlink: 2,
                atime,
                mtime,
                ctime,
                crtime: mtime,
                size: dir_block_size as u64,
                nblocks: 1,
                extsize: 0,
                nextents: 1,
                anextents: 0,
                forkoff: 0,
                aformat: 2,
                flags: 0,
                generation: 1,
                di_ino: ino,
                uuid,
                flags2: 0,
            };
            fs.write_inode(dev, ino, builder, &ext.encode()?)
        })?;
        self.append_dir_entry(parent_ino, name, ino, XFS_DIR3_FT_DIR)?;
        Ok(ino)
    }

    /// Create a symlink. Inline for ≤ literal-area bytes, otherwise one
    /// v5 XSLM-headered remote block.
    pub fn add_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_ino: u64,
        name: &str,
        target: &str,
        meta: EntryMeta,
    ) -> Result<u64> {
        self.prepare_child(dev, parent_ino, name)?;
        let lit_max = (XFS_INODESIZE as usize) - 176;
        let target_bytes = target.as_bytes();
        let bs = self.sb.blocksize as usize;
        let max_remote = bs - XFS_SYMLINK_HDR_SIZE;
        if target_bytes.len() > max_remote {
            return Err(crate::Error::Unsupported(format!(
                "xfs: symlink target {} bytes > one-block remote limit ({max_remote})",
                target_bytes.len()
            )));
        }
        let remote = self.alloc_file_extents(u64::from(target_bytes.len() > lit_max))?;
        let ino = self.init_child(dev, &remote, |fs, dev, ino| {
            let uuid = fs.uuid_for_writes();
            let (atime, mtime, ctime) = meta.ts();
            if target_bytes.len() <= lit_max {
                // Inline (local) symlink.
                let builder = V3DinodeBuilder {
                    nrext64: fs.sb.has_nrext64(),
                    inodesize: XFS_INODESIZE as usize,
                    mode: S_IFLNK | 0o777,
                    format: 1, // LOCAL
                    uid: meta.uid,
                    gid: meta.gid,
                    nlink: 1,
                    atime,
                    mtime,
                    ctime,
                    crtime: mtime,
                    size: target_bytes.len() as u64,
                    nblocks: 0,
                    extsize: 0,
                    nextents: 0,
                    anextents: 0,
                    forkoff: 0,
                    aformat: 2,
                    flags: 0,
                    generation: 1,
                    di_ino: ino,
                    uuid,
                    flags2: 0,
                };
                fs.write_inode(dev, ino, builder, target_bytes)?;
            } else {
                // One remote block.
                let blk_fsb = remote[0].startblock;
                let blk_byte = fs.fsb_to_byte(blk_fsb);
                let mut blkbuf = vec![0u8; bs];
                blkbuf[0..4].copy_from_slice(&super::symlink::XFS_SYMLINK_MAGIC.to_be_bytes());
                // crc at 4..8 — zero for now (we'll stamp below)
                // offset at 8..12 (1st block in file = 0)
                // ino at 16..24 = owner inode
                blkbuf[16..24].copy_from_slice(&ino.to_be_bytes());
                // blkno at 24..32 — basic block (FSB << 3)
                let basic_blkno = blk_byte / 512;
                blkbuf[24..32].copy_from_slice(&basic_blkno.to_be_bytes());
                // lsn at 32..40 zero
                blkbuf[40..56].copy_from_slice(&uuid);
                // Target bytes after the 56-byte header.
                blkbuf[XFS_SYMLINK_HDR_SIZE..XFS_SYMLINK_HDR_SIZE + target_bytes.len()]
                    .copy_from_slice(target_bytes);
                // CRC at byte 4 (le32) of the v5 symlink header (same as
                // dir blocks).
                stamp_v5_dir_block_crc(&mut blkbuf);
                dev.write_at(blk_byte, &blkbuf)?;

                let builder = V3DinodeBuilder {
                    nrext64: fs.sb.has_nrext64(),
                    inodesize: XFS_INODESIZE as usize,
                    mode: S_IFLNK | 0o777,
                    format: 2, // EXTENTS
                    uid: meta.uid,
                    gid: meta.gid,
                    nlink: 1,
                    atime,
                    mtime,
                    ctime,
                    crtime: mtime,
                    size: target_bytes.len() as u64,
                    nblocks: 1,
                    extsize: 0,
                    nextents: 1,
                    anextents: 0,
                    forkoff: 0,
                    aformat: 2,
                    flags: 0,
                    generation: 1,
                    di_ino: ino,
                    uuid,
                    flags2: 0,
                };
                fs.write_inode(dev, ino, builder, &remote[0].encode()?)?;
            }
            Ok(())
        })?;
        self.append_dir_entry(parent_ino, name, ino, XFS_DIR3_FT_SYMLINK)?;
        Ok(ino)
    }

    /// Create a device node / FIFO / socket. The device numbers are
    /// packed Linux-style (major:minor in 32 bits).
    #[allow(clippy::too_many_arguments)]
    pub fn add_device(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_ino: u64,
        name: &str,
        kind: DeviceKind,
        major: u32,
        minor: u32,
        meta: EntryMeta,
    ) -> Result<u64> {
        self.prepare_child(dev, parent_ino, name)?;
        let ino = self.init_child(dev, &[], |fs, dev, ino| {
            let uuid = fs.uuid_for_writes();
            let (atime, mtime, ctime) = meta.ts();
            // For dev nodes the data fork holds a 4-byte big-endian
            // `xfs_dev_t` in the SysV encoding (`minor | major << 18`) —
            // see `xfs_dinode_put_rdev` in fs/xfs/libxfs/xfs_inode_buf.c.
            // FIFOs and sockets use XFS_DINODE_FMT_DEV too, with rdev 0.
            let lit = super::inode::encode_xfs_dev(major, minor).to_be_bytes();
            let builder = V3DinodeBuilder {
                nrext64: fs.sb.has_nrext64(),
                inodesize: XFS_INODESIZE as usize,
                mode: kind.s_ifmt() | (meta.mode & 0o7777),
                format: 0, // DEV
                uid: meta.uid,
                gid: meta.gid,
                nlink: 1,
                atime,
                mtime,
                ctime,
                crtime: mtime,
                size: 0,
                nblocks: 0,
                extsize: 0,
                nextents: 0,
                anextents: 0,
                forkoff: 0,
                aformat: 2,
                flags: 0,
                generation: 1,
                di_ino: ino,
                uuid,
                flags2: 0,
            };
            fs.write_inode(dev, ino, builder, &lit)
        })?;
        self.append_dir_entry(parent_ino, name, ino, kind.ftype())?;
        Ok(ino)
    }

    /// Remove `name` from directory `parent_ino`. Frees the target
    /// inode's data extents back to the BNO/CNT free pool, marks the
    /// inode as unallocated in INOBT, zeroes its on-disk slot, and
    /// rewrites the parent dir block sans the removed entry. Returns
    /// the removed inode number.
    ///
    /// Rejects non-empty directories with [`crate::Error::InvalidArgument`].
    /// Counters are batched into the next `flush_writes` call.
    pub fn remove(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_ino: u64,
        name: &str,
    ) -> Result<u64> {
        if name == "." || name == ".." || name.is_empty() {
            return Err(crate::Error::InvalidArgument(format!(
                "xfs: cannot remove {name:?}"
            )));
        }
        // The splice below operates on on-disk dir blocks; serialize any
        // staged entries (for this parent and the target) first so they
        // are present to be removed and not re-added at flush.
        self.flush_one_dir_batch(dev, parent_ino)?;
        let (parent_buf, parent_core) = self.read_inode(dev, parent_ino)?;
        if !parent_core.is_dir() {
            return Err(crate::Error::InvalidArgument(format!(
                "xfs: parent inode {parent_ino} is not a directory"
            )));
        }
        // Block-format only: one extent, one FS block.
        let extents = self.read_extent_list(dev, &parent_buf, &parent_core)?;
        if extents.len() != 1 || extents[0].blockcount != 1 {
            return Err(crate::Error::Unsupported(
                "xfs: remove only supports block-format (single-extent) parents".into(),
            ));
        }
        let parent_self_extent = extents[0];
        let dir_block_size = self.sb.dir_block_size() as usize;
        let phys_byte = self.fsb_to_byte(parent_self_extent.startblock);
        let mut block = vec![0u8; dir_block_size];
        dev.read_at(phys_byte, &mut block)?;
        let existing = super::dir::decode_block_dir(&block, self.sb.is_v5())?;
        // Locate the entry by name.
        let target = existing.iter().find(|e| e.name == name).ok_or_else(|| {
            crate::Error::InvalidArgument(format!(
                "xfs: {name:?} not present in directory inode {parent_ino}"
            ))
        })?;
        let target_ino = target.inumber;
        let target_ftype = target.ftype;

        // Serialize the target's own staged children (if any) so the
        // emptiness check below sees them rather than a stale on-disk
        // block.
        self.flush_one_dir_batch(dev, target_ino)?;

        // Read the target inode; reject non-empty directories.
        let (target_buf, target_core) = self.read_inode(dev, target_ino)?;
        if target_core.is_dir() {
            let child_entries = self.read_dir_entries(dev, &target_buf, &target_core)?;
            let user_entries: Vec<_> = child_entries
                .iter()
                .filter(|e| e.name != "." && e.name != "..")
                .collect();
            if !user_entries.is_empty() {
                return Err(crate::Error::InvalidArgument(format!(
                    "xfs: directory {name:?} not empty (contains {} entries)",
                    user_entries.len()
                )));
            }
        }

        // Free the target inode's data extents (regular files /
        // remote-format symlinks / sub-dir blocks).
        if matches!(
            target_core.format,
            super::inode::DiFormat::Extents | super::inode::DiFormat::Btree
        ) {
            let target_extents = self.read_extent_list(dev, &target_buf, &target_core)?;
            for ext in &target_extents {
                self.free_blocks_fsb(ext.startblock, ext.blockcount)?;
            }
        }

        // Mark the inode unallocated.
        self.free_inode(target_ino)?;
        // Zero its on-disk slot so xfs_repair sees "di_magic = 0".
        let ino_off = self.ino_byte_offset(target_ino)?;
        let zero = vec![0u8; XFS_INODESIZE as usize];
        dev.write_at(ino_off, &zero)?;

        // Re-encode the parent dir block without the entry.
        let new_entries: Vec<(String, u64, u8)> = existing
            .into_iter()
            .filter(|e| e.name != "." && e.name != ".." && e.name != name)
            .map(|e| (e.name, e.inumber, e.ftype))
            .collect();
        let parent_parent = existing_parent(&block, self.sb.is_v5())?;
        let uuid = self.uuid_for_writes();
        let basic_blkno = phys_byte / 512;
        let new_block = encode_v5_block_dir(
            dir_block_size,
            parent_ino,
            parent_parent,
            &new_entries,
            &uuid,
            basic_blkno,
        )?;
        dev.write_at(phys_byte, &new_block)?;

        // Adjust parent nlink if we removed a subdirectory.
        let new_nlink = if target_ftype == XFS_DIR3_FT_DIR {
            parent_core.nlink.saturating_sub(1)
        } else {
            parent_core.nlink
        };
        let (atime, mtime, ctime) = (parent_core.atime, parent_core.mtime, parent_core.ctime);
        let mut lit = Vec::with_capacity(16);
        lit.extend_from_slice(&parent_self_extent.encode()?);
        // Keep the parent's attribute fork across the rewrite.
        let attr = self.attr_fork_copy(&parent_buf, &parent_core)?;
        let lit_size = (XFS_INODESIZE as usize) - 176;
        let (forkoff, aformat, anextents, attr_bytes) = match &attr {
            Some(a) => (
                a.forkoff_for(lit.len(), parent_core.forkoff, lit_size)?,
                a.aformat,
                a.anextents,
                a.bytes.as_slice(),
            ),
            None => (0u8, 2u8, 0u16, &[][..]),
        };
        let builder = V3DinodeBuilder {
            nrext64: self.sb.has_nrext64(),
            inodesize: XFS_INODESIZE as usize,
            mode: parent_core.mode,
            format: 2, // EXTENTS
            uid: parent_core.uid,
            gid: parent_core.gid,
            nlink: new_nlink,
            atime,
            mtime,
            ctime,
            crtime: mtime,
            size: dir_block_size as u64,
            nblocks: 1,
            extsize: 0,
            nextents: 1,
            anextents,
            forkoff,
            aformat,
            flags: parent_core.flags,
            generation: parent_core.generation,
            di_ino: parent_ino,
            uuid,
            flags2: parent_core.flags2,
        };
        self.write_inode_forks(dev, parent_ino, builder, &lit, attr_bytes)?;

        Ok(target_ino)
    }

    /// Attach a single extended attribute `(name, value)` to the inode.
    /// Stored in the shortform (LOCAL) attribute fork inside the
    /// inode's literal area. The total size of all attributes on the
    /// inode (header + entries) must fit in the attribute-fork half of
    /// the literal area — if it doesn't, an `Error::Unsupported` is
    /// returned (leaf-/node-format spill is future work).
    ///
    /// The first xattr added to a freshly-allocated inode pulls bytes
    /// away from the data fork via `di_forkoff`; we pick the minimum
    /// `forkoff` that just covers the encoded shortform area, rounded
    /// up to the nearest 8-byte boundary, leaving the remaining
    /// literal-area bytes available for the data fork.
    pub fn add_xattr(
        &mut self,
        dev: &mut dyn BlockDevice,
        ino: u64,
        name: &str,
        value: &[u8],
    ) -> Result<()> {
        if name.is_empty() {
            return Err(crate::Error::InvalidArgument(
                "xfs: empty xattr name".into(),
            ));
        }
        let mut current = self.read_xattrs_vec(dev, ino)?;
        if let Some(slot) = current.iter_mut().find(|(n, _)| n == name) {
            slot.1 = value.to_vec();
        } else {
            current.push((name.to_string(), value.to_vec()));
        }
        self.rebuild_xattr_fork(dev, ino, &current)
    }

    /// Remove a single extended attribute. Returns `Ok(false)` if the
    /// attribute didn't exist on the inode (the caller can treat that
    /// as "already gone"); `Ok(true)` after a successful removal. When
    /// the last attribute is removed, the attribute fork is collapsed
    /// — forkoff goes back to 0, di_aformat back to 2 (the default
    /// "extents" indicator the writer uses for inodes with no attrs).
    pub fn remove_xattr(
        &mut self,
        dev: &mut dyn BlockDevice,
        ino: u64,
        name: &str,
    ) -> Result<bool> {
        let mut current = self.read_xattrs_vec(dev, ino)?;
        let before = current.len();
        current.retain(|(n, _)| n != name);
        if current.len() == before {
            return Ok(false);
        }
        self.rebuild_xattr_fork(dev, ino, &current)?;
        Ok(true)
    }

    /// Read all xattrs on this inode as a deterministic `Vec` (sorted
    /// by name) — used by [`add_xattr`] / [`remove_xattr`] so they
    /// produce byte-stable output regardless of `HashMap` iteration
    /// order.
    fn read_xattrs_vec(
        &self,
        dev: &mut dyn BlockDevice,
        ino: u64,
    ) -> Result<Vec<(String, Vec<u8>)>> {
        let (ino_buf, core) = self.read_inode(dev, ino)?;
        let mut v: Vec<(String, Vec<u8>)> = self
            .read_xattrs_from_core(dev, &ino_buf, &core)?
            .into_iter()
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(v)
    }

    /// Rebuild this inode's attribute fork in place with exactly the
    /// `attrs` set passed in. Picks the cheapest format that fits
    /// (shortform first, then a single leaf block), and frees any
    /// previously-allocated leaf block the inode pointed at. When
    /// `attrs` is empty, clears the fork entirely (forkoff = 0,
    /// aformat = 2 = "extents" sentinel).
    fn rebuild_xattr_fork(
        &mut self,
        dev: &mut dyn BlockDevice,
        ino: u64,
        attrs: &[(String, Vec<u8>)],
    ) -> Result<()> {
        let (ino_buf, core) = self.read_inode(dev, ino)?;
        let prev_aformat = if ino_buf.len() >= 84 { ino_buf[83] } else { 0 };
        let prev_leaf_fsb = if prev_aformat == 2 {
            let attr_start = core.literal_offset + (core.forkoff as usize) * 8;
            let inodesize = self.sb.inodesize as usize;
            // di_anextents lives at dinode offset 80..82 (BE u16) —
            // this is the actual xfsprogs layout. Don't trust the
            // older "88" comment in inode.rs.
            let anextents = if ino_buf.len() >= 82 {
                u16::from_be_bytes(ino_buf[80..82].try_into().unwrap())
            } else {
                0
            };
            if anextents == 1 && attr_start + 16 <= inodesize.min(ino_buf.len()) {
                let exts = super::bmbt::decode_extents(
                    &ino_buf[attr_start..inodesize.min(ino_buf.len())],
                    1,
                )?;
                Some(exts[0].startblock)
            } else {
                None
            }
        } else {
            None
        };

        // Determine the data-fork occupancy — we must NOT overwrite
        // the bytes the data fork already uses.
        //
        //   - LOCAL (1)    → core.size bytes
        //   - DEV (0)      → 8 bytes
        //   - EXTENTS (2)  → core.nextents * 16 bytes
        //   - BTREE (3)    → variable; we conservatively refuse.
        //
        // di_forkoff is in 8-byte words measured from the literal
        // area's start; the attribute fork lives at lit[forkoff*8 ..].
        let lit_size = (XFS_INODESIZE as usize) - 176;
        let data_fork_bytes = match core.format {
            super::inode::DiFormat::Local => core.size as usize,
            super::inode::DiFormat::Dev => 8,
            super::inode::DiFormat::Extents => (core.nextents as usize) * 16,
            super::inode::DiFormat::Btree => {
                return Err(crate::Error::Unsupported(
                    "xfs: rebuild_xattr_fork on BTREE-format inode not supported".into(),
                ));
            }
            super::inode::DiFormat::Unknown(b) => {
                return Err(crate::Error::Unsupported(format!(
                    "xfs: rebuild_xattr_fork on inode with unknown di_format {b}"
                )));
            }
        };
        let data_fork_words = data_fork_bytes.div_ceil(8);
        let data_fork_slice = ino_buf[176..176 + data_fork_bytes].to_vec();

        // Pick the cheapest format that holds these attrs.
        //   attrs empty            → forkoff=0, aformat=2 (no fork)
        //   shortform fits         → aformat=1
        //   else                   → aformat=2 + one leaf block
        let (aformat, attr_words, attr_payload, new_leaf_fsb): (u8, usize, Vec<u8>, Option<u64>) =
            if attrs.is_empty() {
                (2, 0, Vec::new(), None)
            } else {
                let shortform_encoded = super::xattr::encode_shortform(attrs).ok();
                let mut chosen = None;
                if let Some(enc) = &shortform_encoded {
                    let attr_words = enc.len().div_ceil(8);
                    let min_forkoff = data_fork_words.max(1);
                    let max_forkoff = (lit_size / 8).saturating_sub(attr_words);
                    if min_forkoff <= max_forkoff {
                        chosen = Some((1u8, attr_words, enc.clone(), None));
                    }
                }
                match chosen {
                    Some(x) => x,
                    None => self.encode_leaf_form_payload(dev, attrs, ino)?,
                }
            };

        // forkoff is the BOUNDARY between forks — i.e., data fork
        // length in 8-byte words. We need `forkoff*8 + attr_size <=
        // lit_size`. When the fork is empty we encode forkoff = 0.
        let forkoff: u8 = if attrs.is_empty() {
            0
        } else {
            let min_forkoff = data_fork_words.max(1);
            let max_forkoff = (lit_size / 8).saturating_sub(attr_words);
            if min_forkoff > max_forkoff {
                if let Some(fsb) = new_leaf_fsb {
                    // Roll back the leaf-block allocation we just made.
                    self.free_blocks_fsb(fsb, 1)?;
                }
                return Err(crate::Error::Unsupported(format!(
                    "xfs: xattr fork ({} bytes) does not fit alongside data fork",
                    attr_payload.len()
                )));
            }
            let f = min_forkoff as u8;
            let attr_off = (f as usize) * 8;
            if attr_off + attr_payload.len() > lit_size {
                if let Some(fsb) = new_leaf_fsb {
                    self.free_blocks_fsb(fsb, 1)?;
                }
                return Err(crate::Error::Unsupported(format!(
                    "xfs: xattr fork at forkoff={f} overruns literal area"
                )));
            }
            f
        };

        // For leaf form, di_anextents is 1 (one attr-fork extent).
        let anextents: u16 = if aformat == 2 && !attrs.is_empty() {
            1
        } else {
            0
        };

        let new_nblocks = core.nblocks + if new_leaf_fsb.is_some() { 1 } else { 0 }
            - if prev_leaf_fsb.is_some() { 1 } else { 0 };

        let builder = V3DinodeBuilder {
            nrext64: self.sb.has_nrext64(),
            inodesize: XFS_INODESIZE as usize,
            mode: core.mode,
            format: match core.format {
                super::inode::DiFormat::Local => 1,
                super::inode::DiFormat::Dev => 0,
                super::inode::DiFormat::Extents => 2,
                super::inode::DiFormat::Btree => 3,
                super::inode::DiFormat::Unknown(b) => b,
            },
            uid: core.uid,
            gid: core.gid,
            nlink: core.nlink,
            atime: core.atime,
            mtime: core.mtime,
            ctime: core.ctime,
            crtime: core.mtime,
            size: core.size,
            nblocks: new_nblocks,
            extsize: 0,
            nextents: core.nextents,
            anextents,
            forkoff,
            aformat,
            flags: core.flags,
            generation: core.generation,
            di_ino: ino,
            uuid: self.uuid_for_writes(),
            flags2: 0,
        };
        let mut buf = builder.build();
        // Restore the data fork.
        buf[176..176 + data_fork_bytes].copy_from_slice(&data_fork_slice);
        // Lay down the attribute fork at the forkoff boundary (if any).
        if forkoff != 0 && !attr_payload.is_empty() {
            let attr_off = (forkoff as usize) * 8;
            buf[176 + attr_off..176 + attr_off + attr_payload.len()].copy_from_slice(&attr_payload);
        }
        stamp_v3_inode_crc(&mut buf);
        let ino_off = self.ino_byte_offset(ino)?;
        dev.write_at(ino_off, &buf)?;

        // If we replaced/cleared an existing leaf block, free it.
        if let Some(old_fsb) = prev_leaf_fsb
            && Some(old_fsb) != new_leaf_fsb
        {
            self.free_blocks_fsb(old_fsb, 1)?;
        }
        Ok(())
    }

    /// Allocate + write a leaf-form attribute block for `attrs`, and
    /// return `(aformat=2, attr_fork_words, attr_fork_payload,
    /// Some(leaf_fsb))` — the payload is the packed bmbt extent record
    /// pointing at the new leaf block.
    fn encode_leaf_form_payload(
        &mut self,
        dev: &mut dyn BlockDevice,
        attrs: &[(String, Vec<u8>)],
        owner_ino: u64,
    ) -> Result<(u8, usize, Vec<u8>, Option<u64>)> {
        let bs = self.sb.blocksize as usize;
        let needed = super::xattr_leaf::min_leaf_block_size(attrs);
        if needed > bs {
            return Err(crate::Error::Unsupported(format!(
                "xfs: leaf xattr block needs {needed} bytes, > one FS block ({bs}); \
                 node-form attribute trees are not implemented"
            )));
        }
        let leaf_fsb = self.alloc_blocks_fsb(1)?;
        let uuid = self.uuid_for_writes();
        let byte = self.fsb_to_byte(leaf_fsb);
        let basic_blkno = byte / 512;
        let block = super::xattr_leaf::encode_v5_leaf(attrs, bs, owner_ino, &uuid, basic_blkno)?;
        dev.write_at(byte, &block)?;

        let ext = super::bmbt::Extent {
            offset: 0,
            startblock: leaf_fsb,
            blockcount: 1,
            unwritten: false,
        };
        let payload = ext.encode()?.to_vec();
        // 16 bytes = 2 8-byte words.
        Ok((2u8, 2usize, payload, Some(leaf_fsb)))
    }

    /// Read all extended attributes from an inode's attribute fork.
    /// Returns an empty map when `core.forkoff == 0` (no attr fork) or
    /// when the attr fork is empty. Supports shortform (LOCAL) attr
    /// forks only — extents and B-tree spills surface `Error::Unsupported`.
    pub fn read_xattrs(
        &self,
        dev: &mut dyn BlockDevice,
        ino: u64,
    ) -> Result<std::collections::HashMap<String, Vec<u8>>> {
        let (buf, core) = self.read_inode(dev, ino)?;
        self.read_xattrs_from_core(dev, &buf, &core)
    }

    /// Decode this inode's attr fork from its already-read on-disk
    /// bytes + core. Used by both [`read_xattrs`] and the read side of
    /// [`add_xattr`] (so updates round-trip without re-reading the
    /// inode). Needs `dev` so it can pull leaf-form attr blocks off
    /// disk when `di_aformat = EXTENTS`.
    fn read_xattrs_from_core(
        &self,
        dev: &mut dyn BlockDevice,
        ino_buf: &[u8],
        core: &super::inode::DinodeCore,
    ) -> Result<std::collections::HashMap<String, Vec<u8>>> {
        if core.forkoff == 0 {
            return Ok(std::collections::HashMap::new());
        }
        let attr_off = (core.forkoff as usize) * 8;
        let lit_start = core.literal_offset;
        let attr_start = lit_start + attr_off;
        let inodesize = self.sb.inodesize as usize;
        if attr_start >= inodesize {
            return Ok(std::collections::HashMap::new());
        }
        let attr_buf = &ino_buf[attr_start..inodesize.min(ino_buf.len())];
        // di_aformat=1 ⇒ shortform / LOCAL. The on-disk byte sits at
        // dinode offset 83 (di_aformat).
        let aformat = if ino_buf.len() >= 84 { ino_buf[83] } else { 0 };
        match aformat {
            1 => super::xattr::decode_shortform(attr_buf),
            0 => Ok(std::collections::HashMap::new()),
            2 => {
                // di_anextents lives at dinode offset 80..82 (BE u16)
                // per the on-disk xfsprogs layout.
                let anextents = if ino_buf.len() >= 82 {
                    u16::from_be_bytes(ino_buf[80..82].try_into().unwrap())
                } else {
                    0
                };
                if anextents == 0 {
                    return Ok(std::collections::HashMap::new());
                }
                // Decode the attr fork's extent list (packed records,
                // same shape as data-fork extents).
                let extents = super::bmbt::decode_extents(attr_buf, anextents as u32)?;
                // v1 supports a single-block leaf attr fork only.
                if extents.len() != 1 || extents[0].blockcount != 1 {
                    return Err(crate::Error::Unsupported(format!(
                        "xfs: leaf-form xattr fork with {} extents \
                         (multi-block / node-form deferred)",
                        extents.len()
                    )));
                }
                let ext = &extents[0];
                let bs = self.sb.blocksize as usize;
                let byte = self.fsb_to_byte_xattr(ext.startblock);
                let mut block = vec![0u8; bs];
                dev.read_at(byte, &mut block)?;
                super::xattr_leaf::decode_leaf(&block)
            }
            3 => Err(crate::Error::Unsupported(
                "xfs: btree-format attribute fork not supported on read".into(),
            )),
            other => Err(crate::Error::Unsupported(format!(
                "xfs: unknown attribute-fork format {other}"
            ))),
        }
    }

    /// FSB → byte offset (private mirror of the read-side helper so the
    /// xattr read path doesn't have to reach into `super` for it).
    fn fsb_to_byte_xattr(&self, fsb: u64) -> u64 {
        let ag = fsb >> self.sb.agblklog as u32;
        let agblk = fsb & ((1u64 << self.sb.agblklog as u32) - 1);
        ag * (self.sb.agblocks as u64) * (self.sb.blocksize as u64)
            + agblk * (self.sb.blocksize as u64)
    }

    /// Planning pass for [`flush_writes`](Self::flush_writes): reserve
    /// the blocks the flush is about to consume and reject anything the
    /// writer cannot express — all of it **before** the first device
    /// write, so a rejected flush leaves the image exactly as it was
    /// rather than half-rewritten.
    ///
    /// Two things happen here:
    ///
    /// * A two-level INOBT needs its leaf blocks carved out of the AG.
    ///   They are taken through the persistent allocator and remembered
    ///   in `AgState::inobt_leaves`, so a later `add_*` cannot be handed
    ///   the same blocks and a repeated flush reuses the reservation
    ///   instead of leaking a fresh one.
    /// * The writer emits single-leaf BNO / CNT trees, which hold at
    ///   most [`ABT_RECS_PER_LEAF`] free-space records per AG. Past that
    ///   the flush is refused up front.
    fn plan_flush(&mut self) -> Result<()> {
        let agcount = self.ws_mut()?.ags.len() as u32;
        let ag_sizes: Vec<u32> = (0..agcount)
            .map(|ag| self.ag_block_count(ag).max(1))
            .collect();
        let ws = self.ws_mut()?;
        for ag in 0..agcount {
            let this_ag_blocks = ag_sizes[ag as usize];
            let st = &mut ws.ags[ag as usize];
            let n_chunks = st.chunks.len();
            let n_leaves = n_chunks.div_ceil(INOBT_RECS_PER_LEAF).max(1);
            if n_leaves > INOBT_PTRS_PER_NODE {
                return Err(crate::Error::Unsupported(format!(
                    "xfs: ag {ag}: INOBT would need more than 2 levels                      ({n_chunks} inode chunks, {INOBT_PTRS_PER_NODE} leaves per node)"
                )));
            }
            // Only a multi-leaf tree needs blocks beyond the reserved
            // root at AG block 6.
            let need = if n_leaves > 1 { n_leaves as u32 } else { 0 };
            if st.inobt_leaves.len() as u32 != need {
                // Hand any stale reservation back before taking a fresh
                // contiguous run (the leaves are chained siblings).
                for b in std::mem::take(&mut st.inobt_leaves) {
                    st.freed_extents.push((b, 1));
                }
                if need > 0 {
                    let start = st.next_agblock;
                    if start.checked_add(need).is_none_or(|e| e > this_ag_blocks) {
                        return Err(crate::Error::InvalidArgument(format!(
                            "xfs: ag {ag} has no room for {need} INOBT leaf blocks                              (bump pointer at {start} of {this_ag_blocks})"
                        )));
                    }
                    st.next_agblock = start + need;
                    st.inobt_leaves = (start..start + need).collect();
                }
            }
            let records = coalesce_free_extents(st, this_ag_blocks).len();
            if records > ABT_RECS_PER_LEAF {
                return Err(crate::Error::Unsupported(format!(
                    "xfs: ag {ag} free space is split into {records} extents but a                      single-leaf BNO/CNT holds at most {ABT_RECS_PER_LEAF};                      multi-level free-space B+trees are not implemented"
                )));
            }
        }
        Ok(())
    }

    /// Flush in-memory allocator state to disk: rewrite the AGF / AGI /
    /// BNO / CNT / INOBT roots + the superblock counters to reflect the
    /// current `WriteState`. Multi-AG safe: every AG's headers and
    /// per-AG B+trees are rewritten from `WriteState.ags[ag]`. Must be
    /// called once after all `add_*` / `remove` calls so the image is
    /// `xfs_repair -n` clean.
    pub fn flush_writes(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        // A read-only open may not have initialized the allocator yet.
        self.ensure_write_state(dev)?;
        // Serialize any pending directory batches first, so the AG
        // free-space / inode accounting below reflects the final state.
        self.flush_dir_batches(dev)?;
        // Reserve blocks + reject what we cannot express BEFORE writing
        // anything, so a failure never leaves a half-rewritten image.
        self.plan_flush()?;
        let agblocks = self.sb.agblocks;
        let uuid = self.uuid_for_writes();
        let ws = self
            .write_state
            .as_ref()
            .ok_or_else(|| {
                crate::Error::InvalidArgument(
                    "xfs: flush_writes called before begin_writes()".into(),
                )
            })?
            .clone();
        let bs = XFS_BLOCKSIZE as u64;
        let agcount = ws.ags.len() as u32;
        let ag_sizes: Vec<u32> = (0..agcount)
            .map(|ag| self.ag_block_count(ag).max(1))
            .collect();

        let mut total_free_blocks_u64: u64 = 0;

        for (ag_idx, ag_state) in ws.ags.iter().enumerate() {
            let ag = ag_idx as u32;
            let ag_byte = (ag as u64) * (agblocks as u64) * bs;
            // The last AG can be short; quote the real block count.
            let this_ag_blocks = ag_sizes[ag_idx];
            // The INOBT shape was decided (and its leaf blocks reserved)
            // by `plan_flush`. A single leaf (≤ INOBT_RECS_PER_LEAF
            // chunks) lives at the pre-reserved block 6 (level 0, AGI
            // level 1); more chunks make block 6 the root node (level 1)
            // over the reserved leaves.
            let n_chunks = ag_state.chunks.len();
            // INOBT records must be in ascending `startino` order (the
            // kernel and xfs_repair binary-search them). `chunks` is in
            // allocation order, which differs once a chunk lands in a
            // reused extent below existing chunks.
            let inobt_recs: std::borrow::Cow<'_, [InodeChunk]> =
                if ag_state.chunks.is_sorted_by_key(|c| c.startino_ag) {
                    std::borrow::Cow::Borrowed(&ag_state.chunks)
                } else {
                    let mut v = ag_state.chunks.clone();
                    v.sort_by_key(|c| c.startino_ag);
                    std::borrow::Cow::Owned(v)
                };
            let inobt_multi = !ag_state.inobt_leaves.is_empty();
            let n_leaves = ag_state.inobt_leaves.len();

            // Collect this AG's free-space extents: the trailing
            // bump-pointer region plus any explicitly freed extents.
            let coalesced = coalesce_free_extents(ag_state, this_ag_blocks);
            let total_free_in_ag: u32 = coalesced.iter().map(|(_, c)| *c).sum();
            let longest = coalesced.iter().map(|(_, c)| *c).max().unwrap_or(0);
            total_free_blocks_u64 += total_free_in_ag as u64;

            // -- BNO (block 4) — start-block order --------------------
            let mut bno = vec![0u8; XFS_BLOCKSIZE as usize];
            write_btree_header_for_ag(
                &mut bno,
                XFS_ABTB_CRC_MAGIC,
                0,
                coalesced.len() as u16,
                &uuid,
                ag,
                agblocks,
                4,
            );
            for (i, (s, c)) in coalesced.iter().enumerate() {
                let off = XFS_BTREE_SBLOCK_V5_SIZE + i * 8;
                if off + 8 > bno.len() {
                    return Err(crate::Error::Unsupported(
                        "xfs: too many free-space extents for a single-leaf BNO/CNT".into(),
                    ));
                }
                bno[off..off + 4].copy_from_slice(&s.to_be_bytes());
                bno[off + 4..off + 8].copy_from_slice(&c.to_be_bytes());
            }
            stamp_v5_btree_block_crc(&mut bno);
            dev.write_at(ag_byte + 4 * bs, &bno)?;

            // -- CNT (block 5) — blockcount order ---------------------
            let mut cnt_sorted = coalesced.clone();
            cnt_sorted.sort_by_key(|(_, c)| *c);
            let mut cnt = vec![0u8; XFS_BLOCKSIZE as usize];
            write_btree_header_for_ag(
                &mut cnt,
                XFS_ABTC_CRC_MAGIC,
                0,
                cnt_sorted.len() as u16,
                &uuid,
                ag,
                agblocks,
                5,
            );
            for (i, (s, c)) in cnt_sorted.iter().enumerate() {
                let off = XFS_BTREE_SBLOCK_V5_SIZE + i * 8;
                cnt[off..off + 4].copy_from_slice(&s.to_be_bytes());
                cnt[off + 4..off + 8].copy_from_slice(&c.to_be_bytes());
            }
            stamp_v5_btree_block_crc(&mut cnt);
            dev.write_at(ag_byte + 5 * bs, &cnt)?;

            // -- INOBT: single leaf at block 6, or a 2-level tree
            // (root node at block 6 + leaves carved off the AG tail). ----
            let write_inobt_leaf = |buf: &mut [u8],
                                    recs: &[InodeChunk],
                                    blkno_ag: u32,
                                    leftsib: u32,
                                    rightsib: u32| {
                write_btree_header_for_ag(
                    buf,
                    XFS_IBT_CRC_MAGIC,
                    0,
                    recs.len() as u16,
                    &uuid,
                    ag,
                    agblocks,
                    blkno_ag,
                );
                buf[8..12].copy_from_slice(&leftsib.to_be_bytes());
                buf[12..16].copy_from_slice(&rightsib.to_be_bytes());
                for (i, chunk) in recs.iter().enumerate() {
                    let off = XFS_BTREE_SBLOCK_V5_SIZE + i * 16;
                    buf[off..off + 4].copy_from_slice(&chunk.startino_ag.to_be_bytes());
                    buf[off + 4..off + 8].copy_from_slice(&chunk.freecount().to_be_bytes());
                    buf[off + 8..off + 16].copy_from_slice(&chunk.ir_free.to_be_bytes());
                }
                stamp_v5_btree_block_crc(buf);
            };

            if !inobt_multi {
                let mut inobt = vec![0u8; XFS_BLOCKSIZE as usize];
                write_inobt_leaf(&mut inobt, &inobt_recs, 6, u32::MAX, u32::MAX);
                dev.write_at(ag_byte + 6 * bs, &inobt)?;
            } else {
                // Leaves at inobt_leaf_start + j, chained left↔right; the
                // root node's key[j] is leaf j's first (lowest) startino.
                // Distribute records *evenly* so every leaf stays at or
                // above minrecs (maxrecs/2) — a greedy fill that left the
                // last leaf underfull makes xfs_repair reject it as a
                // "dubious" header. `per_leaf <= maxrecs` always holds.
                let per_leaf = n_chunks.div_ceil(n_leaves);
                let mut node_keys: Vec<(u32, u32)> = Vec::with_capacity(n_leaves);
                for j in 0..n_leaves {
                    let lo = j * per_leaf;
                    let hi = ((j + 1) * per_leaf).min(n_chunks);
                    let recs = &inobt_recs[lo..hi];
                    let leaf_agblk = ag_state.inobt_leaves[j];
                    let leftsib = if j > 0 {
                        ag_state.inobt_leaves[j - 1]
                    } else {
                        u32::MAX
                    };
                    let rightsib = if j + 1 < n_leaves {
                        ag_state.inobt_leaves[j + 1]
                    } else {
                        u32::MAX
                    };
                    let mut leaf = vec![0u8; XFS_BLOCKSIZE as usize];
                    write_inobt_leaf(&mut leaf, recs, leaf_agblk, leftsib, rightsib);
                    dev.write_at(ag_byte + (leaf_agblk as u64) * bs, &leaf)?;
                    node_keys.push((recs[0].startino_ag, leaf_agblk));
                }
                // Root node (level 1) at block 6: packed keys then ptrs.
                let mut node = vec![0u8; XFS_BLOCKSIZE as usize];
                write_btree_header_for_ag(
                    &mut node,
                    XFS_IBT_CRC_MAGIC,
                    1,
                    n_leaves as u16,
                    &uuid,
                    ag,
                    agblocks,
                    6,
                );
                let ptr_base = XFS_BTREE_SBLOCK_V5_SIZE + INOBT_PTRS_PER_NODE * 4;
                for (i, (startino, agblk)) in node_keys.iter().enumerate() {
                    let k = XFS_BTREE_SBLOCK_V5_SIZE + i * 4;
                    node[k..k + 4].copy_from_slice(&startino.to_be_bytes());
                    let p = ptr_base + i * 4;
                    node[p..p + 4].copy_from_slice(&agblk.to_be_bytes());
                }
                stamp_v5_btree_block_crc(&mut node);
                dev.write_at(ag_byte + 6 * bs, &node)?;
            }

            // -- AGF (sector 1, byte 512 of AG) ----------------------
            // AG headers are sector-aligned: the formatter laid them
            // down at offsets {0,512,1024,1536} of every AG, so we
            // overwrite at those same positions here.
            let sect = super::format::XFS_SECTSIZE as u64;
            let mut agf = vec![0u8; sect as usize];
            agf[0..4].copy_from_slice(&super::format::XFS_AGF_MAGIC.to_be_bytes());
            agf[4..8].copy_from_slice(&super::format::XFS_AGF_VERSION.to_be_bytes());
            agf[8..12].copy_from_slice(&ag.to_be_bytes());
            agf[12..16].copy_from_slice(&this_ag_blocks.to_be_bytes());
            agf[16..20].copy_from_slice(&4u32.to_be_bytes()); // bno root
            agf[20..24].copy_from_slice(&5u32.to_be_bytes()); // cnt root
            agf[24..28].copy_from_slice(&0u32.to_be_bytes()); // rmap root
            agf[28..32].copy_from_slice(&1u32.to_be_bytes());
            agf[32..36].copy_from_slice(&1u32.to_be_bytes());
            agf[36..40].copy_from_slice(&0u32.to_be_bytes()); // rmap level
            // The allocator never consumes the AGFL. Retain the actual
            // ring pointers and count, including older images with no reserve.
            dev.read_at(ag_byte + sect + 40, &mut agf[40..52])?;
            total_free_blocks_u64 += u64::from(u32::from_be_bytes(agf[48..52].try_into().unwrap()));
            agf[52..56].copy_from_slice(&total_free_in_ag.to_be_bytes());
            agf[56..60].copy_from_slice(&longest.to_be_bytes());
            agf[60..64].copy_from_slice(&0u32.to_be_bytes());
            agf[64..80].copy_from_slice(&uuid);
            // rmap_blocks (80..84) stays 0 — no RMAPBT.
            // REFLINK fields, matching `format::build_agf`:
            //   84..88  refcount_blocks = 1
            //   88..92  refcount_root   = REFCNTBT_AGBLOCK (7)
            //   92..96  refcount_level  = 1
            // Phase 3b stage 1 leaves the REFCNTBT empty; the block at
            // AG-block 7 is laid down by `format::format()` and not
            // touched by the writer until `clone_range` (stage 2).
            agf[84..88].copy_from_slice(&1u32.to_be_bytes());
            agf[88..92].copy_from_slice(&super::format::REFCNTBT_AGBLOCK.to_be_bytes());
            agf[92..96].copy_from_slice(&1u32.to_be_bytes());
            super::format::stamp_v5_agf_crc(&mut agf);
            dev.write_at(ag_byte + sect, &agf)?;

            // -- AGI (sector 2, byte 1024 of AG) ---------------------
            let mut agi = vec![0u8; sect as usize];
            agi[0..4].copy_from_slice(&super::format::XFS_AGI_MAGIC.to_be_bytes());
            agi[4..8].copy_from_slice(&super::format::XFS_AGI_VERSION.to_be_bytes());
            agi[8..12].copy_from_slice(&ag.to_be_bytes());
            agi[12..16].copy_from_slice(&this_ag_blocks.to_be_bytes());
            let agi_count = ag_state.usedcount_inodes() + ag_state.freecount_inodes();
            agi[16..20].copy_from_slice(&agi_count.to_be_bytes());
            agi[20..24].copy_from_slice(&6u32.to_be_bytes()); // inobt root
            // Tree height: 1 (root is the leaf) or 2 (root node + leaves).
            let agi_inobt_level: u32 = if inobt_multi { 2 } else { 1 };
            agi[24..28].copy_from_slice(&agi_inobt_level.to_be_bytes());
            agi[28..32].copy_from_slice(&ag_state.freecount_inodes().to_be_bytes());
            if let Some(last) = ag_state.chunks.last() {
                agi[32..36].copy_from_slice(&last.startino_ag.to_be_bytes());
            } else {
                agi[32..36].copy_from_slice(&u32::MAX.to_be_bytes());
            }
            agi[36..40].copy_from_slice(&u32::MAX.to_be_bytes()); // dirino (deprecated)
            for i in 0..64 {
                let off = 40 + i * 4;
                agi[off..off + 4].copy_from_slice(&u32::MAX.to_be_bytes());
            }
            agi[296..312].copy_from_slice(&uuid);
            agi[328..332].copy_from_slice(&0u32.to_be_bytes());
            agi[332..336].copy_from_slice(&0u32.to_be_bytes());
            super::format::stamp_v5_agi_crc(&mut agi);
            dev.write_at(ag_byte + 2 * sect, &agi)?;
        }

        // -- Re-stamp the primary superblock counters ---------------
        let mut sb = vec![0u8; XFS_BLOCKSIZE as usize];
        dev.read_at(0, &mut sb)?;
        // sb_icount = total inodes provisioned across all chunks (=
        // chunks × 64). xfs_repair compares this to the count it
        // derives from the INOBT and flags a mismatch otherwise.
        let chunk_total: u64 = ws.ags.iter().map(|a| (a.chunks.len() as u64) * 64).sum();
        sb[128..136].copy_from_slice(&chunk_total.to_be_bytes());
        sb[136..144].copy_from_slice(&ws.inodes_free.to_be_bytes());
        sb[144..152].copy_from_slice(&total_free_blocks_u64.to_be_bytes());
        super::format::stamp_v5_superblock_crc(&mut sb);
        dev.write_at(0, &sb)?;

        dev.sync()?;
        Ok(())
    }

    // ----------------------------------------------------------------
    // Path-based wrappers — convenience callers for the generic
    // `crate::fs::Filesystem` trait. Each splits `/a/b/c` into a parent
    // dir + a leaf name; the parent is resolved via `lookup_path_ino`
    // (returns root for `/`), then the matching inode-based method is
    // invoked.
    // ----------------------------------------------------------------

    /// Path-based equivalent of [`Self::add_file`].
    pub fn add_file_path<R: Read + ?Sized>(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        meta: EntryMeta,
        size: u64,
        src: &mut R,
    ) -> Result<u64> {
        self.ensure_write_state(dev)?;
        let (parent_ino, name) = self.split_path_for_create(dev, path)?;
        self.add_file(dev, parent_ino, &name, meta, size, src)
    }

    /// Update the requested in-core inode fields of the file at `path`.
    /// `None` fields are left untouched. The permission bits replace the
    /// low 12 bits of `di_mode` while the S_IFMT type bits are preserved,
    /// so a `chmod` never changes a file into a directory (or vice versa).
    ///
    /// We patch the raw on-disk inode in place — same approach the clone
    /// path uses to OR the REFLINK flag onto an existing inode (see
    /// [`clone_file_path`](Self::clone_file_path)): read the inode bytes,
    /// overwrite the affected big-endian fields at their fixed offsets,
    /// re-stamp the v3 CRC32C over the whole inode, and write it back.
    /// Going through the raw buffer (rather than re-encoding via
    /// [`V3DinodeBuilder`]) keeps the data/attr forks and every field we
    /// don't touch byte-identical.
    pub fn set_attrs_path(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        attrs: crate::fs::SetAttrs,
    ) -> Result<()> {
        self.ensure_write_state(dev)?;
        // Materialize any staged directory entries so a file created this
        // session is reachable and its inode address is final.
        self.flush_dir_batches(dev)?;

        let (ino, mut buf, core) = self.resolve_path(dev, path)?;

        if let Some(mode) = attrs.mode {
            // Keep the S_IFMT type bits; replace only the 0o7777 perms.
            let new_mode = (core.mode & super::inode::S_IFMT) | (mode & 0o7777);
            buf[2..4].copy_from_slice(&new_mode.to_be_bytes());
        }
        if let Some(uid) = attrs.uid {
            buf[8..12].copy_from_slice(&uid.to_be_bytes());
        }
        if let Some(gid) = attrs.gid {
            buf[12..16].copy_from_slice(&gid.to_be_bytes());
        }
        // Timestamps: 32-bit big-endian seconds + 32-bit big-endian nsec.
        // We only carry whole seconds (matching SetAttrs), so zero nsec.
        if let Some(atime) = attrs.atime {
            buf[32..36].copy_from_slice(&atime.to_be_bytes());
            buf[36..40].copy_from_slice(&0u32.to_be_bytes());
        }
        if let Some(mtime) = attrs.mtime {
            buf[40..44].copy_from_slice(&mtime.to_be_bytes());
            buf[44..48].copy_from_slice(&0u32.to_be_bytes());
        }
        if let Some(ctime) = attrs.ctime {
            buf[48..52].copy_from_slice(&ctime.to_be_bytes());
            buf[52..56].copy_from_slice(&0u32.to_be_bytes());
        }

        super::inode::stamp_v3_inode_crc(&mut buf);
        let off = self.ino_byte_offset(ino)?;
        dev.write_at(off, &buf)?;
        Ok(())
    }

    /// Clone `src_path` to a new file at `dst_path` by sharing extents:
    /// the destination inode points at the **same** physical FSBs as
    /// the source, and a refcount record is inserted into each
    /// affected AG's REFCNTBT with `refcount = 2`. Both the source and
    /// destination inodes get `XFS_DIFLAG2_REFLINK` set in `di_flags2`
    /// so `xfs_repair` sees a consistent picture.
    ///
    /// Constraints (this stage):
    /// * `src_path` must be a regular file in the EXTENTS data-fork
    ///   format (BMBT-format files are rejected — fstool's writer
    ///   never produces them anyway).
    /// * `dst_path` must not already exist; its parent must.
    /// * Sparse / unwritten / encrypted extents and `$ATTRIBUTE_LIST`-
    ///   like multi-record inodes are rejected with `Unsupported`.
    /// * A subsequent clone of the same range would bump the refcount
    ///   past 2; this initial implementation rejects overlap with
    ///   `Unsupported` rather than splitting / merging records (real
    ///   workloads will surface that need; we add it then).
    pub fn clone_file_path(
        &mut self,
        dev: &mut dyn BlockDevice,
        src_path: &str,
        dst_path: &str,
    ) -> Result<u64> {
        self.ensure_write_state(dev)?;

        // 1) Resolve src, validate kind + format.
        let (src_ino, mut src_buf, src_core) = self.resolve_path(dev, src_path)?;
        if !src_core.is_reg() {
            return Err(crate::Error::InvalidArgument(format!(
                "xfs: clone_file source {src_path:?} is not a regular file"
            )));
        }
        if src_core.format != super::inode::DiFormat::Extents {
            return Err(crate::Error::Unsupported(format!(
                "xfs: clone_file source is in {:?} format; only Extents is supported",
                src_core.format
            )));
        }

        // 2) Extent list (each record is `Extent { offset, startblock, blockcount, unwritten }`).
        let extents = self.read_extent_list(dev, &src_buf, &src_core)?;
        for e in &extents {
            if e.unwritten {
                return Err(crate::Error::Unsupported(
                    "xfs: clone_file: unwritten extents not supported".into(),
                ));
            }
        }

        // 3) Resolve destination parent + leaf; reject if leaf exists.
        let (parent_ino, leaf) = self.split_path_for_create(dev, dst_path)?;
        self.prepare_child(dev, parent_ino, &leaf)?;

        // 4) Allocate the destination inode.
        let dst_ino = self.alloc_inode(dev)?;

        // 5) Re-read raw bytes the DinodeCore doesn't expose: extsize
        //    (72..76), aformat (83), existing flags2 (120..128).
        let src_extsize = u32::from_be_bytes(src_buf[72..76].try_into().unwrap());
        let src_aformat = src_buf[83];

        // 6) Build dst inode core (mirror src's, except di_ino + REFLINK flag).
        let dst_builder = V3DinodeBuilder {
            nrext64: self.sb.has_nrext64(),
            inodesize: XFS_INODESIZE as usize,
            mode: src_core.mode,
            format: 2, // EXTENTS
            uid: src_core.uid,
            gid: src_core.gid,
            nlink: 1,
            atime: src_core.atime,
            mtime: src_core.mtime,
            ctime: src_core.ctime,
            // No crtime on the existing core; reuse mtime — matches the
            // writer's other create paths.
            crtime: src_core.mtime,
            size: src_core.size,
            nblocks: src_core.nblocks,
            extsize: src_extsize,
            nextents: src_core.nextents,
            anextents: 0,
            forkoff: src_core.forkoff,
            aformat: src_aformat,
            flags: src_core.flags,
            generation: 1,
            di_ino: dst_ino,
            uuid: self.uuid_for_writes(),
            flags2: super::inode::XFS_DIFLAG2_REFLINK,
        };

        // 7) Encode the extents verbatim into dst's literal area —
        //    same physical FSBs the source points at.
        let mut lit: Vec<u8> = Vec::with_capacity(extents.len() * 16);
        for e in &extents {
            lit.extend_from_slice(&e.encode()?);
        }

        // 8) Write dst inode + add the entry to dst's parent directory.
        self.write_inode(dev, dst_ino, dst_builder, &lit)?;
        self.append_dir_entry(parent_ino, &leaf, dst_ino, XFS_DIR3_FT_REG_FILE)?;

        // 9) For each shared extent, insert a refcount record with
        //    refcount=2 into the AG that owns it.
        for e in &extents {
            self.insert_refcount_record_for_extent(dev, e.startblock, e.blockcount)?;
        }

        // 10) Set REFLINK on the source inode too — xfs_repair flags
        //     "inode has shared extents but REFLINK flag unset" as a
        //     corruption otherwise. OR the bit into di_flags2
        //     (120..128) and restamp the CRC.
        let mut src_flags2 = u64::from_be_bytes(src_buf[120..128].try_into().unwrap());
        src_flags2 |= super::inode::XFS_DIFLAG2_REFLINK;
        src_buf[120..128].copy_from_slice(&src_flags2.to_be_bytes());
        super::inode::stamp_v3_inode_crc(&mut src_buf);
        let src_off = self.ino_byte_offset(src_ino)?;
        dev.write_at(src_off, &src_buf)?;

        Ok(dst_ino)
    }

    /// Insert a refcount record `(startblock_in_ag, blockcount,
    /// refcount=2)` into the AG that owns the given absolute FSB.
    /// The REFCNTBT root lives at AG-block `REFCNTBT_AGBLOCK` of every
    /// AG (see `format::format()`).
    ///
    /// Records are sorted by `rc_startblock` ascending — the XFS
    /// refcount-btree's collation rule. `numrecs` is bumped and the
    /// block's CRC re-stamped.
    fn insert_refcount_record_for_extent(
        &mut self,
        dev: &mut dyn BlockDevice,
        startblock_fsb: u64,
        blockcount: u32,
    ) -> Result<()> {
        let agblklog = self.sb.agblklog as u32;
        let ag = (startblock_fsb >> agblklog) as u32;
        let ag_start_block = (startblock_fsb & ((1u64 << agblklog) - 1)) as u32;

        // Sanity: refuse to issue refcount records that straddle an AG
        // boundary. fstool's bump allocator (`alloc_blocks_fsb`) never
        // emits one — every extent is allocated from a single AG — but
        // assert anyway so a future change that breaks the invariant
        // doesn't silently corrupt the refcount-btree.
        let agblocks = self.sb.agblocks;
        if (ag_start_block as u64) + (blockcount as u64) > agblocks as u64 {
            return Err(crate::Error::Unsupported(format!(
                "xfs: clone_file extent at FSB {startblock_fsb} (ag {ag}, agblock \
                 {ag_start_block}, count {blockcount}) straddles AG boundary"
            )));
        }

        let bs = self.sb.blocksize as u64;
        let ag_byte = (ag as u64) * (agblocks as u64) * bs;
        let refc_block_off = ag_byte + (super::format::REFCNTBT_AGBLOCK as u64) * bs;

        let mut block = vec![0u8; bs as usize];
        dev.read_at(refc_block_off, &mut block)?;
        // Validate magic — guards against AG-layout mistakes.
        let magic = u32::from_be_bytes(block[0..4].try_into().unwrap());
        if magic != super::format::XFS_REFC_CRC_MAGIC {
            return Err(crate::Error::InvalidImage(format!(
                "xfs: clone_file: REFCNTBT at ag {ag} has wrong magic {magic:#010x}"
            )));
        }
        let numrecs = u16::from_be_bytes(block[6..8].try_into().unwrap()) as usize;

        // Parse existing records (12 bytes each, starting at offset
        // `XFS_BTREE_SBLOCK_V5_SIZE` = 56).
        const REC_OFF: usize = super::format::XFS_BTREE_SBLOCK_V5_SIZE;
        const REC_SZ: usize = 12;
        let max_recs = (bs as usize - REC_OFF) / REC_SZ;
        if numrecs >= max_recs {
            return Err(crate::Error::Unsupported(format!(
                "xfs: REFCNTBT for ag {ag} is full ({numrecs}/{max_recs}); \
                 splitting to a multi-block tree is not implemented"
            )));
        }

        // Detect overlap with an existing record — reject for now
        // (stage 2 simplification). Real workloads triggering this need
        // refcount bump-or-split logic in stage 3.
        for i in 0..numrecs {
            let off = REC_OFF + i * REC_SZ;
            let rec_start = u32::from_be_bytes(block[off..off + 4].try_into().unwrap());
            let rec_count = u32::from_be_bytes(block[off + 4..off + 8].try_into().unwrap());
            let rec_end = rec_start.saturating_add(rec_count);
            let new_end = ag_start_block.saturating_add(blockcount);
            let overlaps = ag_start_block < rec_end && rec_start < new_end;
            if overlaps {
                return Err(crate::Error::Unsupported(format!(
                    "xfs: clone_file: extent (ag {ag}, agblock {ag_start_block}, \
                     count {blockcount}) overlaps existing refcount record at \
                     [{rec_start}..{rec_end}); refcount bump beyond 2 not implemented yet"
                )));
            }
        }

        // Sort-insert: find the position where rc_startblock keeps
        // ascending. The 'high bit of rc_startblock = COW staging
        // extent' convention is left clear (we share regular data).
        let mut insert_pos = numrecs;
        for i in 0..numrecs {
            let off = REC_OFF + i * REC_SZ;
            let rec_start = u32::from_be_bytes(block[off..off + 4].try_into().unwrap());
            if ag_start_block < rec_start {
                insert_pos = i;
                break;
            }
        }
        // Shift records >= insert_pos right by one slot.
        let tail_src = REC_OFF + insert_pos * REC_SZ;
        let tail_dst = tail_src + REC_SZ;
        let tail_len = (numrecs - insert_pos) * REC_SZ;
        block.copy_within(tail_src..tail_src + tail_len, tail_dst);
        // Write the new record.
        block[tail_src..tail_src + 4].copy_from_slice(&ag_start_block.to_be_bytes());
        block[tail_src + 4..tail_src + 8].copy_from_slice(&blockcount.to_be_bytes());
        block[tail_src + 8..tail_src + 12].copy_from_slice(&2u32.to_be_bytes());
        // Bump numrecs.
        let new_numrecs = (numrecs + 1) as u16;
        block[6..8].copy_from_slice(&new_numrecs.to_be_bytes());
        // Re-stamp CRC.
        stamp_v5_btree_block_crc(&mut block);
        dev.write_at(refc_block_off, &block)?;
        Ok(())
    }

    /// Path-based equivalent of [`Self::add_dir`].
    pub fn add_dir_path(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        meta: EntryMeta,
    ) -> Result<u64> {
        self.ensure_write_state(dev)?;
        let (parent_ino, name) = self.split_path_for_create(dev, path)?;
        self.add_dir(dev, parent_ino, &name, meta)
    }

    /// Path-based equivalent of [`Self::add_symlink`].
    pub fn add_symlink_path(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        target: &str,
        meta: EntryMeta,
    ) -> Result<u64> {
        self.ensure_write_state(dev)?;
        let (parent_ino, name) = self.split_path_for_create(dev, path)?;
        self.add_symlink(dev, parent_ino, &name, target, meta)
    }

    /// Path-based equivalent of [`Self::add_device`].
    pub fn add_device_path(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        kind: DeviceKind,
        major: u32,
        minor: u32,
        meta: EntryMeta,
    ) -> Result<u64> {
        self.ensure_write_state(dev)?;
        let (parent_ino, name) = self.split_path_for_create(dev, path)?;
        self.add_device(dev, parent_ino, &name, kind, major, minor, meta)
    }

    /// Path-based equivalent of [`Self::remove`].
    pub fn remove_path(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<u64> {
        self.ensure_write_state(dev)?;
        let (parent_ino, name) = self.split_path_for_create(dev, path)?;
        self.remove(dev, parent_ino, &name)
    }

    /// Split `path` into `(parent_inode, leaf_name)`. `path` must be
    /// absolute and non-empty. The parent directory must already exist.
    fn split_path_for_create(
        &self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<(u64, String)> {
        let (parent, leaf) = path.rsplit_once('/').unwrap_or(("/", path));
        let parent = if parent.is_empty() { "/" } else { parent };
        if leaf.is_empty() {
            return Err(crate::Error::InvalidArgument(
                "xfs: missing entry name".into(),
            ));
        }
        let parent_ino = self.lookup_path_ino(dev, parent)?;
        Ok((parent_ino, leaf.to_string()))
    }

    /// Resolve an absolute path to its inode number. `/` returns the
    /// volume's root inode.
    pub fn lookup_path_ino(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<u64> {
        let (ino, _, _) = self.resolve_path(dev, path)?;
        Ok(ino)
    }
}

#[allow(dead_code)]
fn write_btree_header(
    buf: &mut [u8],
    magic: u32,
    level: u16,
    numrecs: u16,
    uuid: &[u8; 16],
    blkno_ag: u32,
) {
    write_btree_header_for_ag(buf, magic, level, numrecs, uuid, 0, 0, blkno_ag)
}

/// AG-aware variant of [`write_btree_header`]: stamps the AG number
/// into `bb_owner` and computes `bb_blkno` as the absolute basic-block
/// (= device byte / 512) so v5 BNO/CNT/INOBT roots checksum correctly.
#[allow(clippy::too_many_arguments)]
fn write_btree_header_for_ag(
    buf: &mut [u8],
    magic: u32,
    level: u16,
    numrecs: u16,
    uuid: &[u8; 16],
    ag: u32,
    agblocks: u32,
    blkno_ag: u32,
) {
    buf[0..4].copy_from_slice(&magic.to_be_bytes());
    buf[4..6].copy_from_slice(&level.to_be_bytes());
    buf[6..8].copy_from_slice(&numrecs.to_be_bytes());
    buf[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    buf[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
    // bb_blkno = absolute basic-block number (device byte offset / 512)
    // = `(ag * agblocks + blkno_ag) * (blocksize / 512)`. xfs_repair
    // flags a btree block as "suspect" whenever this is wrong.
    let basic = ((ag as u64) * (agblocks as u64) + blkno_ag as u64) * (XFS_BLOCKSIZE as u64 / 512);
    buf[16..24].copy_from_slice(&basic.to_be_bytes());
    // lsn at 24..32 zero
    buf[32..48].copy_from_slice(uuid);
    buf[48..52].copy_from_slice(&ag.to_be_bytes()); // bb_owner = this AG
    // crc at 52..56 zero (caller stamps)
}

/// Read `..` from an already-on-disk block-format directory and return
/// its inumber.
fn existing_parent(block: &[u8], is_v5: bool) -> Result<u64> {
    let entries = super::dir::decode_block_dir(block, is_v5)?;
    for e in &entries {
        if e.name == ".." {
            return Ok(e.inumber);
        }
    }
    Err(crate::Error::InvalidImage(
        "xfs: directory missing \"..\" entry".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;

    #[test]
    fn write_state_initial_has_root_only() {
        let ws = WriteState::initial_single_ag([0u8; 16]);
        assert_eq!(ws.ags.len(), 1);
        assert_eq!(ws.ags[0].chunks.len(), 1);
        // The formatter pre-allocates root + rbmino + rsumino, leaving
        // 61 inodes free in the root chunk.
        assert_eq!(ws.inodes_used, 3);
        assert_eq!(ws.inodes_free, 61);
    }

    #[test]
    fn alignment_must_not_allocate_beyond_short_last_group() {
        let mut dev = MemoryBackend::new(4 << 20);
        let mut fs = super::super::format(&mut dev, &Default::default()).unwrap();
        // Emulate a short last AG with one block left after alignment.
        fs.sb.dblocks = 601;
        fs.ws_mut().unwrap().ags[0].next_agblock = 599;
        assert!(fs.alloc_blocks_in_any_ag_aligned(2, 4).is_err());
        assert_eq!(fs.alloc_blocks_in_any_ag_aligned(1, 4).unwrap(), (0, 600));
        assert!(fs.alloc_blocks_in_any_ag_aligned(1, 4).is_err());
    }

    #[test]
    fn reject_conflicts_and_invalid_parents_before_allocating() {
        let mut dev = MemoryBackend::new(4 << 20);
        let mut fs = super::super::format(&mut dev, &Default::default()).unwrap();
        let root = fs.sb.rootino;
        let ino = fs
            .add_file(
                &mut dev,
                root,
                "present",
                Default::default(),
                1,
                &mut &b"x"[..],
            )
            .unwrap();
        for _ in 0..2 {
            for name in ["", ".", "..", "a/b", "a\0b", "present", &"x".repeat(256)] {
                assert!(
                    fs.add_dir(&mut dev, root, name, Default::default())
                        .is_err()
                );
            }
            assert!(
                fs.add_file(
                    &mut dev,
                    ino,
                    "child",
                    Default::default(),
                    1,
                    &mut &b"a"[..]
                )
                .is_err()
            );
            assert!(
                fs.clone_file_path(&mut dev, "/present", "/present")
                    .is_err()
            );
            assert!(
                fs.add_symlink_path(&mut dev, "/present", "target", Default::default())
                    .is_err()
            );
            assert_eq!(fs.ws_mut().unwrap().inodes_used, 4);
            assert_eq!(fs.ws_mut().unwrap().ags[0].next_agblock, AG0_FREE_START + 1);
            fs.flush_writes(&mut dev).unwrap();
        }
        assert_eq!(fs.list_path(&mut dev, "/").unwrap().len(), 3);
    }

    #[test]
    fn input_errors_release_data_and_inode_and_retry_pads_tail() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("source error"))
            }
        }
        let mut dev = MemoryBackend::new(4 << 20);
        let mut fs = super::super::format(&mut dev, &Default::default()).unwrap();
        let size = SCRATCH_SIZE as u64 + 1;
        let root = fs.sb.rootino;
        let first = u64::from(AG0_FREE_START) * u64::from(XFS_BLOCKSIZE);
        dev.write_at(first, &vec![9; SCRATCH_SIZE + 4096]).unwrap();
        for mut src in [
            Box::new(Broken) as Box<dyn Read>,
            Box::new(std::io::empty()),
        ] {
            assert!(
                fs.add_file(&mut dev, root, "item", Default::default(), size, &mut src)
                    .is_err()
            );
            assert_eq!(fs.ws_mut().unwrap().inodes_used, 3);
            assert_eq!(fs.pending_child_ino(root, "item"), None);
        }
        fs.add_file(
            &mut dev,
            root,
            "item",
            Default::default(),
            size,
            &mut std::io::repeat(42),
        )
        .unwrap();
        fs.flush_writes(&mut dev).unwrap();
        let mut last = [0; 4096];
        dev.read_at(first + SCRATCH_SIZE as u64, &mut last).unwrap();
        assert_eq!(last[0], 42);
        assert!(last[1..].iter().all(|&b| b == 0));
    }

    #[test]
    fn failed_promotion_keeps_the_batch_and_old_directory_allocated() {
        let mut dev = MemoryBackend::new(4 << 20);
        let mut fs = super::super::format(&mut dev, &Default::default()).unwrap();
        let root = fs.sb.rootino;
        for i in 0..300 {
            fs.add_file(
                &mut dev,
                root,
                &format!("new{i}"),
                Default::default(),
                0,
                &mut std::io::empty(),
            )
            .unwrap();
        }
        let blocks = fs.sb.dblocks;
        let st = &fs.ws_mut().unwrap().ags[0];
        // Leave room only for the replacement data blocks, not the index.
        let limit = st.next_agblock + 2;
        let before = coalesce_free_extents(st, limit);
        fs.sb.dblocks = u64::from(limit);
        assert!(fs.flush_writes(&mut dev).is_err());
        assert!(fs.pending_child_ino(root, "new299").is_some());
        assert_eq!(
            before,
            coalesce_free_extents(&fs.ws_mut().unwrap().ags[0], limit)
        );
        fs.sb.dblocks = blocks;
        fs.flush_writes(&mut dev).unwrap();
        assert_eq!(fs.list_path(&mut dev, "/").unwrap().len(), 302);
    }

    #[test]
    fn add_file_then_list() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        let rootino = xfs.superblock().rootino;
        let mut src = std::io::Cursor::new(b"hello world".to_vec());
        let _ino = xfs
            .add_file(
                &mut dev,
                rootino,
                "greet",
                EntryMeta::default(),
                11,
                &mut src,
            )
            .unwrap();
        xfs.flush_writes(&mut dev).unwrap();
        let entries = xfs.list_path(&mut dev, "/").unwrap();
        // Block-format dirs surface "." and ".." verbatim.
        let user: Vec<&crate::fs::DirEntry> = entries
            .iter()
            .filter(|e| e.name != "." && e.name != "..")
            .collect();
        assert_eq!(user.len(), 1);
        assert_eq!(user[0].name, "greet");
        assert_eq!(user[0].kind, crate::fs::EntryKind::Regular);
        // Read the file back.
        let mut r = xfs.open_file_reader(&mut dev, "/greet").unwrap();
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut r, &mut out).unwrap();
        assert_eq!(&out, b"hello world");
    }

    #[test]
    fn add_dir_and_file_in_subdir() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        let rootino = xfs.superblock().rootino;
        let sub = xfs
            .add_dir(&mut dev, rootino, "sub", EntryMeta::default())
            .unwrap();
        let mut src = std::io::Cursor::new(b"x".to_vec());
        xfs.add_file(&mut dev, sub, "f", EntryMeta::default(), 1, &mut src)
            .unwrap();
        xfs.flush_writes(&mut dev).unwrap();
        let entries = xfs.list_path(&mut dev, "/sub").unwrap();
        let user: Vec<&crate::fs::DirEntry> = entries
            .iter()
            .filter(|e| e.name != "." && e.name != "..")
            .collect();
        assert_eq!(user.len(), 1);
        assert_eq!(user[0].name, "f");
    }

    #[test]
    fn add_symlink_inline() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        let rootino = xfs.superblock().rootino;
        xfs.add_symlink(
            &mut dev,
            rootino,
            "lnk",
            "/etc/hostname",
            EntryMeta::default(),
        )
        .unwrap();
        xfs.flush_writes(&mut dev).unwrap();
        let target = xfs.read_symlink(&mut dev, "/lnk").unwrap();
        assert_eq!(target, "/etc/hostname");
    }

    /// A symlink target longer than the inode literal area (336 bytes
    /// for a 512-byte v3 inode) must be stored in a separate v5
    /// XSLM-headered block and read back via the extent-list path.
    /// Reopening the image guarantees we're not just round-tripping
    /// through an in-memory cache.
    #[test]
    fn add_symlink_remote_round_trip() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        let rootino = xfs.superblock().rootino;
        // 400-byte target — longer than the 336-byte literal area, so
        // add_symlink must promote to remote (extents) form.
        let target: String = "a/long/path/segment/repeated/".repeat(20);
        assert!(target.len() > 336 && target.len() < 4096);
        xfs.add_symlink(&mut dev, rootino, "lnk", &target, EntryMeta::default())
            .unwrap();
        xfs.flush_writes(&mut dev).unwrap();

        // Reopen the volume cold to make sure the on-disk extent + the
        // XSLM block are what carries the target — not a writer-side
        // cache.
        let xfs2 = super::super::Xfs::open(&mut dev).unwrap();
        let got = xfs2.read_symlink(&mut dev, "/lnk").unwrap();
        assert_eq!(got, target);
        // The symlink inode must be di_format=EXTENTS (2), not LOCAL.
        let (_lnk_ino, _buf, core) = xfs2.resolve_path(&mut dev, "/lnk").unwrap();
        assert_eq!(core.format, super::super::inode::DiFormat::Extents);
        assert!(core.is_symlink());
    }

    #[test]
    fn remove_regular_file() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        let rootino = xfs.superblock().rootino;
        let mut src = std::io::Cursor::new(b"some data".to_vec());
        let ino = xfs
            .add_file(&mut dev, rootino, "tmp", EntryMeta::default(), 9, &mut src)
            .unwrap();
        // remove it
        let removed = xfs.remove(&mut dev, rootino, "tmp").unwrap();
        assert_eq!(removed, ino);
        xfs.flush_writes(&mut dev).unwrap();
        let entries = xfs.list_path(&mut dev, "/").unwrap();
        let user: Vec<&crate::fs::DirEntry> = entries
            .iter()
            .filter(|e| e.name != "." && e.name != "..")
            .collect();
        assert!(user.is_empty(), "expected dir to be empty, got {user:?}");
    }

    #[test]
    fn remove_empty_dir() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        let rootino = xfs.superblock().rootino;
        xfs.add_dir(&mut dev, rootino, "sub", EntryMeta::default())
            .unwrap();
        xfs.remove(&mut dev, rootino, "sub").unwrap();
        xfs.flush_writes(&mut dev).unwrap();
        let entries = xfs.list_path(&mut dev, "/").unwrap();
        let user: Vec<&crate::fs::DirEntry> = entries
            .iter()
            .filter(|e| e.name != "." && e.name != "..")
            .collect();
        assert!(user.is_empty());
    }

    #[test]
    fn remove_nonempty_dir_fails() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        let rootino = xfs.superblock().rootino;
        let sub = xfs
            .add_dir(&mut dev, rootino, "sub", EntryMeta::default())
            .unwrap();
        let mut src = std::io::Cursor::new(b"x".to_vec());
        xfs.add_file(&mut dev, sub, "f", EntryMeta::default(), 1, &mut src)
            .unwrap();
        let r = xfs.remove(&mut dev, rootino, "sub");
        assert!(matches!(r, Err(crate::Error::InvalidArgument(_))));
    }

    #[test]
    fn add_xattr_round_trip() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        let rootino = xfs.superblock().rootino;
        let mut src = std::io::Cursor::new(b"hello".to_vec());
        let ino = xfs
            .add_file(&mut dev, rootino, "f", EntryMeta::default(), 5, &mut src)
            .unwrap();
        xfs.add_xattr(&mut dev, ino, "user.mime_type", b"text/plain")
            .unwrap();
        xfs.add_xattr(&mut dev, ino, "trusted.foo", b"bar").unwrap();
        let attrs = xfs.read_xattrs(&mut dev, ino).unwrap();
        assert_eq!(attrs.get("user.mime_type"), Some(&b"text/plain".to_vec()));
        assert_eq!(attrs.get("trusted.foo"), Some(&b"bar".to_vec()));
        // File contents still intact.
        let mut reader = xfs.open_file_reader(&mut dev, "/f").unwrap();
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut out).unwrap();
        assert_eq!(out, b"hello");
    }

    /// xattrs that overflow the inode literal area must promote to a
    /// single leaf block. After writing many small xattrs (well past
    /// what shortform's ~256-byte window holds), reopening the volume
    /// and reading them back must return the exact same set.
    #[test]
    fn xattr_leaf_form_round_trip() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        let rootino = xfs.superblock().rootino;
        let mut src = std::io::Cursor::new(b"x".to_vec());
        let ino = xfs
            .add_file(&mut dev, rootino, "f", EntryMeta::default(), 1, &mut src)
            .unwrap();

        // 32 attrs × (~16-byte name + 32-byte value) ≈ 1.5 KiB —
        // definitely overflows shortform.
        let mut expected: std::collections::HashMap<String, Vec<u8>> =
            std::collections::HashMap::new();
        for i in 0..32 {
            let name = format!("user.attr_{i:02}");
            let value = format!("the value of attribute number {i:02}").into_bytes();
            xfs.add_xattr(&mut dev, ino, &name, &value).unwrap();
            expected.insert(name, value);
        }
        // Also mix in trusted.* / security.* to exercise the namespace
        // flag bits.
        xfs.add_xattr(&mut dev, ino, "trusted.acme.token", b"opaque")
            .unwrap();
        expected.insert("trusted.acme.token".into(), b"opaque".to_vec());
        xfs.add_xattr(&mut dev, ino, "security.selinux", b"unconfined_u")
            .unwrap();
        expected.insert("security.selinux".into(), b"unconfined_u".to_vec());

        xfs.flush_writes(&mut dev).unwrap();

        // Reopen the image to make sure the on-disk state alone is
        // sufficient — i.e. the leaf-form decode works end-to-end.
        let xfs2 = super::super::Xfs::open(&mut dev).unwrap();
        let got = xfs2.read_xattrs(&mut dev, ino).unwrap();
        assert_eq!(
            got.len(),
            expected.len(),
            "leaf-form attr count mismatch: got {got:#?}",
        );
        for (k, v) in &expected {
            assert_eq!(got.get(k), Some(v), "leaf-form mismatch for {k}");
        }

        // The inode's on-disk aformat must be EXTENTS (2), not LOCAL
        // (1) — confirming we actually exercised the leaf path.
        let (raw, _core) = xfs2.read_inode(&mut dev, ino).unwrap();
        assert_eq!(raw[83], 2, "expected leaf-form aformat=2 on disk");
        assert_eq!(
            u16::from_be_bytes(raw[80..82].try_into().unwrap()),
            1,
            "expected di_anextents=1 for one leaf-form block"
        );
    }

    /// Adding an xattr large enough to overflow shortform on its own
    /// must immediately promote to leaf form, not error.
    #[test]
    fn xattr_single_large_attr_promotes_to_leaf() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        let rootino = xfs.superblock().rootino;
        let mut src = std::io::Cursor::new(b"x".to_vec());
        let ino = xfs
            .add_file(&mut dev, rootino, "f", EntryMeta::default(), 1, &mut src)
            .unwrap();
        // 1 KiB value — clearly past shortform's 255-byte cap.
        let value = vec![0x55u8; 1024];
        xfs.add_xattr(&mut dev, ino, "user.big", &value).unwrap();
        xfs.flush_writes(&mut dev).unwrap();

        let xfs2 = super::super::Xfs::open(&mut dev).unwrap();
        let got = xfs2.read_xattrs(&mut dev, ino).unwrap();
        assert_eq!(got.get("user.big"), Some(&value));
    }

    /// remove_xattr deletes from leaf and shortform alike, collapsing
    /// the fork when the last attribute is gone.
    #[test]
    fn xattr_remove_round_trip() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        let rootino = xfs.superblock().rootino;
        let mut src = std::io::Cursor::new(b"x".to_vec());
        let ino = xfs
            .add_file(&mut dev, rootino, "f", EntryMeta::default(), 1, &mut src)
            .unwrap();

        // Shortform path.
        xfs.add_xattr(&mut dev, ino, "user.a", b"1").unwrap();
        xfs.add_xattr(&mut dev, ino, "user.b", b"2").unwrap();
        assert!(xfs.remove_xattr(&mut dev, ino, "user.a").unwrap());
        let attrs = xfs.read_xattrs(&mut dev, ino).unwrap();
        assert!(!attrs.contains_key("user.a"));
        assert_eq!(attrs.get("user.b"), Some(&b"2".to_vec()));
        // Remove the last → fork collapses.
        assert!(xfs.remove_xattr(&mut dev, ino, "user.b").unwrap());
        let attrs = xfs.read_xattrs(&mut dev, ino).unwrap();
        assert!(attrs.is_empty());
        let (raw, _core) = xfs.read_inode(&mut dev, ino).unwrap();
        assert_eq!(raw[82], 0, "forkoff should be cleared when last attr gone");

        // Leaf-form path: stuff enough attrs to overflow shortform,
        // then remove every other one and verify the remainder
        // round-trips.
        for i in 0..20 {
            let n = format!("user.k_{i:02}");
            let v = format!("value_{i:02}_padding_to_make_it_bigger");
            xfs.add_xattr(&mut dev, ino, &n, v.as_bytes()).unwrap();
        }
        // Removing a missing attr returns Ok(false).
        assert!(!xfs.remove_xattr(&mut dev, ino, "user.nope").unwrap());
        for i in (0..20).step_by(2) {
            let n = format!("user.k_{i:02}");
            assert!(xfs.remove_xattr(&mut dev, ino, &n).unwrap());
        }
        let attrs = xfs.read_xattrs(&mut dev, ino).unwrap();
        assert_eq!(attrs.len(), 10);
        for i in (1..20).step_by(2) {
            let n = format!("user.k_{i:02}");
            let v = format!("value_{i:02}_padding_to_make_it_bigger");
            assert_eq!(attrs.get(&n), Some(&v.into_bytes()));
        }
    }

    #[test]
    fn xattr_overwrite_replaces() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        let rootino = xfs.superblock().rootino;
        let mut src = std::io::Cursor::new(b"x".to_vec());
        let ino = xfs
            .add_file(&mut dev, rootino, "g", EntryMeta::default(), 1, &mut src)
            .unwrap();
        xfs.add_xattr(&mut dev, ino, "user.k", b"v1").unwrap();
        xfs.add_xattr(&mut dev, ino, "user.k", b"v2").unwrap();
        let attrs = xfs.read_xattrs(&mut dev, ino).unwrap();
        assert_eq!(attrs.get("user.k"), Some(&b"v2".to_vec()));
        assert_eq!(attrs.len(), 1);
    }

    /// Manual smoke test: write a fresh XFS image to `/tmp/xfs_test.img`
    /// so the operator can run `xfs_db -r -c 'sb 0' -c 'p' /tmp/xfs_test.img`
    /// against it. Ignored by default; run with `cargo test --lib --
    /// --ignored xfs_writes_image_for_external_tools`.
    #[test]
    #[ignore]
    fn xfs_writes_image_for_external_tools() {
        use crate::block::FileBackend;
        let path = "/tmp/xfs_test.img";
        let _ = std::fs::remove_file(path);
        let f = std::fs::File::create(path).unwrap();
        // 768 MiB ⇒ 3 AGs of 256 MiB each so the multi-AG path is
        // exercised; mkfs.xfs's minimum is 300 MiB.
        f.set_len(768 * 1024 * 1024).unwrap();
        drop(f);
        let mut dev = FileBackend::open(std::path::Path::new(path)).unwrap();
        let opts = super::super::FormatOpts {
            uuid: [0x11u8; 16],
            ..Default::default()
        };
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0x11u8; 16]);
        let rootino = xfs.superblock().rootino;
        let mut src = std::io::Cursor::new(b"hello world".to_vec());
        xfs.add_file(
            &mut dev,
            rootino,
            "greet",
            EntryMeta::default(),
            11,
            &mut src,
        )
        .unwrap();
        let sub = xfs
            .add_dir(&mut dev, rootino, "sub", EntryMeta::default())
            .unwrap();
        let mut src2 = std::io::Cursor::new(b"hi".to_vec());
        let fino = xfs
            .add_file(&mut dev, sub, "leaf", EntryMeta::default(), 2, &mut src2)
            .unwrap();
        xfs.add_xattr(&mut dev, fino, "user.k", b"v").unwrap();
        // Also exercise leaf-form xattrs (overflows shortform).
        for i in 0..20 {
            xfs.add_xattr(
                &mut dev,
                fino,
                &format!("user.spill_{i:02}"),
                b"some longer value padding bytes",
            )
            .unwrap();
        }
        xfs.flush_writes(&mut dev).unwrap();
    }

    #[test]
    fn multi_ag_format_works() {
        // 512 MiB device → 2 AGs (256 MiB each at 65 536 blocks).
        let size = 512 * 1024 * 1024;
        let mut dev = MemoryBackend::new(size);
        let opts = super::super::FormatOpts::default();
        let xfs = super::super::format(&mut dev, &opts).unwrap();
        assert!(
            xfs.ag_count() >= 2,
            "expected ≥2 AGs, got {}",
            xfs.ag_count()
        );
        // Re-open via the read path and list root.
        let mut xfs2 = super::super::Xfs::open(&mut dev).unwrap();
        let entries = xfs2.list_path(&mut dev, "/").unwrap();
        // Empty dir = "." + "..".
        let user: Vec<_> = entries
            .iter()
            .filter(|e| e.name != "." && e.name != "..")
            .collect();
        assert!(user.is_empty());
        // Verify we can write a file and list it.
        xfs2.begin_writes([0u8; 16]);
        let rootino = xfs2.superblock().rootino;
        let mut src = std::io::Cursor::new(b"hi".to_vec());
        xfs2.add_file(&mut dev, rootino, "ma", EntryMeta::default(), 2, &mut src)
            .unwrap();
        xfs2.flush_writes(&mut dev).unwrap();
        let entries = xfs2.list_path(&mut dev, "/").unwrap();
        assert!(entries.iter().any(|e| e.name == "ma"));
    }

    /// Add a file, flush, then re-open via `Xfs::open` (no
    /// `begin_writes`) and add a second file. The second `add_file`
    /// must auto-resume the write state from the on-disk AG headers
    /// so the bump pointer skips the first file's blocks and the new
    /// inode lands in a free slot. Verify both files survive the
    /// final flush + reopen.
    #[test]
    fn reopen_as_writable_round_trip() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        // -- First lifecycle: format, add "a", flush.
        {
            let mut xfs = super::super::format(&mut dev, &opts).unwrap();
            xfs.begin_writes([0u8; 16]);
            let rootino = xfs.superblock().rootino;
            let mut src = std::io::Cursor::new(b"alpha".to_vec());
            xfs.add_file(&mut dev, rootino, "a", EntryMeta::default(), 5, &mut src)
                .unwrap();
            xfs.flush_writes(&mut dev).unwrap();
        }
        // -- Second lifecycle: re-open (no begin_writes), add "b" via
        // the path API which auto-resumes, then flush.
        {
            let mut xfs = super::super::Xfs::open(&mut dev).unwrap();
            // Sanity: "a" is visible through the reader.
            let entries = xfs.list_path(&mut dev, "/").unwrap();
            assert!(
                entries.iter().any(|e| e.name == "a"),
                "first file gone after reopen"
            );
            // No begin_writes — add_file_path will auto-resume.
            let mut src = std::io::Cursor::new(b"beta-data".to_vec());
            xfs.add_file_path(&mut dev, "/b", EntryMeta::default(), 9, &mut src)
                .unwrap();
            xfs.flush_writes(&mut dev).unwrap();
        }
        // -- Third reopen: verify both files are intact and readable.
        let xfs = super::super::Xfs::open(&mut dev).unwrap();
        let entries = xfs.list_path(&mut dev, "/").unwrap();
        let user: Vec<&crate::fs::DirEntry> = entries
            .iter()
            .filter(|e| e.name != "." && e.name != "..")
            .collect();
        let mut names: Vec<&str> = user.iter().map(|e| e.name.as_str()).collect();
        names.sort();
        assert_eq!(names, vec!["a", "b"], "both files visible after reopen");
        // Read each file's bytes.
        let mut r = xfs.open_file_reader(&mut dev, "/a").unwrap();
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut r, &mut out).unwrap();
        assert_eq!(&out, b"alpha");
        let mut r = xfs.open_file_reader(&mut dev, "/b").unwrap();
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut r, &mut out).unwrap();
        assert_eq!(&out, b"beta-data");
    }

    /// After flush_writes, `resume_writes` should reconstruct an
    /// allocator state where the inode count + bump pointer match the
    /// on-disk numbers exactly (modulo rounding from the writer's
    /// "extents-only" representation). Asserts the round-trip
    /// invariants.
    #[test]
    fn resume_writes_matches_on_disk_state() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        let rootino = xfs.superblock().rootino;
        let mut src = std::io::Cursor::new(b"hello".to_vec());
        xfs.add_file(&mut dev, rootino, "f", EntryMeta::default(), 5, &mut src)
            .unwrap();
        xfs.flush_writes(&mut dev).unwrap();

        // Capture the formatter's state so we can diff against the
        // reconstructed one.
        let pre = xfs.write_state.as_ref().unwrap().clone();

        // Reload through the read path and resume.
        let mut xfs2 = super::super::Xfs::open(&mut dev).unwrap();
        xfs2.resume_writes(&mut dev).unwrap();
        let post = xfs2.write_state.as_ref().unwrap();

        assert_eq!(pre.ags.len(), post.ags.len());
        assert_eq!(pre.inodes_used, post.inodes_used);
        assert_eq!(pre.inodes_free, post.inodes_free);
        for (i, (a, b)) in pre.ags.iter().zip(post.ags.iter()).enumerate() {
            assert_eq!(
                a.next_agblock, b.next_agblock,
                "ag {i}: bump pointer mismatch"
            );
            assert_eq!(
                a.chunks.len(),
                b.chunks.len(),
                "ag {i}: chunk count mismatch"
            );
            for (j, (ca, cb)) in a.chunks.iter().zip(b.chunks.iter()).enumerate() {
                assert_eq!(
                    ca.startino_ag, cb.startino_ag,
                    "ag {i} chunk {j}: startino mismatch"
                );
                assert_eq!(ca.ir_free, cb.ir_free, "ag {i} chunk {j}: ir_free mismatch");
            }
        }
    }

    /// Multiple re-open-and-add cycles. Each iteration creates a fresh
    /// inode + extent, flushes, then re-opens from scratch. Every file
    /// added in every iteration must still be visible at the end.
    #[test]
    fn reopen_add_repeatedly() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        // Initial format.
        {
            let xfs = super::super::format(&mut dev, &opts).unwrap();
            // No files written yet; just close out the formatter
            // through Drop (the format() return value carries its own
            // write_state).
            drop(xfs);
        }
        let names = ["one", "two", "three"];
        for n in &names {
            let mut xfs = super::super::Xfs::open(&mut dev).unwrap();
            let mut src = std::io::Cursor::new(n.as_bytes().to_vec());
            xfs.add_file_path(
                &mut dev,
                &format!("/{n}"),
                EntryMeta::default(),
                n.len() as u64,
                &mut src,
            )
            .unwrap();
            xfs.flush_writes(&mut dev).unwrap();
        }
        // Final reopen — every file is listed and readable.
        let xfs = super::super::Xfs::open(&mut dev).unwrap();
        let entries = xfs.list_path(&mut dev, "/").unwrap();
        let user_names: std::collections::HashSet<&str> = entries
            .iter()
            .filter(|e| e.name != "." && e.name != "..")
            .map(|e| e.name.as_str())
            .collect();
        for n in &names {
            assert!(user_names.contains(n), "file {n:?} missing after reopens");
        }
    }

    /// Batched directory writes: create many files in one directory in a
    /// single session (so they accumulate in the dir batch and serialize
    /// once at flush), then reopen and confirm every file is listed and
    /// its contents read back byte-exact.
    #[test]
    fn batched_many_files_one_dir_round_trip() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.add_dir_path(&mut dev, "/d", EntryMeta::default())
            .unwrap();
        let n_files = 40usize;
        for i in 0..n_files {
            let body = format!("contents-of-file-{i:03}");
            let mut src = std::io::Cursor::new(body.clone().into_bytes());
            xfs.add_file_path(
                &mut dev,
                &format!("/d/f{i:03}"),
                EntryMeta::default(),
                body.len() as u64,
                &mut src,
            )
            .unwrap();
        }
        xfs.flush_writes(&mut dev).unwrap();

        let ro = super::super::Xfs::open(&mut dev).unwrap();
        let listed: std::collections::HashSet<String> = ro
            .list_path(&mut dev, "/d")
            .unwrap()
            .into_iter()
            .filter(|e| e.name != "." && e.name != "..")
            .map(|e| e.name)
            .collect();
        assert_eq!(
            listed.len(),
            n_files,
            "expected {n_files} files, got {listed:?}"
        );
        for i in 0..n_files {
            let name = format!("f{i:03}");
            assert!(listed.contains(&name), "missing {name}");
            let mut r = ro
                .open_file_reader(&mut dev, &format!("/d/{name}"))
                .unwrap();
            let mut got = String::new();
            std::io::Read::read_to_string(&mut r, &mut got).unwrap();
            assert_eq!(got, format!("contents-of-file-{i:03}"));
        }
    }

    // -----------------------------------------------------------------
    // Findings 29 / 30 — flush_writes must reserve the INOBT leaf
    // blocks it carves, and must refuse an over-fragmented AG before it
    // has written anything.
    // -----------------------------------------------------------------

    fn snapshot(dev: &mut MemoryBackend) -> Vec<u8> {
        let mut all = vec![0u8; dev.total_size() as usize];
        dev.read_at(0, &mut all).unwrap();
        all
    }

    fn fresh_16m() -> (MemoryBackend, super::super::Xfs) {
        let mut dev = MemoryBackend::new(16 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        (dev, xfs)
    }

    #[test]
    fn flush_reserves_inobt_leaf_blocks_instead_of_handing_them_out_twice() {
        let (mut dev, mut xfs) = fresh_16m();
        // Force a two-level INOBT: one more chunk than a single leaf holds.
        let want_chunks = INOBT_RECS_PER_LEAF + 1;
        while xfs.write_state.as_ref().unwrap().ags[0].chunks.len() < want_chunks {
            xfs.alloc_inode(&mut dev).unwrap();
        }
        xfs.flush_writes(&mut dev).unwrap();

        let leaves = xfs.write_state.as_ref().unwrap().ags[0]
            .inobt_leaves
            .clone();
        assert_eq!(
            leaves.len(),
            want_chunks.div_ceil(INOBT_RECS_PER_LEAF),
            "expected a multi-leaf INOBT reservation"
        );
        // Every leaf block must carry the INOBT magic on disk.
        let bs = XFS_BLOCKSIZE as u64;
        for &b in &leaves {
            let mut blk = vec![0u8; 4];
            dev.read_at((b as u64) * bs, &mut blk).unwrap();
            assert_eq!(
                u32::from_be_bytes(blk.try_into().unwrap()),
                XFS_IBT_CRC_MAGIC,
                "ag block {b} is not an INOBT leaf"
            );
        }

        // A later allocation must not be handed those same blocks
        // (single AG, so FSB == AG block).
        let mut handed = std::collections::BTreeSet::new();
        for _ in 0..64 {
            handed.insert(xfs.alloc_blocks_fsb(1).unwrap() as u32);
        }
        for b in &leaves {
            assert!(
                !handed.contains(b),
                "INOBT leaf block {b} was allocated a second time"
            );
        }

        // A repeated flush reuses the reservation rather than leaking a
        // fresh set of blocks, and the leaves still read back as INOBT.
        xfs.flush_writes(&mut dev).unwrap();
        assert_eq!(
            xfs.write_state.as_ref().unwrap().ags[0].inobt_leaves,
            leaves
        );
    }

    #[test]
    fn flush_refuses_overfragmented_ag_without_writing_anything() {
        let (mut dev, mut xfs) = fresh_16m();
        xfs.flush_writes(&mut dev).unwrap();

        // Carve a run, then hand back every other block so the AG's free
        // list needs more records than one BNO/CNT leaf can hold.
        let holes = ABT_RECS_PER_LEAF as u32 + 8;
        let base = xfs.alloc_blocks_fsb(2 * holes).unwrap();
        for i in 0..holes as u64 {
            xfs.free_blocks_fsb(base + 2 * i, 1).unwrap();
        }

        let before = snapshot(&mut dev);
        let err = xfs.flush_writes(&mut dev).unwrap_err();
        match &err {
            crate::Error::Unsupported(m) => assert!(
                m.contains(&ABT_RECS_PER_LEAF.to_string()),
                "error should name the per-leaf record limit, got: {m}"
            ),
            other => panic!("expected Unsupported, got {other:?}"),
        }
        assert!(
            snapshot(&mut dev) == before,
            "flush_writes modified the image before reporting the failure"
        );
    }

    // -----------------------------------------------------------------
    // Bulk-build scaling: inode allocation starts at the first chunk
    // with a free slot, staged directory children are found by name.
    // -----------------------------------------------------------------

    /// Every chunk below an AG's `first_free_chunk` hint is full, so
    /// starting the first-fit scan there picks what a scan from chunk 0
    /// would.
    fn assert_chunk_hints(xfs: &super::super::Xfs) {
        for (ag, st) in xfs.write_state.as_ref().unwrap().ags.iter().enumerate() {
            let hint = st.first_free_chunk.min(st.chunks.len());
            for (i, c) in st.chunks[..hint].iter().enumerate() {
                assert_eq!(
                    c.ir_free, 0,
                    "ag {ag}: chunk {i} below hint {hint} has free slots"
                );
            }
        }
    }

    #[test]
    fn inode_alloc_hint_keeps_first_fit_order() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        let root = xfs.superblock().rootino;
        // 10 directories of 40 files: small enough to stay block-format,
        // which is what `remove` supports.
        let mut dirs = Vec::new();
        let mut inos = Vec::new();
        for d in 0..10 {
            let dir = xfs
                .add_dir(&mut dev, root, &format!("d{d}"), EntryMeta::default())
                .unwrap();
            dirs.push(dir);
            for i in 0..40 {
                let mut src = std::io::Cursor::new(vec![b'x']);
                let ino = xfs
                    .add_file(
                        &mut dev,
                        dir,
                        &format!("f{i}"),
                        EntryMeta::default(),
                        1,
                        &mut src,
                    )
                    .unwrap();
                if d == 0 {
                    inos.push(ino);
                }
                assert_chunk_hints(&xfs);
            }
        }
        let ws = xfs.write_state.as_ref().unwrap();
        let chunks: usize = ws.ags.iter().map(|a| a.chunks.len()).sum();
        assert!(chunks >= 410 / 64, "only {chunks} chunks for 410 inodes");
        // Every AG's hint sits on (or past) its last chunk: earlier ones
        // are full and are no longer rescanned.
        for st in &ws.ags {
            assert!(st.first_free_chunk + 1 >= st.chunks.len());
        }
        // Freeing a slot in an early chunk lowers the hint; the slot is
        // handed out again (lowest-first) before any later free slot of
        // that AG.
        let victim = inos[3];
        assert_eq!(xfs.remove(&mut dev, dirs[0], "f3").unwrap(), victim);
        assert_chunk_hints(&xfs);
        let agcount = xfs.write_state.as_ref().unwrap().ags.len();
        let mut again = Vec::new();
        for i in 0..agcount {
            let mut src = std::io::Cursor::new(vec![b'y']);
            again.push(
                xfs.add_file(
                    &mut dev,
                    dirs[0],
                    &format!("g{i}"),
                    EntryMeta::default(),
                    1,
                    &mut src,
                )
                .unwrap(),
            );
            assert_chunk_hints(&xfs);
        }
        assert!(again.contains(&victim), "{victim} not reused: {again:?}");
        xfs.flush_writes(&mut dev).unwrap();
        let ro = super::super::Xfs::open(&mut dev).unwrap();
        let user_entries = |dev: &mut MemoryBackend, p: &str| {
            ro.list_path(dev, p)
                .unwrap()
                .iter()
                .filter(|e| e.name != "." && e.name != "..")
                .count()
        };
        assert_eq!(user_entries(&mut dev, "/d0"), 40 - 1 + agcount);
        assert_eq!(user_entries(&mut dev, "/d9"), 40);
    }

    /// The staged-entry name index answers exactly what a scan of the
    /// directory's batch would, through staging, eviction (more than
    /// `DEFAULT_CAPACITY` directories staged), per-directory take and
    /// drain at flush.
    #[test]
    fn staged_children_resolve_through_the_name_index() {
        fn scan(xfs: &super::super::Xfs, dir: u64, name: &str) -> Option<u64> {
            xfs.write_state
                .as_ref()?
                .dir_batch
                .peek(&dir)?
                .iter()
                .find(|(n, _, _)| n == name)
                .map(|(_, ino, _)| *ino)
        }

        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.add_dir_path(&mut dev, "/big", EntryMeta::default())
            .unwrap();
        let big = xfs.lookup_path_ino(&mut dev, "/big").unwrap();
        let n = 300usize;
        let mut dirs = Vec::new();
        for i in 0..n {
            dirs.push(
                xfs.add_dir_path(&mut dev, &format!("/big/d{i}"), EntryMeta::default())
                    .unwrap(),
            );
        }
        // All of /big's children are staged: the index agrees with the
        // batch, and lookups resolve through it.
        for (i, &d) in dirs.iter().enumerate() {
            let name = format!("d{i}");
            assert_eq!(xfs.pending_child_ino(big, &name), scan(&xfs, big, &name));
            assert_eq!(xfs.pending_child_ino(big, &name), Some(d));
        }
        assert_eq!(xfs.pending_child_ino(big, "nope"), None);
        // One file in every subdirectory stages entries under 300 other
        // directory keys, evicting /big's batch (and most of the others).
        for i in 0..n {
            let mut src = std::io::Cursor::new(vec![b'z'; 3]);
            xfs.add_file_path(
                &mut dev,
                &format!("/big/d{i}/f"),
                EntryMeta::default(),
                3,
                &mut src,
            )
            .unwrap();
        }
        for (i, &d) in dirs.iter().enumerate() {
            let name = format!("d{i}");
            assert_eq!(xfs.pending_child_ino(big, &name), scan(&xfs, big, &name));
            assert_eq!(xfs.pending_child_ino(d, "f"), scan(&xfs, d, "f"));
            assert_eq!(
                xfs.lookup_path_ino(&mut dev, &format!("/big/{name}"))
                    .unwrap(),
                d
            );
            assert!(
                xfs.lookup_path_ino(&mut dev, &format!("/big/{name}/f"))
                    .is_ok()
            );
        }
        xfs.flush_one_dir_batch(&mut dev, dirs[n - 1]).unwrap();
        assert_eq!(xfs.pending_child_ino(dirs[n - 1], "f"), None);
        assert!(
            xfs.lookup_path_ino(&mut dev, &format!("/big/d{}/f", n - 1))
                .is_ok()
        );
        xfs.flush_writes(&mut dev).unwrap();
        assert_eq!(xfs.pending_child_ino(dirs[0], "f"), None);

        let ro = super::super::Xfs::open(&mut dev).unwrap();
        let listed = ro.list_path(&mut dev, "/big").unwrap();
        assert_eq!(
            listed
                .iter()
                .filter(|e| e.name != "." && e.name != "..")
                .count(),
            n
        );
        for i in 0..n {
            assert!(
                ro.lookup_path_ino(&mut dev, &format!("/big/d{i}/f"))
                    .is_ok()
            );
        }
    }

    /// `free_inode` finds a chunk through the ordered `chunk_at` index;
    /// it must pick exactly what the old first-match scan did, for
    /// 32-inode-aligned chunks (what `INODE_CHUNK_ALIGN` yields) and for
    /// overlapping hostile records (which fall back to the scan).
    #[test]
    fn chunk_index_matches_first_match_scan() {
        let chunk = |startino_ag: u32| InodeChunk {
            startino_ag,
            ir_free: 0,
            agblock: startino_ag / 8,
        };
        let scan = |st: &AgState, ino: u32| {
            st.chunks
                .iter()
                .position(|c| ino >= c.startino_ag && ino < c.startino_ag + 64)
        };
        let mut st = AgState::new(100, vec![chunk(64), chunk(160)], Vec::new());
        for start in [416, 288, 224, 352, 0] {
            st.push_chunk(chunk(start));
        }
        assert!(st.chunks_disjoint);
        for ino in 0..600 {
            assert_eq!(st.chunk_of(ino), scan(&st, ino), "ino {ino}");
        }
        // An INOBT record overlapping another (or repeating one) switches
        // to the scan, which keeps answering first-match.
        st.push_chunk(chunk(100));
        st.push_chunk(chunk(64));
        assert!(!st.chunks_disjoint);
        for ino in 0..600 {
            assert_eq!(st.chunk_of(ino), scan(&st, ino), "ino {ino}");
        }
        let dup = AgState::new(0, vec![chunk(64), chunk(64)], Vec::new());
        assert!(!dup.chunks_disjoint);
        assert_eq!(dup.chunk_of(70), Some(0));
    }

    /// `FreedExtents` answers every allocator query exactly as the scans
    /// of a plain list it replaced did, through a long random mix of
    /// pushes, exact-size takes (any alignment) and longest-first takes.
    #[test]
    fn freed_extents_index_matches_list_scans() {
        let mut rng = 0x1234_5678_9abc_def0u64;
        let mut next = move |m: u32| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            (rng % u64::from(m)) as u32
        };
        let mut model: Vec<(u32, u32)> = Vec::new();
        let mut fe = FreedExtents::default();
        for _ in 0..20_000 {
            match next(4) {
                0 | 1 => {
                    let e = (next(4096), next(12));
                    model.push(e);
                    fe.push(e);
                }
                2 => {
                    let n = next(12);
                    let align = [1, INODE_CHUNK_ALIGN, 2, 8][next(4) as usize];
                    let want = model
                        .iter()
                        .position(|(s, c)| *c == n && s.is_multiple_of(align));
                    assert_eq!(fe.find_exact(n, align), want, "n {n} align {align}");
                    if let Some(i) = want {
                        assert_eq!(fe.swap_remove(i), model.swap_remove(i));
                    }
                }
                _ => {
                    let mut best: Option<(usize, u32, u32)> = None;
                    for (i, &(s, c)) in model.iter().enumerate() {
                        if best.is_none_or(|b| b.2 < c) {
                            best = Some((i, s, c));
                        }
                    }
                    assert_eq!(fe.first_longest(), best);
                    if let Some((i, _, _)) = best {
                        assert_eq!(fe.swap_remove(i), model.swap_remove(i));
                    }
                }
            }
            assert_eq!(fe.as_slice(), &model[..]);
        }
        assert_eq!(fe.by_len.len(), model.len());
        let aligned = model
            .iter()
            .filter(|(s, _)| s.is_multiple_of(INODE_CHUNK_ALIGN))
            .count();
        assert_eq!(fe.by_len_aligned.len(), aligned);
    }

    /// Many removes followed by many adds reuse the freed extents through
    /// the index and leave a consistent image.
    #[test]
    fn remove_then_add_reuses_freed_extents() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        let root = xfs.superblock().rootino;
        let dirs: Vec<u64> = (0..6)
            .map(|d| {
                xfs.add_dir(&mut dev, root, &format!("d{d}"), EntryMeta::default())
                    .unwrap()
            })
            .collect();
        for (d, &dir) in dirs.iter().enumerate() {
            for i in 0..40 {
                let body = vec![d as u8; 4096 * (1 + i % 3)];
                let mut src = std::io::Cursor::new(body.clone());
                xfs.add_file(
                    &mut dev,
                    dir,
                    &format!("f{i}"),
                    EntryMeta::default(),
                    body.len() as u64,
                    &mut src,
                )
                .unwrap();
            }
        }
        let bump = |xfs: &super::super::Xfs| xfs.write_state.as_ref().unwrap().ags[0].next_agblock;
        for &dir in &dirs {
            for i in 0..40 {
                xfs.remove(&mut dev, dir, &format!("f{i}")).unwrap();
            }
        }
        let freed = xfs.write_state.as_ref().unwrap().ags[0]
            .freed_extents
            .as_slice()
            .len();
        assert!(freed >= 6 * 40, "only {freed} freed extents");
        let before = bump(&xfs);
        for (d, &dir) in dirs.iter().enumerate() {
            for i in 0..40 {
                let body = vec![0x80 | d as u8; 4096 * (1 + i % 3)];
                let mut src = std::io::Cursor::new(body.clone());
                xfs.add_file(
                    &mut dev,
                    dir,
                    &format!("n{i}"),
                    EntryMeta::default(),
                    body.len() as u64,
                    &mut src,
                )
                .unwrap();
            }
        }
        // Every new file fit an exact-size freed extent: nothing bumped.
        assert_eq!(bump(&xfs), before);
        xfs.flush_writes(&mut dev).unwrap();
        let ro = super::super::Xfs::open(&mut dev).unwrap();
        for (d, _) in dirs.iter().enumerate() {
            for i in [0usize, 1, 2, 39] {
                let mut out = Vec::new();
                let mut r = ro
                    .open_file_reader(&mut dev, &format!("/d{d}/n{i}"))
                    .unwrap();
                std::io::Read::read_to_end(&mut r, &mut out).unwrap();
                assert_eq!(out, vec![0x80 | d as u8; 4096 * (1 + i % 3)]);
            }
        }
    }

    /// INOBT records of AG 0 as `(startino_ag, freecount, ir_free)`,
    /// read straight from the single-leaf tree at AG block 6.
    fn inobt_leaf_records(dev: &mut MemoryBackend) -> Vec<(u32, u32, u64)> {
        let mut blk = vec![0u8; XFS_BLOCKSIZE as usize];
        dev.read_at(6 * XFS_BLOCKSIZE as u64, &mut blk).unwrap();
        assert_eq!(
            u32::from_be_bytes(blk[0..4].try_into().unwrap()),
            XFS_IBT_CRC_MAGIC
        );
        assert_eq!(u16::from_be_bytes(blk[4..6].try_into().unwrap()), 0);
        let n = u16::from_be_bytes(blk[6..8].try_into().unwrap()) as usize;
        (0..n)
            .map(|i| {
                let o = XFS_BTREE_SBLOCK_V5_SIZE + i * 16;
                (
                    u32::from_be_bytes(blk[o..o + 4].try_into().unwrap()),
                    u32::from_be_bytes(blk[o + 4..o + 8].try_into().unwrap()),
                    u64::from_be_bytes(blk[o + 8..o + 16].try_into().unwrap()),
                )
            })
            .collect()
    }

    /// A new inode chunk can land in a freed extent *below* chunks
    /// allocated earlier; the INOBT must still list its records in
    /// ascending `startino` order (it used to follow allocation order,
    /// an invalid B-tree the kernel cannot search).
    #[test]
    fn inobt_records_sorted_after_low_chunk_reuse() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        assert_eq!(xfs.ag_count(), 1);
        let root = xfs.superblock().rootino;
        fn add(
            xfs: &mut super::super::Xfs,
            dev: &mut MemoryBackend,
            dir: u64,
            name: &str,
            body: Vec<u8>,
        ) -> u64 {
            let len = body.len() as u64;
            let mut src = std::io::Cursor::new(body);
            xfs.add_file(dev, dir, name, EntryMeta::default(), len, &mut src)
                .unwrap()
        }
        // Four 8-block (one inode chunk) files at starts s, s+9, s+18,
        // s+27 (a 1-block file between each), so one of them starts on
        // an INODE_CHUNK_ALIGN boundary whatever `s` is.
        let chunk_bytes =
            (XFS_INODES_PER_CHUNK as usize / XFS_INOPBLOCK as usize) * XFS_BLOCKSIZE as usize;
        for i in 0..4 {
            add(
                &mut xfs,
                &mut dev,
                root,
                &format!("f{i}"),
                vec![i as u8; chunk_bytes],
            );
            add(
                &mut xfs,
                &mut dev,
                root,
                &format!("g{i}"),
                vec![b'g', i as u8],
            );
        }
        // Fill the root chunk so the next chunk is bump-allocated above
        // the four files.
        let e = xfs
            .add_dir(&mut dev, root, "e", EntryMeta::default())
            .unwrap();
        for i in 0..60 {
            add(&mut xfs, &mut dev, e, &format!("e{i}"), Vec::new());
        }
        assert_eq!(xfs.write_state.as_ref().unwrap().ags[0].chunks.len(), 2);
        // Free the four extents, then use up every free inode so a third
        // chunk is needed: it takes the aligned freed extent.
        for i in 0..4 {
            xfs.remove(&mut dev, root, &format!("f{i}")).unwrap();
        }
        let h = xfs
            .add_dir(&mut dev, root, "h", EntryMeta::default())
            .unwrap();
        let mut h_inos = Vec::new();
        for i in 0..70 {
            h_inos.push(add(&mut xfs, &mut dev, h, &format!("h{i}"), vec![b'h'; 3]));
        }
        {
            let chunks = &xfs.write_state.as_ref().unwrap().ags[0].chunks;
            assert_eq!(chunks.len(), 3);
            assert!(
                chunks[2].startino_ag < chunks[1].startino_ag,
                "scenario did not reuse a low extent for the new chunk: {chunks:?}"
            );
        }
        let mut expect: Vec<(u32, u64)> = xfs.write_state.as_ref().unwrap().ags[0]
            .chunks
            .iter()
            .map(|c| (c.startino_ag, c.ir_free))
            .collect();
        expect.sort();
        xfs.flush_writes(&mut dev).unwrap();

        let recs = inobt_leaf_records(&mut dev);
        assert!(
            recs.windows(2).all(|w| w[0].0 < w[1].0),
            "INOBT records out of order: {recs:?}"
        );
        let got: Vec<(u32, u64)> = recs.iter().map(|r| (r.0, r.2)).collect();
        assert_eq!(got, expect);
        for r in &recs {
            assert_eq!(r.1, r.2.count_ones());
        }

        // Every inode is reachable: through the directories, and through
        // the INOBT the writer state is rebuilt from.
        let ro = super::super::Xfs::open(&mut dev).unwrap();
        let count = |dev: &mut MemoryBackend, p: &str| {
            ro.list_path(dev, p)
                .unwrap()
                .into_iter()
                .filter(|e| e.name != "." && e.name != "..")
                .count()
        };
        assert_eq!(count(&mut dev, "/"), 6);
        assert_eq!(count(&mut dev, "/e"), 60);
        assert_eq!(count(&mut dev, "/h"), 70);
        for (i, &ino) in h_inos.iter().enumerate() {
            assert_eq!(
                ro.lookup_path_ino(&mut dev, &format!("/h/h{i}")).unwrap(),
                ino
            );
            let mut out = Vec::new();
            let mut r = ro.open_file_reader(&mut dev, &format!("/h/h{i}")).unwrap();
            std::io::Read::read_to_end(&mut r, &mut out).unwrap();
            assert_eq!(out, b"hhh");
        }
        let mut rw = super::super::Xfs::open(&mut dev).unwrap();
        rw.resume_writes(&mut dev).unwrap();
        let st = &rw.write_state.as_ref().unwrap().ags[0];
        let inopblog = rw.sb.inopblog as u32;
        let agblklog = rw.sb.agblklog as u32;
        let agrel_mask = (1u64 << (inopblog + agblklog)) - 1;
        for &ino in &h_inos {
            let agrel = (ino & agrel_mask) as u32;
            let c = st
                .chunk_of(agrel)
                .unwrap_or_else(|| panic!("inode {ino} not in INOBT"));
            let slot = agrel - st.chunks[c].startino_ag;
            assert_eq!(
                st.chunks[c].ir_free & (1u64 << slot),
                0,
                "inode {ino} marked free"
            );
        }
    }

    /// A bulk remove frees every inode through the chunk index and the
    /// counters / image stay consistent; the freed inodes are reused.
    #[test]
    fn bulk_remove_frees_through_chunk_index() {
        let mut dev = MemoryBackend::new(64 * 1024 * 1024);
        let opts = super::super::FormatOpts::default();
        let mut xfs = super::super::format(&mut dev, &opts).unwrap();
        xfs.begin_writes([0u8; 16]);
        let root = xfs.superblock().rootino;
        let mut dirs = Vec::new();
        for d in 0..8 {
            let dir = xfs
                .add_dir(&mut dev, root, &format!("d{d}"), EntryMeta::default())
                .unwrap();
            for i in 0..40 {
                let mut src = std::io::Cursor::new(vec![b'x']);
                xfs.add_file(
                    &mut dev,
                    dir,
                    &format!("f{i}"),
                    EntryMeta::default(),
                    1,
                    &mut src,
                )
                .unwrap();
            }
            dirs.push(dir);
        }
        let used = |xfs: &super::super::Xfs| xfs.write_state.as_ref().unwrap().inodes_used;
        let before = used(&xfs);
        let mut freed = std::collections::HashSet::new();
        for &dir in &dirs {
            for i in 0..40 {
                freed.insert(xfs.remove(&mut dev, dir, &format!("f{i}")).unwrap());
            }
        }
        assert_eq!(freed.len(), 8 * 40);
        assert_eq!(used(&xfs), before - 8 * 40);
        let ws = xfs.write_state.as_ref().unwrap();
        for st in &ws.ags {
            assert!(st.chunks_disjoint);
        }
        let free: u64 = ws.ags.iter().map(|a| u64::from(a.freecount_inodes())).sum();
        assert_eq!(free, ws.inodes_free);
        // A freed inode is a free slot again, and new files reuse the
        // freed numbers.
        let mut src = std::io::Cursor::new(vec![b'y']);
        let again = xfs
            .add_file(&mut dev, dirs[0], "new", EntryMeta::default(), 1, &mut src)
            .unwrap();
        assert!(freed.contains(&again), "{again} was not a freed inode");
        xfs.flush_writes(&mut dev).unwrap();
        let ro = super::super::Xfs::open(&mut dev).unwrap();
        let names: Vec<String> = ro
            .list_path(&mut dev, "/d0")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .filter(|n| n != "." && n != "..")
            .collect();
        assert_eq!(names, vec!["new".to_string()]);
        let rest = ro
            .list_path(&mut dev, "/d7")
            .unwrap()
            .into_iter()
            .filter(|e| e.name != "." && e.name != "..")
            .count();
        assert_eq!(rest, 0);
    }
}
