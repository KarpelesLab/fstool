//! SquashFS regular-file streaming reader.
//!
//! Holds a borrow of the block device and walks the file's block list one
//! block at a time, decoding the size word's "uncompressed" bit. The
//! current block's payload sits in a `Vec<u8>` buffer; the next block is
//! fetched lazily when the buffer drains.
//!
//! Compressed data and compressed fragment blocks return
//! [`crate::Error::Unsupported`] on first access — the error is surfaced
//! through `io::Read::read()` via `io::Error::other`.

use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;

use crate::Result;
use crate::block::BlockDevice;
use crate::fs::FileReadHandle;
use crate::fs::squashfs::Compression;
use crate::fs::squashfs::fragment::{FragmentEntry, FragmentTable};
use crate::fs::squashfs::inode::FileInode;
use crate::fs::squashfs::metablock::compression_to_algo;

/// Streaming reader for a regular SquashFS file. Stays within one block
/// (or fragment-tail) buffer at a time; never loads the entire file.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    /// Compression algorithm from the superblock (used only for error
    /// messages when we hit a compressed block).
    compression: Compression,
    /// Where the fragment tail's block is looked up.
    fragments: Arc<FragmentTable>,
    /// Disk offset where the file's first data block starts.
    next_disk_offset: u64,
    /// Block sizes copied out of the inode.
    block_sizes: Vec<u32>,
    /// Index of the next block in `block_sizes` to read.
    next_block_idx: usize,
    /// Full block size from the superblock; sparse zero blocks fill this.
    full_block_size: u32,
    /// Bytes remaining for the *whole* file. Decrements as we hand bytes
    /// to the caller; once zero, we report EOF.
    remaining: u64,
    /// Currently-buffered block (decompressed or copied raw). Empty when
    /// no block is staged.
    buf: Vec<u8>,
    /// Byte offset into `buf` of the next byte to return.
    buf_pos: usize,
    /// Optional fragment descriptor: fetched once when we reach the tail.
    fragment_index: u32,
    fragment_offset: u32,
    /// Have we already fetched the fragment block into `buf`?
    fragment_consumed: bool,
    /// Compressed payload of the block being decoded, reused across
    /// blocks (as `buf` is for the decoded bytes).
    scratch: Vec<u8>,
}

impl<'a> FileReader<'a> {
    pub fn new(
        dev: &'a mut dyn BlockDevice,
        inode: &FileInode,
        compression: Compression,
        fragment_table_start: u64,
        fragment_count: u32,
        full_block_size: u32,
    ) -> Self {
        let fragments = Arc::new(FragmentTable::new(
            fragment_table_start,
            fragment_count,
            compression,
            None,
        ));
        Self::with_fragments(dev, inode, compression, fragments, full_block_size)
    }

    /// Like [`FileReader::new`], but looks the fragment tail up through an
    /// image's shared fragment table.
    pub(crate) fn with_fragments(
        dev: &'a mut dyn BlockDevice,
        inode: &FileInode,
        compression: Compression,
        fragments: Arc<FragmentTable>,
        full_block_size: u32,
    ) -> Self {
        Self {
            dev,
            compression,
            fragments,
            next_disk_offset: inode.blocks_start,
            block_sizes: inode.block_sizes.clone(),
            next_block_idx: 0,
            full_block_size,
            remaining: inode.file_size,
            buf: Vec::new(),
            buf_pos: 0,
            fragment_index: inode.fragment_index,
            fragment_offset: inode.fragment_offset,
            fragment_consumed: false,
            scratch: Vec::new(),
        }
    }

    fn has_fragment(&self) -> bool {
        self.fragment_index != 0xFFFF_FFFF
    }

    /// Refill `self.buf` with the next block (full data block or fragment
    /// tail). Returns `Ok(true)` if a block was staged, `Ok(false)` if we
    /// are out of blocks/tail. Errors propagate compression-related
    /// `Unsupported` cleanly.
    fn refill(&mut self) -> Result<bool> {
        // Done?
        if self.remaining == 0 {
            return Ok(false);
        }
        // Try the next full block.
        if self.next_block_idx < self.block_sizes.len() {
            let size_word = self.block_sizes[self.next_block_idx];
            let uncompressed = size_word & 0x0100_0000 != 0;
            let on_disk = size_word & 0x00FF_FFFF;
            self.buf_pos = 0;
            // Non-tail blocks decode to exactly `full_block_size`; the
            // tail block to whatever's left of the file. That is both the
            // decompression cap and the trim length for stored blocks.
            let expected = (self.full_block_size as u64).min(self.remaining) as usize;
            if on_disk == 0 {
                // Sparse block — entire block is zero, not on disk.
                self.buf.clear();
                self.buf.resize(expected, 0);
            } else {
                load_block(
                    self.dev,
                    self.compression,
                    self.next_disk_offset,
                    on_disk as usize,
                    uncompressed,
                    expected,
                    &mut self.scratch,
                    &mut self.buf,
                )?;
            }
            self.next_disk_offset = self.next_disk_offset.saturating_add(on_disk as u64);
            self.next_block_idx += 1;
            return Ok(true);
        }
        // Out of full blocks — fall back to fragment tail, if any.
        if self.has_fragment() && !self.fragment_consumed {
            self.fragment_consumed = true;
            let entry: FragmentEntry = self.fragments.lookup(self.dev, self.fragment_index)?;
            // Read the fragment block into `buf`, decompressing if needed,
            // then keep only our tail.
            load_fragment(
                self.dev,
                self.compression,
                &entry,
                self.full_block_size,
                &mut self.scratch,
                &mut self.buf,
            )?;
            keep_tail(&mut self.buf, self.fragment_offset, self.remaining)?;
            self.buf_pos = 0;
            return Ok(true);
        }
        Ok(false)
    }
}

impl<'a> Read for FileReader<'a> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.buf_pos >= self.buf.len() {
            match self.refill() {
                Ok(true) => {}
                Ok(false) => return Ok(0),
                Err(e) => return Err(io::Error::other(e)),
            }
        }
        let avail = self.buf.len() - self.buf_pos;
        let n = avail.min(out.len());
        out[..n].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + n]);
        self.buf_pos += n;
        self.remaining = self.remaining.saturating_sub(n as u64);
        Ok(n)
    }
}

/// Read the `on_disk`-byte data block at `disk_offset` and decode it into
/// `out`, which ends up holding at most `cap` bytes: a stored block is
/// trimmed to `cap`, a compressed one decodes straight into `out` with
/// `cap` as the output limit (a larger payload is an error). `scratch`
/// holds the compressed bytes. Both buffers keep their allocations, so a
/// reader walking a file block by block stops allocating after the first
/// block. On error `out` is left empty.
#[allow(clippy::too_many_arguments)]
fn load_block(
    dev: &mut dyn BlockDevice,
    compression: Compression,
    disk_offset: u64,
    on_disk: usize,
    uncompressed: bool,
    cap: usize,
    scratch: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Result<()> {
    let r = load_block_inner(
        dev,
        compression,
        disk_offset,
        on_disk,
        uncompressed,
        cap,
        scratch,
        out,
    );
    if r.is_err() {
        out.clear();
    }
    r
}

#[allow(clippy::too_many_arguments)]
fn load_block_inner(
    dev: &mut dyn BlockDevice,
    compression: Compression,
    disk_offset: u64,
    on_disk: usize,
    uncompressed: bool,
    cap: usize,
    scratch: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Result<()> {
    if uncompressed {
        // Stale bytes past the old length are overwritten by the read;
        // only newly grown space gets zeroed.
        out.resize(on_disk, 0);
        dev.read_at(disk_offset, out)?;
        out.truncate(cap);
        return Ok(());
    }
    let algo = compression_to_algo(compression).ok_or_else(|| {
        crate::Error::InvalidImage(format!(
            "squashfs: unknown compressor id {}",
            compression_label(compression)
        ))
    })?;
    scratch.resize(on_disk, 0);
    dev.read_at(disk_offset, scratch)?;
    out.resize(cap, 0);
    let n = crate::compression::decompress_into(algo, scratch, out)?;
    out.truncate(n);
    Ok(())
}

/// Read and decode the fragment block `entry` into `out`. Fragment
/// blocks pack several file tails together; their decoded size is at
/// most one FS block but not recorded on disk, so `full_block_size` is
/// the cap (for LZO an exact-length request, which works for
/// mksquashfs-produced images).
fn load_fragment(
    dev: &mut dyn BlockDevice,
    compression: Compression,
    entry: &FragmentEntry,
    full_block_size: u32,
    scratch: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Result<()> {
    let on_disk = entry.on_disk_size() as usize;
    // A stored fragment block keeps its full on-disk length, as before.
    let cap = if entry.is_uncompressed() {
        on_disk
    } else {
        full_block_size as usize
    };
    load_block(
        dev,
        compression,
        entry.start,
        on_disk,
        entry.is_uncompressed(),
        cap,
        scratch,
        out,
    )
}

/// Shrink the decoded fragment block in `buf` to this file's tail:
/// `len` bytes starting at `off`, moved to the front. Errors (and empties
/// `buf`) when the tail runs past the block.
fn keep_tail(buf: &mut Vec<u8>, off: u32, len: u64) -> Result<()> {
    let off = off as usize;
    let end = usize::try_from(len)
        .ok()
        .and_then(|len| off.checked_add(len))
        .filter(|&end| end <= buf.len());
    let Some(end) = end else {
        let block_len = buf.len();
        buf.clear();
        return Err(crate::Error::InvalidImage(format!(
            "squashfs: fragment tail [{off}..{}] exceeds fragment block size {block_len}",
            (off as u64).saturating_add(len)
        )));
    };
    buf.copy_within(off..end, 0);
    buf.truncate(end - off);
    Ok(())
}

fn compression_label(c: Compression) -> &'static str {
    match c {
        Compression::Gzip => "gzip",
        Compression::Lzma => "lzma",
        Compression::Lzo => "lzo",
        Compression::Xz => "xz",
        Compression::Lz4 => "lz4",
        Compression::Zstd => "zstd",
        Compression::Unknown(_) => "unknown",
    }
}

/// How a [`SquashfsFileReadHandle`] reaches its block device: either an
/// owned device (any `D: BlockDevice`, including `Box<dyn BlockDevice>`)
/// or a borrowed `&mut dyn BlockDevice`.
///
/// A concrete `&mut MyDevice` can be passed as `&mut dev as &mut dyn
/// BlockDevice`.
pub trait AsBlockDevice {
    /// The device to read through.
    fn as_block_device(&mut self) -> &mut dyn BlockDevice;
}

impl<D: BlockDevice> AsBlockDevice for D {
    fn as_block_device(&mut self) -> &mut dyn BlockDevice {
        self
    }
}

impl<'b> AsBlockDevice for &mut (dyn BlockDevice + 'b) {
    fn as_block_device(&mut self) -> &mut dyn BlockDevice {
        &mut **self
    }
}

/// Random-access (`Read + Seek + len`) handle for a SquashFS file.
///
/// Walks the same block list as [`FileReader`] but caches the
/// most-recently-decompressed block so backward seeks within a
/// block (or sequential reads after a small seek) don't pay the
/// decompression cost twice. Seeks across blocks invalidate the
/// cache; the next read fetches + decompresses the new block.
///
/// Memory footprint: at most one decompressed block (typically
/// 128 KiB) plus block-size table + on-disk offset prefix sum.
///
/// The handle is generic over how it holds its device (see
/// [`AsBlockDevice`]): the path-based
/// [`Squashfs::open_file_read_handle`](super::Squashfs::open_file_read_handle)
/// borrows one (`D = &mut dyn BlockDevice`), while
/// [`Squashfs::open_file_read_handle_by_ref`](super::Squashfs::open_file_read_handle_by_ref)
/// accepts any holder, including an owned device, so the handle can be
/// stored and reused across requests with its cached block and fragment
/// tail intact. It does not borrow the [`Squashfs`](super::Squashfs) it
/// came from.
pub struct SquashfsFileReadHandle<D> {
    dev: D,
    compression: Compression,
    /// The image's fragment table, shared with every other handle (and the
    /// [`Squashfs`](super::Squashfs)) so the fragment-tail lookup reuses
    /// already decoded fragment-table blocks.
    fragments: Arc<FragmentTable>,
    /// Disk offset of the first data block. Prefix-summed against
    /// `block_disk_offsets` so block N starts at
    /// `blocks_start + block_disk_offsets[N]`.
    blocks_start: u64,
    /// `block_sizes[N]` — the on-disk size word (high bit = uncompressed).
    block_sizes: Vec<u32>,
    /// Cumulative on-disk byte offsets, len = block_sizes.len() + 1.
    block_disk_offsets: Vec<u64>,
    full_block_size: u32,
    /// Total logical file length.
    len: u64,
    /// Current logical position in the file.
    pos: u64,
    /// Cached decompressed block. `cached_block_idx == usize::MAX`
    /// means "no block cached yet."
    cached_block_idx: usize,
    cached_buf: Vec<u8>,
    /// Fragment metadata. `fragment_index == 0xFFFF_FFFF` means
    /// "no fragment tail."
    fragment_index: u32,
    fragment_offset: u32,
    /// Cached decompressed fragment-tail bytes (just this file's slice).
    /// Allocated lazily; empty before first use.
    cached_fragment_tail: Vec<u8>,
    cached_fragment_loaded: bool,
    /// Compressed payload of the block being decoded, reused across
    /// blocks (as `cached_buf` is for the decoded bytes).
    scratch: Vec<u8>,
}

impl<D> SquashfsFileReadHandle<D> {
    /// Give back the device the handle reads through.
    pub fn into_device(self) -> D {
        self.dev
    }
}

impl<D: AsBlockDevice> SquashfsFileReadHandle<D> {
    pub(crate) fn new(
        dev: D,
        inode: &FileInode,
        compression: Compression,
        fragments: Arc<FragmentTable>,
        full_block_size: u32,
    ) -> Self {
        // Prefix-sum the on-disk block sizes so any block's disk
        // offset is a single index away.
        let mut block_disk_offsets = Vec::with_capacity(inode.block_sizes.len() + 1);
        block_disk_offsets.push(0u64);
        let mut acc = 0u64;
        for &sz in &inode.block_sizes {
            let on_disk = sz & 0x00FF_FFFF;
            acc = acc.saturating_add(u64::from(on_disk));
            block_disk_offsets.push(acc);
        }
        Self {
            dev,
            compression,
            fragments,
            blocks_start: inode.blocks_start,
            block_sizes: inode.block_sizes.clone(),
            block_disk_offsets,
            full_block_size,
            len: inode.file_size,
            pos: 0,
            cached_block_idx: usize::MAX,
            cached_buf: Vec::new(),
            fragment_index: inode.fragment_index,
            fragment_offset: inode.fragment_offset,
            cached_fragment_tail: Vec::new(),
            cached_fragment_loaded: false,
            scratch: Vec::new(),
        }
    }

    fn has_fragment(&self) -> bool {
        self.fragment_index != 0xFFFF_FFFF
    }

    /// Logical position where the fragment tail begins.
    fn fragment_start_pos(&self) -> u64 {
        u64::from(self.full_block_size) * self.block_sizes.len() as u64
    }

    /// Ensure block N is decoded into `cached_buf`. Idempotent when
    /// the cache already holds the requested block.
    fn ensure_block_cached(&mut self, idx: usize) -> Result<()> {
        if self.cached_block_idx == idx {
            return Ok(());
        }
        let size_word = self.block_sizes[idx];
        let uncompressed = size_word & 0x0100_0000 != 0;
        let on_disk = size_word & 0x00FF_FFFF;
        let disk_offset = self.blocks_start + self.block_disk_offsets[idx];
        let logical_start = u64::from(self.full_block_size) * idx as u64;
        let logical_end = (logical_start + u64::from(self.full_block_size)).min(self.len);
        let block_logical_len = (logical_end - logical_start) as usize;
        // `cached_buf` is overwritten in place (keeping its allocation), so
        // it holds no valid block until the load below succeeds.
        self.cached_block_idx = usize::MAX;
        if on_disk == 0 {
            self.cached_buf.clear();
            self.cached_buf.resize(block_logical_len, 0);
        } else {
            load_block(
                self.dev.as_block_device(),
                self.compression,
                disk_offset,
                on_disk as usize,
                uncompressed,
                block_logical_len,
                &mut self.scratch,
                &mut self.cached_buf,
            )?;
        }
        self.cached_block_idx = idx;
        Ok(())
    }

    /// Ensure the fragment tail's slice is cached.
    fn ensure_fragment_cached(&mut self) -> Result<()> {
        if self.cached_fragment_loaded {
            return Ok(());
        }
        let frag_start_pos = self.fragment_start_pos();
        let tail_len = self.len - frag_start_pos;
        let dev = self.dev.as_block_device();
        let entry: FragmentEntry = self.fragments.lookup(dev, self.fragment_index)?;
        load_fragment(
            dev,
            self.compression,
            &entry,
            self.full_block_size,
            &mut self.scratch,
            &mut self.cached_fragment_tail,
        )?;
        keep_tail(
            &mut self.cached_fragment_tail,
            self.fragment_offset,
            tail_len,
        )?;
        self.cached_fragment_loaded = true;
        Ok(())
    }
}

impl<D: AsBlockDevice> Read for SquashfsFileReadHandle<D> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.pos >= self.len {
            return Ok(0);
        }
        let frag_start = self.fragment_start_pos();
        if self.pos < frag_start || !self.has_fragment() {
            // Reading from a data block. Compute block index + offset
            // within the (decompressed) block, refill cache if needed.
            let block_idx = (self.pos / u64::from(self.full_block_size)) as usize;
            if block_idx >= self.block_sizes.len() {
                return Ok(0);
            }
            self.ensure_block_cached(block_idx)
                .map_err(io::Error::other)?;
            let block_logical_start = u64::from(self.full_block_size) * block_idx as u64;
            let off_in_block = (self.pos - block_logical_start) as usize;
            // A malformed image can decode a block shorter than its logical
            // length; treat any offset at/after the decoded end as EOF rather
            // than underflowing the subtraction below.
            if off_in_block >= self.cached_buf.len() {
                return Ok(0);
            }
            let avail = self.cached_buf.len() - off_in_block;
            let n = avail.min(out.len());
            out[..n].copy_from_slice(&self.cached_buf[off_in_block..off_in_block + n]);
            self.pos += n as u64;
            Ok(n)
        } else {
            self.ensure_fragment_cached().map_err(io::Error::other)?;
            let off_in_tail = (self.pos - frag_start) as usize;
            let avail = self.cached_fragment_tail.len() - off_in_tail;
            let n = avail.min(out.len());
            out[..n].copy_from_slice(&self.cached_fragment_tail[off_in_tail..off_in_tail + n]);
            self.pos += n as u64;
            Ok(n)
        }
    }
}

impl<D: AsBlockDevice> Seek for SquashfsFileReadHandle<D> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target_i128 = match pos {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
            SeekFrom::End(d) => self.len as i128 + d as i128,
        };
        if target_i128 < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "squashfs: seek to negative offset",
            ));
        }
        // Clamp past-EOF to `len` so a subsequent read returns 0.
        let target = (target_i128 as u128).min(self.len as u128) as u64;
        self.pos = target;
        Ok(self.pos)
    }
}

impl<D: AsBlockDevice> FileReadHandle for SquashfsFileReadHandle<D> {
    fn len(&self) -> u64 {
        self.len
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Seek, SeekFrom};

    use super::*;
    use crate::block::MemoryBackend;
    use crate::fs::FileSource;
    use crate::fs::squashfs::{EntryMeta, FormatOpts, Squashfs};

    const BLOCK: u32 = 4096;

    /// Six full blocks (compressible, zero, incompressible, compressible
    /// again) plus a fragment tail.
    fn body() -> Vec<u8> {
        let b = BLOCK as usize;
        let mut x = 0x9E37_79B9u32;
        let mut out: Vec<u8> = (0..3 * b).map(|i| (i / 5 % 251) as u8).collect();
        out.extend(std::iter::repeat_n(0u8, b));
        out.extend((0..b).map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        }));
        out.extend((0..b + 1234).map(|i| (i % 13) as u8));
        out
    }

    fn image(body: &[u8]) -> MemoryBackend {
        let mut dev = MemoryBackend::new(1024 * 1024);
        let mut s = Squashfs::format(
            &mut dev,
            &FormatOpts {
                block_size: BLOCK,
                ..FormatOpts::default()
            },
        )
        .unwrap();
        s.create_file(
            &mut dev,
            "/f",
            FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(body.to_vec())),
                len: body.len() as u64,
            },
            EntryMeta::default(),
            Vec::new(),
        )
        .unwrap();
        s.flush(&mut dev).unwrap();
        dev
    }

    /// Reading a multi-block file (stored, compressed and fragment parts)
    /// returns the original bytes through both readers, and the random
    /// access handle decodes every data block into the same buffer.
    #[test]
    fn multi_block_reads_reuse_the_block_buffer() {
        let body = body();
        let mut dev = image(&body);
        let s = Squashfs::open(&mut dev).unwrap();

        let mut streamed = Vec::new();
        s.open_file_reader(&mut dev, "/f")
            .unwrap()
            .read_to_end(&mut streamed)
            .unwrap();
        assert!(streamed == body, "streaming reader differs");

        let mut h = s.open_file_read_handle(&mut dev, "/f").unwrap();
        let mut got = Vec::new();
        let mut chunk = [0u8; 1000];
        let mut block_ptr = None;
        loop {
            let n = h.read(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&chunk[..n]);
            if h.cached_block_idx != usize::MAX {
                match block_ptr {
                    None => block_ptr = Some(h.cached_buf.as_ptr()),
                    Some(p) => assert_eq!(
                        h.cached_buf.as_ptr(),
                        p,
                        "block buffer reallocated at block {}",
                        h.cached_block_idx
                    ),
                }
            }
        }
        assert!(got == body, "read handle differs");

        // Seek back across blocks and into the tail.
        for &(pos, len) in &[(5000u64, 6000usize), (100, 50), (6 * 4096 + 10, 1224)] {
            h.seek(SeekFrom::Start(pos)).unwrap();
            let mut buf = vec![0u8; len];
            h.read_exact(&mut buf).unwrap();
            let p = pos as usize;
            assert!(buf[..] == body[p..p + len], "at {pos}");
        }
    }

    /// The decoded size of a block is capped: a payload that decodes past
    /// the cap is an error (and leaves no stale bytes behind), one that
    /// fits decodes exactly, and a stored block is trimmed to the cap.
    #[test]
    fn load_block_enforces_the_output_cap() {
        if !crate::compression::Algo::Zlib.enabled() {
            return;
        }
        let plain: Vec<u8> = (0..5000u32).map(|i| (i % 7) as u8).collect();
        let z = crate::compression::compress(crate::compression::Algo::Zlib, &plain).unwrap();
        let mut dev = MemoryBackend::new(64 * 1024);
        dev.write_at(0, &z).unwrap();
        dev.write_at(16 * 1024, &plain).unwrap();
        let (mut scratch, mut out) = (Vec::new(), vec![0xAA; 10]);
        let gz = Compression::Gzip;

        let r = load_block(
            &mut dev,
            gz,
            0,
            z.len(),
            false,
            4999,
            &mut scratch,
            &mut out,
        );
        assert!(r.is_err(), "oversized payload accepted");
        assert!(out.is_empty());

        for cap in [5000, 8192] {
            load_block(&mut dev, gz, 0, z.len(), false, cap, &mut scratch, &mut out).unwrap();
            assert!(out == plain, "cap {cap}");
        }

        load_block(
            &mut dev,
            gz,
            16 * 1024,
            5000,
            true,
            4096,
            &mut scratch,
            &mut out,
        )
        .unwrap();
        assert!(out[..] == plain[..4096]);
    }

    /// A fragment tail past the end of its block is rejected, including
    /// offsets and lengths that would overflow.
    #[test]
    fn keep_tail_bounds() {
        let mut b: Vec<u8> = (0..10).collect();
        keep_tail(&mut b, 3, 4).unwrap();
        assert_eq!(b, [3, 4, 5, 6]);
        let mut b: Vec<u8> = (0..10).collect();
        assert!(keep_tail(&mut b, 8, 3).is_err());
        assert!(b.is_empty());
        let mut b: Vec<u8> = (0..10).collect();
        assert!(keep_tail(&mut b, u32::MAX, u64::MAX).is_err());
    }
}
