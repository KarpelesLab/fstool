//! I/O-count regression tests for the ext driver's hot paths. Each test
//! wraps a [`MemoryBackend`] in [`CountingDev`] and asserts an upper bound
//! on device calls next to an unchanged result, so a change that brings
//! back per-block device traffic fails here.

use super::*;
use crate::block::MemoryBackend;
use std::io::{Read as _, Seek as _, SeekFrom};

/// Forwards to a [`MemoryBackend`], counting positional reads and writes.
pub(super) struct CountingDev {
    pub inner: MemoryBackend,
    pub reads: usize,
    pub read_bytes: u64,
    pub writes: usize,
    pub write_bytes: u64,
    /// `(offset, len)` of every positional read since the last reset.
    pub read_log: Vec<(u64, usize)>,
    /// `(offset, len)` of every positional write since the last reset.
    pub write_log: Vec<(u64, usize)>,
    /// Running totals of positional reads / writes that a test can watch
    /// while a file handle holds the device borrowed. Never reset.
    pub live_reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    pub live_writes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl CountingDev {
    pub fn new(inner: MemoryBackend) -> Self {
        Self {
            inner,
            reads: 0,
            read_bytes: 0,
            writes: 0,
            write_bytes: 0,
            read_log: Vec::new(),
            write_log: Vec::new(),
            live_reads: Default::default(),
            live_writes: Default::default(),
        }
    }

    pub fn reset(&mut self) {
        self.reads = 0;
        self.read_bytes = 0;
        self.writes = 0;
        self.write_bytes = 0;
        self.read_log.clear();
        self.write_log.clear();
    }
}

impl std::io::Read for CountingDev {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads += 1;
        self.read_bytes += buf.len() as u64;
        self.inner.read(buf)
    }
}

impl std::io::Write for CountingDev {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.writes += 1;
        self.write_bytes += buf.len() as u64;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl std::io::Seek for CountingDev {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

impl BlockDevice for CountingDev {
    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }

    fn total_size(&self) -> u64 {
        self.inner.total_size()
    }

    fn sync(&mut self) -> Result<()> {
        self.inner.sync()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.reads += 1;
        self.read_bytes += buf.len() as u64;
        self.read_log.push((offset, buf.len()));
        self.live_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        self.writes += 1;
        self.write_bytes += buf.len() as u64;
        self.write_log.push((offset, buf.len()));
        self.live_writes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.write_at(offset, buf)
    }
}

/// Deterministic, non-zero, non-repeating-per-block payload.
pub(super) fn pattern(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x as u8) | 1
        })
        .collect()
}

fn format(kind: FsKind, block_size: u32, blocks: u32, inodes: u32) -> (Ext, CountingDev) {
    let mut dev = CountingDev::new(MemoryBackend::new(blocks as u64 * block_size as u64));
    let opts = FormatOpts {
        kind,
        block_size,
        blocks_count: blocks,
        inodes_count: inodes,
        sparse_super: true,
        ..FormatOpts::default()
    };
    let ext = Ext::format_with(&mut dev, &opts).expect("format");
    (ext, dev)
}

fn add_file(ext: &mut Ext, dev: &mut CountingDev, name: &str, body: &[u8]) -> u32 {
    ext.add_file_to_streaming(
        dev,
        constants::INO_ROOT_DIR,
        name.as_bytes(),
        &mut std::io::Cursor::new(body.to_vec()),
        body.len() as u64,
        FileMeta::default(),
    )
    .expect("add file")
}

/// Read the whole file through `read_exact` into a buffer of its size.
fn read_whole(ext: &Ext, dev: &mut CountingDev, ino: u32, len: usize) -> Vec<u8> {
    let mut r = ext.open_file_reader(dev, ino).expect("open reader");
    let mut out = vec![0u8; len];
    r.read_exact(&mut out).expect("read");
    let mut extra = [0u8; 1];
    assert_eq!(r.read(&mut extra).unwrap(), 0, "read past EOF");
    out
}

/// Every block of the file maps the same through `file_block_run` as
/// through the per-block `file_block`.
fn assert_runs_match_file_block(ext: &Ext, dev: &mut CountingDev, ino: u32) {
    let inode = ext.read_inode(dev, ino).unwrap();
    let n_blocks = inode.file_size().div_ceil(ext.layout.block_size as u64) as u32;
    let mut n = 0;
    while n < n_blocks {
        let run = ext.file_block_run(dev, &inode, n).unwrap();
        assert!(run.len >= 1);
        for k in 0..run.len.min(n_blocks - n) {
            assert_eq!(
                ext.file_block(dev, &inode, n + k).unwrap(),
                run.phys_at(k),
                "logical block {} (run from {n})",
                n + k
            );
        }
        n = n.saturating_add(run.len);
    }
}

/// A contiguous ext2 file spanning direct, single- and double-indirect
/// blocks used to cost one device read per data block plus one or two
/// indirect-block reads per block past the 12th. Now: a handful of
/// reads, one per contiguous run per pointer block.
#[test]
fn ext2_sequential_read_is_bulk() {
    let (mut ext, mut dev) = format(FsKind::Ext2, 1024, 8192, 256);
    // 12 direct + 256 single-indirect + 100 double-indirect blocks.
    let body = pattern(368 * 1024 - 100, 1);
    let ino = add_file(&mut ext, &mut dev, "big", &body);
    ext.flush(&mut dev).unwrap();
    let ext = Ext::open(&mut dev).unwrap();
    assert_runs_match_file_block(&ext, &mut dev, ino);

    dev.reset();
    let got = read_whole(&ext, &mut dev, ino, body.len());
    assert_eq!(got, body);
    // inode + (direct run) + (ind block + run) + (dind + sub + run),
    // with slack for runs split at pointer-block boundaries.
    assert!(dev.reads <= 12, "{} device reads for 368 blocks", dev.reads);
}

/// One-extent ext4 file: a single bulk read after the inode.
#[test]
fn ext4_sequential_read_is_bulk() {
    let (mut ext, mut dev) = format(FsKind::Ext4, 4096, 4096, 256);
    let body = pattern(2 * 1024 * 1024 + 123, 2);
    let ino = add_file(&mut ext, &mut dev, "big", &body);
    ext.flush(&mut dev).unwrap();
    let ext = Ext::open(&mut dev).unwrap();

    dev.reset();
    let got = read_whole(&ext, &mut dev, ino, body.len());
    assert_eq!(got, body);
    assert!(dev.reads <= 3, "{} device reads for 513 blocks", dev.reads);
}

/// A sparse ext4 file with alternating data / hole stretches has more
/// extents than fit inline (a depth-1 tree). Every block maps as before,
/// holes read as zeroes, and the leaf block is no longer re-read for
/// every data block.
#[test]
fn ext4_fragmented_sparse_read_matches_and_is_bulk() {
    let (mut ext, mut dev) = format(FsKind::Ext4, 4096, 4096, 256);
    ext.set_sparse(true);
    let bs = 4096usize;
    let mut body = Vec::new();
    for i in 0..24u32 {
        // 3 data blocks, then 2 zero blocks (holes in sparse mode).
        body.extend_from_slice(&pattern(3 * bs, 100 + i));
        body.extend(std::iter::repeat_n(0u8, 2 * bs));
    }
    body.truncate(body.len() - 777);
    let ino = add_file(&mut ext, &mut dev, "sparse", &body);
    ext.flush(&mut dev).unwrap();
    let ext = Ext::open(&mut dev).unwrap();
    let inode = ext.read_inode(&mut dev, ino).unwrap();
    let hdr = extent::decode_header(&extent::iblock_to_bytes(&inode.block)[..12]).unwrap();
    assert!(hdr.depth >= 1, "expected an on-disk extent tree");
    assert_runs_match_file_block(&ext, &mut dev, ino);

    dev.reset();
    let got = read_whole(&ext, &mut dev, ino, body.len());
    assert_eq!(got, body);
    // Per data run: one leaf walk + one data read; holes cost a walk.
    // Per-block resolution was 2 reads per data block (24 * 3 * 2 = 144).
    assert!(dev.reads <= 2 * 48 + 2, "{} device reads", dev.reads);
}

/// Small, unaligned reads and seeks still return the right bytes.
#[test]
fn small_unaligned_reads_round_trip() {
    let (mut ext, mut dev) = format(FsKind::Ext2, 1024, 8192, 256);
    let body = pattern(40 * 1024 + 17, 3);
    let ino = add_file(&mut ext, &mut dev, "f", &body);
    ext.flush(&mut dev).unwrap();
    let mut r = ext.open_file_reader(&mut dev, ino).unwrap();
    let mut got = Vec::new();
    let mut chunk = [0u8; 700];
    loop {
        let n = r.read(&mut chunk).unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&chunk[..n]);
    }
    assert_eq!(got, body);
    r.seek(SeekFrom::Start(5000)).unwrap();
    let mut buf = vec![0u8; 3000];
    r.read_exact(&mut buf).unwrap();
    assert_eq!(buf, body[5000..8000]);
    r.seek(SeekFrom::Start(2048)).unwrap();
    let mut buf = vec![0u8; 4096];
    r.read_exact(&mut buf).unwrap();
    assert_eq!(buf, body[2048..2048 + 4096]);
}

fn add_file_in(ext: &mut Ext, dev: &mut CountingDev, dir: u32, name: &str, body: &[u8]) -> u32 {
    ext.add_file_to_streaming(
        dev,
        dir,
        name.as_bytes(),
        &mut std::io::Cursor::new(body.to_vec()),
        body.len() as u64,
        FileMeta::default(),
    )
    .expect("add file")
}

/// Listing a directory read every child's inode with its own 128-byte
/// device read. Children with neighbouring inode numbers share an
/// inode-table block, now read once.
#[test]
fn list_reads_each_inode_table_block_once() {
    let (mut ext, mut dev) = format(FsKind::Ext4, 4096, 4096, 1024);
    let mut expected = Vec::new();
    for i in 0..400u32 {
        let name = format!("file_{i:04}");
        let body = vec![b'x'; (i % 7) as usize + 1];
        let ino = add_file(&mut ext, &mut dev, &name, &body);
        expected.push((name, ino, body.len() as u64));
    }
    ext.flush(&mut dev).unwrap();
    // Fresh handle: nothing staged, every inode comes from the device.
    let ext = Ext::open(&mut dev).unwrap();
    dev.reset();
    let listed = ext.list_inode(&mut dev, constants::INO_ROOT_DIR).unwrap();
    for (name, ino, size) in &expected {
        let e = listed
            .iter()
            .find(|e| &e.name == name)
            .unwrap_or_else(|| panic!("{name} not listed"));
        assert_eq!(e.inode, *ino);
        assert_eq!(e.size, *size);
        assert!(matches!(e.kind, crate::fs::EntryKind::Regular));
    }
    assert_eq!(listed.len(), 400 + 3, "., .., lost+found and the files");
    // 400 inodes at 128 bytes = 13 table blocks, plus the directory's
    // own inode and blocks. Per-entry reads would be > 400.
    assert!(
        dev.reads <= 40,
        "{} device reads to list 400 entries",
        dev.reads
    );
}

/// A name in an HTree-indexed directory is found by reading the dx_root
/// and the one leaf its hash routes to, not by scanning every block.
/// Names that aren't there still fall back to the linear scan.
#[test]
fn indexed_lookup_reads_one_leaf() {
    let (mut ext, mut dev) = format(FsKind::Ext4, 4096, 8192, 2048);
    let names: Vec<String> = (0..1200).map(|i| format!("entry-number-{i:05}")).collect();
    let refs: Vec<&[u8]> = names.iter().map(|n| n.as_bytes()).collect();
    let dir = ext
        .add_dir_indexed(
            &mut dev,
            constants::INO_ROOT_DIR,
            b"idx",
            FileMeta::with_mode(0o755),
            &refs,
        )
        .unwrap();
    let mut inos = Vec::new();
    for n in &names {
        inos.push(add_file_in(&mut ext, &mut dev, dir, n, b"z"));
    }
    ext.flush(&mut dev).unwrap();
    let ext = Ext::open(&mut dev).unwrap();
    let dir_inode = ext.read_inode(&mut dev, dir).unwrap();
    assert_ne!(dir_inode.flags & constants::EXT4_INDEX_FL, 0);
    let dir_blocks = dir_inode.file_size() / 4096;
    assert!(dir_blocks >= 8, "want a multi-leaf index, got {dir_blocks}");

    for i in (0..names.len()).step_by(97) {
        dev.reset();
        let got = ext
            .lookup_dir_entry(&mut dev, dir, names[i].as_bytes())
            .unwrap();
        assert_eq!(got, Some(inos[i]), "{}", names[i]);
        // Directory inode + dx_root + one leaf.
        assert!(
            dev.read_bytes <= 3 * 4096,
            "{} bytes read to look up {}",
            dev.read_bytes,
            names[i]
        );
    }
    assert_eq!(
        ext.lookup_dir_entry(&mut dev, dir, b"not-there").unwrap(),
        None
    );
    assert_eq!(
        ext.path_to_inode(&mut dev, &format!("/idx/{}", names[5]))
            .unwrap(),
        inos[5]
    );
}

/// Linear lookup in an unindexed multi-block directory still finds every
/// name (including ones in later blocks) and reports misses.
#[test]
fn linear_lookup_finds_names_in_every_block() {
    let (mut ext, mut dev) = format(FsKind::Ext2, 1024, 8192, 1024);
    let mut inos = Vec::new();
    for i in 0..300u32 {
        inos.push(add_file(&mut ext, &mut dev, &format!("n{i}"), b"q"));
    }
    ext.flush(&mut dev).unwrap();
    let ext = Ext::open(&mut dev).unwrap();
    for (i, ino) in inos.iter().enumerate() {
        let got = ext
            .lookup_dir_entry(
                &mut dev,
                constants::INO_ROOT_DIR,
                format!("n{i}").as_bytes(),
            )
            .unwrap();
        assert_eq!(got, Some(*ino));
    }
    assert_eq!(
        ext.lookup_dir_entry(&mut dev, constants::INO_ROOT_DIR, b"nope")
            .unwrap(),
        None
    );
}

/// Growing a directory used to re-try every earlier block first, and
/// after a flush (which unstages them) re-read each one from the device:
/// O(blocks) reads per new block. Blocks known full are now skipped, so
/// only the current tail block is ever read back.
#[test]
fn growing_a_directory_does_not_rescan_full_blocks() {
    let (mut ext, mut dev) = format(FsKind::Ext2, 1024, 16384, 4096);
    let mut next = 0u32;
    let mut add_batch = |ext: &mut Ext, dev: &mut CountingDev, count: u32| {
        for _ in 0..count {
            add_file(ext, dev, &format!("f{next:05}"), b"d");
            next += 1;
            if next.is_multiple_of(25) {
                ext.flush(dev).unwrap();
            }
        }
    };
    // ~64 entries per 1 KiB block: about 24 blocks.
    add_batch(&mut ext, &mut dev, 1500);
    dev.reset();
    // Eight more blocks' worth, with 20 flushes in between.
    add_batch(&mut ext, &mut dev, 500);
    ext.flush(&mut dev).unwrap();

    let root = ext.read_inode(&mut dev, constants::INO_ROOT_DIR).unwrap();
    let n_blocks = root.file_size().div_ceil(1024) as u32;
    assert!(n_blocks >= 30, "root has {n_blocks} blocks");
    let dir_blocks: std::collections::HashSet<u64> = (0..n_blocks)
        .map(|n| ext.file_block(&mut dev, &root, n).unwrap() as u64)
        .collect();
    let dir_reads = dev
        .read_log
        .iter()
        .filter(|(off, _)| dir_blocks.contains(&(off / 1024)))
        .count();
    // One tail re-stage per flush plus one per new block; re-trying
    // every full block would be > 8 * 24.
    assert!(dir_reads <= 60, "{dir_reads} directory-block reads");

    let listed = ext.list_inode(&mut dev, constants::INO_ROOT_DIR).unwrap();
    for i in 0..2000u32 {
        let name = format!("f{i:05}");
        assert!(listed.iter().any(|e| e.name == name), "{name} missing");
    }
}

/// A journaled flush wrote every metadata block twice (journal copy,
/// then home location) with one device write per block. Consecutive
/// blocks — the journal ring, bitmaps, inode-table runs — now go out as
/// one write each.
#[test]
fn journaled_flush_coalesces_writes() {
    let (mut ext, mut dev) = format(FsKind::Ext4, 4096, 8192, 1024);
    let mut inos = Vec::new();
    for i in 0..300u32 {
        inos.push(add_file(&mut ext, &mut dev, &format!("g{i:03}"), b"k"));
    }
    dev.reset();
    ext.flush(&mut dev).unwrap();
    let blocks_written = dev.write_bytes / 4096;
    // ~10 inode-table blocks (128-byte inodes) + bitmaps + GDT + root
    // dir blocks, each written to the journal and then home.
    assert!(blocks_written >= 24, "only {blocks_written} blocks written");
    assert!(
        dev.writes <= 24,
        "{} device writes for {blocks_written} blocks",
        dev.writes
    );

    // Still a clean, readable image.
    let re = Ext::open(&mut dev).unwrap();
    for (i, ino) in inos.iter().enumerate() {
        assert_eq!(
            re.lookup_dir_entry(
                &mut dev,
                constants::INO_ROOT_DIR,
                format!("g{i:03}").as_bytes()
            )
            .unwrap(),
            Some(*ino)
        );
    }
    assert_eq!(read_whole(&re, &mut dev, inos[299], 1), b"k");
}

/// Same for the unjournaled (ext2) path, and for inode-table RMW reads.
#[test]
fn ext2_flush_coalesces_reads_and_writes() {
    let (mut ext, mut dev) = format(FsKind::Ext2, 1024, 8192, 2048);
    for i in 0..400u32 {
        add_file(&mut ext, &mut dev, &format!("h{i:03}"), b"k");
    }
    dev.reset();
    ext.flush(&mut dev).unwrap();
    // 400 inodes at 128 bytes on 1 KiB blocks = 50 table blocks.
    assert!(dev.write_bytes / 1024 >= 50);
    assert!(dev.writes <= 20, "{} device writes", dev.writes);
    assert!(dev.reads <= 10, "{} device reads", dev.reads);
    let re = Ext::open(&mut dev).unwrap();
    let listed = re.list_inode(&mut dev, constants::INO_ROOT_DIR).unwrap();
    assert_eq!(listed.len(), 400 + 3);
}

/// Regular-file data streamed into the image went out one device write
/// per block; it now goes out a buffered chunk at a time.
#[test]
fn streaming_file_data_is_written_in_chunks() {
    let (mut ext, mut dev) = format(FsKind::Ext4, 4096, 4096, 256);
    let body = pattern(1024 * 1024 + 5, 9);
    dev.reset();
    let ino = add_file(&mut ext, &mut dev, "blob", &body);
    // 257 blocks, 64 per chunk: 5 writes.
    assert!(
        dev.writes <= 8,
        "{} device writes for 257 blocks",
        dev.writes
    );
    ext.flush(&mut dev).unwrap();
    let re = Ext::open(&mut dev).unwrap();
    assert_eq!(read_whole(&re, &mut dev, ino, body.len()), body);
}

/// Writing through an `open_file_rw` handle zero-filled every freshly
/// allocated block and then wrote it again, one device call each, and
/// read back through a per-block bounce buffer after cloning the whole
/// extent list. Whole-block writes now skip the zero-fill and merge
/// consecutive blocks; reads go straight into the caller's buffer.
#[test]
fn rw_handle_bulk_write_and_read() {
    use crate::fs::{Filesystem as _, OpenFlags};
    use std::io::Write as _;
    use std::sync::atomic::Ordering::Relaxed;

    let (mut ext, mut dev) = format(FsKind::Ext4, 4096, 4096, 256);
    let body = pattern(128 * 4096, 11);
    let writes = dev.live_writes.clone();
    let reads = dev.live_reads.clone();
    {
        let mut h = ext
            .open_file_rw(
                &mut dev,
                std::path::Path::new("/w.bin"),
                OpenFlags {
                    create: true,
                    ..OpenFlags::default()
                },
                Some(FileMeta::with_mode(0o644)),
            )
            .unwrap();
        let w0 = writes.load(Relaxed);
        h.write_all(&body).unwrap();
        let w = writes.load(Relaxed) - w0;
        // 128 freshly allocated, consecutive blocks; was 256 calls.
        assert!(w <= 4, "{w} device writes for 128 blocks");

        h.seek(SeekFrom::Start(0)).unwrap();
        let r0 = reads.load(Relaxed);
        let mut got = vec![0u8; body.len()];
        h.read_exact(&mut got).unwrap();
        let r = reads.load(Relaxed) - r0;
        assert_eq!(got, body);
        assert!(r <= 4, "{r} device reads for 128 blocks");

        // Unaligned overwrite in the middle still lands exactly.
        h.seek(SeekFrom::Start(4096 * 10 + 100)).unwrap();
        h.write_all(&[0xAB; 9000]).unwrap();
        h.sync().unwrap();
    }
    ext.flush(&mut dev).unwrap();
    let mut expect = body.clone();
    expect[4096 * 10 + 100..4096 * 10 + 100 + 9000].fill(0xAB);
    let re = Ext::open(&mut dev).unwrap();
    let ino = re.path_to_inode(&mut dev, "/w.bin").unwrap();
    assert_eq!(read_whole(&re, &mut dev, ino, expect.len()), expect);
}

/// Every flush rewrote (and, with a journal, journaled) both bitmaps of
/// every group and every GDT copy, however small the change. Only the
/// groups that changed are written now, and what lands on disk still
/// matches the in-memory state exactly.
#[test]
fn flush_writes_only_dirty_groups() {
    // 1 KiB blocks: 8192 blocks per group, so 8 groups.
    let (mut ext, mut dev) = format(FsKind::Ext2, 1024, 65536, 2048);
    assert_eq!(ext.layout.groups.len(), 8);
    for round in 0..3u32 {
        add_file(
            &mut ext,
            &mut dev,
            &format!("r{round}"),
            &pattern(3000, round),
        );
        dev.reset();
        ext.flush(&mut dev).unwrap();
        let ino = ext.inode_location(12 + round).0 as usize;
        for (gi, g) in ext.layout.groups.iter().enumerate() {
            if gi == 0 || gi == ino {
                continue;
            }
            for blk in [g.block_bitmap, g.inode_bitmap] {
                let (lo, hi) = (blk as u64 * 1024, blk as u64 * 1024 + 1024);
                assert!(
                    !dev.write_log
                        .iter()
                        .any(|&(off, len)| off < hi && off + len as u64 > lo),
                    "round {round}: clean group {gi}'s bitmap block {blk} rewritten"
                );
            }
        }
        // Group 0's bitmaps, GDT copies, inode table, dir block, SBs.
        assert!(
            dev.write_bytes <= 24 * 1024,
            "round {round}: {} bytes written",
            dev.write_bytes
        );
    }
    // A removal frees blocks and an inode: those groups get rewritten.
    ext.remove_path(&mut dev, "/r1").unwrap();
    ext.flush(&mut dev).unwrap();

    let re = Ext::open(&mut dev).unwrap();
    for (gi, (a, b)) in ext.groups.iter().zip(&re.groups).enumerate() {
        assert_eq!(a.block_bitmap, b.block_bitmap, "group {gi} block bitmap");
        assert_eq!(a.inode_bitmap, b.inode_bitmap, "group {gi} inode bitmap");
        assert_eq!(a.desc.encode(), b.desc.encode(), "group {gi} descriptor");
    }
    assert_eq!(re.sb.free_blocks_count, ext.sb.free_blocks_count);
    assert_eq!(re.sb.free_inodes_count, ext.sb.free_inodes_count);
}

#[test]
fn bit_helpers_match_bit_by_bit() {
    let bm = pattern(64, 5);
    for (start, end) in [
        (0u32, 512u32),
        (3, 5),
        (3, 20),
        (0, 10),
        (7, 9),
        (8, 16),
        (100, 100),
    ] {
        let slow = (start..end).filter(|&i| test_bit(&bm, i)).count() as u32;
        assert_eq!(popcount_bits(&bm, start, end), slow, "{start}..{end}");
    }
    for end in [0u32, 1, 7, 8, 9, 63, 64, 300, 512] {
        let slow = (0..end).rev().find(|&i| test_bit(&bm, i));
        assert_eq!(last_set_bit(&bm, end), slow, "end {end}");
    }
    let mut sparse = vec![0u8; 16];
    assert_eq!(last_set_bit(&sparse, 128), None);
    sparse[3] = 0b0001_0000;
    assert_eq!(last_set_bit(&sparse, 128), Some(28));
    assert_eq!(last_set_bit(&sparse, 28), None);
}

/// Inodes stay staged for the whole session, and every flush used to
/// read-modify-write the inode-table block of every one of them. Now a
/// flush writes back only the inodes changed since the previous one.
#[test]
fn flush_writes_only_changed_inodes() {
    let (mut ext, mut dev) = format(FsKind::Ext2, 1024, 8192, 1024);
    let mut inos = Vec::new();
    for i in 0..400u32 {
        inos.push(add_file(&mut ext, &mut dev, &format!("c{i:03}"), b"m"));
    }
    ext.flush(&mut dev).unwrap();
    for (round, &ino) in inos.iter().step_by(80).enumerate() {
        ext.chmod(&mut dev, ino, 0o600 + round as u16).unwrap();
        dev.reset();
        ext.flush(&mut dev).unwrap();
        // One inode-table block (read + write) and the superblock; the
        // 50 table blocks of all 400 staged inodes were rewritten before.
        assert!(dev.reads <= 2, "round {round}: {} reads", dev.reads);
        assert!(
            dev.write_bytes <= 4 * 1024,
            "round {round}: {} bytes written",
            dev.write_bytes
        );
    }
    let re = Ext::open(&mut dev).unwrap();
    for (round, &ino) in inos.iter().step_by(80).enumerate() {
        let inode = re.read_inode(&mut dev, ino).unwrap();
        assert_eq!(inode.mode & 0o7777, 0o600 + round as u16);
    }
    for &ino in &inos {
        let inode = re.read_inode(&mut dev, ino).unwrap();
        assert_eq!(inode.file_size(), 1);
    }
}

/// The allocator starts past groups it has already exhausted, yet still
/// hands back a block freed in an earlier group first, as the scan from
/// group 0 did.
#[test]
fn allocator_skips_exhausted_groups_but_reuses_freed_blocks() {
    let (mut ext, _dev) = format(FsKind::Ext2, 1024, 65536, 2048);
    let g1_start = ext.layout.groups[1].start_block;
    let g2_start = ext.layout.groups[2].start_block;
    let mut last = 0u32;
    let mut in_g0 = Vec::new();
    // Fill group 0 and 1 and step into group 2.
    loop {
        let b = ext.alloc_data_block().unwrap();
        assert!(b > last, "allocation went backwards: {b} after {last}");
        last = b;
        if b < g1_start {
            in_g0.push(b);
        }
        if b >= g2_start {
            break;
        }
    }
    assert!(ext.alloc_group_hint >= 2, "hint {}", ext.alloc_group_hint);
    // Free two blocks in group 0: they come back lowest first, then the
    // allocator resumes in group 2.
    let (a, b) = (in_g0[10], in_g0[3]);
    ext.free_block(a);
    ext.free_block(b);
    assert_eq!(ext.alloc_data_block().unwrap(), b);
    assert_eq!(ext.alloc_data_block().unwrap(), a);
    assert_eq!(ext.alloc_data_block().unwrap(), last + 1);
}

/// An `open_file_rw` handle on an indirect-mapped (ext2) file wrote the
/// whole single- / double-indirect block back to the device every time
/// it linked one new data block into it. Tree blocks are now staged and
/// land once, at the flush.
#[test]
fn rw_handle_defers_indirect_block_writes() {
    use crate::fs::{Filesystem as _, OpenFlags};
    use std::io::Write as _;
    use std::sync::atomic::Ordering::Relaxed;

    let (mut ext, mut dev) = format(FsKind::Ext2, 1024, 8192, 256);
    // 12 direct + 256 single-indirect + some double-indirect blocks.
    let body = pattern(400 * 1024, 23);
    let writes = dev.live_writes.clone();
    {
        let mut h = ext
            .open_file_rw(
                &mut dev,
                std::path::Path::new("/ind.bin"),
                OpenFlags {
                    create: true,
                    ..OpenFlags::default()
                },
                Some(FileMeta::with_mode(0o644)),
            )
            .unwrap();
        let w0 = writes.load(Relaxed);
        h.write_all(&body).unwrap();
        let w = writes.load(Relaxed) - w0;
        // A few runs of data blocks, split where tree blocks were
        // allocated; was one more write per block past the 12th.
        assert!(w <= 12, "{w} device writes for 400 blocks");
        h.sync().unwrap();
    }
    ext.flush(&mut dev).unwrap();
    let re = Ext::open(&mut dev).unwrap();
    let ino = re.path_to_inode(&mut dev, "/ind.bin").unwrap();
    assert_eq!(read_whole(&re, &mut dev, ino, body.len()), body);
    assert_runs_match_file_block(&re, &mut dev, ino);
}

/// Extent-leaf registration is a map: idempotent, first owner wins, and
/// untracking drops exactly the one block.
#[test]
fn extent_leaf_tracking_is_keyed_by_block() {
    let (mut ext, _dev) = format(FsKind::Ext4, 1024, 4096, 256);
    ext.track_extent_leaf_block(500, 12);
    ext.track_extent_leaf_block(500, 13);
    ext.track_extent_leaf_block(501, 13);
    assert_eq!(ext.extent_leaf_blocks.get(&500), Some(&12));
    ext.untrack_extent_leaf_block(500);
    assert_eq!(ext.extent_leaf_blocks.get(&500), None);
    assert_eq!(ext.extent_leaf_blocks.get(&501), Some(&13));
}

/// Removing a name from an HTree-indexed directory used to list the
/// parent (reading every sibling's inode) to find the target, then scan
/// the directory block by block to unlink it. Both now go through the
/// hash index: each removal on a cold handle reads the few blocks on the
/// name's path, not the whole directory.
#[test]
fn indexed_remove_reads_one_leaf() {
    use crate::fs::Filesystem as _;
    let (mut ext, mut dev) = format(FsKind::Ext4, 4096, 8192, 2048);
    let names: Vec<String> = (0..1200).map(|i| format!("entry-number-{i:05}")).collect();
    let refs: Vec<&[u8]> = names.iter().map(|n| n.as_bytes()).collect();
    let dir = ext
        .add_dir_indexed(
            &mut dev,
            constants::INO_ROOT_DIR,
            b"idx",
            FileMeta::with_mode(0o755),
            &refs,
        )
        .unwrap();
    for n in &names {
        add_file_in(&mut ext, &mut dev, dir, n, b"z");
    }
    ext.flush(&mut dev).unwrap();
    let dir_blocks = ext.read_inode(&mut dev, dir).unwrap().file_size() / 4096;
    assert!(dir_blocks >= 8, "want a multi-leaf index, got {dir_blocks}");

    let removed: Vec<usize> = (0..names.len()).step_by(131).collect();
    for &i in &removed {
        // A fresh handle each time: nothing staged, every block it needs
        // comes from the device.
        let mut ext = Ext::open(&mut dev).unwrap();
        dev.reset();
        let path = format!("/idx/{}", names[i]);
        ext.remove(&mut dev, std::path::Path::new(&path)).unwrap();
        // Root dir + `idx` inode and dx_root / leaf (for the lookup, then
        // staged for the unlink), the target's inode. The directory alone
        // is >= 8 blocks and its children's inodes 75 more.
        assert!(
            dev.read_bytes <= 16 * 4096,
            "{} bytes read to remove {}",
            dev.read_bytes,
            names[i]
        );
        ext.flush(&mut dev).unwrap();
    }
    let ext = Ext::open(&mut dev).unwrap();
    for (i, n) in names.iter().enumerate() {
        let got = ext.lookup_dir_entry(&mut dev, dir, n.as_bytes()).unwrap();
        assert_eq!(got.is_some(), !removed.contains(&i), "{n}");
    }
    let listed = ext.list_inode(&mut dev, dir).unwrap();
    assert_eq!(listed.len(), names.len() - removed.len() + 2);
}

/// Path-addressed creates resolve the parent through the path cache,
/// and a create followed by `set_xattrs` / `set_attrs` on the same path
/// doesn't re-scan the parent. On a cold handle over an existing wide
/// directory every one of those resolutions used to read the whole
/// directory back from the device.
#[test]
fn trait_creates_in_wide_dir_do_not_rescan_it() {
    use crate::fs::{Filesystem, SetAttrs, XattrPair};
    use std::path::Path;

    let (mut ext, mut dev) = format(FsKind::Ext2, 1024, 16384, 8192);
    ext.create_dir(&mut dev, Path::new("/d"), FileMeta::with_mode(0o755))
        .unwrap();
    for i in 0..2000 {
        ext.create_file(
            &mut dev,
            Path::new(&format!("/d/old-entry-{i:05}")),
            FileSource::Zero(0),
            FileMeta::with_mode(0o644),
        )
        .unwrap();
    }
    ext.flush(&mut dev).unwrap();

    let mut ext = Ext::open(&mut dev).unwrap();
    dev.reset();
    let x = [XattrPair {
        name: "user.k".into(),
        value: b"v".to_vec(),
    }];
    for i in 0..300 {
        let sub = format!("/d/sub-{i:04}");
        ext.create_dir(&mut dev, Path::new(&sub), FileMeta::with_mode(0o755))
            .unwrap();
        let f = format!("{sub}/f");
        ext.create_file(
            &mut dev,
            Path::new(&f),
            FileSource::Zero(0),
            FileMeta::with_mode(0o600),
        )
        .unwrap();
        Filesystem::set_xattrs(&mut ext, &mut dev, Path::new(&f), &x).unwrap();
        let new = format!("/d/new-entry-{i:04}");
        ext.create_file(
            &mut dev,
            Path::new(&new),
            FileSource::Zero(0),
            FileMeta::with_mode(0o644),
        )
        .unwrap();
        ext.set_attrs(
            &mut dev,
            Path::new(&new),
            SetAttrs {
                mtime: Some(1234),
                ..SetAttrs::default()
            },
        )
        .unwrap();
    }
    // `/d` is ~50 blocks; a scan per resolution would read ~50 KiB
    // several hundred times over (~45 MiB). Cold inode-table and bitmap
    // blocks still cost about a block per create: ~800 KiB.
    assert!(
        dev.read_bytes <= 2 * 1024 * 1024,
        "{} bytes read for 900 path-addressed creates",
        dev.read_bytes
    );
    ext.flush(&mut dev).unwrap();

    let re = Ext::open(&mut dev).unwrap();
    let d = re.path_to_inode(&mut dev, "/d").unwrap();
    assert_eq!(re.list_inode(&mut dev, d).unwrap().len(), 2000 + 600 + 2);
    let f = re.path_to_inode(&mut dev, "/d/sub-0299/f").unwrap();
    let xs = re.read_xattrs(&mut dev, f).unwrap();
    assert!(xs.iter().any(|a| a.name == "user.k" && a.value == b"v"));
    let n = re.path_to_inode(&mut dev, "/d/new-entry-0007").unwrap();
    assert_eq!(re.read_inode(&mut dev, n).unwrap().mtime, 1234);
}

/// Unlinks and renames drop the path cache: a removed directory's path
/// stops resolving, a moved one resolves only at its new path, and
/// lookups through the cache agree with the uncached walk.
#[test]
fn path_cache_follows_remove_and_rename() {
    use crate::fs::Filesystem;
    use std::path::Path;

    let (mut ext, mut dev) = format(FsKind::Ext4, 1024, 4096, 256);
    let m = FileMeta::with_mode(0o755);
    ext.create_dir(&mut dev, Path::new("/a"), m).unwrap();
    ext.create_dir(&mut dev, Path::new("/a/b"), m).unwrap();
    ext.create_file(&mut dev, Path::new("/a/b/f"), FileSource::Zero(0), m)
        .unwrap();
    let b = ext.path_to_inode(&mut dev, "/a/b").unwrap();
    assert_eq!(ext.path_to_inode_cached(&mut dev, "//a/b/").unwrap(), b);
    ext.remove(&mut dev, Path::new("/a/b/f")).unwrap();
    ext.remove(&mut dev, Path::new("/a/b")).unwrap();
    assert!(ext.path_to_inode_cached(&mut dev, "/a/b").is_err());
    assert!(ext.path_to_inode_cached(&mut dev, "//a/b/").is_err());

    ext.create_dir(&mut dev, Path::new("/c"), m).unwrap();
    ext.create_dir(&mut dev, Path::new("/c/b"), m).unwrap();
    let cb = ext.path_to_inode_cached(&mut dev, "/c/b").unwrap();
    Filesystem::rename(&mut ext, &mut dev, Path::new("/c"), Path::new("/a/c2")).unwrap();
    assert!(ext.path_to_inode_cached(&mut dev, "/c/b").is_err());
    assert_eq!(ext.path_to_inode_cached(&mut dev, "/a/c2/b").unwrap(), cb);
    ext.create_file(&mut dev, Path::new("/a/c2/b/g"), FileSource::Zero(0), m)
        .unwrap();
    let g = ext.path_to_inode(&mut dev, "/a/c2/b/g").unwrap();
    assert_eq!(ext.path_to_inode_cached(&mut dev, "/a/c2/b/g").unwrap(), g);
    assert_eq!(
        ext.path_to_inode_cached(&mut dev, "/").unwrap(),
        constants::INO_ROOT_DIR
    );
}
