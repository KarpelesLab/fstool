//! Tests for the inode-reference read API, owned read handles, sharing a
//! `Squashfs` across threads and the metadata-block cache.

use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Range;

use super::*;
use crate::block::MemoryBackend;
use crate::fs::EntryKind;
use crate::fs::FileReadHandle;

const BLOCK: u32 = 4096;
const MANY: usize = 300;

fn src(bytes: Vec<u8>) -> FileSource {
    let len = bytes.len() as u64;
    FileSource::Reader {
        reader: Box::new(io::Cursor::new(bytes)),
        len,
    }
}

fn meta(mode: u16, uid: u32, gid: u32, mtime: u32) -> EntryMeta {
    EntryMeta {
        mode,
        uid,
        gid,
        mtime,
    }
}

/// Three full blocks plus a fragment tail.
fn big_body() -> Vec<u8> {
    (0..(3 * BLOCK as usize + 1234))
        .map(|i| (i * 7 % 251) as u8)
        .collect()
}

fn many_body(i: usize) -> Vec<u8> {
    format!("file number {i}\n").into_bytes()
}

/// Build a small tree with the crate's own writer and return the device
/// holding the image.
fn build_image() -> MemoryBackend {
    let mut dev = MemoryBackend::new(4 * 1024 * 1024);
    let mut s = Squashfs::format(
        &mut dev,
        &FormatOpts {
            block_size: BLOCK,
            ..FormatOpts::default()
        },
    )
    .unwrap();
    s.create_dir(&mut dev, "/etc", meta(0o755, 0, 0, 10), Vec::new())
        .unwrap();
    s.create_file(
        &mut dev,
        "/etc/greeting",
        src(b"hi there\n".to_vec()),
        meta(0o644, 1234, 5678, 20),
        vec![Xattr {
            key: "user.color".into(),
            value: b"orange".to_vec(),
        }],
    )
    .unwrap();
    s.create_file(
        &mut dev,
        "/etc/deep/a/b/c/file.txt",
        src(b"deep\n".to_vec()),
        meta(0o600, 7, 8, 30),
        Vec::new(),
    )
    .unwrap();
    s.create_symlink(
        &mut dev,
        "/lnk",
        "etc/greeting",
        meta(0o777, 0, 0, 40),
        Vec::new(),
    )
    .unwrap();
    s.create_file(
        &mut dev,
        "/big.bin",
        src(big_body()),
        meta(0o644, 0, 0, 50),
        Vec::new(),
    )
    .unwrap();
    for i in 0..MANY {
        s.create_file(
            &mut dev,
            &format!("/many/entry-{i:04}"),
            src(many_body(i)),
            meta(0o644, i as u32, 0, 60),
            Vec::new(),
        )
        .unwrap();
    }
    s.flush(&mut dev).unwrap();
    dev
}

fn assert_same_meta(a: &InodeMeta, b: &InodeMeta) {
    assert_eq!(a.inode_number, b.inode_number);
    assert_eq!(a.kind, b.kind);
    assert_eq!(a.mode, b.mode);
    assert_eq!(a.uid, b.uid);
    assert_eq!(a.gid, b.gid);
    assert_eq!(a.mtime, b.mtime);
    assert_eq!(a.file_size, b.file_size);
    assert_eq!(a.xattr_index, b.xattr_index);
}

fn read_all<R: Read>(mut r: R) -> Vec<u8> {
    let mut out = Vec::new();
    r.read_to_end(&mut out).unwrap();
    out
}

#[test]
fn inode_ref_packs_block_and_offset() {
    let r = InodeRef::new(0x1234_5678, 0x9abc);
    assert_eq!(r.block(), 0x1234_5678);
    assert_eq!(r.offset(), 0x9abc);
    assert_eq!(r.as_raw(), 0x1234_5678_9abc);
    assert_eq!(InodeRef::from_raw(r.as_raw()), r);
    // Bits above 48 are not part of a reference.
    assert_eq!(
        InodeRef::from_raw(0xffff_0000_0000_0001),
        InodeRef::new(0, 1)
    );
}

#[test]
fn by_ref_api_matches_path_api() {
    let mut dev = build_image();
    let s = Squashfs::open(&mut dev).unwrap();

    let root = s.root_ref();
    assert_eq!(s.resolve_ref(&mut dev, "/").unwrap(), root);
    assert_eq!(s.resolve_ref(&mut dev, "").unwrap(), root);

    // Root listing: same names, numbers and kinds as the path API.
    let by_ref = s.list_by_ref(&mut dev, root).unwrap();
    let by_path = s.list_path(&mut dev, "/").unwrap();
    assert_eq!(by_ref.len(), by_path.len());
    for (r, p) in by_ref.iter().zip(&by_path) {
        assert_eq!(r.name, p.name);
        assert_eq!(r.inode, p.inode);
        assert_eq!(r.kind, p.kind);
        let converted = DirEntry::from(r.clone());
        assert_eq!(converted.name, p.name);
        assert_eq!(converted.inode, p.inode);
        assert_eq!(converted.size, p.size);
        // The entry's ref is the one path resolution finds.
        let path = format!("/{}", r.name);
        assert_eq!(s.resolve_ref(&mut dev, &path).unwrap(), r.inode_ref);
        assert_same_meta(
            &s.inode_meta_by_ref(&mut dev, r.inode_ref).unwrap(),
            &s.inode_meta(&mut dev, &path).unwrap(),
        );
    }

    // Walk down by name only, never by path.
    let etc = s.lookup_by_ref(&mut dev, root, "etc").unwrap().unwrap();
    assert_eq!(etc.kind, EntryKind::Dir);
    let mut cur = etc.inode_ref;
    for part in ["deep", "a", "b", "c"] {
        cur = s
            .lookup_by_ref(&mut dev, cur, part)
            .unwrap()
            .unwrap()
            .inode_ref;
    }
    let deep = s.lookup_by_ref(&mut dev, cur, "file.txt").unwrap().unwrap();
    assert_eq!(deep.kind, EntryKind::Regular);
    assert_eq!(
        s.resolve_ref(&mut dev, "/etc/deep/a/b/c/file.txt").unwrap(),
        deep.inode_ref
    );
    let m = s.inode_meta_by_ref(&mut dev, deep.inode_ref).unwrap();
    assert_eq!((m.mode & 0o7777, m.uid, m.gid, m.mtime), (0o600, 7, 8, 30));
    let h = s
        .open_file_read_handle_by_ref(&mut dev as &mut dyn BlockDevice, deep.inode_ref)
        .unwrap();
    assert_eq!(read_all(h), b"deep\n");

    // Missing names are `None`, not an error.
    assert!(s.lookup_by_ref(&mut dev, root, "nope").unwrap().is_none());

    // Symlinks and xattrs.
    let lnk = s.lookup_by_ref(&mut dev, root, "lnk").unwrap().unwrap();
    assert_eq!(
        s.read_symlink_by_ref(&mut dev, lnk.inode_ref).unwrap(),
        "etc/greeting"
    );
    let greeting = s.resolve_ref(&mut dev, "/etc/greeting").unwrap();
    let x = s.read_xattrs_by_ref(&mut dev, greeting).unwrap();
    assert_eq!(x.len(), 1);
    assert_eq!(x[0].key, "user.color");
    assert_eq!(x[0].value, b"orange");
    assert!(s.read_xattrs_by_ref(&mut dev, root).unwrap().is_empty());
    let gm = s.inode_meta_by_ref(&mut dev, greeting).unwrap();
    assert_eq!((gm.uid, gm.gid, gm.file_size), (1234, 5678, 9));

    // Wrong inode kinds are rejected.
    assert!(matches!(
        s.list_by_ref(&mut dev, greeting),
        Err(crate::Error::InvalidArgument(_))
    ));
    assert!(matches!(
        s.read_symlink_by_ref(&mut dev, greeting),
        Err(crate::Error::InvalidArgument(_))
    ));
    assert!(matches!(
        s.open_file_read_handle_by_ref(&mut dev as &mut dyn BlockDevice, root),
        Err(crate::Error::InvalidArgument(_))
    ));
    assert!(matches!(
        s.resolve_ref(&mut dev, "/etc/nope"),
        Err(crate::Error::InvalidArgument(_))
    ));
}

#[test]
fn by_ref_api_refused_in_write_mode() {
    let mut dev = MemoryBackend::new(1024 * 1024);
    let s = Squashfs::format(&mut dev, &FormatOpts::default()).unwrap();
    let root = s.root_ref();
    assert!(matches!(
        s.list_by_ref(&mut dev, root),
        Err(crate::Error::InvalidArgument(_))
    ));
    assert!(matches!(
        s.resolve_ref(&mut dev, "/"),
        Err(crate::Error::InvalidArgument(_))
    ));
}

#[test]
fn owned_handle_outlives_the_borrow_and_moves_threads() {
    let mut dev = build_image();
    let s = Squashfs::open(&mut dev).unwrap();
    let big = s.resolve_ref(&mut dev, "/big.bin").unwrap();
    let body = big_body();

    // An owned device: the handle borrows neither `dev` nor `s`.
    let mut h: SquashfsFileReadHandle<MemoryBackend> =
        s.open_file_read_handle_by_ref(dev.clone(), big).unwrap();
    drop(s);
    assert_eq!(FileReadHandle::len(&h), body.len() as u64);

    // Keep it across "requests" on another thread, seeking around the
    // block boundaries and into the fragment tail.
    let h2 = std::thread::spawn(move || {
        let mut buf = [0u8; 100];
        for &at in &[0u64, 4000, 8190, 12_300, 100, 12_288] {
            h.seek(SeekFrom::Start(at)).unwrap();
            let n = h.read(&mut buf).unwrap();
            assert!(n > 0);
            let at = at as usize;
            assert_eq!(&buf[..n], &body[at..at + n]);
        }
        h.seek(SeekFrom::Start(0)).unwrap();
        assert_eq!(read_all(&mut h), body);
        h
    })
    .join()
    .unwrap();

    // The device comes back out.
    let back: MemoryBackend = h2.into_device();
    assert_eq!(back.total_size(), dev.total_size());

    // A boxed trait object works as an owned device too.
    let s = Squashfs::open(&mut dev).unwrap();
    let boxed: Box<dyn BlockDevice> = Box::new(dev.clone());
    let h = s.open_file_read_handle_by_ref(boxed, big).unwrap();
    assert_eq!(read_all(h), big_body());
}

#[test]
fn one_squashfs_serves_many_threads() {
    let mut dev = build_image();
    let s = Squashfs::open(&mut dev).unwrap();
    let s = &s;
    std::thread::scope(|scope| {
        for t in 0..4usize {
            let mut dev = dev.clone();
            scope.spawn(move || {
                let many = s.resolve_ref(&mut dev, "/many").unwrap();
                let entries = s.list_by_ref(&mut dev, many).unwrap();
                assert_eq!(entries.len(), MANY);
                // Each thread starts at a different place so the threads
                // race on the shared caches.
                for k in 0..entries.len() {
                    let e = &entries[(k + t * 77) % entries.len()];
                    let i: usize = e.name["entry-".len()..].parse().unwrap();
                    let m = s.inode_meta_by_ref(&mut dev, e.inode_ref).unwrap();
                    assert_eq!(m.uid, i as u32);
                    let h = s
                        .open_file_read_handle_by_ref(&mut dev as &mut dyn BlockDevice, e.inode_ref)
                        .unwrap();
                    assert_eq!(read_all(h), many_body(i));
                }
                let g = s.resolve_ref(&mut dev, "/etc/greeting").unwrap();
                assert_eq!(s.read_xattrs_by_ref(&mut dev, g).unwrap().len(), 1);
                assert_eq!(s.inode_meta_by_ref(&mut dev, g).unwrap().uid, 1234);
            });
        }
    });
}

#[test]
fn metadata_cache_serves_readdirplus() {
    let mut dev = build_image();
    let s = Squashfs::open(&mut dev).unwrap();
    let many = s.resolve_ref(&mut dev, "/many").unwrap();
    let entries = s.list_by_ref(&mut dev, many).unwrap();
    assert_eq!(entries.len(), MANY);
    for e in &entries {
        s.inode_meta_by_ref(&mut dev, e.inode_ref).unwrap();
    }
    // 300 inode reads plus the listing touch only a handful of distinct
    // metablocks; everything else is a cache hit.
    let misses = s.meta_cache.misses();
    assert!(misses <= 16, "{misses} metablock reads for {MANY} inodes");
    assert!(s.meta_cache.hits() >= MANY as u64);
    assert!(s.meta_cache.len() <= metablock::DEFAULT_META_CACHE_BLOCKS);

    // A second pass is served entirely from the cache.
    let hits = s.meta_cache.hits();
    let entries2 = s.list_by_ref(&mut dev, many).unwrap();
    for e in &entries2 {
        s.inode_meta_by_ref(&mut dev, e.inode_ref).unwrap();
    }
    assert_eq!(s.meta_cache.misses(), misses);
    assert!(s.meta_cache.hits() > hits);
}

/// Error a [`FaultyDev`] returns; the test checks it survives the trip
/// through the read handle's `io::Error`.
#[derive(Debug)]
struct DevFault;

impl std::fmt::Display for DevFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("injected device fault")
    }
}

impl std::error::Error for DevFault {}

/// A memory device whose positional reads fail inside `fail`, and which
/// counts the positional reads that reach it.
struct FaultyDev {
    inner: MemoryBackend,
    fail: Option<Range<u64>>,
    reads: u64,
}

impl FaultyDev {
    /// A fault-free, counting copy of `dev`.
    fn counting(dev: &MemoryBackend) -> Self {
        Self {
            inner: dev.clone(),
            fail: None,
            reads: 0,
        }
    }
}

impl Read for FaultyDev {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for FaultyDev {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl Seek for FaultyDev {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

impl BlockDevice for FaultyDev {
    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }
    fn total_size(&self) -> u64 {
        self.inner.total_size()
    }
    fn sync(&mut self) -> crate::Result<()> {
        self.inner.sync()
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> crate::Result<()> {
        self.reads += 1;
        if let Some(r) = &self.fail
            && offset < r.end
            && offset + buf.len() as u64 > r.start
        {
            return Err(crate::Error::Io(io::Error::other(DevFault)));
        }
        self.inner.read_at(offset, buf)
    }
}

#[test]
fn device_error_downcasts_out_of_owned_handle() {
    let mut dev = build_image();
    let s = Squashfs::open(&mut dev).unwrap();
    let big = s.resolve_ref(&mut dev, "/big.bin").unwrap();
    let inode::Inode::File(f) = s.read_inode_at(&mut dev, big).unwrap() else {
        panic!("big.bin is not a regular file");
    };
    // Fail reads of the file's first data block only.
    let faulty = FaultyDev {
        fail: Some(f.blocks_start..f.blocks_start + 1),
        ..FaultyDev::counting(&dev)
    };
    let mut h = s.open_file_read_handle_by_ref(faulty, big).unwrap();
    let mut buf = [0u8; 16];
    let err = h.read(&mut buf).unwrap_err();
    let fs_err = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<crate::Error>())
        .expect("io::Error carries the fstool error");
    let crate::Error::Io(inner) = fs_err else {
        panic!("expected Error::Io, got {fs_err:?}");
    };
    assert!(
        inner
            .get_ref()
            .is_some_and(|e| e.downcast_ref::<DevFault>().is_some()),
        "device error lost: {inner:?}"
    );

    // Heal the device through the handle's owner and read on.
    let mut faulty = h.into_device();
    faulty.fail = None;
    let h = s.open_file_read_handle_by_ref(faulty, big).unwrap();
    assert_eq!(read_all(h), big_body());
}

/// Small files, each stored entirely as a fragment tail, in `/tails`.
const TAILS: usize = 50;

fn tail_xattrs(i: usize) -> Vec<Xattr> {
    vec![
        Xattr {
            key: "user.index".into(),
            value: i.to_string().into_bytes(),
        },
        Xattr {
            key: "user.common".into(),
            value: b"shared".to_vec(),
        },
    ]
}

/// `TAILS` fragment-tail files under `/tails`, each with its own xattr set.
fn build_tail_image() -> MemoryBackend {
    let mut dev = MemoryBackend::new(1024 * 1024);
    let mut s = Squashfs::format(
        &mut dev,
        &FormatOpts {
            block_size: BLOCK,
            ..FormatOpts::default()
        },
    )
    .unwrap();
    for i in 0..TAILS {
        s.create_file(
            &mut dev,
            &format!("/tails/f-{i:02}"),
            src(many_body(i)),
            meta(0o644, 0, 0, 70),
            tail_xattrs(i),
        )
        .unwrap();
    }
    s.flush(&mut dev).unwrap();
    dev
}

fn tail_index(e: &SquashfsDirEntry) -> usize {
    e.name["f-".len()..].parse().unwrap()
}

/// Read every entry's xattrs and check them.
fn xattr_pass(s: &Squashfs, dev: &mut FaultyDev, entries: &[SquashfsDirEntry]) {
    for e in entries {
        let i = tail_index(e);
        let x = s.read_xattrs_by_ref(dev, e.inode_ref).unwrap();
        assert_eq!(x.len(), 2, "{}", e.name);
        assert_eq!(x[0].key, "user.index");
        assert_eq!(x[0].value, i.to_string().into_bytes());
        assert_eq!(x[1].key, "user.common");
        assert_eq!(x[1].value, b"shared");
    }
}

#[test]
fn xattr_reads_go_through_metadata_cache() {
    let mut dev = FaultyDev::counting(&build_tail_image());
    let s = Squashfs::open(&mut dev).unwrap();
    let dir = s.resolve_ref(&mut dev, "/tails").unwrap();
    let entries = s.list_by_ref(&mut dev, dir).unwrap();
    assert_eq!(entries.len(), TAILS);

    // First pass: the lookup table is loaded once, and the inode and K/V
    // metablocks are each decoded once for all entries.
    let (reads, misses) = (dev.reads, s.meta_cache.misses());
    xattr_pass(&s, &mut dev, &entries);
    let pass_reads = dev.reads - reads;
    let pass_misses = s.meta_cache.misses() - misses;
    assert!(
        pass_misses <= 4,
        "{pass_misses} metablock decodes for {TAILS} xattr reads"
    );
    assert!(
        pass_reads <= 16,
        "{pass_reads} device reads for {TAILS} xattr reads"
    );

    // Second pass: everything comes from the caches.
    let (reads, misses) = (dev.reads, s.meta_cache.misses());
    xattr_pass(&s, &mut dev, &entries);
    assert_eq!(dev.reads, reads, "second xattr pass touched the device");
    assert_eq!(s.meta_cache.misses(), misses);
}

/// Open every entry by ref, read its (fragment-tail) body and its xattrs.
fn open_and_read_pass(s: &Squashfs, dev: &mut FaultyDev, entries: &[SquashfsDirEntry]) {
    for e in entries {
        let i = tail_index(e);
        let h = s
            .open_file_read_handle_by_ref(&mut *dev as &mut dyn BlockDevice, e.inode_ref)
            .unwrap();
        assert_eq!(read_all(h), many_body(i), "{}", e.name);
    }
    xattr_pass(s, dev, entries);
}

#[test]
fn fragment_lookups_go_through_metadata_cache() {
    let mut dev = FaultyDev::counting(&build_tail_image());
    let s = Squashfs::open(&mut dev).unwrap();
    let dir = s.resolve_ref(&mut dev, "/tails").unwrap();
    let entries = s.list_by_ref(&mut dev, dir).unwrap();
    assert_eq!(entries.len(), TAILS);
    // Every body is a fragment tail with no full data block.
    for e in &entries {
        let inode::Inode::File(f) = s.read_inode_at(&mut dev, e.inode_ref).unwrap() else {
            panic!("{} is not a regular file", e.name);
        };
        assert!(f.block_sizes.is_empty(), "{}", e.name);
        assert_ne!(f.fragment_index, u32::MAX, "{}", e.name);
    }

    // First pass: the fragment-table index is read once and its entry
    // metablock decoded once for all handles. Each handle still reads its
    // own fragment data block.
    let (reads, misses) = (dev.reads, s.meta_cache.misses());
    open_and_read_pass(&s, &mut dev, &entries);
    let pass_reads = dev.reads - reads;
    let pass_misses = s.meta_cache.misses() - misses;
    assert!(
        pass_misses <= 4,
        "{pass_misses} metablock decodes opening {TAILS} files"
    );
    assert!(
        pass_reads <= TAILS as u64 + 16,
        "{pass_reads} device reads opening {TAILS} files"
    );

    // Second pass: no metadata reads at all, only one fragment data block
    // read per handle.
    let (reads, misses) = (dev.reads, s.meta_cache.misses());
    open_and_read_pass(&s, &mut dev, &entries);
    assert_eq!(s.meta_cache.misses(), misses);
    assert_eq!(dev.reads - reads, TAILS as u64);
}

#[test]
fn failed_fragment_index_load_is_retried() {
    let image = build_tail_image();
    let mut dev = FaultyDev::counting(&image);
    let s = Squashfs::open(&mut dev).unwrap();
    let f = s.resolve_ref(&mut dev, "/tails/f-07").unwrap();
    let at = s.superblock().fragment_table_start;

    // The fragment-table index can't be read: the tail read fails.
    dev.fail = Some(at..at + 8);
    let mut h = s
        .open_file_read_handle_by_ref(&mut dev as &mut dyn BlockDevice, f)
        .unwrap();
    let mut buf = [0u8; 16];
    assert!(h.read(&mut buf).is_err());
    let mut fr = s.open_file_reader(&mut dev, "/tails/f-07").unwrap();
    assert!(fr.read(&mut buf).is_err());
    drop(fr);

    // Once the device heals, the next lookup loads it.
    dev.fail = None;
    let h = s
        .open_file_read_handle_by_ref(&mut dev as &mut dyn BlockDevice, f)
        .unwrap();
    assert_eq!(read_all(h), many_body(7));
    let fr = s.open_file_reader(&mut dev, "/tails/f-07").unwrap();
    assert_eq!(read_all(fr), many_body(7));
}
