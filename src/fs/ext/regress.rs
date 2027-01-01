//! Regression tests for on-disk correctness fixes in the ext writer.
//!
//! Every test here builds its image through `MemoryBackend` so it runs
//! without e2fsprogs; where a fix concerns compatibility with mke2fs-made
//! images the on-disk condition is reproduced by patching the bytes the
//! crate's own formatter wrote into the shape mke2fs would produce.

use std::io::Read as _;

use super::constants::{self, INO_ROOT_DIR};
use super::{Ext, FormatOpts, FsKind};
use crate::block::{BlockDevice, MemoryBackend};
use crate::fs::FileMeta;

fn add_file(ext: &mut Ext, dev: &mut MemoryBackend, parent: u32, name: &[u8], body: &[u8]) -> u32 {
    ext.add_file_to_streaming(
        dev,
        parent,
        name,
        &mut std::io::Cursor::new(body.to_vec()),
        body.len() as u64,
        FileMeta::with_mode(0o644),
    )
    .expect("add file")
}

fn read_path(ext: &Ext, dev: &mut MemoryBackend, path: &str) -> Vec<u8> {
    let ino = ext.path_to_inode(dev, path).expect("path");
    let mut out = Vec::new();
    ext.open_file_reader(dev, ino)
        .expect("reader")
        .read_to_end(&mut out)
        .expect("read");
    out
}

fn ext4_opts() -> FormatOpts {
    FormatOpts {
        kind: FsKind::Ext4,
        block_size: 4096,
        blocks_count: 16 * 1024,
        inodes_count: 1024,
        sparse_super: true,
        ..FormatOpts::default()
    }
}

// ───────────────────────── finding 1: alloc_inode ─────────────────────────

/// Format, create files, remove one in the middle, reopen, create two
/// more: the new inodes must land on free slots only, every original
/// file must still read back with its original content, and no two
/// live files may share an inode.
#[test]
fn alloc_inode_on_reopened_image_never_reuses_live_inodes() {
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    let mut inos = Vec::new();
    for i in 0..8 {
        let name = format!("f{i}");
        let body = format!("body-{i}").repeat(10);
        inos.push(add_file(
            &mut ext,
            &mut dev,
            INO_ROOT_DIR,
            name.as_bytes(),
            body.as_bytes(),
        ));
    }
    ext.remove_path(&mut dev, "/f3").unwrap();
    ext.flush(&mut dev).unwrap();

    let mut re = Ext::open(&mut dev).unwrap();
    let a = add_file(&mut re, &mut dev, INO_ROOT_DIR, b"new_a", b"AAAA");
    let b = add_file(&mut re, &mut dev, INO_ROOT_DIR, b"new_b", b"BBBB");
    re.flush(&mut dev).unwrap();

    let live: Vec<u32> = inos
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != 3)
        .map(|(_, ino)| *ino)
        .collect();
    assert!(!live.contains(&a), "new_a reused live inode {a}");
    assert!(!live.contains(&b), "new_b reused live inode {b}");
    assert_ne!(a, b);
    // The freed slot (f3's inode) is the first candidate again.
    assert_eq!(a, inos[3], "freed inode should be reused first");

    let re = Ext::open(&mut dev).unwrap();
    for i in 0..8 {
        if i == 3 {
            continue;
        }
        let want = format!("body-{i}").repeat(10);
        assert_eq!(read_path(&re, &mut dev, &format!("/f{i}")), want.as_bytes());
    }
    assert_eq!(read_path(&re, &mut dev, "/new_a"), b"AAAA");
    assert_eq!(read_path(&re, &mut dev, "/new_b"), b"BBBB");
}

/// Inodes allocated in a later group (group 0 exhausted) must be
/// respected after a reopen: the allocator has to scan every group's
/// bitmap, not only group 0's.
#[test]
fn alloc_inode_respects_bitmaps_of_later_groups() {
    // 1 KiB blocks, 4 groups, 32 inodes per group.
    let mut dev = MemoryBackend::new(32 * 1024 * 1024);
    let opts = FormatOpts {
        kind: FsKind::Ext2,
        block_size: 1024,
        blocks_count: 32 * 1024,
        inodes_count: 128,
        ..FormatOpts::default()
    };
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    assert_eq!(ext.layout.inodes_per_group, 32);
    // Fill group 0 and spill 10 inodes into group 1.
    let mut inos = Vec::new();
    for i in 0..40 {
        let name = format!("g{i}");
        inos.push(add_file(
            &mut ext,
            &mut dev,
            INO_ROOT_DIR,
            name.as_bytes(),
            format!("content {i}").as_bytes(),
        ));
    }
    assert!(inos.iter().any(|&i| i > 32), "test must spill into group 1");
    ext.flush(&mut dev).unwrap();

    // Manually clear the on-disk inode bitmap bits of two group-0
    // inodes (simulating an external tool freeing them) so the reopened
    // allocator starts handing out slots before the group-1 ones.
    let mut re = Ext::open(&mut dev).unwrap();
    let new = add_file(&mut re, &mut dev, INO_ROOT_DIR, b"late", b"late");
    assert!(!inos.contains(&new), "late file reused a live inode {new}");
    re.flush(&mut dev).unwrap();
    let re = Ext::open(&mut dev).unwrap();
    for i in 0..40 {
        assert_eq!(
            read_path(&re, &mut dev, &format!("/g{i}")),
            format!("content {i}").as_bytes()
        );
    }
}

// ─────────────── finding 3: inode checksum over the full slot ───────────────

/// Read the raw on-disk inode slot (`inode_size` bytes) of `ino`.
fn raw_inode_slot(ext: &Ext, dev: &mut MemoryBackend, ino: u32) -> Vec<u8> {
    let ipg = ext.layout.inodes_per_group;
    let g = ((ino - 1) / ipg) as usize;
    let idx = (ino - 1) % ipg;
    let bs = ext.layout.block_size as u64;
    let isz = ext.layout.inode_size as u64;
    let off = ext.layout.groups[g].inode_table as u64 * bs + idx as u64 * isz;
    let mut slot = vec![0u8; isz as usize];
    dev.read_at(off, &mut slot).unwrap();
    slot
}

/// Independent re-implementation of the kernel's `ext4_inode_csum`:
/// crc32c chained over seed → ino (le32) → generation (le32) → the
/// first 128 bytes → the rest of the slot, with `i_checksum_lo` and
/// (when `i_extra_isize` covers it) `i_checksum_hi` zeroed.
fn kernel_inode_csum(uuid: &[u8; 16], ino: u32, slot: &[u8]) -> u32 {
    let raw = |c: u32, d: &[u8]| crate::crc::crc32c_append(c ^ !0, d) ^ !0;
    let mut s = slot.to_vec();
    let generation = u32::from_le_bytes(s[100..104].try_into().unwrap());
    s[0x7C..0x7E].fill(0);
    let extra = if s.len() > 128 {
        u16::from_le_bytes(s[128..130].try_into().unwrap()) as usize
    } else {
        0
    };
    let has_hi = s.len() > 128 && 128 + extra >= 0x84;
    if has_hi {
        s[0x82..0x84].fill(0);
    }
    let seed = raw(!0, uuid);
    let c = raw(seed, &ino.to_le_bytes());
    let c = raw(c, &generation.to_le_bytes());
    let c = raw(c, &s[..128]);
    if s.len() > 128 { raw(c, &s[128..]) } else { c }
}

#[test]
fn inode_checksum_covers_full_256_byte_inode() {
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let opts = FormatOpts {
        inode_size: 256,
        uuid: [0x3C; 16],
        ..ext4_opts()
    };
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    assert_eq!(ext.sb.inode_size, 256);
    assert_ne!(
        ext.sb.feature_ro_compat & constants::feature::RO_COMPAT_EXTRA_ISIZE,
        0
    );
    let ino = add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"f", b"hello");
    ext.flush(&mut dev).unwrap();

    for check in [ino, INO_ROOT_DIR] {
        let slot = raw_inode_slot(&ext, &mut dev, check);
        assert_eq!(slot.len(), 256);
        let extra = u16::from_le_bytes(slot[128..130].try_into().unwrap());
        assert_eq!(extra, 32, "fresh inodes carry i_extra_isize = 32");
        let want = kernel_inode_csum(&opts.uuid, check, &slot);
        let lo = u16::from_le_bytes(slot[0x7C..0x7E].try_into().unwrap());
        let hi = u16::from_le_bytes(slot[0x82..0x84].try_into().unwrap());
        assert_eq!(lo, (want & 0xffff) as u16, "inode {check}: i_checksum_lo");
        assert_eq!(hi, (want >> 16) as u16, "inode {check}: i_checksum_hi");
    }
    // The image still round-trips through open + read.
    let re = Ext::open(&mut dev).unwrap();
    assert_eq!(read_path(&re, &mut dev, "/f"), b"hello");
}

#[test]
fn inode_checksum_128_byte_inode_matches_kernel() {
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let opts = FormatOpts {
        uuid: [0x71; 16],
        ..ext4_opts()
    };
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    let ino = add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"f", b"hello");
    ext.flush(&mut dev).unwrap();
    let slot = raw_inode_slot(&ext, &mut dev, ino);
    assert_eq!(slot.len(), 128);
    let want = kernel_inode_csum(&opts.uuid, ino, &slot);
    let lo = u16::from_le_bytes(slot[0x7C..0x7E].try_into().unwrap());
    assert_eq!(lo, (want & 0xffff) as u16);
}

/// A 256-byte inode staged from disk (patch_inode path) must keep the
/// extended-area bytes it had — nanosecond timestamps, project id,
/// in-inode xattrs written by mke2fs or the kernel.
#[test]
fn disk_resident_inode_tail_survives_patch_and_flush() {
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    // ext2 (no metadata_csum) so the patched slot needs no re-stamp.
    let opts = FormatOpts {
        kind: FsKind::Ext2,
        inode_size: 256,
        ..ext4_opts()
    };
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    let ino = add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"f", b"hello");
    ext.flush(&mut dev).unwrap();

    // Scribble a marker into the inode's extended area (past the 32
    // bytes of i_extra_isize fields) directly on disk.
    let ipg = ext.layout.inodes_per_group;
    let off = ext.layout.groups[((ino - 1) / ipg) as usize].inode_table as u64 * 4096
        + ((ino - 1) % ipg) as u64 * 256;
    dev.write_at(off + 160, &[0xC7; 64]).unwrap();

    let mut re = Ext::open(&mut dev).unwrap();
    re.chmod(&mut dev, ino, 0o600).unwrap();
    re.flush(&mut dev).unwrap();

    let slot = raw_inode_slot(&re, &mut dev, ino);
    assert_eq!(
        u16::from_le_bytes(slot[0..2].try_into().unwrap()) & 0o7777,
        0o600
    );
    assert_eq!(&slot[160..224], &[0xC7; 64], "extended area was clobbered");
    assert_eq!(
        u16::from_le_bytes(slot[128..130].try_into().unwrap()),
        32,
        "i_extra_isize preserved"
    );
}

// ────────────── findings 8 / 9 / 13: inline_data handling ──────────────

#[test]
fn inline_data_requires_256_byte_inodes() {
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let opts = FormatOpts {
        inline_data: true,
        ..ext4_opts()
    };
    let err = Ext::format_with(&mut dev, &opts).unwrap_err();
    assert!(matches!(err, crate::Error::InvalidArgument(_)), "{err:?}");
}

/// With 256-byte inodes the `system.data` marker must live in the
/// in-inode xattr area (no external xattr block, no data block), the
/// body reads back, and the rw / truncate paths refuse the inode.
#[test]
fn inline_data_marker_lives_in_inode_and_rw_is_refused() {
    use crate::fs::{Filesystem, OpenFlags};
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let opts = FormatOpts {
        inline_data: true,
        inode_size: 256,
        ..ext4_opts()
    };
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    let body = b"forty bytes of inline payload go here!!!";
    assert!(body.len() <= 60);
    let ino = add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"small", body);
    ext.flush(&mut dev).unwrap();

    let mut re = Ext::open(&mut dev).unwrap();
    let inode = re.read_inode(&mut dev, ino).unwrap();
    assert_ne!(inode.flags & constants::EXT4_INLINE_DATA_FL, 0);
    assert_eq!(
        inode.file_acl, 0,
        "marker must not use an external xattr block"
    );
    assert_eq!(inode.blocks_512, 0);
    let xs = re.read_xattrs(&mut dev, ino).unwrap();
    assert_eq!(xs.len(), 1);
    assert_eq!(xs[0].name, "system.data");
    assert!(xs[0].value.is_empty());
    assert_eq!(read_path(&re, &mut dev, "/small"), body);

    let err = re
        .open_file_rw(
            &mut dev,
            std::path::Path::new("/small"),
            OpenFlags::default(),
            None,
        )
        .err()
        .expect("rw on inline-data inode must be refused");
    assert!(matches!(err, crate::Error::Unsupported(_)), "{err:?}");
    let err = re.truncate(&mut dev, ino, 3).unwrap_err();
    assert!(matches!(err, crate::Error::Unsupported(_)), "{err:?}");
    // Nothing above corrupted the image.
    assert_eq!(read_path(&re, &mut dev, "/small"), body);
}

/// An inline-data inode whose `i_size` exceeds what `i_block` plus the
/// `system.data` value hold used to index past the 60-byte array and
/// panic; it must now be a clean error.
#[test]
fn inline_data_oversized_claim_is_an_error_not_a_panic() {
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    // ext2 flavour: no metadata_csum, so the forged inode needs no CRC.
    let opts = FormatOpts {
        kind: FsKind::Ext2,
        inline_data: true,
        inode_size: 256,
        ..ext4_opts()
    };
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    let ino = add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"small", b"tiny");
    ext.flush(&mut dev).unwrap();
    let ipg = ext.layout.inodes_per_group;
    let off = ext.layout.groups[((ino - 1) / ipg) as usize].inode_table as u64 * 4096
        + ((ino - 1) % ipg) as u64 * 256;
    // i_size_lo at offset 4 → 100 bytes, more than i_block (60) + the
    // empty marker value can provide.
    dev.write_at(off + 4, &100u32.to_le_bytes()).unwrap();
    let re = Ext::open(&mut dev).unwrap();
    let err = re
        .open_file_reader(&mut dev, ino)
        .err()
        .expect("must error");
    assert!(matches!(err, crate::Error::InvalidImage(_)), "{err:?}");
}

/// One directory entry `name` -> `ino` taking `rec_len` bytes, as a
/// volume with `filetype` stores it.
fn dirent(ino: u32, name: &[u8], rec_len: u16) -> Vec<u8> {
    let mut e = vec![0u8; rec_len as usize];
    e[0..4].copy_from_slice(&ino.to_le_bytes());
    e[4..6].copy_from_slice(&rec_len.to_le_bytes());
    e[6] = name.len() as u8;
    e[7] = constants::DENT_REG;
    e[8..8 + name.len()].copy_from_slice(name);
    e
}

/// The `i_block` of an inline directory: the parent's inode number, then
/// `entries` (at most 56 bytes of them).
fn inline_dir_iblock(parent: u32, entries: &[u8]) -> [u8; 60] {
    let mut body = [0u8; 60];
    body[0..4].copy_from_slice(&parent.to_le_bytes());
    body[4..4 + entries.len()].copy_from_slice(entries);
    body
}

/// What an inline directory fixture holds: its `i_block`, and the value
/// of its `system.data` attribute (the second region of entries). Built
/// from the inode numbers of `/x` and `/t`.
type InlineDirLayout = fn(u32, u32) -> ([u8; 60], Vec<u8>);

/// A volume with a directory `/d` laid out inline, as Linux makes small
/// directories on an `inline_data` volume, the files `/x` and `/t` its
/// entries link to, and an ordinary directory `/other`. Returns the
/// device and `/d`'s inode number.
fn inline_dir_volume_with(layout: InlineDirLayout) -> (MemoryBackend, u32) {
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let opts = FormatOpts {
        inline_data: true,
        inode_size: 256,
        ..ext4_opts()
    };
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    let dir = ext
        .add_dir_to(&mut dev, INO_ROOT_DIR, b"d", FileMeta::with_mode(0o755))
        .unwrap();
    let x = add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"x", b"payload");
    let t = add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"t", b"tail payload");
    ext.add_dir_to(&mut dev, INO_ROOT_DIR, b"other", FileMeta::with_mode(0o755))
        .unwrap();
    // Rewrite `d` the way an inline directory is laid out: the parent's
    // inode number and the first entries in `i_block`, the rest of the
    // entries in the in-inode `system.data` attribute, `i_size` the two
    // together, and no blocks.
    let (body, tail) = layout(x, t);
    let (idx, suffix) = super::xattr::name_index_and_suffix("system.data");
    let area = ext.inode_tail_with_xattr(idx, suffix, &tail).unwrap();
    ext.set_inode_tail(dir, area);
    ext.patch_inode(&mut dev, dir, |i| {
        i.flags = (i.flags & !constants::EXT4_EXTENTS_FL) | constants::EXT4_INLINE_DATA_FL;
        i.block = super::extent::bytes_to_iblock(&body);
        i.size = (body.len() + tail.len()) as u32;
        i.blocks_512 = 0;
    })
    .unwrap();
    ext.flush(&mut dev).unwrap();
    (dev, dir)
}

/// [`inline_dir_volume_with`] a well-formed `/d`: in `i_block`, `x` and
/// then a free slot that still carries the name of a removed entry; in
/// `system.data`, `tail-entry` (the file `/t`) and `y2` (`/x` again).
fn inline_dir_volume() -> (MemoryBackend, u32) {
    inline_dir_volume_with(|x, t| {
        let head = [dirent(x, b"x", 12), dirent(0, b"gone", 44)].concat();
        let tail = [dirent(t, b"tail-entry", 20), dirent(x, b"y2", 20)].concat();
        (inline_dir_iblock(INO_ROOT_DIR, &head), tail)
    })
}

fn assert_inline_dir_refusal(r: crate::Result<()>) {
    match r {
        Err(crate::Error::Unsupported(m)) => assert!(m.contains("inline"), "{m}"),
        other => panic!("expected an inline-directory refusal, got {other:?}"),
    }
}

/// A directory with `EXT4_INLINE_DATA_FL` keeps its parent's inode
/// number and its entries in `i_block`, and more entries in its
/// `system.data` attribute. It listed empty when walked as a block map
/// (`i_block[0]`, the parent, inode 2, names block 2, which is not a
/// directory block), and was then refused outright. It must read like
/// any directory: `.` and `..` first, then the entries of both regions,
/// with lookups and paths through it resolving. Adding or removing an
/// entry, or moving it to another parent, is still refused.
#[test]
fn inline_data_directory_is_read_and_never_changed() {
    use crate::fs::{EntryKind, Filesystem};
    use std::path::Path;
    let (mut dev, dir) = inline_dir_volume();
    let unsupported = assert_inline_dir_refusal;
    let bs = 4096usize;
    let mut block2 = vec![0u8; bs];
    dev.read_at(2 * bs as u64, &mut block2).unwrap();
    let mut re = Ext::open(&mut dev).unwrap();
    let x = re.path_to_inode(&mut dev, "/x").unwrap();
    let t = re.path_to_inode(&mut dev, "/t").unwrap();

    let listed = re.list(&mut dev, Path::new("/d")).unwrap();
    let got: Vec<(&str, u32, EntryKind, u64)> = listed
        .iter()
        .map(|e| (e.name.as_str(), e.inode, e.kind, e.size))
        .collect();
    assert_eq!(
        got,
        [
            (".", dir, EntryKind::Dir, 0),
            ("..", INO_ROOT_DIR, EntryKind::Dir, 0),
            ("x", x, EntryKind::Regular, 7),
            ("tail-entry", t, EntryKind::Regular, 12),
            ("y2", x, EntryKind::Regular, 7),
        ]
    );
    // A directory in blocks lists `.` and `..` the same way.
    let other = re.list(&mut dev, Path::new("/other")).unwrap();
    let names: Vec<&str> = other.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, [".", ".."]);
    assert_eq!((other[0].kind, other[1].kind), (got[0].2, got[1].2));
    let raw: Vec<(Vec<u8>, u32)> = re
        .list_inode_raw(&mut dev, dir)
        .unwrap()
        .into_iter()
        .map(|e| (e.name, e.inode))
        .collect();
    let want: Vec<(Vec<u8>, u32)> = got.iter().map(|e| (e.0.as_bytes().to_vec(), e.1)).collect();
    assert_eq!(raw, want);

    for (name, want) in [
        (&b"x"[..], Some(x)),
        (b"tail-entry", Some(t)),
        (b"y2", Some(x)),
        (b".", Some(dir)),
        (b"..", Some(INO_ROOT_DIR)),
        // The free slot's stale name, and a name that was never there.
        (b"gone", None),
        (b"nope", None),
    ] {
        assert_eq!(re.lookup_dir_entry(&mut dev, dir, name).unwrap(), want);
    }
    assert_eq!(re.path_to_inode(&mut dev, "/d/x").unwrap(), x);
    assert_eq!(re.path_to_inode(&mut dev, "/d/../d/./y2").unwrap(), x);
    assert_eq!(
        re.path_to_inode_cached(&mut dev, "/d/tail-entry").unwrap(),
        t
    );
    assert!(re.path_to_inode(&mut dev, "/d/gone").is_err());
    assert_eq!(read_path(&re, &mut dev, "/d/tail-entry"), b"tail payload");

    unsupported(re.create_file(
        &mut dev,
        Path::new("/d/new"),
        crate::fs::FileSource::Zero(0),
        FileMeta::with_mode(0o644),
    ));
    unsupported(re.remove(&mut dev, Path::new("/d/x")));
    unsupported(Filesystem::rename(
        &mut re,
        &mut dev,
        Path::new("/d"),
        Path::new("/other/d"),
    ));
    re.flush(&mut dev).unwrap();

    let mut after = vec![0u8; bs];
    dev.read_at(2 * bs as u64, &mut after).unwrap();
    assert!(after == block2, "block 2 was written as a directory block");
    // The volume reads as before, the inline directory included.
    let re = Ext::open(&mut dev).unwrap();
    assert_eq!(read_path(&re, &mut dev, "/x"), b"payload");
    assert_eq!(read_path(&re, &mut dev, "/d/y2"), b"payload");
}

/// The entries of an inline directory are untrusted bytes: a `rec_len`
/// or a name running past its region, a region that is not a whole
/// chain of entries, or a parent that is no inode, is an error from
/// every reader, not a panic and not a listing cut short.
#[test]
fn a_malformed_inline_directory_is_an_error() {
    let cases: [(&str, InlineDirLayout); 9] = [
        ("rec_len 0", |x, _| {
            let mut e = dirent(x, b"x", 56);
            e[4..6].copy_from_slice(&0u16.to_le_bytes());
            (inline_dir_iblock(INO_ROOT_DIR, &e), Vec::new())
        }),
        ("rec_len below the header", |x, _| {
            let mut e = dirent(x, b"x", 56);
            e[4..6].copy_from_slice(&4u16.to_le_bytes());
            (inline_dir_iblock(INO_ROOT_DIR, &e), Vec::new())
        }),
        ("rec_len past the region", |x, _| {
            let mut e = dirent(x, b"x", 56);
            e[4..6].copy_from_slice(&60u16.to_le_bytes());
            (inline_dir_iblock(INO_ROOT_DIR, &e), Vec::new())
        }),
        ("a name longer than its entry", |x, _| {
            let mut head = [dirent(x, b"x", 12), dirent(0, b"", 44)].concat();
            head[6] = 200;
            (inline_dir_iblock(INO_ROOT_DIR, &head), Vec::new())
        }),
        ("entries that stop short of the region", |x, _| {
            let head = [dirent(x, b"x", 12), dirent(0, b"", 40)].concat();
            (inline_dir_iblock(INO_ROOT_DIR, &head), Vec::new())
        }),
        ("a second region that is no entry", |x, _| {
            let head = dirent(x, b"x", 56);
            (inline_dir_iblock(INO_ROOT_DIR, &head), vec![0xFF; 10])
        }),
        ("a second region whose entry overruns it", |x, t| {
            let head = dirent(x, b"x", 56);
            let mut tail = dirent(t, b"tail-entry", 40);
            tail[4..6].copy_from_slice(&64u16.to_le_bytes());
            (inline_dir_iblock(INO_ROOT_DIR, &head), tail)
        }),
        ("parent inode 0", |x, _| {
            (inline_dir_iblock(0, &dirent(x, b"x", 56)), Vec::new())
        }),
        ("a parent past the inode count", |x, _| {
            (
                inline_dir_iblock(u32::MAX, &dirent(x, b"x", 56)),
                Vec::new(),
            )
        }),
    ];
    for (what, layout) in cases {
        let (mut dev, dir) = inline_dir_volume_with(layout);
        let ext = Ext::open(&mut dev).unwrap();
        let results = [
            ext.list_inode(&mut dev, dir).map(drop),
            ext.list_inode_raw(&mut dev, dir).map(drop),
            ext.lookup_dir_entry(&mut dev, dir, b"x").map(drop),
            ext.lookup_dir_entry(&mut dev, dir, b"..").map(drop),
            ext.path_to_inode(&mut dev, "/d/x").map(drop),
        ];
        for r in results {
            assert!(
                matches!(r, Err(crate::Error::InvalidImage(_))),
                "{what}: {r:?}"
            );
        }
    }
}

/// A volume with a symlink `/link` whose target is stored inline, as
/// e2fsprogs stores one on an `inline_data` volume: the first 60 bytes in
/// `i_block`, the rest in `system.data`, and `i_size` set to `claimed`.
/// Returns the device and the symlink's inode number.
fn inline_symlink_volume(target: &[u8], claimed: u32) -> (MemoryBackend, u32) {
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let opts = FormatOpts {
        inline_data: true,
        inode_size: 256,
        ..ext4_opts()
    };
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    let meta = FileMeta::with_mode(0o777);
    let ino = ext
        .add_symlink_to(&mut dev, INO_ROOT_DIR, b"link", b"short", meta)
        .unwrap();
    let head_len = target.len().min(60);
    let mut head = [0u8; 60];
    head[..head_len].copy_from_slice(&target[..head_len]);
    let (idx, suffix) = super::xattr::name_index_and_suffix("system.data");
    let area = ext
        .inode_tail_with_xattr(idx, suffix, &target[head_len..])
        .unwrap();
    ext.set_inode_tail(ino, area);
    ext.patch_inode(&mut dev, ino, |i| {
        i.flags = (i.flags & !constants::EXT4_EXTENTS_FL) | constants::EXT4_INLINE_DATA_FL;
        i.block = super::extent::bytes_to_iblock(&head);
        i.size = claimed;
        i.blocks_512 = 0;
    })
    .unwrap();
    ext.flush(&mut dev).unwrap();
    (dev, ino)
}

/// An inline-data symlink longer than 60 bytes is not a fast symlink
/// (its size says so), and its `i_block` is the start of the target, not
/// a block map: reading it that way failed far outside the device. The
/// target is `i_block` followed by `system.data`, as for an inline file.
#[test]
fn inline_data_symlink_target_is_read_from_i_block_and_system_data() {
    use crate::fs::Filesystem;
    let long: Vec<u8> = (0..80u8).map(|i| b'a' + i % 26).collect();
    let (mut dev, ino) = inline_symlink_volume(&long, 80);
    let mut ext = Ext::open(&mut dev).unwrap();
    let inode = ext.read_inode(&mut dev, ino).unwrap();
    assert_ne!(inode.flags & constants::EXT4_INLINE_DATA_FL, 0);
    let want = String::from_utf8(long.clone()).unwrap();
    assert_eq!(ext.read_symlink_target(&mut dev, ino).unwrap(), want);
    let via_path = ext
        .read_symlink(&mut dev, std::path::Path::new("/link"))
        .unwrap();
    assert_eq!(via_path, std::path::PathBuf::from(&want));

    // One that fits `i_block` reads the same way.
    let (mut dev, ino) = inline_symlink_volume(b"some/short/target", 17);
    let ext = Ext::open(&mut dev).unwrap();
    assert_eq!(
        ext.read_symlink_target(&mut dev, ino).unwrap(),
        "some/short/target"
    );

    // A size the two locations do not hold is an error, not a read past
    // them.
    let (mut dev, ino) = inline_symlink_volume(&long, 100);
    let ext = Ext::open(&mut dev).unwrap();
    let err = ext.read_symlink_target(&mut dev, ino).unwrap_err();
    assert!(matches!(err, crate::Error::InvalidImage(_)), "{err:?}");
}

/// A symlink target is bytes, and was returned through
/// `String::from_utf8_lossy` however it is stored (in `i_block`, inline
/// with `system.data`, or in a block): a target that is not UTF-8 came
/// back changed, and a copy of the link pointed somewhere else.
/// `read_symlink_target_raw` returns it as stored, and so, where a path
/// can hold it, does `Filesystem::read_symlink`.
#[test]
fn a_symlink_target_that_is_not_utf8_is_returned_as_bytes() {
    let fast: &[u8] = b"caf\xe9/\xff\xfe";
    let block: Vec<u8> = (0..200u32)
        .map(|i| if i % 7 == 0 { 0xFF } else { b'b' })
        .collect();
    let inline: Vec<u8> = (0..80u32)
        .map(|i| if i % 9 == 0 { 0xFE } else { b'i' })
        .collect();

    let (mut dev, inline_ino) = inline_symlink_volume(&inline, 80);
    let mut ext = Ext::open(&mut dev).unwrap();
    let meta = FileMeta::with_mode(0o777);
    let fast_ino = ext
        .add_symlink_to(&mut dev, INO_ROOT_DIR, b"fast", fast, meta)
        .unwrap();
    let block_ino = ext
        .add_symlink_to(&mut dev, INO_ROOT_DIR, b"block", &block, meta)
        .unwrap();
    ext.flush(&mut dev).unwrap();
    // Only the trait's `read_symlink`, checked on Unix, needs `&mut`.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut ext = Ext::open(&mut dev).unwrap();
    assert!(ext.is_fast_symlink(&ext.read_inode(&mut dev, fast_ino).unwrap()));
    assert_ne!(ext.read_inode(&mut dev, block_ino).unwrap().blocks_512, 0);

    let cases: [(&str, u32, &[u8]); 3] = [
        ("/fast", fast_ino, fast),
        ("/block", block_ino, &block),
        ("/link", inline_ino, &inline),
    ];
    for (path, ino, want) in cases {
        assert!(std::str::from_utf8(want).is_err());
        assert_eq!(ext.read_symlink_target_raw(&mut dev, ino).unwrap(), want);
        // The `String` form is unchanged: lossy.
        assert_eq!(
            ext.read_symlink_target(&mut dev, ino).unwrap(),
            String::from_utf8_lossy(want)
        );
        #[cfg(unix)]
        {
            use crate::fs::Filesystem as _;
            use std::os::unix::ffi::OsStrExt as _;
            let got = ext
                .read_symlink(&mut dev, std::path::Path::new(path))
                .unwrap();
            assert_eq!(got.as_os_str().as_bytes(), want, "{path}");
        }
        #[cfg(not(unix))]
        let _ = path;
    }
    // Not a symlink: the same refusal as the `String` form.
    let err = ext
        .read_symlink_target_raw(&mut dev, INO_ROOT_DIR)
        .unwrap_err();
    assert!(matches!(err, crate::Error::InvalidArgument(_)), "{err:?}");
}

/// `Filesystem::create_symlink` refused a target that is not UTF-8,
/// though ext stores any bytes and `add_symlink_to` takes them: a link
/// read through the trait could not be written back through it.
#[cfg(unix)]
#[test]
fn create_symlink_stores_a_target_that_is_not_utf8() {
    use crate::fs::Filesystem;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    let target = Path::new(std::ffi::OsStr::from_bytes(b"dir/\xff\xfename"));
    ext.create_symlink(
        &mut dev,
        Path::new("/l"),
        target,
        FileMeta::with_mode(0o777),
    )
    .unwrap();
    ext.flush(&mut dev).unwrap();
    let mut ext = Ext::open(&mut dev).unwrap();
    let ino = ext.path_to_inode(&mut dev, "/l").unwrap();
    assert_eq!(
        ext.read_symlink_target_raw(&mut dev, ino).unwrap(),
        b"dir/\xff\xfename"
    );
    assert_eq!(ext.read_symlink(&mut dev, Path::new("/l")).unwrap(), target);
}

/// Names that are not UTF-8 list with U+FFFD in place of the bad bytes,
/// and a path spelled with that listed name found nothing. A listed name
/// that stands for exactly one entry must resolve to it; one that stands
/// for several is refused rather than guessed, and `list_inode_raw`
/// gives the names as bytes for `lookup_dir_entry`.
#[test]
fn a_name_that_is_not_utf8_resolves_by_its_listed_form() {
    use crate::fs::Filesystem;
    use std::path::Path;
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    let exact = "lit\u{FFFD}".as_bytes();
    let files: [(&[u8], &[u8]); 6] = [
        (b"plain.txt", b"plain"),
        (b"bad\xff\xfe.txt", b"one"),
        (b"amb\xff", b"first"),
        (b"amb\xfe", b"second"),
        (exact, b"exact"),
        (b"lit\xff", b"lossy"),
    ];
    for (name, body) in files {
        add_file(&mut ext, &mut dev, INO_ROOT_DIR, name, body);
    }
    ext.flush(&mut dev).unwrap();
    let mut ext = Ext::open(&mut dev).unwrap();

    let listed = ext.list(&mut dev, Path::new("/")).unwrap();
    let bad = listed.iter().find(|e| e.name.starts_with("bad")).unwrap();
    assert_eq!(bad.name, "bad\u{FFFD}\u{FFFD}.txt");
    let path = format!("/{}", bad.name);
    assert_eq!(ext.path_to_inode(&mut dev, &path).unwrap(), bad.inode);
    assert_eq!(
        ext.path_to_inode_cached(&mut dev, &path).unwrap(),
        bad.inode
    );
    assert_eq!(read_path(&ext, &mut dev, &path), b"one");
    let mut via_trait = Vec::new();
    ext.read_file(&mut dev, Path::new(&path))
        .unwrap()
        .read_to_end(&mut via_trait)
        .unwrap();
    assert_eq!(via_trait, b"one");

    // An entry really named with U+FFFD wins over one that lists as it.
    assert_eq!(read_path(&ext, &mut dev, "/lit\u{FFFD}"), b"exact");
    // Two names list alike: neither is picked.
    let err = ext.path_to_inode(&mut dev, "/amb\u{FFFD}").unwrap_err();
    assert!(matches!(err, crate::Error::InvalidArgument(_)), "{err:?}");
    assert!(err.to_string().contains("more than one"), "{err}");
    // Nothing lists as this one.
    assert!(ext.path_to_inode(&mut dev, "/none\u{FFFD}").is_err());

    // The names as bytes reach every entry.
    let raw = ext.list_inode_raw(&mut dev, INO_ROOT_DIR).unwrap();
    for (name, body) in files {
        let entry = raw.iter().find(|e| e.name == name).expect("listed raw");
        let ino = ext
            .lookup_dir_entry(&mut dev, INO_ROOT_DIR, name)
            .unwrap()
            .unwrap();
        assert_eq!(ino, entry.inode);
        let mut got = Vec::new();
        ext.open_file_reader(&mut dev, ino)
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        assert_eq!(got, body);
    }
    assert_eq!(raw.len(), listed.len());
}

/// Byte offset in `block` of the xattr entry whose stored name is
/// `suffix`.
fn xattr_entry_offset(block: &[u8], suffix: &[u8]) -> usize {
    use super::xattr::{ENTRY_HEADER_SIZE, HEADER_SIZE, PAD};
    let mut pos = HEADER_SIZE;
    loop {
        let name_len = block[pos] as usize;
        assert_ne!(name_len, 0, "no xattr entry {suffix:?}");
        if &block[pos + ENTRY_HEADER_SIZE..pos + ENTRY_HEADER_SIZE + name_len] == suffix {
            return pos;
        }
        pos += (ENTRY_HEADER_SIZE + name_len).next_multiple_of(PAD);
    }
}

/// Edit the xattr block `block_nr` in place and stamp its checksum again.
fn patch_xattr_block(ext: &Ext, dev: &mut MemoryBackend, block_nr: u64, f: impl FnOnce(&mut [u8])) {
    let bs = ext.layout.block_size as u64;
    let mut block = vec![0u8; bs as usize];
    dev.read_at(block_nr * bs, &mut block).unwrap();
    f(&mut block);
    if ext.has_metadata_csum() {
        super::xattr::stamp_checksum(&mut block, ext.csum_seed(), block_nr);
    }
    dev.write_at(block_nr * bs, &block).unwrap();
}

/// The value the `user.big` attribute of [`ea_inode_volume`] has.
fn ea_value() -> Vec<u8> {
    (0..5000u32).map(|i| (i % 251) as u8).collect()
}

/// An edit of [`ea_inode_volume`]'s xattr block, given the block and the
/// offsets of its `user.big` and `user.small` entries.
type XattrBlockEdit = fn(&mut [u8], usize, usize);

/// An `ea_inode` volume with a file `/f` carrying two attributes in an
/// xattr block: `user.big`, whose 5000-byte value is the data of an EA
/// inode (`e_value_inum`), and `user.small`, stored in the block. `edit`
/// then changes the xattr block, given the offsets of the two entries.
/// Returns the device and the inode numbers of `/f` and the EA inode.
fn ea_inode_volume(edit: XattrBlockEdit) -> (MemoryBackend, u32, u32) {
    use super::xattr::Xattr;
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    ext.sb.feature_incompat |= constants::feature::INCOMPAT_EA_INODE;
    let f = add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"f", b"body");
    let attrs = [
        Xattr::new("user.big", b"placeholder".to_vec()),
        Xattr::new("user.small", b"s".to_vec()),
    ];
    ext.set_xattrs(&mut dev, f, &attrs).unwrap();
    let value = ea_value();
    let ea = add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"ea", &value);
    ext.patch_inode(&mut dev, ea, |i| i.flags |= super::EXT4_EA_INODE_FL)
        .unwrap();
    let acl = ext.read_inode(&mut dev, f).unwrap().file_acl as u64;
    patch_xattr_block(&ext, &mut dev, acl, |block| {
        let big = xattr_entry_offset(block, b"big");
        let small = xattr_entry_offset(block, b"small");
        // e_value_offs = 0, e_value_inum, e_value_size.
        block[big + 2..big + 4].copy_from_slice(&0u16.to_le_bytes());
        block[big + 4..big + 8].copy_from_slice(&ea.to_le_bytes());
        block[big + 8..big + 12].copy_from_slice(&(value.len() as u32).to_le_bytes());
        edit(block, big, small);
    });
    ext.flush(&mut dev).unwrap();
    (dev, f, ea)
}

/// An attribute value kept in an EA inode failed the whole read with
/// `Unsupported`. It is the data of the inode the entry names, and reads
/// as such, through `read_xattrs` and the `Filesystem` listing alike.
#[test]
fn an_xattr_value_in_an_ea_inode_is_read() {
    use crate::fs::Filesystem;
    let (mut dev, f, _) = ea_inode_volume(|_, _, _| {});
    let mut ext = Ext::open(&mut dev).unwrap();
    let got = ext.read_xattrs(&mut dev, f).unwrap();
    let got: Vec<(&str, &[u8])> = got
        .iter()
        .map(|x| (x.name.as_str(), &x.value[..]))
        .collect();
    assert_eq!(got, [("user.big", &ea_value()[..]), ("user.small", b"s")]);
    let listed = ext
        .list_xattrs(&mut dev, std::path::Path::new("/f"))
        .unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].value, ea_value());
}

/// An EA-inode value that cannot be read fails `read_xattrs` (a copy
/// must not drop an attribute unnoticed), but it is that attribute's
/// error alone: `read_xattrs_raw` returns the others with it. The
/// entry's inode number and size are untrusted: neither may send the
/// read to a file that is no EA inode, or size a buffer.
#[test]
fn an_unreadable_ea_inode_value_fails_only_its_own_attribute() {
    let cases: [(&str, XattrBlockEdit); 5] = [
        ("an inode that is not an EA inode", |b, big, _| {
            b[big + 4..big + 8].copy_from_slice(&INO_ROOT_DIR.to_le_bytes())
        }),
        ("an inode past the inode count", |b, big, _| {
            b[big + 4..big + 8].copy_from_slice(&u32::MAX.to_le_bytes())
        }),
        ("a size that is not the EA inode's", |b, big, _| {
            b[big + 8..big + 12].copy_from_slice(&4999u32.to_le_bytes())
        }),
        ("a size no attribute can have", |b, big, _| {
            b[big + 8..big + 12].copy_from_slice(&u32::MAX.to_le_bytes())
        }),
        ("a volume without ea_inode", |_, _, _| {}),
    ];
    for (what, edit) in cases {
        let (mut dev, f, _) = ea_inode_volume(edit);
        let mut ext = Ext::open(&mut dev).unwrap();
        if what == "a volume without ea_inode" {
            ext.sb.feature_incompat &= !constants::feature::INCOMPAT_EA_INODE;
        }
        let err = ext.read_xattrs(&mut dev, f).unwrap_err();
        assert!(
            matches!(err, crate::Error::InvalidImage(_)),
            "{what}: {err:?}"
        );
        let raw = ext.read_xattrs_raw(&mut dev, f).unwrap();
        assert_eq!(raw.len(), 2, "{what}");
        assert_eq!(raw[0].name, b"user.big", "{what}");
        assert!(raw[0].value.is_err(), "{what}: {:?}", raw[0].value);
        assert_eq!(raw[1].name, b"user.small", "{what}");
        assert_eq!(raw[1].value.as_deref().unwrap(), b"s", "{what}");
    }
}

/// An attribute name that is not UTF-8 cannot be an [`Xattr`] name, so
/// `read_xattrs` still refuses the inode, saying which inode and name
/// and where to get it; `read_xattrs_raw` returns every attribute, that
/// one with its name as bytes. The `Filesystem` listing failed with
/// `read_xattrs` and showed none of the inode's attributes: it lists
/// them all, that one under its lossy name, as `list` does a file name.
#[test]
fn an_xattr_name_that_is_not_utf8_is_returned_as_bytes() {
    use crate::fs::Filesystem;
    let (mut dev, f, _) = ea_inode_volume(|b, _, small| {
        b[small + 17] = 0xFF;
    });
    let mut ext = Ext::open(&mut dev).unwrap();
    let err = ext.read_xattrs(&mut dev, f).unwrap_err();
    assert!(matches!(err, crate::Error::InvalidImage(_)), "{err:?}");
    let msg = err.to_string();
    assert!(msg.contains(&format!("inode {f} ")), "{msg}");
    assert!(msg.contains("user.s\\xffall"), "{msg}");
    assert!(msg.contains("read_xattrs_raw"), "{msg}");
    let listed = ext
        .list_xattrs(&mut dev, std::path::Path::new("/f"))
        .unwrap();
    let listed: Vec<(&str, &[u8])> = listed
        .iter()
        .map(|x| (x.name.as_str(), &x.value[..]))
        .collect();
    assert_eq!(
        listed,
        [("user.big", &ea_value()[..]), ("user.s\u{FFFD}all", b"s")]
    );
    let raw = ext.read_xattrs_raw(&mut dev, f).unwrap();
    assert_eq!(raw[0].name, b"user.big");
    assert_eq!(raw[0].value.as_deref().unwrap(), ea_value());
    assert_eq!(raw[1].name, b"user.s\xFFall");
    assert_eq!(raw[1].value.as_deref().unwrap(), b"s");
}

/// Inline data is found by its own attribute, `system.data`: another
/// attribute of the inode that cannot be read does not make the inline
/// body unreadable with it.
#[test]
fn inline_data_reads_past_an_unreadable_attribute() {
    use super::xattr::Xattr;
    let long: Vec<u8> = (0..80u8).map(|i| b'a' + i % 26).collect();
    let (mut dev, ino) = inline_symlink_volume(&long, 80);
    let mut ext = Ext::open(&mut dev).unwrap();
    // An external xattr block whose one value is in an EA inode that
    // does not exist.
    ext.ensure_inode_staged(&mut dev, ino).unwrap();
    let attrs = [Xattr::new("user.big", b"placeholder".to_vec())];
    ext.set_xattrs(&mut dev, ino, &attrs).unwrap();
    let acl = ext.read_inode(&mut dev, ino).unwrap().file_acl as u64;
    patch_xattr_block(&ext, &mut dev, acl, |block| {
        let big = xattr_entry_offset(block, b"big");
        block[big + 4..big + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    });
    ext.flush(&mut dev).unwrap();
    let ext = Ext::open(&mut dev).unwrap();
    assert!(ext.read_xattrs(&mut dev, ino).is_err());
    assert_eq!(
        ext.read_symlink_target(&mut dev, ino).unwrap().as_bytes(),
        long
    );
}

/// An operation on an inline directory is refused before it allocates or
/// stages anything. An inode staged first and left behind by the refusal
/// would be written by the next flush with no entry naming it.
#[test]
fn a_refused_change_to_an_inline_directory_leaves_nothing_behind() {
    use crate::fs::{DeviceKind, FileSource, Filesystem};
    use std::path::Path;
    type Op = fn(&mut Ext, &mut MemoryBackend, u32) -> crate::Result<()>;
    fn meta() -> FileMeta {
        FileMeta::with_mode(0o644)
    }
    let ops: [(&str, Op); 15] = [
        ("create a file stored inline", |e, d, _| {
            e.create_file(d, Path::new("/d/n"), FileSource::Zero(10), meta())
        }),
        ("create a file with data blocks", |e, d, _| {
            e.create_file(d, Path::new("/d/n"), FileSource::Zero(9000), meta())
        }),
        ("create a short symlink", |e, d, _| {
            e.create_symlink(d, Path::new("/d/n"), Path::new("x"), meta())
        }),
        ("create a long symlink", |e, d, _| {
            e.create_symlink(d, Path::new("/d/n"), Path::new(&"x".repeat(80)), meta())
        }),
        ("create a directory", |e, d, _| {
            e.create_dir(d, Path::new("/d/n"), meta())
        }),
        ("create a directory of given size", |e, d, dir| {
            e.add_dir_to_with_blocks(d, dir, b"n", meta(), 3).map(drop)
        }),
        ("create an indexed directory", |e, d, dir| {
            e.add_dir_indexed(d, dir, b"n", meta(), &[b"a"]).map(drop)
        }),
        ("create a device node", |e, d, _| {
            e.create_device(d, Path::new("/d/n"), DeviceKind::Char, 1, 3, meta())
        }),
        ("link a file into it", |e, d, _| {
            e.hardlink(d, Path::new("/x"), Path::new("/d/n"))
        }),
        ("move a file into it", |e, d, _| {
            Filesystem::rename(e, d, Path::new("/x"), Path::new("/d/n"))
        }),
        ("move a file out of it", |e, d, _| {
            Filesystem::rename(e, d, Path::new("/d/x"), Path::new("/n"))
        }),
        ("rename a file within it", |e, d, _| {
            Filesystem::rename(e, d, Path::new("/d/x"), Path::new("/d/z"))
        }),
        ("remove a file from it", |e, d, _| {
            e.remove(d, Path::new("/d/x"))
        }),
        ("move it to another parent", |e, d, _| {
            Filesystem::rename(e, d, Path::new("/d"), Path::new("/other/d"))
        }),
        ("remove it", |e, d, _| e.remove(d, Path::new("/d"))),
    ];

    // Free inodes and blocks, and what the next flush would write.
    fn state(ext: &mut Ext) -> [usize; 4] {
        ext.recompute_free_counts();
        [
            ext.sb.free_inodes_count as usize,
            ext.sb.free_blocks_count as usize,
            ext.dirty_inodes.len(),
            ext.data_blocks.len(),
        ]
    }
    fn bytes(dev: &mut MemoryBackend) -> Vec<u8> {
        let mut all = vec![0u8; dev.total_size() as usize];
        dev.read_at(0, &mut all).unwrap();
        all
    }

    let (mut dev, dir) = inline_dir_volume();
    // The same volume, flushed by a handle that was asked for nothing (a
    // flush commits to the journal either way, which counts it).
    let mut control = MemoryBackend::from_bytes(bytes(&mut dev));
    let mut untouched = Ext::open(&mut control).unwrap();
    untouched.flush(&mut control).unwrap();
    let mut ext = Ext::open(&mut dev).unwrap();
    let before = state(&mut ext);
    for (what, op) in ops {
        let r = op(&mut ext, &mut dev, dir);
        assert!(r.is_err(), "{what}: not refused");
        assert_eq!(state(&mut ext), before, "{what}: left something staged");
        assert_inline_dir_refusal(r);
    }
    ext.flush(&mut dev).unwrap();
    assert!(
        bytes(&mut dev) == bytes(&mut control),
        "the flush wrote something a refused operation left"
    );
}

// ──────────── findings 4 / 5: uninit_bg flags, GDT_CSUM crc16 ────────────

/// Bitwise CRC-16 (reflected 0x8005), written independently of
/// `csum::crc16` so the descriptor test has a second opinion.
fn ref_crc16(mut crc: u16, data: &[u8]) -> u16 {
    for &b in data {
        for i in 0..8 {
            let bit = ((b >> i) & 1) as u16 ^ (crc & 1);
            crc >>= 1;
            if bit != 0 {
                crc ^= 0x8005u16.reverse_bits();
            }
        }
    }
    crc
}

/// Read the primary GDT bytes (all groups) from disk.
fn raw_gdt(ext: &Ext, dev: &mut MemoryBackend) -> Vec<u8> {
    let bs = ext.layout.block_size as u64;
    let off = if ext.layout.first_data_block == 1 {
        2 * bs
    } else {
        bs
    };
    let mut gdt = vec![0u8; ext.layout.gdt_blocks as usize * bs as usize];
    dev.read_at(off, &mut gdt).unwrap();
    gdt
}

/// An ext3 image with `uninit_bg` (RO_COMPAT_GDT_CSUM) but no
/// metadata_csum — the mke2fs default for years — must get CRC16
/// descriptor checksums and a correct `bg_itable_unused` on flush.
#[test]
fn gdt_csum_descriptors_are_stamped_with_crc16() {
    let mut dev = MemoryBackend::new(16 * 1024 * 1024);
    let opts = FormatOpts {
        kind: FsKind::Ext3,
        block_size: 1024,
        blocks_count: 16 * 1024,
        inodes_count: 256,
        uuid: [0x9B; 16],
        sparse_super: true,
        ..FormatOpts::default()
    };
    let ext = Ext::format_with(&mut dev, &opts).unwrap();
    assert_eq!(ext.layout.num_groups(), 2);
    // Turn on uninit_bg the way tune2fs would (feature bit only).
    let mut sb = vec![0u8; 1024];
    dev.read_at(1024, &mut sb).unwrap();
    let ro = u32::from_le_bytes(sb[100..104].try_into().unwrap());
    sb[100..104].copy_from_slice(&(ro | constants::feature::RO_COMPAT_GDT_CSUM).to_le_bytes());
    dev.write_at(1024, &sb).unwrap();

    let mut re = Ext::open(&mut dev).unwrap();
    for i in 0..5 {
        add_file(
            &mut re,
            &mut dev,
            INO_ROOT_DIR,
            format!("f{i}").as_bytes(),
            b"x",
        );
    }
    re.flush(&mut dev).unwrap();

    let gdt = raw_gdt(&re, &mut dev);
    let ipg = re.layout.inodes_per_group;
    for g in 0..re.layout.num_groups() as usize {
        let d = &gdt[g * 32..g * 32 + 32];
        let stored = u16::from_le_bytes(d[0x1E..0x20].try_into().unwrap());
        let c = ref_crc16(!0, &opts.uuid);
        let c = ref_crc16(c, &(g as u32).to_le_bytes());
        let want = ref_crc16(c, &d[..0x1E]);
        assert_eq!(stored, want, "group {g}: bg_checksum");
        let flags = u16::from_le_bytes(d[0x12..0x14].try_into().unwrap());
        assert_eq!(
            flags & 0x3,
            0,
            "group {g}: UNINIT flags must never be written"
        );
        // bg_itable_unused = inodes past the last used slot.
        let itable_unused = u16::from_le_bytes(d[0x1C..0x1E].try_into().unwrap()) as u32;
        let mut bm = vec![0u8; 1024];
        dev.read_at(re.layout.groups[g].inode_bitmap as u64 * 1024, &mut bm)
            .unwrap();
        let last_used = (0..ipg)
            .rev()
            .find(|&b| super::group::test_bit(&bm, b))
            .map_or(0, |b| b + 1);
        assert_eq!(
            itable_unused,
            ipg - last_used,
            "group {g}: bg_itable_unused"
        );
    }
    // Reopens cleanly and the files are there.
    let again = Ext::open(&mut dev).unwrap();
    assert_eq!(read_path(&again, &mut dev, "/f4"), b"x");
}

/// Reproduce mke2fs's lazy layout on a crate-formatted ext4 image: mark
/// group 2 BLOCK_UNINIT + INODE_UNINIT, clear INODE_ZEROED, and fill its
/// bitmap blocks and inode table with garbage. Opening must synthesise
/// the bitmaps from the layout, allocations must avoid the group's
/// metadata, the flush must clear the UNINIT flags, zero the inode-table
/// tail and set INODE_ZEROED.
#[test]
fn uninit_group_bitmaps_are_synthesised_and_flags_cleared() {
    let mut dev = MemoryBackend::new(32 * 1024 * 1024);
    let opts = FormatOpts {
        kind: FsKind::Ext4,
        block_size: 1024,
        blocks_count: 32 * 1024,
        inodes_count: 64, // 16 per group: group 0 has 6 usable, others 16
        journal_blocks: 1024,
        sparse_super: false, // every group carries an SB+GDT backup
        ..FormatOpts::default()
    };
    let ext = Ext::format_with(&mut dev, &opts).unwrap();
    assert_eq!(ext.layout.num_groups(), 4);
    let g2 = ext.layout.groups[2];
    assert!(g2.has_superblock);
    let bs = 1024u64;

    // Descriptor of group 2 lives at byte 2*32 of the GDT (block 2).
    let gdt_off = 2 * bs + 2 * 32;
    let mut d = vec![0u8; 32];
    dev.read_at(gdt_off, &mut d).unwrap();
    let flags = u16::from_le_bytes(d[0x12..0x14].try_into().unwrap());
    assert_ne!(
        flags & super::group::BG_INODE_ZEROED,
        0,
        "format marks tables zeroed"
    );
    let lazy = (flags | super::group::BG_BLOCK_UNINIT | super::group::BG_INODE_UNINIT)
        & !super::group::BG_INODE_ZEROED;
    d[0x12..0x14].copy_from_slice(&lazy.to_le_bytes());
    // itable_unused = everything (no inode ever used in this group).
    d[0x1C..0x1E].copy_from_slice(&16u16.to_le_bytes());
    dev.write_at(gdt_off, &d).unwrap();
    // Garbage in both bitmaps and the whole inode table.
    dev.write_at(g2.block_bitmap as u64 * bs, &[0xA5u8; 1024])
        .unwrap();
    dev.write_at(g2.inode_bitmap as u64 * bs, &[0xFFu8; 1024])
        .unwrap();
    let itb = ext.layout.inode_table_blocks as usize;
    dev.write_at(g2.inode_table as u64 * bs, &vec![0xEEu8; itb * 1024])
        .unwrap();

    let mut re = Ext::open(&mut dev).unwrap();
    let synth = &re.groups[2].block_bitmap;
    let meta_end = g2.data_start - g2.start_block;
    for bit in 0..meta_end {
        assert!(
            super::group::test_bit(synth, bit),
            "metadata bit {bit} of group 2 not marked in synthesised bitmap"
        );
    }
    assert!(
        !super::group::test_bit(synth, meta_end),
        "first data block must be free"
    );
    assert_eq!(
        re.groups[2].desc.flags & 0x3,
        0,
        "UNINIT flags dropped at open"
    );
    assert!(
        (0..16).all(|b| !super::group::test_bit(&re.groups[2].inode_bitmap, b)),
        "INODE_UNINIT group has no used inodes"
    );

    // 30 one-byte files exhaust groups 0/1's inodes and spill into group
    // 2; 20 × 1 MiB files push data allocation into group 2 as well.
    for i in 0..30 {
        add_file(
            &mut re,
            &mut dev,
            INO_ROOT_DIR,
            format!("s{i}").as_bytes(),
            b"s",
        );
    }
    let big = vec![0x42u8; 1024 * 1024];
    for i in 0..20 {
        add_file(
            &mut re,
            &mut dev,
            INO_ROOT_DIR,
            format!("b{i}").as_bytes(),
            &big,
        );
    }
    re.flush(&mut dev).unwrap();

    let again = Ext::open(&mut dev).unwrap();
    // Every data block of every file stays clear of group 2's metadata.
    let mut in_g2 = 0usize;
    let entries = again.list_inode(&mut dev, INO_ROOT_DIR).unwrap();
    for e in entries.iter().filter(|e| e.name.starts_with('b')) {
        let inode = again.read_inode(&mut dev, e.inode).unwrap();
        let n = inode.file_size().div_ceil(bs) as u32;
        for lb in 0..n {
            let phys = again.file_block(&mut dev, &inode, lb).unwrap();
            if phys >= g2.start_block && phys <= g2.end_block {
                in_g2 += 1;
                assert!(
                    phys >= g2.data_start,
                    "file {} block {phys} overlaps group 2 metadata (< {})",
                    e.name,
                    g2.data_start
                );
            }
        }
    }
    assert!(in_g2 > 0, "test must allocate data in group 2");
    let inodes_in_g2 = entries
        .iter()
        .filter(|e| e.inode > 32 && e.inode <= 48)
        .count();
    assert!(inodes_in_g2 > 0, "test must allocate inodes in group 2");
    for i in 0..30 {
        assert_eq!(read_path(&again, &mut dev, &format!("/s{i}")), b"s");
    }
    assert_eq!(read_path(&again, &mut dev, "/b19"), big);

    // On-disk descriptor: no UNINIT, INODE_ZEROED set, itable_unused sane.
    dev.read_at(gdt_off, &mut d).unwrap();
    let flags = u16::from_le_bytes(d[0x12..0x14].try_into().unwrap());
    assert_eq!(flags & 0x3, 0, "UNINIT flags written back");
    assert_ne!(
        flags & super::group::BG_INODE_ZEROED,
        0,
        "INODE_ZEROED not set"
    );
    let itable_unused = u16::from_le_bytes(d[0x1C..0x1E].try_into().unwrap()) as usize;
    assert_eq!(itable_unused, 16 - inodes_in_g2);
    // The inode bitmap no longer holds the 0xFF garbage.
    let mut ibm = vec![0u8; 1024];
    dev.read_at(g2.inode_bitmap as u64 * bs, &mut ibm).unwrap();
    let used_bits = (0..16u32)
        .filter(|&b| super::group::test_bit(&ibm, b))
        .count();
    assert_eq!(used_bits, inodes_in_g2);
    // The inode table beyond the used inodes was zeroed (no 0xEE left).
    let mut table = vec![0u8; itb * 1024];
    dev.read_at(g2.inode_table as u64 * bs, &mut table).unwrap();
    let used_bytes = inodes_in_g2 * 128;
    assert!(
        table[used_bytes..].iter().all(|&b| b == 0),
        "never-zeroed inode-table tail still holds garbage"
    );
    assert!(
        table[..used_bytes].iter().any(|&b| b != 0xEE),
        "live inodes were written"
    );
}

// ─────────────────── finding 2: superblock raw carry ───────────────────

/// Patch unmodelled superblock fields directly on the device, open,
/// mutate, flush, and verify they survive in the primary and backups.
#[test]
fn flush_preserves_unmodelled_superblock_fields() {
    // 1 KiB blocks → 8192 blocks per group → two groups, so group 1
    // carries a superblock backup we can inspect too.
    let mut dev = MemoryBackend::new(16 * 1024 * 1024);
    let opts = FormatOpts {
        kind: FsKind::Ext4,
        block_size: 1024,
        blocks_count: 16 * 1024,
        inodes_count: 256,
        sparse_super: true,
        ..FormatOpts::default()
    };
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"a", b"a");
    ext.flush(&mut dev).unwrap();

    // Patch: s_hash_seed (0xEC), s_reserved_gdt_blocks (0xCE — keep 0
    // here so the layout is unchanged, patch s_mmp_block instead),
    // s_mmp_block (0x1D0), s_usr_quota_inum (0x240), s_jnl_blocks[0]
    // (0x10C), s_last_orphan (0xE8).
    let mut sb = vec![0u8; 1024];
    dev.read_at(1024, &mut sb).unwrap();
    sb[0xEC..0xFC].copy_from_slice(&[0x5A; 16]);
    sb[0x1D0..0x1D8].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
    sb[0x240..0x244].copy_from_slice(&3u32.to_le_bytes());
    sb[0x10C..0x110].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    sb[0xE8..0xEC].copy_from_slice(&77u32.to_le_bytes());
    // Re-stamp the metadata_csum superblock checksum.
    let c = super::csum::superblock(&sb);
    sb[1020..1024].copy_from_slice(&c.to_le_bytes());
    dev.write_at(1024, &sb).unwrap();

    let mut re = Ext::open(&mut dev).unwrap();
    assert_eq!(re.sb.hash_seed, [0x5A; 16]);
    add_file(&mut re, &mut dev, INO_ROOT_DIR, b"b", b"bb");
    re.flush(&mut dev).unwrap();

    let mut after = vec![0u8; 1024];
    dev.read_at(1024, &mut after).unwrap();
    assert_eq!(&after[0xEC..0xFC], &[0x5A; 16], "s_hash_seed lost");
    assert_eq!(
        &after[0x1D0..0x1D8],
        &0x0102_0304_0506_0708u64.to_le_bytes(),
        "s_mmp_block lost"
    );
    assert_eq!(
        &after[0x240..0x244],
        &3u32.to_le_bytes(),
        "quota inode lost"
    );
    assert_eq!(
        &after[0x10C..0x110],
        &0xDEAD_BEEFu32.to_le_bytes(),
        "s_jnl_blocks lost"
    );
    assert_eq!(
        &after[0xE8..0xEC],
        &77u32.to_le_bytes(),
        "s_last_orphan lost"
    );
    // Modelled counters were still updated.
    let free_after = u32::from_le_bytes(after[12..16].try_into().unwrap());
    assert_eq!(free_after, re.sb.free_blocks_count);
    // Checksum is valid so the image still opens.
    let again = Ext::open(&mut dev).unwrap();
    assert_eq!(again.sb.hash_seed, [0x5A; 16]);
    // Backup superblock in group 1 carries the same unmodelled bytes.
    let g1 = again.layout.groups[1];
    assert!(g1.has_superblock);
    let mut backup = vec![0u8; 1024];
    dev.read_at(g1.start_block as u64 * 1024, &mut backup)
        .unwrap();
    assert_eq!(&backup[0xEC..0xFC], &[0x5A; 16]);
    assert_eq!(
        &backup[0x1D0..0x1D8],
        &0x0102_0304_0506_0708u64.to_le_bytes()
    );
    let _ = constants::SUPERBLOCK_OFFSET;
}

// ───────── finding 11: fast symlinks that carry an xattr block ─────────

/// A short symlink keeps its target in `i_block` even when an external
/// xattr block bumps `i_blocks` — the kernel's test is
/// `i_blocks - ea_blocks == 0`, not `i_blocks == 0`. Reading such a
/// symlink used to take the slow path and return the xattr block's
/// bytes instead of the target.
#[test]
fn fast_symlink_with_xattr_block_still_reads_from_i_block() {
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    let ino = ext
        .add_symlink_to(
            &mut dev,
            INO_ROOT_DIR,
            b"link",
            b"../target/of/the/symlink",
            FileMeta::with_mode(0o777),
        )
        .unwrap();
    ext.set_xattrs(
        &mut dev,
        ino,
        &[super::xattr::Xattr {
            name: "user.tag".into(),
            value: b"value".to_vec(),
        }],
    )
    .unwrap();
    ext.flush(&mut dev).unwrap();

    let re = Ext::open(&mut dev).unwrap();
    let inode = re.read_inode(&mut dev, ino).unwrap();
    assert_ne!(inode.file_acl, 0, "test needs an external xattr block");
    assert_ne!(inode.blocks_512, 0, "xattr block must be charged");
    assert_eq!(
        re.read_symlink_target(&mut dev, ino).unwrap(),
        "../target/of/the/symlink"
    );
}

// ───────────── finding 12: unwritten (preallocated) extents ─────────────

/// Flip the first inline leaf extent of `ino` to "unwritten" by adding
/// the 32768 bias to its `ee_len`, the way `fallocate(2)` leaves a
/// preallocated range. `i_block` starts at offset 40 of the inode; the
/// extent header is 12 bytes, so the first leaf record's `ee_len` sits
/// at 40 + 12 + 4 = 56.
fn mark_first_extent_unwritten(ext: &Ext, dev: &mut MemoryBackend, ino: u32) -> u16 {
    let ipg = ext.layout.inodes_per_group;
    let g = ((ino - 1) / ipg) as usize;
    let idx = (ino - 1) % ipg;
    let bs = ext.layout.block_size as u64;
    let isz = ext.layout.inode_size as u64;
    let off = ext.layout.groups[g].inode_table as u64 * bs + idx as u64 * isz;
    let mut len = [0u8; 2];
    dev.read_at(off + 56, &mut len).unwrap();
    let len = u16::from_le_bytes(len);
    assert!(len > 0 && len <= super::extent::MAX_LEN_PER_EXTENT);
    dev.write_at(
        off + 56,
        &(len + super::extent::MAX_LEN_PER_EXTENT).to_le_bytes(),
    )
    .unwrap();
    len
}

/// `ee_len > 32768` marks a preallocated-but-never-written extent.
/// The kernel serves zeroes for it; we used to hand back whatever the
/// physical blocks still contained — i.e. another file's freed data.
#[test]
fn unwritten_extent_reads_as_zeroes() {
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    let body = vec![0xA7u8; 3 * 4096];
    let ino = add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"prealloc", &body);
    ext.flush(&mut dev).unwrap();
    let len = mark_first_extent_unwritten(&ext, &mut dev, ino);
    assert_eq!(len, 3);

    let re = Ext::open(&mut dev).unwrap();
    assert_eq!(read_path(&re, &mut dev, "/prealloc"), vec![0u8; 3 * 4096]);
}

/// Writing into an unwritten extent must split it and mark the written
/// block initialized (`ext4_split_extent_at`). Otherwise the bytes land
/// on disk but Linux keeps reporting zeroes for the whole range.
#[test]
fn writing_into_an_unwritten_extent_initialises_it() {
    use crate::fs::{Filesystem, OpenFlags};
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    let body = vec![0xA7u8; 3 * 4096];
    let ino = add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"prealloc", &body);
    ext.flush(&mut dev).unwrap();
    mark_first_extent_unwritten(&ext, &mut dev, ino);

    let mut re = Ext::open(&mut dev).unwrap();
    {
        use std::io::{Seek as _, SeekFrom, Write as _};
        let mut h = re
            .open_file_rw(
                &mut dev,
                std::path::Path::new("/prealloc"),
                OpenFlags::default(),
                None,
            )
            .unwrap();
        h.seek(SeekFrom::Start(4096)).unwrap();
        h.write_all(b"hello").unwrap();
        h.flush().unwrap();
    }
    re.flush(&mut dev).unwrap();

    let re2 = Ext::open(&mut dev).unwrap();
    let got = read_path(&re2, &mut dev, "/prealloc");
    assert_eq!(got.len(), 3 * 4096);
    let mut want = vec![0u8; 3 * 4096];
    want[4096..4096 + 5].copy_from_slice(b"hello");
    assert_eq!(got, want, "only the written block may become visible");

    // The middle block is now its own initialized extent; the head and
    // tail must still be unwritten.
    let inode = re2.read_inode(&mut dev, ino).unwrap();
    let iblock = super::extent::iblock_to_bytes(&inode.block);
    let (_, runs) = super::extent::decode_depth0_iblock(&iblock).unwrap();
    assert_eq!(runs.len(), 3, "{runs:?}");
    assert!(runs[0].is_unwritten() && runs[0].actual_len() == 1);
    assert!(!runs[1].is_unwritten() && runs[1].actual_len() == 1);
    assert!(runs[2].is_unwritten() && runs[2].actual_len() == 1);
}

// ─────────────────── finding 10: INCOMPAT_META_BG ───────────────────

/// `use_64bit` used to also advertise `INCOMPAT_META_BG`, which tells
/// the kernel the group descriptors are scattered across meta block
/// groups. Ours are in one contiguous table after the superblock, so
/// the flag made the image unreadable.
///
/// An image that really does carry meta_bg is read through its own
/// layout now (see `meta_bg_image_reads_and_writes` in the e2fsprogs
/// tests for a two-meta-group volume). With a single group the meta_bg
/// location of GDT block 0 — just past group 0's superblock — is the
/// classic one, so flipping the bit on must leave the image readable.
#[test]
fn meta_bg_is_never_emitted_and_is_read_when_present() {
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let opts = FormatOpts {
        use_64bit: true,
        ..ext4_opts()
    };
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"f", b"meta");
    ext.flush(&mut dev).unwrap();
    assert_eq!(
        ext.sb.feature_incompat & constants::feature::INCOMPAT_META_BG,
        0
    );
    Ext::open(&mut dev).expect("a 64bit image without meta_bg reopens");

    // Force the bit on (s_first_meta_bg stays 0: every GDT block is in
    // a meta group) and re-stamp the checksum the way the kernel would.
    let mut sb_buf = [0u8; constants::SUPERBLOCK_SIZE];
    dev.read_at(constants::SUPERBLOCK_OFFSET, &mut sb_buf)
        .unwrap();
    let incompat = u32::from_le_bytes(sb_buf[0x60..0x64].try_into().unwrap());
    sb_buf[0x60..0x64]
        .copy_from_slice(&(incompat | constants::feature::INCOMPAT_META_BG).to_le_bytes());
    let csum = super::csum::superblock(&sb_buf);
    sb_buf[1020..1024].copy_from_slice(&csum.to_le_bytes());
    dev.write_at(constants::SUPERBLOCK_OFFSET, &sb_buf).unwrap();
    let re = Ext::open(&mut dev).expect("meta_bg image opens");
    assert_eq!(re.layout.first_meta_bg, Some(0));
    assert_eq!(re.layout.gdt_block_locations(0), vec![1]);
    assert_eq!(read_path(&re, &mut dev, "/f"), b"meta");
}

// ─────────── directory blocks the kernel's ext2 driver writes ───────────

/// The old ext2 driver knows nothing of htree: it ignores
/// `EXT2_INDEX_FL` and, looking for room in an indexed directory's
/// block 0, finds the `..` entry of the dx_root spanning the block and
/// splits it, writing a real entry over the index. The reader used to
/// walk only the 24-byte `.` / `..` façade of block 0 and so never saw
/// such an entry. Reproduce that split by hand and look the name up.
#[test]
fn entries_an_ext2_driver_put_in_a_dx_root_block_are_listed() {
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    // `add_dir_indexed` builds htrees on ext4 only; the reader does not
    // care which kind wrote the block.
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    let names: Vec<String> = (0..64).map(|i| format!("name_{i:04}")).collect();
    let refs: Vec<&[u8]> = names.iter().map(|n| n.as_bytes()).collect();
    let dir = ext
        .add_dir_indexed(
            &mut dev,
            INO_ROOT_DIR,
            b"idx",
            FileMeta::with_mode(0o755),
            &refs,
        )
        .unwrap();
    for n in &names {
        add_file(&mut ext, &mut dev, dir, n.as_bytes(), n.as_bytes());
    }
    let target = add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"t", b"linked");
    ext.flush(&mut dev).unwrap();

    let dir_inode = ext.read_inode(&mut dev, dir).unwrap();
    assert_ne!(
        dir_inode.flags & constants::EXT4_INDEX_FL,
        0,
        "idx must be indexed"
    );
    let bs = ext.layout.block_size as u64;
    let blk0 = ext.file_block(&mut dev, &dir_inode, 0).unwrap() as u64;
    let mut block = vec![0u8; bs as usize];
    dev.read_at(blk0 * bs, &mut block).unwrap();
    // `..` at offset 12: shrink it to its own 12 bytes and put an entry
    // for `t` named "ext2_added" in the space it gave up.
    block[16..18].copy_from_slice(&12u16.to_le_bytes());
    let name = b"ext2_added";
    block[24..28].copy_from_slice(&target.to_le_bytes());
    block[28..30].copy_from_slice(&((bs - 24) as u16).to_le_bytes());
    block[30] = name.len() as u8;
    block[31] = constants::DENT_REG;
    block[32..32 + name.len()].copy_from_slice(name);
    dev.write_at(blk0 * bs, &block).unwrap();

    let re = Ext::open(&mut dev).unwrap();
    let listed: Vec<String> = re
        .list_inode(&mut dev, dir)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(listed.contains(&"ext2_added".to_string()), "{listed:?}");
    assert_eq!(read_path(&re, &mut dev, "/idx/ext2_added"), b"linked");
}

// ─────────── finding 6: HTree hash seed, signedness, version ───────────

/// `dx_root_info.hash_version = 1` means "half-MD4"; whether the
/// kernel then uses the *signed* or *unsigned* variant comes from
/// `s_flags`. We emit the unsigned hash, so the superblock has to say
/// `EXT2_FLAGS_UNSIGNED_HASH` — otherwise an x86 kernel (signed
/// `char`) stamps `EXT2_FLAGS_SIGNED_HASH` on first mount and can no
/// longer find indexed names containing a byte ≥ 0x80.
#[test]
fn ext4_superblock_declares_the_unsigned_htree_hash() {
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    ext.flush(&mut dev).unwrap();
    let re = Ext::open(&mut dev).unwrap();
    assert_ne!(
        re.sb.flags & super::superblock::FLAGS_UNSIGNED_HASH,
        0,
        "EXT2_FLAGS_UNSIGNED_HASH must be set"
    );
    assert_eq!(re.sb.flags & super::superblock::FLAGS_SIGNED_HASH, 0);
    assert_eq!(re.sb.def_hash_version, super::htree::DX_HASH_HALF_MD4);
    assert!(re.htree_hash_unsigned());
}

/// The signed and unsigned half-MD4 variants agree on ASCII and
/// diverge on bytes ≥ 0x80 — which is exactly why the filesystem has
/// to declare which one it means.
#[test]
fn signed_and_unsigned_half_md4_differ_on_high_bytes() {
    let seed = [0u8; 16];
    let ascii = b"entry_0000";
    assert_eq!(
        super::htree::half_md4_hash_with(ascii, &seed, true),
        super::htree::half_md4_hash_with(ascii, &seed, false)
    );
    let high = b"caf\xc3\xa9";
    assert_ne!(
        super::htree::half_md4_hash_with(high, &seed, true),
        super::htree::half_md4_hash_with(high, &seed, false)
    );
}

/// `__ext4fs_dirhash` seeds the MD4 state from `s_hash_seed`, but only
/// when all four words are non-zero. A seed with any zero word must
/// fall back to the MD4 IV.
#[test]
fn hash_seed_is_honoured_only_when_fully_non_zero() {
    let zero = [0u8; 16];
    let full = [0x11u8; 16];
    let mut partial = [0x11u8; 16];
    partial[4..8].fill(0);

    assert_eq!(
        super::htree::hash_seed_words(&zero),
        super::htree::hash_seed_words(&partial),
        "a partially-zero seed falls back to the IV"
    );
    assert_ne!(
        super::htree::half_md4_hash_with(b"name", &zero, true),
        super::htree::half_md4_hash_with(b"name", &full, true),
        "a full seed must actually change the hash"
    );
}

/// An indexed directory built on a filesystem with a real
/// `s_hash_seed` must be routed with that seed. Formatting can't
/// produce one (we leave it zero, like a default mke2fs would not),
/// so patch it in before building the index and check that lookups
/// still find every name after a reopen.
#[test]
fn indexed_dir_round_trips_under_a_non_zero_hash_seed() {
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    ext.sb.hash_seed = *b"\x9fseed-for-htree\x21";
    let names: Vec<String> = (0..64).map(|i| format!("name_{i:04}")).collect();
    let refs: Vec<&[u8]> = names.iter().map(|n| n.as_bytes()).collect();
    let dir = ext
        .add_dir_indexed(
            &mut dev,
            INO_ROOT_DIR,
            b"idx",
            FileMeta::with_mode(0o755),
            &refs,
        )
        .unwrap();
    for n in &names {
        add_file(&mut ext, &mut dev, dir, n.as_bytes(), n.as_bytes());
    }
    ext.flush(&mut dev).unwrap();

    let re = Ext::open(&mut dev).unwrap();
    assert_eq!(re.sb.hash_seed, *b"\x9fseed-for-htree\x21");
    let listed: Vec<String> = re
        .list_inode(&mut dev, dir)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    for n in &names {
        assert!(listed.contains(n), "{n} missing from {listed:?}");
    }
    for n in &names {
        assert_eq!(read_path(&re, &mut dev, &format!("/idx/{n}")), n.as_bytes());
    }
}

/// Routing a new entry into an index whose `hash_version` isn't
/// half-MD4 would file it into a leaf no reader consults. Refuse.
#[test]
fn routing_into_a_non_half_md4_index_is_refused() {
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    let names: Vec<String> = (0..64).map(|i| format!("name_{i:04}")).collect();
    let refs: Vec<&[u8]> = names.iter().map(|n| n.as_bytes()).collect();
    let dir = ext
        .add_dir_indexed(
            &mut dev,
            INO_ROOT_DIR,
            b"idx",
            FileMeta::with_mode(0o755),
            &refs,
        )
        .unwrap();
    ext.flush(&mut dev).unwrap();

    // dx_root sits in the directory's logical block 0;
    // dx_root_info.hash_version is byte 28. Force it to TEA.
    let mut re = Ext::open(&mut dev).unwrap();
    let inode = re.read_inode(&mut dev, dir).unwrap();
    let blk = re.file_block(&mut dev, &inode, 0).unwrap();
    let bs = re.layout.block_size as u64;
    dev.write_at(blk as u64 * bs + 28, &[super::htree::DX_HASH_TEA])
        .unwrap();

    let err = re
        .add_file_to_streaming(
            &mut dev,
            dir,
            b"name_0000",
            &mut std::io::Cursor::new(Vec::new()),
            0,
            FileMeta::with_mode(0o644),
        )
        .unwrap_err();
    assert!(matches!(err, crate::Error::Unsupported(_)), "{err:?}");
}

/// Leaves are not split, so a name routed to a full HTree leaf is
/// refused. It must be refused before anything is allocated or
/// written: a file's data and a slow symlink's target used to land on
/// free blocks first, and a device node or hard link left a staged
/// inode (or link count) behind.
#[test]
fn a_create_into_a_full_htree_leaf_writes_nothing() {
    use crate::fs::DeviceKind;
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    let names: Vec<String> = (0..4).map(|i| format!("name_{i:04}")).collect();
    let refs: Vec<&[u8]> = names.iter().map(|n| n.as_bytes()).collect();
    let dir = ext
        .add_dir_indexed(
            &mut dev,
            INO_ROOT_DIR,
            b"idx",
            FileMeta::with_mode(0o755),
            &refs,
        )
        .unwrap();
    let target = add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"target", b"t");
    // One leaf: every name routes to it. Fill it with long names.
    let long = |i: usize| format!("{i:04}{}", "x".repeat(240)).into_bytes();
    let mut i = 0;
    let full_name = loop {
        let name = long(i);
        match ext.add_file_to_streaming(
            &mut dev,
            dir,
            &name,
            &mut std::io::Cursor::new(Vec::new()),
            0,
            FileMeta::with_mode(0o644),
        ) {
            Ok(_) => i += 1,
            Err(crate::Error::Unsupported(m)) if m.contains("full") => break name,
            Err(e) => panic!("unexpected error: {e:?}"),
        }
        assert!(i < 64, "the leaf never filled");
    };
    ext.flush(&mut dev).unwrap();

    let mut ext = Ext::open(&mut dev).unwrap();
    let before = dev.as_slice().to_vec();
    let links_before = ext.read_inode(&mut dev, target).unwrap().links_count;
    let body = vec![0xA5u8; 3 * 4096];
    let err = ext
        .add_file_to_streaming(
            &mut dev,
            dir,
            &full_name,
            &mut std::io::Cursor::new(body.clone()),
            body.len() as u64,
            FileMeta::with_mode(0o644),
        )
        .unwrap_err();
    assert!(matches!(err, crate::Error::Unsupported(_)), "{err:?}");
    let err = ext
        .add_symlink_to(
            &mut dev,
            dir,
            &full_name,
            &[b'L'; 100],
            FileMeta::with_mode(0o777),
        )
        .unwrap_err();
    assert!(matches!(err, crate::Error::Unsupported(_)), "{err:?}");
    let err = ext
        .add_device_to(
            &mut dev,
            dir,
            &full_name,
            DeviceKind::Fifo,
            0,
            0,
            FileMeta::with_mode(0o644),
        )
        .unwrap_err();
    assert!(matches!(err, crate::Error::Unsupported(_)), "{err:?}");
    let err = ext
        .add_link_to(&mut dev, dir, &full_name, target)
        .unwrap_err();
    assert!(matches!(err, crate::Error::Unsupported(_)), "{err:?}");
    assert!(
        dev.as_slice() == before.as_slice(),
        "a refused create wrote to the device"
    );

    // Nothing was staged either: the next flush leaves the counts alone.
    ext.flush(&mut dev).unwrap();
    let re = Ext::open(&mut dev).unwrap();
    let orig = Ext::open(&mut MemoryBackend::from_bytes(before)).unwrap();
    assert_eq!(re.sb.free_blocks_count, orig.sb.free_blocks_count);
    assert_eq!(re.sb.free_inodes_count, orig.sb.free_inodes_count);
    assert_eq!(
        re.read_inode(&mut dev, target).unwrap().links_count,
        links_before
    );
}

// ────────────── finding 7: free_inode_blocks completeness ──────────────

/// Number of blocks marked in-use across every group bitmap.
fn used_block_count(ext: &Ext) -> u32 {
    let mut n = 0;
    for (gi, g) in ext.layout.groups.iter().enumerate() {
        let blocks = g.end_block - g.start_block + 1;
        for bit in 0..blocks {
            if super::group::test_bit(&ext.groups[gi].block_bitmap, bit) {
                n += 1;
            }
        }
    }
    n
}

/// Removing a file must give every block it owned back: the data
/// blocks, the extent tree's index and leaf nodes, and the external
/// xattr block. A depth >= 1 extent tree used to leak all of its tree
/// blocks, and `file_acl` was never freed at all.
#[test]
fn removing_a_file_frees_its_tree_blocks_and_xattr_block() {
    use crate::fs::{Filesystem, OpenFlags};
    use std::io::{Seek as _, SeekFrom, Write as _};

    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let opts = FormatOpts {
        block_size: 1024,
        blocks_count: 32 * 1024,
        ..ext4_opts()
    };
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    ext.flush(&mut dev).unwrap();
    let baseline = used_block_count(&ext);

    let ino = add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"deep", b"");
    ext.set_xattrs(
        &mut dev,
        ino,
        &[super::xattr::Xattr {
            name: "user.k".into(),
            value: vec![7; 64],
        }],
    )
    .unwrap();
    ext.flush(&mut dev).unwrap();
    let with_file = used_block_count(&ext);

    // Sparse single-block writes with a gap between them: the runs
    // can't coalesce, so the leaf count spills the tree out of
    // `i_block` into on-disk index and leaf nodes.
    {
        let mut h = ext
            .open_file_rw(
                &mut dev,
                std::path::Path::new("/deep"),
                OpenFlags::default(),
                None,
            )
            .unwrap();
        for i in 0..400u64 {
            h.seek(SeekFrom::Start(i * 1024 * 8)).unwrap();
            h.write_all(b"X").unwrap();
        }
        h.flush().unwrap();
    }
    ext.flush(&mut dev).unwrap();

    let mut re = Ext::open(&mut dev).unwrap();
    let inode = re.read_inode(&mut dev, ino).unwrap();
    assert_ne!(inode.file_acl, 0, "test needs an external xattr block");
    let iblock = super::extent::iblock_to_bytes(&inode.block);
    assert!(
        super::extent::decode_header(&iblock[..12]).unwrap().depth >= 1,
        "test needs a depth >= 1 extent tree"
    );
    assert!(
        used_block_count(&re) > with_file,
        "the sparse writes must have allocated blocks"
    );

    re.remove_path(&mut dev, "/deep").unwrap();
    re.flush(&mut dev).unwrap();
    let after = Ext::open(&mut dev).unwrap();
    assert_eq!(
        used_block_count(&after),
        baseline,
        "removing the file must return every block it owned \
         (data, extent-tree nodes and the xattr block)"
    );
}

/// A fast symlink, an inline-data file and a device node all keep
/// something other than block pointers in `i_block`. Removing them
/// must not hand those words to `free_block` — that clears bitmap bits
/// belonging to live files.
#[test]
fn removing_inodes_without_a_block_map_frees_nothing_foreign() {
    use crate::fs::DeviceKind;
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let opts = FormatOpts {
        inode_size: 256,
        inline_data: true,
        ..ext4_opts()
    };
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    // Live files whose blocks must survive.
    let keep: Vec<(String, Vec<u8>)> = (0..8)
        .map(|i| (format!("keep{i}"), vec![0xB0 + i as u8; 8192]))
        .collect();
    for (n, b) in &keep {
        add_file(&mut ext, &mut dev, INO_ROOT_DIR, n.as_bytes(), b);
    }

    // A fast symlink carrying an xattr block: `i_block` holds the
    // target text, and `i_blocks` is non-zero because of the xattr.
    let link = ext
        .add_symlink_to(
            &mut dev,
            INO_ROOT_DIR,
            b"lnk",
            b"keep0",
            FileMeta::with_mode(0o777),
        )
        .unwrap();
    ext.set_xattrs(
        &mut dev,
        link,
        &[super::xattr::Xattr {
            name: "user.k".into(),
            value: vec![3; 32],
        }],
    )
    .unwrap();
    // An inline-data file: `i_block` holds the body.
    add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"tiny", b"inline body");
    // A device node: `i_block[0..2]` holds rdev.
    ext.add_device_to(
        &mut dev,
        INO_ROOT_DIR,
        b"nod",
        DeviceKind::Char,
        0xFE,
        0x2A,
        FileMeta::with_mode(0o600),
    )
    .unwrap();
    ext.flush(&mut dev).unwrap();

    let mut re = Ext::open(&mut dev).unwrap();
    let before = used_block_count(&re);
    re.remove_path(&mut dev, "/lnk").unwrap();
    re.remove_path(&mut dev, "/tiny").unwrap();
    re.remove_path(&mut dev, "/nod").unwrap();
    re.flush(&mut dev).unwrap();

    let after = Ext::open(&mut dev).unwrap();
    // Only the symlink's xattr block should have come back.
    assert_eq!(used_block_count(&after), before - 1);
    for (n, b) in &keep {
        assert_eq!(&read_path(&after, &mut dev, &format!("/{n}")), b);
    }
}

/// Creating a file, removing it and creating another in the same
/// session reuses the freed inode number (that is the point of
/// `alloc_inode`'s bitmap scan). The staged-inode list must then hold
/// one entry for that number, not the zeroed tombstone `remove` left
/// behind followed by the new inode — the linear scans over
/// `self.inodes` find the first match, so the new file read back as
/// "not a regular file".
#[test]
fn reusing_a_freed_inode_replaces_its_staged_tombstone() {
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    let first = add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"f.txt", b"first");
    ext.remove_path(&mut dev, "/f.txt").unwrap();
    let second = add_file(
        &mut ext,
        &mut dev,
        INO_ROOT_DIR,
        b"f.txt",
        b"second-and-longer",
    );
    assert_eq!(first, second, "the freed inode should be reused");
    assert_eq!(read_path(&ext, &mut dev, "/f.txt"), b"second-and-longer");
    ext.flush(&mut dev).unwrap();
    let re = Ext::open(&mut dev).unwrap();
    assert_eq!(read_path(&re, &mut dev, "/f.txt"), b"second-and-longer");
}

// ─────────── finding 15: flushing over an unreplayed journal ───────────

/// `commit_journal_and_checkpoint` always lays its transaction down at
/// `s_first` and then stamps the journal clean. On an image whose log
/// still holds committed-but-uncheckpointed transactions (`s_start !=
/// 0`) that destroys the records *and* abandons the half-applied
/// metadata they were going to repair. Refuse instead; the caller is
/// expected to run `replay_pending_journal` first, which is what the
/// CLI, the repack path and `open_file_rw` all do.
#[test]
fn flush_refuses_to_clobber_an_unreplayed_journal() {
    let opts = FormatOpts {
        kind: FsKind::Ext3,
        journal_blocks: 1024,
        ..ext4_opts()
    };
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"a", b"aaaa");
    ext.flush(&mut dev).unwrap();

    // Mark the journal dirty (`s_start = s_first`, both big-endian in
    // the JBD2 superblock) and drop a sentinel into the first log slot.
    let re = Ext::open(&mut dev).unwrap();
    let bs = re.layout.block_size as u64;
    let jinode = re.read_inode(&mut dev, re.sb.journal_inum).unwrap();
    let jsb_phys = re.file_block(&mut dev, &jinode, 0).unwrap() as u64;
    let mut jsb = vec![0u8; bs as usize];
    dev.read_at(jsb_phys * bs, &mut jsb).unwrap();
    let first = u32::from_be_bytes(jsb[20..24].try_into().unwrap());
    jsb[28..32].copy_from_slice(&first.to_be_bytes());
    dev.write_at(jsb_phys * bs, &jsb).unwrap();
    let log_phys = re.file_block(&mut dev, &jinode, first).unwrap() as u64;
    let sentinel = vec![0xD7u8; bs as usize];
    dev.write_at(log_phys * bs, &sentinel).unwrap();

    let mut re = Ext::open(&mut dev).unwrap();
    add_file(&mut re, &mut dev, INO_ROOT_DIR, b"b", b"bbbb");
    let err = re.flush(&mut dev).unwrap_err();
    assert!(matches!(err, crate::Error::InvalidImage(_)), "{err:?}");

    let mut back = vec![0u8; bs as usize];
    dev.read_at(log_phys * bs, &mut back).unwrap();
    assert_eq!(back, sentinel, "the unreplayed log must be left intact");
}

/// The same dirty journal, recovered first: its log holds no committed
/// transaction (the first slot is not a journal block), so there is
/// nothing to replay, but `replay_pending_journal` must still mark it
/// clean. Left pending, the refusal above would hit every later flush.
#[test]
fn replay_marks_a_log_with_no_committed_transaction_clean() {
    let opts = FormatOpts {
        kind: FsKind::Ext3,
        journal_blocks: 1024,
        ..ext4_opts()
    };
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"a", b"aaaa");
    ext.flush(&mut dev).unwrap();

    let re = Ext::open(&mut dev).unwrap();
    let bs = re.layout.block_size as u64;
    let jinode = re.read_inode(&mut dev, re.sb.journal_inum).unwrap();
    let jsb_phys = re.file_block(&mut dev, &jinode, 0).unwrap() as u64;
    let mut jsb = vec![0u8; bs as usize];
    dev.read_at(jsb_phys * bs, &mut jsb).unwrap();
    let first = u32::from_be_bytes(jsb[20..24].try_into().unwrap());
    let sequence = u32::from_be_bytes(jsb[24..28].try_into().unwrap());
    jsb[28..32].copy_from_slice(&first.to_be_bytes());
    dev.write_at(jsb_phys * bs, &jsb).unwrap();
    let log_phys = re.file_block(&mut dev, &jinode, first).unwrap() as u64;
    let sentinel = vec![0xD7u8; bs as usize];
    dev.write_at(log_phys * bs, &sentinel).unwrap();

    let mut re = Ext::open(&mut dev).unwrap();
    assert!(
        !re.replay_pending_journal(&mut dev).unwrap(),
        "nothing to replay"
    );
    dev.read_at(jsb_phys * bs, &mut jsb).unwrap();
    let start = u32::from_be_bytes(jsb[28..32].try_into().unwrap());
    let next = u32::from_be_bytes(jsb[24..28].try_into().unwrap());
    assert_eq!(start, 0, "the log is marked clean");
    assert_eq!(next, sequence.wrapping_add(1));

    add_file(&mut re, &mut dev, INO_ROOT_DIR, b"b", b"bbbb");
    re.flush(&mut dev).unwrap();
    let back = Ext::open(&mut dev).unwrap();
    assert_eq!(read_path(&back, &mut dev, "/b"), b"bbbb");
}

/// A device whose reads touching the byte range `bytes` fail.
pub(super) struct FailRead<B = MemoryBackend> {
    pub(super) inner: B,
    pub(super) bytes: std::ops::Range<u64>,
}

impl<B: BlockDevice> std::io::Read for FailRead<B> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}
impl<B: BlockDevice> std::io::Write for FailRead<B> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
impl<B: BlockDevice> std::io::Seek for FailRead<B> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}
impl<B: BlockDevice> BlockDevice for FailRead<B> {
    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }
    fn total_size(&self) -> u64 {
        self.inner.total_size()
    }
    fn sync(&mut self) -> crate::Result<()> {
        self.inner.sync()
    }
    fn can_grow(&self) -> bool {
        self.inner.can_grow()
    }
    fn grow_to(&mut self, new_size: u64) -> crate::Result<()> {
        self.inner.grow_to(new_size)
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> crate::Result<()> {
        if offset < self.bytes.end && offset + buf.len() as u64 > self.bytes.start {
            return Err(crate::Error::Io(std::io::Error::other(
                "injected read error",
            )));
        }
        self.inner.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, buf: &[u8]) -> crate::Result<()> {
        self.inner.write_at(offset, buf)
    }
}

/// Call everything that changes a volume on `ext`, a handle whose
/// re-read after a replay failed, and return the calls that were not
/// refused for that reason, and whether the device was written to or a
/// change staged. `path` names a regular file.
pub(super) fn changes_not_refused_as_stale(
    ext: &mut Ext,
    dev: &mut dyn BlockDevice,
    path: &str,
) -> Vec<String> {
    use super::{DeviceKind, FileSource, RootDevs, extjournal, xattr::Xattr};
    let contents = |dev: &mut dyn BlockDevice| {
        let mut all = vec![0u8; dev.total_size() as usize];
        dev.read_at(0, &mut all).unwrap();
        all
    };
    let before = contents(dev);
    let dir = tempfile::tempdir().unwrap();
    let jpath = dir.path().join("journal");
    let jdev = || Box::new(MemoryBackend::new(1 << 20));
    let ino = ext.path_to_inode(dev, path).unwrap();
    let (top, m) = (INO_ROOT_DIR, FileMeta::with_mode(0o755));
    let attrs = [Xattr {
        name: "user.a".into(),
        value: b"v".to_vec(),
    }];

    let mut accepted = Vec::new();
    let mut check = |name: &str, r: crate::Result<()>| match r {
        Err(e) if e.to_string().contains("open the volume again") => {}
        r => accepted.push(format!("{name}: {r:?}")),
    };
    check("check_writable", ext.check_writable());
    check("replay", ext.replay_pending_journal(dev).map(drop));
    check("attach", ext.attach_external_journal(dev, jdev()).map(drop));
    check("detach", ext.detach_external_journal(dev).map(drop));
    let r = extjournal::begin_session(ext, dev, &jpath);
    check("begin_session", r.map(drop));
    check("recover", extjournal::recover(ext, dev, &jpath).map(drop));
    check("end_session", extjournal::end_session(ext, dev, &jpath));
    check("set_autogrow", ext.set_autogrow(dev, false));
    check("add_link_to", ext.add_link_to(dev, top, b"link", ino));
    check("remove_path", ext.remove_path(dev, path));
    check("rename", ext.rename(dev, top, b"none", top, b"other"));
    check("truncate", ext.truncate(dev, ino, 0));
    check("truncate, growing", ext.truncate(dev, ino, 1 << 33));
    check("chmod", ext.chmod(dev, ino, 0o600));
    check("chown", ext.chown(dev, ino, 1, 1));
    check("set_times", ext.set_times(dev, ino, Some(1), None, None));
    check("set_xattrs", ext.set_xattrs(dev, ino, &attrs));
    let r = ext.add_file_to(dev, top, b"n", FileSource::Zero(9), m);
    check("add_file_to", r.map(drop));
    let r = ext.add_file_to_streaming(dev, top, b"n", &mut std::io::empty(), 0, m);
    check("add_file_to_streaming", r.map(drop));
    check("add_dir_to", ext.add_dir_to(dev, top, b"n", m).map(drop));
    let r = ext.add_dir_to_with_blocks(dev, top, b"n", m, 2);
    check("add_dir_to_with_blocks", r.map(drop));
    let r = ext.add_dir_indexed(dev, top, b"n", m, &[b"x"]);
    check("add_dir_indexed", r.map(drop));
    let r = ext.add_symlink_to(dev, top, b"n", b"x", m);
    check("add_symlink_to", r.map(drop));
    let r = ext.add_device_to(dev, top, b"n", DeviceKind::Fifo, 0, 0, m);
    check("add_device_to", r.map(drop));
    let r = ext.populate_from_host_dir(dev, top, dir.path());
    check("populate_from_host_dir", r);
    let r = ext.populate_rootdevs(dev, RootDevs::Minimal, 0, 0, 0);
    check("populate_rootdevs", r.map(drop));
    let r = super::rw::open_file_rw_ext_by_inode(ext, dev, ino);
    check("open_file_rw_ext_by_inode", r.map(drop));
    check("flush", ext.flush(dev));
    if contents(dev) != before {
        accepted.push("the device was written to".into());
    }
    if !ext.dirty_inodes.is_empty() || !ext.data_blocks.is_empty() {
        accepted.push("a change was staged".into());
    }
    accepted
}

/// An ext3 volume as a crash between a journal commit and its checkpoint
/// leaves it: the log holds the committed transaction that created
/// `/replayed` (whose data, written before the commit, is in place),
/// and every other block is as it was before that transaction.
fn crashed_before_checkpoint(body: &[u8]) -> MemoryBackend {
    let opts = FormatOpts {
        kind: FsKind::Ext3,
        journal_blocks: 1024,
        ..ext4_opts()
    };
    let size = opts.blocks_count as u64 * opts.block_size as u64;
    let bs = opts.block_size as usize;
    let mut dev = MemoryBackend::new(size);
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    ext.flush(&mut dev).unwrap();
    let mut before = vec![0u8; size as usize];
    dev.read_at(0, &mut before).unwrap();
    let mut ext = Ext::open(&mut dev).unwrap();
    add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"replayed", body);
    ext.flush(&mut dev).unwrap();
    let mut image = vec![0u8; size as usize];
    dev.read_at(0, &mut image).unwrap();

    let re = Ext::open(&mut dev).unwrap();
    let jinode = re.read_inode(&mut dev, re.sb.journal_inum).unwrap();
    let mut keep: std::collections::BTreeSet<u64> = file_blocks(&re, &mut dev, "/replayed")
        .into_iter()
        .collect();
    for k in 0..jinode.size.div_ceil(bs as u32) {
        keep.insert(re.file_block(&mut dev, &jinode, k).unwrap() as u64);
    }
    for (b, (now, old)) in image.chunks_mut(bs).zip(before.chunks(bs)).enumerate() {
        if !keep.contains(&(b as u64)) {
            now.copy_from_slice(old);
        }
    }
    // Arm the log at that transaction: the journal superblock from before
    // it (its s_sequence is the transaction's), with s_start = s_first.
    let jsb = re.file_block(&mut dev, &jinode, 0).unwrap() as usize * bs;
    image[jsb..jsb + bs].copy_from_slice(&before[jsb..jsb + bs]);
    let first: [u8; 4] = image[jsb + 20..jsb + 24].try_into().unwrap();
    image[jsb + 28..jsb + 32].copy_from_slice(&first);

    let mut out = MemoryBackend::new(size);
    out.write_at(0, &image).unwrap();
    // And `needs_recovery`, which the commit sets before its checkpoint:
    // without it the log is a leftover that is discarded, not replayed.
    let re = Ext::open(&mut out).unwrap();
    re.set_on_disk_recover_flag(&mut out).unwrap();
    out
}

/// Clear `needs_recovery` in the primary superblock of `dev`, whatever
/// its log holds (the library only clears it over a clean one).
fn clear_recover_flag(dev: &mut MemoryBackend) {
    let mut raw = [0u8; constants::SUPERBLOCK_SIZE];
    dev.read_at(constants::SUPERBLOCK_OFFSET, &mut raw).unwrap();
    let incompat = u32::from_le_bytes(raw[0x60..0x64].try_into().unwrap())
        & !constants::feature::INCOMPAT_RECOVER;
    raw[0x60..0x64].copy_from_slice(&incompat.to_le_bytes());
    let ro_compat = u32::from_le_bytes(raw[0x64..0x68].try_into().unwrap());
    if ro_compat & constants::feature::RO_COMPAT_METADATA_CSUM != 0 {
        let c = super::csum::superblock(&raw);
        raw[0x3FC..0x400].copy_from_slice(&c.to_le_bytes());
    }
    dev.write_at(constants::SUPERBLOCK_OFFSET, &raw).unwrap();
}

/// `(s_sequence, s_start)` of the internal journal's superblock, and its
/// byte offset on the device.
fn journal_sequence_and_start(dev: &mut MemoryBackend) -> (u32, u32, u64) {
    let ext = Ext::open(dev).unwrap();
    let bs = ext.layout.block_size as u64;
    let jinode = ext.read_inode(dev, ext.sb.journal_inum).unwrap();
    let at = ext.file_block(dev, &jinode, 0).unwrap() as u64 * bs;
    let mut jsb = [0u8; 32];
    dev.read_at(at, &mut jsb).unwrap();
    let be = |o: usize| u32::from_be_bytes(jsb[o..o + 4].try_into().unwrap());
    (be(24), be(28), at)
}

/// A dirty internal log on a volume whose superblock does not say
/// `needs_recovery` is a leftover: the volume's own blocks are the newer
/// state, and Linux wipes such a log on mount rather than replay it.
/// `replay_pending_journal` replayed it over them. It must discard it:
/// no home block written, the log marked clean with the sequence past
/// the transaction it held, and the volume writable afterwards.
#[test]
fn a_dirty_internal_log_without_needs_recovery_is_discarded() {
    let body = vec![0xA5u8; 8 * 4096];
    let mut dev = crashed_before_checkpoint(&body);
    clear_recover_flag(&mut dev);
    let (sequence, start, jsb_at) = journal_sequence_and_start(&mut dev);
    assert_ne!(start, 0, "the fixture's log is dirty");
    let mut before = vec![0u8; dev.total_size() as usize];
    dev.read_at(0, &mut before).unwrap();

    let mut ext = Ext::open(&mut dev).unwrap();
    assert!(!ext.needs_recovery());
    assert!(!ext.replay_pending_journal(&mut dev).unwrap());
    assert!(
        ext.path_to_inode(&mut dev, "/replayed").is_err(),
        "the stale log was replayed"
    );
    let mut after = vec![0u8; before.len()];
    dev.read_at(0, &mut after).unwrap();
    let bs = ext.layout.block_size as usize;
    let jsb_at = jsb_at as usize;
    after[jsb_at..jsb_at + bs].copy_from_slice(&before[jsb_at..jsb_at + bs]);
    assert!(
        before == after,
        "only the journal superblock may be written"
    );
    // One committed transaction was scanned: the next id is two on.
    let (next, start, _) = journal_sequence_and_start(&mut dev);
    assert_eq!(start, 0, "the log is marked clean");
    assert_eq!(next, sequence.wrapping_add(2));

    // The flush refusal over a dirty log is gone with it.
    add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"b", b"bbbb");
    ext.flush(&mut dev).unwrap();
    let back = Ext::open(&mut dev).unwrap();
    assert_eq!(read_path(&back, &mut dev, "/b"), b"bbbb");
    assert!(back.path_to_inode(&mut dev, "/replayed").is_err());
}

/// The flag that gates the replay is the one on disk as well as the
/// handle's: the internal commit sets `needs_recovery` only on disk, so a
/// handle whose commit failed inside its checkpoint still has it clear in
/// memory. Its log must be replayed, not discarded.
#[test]
fn needs_recovery_set_only_on_disk_still_replays_the_log() {
    let body = vec![0xA5u8; 8 * 4096];
    let mut dev = crashed_before_checkpoint(&body);
    let mut ext = Ext::open(&mut dev).unwrap();
    ext.sb.feature_incompat &= !constants::feature::INCOMPAT_RECOVER;
    assert!(ext.replay_pending_journal(&mut dev).unwrap());
    assert_eq!(read_path(&ext, &mut dev, "/replayed"), body);
}

/// A log that cannot be scanned is not discarded blind: with
/// `needs_recovery` clear and `s_start` outside the ring, the call fails
/// and writes nothing.
#[test]
fn discarding_a_log_with_a_bad_ring_is_refused_without_writing() {
    let mut dev = crashed_before_checkpoint(&[0xA5u8; 4096]);
    clear_recover_flag(&mut dev);
    let (_, _, jsb_at) = journal_sequence_and_start(&mut dev);
    dev.write_at(jsb_at + 28, &u32::MAX.to_be_bytes()).unwrap();
    let mut before = vec![0u8; dev.total_size() as usize];
    dev.read_at(0, &mut before).unwrap();
    let mut ext = Ext::open(&mut dev).unwrap();
    let err = ext.replay_pending_journal(&mut dev).unwrap_err();
    assert!(matches!(err, crate::Error::InvalidImage(_)), "{err:?}");
    let mut after = vec![0u8; before.len()];
    dev.read_at(0, &mut after).unwrap();
    assert!(before == after, "the refused call wrote to the device");
}

/// `replay_pending_journal` writes the log home and marks it clean, then
/// re-reads the group descriptors and bitmaps. When that re-read fails,
/// the handle keeps the bitmaps from before the replay, and a second
/// call finds a clean log and re-reads nothing. Every later replay,
/// write and flush on that handle must be refused: with the stale
/// bitmaps the replayed file's blocks and inode read as free.
#[test]
fn a_failed_reread_after_a_replay_refuses_later_writes_on_that_handle() {
    use crate::fs::Filesystem as _;
    let body = vec![0xA5u8; 8 * 4096];
    // The fixture replays to the file.
    let mut check = crashed_before_checkpoint(&body);
    let mut ext = Ext::open(&mut check).unwrap();
    assert!(ext.path_to_inode(&mut check, "/replayed").is_err());
    assert!(ext.replay_pending_journal(&mut check).unwrap());
    assert_eq!(read_path(&ext, &mut check, "/replayed"), body);

    let mut dev = FailRead {
        inner: crashed_before_checkpoint(&body),
        bytes: 0..0,
    };
    let mut ext = Ext::open(&mut dev).unwrap();
    assert_eq!(ext.layout.block_size, 4096);
    let gdt = ext.layout.gdt_block_locations(0)[0] as u64 * 4096;
    dev.bytes = gdt..gdt + 4096;
    assert!(ext.replay_pending_journal(&mut dev).is_err());
    dev.bytes = 0..0;

    // The same handle, used again.
    let again = ext.replay_pending_journal(&mut dev);
    let other = vec![0x3Cu8; 8 * 4096];
    let created = ext.create_file_streaming(
        &mut dev,
        std::path::Path::new("/other"),
        &mut std::io::Cursor::new(other.clone()),
        other.len() as u64,
        FileMeta::with_mode(0o644),
    );
    let added = ext.add_file_to_streaming(
        &mut dev,
        INO_ROOT_DIR,
        b"another",
        &mut std::io::Cursor::new(other.clone()),
        other.len() as u64,
        FileMeta::with_mode(0o644),
    );
    let flushed = ext.flush(&mut dev);

    let mut dev = dev.inner;
    let re = Ext::open(&mut dev).unwrap();
    assert_eq!(
        read_path(&re, &mut dev, "/replayed"),
        body,
        "the replayed file was overwritten"
    );
    assert!(
        again.is_err() && created.is_err() && added.is_err() && flushed.is_err(),
        "{again:?} {created:?} {added:?} {flushed:?}"
    );
    let accepted = changes_not_refused_as_stale(&mut ext, &mut dev, "/replayed");
    assert!(accepted.is_empty(), "not refused: {accepted:#?}");
    // A new handle reads the replayed volume and writes to it.
    let mut re = Ext::open(&mut dev).unwrap();
    add_file(&mut re, &mut dev, INO_ROOT_DIR, b"after", b"fresh");
    re.flush(&mut dev).unwrap();
    let re = Ext::open(&mut dev).unwrap();
    assert_eq!(read_path(&re, &mut dev, "/replayed"), body);
    assert_eq!(read_path(&re, &mut dev, "/after"), b"fresh");
}

// ──────────── journal block map: blocks Linux refuses to use ────────────

/// A journalled image with one file flushed. The device is twice the
/// filesystem's size, so a journal write past the filesystem lands
/// instead of failing on the device's end.
fn journalled_image(opts: &FormatOpts) -> (Ext, MemoryBackend) {
    let size = 2 * opts.blocks_count as u64 * opts.block_size as u64;
    let mut dev = MemoryBackend::new(size);
    let mut ext = Ext::format_with(&mut dev, opts).unwrap();
    add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"a", b"aaaa");
    ext.flush(&mut dev).unwrap();
    (ext, dev)
}

/// ext3, 1 KiB blocks: the journal inode maps its first blocks through
/// direct `i_block` pointers.
fn ext3_journal_opts() -> FormatOpts {
    FormatOpts {
        kind: FsKind::Ext3,
        block_size: 1024,
        blocks_count: 8192,
        inodes_count: 256,
        journal_blocks: 1024,
        ..ext4_opts()
    }
}

/// Device offset of byte `at` of the journal inode.
fn journal_inode_offset(ext: &Ext, at: u64) -> u64 {
    let (g, idx) = ext.inode_location(ext.sb.journal_inum);
    ext.layout.groups[g as usize].inode_table as u64 * ext.layout.block_size as u64
        + idx as u64 * ext.layout.inode_size as u64
        + at
}

/// Device offset of the journal inode's `i_block[k]` (indirect map).
fn journal_ptr_offset(ext: &Ext, k: u64) -> u64 {
    journal_inode_offset(ext, 40 + 4 * k)
}

/// After the journal map was damaged, a flush with something to commit
/// must fail before it writes anything.
fn assert_flush_refused_without_writing(dev: &mut MemoryBackend) -> crate::Error {
    let mut ext = Ext::open(dev).unwrap();
    add_file(&mut ext, dev, INO_ROOT_DIR, b"b", b"bbbb");
    let mut before = vec![0u8; dev.total_size() as usize];
    dev.read_at(0, &mut before).unwrap();
    let err = ext.flush(dev).unwrap_err();
    assert!(matches!(err, crate::Error::InvalidImage(_)), "{err:?}");
    let mut after = vec![0u8; before.len()];
    dev.read_at(0, &mut after).unwrap();
    assert!(before == after, "the refused flush wrote to the device");
    err
}

/// Journal block 2 (the first payload block of the next transaction)
/// mapped past the end of the filesystem. Linux refuses the journal;
/// the commit used to write its payload there.
#[test]
fn a_journal_block_past_the_filesystem_is_refused() {
    let opts = ext3_journal_opts();
    let (ext, mut dev) = journalled_image(&opts);
    let outside = opts.blocks_count + 16;
    dev.write_at(journal_ptr_offset(&ext, 2), &outside.to_le_bytes())
        .unwrap();
    assert_flush_refused_without_writing(&mut dev);
}

/// Journal block 2 mapped onto group 0's inode bitmap: the commit used
/// to write a payload block over it.
#[test]
fn a_journal_block_on_group_metadata_is_refused() {
    let opts = ext3_journal_opts();
    let (ext, mut dev) = journalled_image(&opts);
    let bitmap = ext.layout.groups[0].inode_bitmap;
    dev.write_at(journal_ptr_offset(&ext, 2), &bitmap.to_le_bytes())
        .unwrap();
    assert_flush_refused_without_writing(&mut dev);
}

/// Journal blocks 2 and 3 mapped to one block: the commit used to write
/// both payloads there, the second over the first.
#[test]
fn a_block_mapped_twice_in_the_journal_is_refused() {
    let opts = ext3_journal_opts();
    let (ext, mut dev) = journalled_image(&opts);
    let mut third = [0u8; 4];
    dev.read_at(journal_ptr_offset(&ext, 3), &mut third)
        .unwrap();
    dev.write_at(journal_ptr_offset(&ext, 2), &third).unwrap();
    assert_flush_refused_without_writing(&mut dev);
}

/// The journal's extent with `ee_start_hi = 1`: Linux reads it as
/// starting past the end of the filesystem and refuses the journal; the
/// map used to cut the start to its low 32 bits and write there.
#[test]
fn a_journal_extent_past_32_bit_block_numbers_is_refused() {
    let opts = ext4_opts();
    let (ext, mut dev) = journalled_image(&opts);
    let inode = ext.read_inode(&mut dev, ext.sb.journal_inum).unwrap();
    assert_ne!(inode.flags & constants::EXT4_EXTENTS_FL, 0);
    // i_block (inode byte 40) holds the extent header (12 bytes), then
    // the first extent: ee_block (4), ee_len (2), ee_start_hi (2).
    dev.write_at(journal_inode_offset(&ext, 40 + 12 + 6), &1u16.to_le_bytes())
        .unwrap();
    assert_flush_refused_without_writing(&mut dev);
}

/// Replay goes through the same check: a dirty log whose journal maps a
/// block onto group metadata is refused before replay reads or writes
/// through that map.
#[test]
fn replay_refuses_a_journal_block_on_group_metadata() {
    let opts = ext3_journal_opts();
    let (ext, mut dev) = journalled_image(&opts);
    let bs = ext.layout.block_size as u64;
    let jinode = ext.read_inode(&mut dev, ext.sb.journal_inum).unwrap();
    let jsb_phys = ext.file_block(&mut dev, &jinode, 0).unwrap() as u64;
    let mut jsb = vec![0u8; bs as usize];
    dev.read_at(jsb_phys * bs, &mut jsb).unwrap();
    // Dirty log: s_start = s_first.
    let first = u32::from_be_bytes(jsb[20..24].try_into().unwrap());
    jsb[28..32].copy_from_slice(&first.to_be_bytes());
    dev.write_at(jsb_phys * bs, &jsb).unwrap();
    let bitmap = ext.layout.groups[0].inode_bitmap;
    dev.write_at(
        journal_ptr_offset(&ext, first as u64),
        &bitmap.to_le_bytes(),
    )
    .unwrap();

    let mut re = Ext::open(&mut dev).unwrap();
    let mut before = vec![0u8; dev.total_size() as usize];
    dev.read_at(0, &mut before).unwrap();
    let err = re.replay_pending_journal(&mut dev).unwrap_err();
    assert!(matches!(err, crate::Error::InvalidImage(_)), "{err:?}");
    let mut after = vec![0u8; before.len()];
    dev.read_at(0, &mut after).unwrap();
    assert!(before == after, "the refused replay wrote to the device");
}

/// A clean log reads nothing through the journal's map, so recovery of
/// a clean log does not check it: a damaged map stops writes, not reads.
#[test]
fn replay_of_a_clean_log_leaves_a_damaged_journal_map_alone() {
    let opts = ext3_journal_opts();
    let (ext, mut dev) = journalled_image(&opts);
    let bitmap = ext.layout.groups[0].inode_bitmap;
    dev.write_at(journal_ptr_offset(&ext, 2), &bitmap.to_le_bytes())
        .unwrap();
    let mut re = Ext::open(&mut dev).unwrap();
    assert!(!re.replay_pending_journal(&mut dev).unwrap());
}

/// A journal inode whose size is larger than the filesystem: the map
/// past the filesystem's block count would go unchecked by a walk capped
/// there, so the journal is refused.
#[test]
fn a_journal_inode_larger_than_the_filesystem_is_refused() {
    let opts = ext3_journal_opts();
    let (ext, mut dev) = journalled_image(&opts);
    let size = (opts.blocks_count + 1) * opts.block_size;
    // i_size_lo is at inode byte 4.
    dev.write_at(journal_inode_offset(&ext, 4), &size.to_le_bytes())
        .unwrap();
    assert_flush_refused_without_writing(&mut dev);
}

/// Reverse the pointers of every indirect block under the journal
/// inode's single- and double-indirect pointers: each journal block they
/// map becomes a run of its own (about a thousand here), all still
/// distinct and valid.
fn fragment_journal_map(ext: &Ext, dev: &mut MemoryBackend) {
    let bs = ext.layout.block_size as u64;
    let ptr = |dev: &mut MemoryBackend, at: u64| {
        let mut b = [0u8; 4];
        dev.read_at(at, &mut b).unwrap();
        u32::from_le_bytes(b) as u64
    };
    let reverse = |dev: &mut MemoryBackend, blk: u64| {
        let mut buf = vec![0u8; bs as usize];
        dev.read_at(blk * bs, &mut buf).unwrap();
        let used = buf.chunks(4).take_while(|p| p != &[0; 4]).count();
        let mut ptrs: Vec<[u8; 4]> = buf[..used * 4]
            .chunks(4)
            .map(|p| p.try_into().unwrap())
            .collect();
        ptrs.reverse();
        dev.write_at(blk * bs, &ptrs.concat()).unwrap();
    };
    let ind = ptr(dev, journal_ptr_offset(ext, 12));
    reverse(dev, ind);
    let dind = ptr(dev, journal_ptr_offset(ext, 13));
    for k in 0..bs / 4 {
        let sub = ptr(dev, dind * bs + 4 * k);
        if sub != 0 {
            reverse(dev, sub);
        }
    }
}

/// A fragmented journal map is still a valid one: the check walks it
/// run by run and accepts it.
#[test]
fn a_fragmented_journal_map_is_accepted() {
    let opts = ext3_journal_opts();
    let (ext, mut dev) = journalled_image(&opts);
    fragment_journal_map(&ext, &mut dev);
    let mut re = Ext::open(&mut dev).unwrap();
    let jinode = re.read_inode(&mut dev, re.sb.journal_inum).unwrap();
    super::jbd2::check_journal_map(&re, &mut dev, &jinode).unwrap();
    add_file(&mut re, &mut dev, INO_ROOT_DIR, b"b", b"bbbb");
    re.flush(&mut dev).unwrap();
    let back = Ext::open(&mut dev).unwrap();
    assert_eq!(read_path(&back, &mut dev, "/b"), b"bbbb");
}

/// A block mapped twice is refused at the first repeat, before the rest
/// of the map is walked: here journal blocks 0 and 1 share a block, and
/// the thousand single-block runs after them cost no read. (The check
/// used to collect every run of the map, then sort them and look for the
/// repeat, reading the whole map first.)
#[test]
fn a_repeated_journal_block_is_refused_before_the_rest_of_the_map_is_read() {
    let opts = ext3_journal_opts();
    let (ext, mut dev) = journalled_image(&opts);
    fragment_journal_map(&ext, &mut dev);
    let mut first = [0u8; 4];
    dev.read_at(journal_ptr_offset(&ext, 0), &mut first)
        .unwrap();
    dev.write_at(journal_ptr_offset(&ext, 1), &first).unwrap();
    let re = Ext::open(&mut dev).unwrap();
    let jinode = re.read_inode(&mut dev, re.sb.journal_inum).unwrap();
    let mut counted = crate::block::test_util::Counting::new(dev);
    let err = super::jbd2::check_journal_map(&re, &mut counted, &jinode).unwrap_err();
    assert!(err.to_string().contains("twice"), "{err}");
    assert!(
        counted.reads <= 2,
        "{} reads before refusing the repeat",
        counted.reads
    );
}

/// A map broken into more runs than the cap is refused once the walk
/// gets there, having read no more than those runs need.
#[test]
fn a_journal_map_with_too_many_runs_is_refused() {
    let opts = ext3_journal_opts();
    let (ext, mut dev) = journalled_image(&opts);
    fragment_journal_map(&ext, &mut dev);
    let re = Ext::open(&mut dev).unwrap();
    let jinode = re.read_inode(&mut dev, re.sb.journal_inum).unwrap();
    let mut counted = crate::block::test_util::Counting::new(dev);
    let err = super::jbd2::check_journal_map_within(&re, &mut counted, &jinode, 64).unwrap_err();
    assert!(err.to_string().contains("more than 64 runs"), "{err}");
    // A run costs at most two reads here: a double-indirect lookup.
    assert!(counted.reads <= 2 * 64, "{} reads", counted.reads);
}

/// An extent header claiming depth 65535 over a chain of index blocks,
/// each one level shallower than its parent: the lookup used to follow
/// the chain down a read per level (up to 65,535 per lookup, each level
/// also searching every block seen so far), and the journal map check
/// repeats the lookup for every run. A depth past ext4's maximum (5) is
/// refused from the inode alone, before any block is read.
#[test]
fn a_journal_extent_tree_deeper_than_ext4_allows_is_refused_before_any_read() {
    use super::extent::{ExtentIdx, bytes_to_iblock, encode_header, encode_idx};
    let opts = ext4_opts();
    let (ext, mut dev) = journalled_image(&opts);
    let bs = ext.layout.block_size as u64;
    // The chain sits past the end of the filesystem (the device is twice
    // its size), 64 levels deep; its last child is never written.
    let base = opts.blocks_count as u64 + 8;
    let levels = 64u64;
    for k in 0..levels {
        let mut node = vec![0u8; bs as usize];
        node[..12].copy_from_slice(&encode_header(1, 1, u16::MAX - 1 - k as u16));
        node[12..24].copy_from_slice(&encode_idx(ExtentIdx {
            block: 0,
            leaf: base + k + 1,
        }));
        dev.write_at((base + k) * bs, &node).unwrap();
    }
    let mut jinode = ext.read_inode(&mut dev, ext.sb.journal_inum).unwrap();
    assert_ne!(jinode.flags & constants::EXT4_EXTENTS_FL, 0);
    let mut root = [0u8; 60];
    root[..12].copy_from_slice(&encode_header(1, 4, u16::MAX));
    root[12..24].copy_from_slice(&encode_idx(ExtentIdx {
        block: 0,
        leaf: base,
    }));
    jinode.block = bytes_to_iblock(&root);

    let mut counted = crate::block::test_util::Counting::new(dev);
    let err = super::jbd2::check_journal_map(&ext, &mut counted, &jinode).unwrap_err();
    assert!(
        err.to_string().contains("depth 65535 exceeds max 5"),
        "{err}"
    );
    let err = ext.file_block(&mut counted, &jinode, 0).unwrap_err();
    assert!(
        err.to_string().contains("depth 65535 exceeds max 5"),
        "{err}"
    );
    assert_eq!(counted.reads, 0, "blocks read before refusing the depth");
}

// ───── findings 16 / 17: truncate rebuild leaks, i_blocks vs xattrs ─────

/// `truncate` rebuilds `i_block` from the surviving block list, which
/// orphans every block the *old* map used for its own bookkeeping
/// (extent-tree index and leaf nodes, indirection blocks). Those were
/// never freed, so shrinking a large file leaked its whole tree — and
/// the subsequent `remove` could only free what the new, smaller map
/// referenced.
#[test]
fn truncate_frees_the_old_block_maps_metadata() {
    use crate::fs::{Filesystem, OpenFlags};
    use std::io::{Seek as _, SeekFrom, Write as _};

    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let opts = FormatOpts {
        block_size: 1024,
        blocks_count: 32 * 1024,
        ..ext4_opts()
    };
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    ext.flush(&mut dev).unwrap();
    let baseline = used_block_count(&ext);

    let ino = add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"deep", b"");
    {
        let mut h = ext
            .open_file_rw(
                &mut dev,
                std::path::Path::new("/deep"),
                OpenFlags::default(),
                None,
            )
            .unwrap();
        for i in 0..400u64 {
            h.seek(SeekFrom::Start(i * 1024 * 8)).unwrap();
            h.write_all(b"X").unwrap();
        }
        h.flush().unwrap();
    }
    ext.flush(&mut dev).unwrap();

    let mut re = Ext::open(&mut dev).unwrap();
    let inode = re.read_inode(&mut dev, ino).unwrap();
    let iblock = super::extent::iblock_to_bytes(&inode.block);
    assert!(
        super::extent::decode_header(&iblock[..12]).unwrap().depth >= 1,
        "test needs a depth >= 1 extent tree"
    );

    // Shrink to a single block: the tree collapses to a depth-0 inline
    // one and every old node block becomes garbage.
    re.truncate(&mut dev, ino, 512).unwrap();
    re.remove_path(&mut dev, "/deep").unwrap();
    re.flush(&mut dev).unwrap();

    let after = Ext::open(&mut dev).unwrap();
    assert_eq!(
        used_block_count(&after),
        baseline,
        "truncate must release the old extent-tree nodes"
    );
}

/// `i_blocks` includes the external xattr block. Recomputing it from
/// the data map alone — which both the rw handle and `truncate` do —
/// dropped that block, so e2fsck saw the wrong count and
/// `ext4_inode_is_fast_symlink` mis-classified symlinks.
#[test]
fn i_blocks_keeps_counting_the_xattr_block() {
    use crate::fs::{Filesystem, OpenFlags};
    use std::io::Write as _;

    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    let ino = add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"f", &[1u8; 8192]);
    ext.set_xattrs(
        &mut dev,
        ino,
        &[super::xattr::Xattr {
            name: "user.k".into(),
            value: vec![9; 48],
        }],
    )
    .unwrap();
    ext.flush(&mut dev).unwrap();
    let per_block = ext.layout.block_size / 512;

    let mut re = Ext::open(&mut dev).unwrap();
    let before = re.read_inode(&mut dev, ino).unwrap();
    assert_ne!(before.file_acl, 0);
    assert_eq!(before.blocks_512, 3 * per_block, "2 data + 1 xattr");

    // A write through the rw handle recomputes i_blocks.
    {
        let mut h = re
            .open_file_rw(
                &mut dev,
                std::path::Path::new("/f"),
                OpenFlags::default(),
                None,
            )
            .unwrap();
        h.write_all(&[2u8; 4096]).unwrap();
        h.flush().unwrap();
    }
    re.flush(&mut dev).unwrap();
    let mid = Ext::open(&mut dev)
        .unwrap()
        .read_inode(&mut dev, ino)
        .unwrap();
    assert_eq!(mid.blocks_512, 3 * per_block, "rw kept the xattr block");

    // So does truncate's rebuild.
    let mut re = Ext::open(&mut dev).unwrap();
    re.truncate(&mut dev, ino, 4096).unwrap();
    re.flush(&mut dev).unwrap();
    let after = Ext::open(&mut dev)
        .unwrap()
        .read_inode(&mut dev, ino)
        .unwrap();
    assert_eq!(
        after.blocks_512,
        2 * per_block,
        "1 data + 1 xattr after the shrink"
    );
}

// ───────────────────── freed blocks are discarded ─────────────────────

/// A memory device that records every discard it is asked for.
struct DiscardLog {
    inner: MemoryBackend,
    discards: Vec<(u64, u64)>,
}

impl std::io::Read for DiscardLog {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}
impl std::io::Write for DiscardLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
impl std::io::Seek for DiscardLog {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}
impl BlockDevice for DiscardLog {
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
        self.inner.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, buf: &[u8]) -> crate::Result<()> {
        self.inner.write_at(offset, buf)
    }
    fn zero_range(&mut self, offset: u64, len: u64) -> crate::Result<()> {
        self.inner.zero_range(offset, len)
    }
    fn discard(&mut self, offset: u64, len: u64) -> crate::Result<()> {
        self.discards.push((offset, len));
        Ok(())
    }
}

/// The physical blocks backing `path`, from its extent map.
fn file_blocks(ext: &Ext, dev: &mut dyn BlockDevice, path: &str) -> Vec<u64> {
    let ino = ext.path_to_inode(dev, path).expect("path");
    let inode = ext.read_inode(dev, ino).expect("inode");
    let bs = ext.layout.block_size as u64;
    let n = (inode.size as u64).div_ceil(bs) as u32;
    (0..n)
        .map(|k| ext.file_block(dev, &inode, k).expect("map") as u64)
        .filter(|&b| b != 0)
        .collect()
}

/// Deleting a file discards its blocks, after the flush that freed
/// them; blocks freed and reallocated before that flush are kept.
#[test]
fn removed_file_blocks_are_discarded_after_flush() {
    use crate::fs::Filesystem as _;
    let opts = ext4_opts();
    let mut dev = DiscardLog {
        inner: MemoryBackend::new(opts.blocks_count as u64 * opts.block_size as u64),
        discards: Vec::new(),
    };
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    let body = vec![0x5Au8; 40 * 4096];
    ext.add_file_to_streaming(
        &mut dev,
        INO_ROOT_DIR,
        b"gone",
        &mut std::io::Cursor::new(body.clone()),
        body.len() as u64,
        FileMeta::with_mode(0o644),
    )
    .unwrap();
    ext.flush(&mut dev).unwrap();
    let gone = file_blocks(&ext, &mut dev, "/gone");
    assert_eq!(gone.len(), 40);
    dev.discards.clear();

    ext.remove(&mut dev, std::path::Path::new("/gone")).unwrap();
    assert!(dev.discards.is_empty(), "discarded before the flush");
    ext.flush(&mut dev).unwrap();
    let bs = opts.block_size as u64;
    let discarded: std::collections::BTreeSet<u64> = dev
        .discards
        .iter()
        .flat_map(|&(off, len)| (off / bs)..((off + len) / bs))
        .collect();
    for b in &gone {
        assert!(discarded.contains(b), "block {b} not discarded");
    }

    // Free and reallocate within one flush: nothing live is discarded.
    ext.add_file_to_streaming(
        &mut dev,
        INO_ROOT_DIR,
        b"a",
        &mut std::io::Cursor::new(body.clone()),
        body.len() as u64,
        FileMeta::with_mode(0o644),
    )
    .unwrap();
    ext.flush(&mut dev).unwrap();
    dev.discards.clear();
    ext.remove(&mut dev, std::path::Path::new("/a")).unwrap();
    ext.add_file_to_streaming(
        &mut dev,
        INO_ROOT_DIR,
        b"b",
        &mut std::io::Cursor::new(body.clone()),
        body.len() as u64,
        FileMeta::with_mode(0o644),
    )
    .unwrap();
    ext.flush(&mut dev).unwrap();
    let live: std::collections::BTreeSet<u64> =
        file_blocks(&ext, &mut dev, "/b").into_iter().collect();
    for &(off, len) in &dev.discards {
        for b in (off / bs)..((off + len) / bs) {
            assert!(!live.contains(&b), "live block {b} of /b was discarded");
        }
    }
    assert_eq!(read_path(&ext, &mut dev.inner, "/b"), body);
}

// ───────── blocks freed in the open transaction, before its commit ─────────

fn journalled_opts(kind: FsKind) -> FormatOpts {
    FormatOpts {
        kind,
        journal_blocks: 1024,
        ..ext4_opts()
    }
}

/// Write to a new file `/fill` until the volume has no free block left.
pub(super) fn fill_volume(ext: &mut Ext, dev: &mut dyn BlockDevice) {
    use crate::fs::{Filesystem as _, OpenFlags};
    use std::io::Write as _;
    let flags = OpenFlags {
        create: true,
        ..OpenFlags::default()
    };
    let block = vec![0x99u8; ext.layout.block_size as usize];
    let meta = FileMeta::with_mode(0o644);
    let mut h = ext
        .open_file_rw(dev, std::path::Path::new("/fill"), flags, Some(meta))
        .unwrap();
    while h.write_all(&block).is_ok() {}
    h.sync().unwrap();
    drop(h);
    assert_eq!(ext.sb.free_blocks_count, 0, "blocks left after the fill");
}

/// Every other block of `blocks` written, the rest holes: the map of such
/// a file does not fit the inode from a dozen blocks on.
pub(super) fn striped(blocks: u64, block_size: usize) -> Vec<u8> {
    (0..blocks)
        .flat_map(|n| vec![if n % 2 == 0 { n as u8 + 1 } else { 0 }; block_size])
        .collect()
}

/// Create `path` as [`striped`].
pub(super) fn put_striped(ext: &mut Ext, dev: &mut dyn BlockDevice, path: &str, blocks: u64) {
    use crate::fs::{Filesystem as _, OpenFlags};
    use std::io::{Seek as _, SeekFrom, Write as _};
    let flags = OpenFlags {
        create: true,
        ..OpenFlags::default()
    };
    let bs = ext.layout.block_size as usize;
    let meta = FileMeta::with_mode(0o644);
    let mut h = ext
        .open_file_rw(dev, std::path::Path::new(path), flags, Some(meta))
        .unwrap();
    for (n, block) in striped(blocks, bs).chunks(bs).enumerate().step_by(2) {
        h.seek(SeekFrom::Start((n * bs) as u64)).unwrap();
        h.write_all(block).unwrap();
    }
    h.set_len(blocks * bs as u64).unwrap();
    h.sync().unwrap();
}

/// Shrink `path` through a file handle, or by path.
pub(super) fn shrink(
    ext: &mut Ext,
    dev: &mut dyn BlockDevice,
    path: &str,
    len: u64,
    through_handle: bool,
) {
    use crate::fs::{Filesystem, OpenFlags};
    let path = std::path::Path::new(path);
    if through_handle {
        let mut h = ext
            .open_file_rw(dev, path, OpenFlags::default(), None)
            .unwrap();
        h.set_len(len).unwrap();
    } else {
        Filesystem::truncate(ext, dev, path, len).unwrap();
    }
}

/// `e2fsck -fn` finds nothing wrong with the volume on `dev`. Does nothing
/// where e2fsck is not installed.
pub(super) fn assert_e2fsck_clean(dev: &mut dyn BlockDevice, case: &str) {
    use std::process::Command;
    if Command::new("e2fsck").arg("-V").output().is_err() {
        eprintln!("skipping the e2fsck check: not installed");
        return;
    }
    let mut image = vec![0u8; dev.total_size() as usize];
    dev.read_at(0, &mut image).unwrap();
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), &image).unwrap();
    let out = Command::new("e2fsck")
        .arg("-fn")
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{case}: e2fsck -fn:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// File data is written when its blocks are allocated, before the flush
/// commits the transaction. A block the last commit left in use and the
/// open transaction freed must therefore not take new file data until
/// that commit: if it never happens (a crash, a failed flush), the
/// committed inode still points at the block. Once the flush has landed,
/// the block is free for anything.
#[test]
fn a_block_freed_in_the_open_transaction_is_not_reused_before_the_commit() {
    use crate::fs::Filesystem as _;
    use std::path::Path;
    let opts = journalled_opts(FsKind::Ext4);
    let mut dev = MemoryBackend::new(opts.blocks_count as u64 * opts.block_size as u64);
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    let old = vec![0x11u8; 16 * 4096];
    add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"old", &old);
    ext.flush(&mut dev).unwrap();

    let mut ext = Ext::open(&mut dev).unwrap();
    let old_blocks = file_blocks(&ext, &mut dev, "/old");
    assert_eq!(old_blocks.len(), 16);
    ext.remove(&mut dev, Path::new("/old")).unwrap();
    let new = vec![0x22u8; 16 * 4096];
    add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"new", &new);
    let new_blocks = file_blocks(&ext, &mut dev, "/new");
    assert!(
        new_blocks.iter().all(|b| !old_blocks.contains(b)),
        "new file data went to blocks of the committed /old: {new_blocks:?} vs {old_blocks:?}"
    );

    // Without the commit, the volume is what the last flush left: /old.
    let crashed = Ext::open(&mut dev).unwrap();
    assert_eq!(read_path(&crashed, &mut dev, "/old"), old);
    assert!(crashed.path_to_inode(&mut dev, "/new").is_err());

    // After the commit the freed blocks are reused.
    ext.flush(&mut dev).unwrap();
    let again = vec![0x33u8; 16 * 4096];
    add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"again", &again);
    let again_blocks = file_blocks(&ext, &mut dev, "/again");
    assert_eq!(
        again_blocks, old_blocks,
        "freed blocks not reused after the commit"
    );
    ext.flush(&mut dev).unwrap();
    let re = Ext::open(&mut dev).unwrap();
    assert!(re.path_to_inode(&mut dev, "/old").is_err());
    assert_eq!(read_path(&re, &mut dev, "/new"), new);
    assert_eq!(read_path(&re, &mut dev, "/again"), again);
}

/// A shrink rebuilds the file's block map after freeing the old one. The
/// new map takes a free block while there is one, even though the shrink
/// has just freed others that are held back. On a full volume the only
/// room is a held-back block: the map (staged, and written only by the
/// flush) takes that one, so the shrink and its flush succeed.
#[test]
fn a_shrink_on_a_full_volume_still_finds_room_for_its_block_map() {
    for (kind, through_handle) in [
        (FsKind::Ext3, false),
        (FsKind::Ext3, true),
        (FsKind::Ext4, false),
        (FsKind::Ext4, true),
    ] {
        let case = format!("{kind:?}, through a handle: {through_handle}");
        let opts = FormatOpts {
            blocks_count: 4096,
            ..journalled_opts(kind)
        };
        let mut dev = MemoryBackend::new(opts.blocks_count as u64 * opts.block_size as u64);
        let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
        ext.flush(&mut dev).unwrap();
        put_striped(&mut ext, &mut dev, "/f", 40);

        let mut ext = Ext::open(&mut dev).unwrap();
        let blocks = |ext: &Ext, dev: &mut MemoryBackend| {
            let ino = ext.path_to_inode(dev, "/f").unwrap();
            let inode = ext.read_inode(dev, ino).unwrap();
            let map = ext.collect_map_meta_blocks(dev, &inode).unwrap()[0] as u64;
            (file_blocks(ext, dev, "/f"), map)
        };
        let (mut committed, map) = blocks(&ext, &mut dev);
        committed.push(map);
        // Through a handle, ext3 keeps the indirect block it has.
        let rebuilds = !(kind == FsKind::Ext3 && through_handle);
        shrink(&mut ext, &mut dev, "/f", 35 * 4096, through_handle);
        if rebuilds {
            let (_, map) = blocks(&ext, &mut dev);
            assert!(
                !committed.contains(&map),
                "{case}: the map went to {map}, in use at the last commit: {committed:?}"
            );
        }
        ext.flush(&mut dev).unwrap();

        fill_volume(&mut ext, &mut dev);
        shrink(&mut ext, &mut dev, "/f", 30 * 4096, through_handle);
        ext.flush(&mut dev).unwrap();
        let re = Ext::open(&mut dev).unwrap();
        assert_eq!(read_path(&re, &mut dev, "/f"), striped(30, 4096), "{case}");
        assert_e2fsck_clean(&mut dev, &case);
    }
}

/// The map a shrink rebuilds can have more blocks than the journal. On a
/// full volume they all sit on held-back blocks; the flush must still
/// land, written in place like any other that does not fit the journal.
#[test]
fn a_shrink_whose_map_is_larger_than_the_journal_can_be_flushed() {
    use crate::fs::{Filesystem as _, OpenFlags};
    use std::io::{Seek as _, SeekFrom, Write as _};
    // One written block under each of 1100 indirect blocks.
    const STRIDE: u64 = 256 * 1024;
    const COUNT: u64 = 1100;
    let stripe = |n: u64| [(n % 255) as u8 + 1; 1024];
    let opts = FormatOpts {
        block_size: 1024,
        blocks_count: 8192,
        ..journalled_opts(FsKind::Ext3)
    };
    let mut dev = MemoryBackend::new(opts.blocks_count as u64 * 1024);
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    ext.flush(&mut dev).unwrap();
    let path = std::path::Path::new("/f");
    let flags = OpenFlags {
        create: true,
        ..OpenFlags::default()
    };
    let meta = FileMeta::with_mode(0o644);
    let mut h = ext.open_file_rw(&mut dev, path, flags, Some(meta)).unwrap();
    for n in 0..COUNT {
        h.seek(SeekFrom::Start(n * STRIDE)).unwrap();
        h.write_all(&stripe(n)).unwrap();
    }
    h.sync().unwrap();
    drop(h);
    fill_volume(&mut ext, &mut dev);

    let len = (COUNT - 1) * STRIDE;
    shrink(&mut ext, &mut dev, "/f", len, false);
    let ino = ext.path_to_inode(&mut dev, "/f").unwrap();
    let inode = ext.read_inode(&mut dev, ino).unwrap();
    let map = ext.collect_map_meta_blocks(&mut dev, &inode).unwrap();
    assert!(map.len() > 1024, "the map fits the journal: {}", map.len());
    ext.flush(&mut dev).unwrap();

    let mut re = Ext::open(&mut dev).unwrap();
    let mut h = re
        .open_file_rw(&mut dev, path, OpenFlags::default(), None)
        .unwrap();
    assert_eq!(h.len(), len);
    for n in 0..COUNT - 1 {
        let mut block = [0u8; 1024];
        h.seek(SeekFrom::Start(n * STRIDE)).unwrap();
        h.read_exact(&mut block).unwrap();
        assert!(block == stripe(n), "stripe {n} is damaged");
    }
    drop(h);
    assert_e2fsck_clean(&mut dev, "ext3");
}

/// Only blocks the last commit left in use are held back. A `set_len`
/// that runs out of space gives back the blocks it had allocated, and
/// those were never in use on disk, so a smaller one can have them at
/// once, without a sync in between.
#[test]
fn a_failed_set_len_leaves_its_blocks_to_a_smaller_retry() {
    use crate::fs::{Filesystem as _, OpenFlags};
    use std::path::Path;
    for kind in [FsKind::Ext3, FsKind::Ext4] {
        let opts = journalled_opts(kind);
        let mut dev = MemoryBackend::new(opts.blocks_count as u64 * opts.block_size as u64);
        let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
        let body = vec![0x5Au8; 4096];
        add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"f", &body);
        // Leave 20 blocks free, in the committed state.
        ext.recompute_free_counts();
        for _ in 20..ext.sb.free_blocks_count {
            ext.alloc_data_block().unwrap();
        }
        ext.flush(&mut dev).unwrap();

        let mut ext = Ext::open(&mut dev).unwrap();
        assert_eq!(ext.sb.free_blocks_count, 20);
        let mut h = ext
            .open_file_rw(&mut dev, Path::new("/f"), OpenFlags::default(), None)
            .unwrap();
        assert!(h.set_len(41 * 4096).is_err(), "{kind:?}");
        assert_eq!(h.len(), 4096);
        // 19 more data blocks, plus the indirect block on ext3.
        h.set_len(20 * 4096)
            .unwrap_or_else(|e| panic!("{kind:?}: smaller retry failed: {e}"));
        h.sync().unwrap();
        drop(h);
        let re = Ext::open(&mut dev).unwrap();
        let back = read_path(&re, &mut dev, "/f");
        assert_eq!(back.len(), 20 * 4096);
        assert_eq!(&back[..4096], &body[..]);
        assert!(back[4096..].iter().all(|&b| b == 0));
    }
}

/// A flush that fails may have committed its transaction to the log
/// already, so the blocks that transaction allocated are held back as
/// well once it has failed.
#[test]
fn a_failed_flush_holds_back_the_blocks_it_may_have_committed() {
    use crate::fs::Filesystem as _;
    use std::path::Path;
    let opts = journalled_opts(FsKind::Ext4);
    let mut dev = MemoryBackend::new(opts.blocks_count as u64 * opts.block_size as u64);
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    ext.flush(&mut dev).unwrap();

    let body = vec![0x11u8; 16 * 4096];
    add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"a", &body);
    let a = file_blocks(&ext, &mut dev, "/a");
    // An unreadable journal superblock fails the flush.
    let jinode = ext.read_inode(&mut dev, ext.sb.journal_inum).unwrap();
    let jsb = ext.file_block(&mut dev, &jinode, 0).unwrap() as u64 * 4096;
    let mut saved = vec![0u8; 4096];
    dev.read_at(jsb, &mut saved).unwrap();
    dev.write_at(jsb, &[0u8; 4096]).unwrap();
    assert!(ext.flush(&mut dev).is_err());
    dev.write_at(jsb, &saved).unwrap();

    ext.remove(&mut dev, Path::new("/a")).unwrap();
    add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"b", &body);
    let b = file_blocks(&ext, &mut dev, "/b");
    assert!(b.iter().all(|blk| !a.contains(blk)), "{b:?} vs {a:?}");
    // A flush that lands releases them.
    ext.flush(&mut dev).unwrap();
    add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"c", &body);
    assert_eq!(file_blocks(&ext, &mut dev, "/c"), a);
    ext.flush(&mut dev).unwrap();
    let re = Ext::open(&mut dev).unwrap();
    assert_eq!(read_path(&re, &mut dev, "/b"), body);
    assert_eq!(read_path(&re, &mut dev, "/c"), body);
}

// ───── blocks freed in the open transaction, needed before its commit ─────

/// Blocks in `/big` on a [`nearly_full_volume`].
const BIG: u64 = 300;

/// `blocks` 4 KiB blocks with no zero byte, different for each `seed`.
fn pattern(blocks: u64, seed: u8) -> Vec<u8> {
    (0..blocks * 4096)
        .map(|i| ((i / 4096) as u8 ^ seed) | 1)
        .collect()
}

/// A journalled volume, reopened, with `/keep` (8 blocks), `/big`
/// ([`BIG`] blocks) and a `/fill` that leaves at most 24 blocks free.
fn nearly_full_volume(kind: FsKind) -> (Ext, MemoryBackend) {
    let opts = FormatOpts {
        blocks_count: 4096,
        ..journalled_opts(kind)
    };
    let mut dev = MemoryBackend::new(opts.blocks_count as u64 * opts.block_size as u64);
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"keep", &pattern(8, 0x4B));
    add_file(
        &mut ext,
        &mut dev,
        INO_ROOT_DIR,
        b"big",
        &pattern(BIG, 0x11),
    );
    ext.recompute_free_counts();
    let fill = ext.sb.free_blocks_count as u64 - 24;
    add_file(
        &mut ext,
        &mut dev,
        INO_ROOT_DIR,
        b"fill",
        &pattern(fill, 0x99),
    );
    ext.flush(&mut dev).unwrap();
    let ext = Ext::open(&mut dev).unwrap();
    let free = ext.sb.free_blocks_count;
    assert!((8..=24).contains(&free), "{kind:?}: {free} blocks free");
    (ext, dev)
}

/// The volume as a crash at this point would leave it: what is on the
/// device, opened afresh.
fn crashed_copy(dev: &MemoryBackend) -> (Ext, MemoryBackend) {
    let mut copy = MemoryBackend::from_bytes(dev.as_slice().to_vec());
    let ext = Ext::open(&mut copy).unwrap();
    (ext, copy)
}

/// The crate's own check and, where installed, `e2fsck -fn` find nothing
/// wrong with the volume on `dev`.
fn assert_volume_clean(dev: &mut MemoryBackend, case: &str) {
    let report = super::verify::verify(dev, &Default::default()).unwrap();
    assert!(report.is_clean(), "{case}: {:?}", report.diagnostics);
    assert_e2fsck_clean(dev, case);
}

/// On a nearly full volume the only room for a new file is what a
/// removal earlier in the same transaction freed, and those blocks are
/// held back until the commit. The create commits first, as the kernel
/// does when an allocation fails over such blocks, and then has them. A
/// crash right after leaves the removal committed and nothing else.
#[test]
fn a_create_on_a_nearly_full_volume_commits_the_frees_it_needs() {
    for kind in [FsKind::Ext3, FsKind::Ext4] {
        let case = format!("{kind:?}");
        let (mut ext, mut dev) = nearly_full_volume(kind);
        let keep = read_path(&ext, &mut dev, "/keep");
        let old_blocks = file_blocks(&ext, &mut dev, "/big");
        ext.remove_path(&mut dev, "/big").unwrap();
        assert!(ext.held_block_count() >= BIG, "{case}");
        // The removal alone commits nothing.
        let (crashed, mut copy) = crashed_copy(&dev);
        assert_eq!(read_path(&crashed, &mut copy, "/big"), pattern(BIG, 0x11));

        let new = pattern(BIG, 0x22);
        ext.add_file_to_streaming(
            &mut dev,
            INO_ROOT_DIR,
            b"new",
            &mut &new[..],
            new.len() as u64,
            FileMeta::with_mode(0o644),
        )
        .unwrap_or_else(|e| panic!("{case}: no room for /new after removing /big: {e}"));
        assert_eq!(ext.held_block_count(), 0, "{case}");
        let new_blocks = file_blocks(&ext, &mut dev, "/new");
        assert!(
            new_blocks.iter().any(|b| old_blocks.contains(b)),
            "{case}: /new did not reuse the blocks of /big"
        );

        // A crash before the next flush: the removal is committed, /new
        // is not there yet, and no committed file lost a block to it.
        let (crashed, mut copy) = crashed_copy(&dev);
        assert!(crashed.path_to_inode(&mut copy, "/big").is_err(), "{case}");
        assert!(crashed.path_to_inode(&mut copy, "/new").is_err(), "{case}");
        assert_eq!(read_path(&crashed, &mut copy, "/keep"), keep, "{case}");
        let fill = pattern(crashed.sb.blocks_count as u64, 0x99);
        let on_disk = read_path(&crashed, &mut copy, "/fill");
        assert!(on_disk == fill[..on_disk.len()], "{case}: /fill is damaged");
        assert_volume_clean(&mut copy, &format!("{case}, crashed"));

        ext.flush(&mut dev).unwrap();
        let re = Ext::open(&mut dev).unwrap();
        assert_eq!(read_path(&re, &mut dev, "/new"), new, "{case}");
        assert_eq!(read_path(&re, &mut dev, "/keep"), keep, "{case}");
        assert_volume_clean(&mut dev, &case);
    }
}

/// The same through the `Filesystem` trait, as the CLI, the shell and a
/// tree sync run several operations on one handle: every create that
/// needs blocks freed since the last commit gets them.
#[test]
fn creates_through_the_trait_reuse_blocks_freed_on_the_same_handle() {
    use crate::fs::{FileSource, Filesystem};
    use std::path::Path;
    fn create(fs: &mut dyn Filesystem, dev: &mut MemoryBackend, path: &str, body: &[u8]) {
        let src = FileSource::Reader {
            reader: Box::new(std::io::Cursor::new(body.to_vec())),
            len: body.len() as u64,
        };
        fs.create_file(dev, Path::new(path), src, FileMeta::with_mode(0o644))
            .unwrap_or_else(|e| panic!("create {path}: {e}"));
    }
    for kind in [FsKind::Ext3, FsKind::Ext4] {
        let case = format!("{kind:?}");
        let (mut ext, mut dev) = nearly_full_volume(kind);
        let fs: &mut dyn Filesystem = &mut ext;
        fs.remove(&mut dev, Path::new("/big")).unwrap();
        create(fs, &mut dev, "/a", &pattern(BIG / 2, 0x31));
        fs.create_dir(&mut dev, Path::new("/d"), FileMeta::with_mode(0o755))
            .unwrap();
        create(fs, &mut dev, "/d/b", &pattern(BIG / 2 - 8, 0x32));
        // Twice more, each time out of what the one before gave back.
        fs.remove(&mut dev, Path::new("/a")).unwrap();
        create(fs, &mut dev, "/c", &pattern(BIG / 2, 0x33));
        fs.remove(&mut dev, Path::new("/d/b")).unwrap();
        let target = "t".repeat(200);
        fs.create_symlink(
            &mut dev,
            Path::new("/d/link"),
            Path::new(&target),
            FileMeta::with_mode(0o777),
        )
        .unwrap();
        create(fs, &mut dev, "/d/e", &pattern(BIG / 2 - 16, 0x34));
        fs.flush(&mut dev).unwrap();

        let re = Ext::open(&mut dev).unwrap();
        assert_eq!(read_path(&re, &mut dev, "/c"), pattern(BIG / 2, 0x33));
        assert_eq!(
            read_path(&re, &mut dev, "/d/e"),
            pattern(BIG / 2 - 16, 0x34),
            "{case}"
        );
        assert_eq!(read_path(&re, &mut dev, "/keep"), pattern(8, 0x4B));
        assert_volume_clean(&mut dev, &case);
    }
}

/// A file handle between two calls is at a point where the transaction
/// can commit, so a write that needs held-back blocks commits there:
/// truncating a file and writing it again, with or without `set_len`,
/// needs no sync in between.
#[test]
fn a_rewrite_through_a_handle_reuses_the_blocks_it_truncated() {
    use crate::fs::{Filesystem as _, OpenFlags};
    use std::io::Write as _;
    use std::path::Path;
    for (kind, by_flag) in [
        (FsKind::Ext3, false),
        (FsKind::Ext3, true),
        (FsKind::Ext4, false),
        (FsKind::Ext4, true),
    ] {
        let case = format!("{kind:?}, truncated at open: {by_flag}");
        let (mut ext, mut dev) = nearly_full_volume(kind);
        let flags = OpenFlags {
            truncate: by_flag,
            ..OpenFlags::default()
        };
        let mut h = ext
            .open_file_rw(&mut dev, Path::new("/big"), flags, None)
            .unwrap();
        if !by_flag {
            h.set_len(0).unwrap();
        }
        let new = pattern(BIG, 0x22);
        for chunk in new.chunks(10 * 4096 + 100) {
            h.write_all(chunk)
                .unwrap_or_else(|e| panic!("{case}: rewrite ran out of room: {e}"));
        }
        drop(h);

        // What a crash leaves now is a file on its way to the new
        // contents, and a consistent volume.
        let (crashed, mut copy) = crashed_copy(&dev);
        let partial = read_path(&crashed, &mut copy, "/big");
        assert!(partial == new[..partial.len()], "{case}");
        assert_eq!(read_path(&crashed, &mut copy, "/keep"), pattern(8, 0x4B));
        assert_volume_clean(&mut copy, &format!("{case}, crashed"));

        ext.flush(&mut dev).unwrap();
        let re = Ext::open(&mut dev).unwrap();
        assert_eq!(read_path(&re, &mut dev, "/big"), new, "{case}");
        assert_volume_clean(&mut dev, &case);
    }
}

/// What a FUSE mount does for `rm big; cp new` (or an append): it opens
/// a handle for every write request and flushes only on fsync. A file
/// growing that way into the room a removal left finds it, as does a
/// `set_len` that grows one.
#[test]
fn a_file_grows_through_handles_into_blocks_freed_on_the_same_mount() {
    use crate::fs::{Filesystem as _, OpenFlags};
    use std::io::{Seek as _, SeekFrom, Write as _};
    use std::path::Path;
    for (kind, by_set_len) in [
        (FsKind::Ext3, false),
        (FsKind::Ext3, true),
        (FsKind::Ext4, false),
        (FsKind::Ext4, true),
    ] {
        let case = format!("{kind:?}, by set_len: {by_set_len}");
        let (mut ext, mut dev) = nearly_full_volume(kind);
        ext.remove(&mut dev, Path::new("/big")).unwrap();
        // /keep is 8 blocks; overwrite its tail and go on past its end.
        let start = 6 * 4096 + 17;
        let more = pattern(BIG - 8, 0x22);
        let mut want = pattern(8, 0x4B);
        if by_set_len {
            let mut h = ext
                .open_file_rw(&mut dev, Path::new("/keep"), OpenFlags::default(), None)
                .unwrap();
            h.set_len(BIG * 4096)
                .unwrap_or_else(|e| panic!("{case}: no room to grow: {e}"));
            want.resize((BIG * 4096) as usize, 0);
        } else {
            for (k, chunk) in more.chunks(32 * 4096).enumerate() {
                let mut h = ext
                    .open_file_rw(&mut dev, Path::new("/keep"), OpenFlags::default(), None)
                    .unwrap();
                h.seek(SeekFrom::Start((start + k * 32 * 4096) as u64))
                    .unwrap();
                h.write_all(chunk)
                    .unwrap_or_else(|e| panic!("{case}: write {k} ran out of room: {e}"));
            }
            want.truncate(start);
            want.extend_from_slice(&more);
        }
        let (_, mut copy) = crashed_copy(&dev);
        assert_volume_clean(&mut copy, &format!("{case}, crashed"));

        ext.flush(&mut dev).unwrap();
        let re = Ext::open(&mut dev).unwrap();
        assert!(read_path(&re, &mut dev, "/keep") == want, "{case}");
        assert_volume_clean(&mut dev, &case);
    }
}

/// A volume that is simply full still says so, and a create that fails
/// for it leaves nothing behind: with nothing freed there is no commit,
/// and with too little freed the commit happens before the create has
/// allocated anything.
#[test]
fn a_create_that_does_not_fit_even_after_the_commit_leaves_nothing_behind() {
    for kind in [FsKind::Ext3, FsKind::Ext4] {
        let case = format!("{kind:?}");
        let (mut ext, mut dev) = nearly_full_volume(kind);
        let before = dev.as_slice().to_vec();
        let free = ext.sb.free_blocks_count;
        let huge = pattern(BIG, 0x22);
        let create = |ext: &mut Ext, dev: &mut MemoryBackend| {
            ext.add_file_to_streaming(
                dev,
                INO_ROOT_DIR,
                b"huge",
                &mut &huge[..],
                huge.len() as u64,
                FileMeta::with_mode(0o644),
            )
        };
        let err = create(&mut ext, &mut dev).expect_err("a full volume took the file");
        assert!(err.to_string().contains("no free data blocks"), "{err}");
        // No commit: the metadata on the device is untouched.
        let (crashed, copy) = crashed_copy(&dev);
        assert_eq!(crashed.sb.free_blocks_count, free, "{case}");
        assert!(
            copy.as_slice()[..4096 * 64] == before[..4096 * 64],
            "{case}"
        );
        ext.flush(&mut dev).unwrap();
        assert_eq!(ext.sb.free_blocks_count, free, "{case}");
        assert!(ext.path_to_inode(&mut dev, "/huge").is_err());
        assert_volume_clean(&mut dev, &format!("{case}, nothing freed"));

        // Eight blocks freed are not enough either.
        ext.remove_path(&mut dev, "/keep").unwrap();
        let err = create(&mut ext, &mut dev).expect_err("a full volume took the file");
        assert!(err.to_string().contains("no free data blocks"), "{err}");
        ext.flush(&mut dev).unwrap();
        assert_eq!(ext.sb.free_blocks_count, free + 8, "{case}");
        let re = Ext::open(&mut dev).unwrap();
        assert!(re.path_to_inode(&mut dev, "/huge").is_err());
        assert!(re.path_to_inode(&mut dev, "/keep").is_err());
        assert_eq!(read_path(&re, &mut dev, "/big"), pattern(BIG, 0x11));
        assert_volume_clean(&mut dev, &format!("{case}, too little freed"));
    }
}

/// The commit a create runs for itself is an ordinary flush: where the
/// flush fails the create fails with its error and has changed nothing,
/// the freed blocks stay held back, and a handle left stale by a replay
/// is refused as everywhere else.
#[test]
fn the_commit_before_a_create_fails_as_a_flush_does() {
    let (mut ext, mut dev) = nearly_full_volume(FsKind::Ext4);
    ext.remove_path(&mut dev, "/big").unwrap();
    let held = ext.held_block_count();
    let new = pattern(BIG, 0x22);
    let create = |ext: &mut Ext, dev: &mut MemoryBackend| {
        ext.add_file_to_streaming(
            dev,
            INO_ROOT_DIR,
            b"new",
            &mut &new[..],
            new.len() as u64,
            FileMeta::with_mode(0o644),
        )
    };

    // An unreadable journal superblock fails the flush.
    let jinode = ext.read_inode(&mut dev, ext.sb.journal_inum).unwrap();
    let jsb = ext.file_block(&mut dev, &jinode, 0).unwrap() as u64 * 4096;
    let mut saved = vec![0u8; 4096];
    dev.read_at(jsb, &mut saved).unwrap();
    dev.write_at(jsb, &[0u8; 4096]).unwrap();
    let flush_err = ext.flush(&mut dev).unwrap_err().to_string();
    let err = create(&mut ext, &mut dev).expect_err("created without its commit");
    assert_eq!(err.to_string(), flush_err);
    assert!(ext.path_to_inode(&mut dev, "/new").is_err());
    assert_eq!(ext.held_block_count(), held);
    dev.write_at(jsb, &saved).unwrap();

    // A stale handle neither commits nor creates.
    let image = dev.as_slice().to_vec();
    ext.stale_after_replay = Some("test".into());
    let err = create(&mut ext, &mut dev).expect_err("a stale handle created a file");
    assert!(err.to_string().contains("open the volume again"), "{err}");
    assert!(dev.as_slice() == &image[..], "a stale handle wrote");
    ext.stale_after_replay = None;

    // With the journal readable again the same create goes through.
    create(&mut ext, &mut dev).unwrap();
    ext.flush(&mut dev).unwrap();
    let re = Ext::open(&mut dev).unwrap();
    assert_eq!(read_path(&re, &mut dev, "/new"), new);
    assert_volume_clean(&mut dev, "after a failed commit");
}

/// The commit is only for blocks that are held back. A volume without a
/// journal holds none, and a transaction that freed nothing has none:
/// neither is ever asked to commit, however short of room it is. With
/// room to spare a journalled volume is not either (the removal below
/// stays uncommitted through the create that follows it).
#[test]
fn nothing_commits_early_without_held_blocks_or_with_room_to_spare() {
    let opts = FormatOpts {
        kind: FsKind::Ext2,
        ..ext4_opts()
    };
    let mut dev = MemoryBackend::new(opts.blocks_count as u64 * opts.block_size as u64);
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"a", &pattern(16, 1));
    ext.flush(&mut dev).unwrap();
    ext.remove_path(&mut dev, "/a").unwrap();
    assert_eq!(ext.held_block_count(), 0);
    assert!(!ext.should_commit_before_allocating(u64::MAX));

    let (mut ext, mut dev) = nearly_full_volume(FsKind::Ext4);
    assert!(!ext.should_commit_before_allocating(u64::MAX));
    ext.remove_path(&mut dev, "/big").unwrap();
    assert!(ext.should_commit_before_allocating(BIG));
    assert!(!ext.should_commit_before_allocating(8));
    add_file(&mut ext, &mut dev, INO_ROOT_DIR, b"small", &pattern(1, 3));
    assert!(ext.held_block_count() >= BIG);
    let (crashed, mut copy) = crashed_copy(&dev);
    assert_eq!(read_path(&crashed, &mut copy, "/big"), pattern(BIG, 0x11));
}

// ─────────── the HTree insert route checks the on-disk index ───────────

/// An indexed directory (dx_root in logical block 0, one leaf in
/// logical block 1) whose `i_size` claims a third block that is a hole.
/// Returns the image, the directory's inode and the root's block.
fn indexed_dir_with_a_hole() -> (Vec<u8>, u32, u64) {
    let mut dev = MemoryBackend::new(64 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    let names: Vec<String> = (0..4).map(|i| format!("name_{i:04}")).collect();
    let refs: Vec<&[u8]> = names.iter().map(|n| n.as_bytes()).collect();
    let dir = ext
        .add_dir_indexed(
            &mut dev,
            INO_ROOT_DIR,
            b"idx",
            FileMeta::with_mode(0o755),
            &refs,
        )
        .unwrap();
    for n in &names {
        add_file(&mut ext, &mut dev, dir, n.as_bytes(), b"x");
    }
    let bs = ext.layout.block_size;
    let inode = ext.read_inode(&mut dev, dir).unwrap();
    assert_eq!(inode.size, 2 * bs, "dx_root and one leaf");
    ext.patch_inode(&mut dev, dir, |i| i.size = 3 * bs).unwrap();
    ext.flush(&mut dev).unwrap();
    let root = ext.file_block(&mut dev, &inode, 0).unwrap() as u64 * bs as u64;
    (dev.as_slice().to_vec(), dir, root)
}

/// The route to a new entry's leaf comes from the on-disk index, which
/// is not trusted: a table Linux's `dx_probe` refuses, or a block that
/// is the root, a hole or past the directory's end, is refused before
/// anything is staged, instead of appending the entry into the index or
/// staging physical block 0 as a directory block. Block numbers are
/// read as `dx_get_block` reads them, low 28 bits.
#[test]
fn a_damaged_htree_index_is_refused_before_the_insert_writes() {
    let (image, dir, root) = indexed_dir_with_a_hole();
    // (what, byte offset in the root block, little-endian bytes)
    let cases: [(&str, u64, &[u8]); 5] = [
        ("count 0", 34, &0u16.to_le_bytes()),
        ("count above limit", 32, &0u16.to_le_bytes()),
        ("route to the root", 36, &0u32.to_le_bytes()),
        ("route to a hole", 36, &2u32.to_le_bytes()),
        ("route past the end", 36, &7u32.to_le_bytes()),
    ];
    for (what, off, bytes) in cases {
        let mut dev = MemoryBackend::from_bytes(image.clone());
        dev.write_at(root + off, bytes).unwrap();
        let mut root_before = vec![0u8; 4096];
        dev.read_at(root, &mut root_before).unwrap();
        let mut ext = Ext::open(&mut dev).unwrap();
        let err = ext
            .add_file_to_streaming(
                &mut dev,
                dir,
                b"new_name",
                &mut std::io::Cursor::new(Vec::new()),
                0,
                FileMeta::with_mode(0o644),
            )
            .err()
            .unwrap_or_else(|| panic!("{what}: create accepted"));
        assert!(
            matches!(err, crate::Error::InvalidImage(_)),
            "{what}: {err:?}"
        );
        assert!(
            ext.data_block_pos(0).is_none(),
            "{what}: block 0 staged as a directory block"
        );
        let mut root_after = vec![0u8; 4096];
        ext.read_block(&mut dev, (root / 4096) as u32, &mut root_after)
            .unwrap();
        assert!(root_after == root_before, "{what}: the index was changed");
        // Block 0 holds the superblock (rewritten by every flush) and
        // nothing else the flush may touch.
        ext.flush(&mut dev).unwrap();
        let b0 = &dev.as_slice()[..4096];
        assert!(
            b0[..1024] == image[..1024] && b0[2048..] == image[2048..4096],
            "{what}: the flush wrote into block 0"
        );
    }

    // The four reserved high bits of a dx_entry block are ignored.
    let mut dev = MemoryBackend::from_bytes(image);
    dev.write_at(root + 36, &0x1000_0001u32.to_le_bytes())
        .unwrap();
    let mut ext = Ext::open(&mut dev).unwrap();
    add_file(&mut ext, &mut dev, dir, b"new_name", b"y");
    assert!(ext.data_block_pos(0).is_none());
    ext.flush(&mut dev).unwrap();
    let re = Ext::open(&mut dev).unwrap();
    let inode = re.read_inode(&mut dev, dir).unwrap();
    let leaf = re.file_block(&mut dev, &inode, 1).unwrap();
    let mut buf = vec![0u8; 4096];
    re.read_block(&mut dev, leaf, &mut buf).unwrap();
    let data = super::dirent_area(&buf, false, re.has_metadata_csum());
    assert!(
        re.find_name_in_dir_block(data, re.has_filetype(), b"new_name")
            .unwrap()
            .is_some(),
        "the entry is in the leaf the index names"
    );
}

// ───────────────────── auto traits are public API ─────────────────────

/// `Ext` and its readers are shared across threads and caught panics by
/// callers; losing an auto trait is a breaking change, so pin them.
#[test]
fn ext_types_keep_their_auto_traits() {
    fn send<T: Send>() {}
    fn sync<T: Sync>() {}
    fn unwind<T: std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
    send::<Ext>();
    sync::<Ext>();
    unwind::<Ext>();
    send::<super::FileReader<'static>>();
}

#[test]
fn failed_block_map_allocation_can_be_flushed_and_retried() {
    for kind in [FsKind::Ext2, FsKind::Ext3, FsKind::Ext4] {
        let opts = FormatOpts {
            kind,
            block_size: 1024,
            blocks_count: 4096,
            journal_blocks: if kind == FsKind::Ext2 { 0 } else { 1024 },
            ..ext4_opts()
        };
        let mut dev = MemoryBackend::new(4 << 20);
        let mut fs = Ext::format_with(&mut dev, &opts).unwrap();
        fs.flush(&mut dev).unwrap();
        let free = fs.sb.free_blocks_count;
        let inodes = fs.sb.free_inodes_count;
        // All but one free block will go to data. Enough for the first
        // map node, but too little to finish the indirect or extent tree.
        let n = u64::from(free - 1);
        let bytes = if kind == FsKind::Ext4 {
            fs.set_sparse(true);
            striped(n * 2, 1024)
        } else {
            vec![42; n as usize * 1024]
        };
        let meta = FileMeta::with_mode(0o644);
        assert!(
            fs.add_file_to_streaming(
                &mut dev,
                2,
                b"retry",
                &mut bytes.as_slice(),
                bytes.len() as u64,
                meta
            )
            .is_err()
        );
        assert!(
            fs.add_dir_to_with_blocks(&mut dev, 2, b"huge", meta, free + 1)
                .is_err()
        );
        let mut short = std::io::Cursor::new(vec![17; 1 << 20]);
        assert!(
            fs.add_file_to_streaming(&mut dev, 2, b"retry", &mut short, 2 << 20, meta)
                .is_err()
        );
        fs.flush(&mut dev).unwrap();
        assert_eq!(fs.sb.free_blocks_count, free);
        assert_eq!(fs.sb.free_inodes_count, inodes);
        assert_volume_clean(&mut dev, "after failed allocation");
        add_file(&mut fs, &mut dev, 2, b"retry", b"ok");
        fs.flush(&mut dev).unwrap();
        assert_eq!(
            read_path(&Ext::open(&mut dev).unwrap(), &mut dev, "/retry"),
            b"ok"
        );
        assert_volume_clean(&mut dev, "after retry");
    }
}

#[test]
fn empty_index_hints_and_symlinks_on_small_blocks() {
    let opts = FormatOpts {
        block_size: 1024,
        blocks_count: 8192,
        ..ext4_opts()
    };
    let mut dev = MemoryBackend::new(8 << 20);
    let mut fs = Ext::format_with(&mut dev, &opts).unwrap();
    let meta = FileMeta::with_mode(0o755);
    let dir = fs.add_dir_indexed(&mut dev, 2, b"idx", meta, &[]).unwrap();
    for bad in [&b""[..], b"a\0z", &[b'x'; 1024]] {
        assert!(fs.add_symlink_to(&mut dev, dir, b"bad", bad, meta).is_err());
    }
    for n in [59, 60, 61, 1023] {
        let name = format!("link{n}");
        fs.add_symlink_to(&mut dev, dir, name.as_bytes(), &vec![b'z'; n], meta)
            .unwrap();
    }
    fs.flush(&mut dev).unwrap();
    assert_volume_clean(&mut dev, "small-block symlinks");
}

#[cfg(unix)]
#[test]
fn build_host_tree_charges_data_once_and_links_across_directories() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("sub")).unwrap();
    let bytes = vec![0x73; 1 << 20];
    std::fs::write(root.join("a"), &bytes).unwrap();
    std::fs::hard_link(root.join("a"), root.join("sub/b")).unwrap();
    std::fs::hard_link(root.join("a"), root.join("c")).unwrap();

    let mut plan = super::BuildPlan::new(1024, FsKind::Ext2);
    plan.scan_host_path(root).unwrap();
    let size = u64::from(plan.blocks_count()) * 1024;
    assert!(size < 2 << 20, "copied link data into size plan: {size}");
    let mut dev = MemoryBackend::new(size);
    Ext::build_from_host_dir(&mut dev, root, FsKind::Ext2, 1024).unwrap();
    let ext = Ext::open(&mut dev).unwrap();
    let ino = ext.path_to_inode(&mut dev, "/a").unwrap();
    assert_eq!(ext.read_inode(&mut dev, ino).unwrap().links_count, 3);
    for path in ["/sub/b", "/c"] {
        assert_eq!(ext.path_to_inode(&mut dev, path).unwrap(), ino);
        assert_eq!(read_path(&ext, &mut dev, path), bytes);
    }
}
