//! Regression tests for what `Ext::open` and the read path accept.
//!
//! Like `regress`, every image is built through `MemoryBackend` with the
//! crate's own formatter and then patched into the shape under test, so
//! nothing here needs e2fsprogs.

use std::io::Read as _;

use super::constants::{self, INO_ROOT_DIR, SUPERBLOCK_OFFSET, SUPERBLOCK_SIZE};
use super::{Ext, FormatOpts, FsKind};
use crate::block::{BlockDevice, MemoryBackend};
use crate::fs::FileMeta;

fn add_file(ext: &mut Ext, dev: &mut MemoryBackend, name: &[u8], body: &[u8]) -> u32 {
    ext.add_file_to_streaming(
        dev,
        INO_ROOT_DIR,
        name,
        &mut std::io::Cursor::new(body.to_vec()),
        body.len() as u64,
        FileMeta::with_mode(0o644),
    )
    .expect("add file")
}

fn read_ino(ext: &Ext, dev: &mut MemoryBackend, ino: u32) -> crate::Result<Vec<u8>> {
    let mut out = Vec::new();
    ext.open_file_reader(dev, ino)?.read_to_end(&mut out)?;
    Ok(out)
}

/// Rewrite the primary superblock through `patch`, re-stamping its
/// checksum when the (patched) superblock has `metadata_csum`.
fn patch_sb(dev: &mut MemoryBackend, patch: impl FnOnce(&mut [u8; SUPERBLOCK_SIZE])) {
    let mut sb = [0u8; SUPERBLOCK_SIZE];
    dev.read_at(SUPERBLOCK_OFFSET, &mut sb).unwrap();
    patch(&mut sb);
    let ro_compat = u32::from_le_bytes(sb[100..104].try_into().unwrap());
    if ro_compat & constants::feature::RO_COMPAT_METADATA_CSUM != 0 {
        let c = super::csum::superblock(&sb);
        sb[1020..1024].copy_from_slice(&c.to_le_bytes());
    }
    dev.write_at(SUPERBLOCK_OFFSET, &sb).unwrap();
}

fn put32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Byte offset of inode `ino`'s slot on the device.
fn inode_offset(ext: &Ext, ino: u32) -> u64 {
    let (g, idx) = ext.inode_location(ino);
    ext.layout.groups[g as usize].inode_table as u64 * ext.layout.block_size as u64
        + idx as u64 * ext.layout.inode_size as u64
}

fn ext4_opts() -> FormatOpts {
    FormatOpts {
        kind: FsKind::Ext4,
        block_size: 4096,
        blocks_count: 4096,
        inodes_count: 64,
        sparse_super: true,
        ..FormatOpts::default()
    }
}

// ───────────────────────── group count vs. the device ─────────────────────────

/// A superblock with `blocks_per_group` 1 and `blocks_count` near 2^32
/// passed every check and had the layout reserve a 32-byte entry for
/// each of four billion groups (128 GiB) before anything looked at the
/// device. It is refused before the reservation.
#[test]
fn open_refuses_a_group_count_the_device_cannot_hold() {
    let mut dev = MemoryBackend::new(256 * 1024);
    let opts = FormatOpts {
        blocks_count: 256,
        ..FormatOpts::default()
    };
    let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
    ext.flush(&mut dev).unwrap();
    Ext::open(&mut dev).expect("the unpatched image opens");

    // One block per group, as many blocks as 32 bits count.
    let mut tiny_groups = MemoryBackend::from_bytes(dev.as_slice().to_vec());
    patch_sb(&mut tiny_groups, |sb| {
        put32(sb, 4, u32::MAX);
        put32(sb, 32, 1);
    });
    assert!(matches!(
        Ext::open(&mut tiny_groups),
        Err(crate::Error::InvalidImage(_))
    ));

    // Groups large enough to hold their own bitmaps and inode table, so
    // the superblock is consistent with itself: only the device says
    // there is no room for 2^29 of them.
    let mut many_groups = MemoryBackend::from_bytes(dev.as_slice().to_vec());
    patch_sb(&mut many_groups, |sb| {
        put32(sb, 4, u32::MAX);
        put32(sb, 32, 8);
        put32(sb, 40, 8); // inodes_per_group: a one-block inode table
    });
    assert!(matches!(
        Ext::open(&mut many_groups),
        Err(crate::Error::InvalidImage(_))
    ));
}

// ───────────────────────────── symlink size cap ─────────────────────────────

/// The symlink size cap looked at `i_size` only, while the slow-symlink
/// reader goes by the 64-bit size: `i_size_high` 25 made a 100-byte
/// target read as 100 GiB, into memory.
#[test]
fn symlink_with_a_forged_size_high_is_refused() {
    let mut dev = MemoryBackend::new(1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &FormatOpts::default()).unwrap();
    let target = vec![b'x'; 100];
    let ino = ext
        .add_symlink_to(
            &mut dev,
            INO_ROOT_DIR,
            b"slow",
            &target,
            FileMeta::with_mode(0o777),
        )
        .unwrap();
    ext.flush(&mut dev).unwrap();
    let ext = Ext::open(&mut dev).unwrap();
    assert_eq!(
        ext.read_symlink_target(&mut dev, ino).unwrap().as_bytes(),
        &target[..]
    );

    // i_size_high (i_dir_acl) is at 0x6C of the inode.
    let off = inode_offset(&ext, ino);
    dev.write_at(off + 0x6C, &25u32.to_le_bytes()).unwrap();
    let ext = Ext::open(&mut dev).unwrap();
    assert_eq!(ext.read_inode(&mut dev, ino).unwrap().size, 100);
    assert!(matches!(
        ext.read_symlink_target(&mut dev, ino),
        Err(crate::Error::InvalidImage(_))
    ));
}

// ───────────────────── block numbers past 32 bits or the volume ─────────────────────

/// An ext4 volume of `blocks_count` blocks on a device twice that size,
/// so a block number just past the volume still names readable bytes.
fn ext4_on_a_larger_device(opts: &FormatOpts) -> (MemoryBackend, Ext) {
    let size = opts.blocks_count as u64 * opts.block_size as u64;
    let mut dev = MemoryBackend::new(2 * size);
    let ext = Ext::format_with(&mut dev, opts).unwrap();
    (dev, ext)
}

/// `s_blocks_count_hi` was never read: a 64bit volume of 2^32 blocks or
/// more opened as one with only the low half of its count.
#[test]
fn a_volume_of_more_than_32_bit_blocks_is_refused() {
    let opts = FormatOpts {
        use_64bit: true,
        ..ext4_opts()
    };
    let (mut dev, mut ext) = ext4_on_a_larger_device(&opts);
    ext.flush(&mut dev).unwrap();
    Ext::open(&mut dev).expect("the unpatched image opens");
    patch_sb(&mut dev, |sb| put32(sb, 0x150, 1));
    match Ext::open(&mut dev) {
        Err(crate::Error::Unsupported(m)) => assert!(m.contains("2^32"), "{m}"),
        other => panic!("expected Unsupported, got {:?}", other.map(|_| ())),
    }
}

/// The upper halves of a 64-byte descriptor's locations were ignored,
/// and the lower halves never compared with the block count: bitmaps
/// and inodes were read from wherever the low 32 bits pointed.
#[test]
fn group_descriptor_locations_outside_the_volume_are_refused() {
    let opts = FormatOpts {
        use_64bit: true,
        ..ext4_opts()
    };
    let (mut dev, mut ext) = ext4_on_a_larger_device(&opts);
    ext.flush(&mut dev).unwrap();
    assert_eq!(ext.layout.desc_size, 64);
    let gdt = ext.layout.gdt_block_locations(0)[0] as u64 * 4096;
    let pristine = dev.as_slice().to_vec();

    // bg_inode_table_hi = 1: the table "is" 2^32 blocks further on.
    dev.write_at(gdt + 0x28, &1u32.to_le_bytes()).unwrap();
    assert!(matches!(
        Ext::open(&mut dev),
        Err(crate::Error::InvalidImage(_))
    ));

    // bg_inode_bitmap_lo just past the last block of the volume.
    let mut dev = MemoryBackend::from_bytes(pristine);
    dev.write_at(gdt + 4, &opts.blocks_count.to_le_bytes())
        .unwrap();
    assert!(matches!(
        Ext::open(&mut dev),
        Err(crate::Error::InvalidImage(_))
    ));
}

/// Overwrite the 60-byte `i_block` of `ino` on disk.
fn write_iblock(ext: &Ext, dev: &mut MemoryBackend, ino: u32, iblock: &[u8; 60]) {
    dev.write_at(inode_offset(ext, ino) + 0x28, iblock).unwrap();
}

/// An index entry's 48-bit child pointer was cut to 32 bits, so a
/// pointer 2^32 blocks past a real leaf read that leaf with no error.
#[test]
fn extent_index_child_past_32_bit_block_numbers_is_refused() {
    use super::extent::{self, ExtentIdx};
    let (mut dev, mut ext) = ext4_on_a_larger_device(&ext4_opts());
    let body = vec![0x5Au8; 4096];
    let ino = add_file(&mut ext, &mut dev, b"f", &body);
    ext.flush(&mut dev).unwrap();
    let ext = Ext::open(&mut dev).unwrap();
    let inode = ext.read_inode(&mut dev, ino).unwrap();

    // Turn the depth-0 tree into a depth-1 one by hand: the inode's
    // extents move to a leaf in the volume's (free) last block.
    let iblock = extent::iblock_to_bytes(&inode.block);
    let (_, runs) = extent::decode_depth0_iblock(&iblock).unwrap();
    assert_eq!(runs.len(), 1);
    let leaf_blk = ext.layout.blocks_count - 1;
    let mut leaf = vec![0u8; 4096];
    leaf[..12].copy_from_slice(&extent::encode_header(1, 340, 0));
    leaf[12..24].copy_from_slice(&extent::encode_leaf(runs[0]));
    dev.write_at(leaf_blk as u64 * 4096, &leaf).unwrap();
    let idx = |leaf: u64| extent::encode_idx_iblock(&[ExtentIdx { block: 0, leaf }], 1);
    write_iblock(&ext, &mut dev, ino, &idx(leaf_blk as u64));
    assert_eq!(read_ino(&ext, &mut dev, ino).unwrap(), body);

    write_iblock(&ext, &mut dev, ino, &idx((1 << 32) | leaf_blk as u64));
    assert!(read_ino(&ext, &mut dev, ino).is_err());
    let inode = ext.read_inode(&mut dev, ino).unwrap();
    assert!(matches!(
        ext.file_block(&mut dev, &inode, 0),
        Err(crate::Error::InvalidImage(_))
    ));
}

/// A block number below 2^32 but at or past `s_blocks_count` was
/// followed: the file read whatever the device holds after the volume.
#[test]
fn block_pointers_past_the_volume_are_refused() {
    use super::extent::{self, ExtentRun};
    // Extent-mapped (ext4).
    let (mut dev, mut ext) = ext4_on_a_larger_device(&ext4_opts());
    let ino = add_file(&mut ext, &mut dev, b"f", &[0x5Au8; 4096]);
    ext.flush(&mut dev).unwrap();
    let ext = Ext::open(&mut dev).unwrap();
    let past = ext.layout.blocks_count + 5;
    dev.write_at(past as u64 * 4096, &[0xEEu8; 4096]).unwrap();
    for physical in [past as u64, (1 << 32) | 7] {
        let run = ExtentRun {
            logical: 0,
            len: 1,
            physical,
        };
        let iblock = extent::pack_into_iblock(&[run]).unwrap();
        write_iblock(&ext, &mut dev, ino, &iblock);
        assert!(
            read_ino(&ext, &mut dev, ino).is_err(),
            "extent at {physical}"
        );
        let inode = ext.read_inode(&mut dev, ino).unwrap();
        assert!(matches!(
            ext.file_block(&mut dev, &inode, 0),
            Err(crate::Error::InvalidImage(_))
        ));
    }

    // Indirect-mapped (ext2): a direct pointer, then an indirect block.
    let opts = FormatOpts {
        blocks_count: 1024,
        ..FormatOpts::default()
    };
    let (mut dev, mut ext) = ext4_on_a_larger_device(&opts);
    let ino = add_file(&mut ext, &mut dev, b"f", &vec![0x5Au8; 13 * 1024]);
    ext.flush(&mut dev).unwrap();
    let ext = Ext::open(&mut dev).unwrap();
    let inode = ext.read_inode(&mut dev, ino).unwrap();
    let past = ext.layout.blocks_count + 5;
    dev.write_at(past as u64 * 1024, &[0xEEu8; 1024]).unwrap();
    let mut iblock = extent::iblock_to_bytes(&inode.block);
    put32(&mut iblock, 0, past);
    write_iblock(&ext, &mut dev, ino, &iblock);
    assert!(read_ino(&ext, &mut dev, ino).is_err());
    // The single-indirect block itself.
    let mut iblock = extent::iblock_to_bytes(&inode.block);
    put32(&mut iblock, 4 * constants::IDX_INDIRECT, past);
    write_iblock(&ext, &mut dev, ino, &iblock);
    let inode = ext.read_inode(&mut dev, ino).unwrap();
    assert!(matches!(
        ext.file_block(&mut dev, &inode, 12),
        Err(crate::Error::InvalidImage(_))
    ));
    assert!(read_ino(&ext, &mut dev, ino).is_err());
}

/// `FileReader` cut `pos / block_size` to 32 bits: past the last logical
/// block a file can map, a forged size made it wrap around and serve the
/// start of the file again.
#[test]
fn reading_past_the_last_logical_block_does_not_wrap() {
    use std::io::{Seek as _, SeekFrom};
    let mut dev = MemoryBackend::new(1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &FormatOpts::default()).unwrap();
    let ino = add_file(&mut ext, &mut dev, b"f", &[0x5Au8; 1024]);
    ext.flush(&mut dev).unwrap();
    let ext = Ext::open(&mut dev).unwrap();
    // 2^32 blocks of 1 KiB and one more: i_size_high = 1024.
    dev.write_at(inode_offset(&ext, ino) + 0x6C, &1024u32.to_le_bytes())
        .unwrap();
    let mut r = ext.open_file_reader(&mut dev, ino).unwrap();
    r.seek(SeekFrom::Start(1 << 42)).unwrap();
    let mut buf = [0u8; 1024];
    assert!(r.read(&mut buf).is_err());
    let mut byte = [0u8; 1];
    assert!(r.read(&mut byte).is_err());
}

// ───────────────────────── incompat features at open ─────────────────────────

/// `Ext::open` read a volume whatever incompat bits it carried, though
/// such a bit says the layout is not what a reader without it expects.
#[test]
fn open_refuses_incompat_features_it_does_not_read() {
    use constants::feature as f;
    let mut dev = MemoryBackend::new(16 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    let ino = add_file(&mut ext, &mut dev, b"f", b"plain");
    ext.flush(&mut dev).unwrap();
    let pristine = dev.as_slice().to_vec();
    let with = |bits: u32| {
        let mut dev = MemoryBackend::from_bytes(pristine.clone());
        patch_sb(&mut dev, |sb| {
            let cur = u32::from_le_bytes(sb[96..100].try_into().unwrap());
            put32(sb, 96, cur | bits);
        });
        dev
    };

    for (bits, name) in [
        (f::INCOMPAT_DIRDATA, "dirdata"),
        (f::INCOMPAT_COMPRESSION, "compression"),
        (f::INCOMPAT_JOURNAL_DEV, "journal_dev"),
        (0x8000_0000, "unknown incompat 0x80000000"),
    ] {
        match Ext::open(&mut with(bits)) {
            Err(crate::Error::Unsupported(m)) => assert!(m.contains(name), "{m}"),
            other => panic!("{name}: expected Unsupported, got {:?}", other.map(|_| ())),
        }
    }

    // Features that leave what is read here as it was: still opened,
    // still not written.
    for bits in [f::INCOMPAT_MMP, f::INCOMPAT_CASEFOLD, f::INCOMPAT_ENCRYPT] {
        let mut dev = with(bits);
        let ext = Ext::open(&mut dev).unwrap_or_else(|e| panic!("{bits:#x}: {e}"));
        assert_eq!(read_ino(&ext, &mut dev, ino).unwrap(), b"plain");
        assert!(ext.check_writable().is_err(), "{bits:#x}");
    }
}

/// On an `encrypt` volume an encrypted file's blocks are ciphertext:
/// it stays listed, but its content is refused rather than returned.
#[test]
fn an_encrypted_file_is_listed_but_not_read() {
    let mut dev = MemoryBackend::new(16 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    let ino = add_file(&mut ext, &mut dev, b"secret", &[0x5Au8; 4096]);
    ext.flush(&mut dev).unwrap();
    patch_sb(&mut dev, |sb| {
        let cur = u32::from_le_bytes(sb[96..100].try_into().unwrap());
        put32(sb, 96, cur | constants::feature::INCOMPAT_ENCRYPT);
    });
    let ext = Ext::open(&mut dev).unwrap();
    let inode = ext.read_inode(&mut dev, ino).unwrap();
    let flags = inode.flags | constants::EXT4_ENCRYPT_FL;
    dev.write_at(inode_offset(&ext, ino) + 0x20, &flags.to_le_bytes())
        .unwrap();
    let names: Vec<String> = ext
        .list_inode(&mut dev, INO_ROOT_DIR)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(names.iter().any(|n| n == "secret"), "{names:?}");
    assert!(matches!(
        ext.open_file_reader(&mut dev, ino).map(|_| ()),
        Err(crate::Error::Unsupported(_))
    ));
}

// ───────────────────────────────── bigalloc ─────────────────────────────────

const BIGALLOC_CLUSTER_BITS: u32 = 4;

/// A file's inode number and content.
type FileBody = (u32, Vec<u8>);

/// A one-group ext4 volume turned into the `bigalloc` shape
/// `mke2fs -O bigalloc -C 65536 -b 4096` gives: 16-block clusters, 32768
/// clusters and so 524288 blocks per group, a block bitmap with one bit
/// per cluster, and descriptor / superblock free counts to match. The
/// formatter does not write bigalloc, so its image is converted in
/// place; `flags` is OR-ed into the group's `bg_flags`. Returns the
/// device, the cluster bitmap written, and the two files' inodes and
/// bodies.
fn bigalloc_image(flags: u16) -> (MemoryBackend, Vec<u8>, [FileBody; 2]) {
    use constants::feature as f;
    let bs = 4096u32;
    let mut dev = MemoryBackend::new(16 * 1024 * 1024);
    let mut ext = Ext::format_with(&mut dev, &ext4_opts()).unwrap();
    let small = b"hello bigalloc\n".to_vec();
    // Anything not constant, a few hundred KiB of it.
    let large: Vec<u8> = (0..300_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    let files = [
        (add_file(&mut ext, &mut dev, b"a.txt", &small), small),
        (add_file(&mut ext, &mut dev, b"r.bin", &large), large),
    ];
    ext.flush(&mut dev).unwrap();
    assert_eq!(ext.layout.num_groups(), 1);
    assert_eq!(ext.layout.desc_size, 32);
    let blocks = ext.layout.blocks_count;
    let clusters = blocks >> BIGALLOC_CLUSTER_BITS;
    let g = ext.layout.groups[0];

    // Block bitmap → cluster bitmap: a cluster is in use when any of its
    // blocks is; the bits past the last cluster are padding.
    let mut by_block = vec![0u8; bs as usize];
    dev.read_at(g.block_bitmap as u64 * bs as u64, &mut by_block)
        .unwrap();
    let mut by_cluster = vec![0u8; bs as usize];
    for blk in 0..blocks {
        if super::group::test_bit(&by_block, blk) {
            super::group::set_bit(&mut by_cluster, blk >> BIGALLOC_CLUSTER_BITS);
        }
    }
    let used = (0..clusters)
        .filter(|&c| super::group::test_bit(&by_cluster, c))
        .count() as u32;
    for bit in clusters..bs * 8 {
        super::group::set_bit(&mut by_cluster, bit);
    }
    dev.write_at(g.block_bitmap as u64 * bs as u64, &by_cluster)
        .unwrap();

    // Descriptor: free clusters, flags, bitmap and descriptor checksums.
    let seed = ext.csum_seed();
    let gdt = ext.layout.gdt_block_locations(0)[0] as u64 * bs as u64;
    let mut desc = [0u8; 32];
    dev.read_at(gdt, &mut desc).unwrap();
    desc[12..14].copy_from_slice(&((clusters - used) as u16).to_le_bytes());
    let bg_flags = u16::from_le_bytes(desc[18..20].try_into().unwrap()) | flags;
    desc[18..20].copy_from_slice(&bg_flags.to_le_bytes());
    let bbm = super::csum::bitmap(seed, &by_cluster[..(clusters / 8) as usize]);
    desc[0x18..0x1A].copy_from_slice(&(bbm as u16).to_le_bytes());
    desc[0x1E..0x20].fill(0);
    let bg = super::csum::group_desc(seed, 0, &desc);
    desc[0x1E..0x20].copy_from_slice(&bg.to_le_bytes());
    dev.write_at(gdt, &desc).unwrap();

    patch_sb(&mut dev, |sb| {
        let log_block_size = u32::from_le_bytes(sb[24..28].try_into().unwrap());
        let ro = u32::from_le_bytes(sb[100..104].try_into().unwrap());
        put32(sb, 100, ro | f::RO_COMPAT_BIGALLOC);
        put32(sb, 28, log_block_size + BIGALLOC_CLUSTER_BITS); // s_log_cluster_size
        put32(sb, 36, 8 * bs); // s_clusters_per_group
        put32(sb, 32, (8 * bs) << BIGALLOC_CLUSTER_BITS); // s_blocks_per_group
        put32(sb, 12, (clusters - used) << BIGALLOC_CLUSTER_BITS); // free blocks
    });
    (dev, by_cluster, files)
}

/// 0.6 checked `blocks_per_group` against the bits of one bitmap block
/// on every volume. With `bigalloc` the bitmap counts clusters, so a
/// group has `clusters_per_group` times the cluster's blocks: every
/// such volume with clusters larger than a block was refused at open.
#[test]
fn a_bigalloc_volume_opens_and_reads() {
    let (mut dev, by_cluster, files) = bigalloc_image(0);
    let ext = Ext::open(&mut dev).expect("a bigalloc volume opens");
    assert_eq!(ext.layout.blocks_per_group, 524_288);
    assert_eq!(ext.sb.cluster_bits(), BIGALLOC_CLUSTER_BITS);
    assert_eq!(ext.layout.num_groups(), 1);
    assert_eq!(ext.groups[0].block_bitmap, by_cluster);
    for (ino, body) in &files {
        assert_eq!(&read_ino(&ext, &mut dev, *ino).unwrap(), body);
    }
    let by_path = ext.path_to_inode(&mut dev, "/a.txt").unwrap();
    assert_eq!(by_path, files[0].0);
}

/// Reading a bigalloc volume must stay all that happens to it: its
/// bitmaps and free counts are in clusters, and every writer here works
/// in blocks. None of them may touch it, or index past a bitmap.
#[test]
fn a_bigalloc_volume_is_never_modified() {
    use crate::fs::Filesystem as _;
    let (mut dev, by_cluster, files) = bigalloc_image(0);
    let pristine = dev.as_slice().to_vec();
    let mut ext = Ext::open(&mut dev).unwrap();
    assert!(matches!(
        ext.check_writable(),
        Err(crate::Error::Unsupported(_))
    ));
    assert!(matches!(
        ext.create_dir(&mut dev, "/d".as_ref(), FileMeta::with_mode(0o755)),
        Err(crate::Error::Unsupported(_))
    ));
    // The inherent entry points, which do not go through check_writable.
    assert!(matches!(
        ext.alloc_data_block(),
        Err(crate::Error::Unsupported(_))
    ));
    assert!(
        ext.add_file_to_streaming(
            &mut dev,
            INO_ROOT_DIR,
            b"new",
            &mut std::io::Cursor::new(vec![1u8; 9000]),
            9000,
            FileMeta::with_mode(0o644),
        )
        .is_err()
    );
    // A block far enough into the group that its offset is past the
    // cluster bitmap's bits on a volume with larger groups; here just
    // one whose cluster must stay marked.
    let inode = ext.read_inode(&mut dev, files[1].0).unwrap();
    let blk = ext.file_block(&mut dev, &inode, 0).unwrap();
    ext.free_block(blk);
    assert!(!ext.block_is_free(blk));
    assert_eq!(ext.groups[0].block_bitmap, by_cluster);
    let free = (
        ext.sb.free_blocks_count,
        ext.groups[0].desc.free_blocks_count,
    );
    ext.statfs(&mut dev).unwrap();
    assert!(matches!(
        ext.flush(&mut dev),
        Err(crate::Error::Unsupported(_))
    ));
    assert_eq!(
        (
            ext.sb.free_blocks_count,
            ext.groups[0].desc.free_blocks_count
        ),
        free
    );
    assert_eq!(dev.as_slice(), &pristine[..]);

    // Resize and verify refuse it rather than read its bitmaps as blocks.
    let plan = super::resize::plan_resize(&mut dev, 32 * 1024 * 1024, &Default::default()).unwrap();
    assert!(!plan.is_feasible());
    let report = super::verify::verify(&mut dev, &Default::default()).unwrap();
    assert!(!report.is_clean());
    assert_eq!(dev.as_slice(), &pristine[..]);
}

/// A `BLOCK_UNINIT` group's bitmap is synthesised at open. That set
/// bits by block offset in what, with bigalloc, is a bitmap of clusters:
/// the wrong bits, and past the end of the bitmap for metadata lying
/// `8 * block_size` blocks or more into the group.
#[test]
fn block_uninit_bitmap_of_a_bigalloc_group_is_in_clusters() {
    use super::group::{BG_BLOCK_UNINIT, GroupDesc, test_bit};
    let (mut dev, _, files) = bigalloc_image(BG_BLOCK_UNINIT);
    let ext = Ext::open(&mut dev).expect("opens");
    let g = ext.layout.groups[0];
    let bm = &ext.groups[0].block_bitmap;
    let clusters = ext.layout.blocks_count >> BIGALLOC_CLUSTER_BITS;
    let mut expect = vec![false; clusters as usize];
    let meta = (0..ext.layout.base_meta_blocks(0))
        .chain([g.block_bitmap, g.inode_bitmap])
        .chain(g.inode_table..g.inode_table + ext.layout.inode_table_blocks);
    for blk in meta {
        expect[(blk >> BIGALLOC_CLUSTER_BITS) as usize] = true;
    }
    for c in 0..clusters {
        assert_eq!(test_bit(bm, c), expect[c as usize], "cluster {c}");
    }
    assert!((clusters..8 * 4096).all(|bit| test_bit(bm, bit)));
    for (ino, body) in &files {
        assert_eq!(&read_ino(&ext, &mut dev, *ino).unwrap(), body);
    }

    // Metadata far into a large group: 1 KiB blocks, 16-block clusters,
    // 131072 blocks in the group and a bitmap of 8192 bits. Block offset
    // 9000 is cluster 562; as a bit index it is past the bitmap.
    let mut sb = super::superblock::Superblock::ext2_default();
    sb.feature_ro_compat = constants::feature::RO_COMPAT_BIGALLOC;
    sb.log_block_size = 0;
    sb.log_frag_size = BIGALLOC_CLUSTER_BITS;
    sb.frags_per_group = 8192;
    sb.blocks_per_group = 8192 << BIGALLOC_CLUSTER_BITS;
    sb.blocks_count = sb.blocks_per_group;
    sb.inodes_per_group = 16;
    sb.inodes_count = 16;
    sb.inode_size = 128;
    let layout = super::layout::from_superblock(&sb).unwrap();
    let desc = GroupDesc {
        block_bitmap: 9000,
        inode_bitmap: 9001,
        inode_table: 9002,
        ..GroupDesc::default()
    };
    let bm = super::synth_block_bitmap(&layout, 0, &desc, sb.cluster_bits());
    assert_eq!(bm.len(), 1024);
    assert!(test_bit(&bm, 9000 >> BIGALLOC_CLUSTER_BITS));
    assert!(!test_bit(&bm, (9000 >> BIGALLOC_CLUSTER_BITS) + 1));
    assert!(test_bit(&bm, 0), "superblock and descriptors");
    assert!(!test_bit(&bm, 8191), "the last cluster is inside the group");
}
