//! Regression tests for what `Ext::open` and the read path accept.
//!
//! Like `regress`, every image is built through `MemoryBackend` with the
//! crate's own formatter and then patched into the shape under test, so
//! nothing here needs e2fsprogs.

use super::constants::{self, INO_ROOT_DIR, SUPERBLOCK_OFFSET, SUPERBLOCK_SIZE};
use super::{Ext, FormatOpts};
use crate::block::{BlockDevice, MemoryBackend};
use crate::fs::FileMeta;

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
