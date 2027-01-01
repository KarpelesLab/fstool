#![cfg(feature = "ext")]

use fstool::block::{BlockDevice, FileBackend, MemoryBackend};
use fstool::fs::ext::{Ext, FormatOpts, FsKind};
use fstool::fs::verify::{DiagCode, Truncation, VerifyOpts, VerifyReport, verify_volume};
use fstool::fs::{FileMeta, Filesystem};
use fstool::{Image, Result};
use std::process::Command;

fn volume(kind: FsKind) -> Result<(MemoryBackend, Ext)> {
    let mut dev = MemoryBackend::new(8 << 20);
    let mut opts = FormatOpts::default();
    opts.kind = kind;
    opts.block_size = 1024;
    opts.blocks_count = 8192;
    opts.inodes_count = 512;
    opts.inode_size = 256;
    opts.use_64bit = kind == FsKind::Ext4;
    opts.metadata_csum_seed = kind == FsKind::Ext4;
    let mut fs = Ext::format_with(&mut dev, &opts)?;
    fs.create_dir(&mut dev, "/dir".as_ref(), FileMeta::with_mode(0o755))?;
    fs.create_file_streaming(
        &mut dev,
        "/dir/file".as_ref(),
        &mut std::io::repeat(42),
        300 << 10,
        FileMeta::with_mode(0o644),
    )?;
    fs.flush(&mut dev)?;
    Ok((dev, fs))
}

fn clean(report: &VerifyReport) {
    assert!(report.is_clean(), "{report:#?}");
}

#[test]
fn ext_family_checks_are_read_only_and_bounded() -> Result<()> {
    for kind in [FsKind::Ext2, FsKind::Ext3, FsKind::Ext4] {
        let (mut dev, _) = volume(kind)?;
        let bytes = dev.as_slice().to_owned();
        let report = verify_volume(&mut dev, &VerifyOpts::default())?;
        clean(&report);
        assert_eq!(report.stats.folders, 3);
        assert_eq!(report.stats.files, 1);
        assert!(report.stats.extents > 0);
        assert_eq!(bytes, dev.as_slice());
        for limit in [
            Truncation::Nodes,
            Truncation::Memory,
            Truncation::Records,
            Truncation::Extents,
        ] {
            let mut opts = VerifyOpts::default();
            match limit {
                Truncation::Nodes => opts.max_nodes = 0,
                Truncation::Memory => opts.max_bitmap_bytes = 0,
                Truncation::Records => opts.max_records = 0,
                Truncation::Extents => opts.max_extents = 0,
                _ => unreachable!(),
            }
            let report = verify_volume(&mut dev, &opts)?;
            assert!(!report.is_clean());
            assert!(report.truncated.contains(&limit), "{report:#?}");
        }
    }
    Ok(())
}

#[test]
fn checksums_cover_every_group_structure_and_directory() -> Result<()> {
    let (mut dev, fs) = volume(FsKind::Ext4)?;
    let g = fs.layout.groups[0];
    let bs = u64::from(fs.layout.block_size);
    let root = fs.read_inode(&mut dev, 2)?;
    let block = u64::from(fs.file_block(&mut dev, &root, 0)?);
    for (name, off) in [
        ("superblock", 1024 + 1000),
        ("group-descriptor", 2 * bs + 30),
        ("block-bitmap", bs * u64::from(g.block_bitmap)),
        ("inode-bitmap", bs * u64::from(g.inode_bitmap)),
        ("inode", bs * u64::from(g.inode_table) + 256 + 12),
        ("directory", bs * block + bs - 1),
    ] {
        let b = dev.as_slice()[off as usize];
        dev.write_at(off, &[b ^ 1])?;
        let report = verify_volume(&mut dev, &VerifyOpts::default())?;
        assert!(
            report.errors().any(|d| d.code == DiagCode::ChecksumMismatch && d.location.structure == Some(name)),
            "{name}: {report:#?}"
        );
        dev.write_at(off, &[b])?;
    }
    Ok(())
}

#[test]
fn unchecksummed_counts_bounds_and_duplicate_claims() -> Result<()> {
    let (mut dev, fs) = volume(FsKind::Ext2)?;
    let g = fs.layout.groups[0];
    let bs = u64::from(fs.layout.block_size);
    let root_offset = u64::from(g.inode_table) * bs + 256;
    let root = fs.read_inode(&mut dev, 2)?;
    for (off, value, code) in [
        (1024 + 12, 0, DiagCode::FreeCountMismatch),
        (1024 + 4, u32::MAX, DiagCode::VolumeLargerThanDevice),
        (1024 + 24, 32, DiagCode::HeaderFieldInvalid),
        (1024 + 96, 4, DiagCode::JournalNotEmpty),
        (1024 + 96, 0x1_0000, DiagCode::Unsupported),
        (
            bs * u64::from(g.inode_bitmap) + bs - 4,
            0,
            DiagCode::BitmapInvalid,
        ),
        (2 * bs, u32::MAX, DiagCode::BitmapInvalid),
        (root_offset + 40, u32::MAX, DiagCode::ExtentOutOfRange),
        (root_offset + 40, g.inode_bitmap, DiagCode::ExtentOverlap),
        (
            u64::from(root.block[0]) * bs,
            u32::MAX,
            DiagCode::OrphanRecord,
        ),
    ] {
        let mut copy = MemoryBackend::from_bytes(dev.as_slice().to_owned());
        copy.write_at(off, &value.to_le_bytes())?;
        let report = verify_volume(&mut copy, &VerifyOpts::default())?;
        assert!(report.has(code), "{code}: {report:#?}");
    }
    let mut opts = VerifyOpts::default();
    opts.max_diagnostics = 0;
    dev.write_at(1024 + 12, &[0; 4])?;
    let report = verify_volume(&mut dev, &opts)?;
    assert_eq!(report.error_count, report.suppressed);
    assert!(!report.is_clean());
    Ok(())
}

#[test]
fn mke2fs_lazy_bitmaps_and_standard_journals() -> Result<()> {
    if Command::new("mke2fs").arg("-V").output().is_err() {
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    for kind in ["ext2", "ext3", "ext4"] {
        let path = dir.path().join(kind);
        let run = Command::new("mke2fs")
            .args(["-q", "-F", "-t", kind, "-b", "1024"])
            .arg(&path)
            .arg("32M")
            .output()?;
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        let mut dev = FileBackend::open_read_only(&path)?;
        let report = verify_volume(&mut dev, &VerifyOpts::default())?;
        assert_eq!(report.fs, kind);
        clean(&report);
    }
    Ok(())
}

#[test]
fn image_checks_committed_autogrow_metadata() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("work.raw");
    let mut image = Image::builder().create(&path)?;
    image.write("/data", vec![1; 3 << 20])?;
    image.flush()?;
    image.verify()?;
    let report = image.verify_with(&VerifyOpts::default())?;
    assert_eq!(report.stats.files, 1);
    image.close()?;
    Image::open_read_only(path)?.verify()
}

#[test]
#[cfg(feature = "cli")]
fn cli_check_is_read_only_and_returns_failure_for_corruption() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("work.raw");
    let (dev, _) = volume(FsKind::Ext4)?;
    let mut bytes = dev.as_slice().to_owned();
    let check = || {
        Command::new(env!("CARGO_BIN_EXE_fstool"))
            .arg("check")
            .arg(&path)
            .output()
    };
    std::fs::write(&path, &bytes)?;
    let result = check()?;
    assert!(result.status.success(), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stdout).contains("ext4: 1 file"));
    assert_eq!(std::fs::read(&path)?, bytes);
    bytes[1024 + 1000] ^= 1;
    std::fs::write(&path, &bytes)?;
    let result = check()?;
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stdout).contains("checksum-mismatch"));
    assert_eq!(std::fs::read(&path)?, bytes);
    Ok(())
}

#[test]
fn links_and_reachability_follow_directories_and_count_hard_links() -> Result<()> {
    let (mut dev, mut ext) = volume(FsKind::Ext2)?;
    let child = ext.path_to_inode(&mut dev, "/dir")?;
    let file = ext.path_to_inode(&mut dev, "/dir/file")?;
    ext.add_link_to(&mut dev, 2, b"alias", file)?;
    ext.flush(&mut dev)?;
    clean(&verify_volume(&mut dev, &VerifyOpts::default())?);

    let table = u64::from(ext.layout.groups[0].inode_table) * 1024;
    let off = table + u64::from(file - 1) * 256 + 26;
    dev.write_at(off, &1u16.to_le_bytes())?;
    let bad_count = verify_volume(&mut dev, &VerifyOpts::default())?;
    assert!(bad_count.has(DiagCode::LinkCountMismatch), "{bad_count:#?}");
    dev.write_at(off, &2u16.to_le_bytes())?;

    let directory = ext.read_inode(&mut dev, child)?;
    let dotdot = u64::from(directory.block[0]) * 1024 + 12;
    dev.write_at(dotdot, &child.to_le_bytes())?;
    let bad_parent = verify_volume(&mut dev, &VerifyOpts::default())?;
    assert!(bad_parent.has(DiagCode::RecordInvalid), "{bad_parent:#?}");
    dev.write_at(dotdot, &2u32.to_le_bytes())?;

    // Remove only the parent's directory reference. The inode still
    // claims itself through "." and its link count remains nonzero.
    let root = ext.read_inode(&mut dev, 2)?;
    let pos = u64::from(root.block[0]) * 1024;
    let mut root_entries = [0; 1024];
    dev.read_at(pos, &mut root_entries)?;
    let mut off = 0;
    loop {
        let entry = fstool::fs::ext::dir::decode_entry(&root_entries[off..], false).unwrap();
        if entry.inode == child {
            dev.write_at(pos + off as u64, &0u32.to_le_bytes())?;
            break;
        }
        off += entry.rec_len;
    }
    let detached = verify_volume(&mut dev, &VerifyOpts::default())?;
    assert!(detached.has(DiagCode::OrphanRecord), "{detached:#?}");
    Ok(())
}

#[test]
fn xattr_checksum_reference_count_and_value_bounds_are_checked() -> Result<()> {
    use fstool::fs::ext::xattr::Xattr;
    let (mut dev, mut ext) = volume(FsKind::Ext4)?;
    let ino = ext.add_file_to_streaming(
        &mut dev,
        2,
        b"attributes",
        &mut std::io::empty(),
        0,
        FileMeta::with_mode(0o644),
    )?;
    ext.set_xattrs(
        &mut dev,
        ino,
        &[Xattr::new("user.mime", b"text/plain".to_vec())],
    )?;
    ext.flush(&mut dev)?;
    let inode = ext.read_inode(&mut dev, ino)?;
    let start = u64::from(inode.file_acl) * 1024;
    clean(&verify_volume(&mut dev, &VerifyOpts::default())?);
    for (offset, bytes, code) in [
        (16, 0u32.to_le_bytes(), DiagCode::ChecksumMismatch),
        (4, 2u32.to_le_bytes(), DiagCode::LinkCountMismatch),
        (40, u32::MAX.to_le_bytes(), DiagCode::RecordInvalid),
        (0, 0u32.to_le_bytes(), DiagCode::RecordInvalid),
    ] {
        let mut copy = MemoryBackend::from_bytes(dev.as_slice().to_vec());
        copy.write_at(start + offset, &bytes)?;
        let report = verify_volume(&mut copy, &VerifyOpts::default())?;
        assert!(
            report
                .errors()
                .any(|e| e.location.structure == Some("xattrs") && e.code == code),
            "{report:#?}"
        );
    }
    Ok(())
}

#[test]
fn corrupt_backup_geometry_and_descriptor_pointers_are_reported() -> Result<()> {
    let mut dev = MemoryBackend::new(16 << 20);
    let mut opts = FormatOpts::default();
    opts.kind = FsKind::Ext4;
    opts.block_size = 1024;
    opts.blocks_count = 16384;
    opts.inodes_count = 512;
    opts.use_64bit = true;
    opts.metadata_csum_seed = true;
    let mut ext = Ext::format_with(&mut dev, &opts)?;
    ext.flush(&mut dev)?;
    let backup = u64::from(ext.layout.groups[1].start_block) * 1024;
    let descriptor = u64::from(ext.layout.gdt_block_locations(0)[1]) * 1024;
    clean(&verify_volume(&mut dev, &VerifyOpts::default())?);
    for (offset, code) in [
        (backup + 56, DiagCode::AlternateHeaderMissing),
        (backup + 104, DiagCode::AlternateHeaderMismatch),
        (backup + 1020, DiagCode::ChecksumMismatch),
        (descriptor, DiagCode::AlternateHeaderMismatch),
        (descriptor + 30, DiagCode::ChecksumMismatch),
    ] {
        let mut copy = MemoryBackend::from_bytes(dev.as_slice().to_vec());
        copy.write_at(offset, &[dev.as_slice()[offset as usize] ^ 1])?;
        let report = verify_volume(&mut copy, &VerifyOpts::default())?;
        assert!(report.has(code), "{offset} {report:#?}");
    }
    Ok(())
}

#[test]
fn two_kib_extent_tail_checksum_follows_the_last_possible_entry() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("2k.raw");
    let mut dev = FileBackend::create(&path, 2048)?;
    let mut opts = FormatOpts::default();
    opts.kind = FsKind::Ext4;
    opts.autogrow = true;
    opts.block_size = 2048;
    opts.blocks_per_group = 256;
    opts.use_64bit = true;
    opts.metadata_csum_seed = true;
    let mut ext = Ext::format_with(&mut dev, &opts)?;
    ext.add_file_to_streaming(
        &mut dev,
        2,
        b"many",
        &mut std::io::repeat(7),
        3 << 20,
        FileMeta::with_mode(0o644),
    )?;
    ext.flush(&mut dev)?;
    clean(&verify_volume(&mut dev, &VerifyOpts::default())?);
    drop(dev);
    if let Ok(out) = Command::new("e2fsck").arg("-fn").arg(&path).output() {
        assert!(out.status.success(), "{out:?}");
    }
    Ok(())
}

#[test]
fn duplicate_names_are_detected_across_directory_blocks() -> Result<()> {
    let (mut dev, mut fs) = volume(FsKind::Ext2)?;
    for n in 0..80 {
        let name = format!("a-long-name-for-test-{n:02}");
        fs.add_dir_to(&mut dev, 2, name.as_bytes(), FileMeta::with_mode(0o755))?;
    }
    fs.flush(&mut dev)?;
    clean(&verify_volume(&mut dev, &VerifyOpts::default())?);
    let root = fs.read_inode(&mut dev, 2)?;
    let last = fs.file_block(&mut dev, &root, (root.size - 1) / 1024)?;
    assert_ne!(last, fs.file_block(&mut dev, &root, 0)?);
    let start = last as usize * 1024;
    let name = b"a-long-name-for-test-79";
    let pos = dev.as_slice()[start..start + 1024]
        .windows(name.len())
        .position(|w| w == name)
        .unwrap();
    dev.write_at((start + pos) as u64, b"a-long-name-for-test-00")?;
    let report = verify_volume(&mut dev, &VerifyOpts::default())?;
    assert!(
        report.errors().any(|d| d.code == DiagCode::RecordInvalid
            && d.message.contains("duplicate directory entry")),
        "{report:#?}"
    );
    Ok(())
}

#[test]
fn invalid_inserts_and_moves_leave_ext_trees_clean() -> Result<()> {
    for kind in [FsKind::Ext2, FsKind::Ext3, FsKind::Ext4] {
        let (mut dev, mut fs) = volume(kind)?;
        let dir = fs.path_to_inode(&mut dev, "/dir")?;
        let file = fs.path_to_inode(&mut dev, "/dir/file")?;
        let meta = FileMeta::with_mode(0o755);
        let child = fs.add_dir_to(&mut dev, dir, b"dir", meta)?;
        fs.add_dir_to(&mut dev, dir, b"raw\xff", meta)?;
        for name in [
            &b""[..],
            b".",
            b"..",
            b"a/b",
            b"a\0b",
            b"file",
            b"dir",
            b"raw\xff",
            &[42; 256],
        ] {
            assert!(fs.add_dir_to(&mut dev, dir, name, meta).is_err());
            assert!(
                fs.add_file_to_streaming(&mut dev, dir, name, &mut &b"x"[..], 1, meta)
                    .is_err()
            );
        }
        assert!(fs.add_dir_to(&mut dev, file, b"bad", meta).is_err());
        assert!(fs.rename(&mut dev, 2, b"dir", child, b"moved").is_err());
        assert!(fs.rename(&mut dev, dir, b".", dir, b"moved").is_err());
        assert!(fs.remove_path(&mut dev, "/dir/dir/.").is_err());
        fs.rename(&mut dev, dir, b"dir", dir, b"moved")?;
        fs.add_dir_to(&mut dev, dir, b"dir", meta)?;
        fs.remove_path(&mut dev, "/dir/moved")?;
        fs.add_dir_to(&mut dev, dir, b"moved", meta)?;
        fs.flush(&mut dev)?;
        clean(&verify_volume(&mut dev, &VerifyOpts::default())?);
    }
    Ok(())
}
