#![cfg(feature = "ext")]
//! Offline resizing, including exact group boundaries and stale plans.

use fstool::Result;
use fstool::block::{BlockDevice, FileBackend, MemoryBackend};
use fstool::fs::FileMeta;
use fstool::fs::ext::resize::{self, ResizeOpts, apply_resize, plan_resize};
use fstool::fs::ext::{Ext, FormatOpts, FsKind};
use fstool::fs::resize::{ResizeDirection, ResizeRefusal};
use std::path::Path;
use std::process::Command;

fn growing(dev: &mut dyn BlockDevice) -> Result<u64> {
    let mut opts = FormatOpts::default();
    opts.kind = FsKind::Ext4;
    opts.autogrow = true;
    opts.block_size = 1024;
    opts.blocks_per_group = 256;
    opts.use_64bit = true;
    let mut ext = Ext::format_with(dev, &opts)?;
    ext.flush(dev)?;
    Ok(u64::from(ext.sb.blocks_count) * 1024)
}

fn check(path: &Path) {
    if let Ok(out) = Command::new("e2fsck").arg("-fn").arg(path).output() {
        assert!(out.status.success(), "{out:?}");
    }
}

fn resize(dev: &mut dyn BlockDevice, target: u64) -> Result<()> {
    let plan = plan_resize(dev, target, &ResizeOpts::default())?;
    assert!(plan.is_feasible(), "{plan:?}");
    apply_resize(dev, &plan)?;
    let reopened = Ext::open(dev)?;
    assert_eq!(
        u64::from(reopened.sb.blocks_count) * u64::from(reopened.sb.block_size()),
        target
    );
    Ok(())
}

#[test]
fn grow_and_drop_empty_meta_groups() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("growing.raw");
    let mut dev = FileBackend::create(&path, 1024)?;
    let initial = growing(&mut dev)?;
    let target = 10 << 20;
    for size in [target, (17 * 256 + 1) * 1024, initial, target] {
        resize(&mut dev, size)?;
        assert_eq!(dev.total_size(), target);
        check(&path);
    }
    Ok(())
}

#[test]
fn dry_run_staleness_and_live_tail_refusal() -> Result<()> {
    let mut dev = MemoryBackend::new(8 << 20);
    let initial = growing(&mut dev)?;
    resize(&mut dev, 4 << 20)?;
    let opts = ResizeOpts::default();
    let before = dev.as_slice().to_vec();
    let shrink = plan_resize(&mut dev, initial, &opts)?;
    assert!(shrink.is_feasible());
    assert_eq!(shrink.direction, ResizeDirection::Shrink);
    let odd = plan_resize(&mut dev, initial + 1, &opts)?;
    assert!(matches!(odd.refusals[0], ResizeRefusal::NotAligned { .. }));
    assert!(apply_resize(&mut dev, &odd).is_err());
    let gap = plan_resize(&mut dev, 258 * 1024, &opts)?;
    assert!(!gap.is_feasible());
    assert_eq!(dev.as_slice(), before);

    let mut ext = Ext::open(&mut dev)?;
    let bytes = vec![0x44; 1 << 20];
    ext.add_file_to_streaming(
        &mut dev,
        2,
        b"live",
        &mut &bytes[..],
        bytes.len() as u64,
        FileMeta::with_mode(0o644),
    )?;
    ext.flush(&mut dev)?;
    let before = dev.as_slice().to_vec();
    assert!(apply_resize(&mut dev, &shrink).is_err());
    let refused = plan_resize(&mut dev, initial, &opts)?;
    assert!(
        refused
            .refusals
            .iter()
            .any(|r| matches!(r, ResizeRefusal::AllocatedBeyondEnd { .. }))
    );
    assert!(apply_resize(&mut dev, &refused).is_err());
    assert_eq!(dev.as_slice(), before);
    ext.remove_path(&mut dev, "/live")?;
    ext.flush(&mut dev)?;
    resize(&mut dev, initial)?;
    Ok(())
}

#[test]
fn refuses_unverified_metadata_and_edited_plans() -> Result<()> {
    let mut dev = MemoryBackend::new(8 << 20);
    growing(&mut dev)?;
    let mut opts = ResizeOpts::default();
    opts.verify_opts.max_bitmap_bytes = 1;
    let limited = plan_resize(&mut dev, 4 << 20, &opts)?;
    assert!(
        limited
            .refusals
            .contains(&ResizeRefusal::VerificationIncomplete)
    );
    let mut plan = plan_resize(&mut dev, 4 << 20, &Default::default())?;
    assert!(plan.is_feasible());
    plan.new_size = 5 << 20;
    let before = dev.as_slice().to_vec();
    assert!(apply_resize(&mut dev, &plan).is_err());
    assert_eq!(dev.as_slice(), before);

    let ext = Ext::open(&mut dev)?;
    let offset = u64::from(ext.layout.groups[0].block_bitmap) * 1024;
    dev.write_at(offset, &[0])?;
    let damaged = dev.as_slice().to_vec();
    let refused = plan_resize(&mut dev, 4 << 20, &Default::default())?;
    assert!(
        refused
            .refusals
            .iter()
            .any(|r| matches!(r, ResizeRefusal::VerificationFailed { .. }))
    );
    assert!(apply_resize(&mut dev, &refused).is_err());
    assert_eq!(dev.as_slice(), damaged);
    Ok(())
}

#[test]
fn classic_layout_keeps_group_count_and_journal() -> Result<()> {
    for kind in [FsKind::Ext2, FsKind::Ext4] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("fixed.raw");
        let mut dev = FileBackend::create(&path, 16 << 20)?;
        let mut opts = FormatOpts::default();
        opts.kind = kind;
        opts.block_size = 4096;
        opts.blocks_count = 4096;
        opts.inodes_count = 256;
        let mut ext = Ext::format_with(&mut dev, &opts)?;
        ext.flush(&mut dev)?;
        let beyond = plan_resize(&mut dev, 256 << 20, &Default::default())?;
        assert!(!beyond.is_feasible());
        resize(&mut dev, 12 << 20)?;
        check(&path);
        resize(&mut dev, 16 << 20)?;
        check(&path);
    }
    Ok(())
}

#[test]
fn partition_changes_follow_filesystem_order() -> Result<()> {
    use fstool::part::{Gpt, Partition, PartitionKind, PartitionTable, slice_partition};
    let mut dev = MemoryBackend::new(12 << 20);
    let gpt = Gpt::build(vec![Partition::new(
        2048,
        8192,
        PartitionKind::LinuxFilesystem,
    )])?;
    gpt.write(&mut dev)?;
    growing(&mut slice_partition(&gpt, &mut dev, 0)?)?;
    for bytes in [8 << 20, 2 << 20] {
        let plan = resize::plan_resize_in_partition(&mut dev, 0, bytes, None, &Default::default())?;
        assert!(plan.is_feasible(), "{plan:?}");
        resize::apply_resize_in_partition(&mut dev, &plan)?;
        let table = fstool::inspect::detect_partition_table(&mut dev)?.unwrap();
        let mut p = slice_partition(table.as_table(), &mut dev, 0)?;
        assert_eq!(p.total_size(), bytes);
        assert_eq!(u64::from(Ext::open(&mut p)?.sb.blocks_count) * 1024, bytes);
    }
    Ok(())
}

#[test]
fn refuses_an_unsettled_external_journal() -> Result<()> {
    use fstool::fs::ext::extjournal::{begin_session, end_session, journal_path_for};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("test.img");
    let journal = journal_path_for(&path);
    let mut dev = FileBackend::create(&path, 1024)?;
    growing(&mut dev)?;
    let mut ext = Ext::open(&mut dev)?;
    begin_session(&mut ext, &mut dev, &journal)?;
    let before = std::fs::read(&path)?;
    let p = plan_resize(&mut dev, 4 << 20, &Default::default())?;
    assert!(p.refusals.iter().any(|r| matches!(
        r,
        ResizeRefusal::JournalUnsupported { .. } | ResizeRefusal::JournalNotEmpty
    )));
    assert!(apply_resize(&mut dev, &p).is_err());
    assert_eq!(std::fs::read(&path)?, before);
    end_session(&mut ext, &mut dev, &journal)?;
    resize(&mut dev, 4 << 20)?;
    check(&path);
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn cli_previews_and_resizes_raw_files() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("test.img");
    let mut dev = FileBackend::create(&path, 1024)?;
    growing(&mut dev)?;
    drop(dev);
    let before = std::fs::read(&path)?;
    for (size, dry) in [("8MiB", true), ("8MiB", false), ("2MiB", false)] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fstool"));
        cmd.arg("resize-fs").arg(&path).arg(size);
        if dry {
            cmd.arg("--dry-run");
        }
        let out = cmd.output()?;
        assert!(out.status.success(), "{out:?}");
        if dry {
            assert_eq!(std::fs::read(&path)?, before);
        } else {
            assert_eq!(path.metadata()?.len(), fstool::spec::parse_size(size)?);
            check(&path);
        }
    }
    Ok(())
}

#[cfg(all(feature = "qcow2", feature = "cli"))]
#[test]
fn cli_resizes_an_overlay_without_truncating_the_container() -> Result<()> {
    use fstool::block::Qcow2Backend;
    let dir = tempfile::tempdir()?;
    let base = dir.path().join("base.qcow2");
    let child = dir.path().join("child.qcow2");
    let mut dev = Qcow2Backend::create(&base, 1024, 65536)?;
    growing(&mut dev)?;
    drop(dev);
    let before = std::fs::read(&base)?;
    Qcow2Backend::create_snapshot(&base, &child)?;
    for size in ["8MiB", "2MiB"] {
        let out = Command::new(env!("CARGO_BIN_EXE_fstool"))
            .arg("resize-fs")
            .arg(&child)
            .arg(size)
            .output()?;
        assert!(out.status.success(), "{out:?}");
        let mut dev = Qcow2Backend::open_read_only(&child)?;
        assert_eq!(dev.total_size(), 8 << 20);
        let ext = Ext::open(&mut dev)?;
        assert_eq!(
            u64::from(ext.sb.blocks_count) * 1024,
            fstool::spec::parse_size(size)?
        );
        assert_eq!(std::fs::read(&base)?, before);
        drop(dev);
        if let Ok(out) = Command::new("qemu-img").arg("check").arg(&child).output() {
            assert!(out.status.success(), "{out:?}");
        }
    }
    Ok(())
}

fn occupied_tail(dev: &mut dyn BlockDevice) -> Result<Vec<u8>> {
    growing(dev)?;
    resize(dev, 8 << 20)?;
    let mut ext = Ext::open(dev)?;
    ext.add_file_to_streaming(
        dev,
        2,
        b"padding",
        &mut std::io::repeat(0x55),
        4 << 20,
        FileMeta::with_mode(0o600),
    )?;
    let dir = ext.add_dir_to(dev, 2, b"tail", FileMeta::with_mode(0o750))?;
    // Multiple small block groups require a non-inline extent tree.
    let bytes: Vec<u8> = (0..(1600 * 1024 + 27)).map(|i| (i % 251) as u8).collect();
    let ino = ext.add_file_to_streaming(
        dev,
        dir,
        b"data",
        &mut &bytes[..],
        bytes.len() as u64,
        FileMeta::with_mode(0o644),
    )?;
    ext.add_link_to(dev, 2, b"alias", ino)?;
    ext.flush(dev)?;
    ext.remove_path(dev, "/padding")?;
    ext.flush(dev)?;
    Ok(bytes)
}

fn check_moved(dev: &mut dyn BlockDevice, expected: &[u8]) -> Result<()> {
    use std::io::Read;
    let report = fstool::fs::ext::verify::verify(dev, &Default::default())?;
    assert!(report.is_clean(), "{report:#?}");
    let ext = Ext::open(dev)?;
    let ino = ext.path_to_inode(dev, "/tail/data")?;
    assert_eq!(ext.path_to_inode(dev, "/alias")?, ino);
    let inode = ext.read_inode(dev, ino)?;
    assert_eq!(inode.links_count, 2);
    let mut data = Vec::new();
    ext.open_file_reader(dev, ino)?.read_to_end(&mut data)?;
    assert_eq!(data, expected);
    Ok(())
}

#[test]
fn relocate_extents_and_tree_nodes_before_dropping_meta_groups() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("extents.raw");
    let mut dev = FileBackend::create(&path, 1024)?;
    let data = occupied_tail(&mut dev)?;
    let original = std::fs::read(&path)?;
    let cut = 3 << 20;
    let mut opts = ResizeOpts::default();
    assert!(!plan_resize(&mut dev, cut, &opts)?.is_feasible());
    opts.relocate = true;
    let too_small = plan_resize(&mut dev, 1 << 20, &opts)?;
    assert!(!too_small.is_feasible());
    assert!(apply_resize(&mut dev, &too_small).is_err());
    let plan = plan_resize(&mut dev, cut, &opts)?;
    assert!(plan.is_feasible(), "{plan:?}");
    assert!(plan.moved_blocks > data.len().div_ceil(1024) as u64);
    let mut altered = plan.clone();
    altered.moved_blocks = 0;
    assert!(apply_resize(&mut dev, &altered).is_err());
    assert_eq!(original, std::fs::read(&path)?);
    apply_resize(&mut dev, &plan)?;
    assert_eq!(dev.total_size(), 8 << 20);
    assert_eq!(u64::from(Ext::open(&mut dev)?.sb.blocks_count) * 1024, cut);
    check_moved(&mut dev, &data)?;
    drop(dev);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)?
        .set_len(cut)?;
    check(&path);
    Ok(())
}

#[test]
fn relocating_preserves_an_ext4_orphan_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("disk.ext4");
    // Reserve space while tune2fs creates the orphan file so its checksummed
    // blocks land above the cut. E2fsprogs before 1.47 lacks orphan_file.
    let run = |tool: &str, args: &[&str]| {
        Command::new(tool)
            .current_dir(dir.path())
            .args(args)
            .output()
    };
    let features = "^flex_bg,^resize_inode,^orphan_file";
    let Ok(mk) = run(
        "mke2fs",
        &[
            "-q",
            "-F",
            "-t",
            "ext4",
            "-b",
            "4096",
            "-O",
            features,
            "disk.ext4",
            "32M",
        ],
    ) else {
        return Ok(());
    };
    if !mk.status.success() && String::from_utf8_lossy(&mk.stderr).contains("orphan_file") {
        return Ok(());
    }
    assert!(mk.status.success(), "{mk:?}");
    std::fs::write(dir.path().join("pad"), vec![1u8; 8 << 20])?;
    for (tool, args) in [
        ("debugfs", &["-w", "-R", "write pad pad", "disk.ext4"][..]),
        ("tune2fs", &["-O", "orphan_file", "disk.ext4"][..]),
        ("debugfs", &["-w", "-R", "rm pad", "disk.ext4"][..]),
    ] {
        let Ok(out) = run(tool, args) else {
            return Ok(());
        };
        assert!(out.status.success(), "{out:?}");
    }
    check(&path);
    let before = std::fs::read(&path)?;
    let mut dev = FileBackend::open(&path)?;
    let mut opts = ResizeOpts::default();
    opts.relocate = true;
    let plan = plan_resize(&mut dev, 8 << 20, &opts)?;
    assert!(
        plan.refusals.iter().any(|r| matches!(r,
            ResizeRefusal::Unsupported { reason } if reason.contains("orphan files")
        )),
        "{plan:?}"
    );
    assert!(apply_resize(&mut dev, &plan).is_err());
    assert!(std::fs::read(&path)? == before);
    check(&path);
    Ok(())
}

#[test]
fn relocating_refuses_an_unmovable_tail_without_mutation() -> Result<()> {
    use fstool::fs::ext::xattr::Xattr;
    let mut dev = MemoryBackend::new(8 << 20);
    growing(&mut dev)?;
    resize(&mut dev, 8 << 20)?;
    let mut ext = Ext::open(&mut dev)?;
    let meta = FileMeta::with_mode(0o600);
    ext.add_file_to_streaming(
        &mut dev,
        2,
        b"padding",
        &mut std::io::repeat(8),
        4 << 20,
        meta,
    )?;
    let ino = ext.add_file_to_streaming(
        &mut dev,
        2,
        b"withattr",
        &mut std::io::repeat(6),
        1025,
        meta,
    )?;
    ext.set_xattrs(&mut dev, ino, &[Xattr::new("user.keep", b"value".to_vec())])?;
    ext.flush(&mut dev)?;
    ext.remove_path(&mut dev, "/padding")?;
    ext.flush(&mut dev)?;
    let before = dev.as_slice().to_owned();
    let mut opts = ResizeOpts::default();
    opts.relocate = true;
    let plan = plan_resize(&mut dev, 3 << 20, &opts)?;
    assert!(plan.refusals.iter().any(|r|matches!(r, ResizeRefusal::Unsupported{reason} if reason.contains("outside relocatable"))),"{plan:?}");
    assert!(apply_resize(&mut dev, &plan).is_err());
    assert_eq!(before, dev.as_slice());
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn cli_relocates_only_when_requested() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("work.img");
    let mut dev = FileBackend::create(&path, 1024)?;
    let data = occupied_tail(&mut dev)?;
    drop(dev);
    let before = std::fs::read(&path)?;
    for (args, ok) in [
        (&[][..], false),
        (&["--relocate", "--dry-run"][..], true),
        (&["--relocate"][..], true),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_fstool"))
            .arg("resize-fs")
            .arg(&path)
            .arg("3MiB")
            .args(args)
            .output()?;
        assert_eq!(out.status.success(), ok, "{out:?}");
        if ok {
            assert!(String::from_utf8_lossy(&out.stdout).contains("relocating"));
        }
        if !ok || args.contains(&"--dry-run") {
            assert_eq!(before, std::fs::read(&path)?);
        }
    }
    assert_eq!(path.metadata()?.len(), 3 << 20);
    check(&path);
    check_moved(&mut FileBackend::open_read_only(&path)?, &data)
}
