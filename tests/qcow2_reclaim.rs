#![cfg(feature = "qcow2")]
//! Reclamation through the public API, also checked by QEMU when installed.

use std::fs;
use std::path::Path;
use std::process::Command;

use fstool::Result;
use fstool::block::qcow2::ReclaimOpts;
use fstool::block::{BlockDevice, Qcow2Backend, SlicedBackend};

const CS: u64 = 65536;

fn qemu_check(path: &Path) {
    match Command::new("qemu-img")
        .args(["check", "-f", "qcow2"])
        .arg(path)
        .output()
    {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => panic!("{e}"),
        Ok(out) => assert!(out.status.success(), "{out:?}"),
    }
}

#[test]
fn discard_translates_partition_bounds_and_reuses_whole_clusters() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("leaf.qcow2");
    let mut disk = Qcow2Backend::create(&path, 5 * CS, CS as u32)?;
    let original = vec![0x77; (4 * CS) as usize];
    disk.write_at(0, &original)?;
    let len = path.metadata()?.len();
    {
        let mut slice = SlicedBackend::new(&mut disk, CS, 3 * CS)?;
        assert!(slice.discard(CS, u64::MAX).is_err());
        slice.discard(1, 3 * CS - 2)?;
    }
    disk.discard(u64::MAX, 2)?;
    let mut expected = original;
    expected[(2 * CS) as usize..(3 * CS) as usize].fill(0);
    let mut actual = vec![0; expected.len()];
    disk.read_at(0, &mut actual)?;
    assert_eq!(actual, expected);

    // The same physical storage can be reused without extending the file,
    // even on hosts without hole punching. A partial write must not expose
    // any of the previous occupant's data.
    disk.write_at(4 * CS + 123, &[0x9a])?;
    disk.sync()?;
    assert_eq!(path.metadata()?.len(), len);
    drop(disk);
    qemu_check(&path);
    let mut disk = Qcow2Backend::open_read_only(&path)?;
    let mut tail = vec![0xff; CS as usize];
    disk.read_at(4 * CS, &mut tail)?;
    assert_eq!(tail[123], 0x9a);
    tail[123] = 0;
    assert!(tail.iter().all(|&b| b == 0));
    Ok(())
}

#[test]
fn release_shadows_the_parent_across_reopen_and_partial_writes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let base = dir.path().join("base.raw");
    let child = dir.path().join("work.qcow2");
    let parent = vec![0x6b; (3 * CS) as usize];
    fs::write(&base, &parent)?;
    {
        let mut disk = Qcow2Backend::create_snapshot(&base, &child)?;
        disk.write_at(0, &vec![0xee; (2 * CS) as usize])?;
        disk.zero_range(0, CS)?;
        let stats = disk.compact()?;
        assert_eq!((stats.clusters_before, stats.clusters_released), (2, 1));
        // Second cluster is mapped, third still reads through to base.
        disk.discard(CS, 2 * CS)?;
    }
    qemu_check(&child);
    if let Ok(out) = Command::new("qemu-img")
        .args(["convert", "-O", "raw"])
        .arg(&child)
        .arg(dir.path().join("flat"))
        .output()
    {
        assert!(out.status.success(), "{out:?}");
        let mut expected = parent.clone();
        expected[..(2 * CS) as usize].fill(0);
        assert_eq!(fs::read(dir.path().join("flat"))?, expected);
    }
    let mut disk = Qcow2Backend::open(&child)?;
    let mut actual = parent.clone();
    disk.read_at(0, &mut actual)?;
    assert!(actual[..(2 * CS) as usize].iter().all(|&b| b == 0));
    assert_eq!(&actual[(2 * CS) as usize..], &parent[(2 * CS) as usize..]);
    disk.write_at(CS + 17, b"x")?;
    disk.read_at(0, &mut actual)?;
    assert_eq!(actual[CS as usize + 17], b'x');
    actual[CS as usize + 17] = 0;
    assert!(actual[..(2 * CS) as usize].iter().all(|&b| b == 0));
    assert_eq!(fs::read(base)?, parent);
    disk.sync()?;
    drop(disk);
    qemu_check(&child);
    Ok(())
}

#[test]
fn corrupt_mapping_cannot_discard_metadata() -> Result<()> {
    use fstool::block::qcow2::l1l2::{COPIED, OFFSET_MASK};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("leaf.qcow2");
    let mut disk = Qcow2Backend::create(&path, CS, CS as u32)?;
    disk.write_at(0, b"stale")?;
    disk.sync()?;
    let l1 = disk.header().l1_table_offset as usize;
    drop(disk);
    let mut image = fs::read(&path)?;
    let entry = u64::from_be_bytes(image[l1..l1 + 8].try_into().unwrap());
    let l2 = (entry & OFFSET_MASK) as usize;
    image[l2..l2 + 8].copy_from_slice(&(COPIED | l1 as u64).to_be_bytes());
    fs::write(&path, &image)?;
    let mut disk = Qcow2Backend::open(&path)?;
    assert!(matches!(
        disk.discard(0, CS),
        Err(fstool::Error::InvalidImage(_))
    ));
    drop(disk);
    assert_eq!(fs::read(&path)?, image);
    Ok(())
}

#[test]
fn v2_overlay_keeps_data_when_zero_flags_are_unavailable() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let base = dir.path().join("base.raw");
    let child = dir.path().join("v2.qcow2");
    fs::write(&base, vec![0x57; CS as usize])?;
    let Ok(out) = Command::new("qemu-img")
        .args([
            "create",
            "-f",
            "qcow2",
            "-o",
            "compat=0.10",
            "-F",
            "raw",
            "-b",
        ])
        .arg(&base)
        .arg(&child)
        .output()
    else {
        return Ok(());
    };
    assert!(out.status.success(), "{out:?}");
    let mut disk = Qcow2Backend::open(&child)?;
    disk.write_at(0, b"data")?;
    disk.discard(0, CS)?;
    assert!(matches!(disk.compact(), Err(fstool::Error::Unsupported(_))));
    let mut data = [0; 4];
    disk.read_at(0, &mut data)?;
    assert_eq!(&data, b"data");
    disk.sync()?;
    drop(disk);
    qemu_check(&child);
    Ok(())
}

#[test]
fn free_ranges_zeros_dry_run_and_partial_final_cluster() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("leaf.qcow2");
    let size = 3 * CS + 512;
    {
        let mut disk = Qcow2Backend::create(&path, size, CS as u32)?;
        disk.write_at(100, b"stale")?;
        disk.write_at(CS, b"live")?;
        disk.write_at(2 * CS, &vec![55; CS as usize])?;
        disk.write_at(3 * CS, b"x")?;
        disk.write_at(3 * CS, &[0])?;
        disk.sync()?;
    }
    let before = fs::read(&path)?;
    let ranges = [100..102, 102..105, CS + 1..CS + 4, 2 * CS..3 * CS];
    let mut opts = ReclaimOpts::default();
    {
        let mut ro = Qcow2Backend::open_read_only(&path)?;
        assert!(ro.reclaim(&ranges, &opts).is_err());
        ro.discard(0, size)?;
        opts.dry_run = true;
        let st = ro.reclaim(&ranges, &opts)?;
        assert_eq!(st.clusters_before, 4);
        assert_eq!(st.clusters_released, 3);
        assert_eq!(st.bytes_punched, 0);
    }
    let mut disk = Qcow2Backend::open(&path)?;
    opts.dry_run = false;
    assert!(disk.reclaim(&[0..CS, CS - 1..size], &opts).is_err());
    assert!(disk.reclaim(&[1..2, 2..size + 1], &opts).is_err());
    assert_eq!(fs::read(&path)?, before);
    let st = disk.reclaim(&ranges, &opts)?;
    assert_eq!(st.clusters_after(), 1);
    assert_eq!(st.cluster_size, CS);
    assert!(st.bytes_punched <= 3 * CS);
    assert_eq!(disk.total_size(), size);
    assert_eq!(disk.reclaim(&ranges, &opts)?.clusters_released, 0);
    let mut actual = vec![0xff; size as usize];
    let mut expected = vec![0; size as usize];
    expected[CS as usize..CS as usize + 4].copy_from_slice(b"live");
    disk.read_at(0, &mut actual)?;
    assert_eq!(actual, expected);
    drop(disk);
    qemu_check(&path);
    Ok(())
}

#[cfg(feature = "ext")]
mod ext4 {
    use super::*;
    use fstool::block::qcow2::reclaim;
    use fstool::fs::FileMeta;
    use fstool::fs::ext::{Ext, FormatOpts, FsKind, extjournal};
    use fstool::fs::free_space::free_space;
    use fstool::part::{Gpt, Partition, PartitionKind, PartitionTable, slice_partition};

    #[test]
    fn map_a_selected_partition_and_reject_an_attached_journal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("partitioned.qcow2");
        let mut disk = Qcow2Backend::create(&path, 24 << 20, CS as u32)?;
        let gpt = Gpt::build(vec![
            Partition::new(2048, 32768, PartitionKind::LinuxFilesystem),
            Partition::new(36864, 8192, PartitionKind::LinuxFilesystem),
        ])?;
        gpt.write(&mut disk)?;
        let stale = {
            let mut dev = slice_partition(&gpt, &mut disk, 0)?;
            let mut opts = FormatOpts::default();
            opts.kind = FsKind::Ext4;
            opts.block_size = 4096;
            opts.blocks_count = 4096;
            opts.inodes_count = 256;
            let mut ext = Ext::format_with(&mut dev, &opts)?;
            ext.flush(&mut dev)?;
            let free = free_space(&mut dev)?;
            let stale = free
                .ranges
                .iter()
                .find(|r| r.end - r.start >= 2 * CS)
                .unwrap()
                .start
                .next_multiple_of(CS);
            dev.write_at(stale, &vec![0x3c; CS as usize])?;
            dev.parent_offset() + stale
        };
        // Even all-zero allocations in another partition are left alone.
        let other = 18 << 20;
        disk.write_at(other, &[1])?;
        disk.write_at(other, &[0])?;
        disk.sync()?;
        drop(disk);
        let before = fs::read(&path)?;
        let mut opts = ReclaimOpts::default();
        opts.partition = Some(0);
        opts.dry_run = true;
        let preview = reclaim(&path, &opts)?;
        assert_eq!(preview.volumes.len(), 1);
        assert_eq!(preview.volumes[0].partition, Some(0));
        assert_eq!(preview.volumes[0].fs, "ext");
        assert_eq!(fs::read(&path)?, before);
        opts.dry_run = false;
        let report = reclaim(&path, &opts)?;
        assert_eq!(
            report.stats.clusters_released,
            preview.stats.clusters_released
        );
        assert!(report.stats.clusters_released > 0);
        assert_eq!(reclaim(&path, &opts)?.stats.clusters_released, 0);
        qemu_check(&path);

        let mut disk = Qcow2Backend::open(&path)?;
        let mut data = vec![1; CS as usize];
        disk.read_at(stale, &mut data)?;
        assert!(data.iter().all(|&b| b == 0));
        assert!(disk.compact()?.clusters_released > 0);
        // HAS_JOURNAL plus no journal inode, even when RECOVER is clear.
        let sb = (1 << 20) + 1024;
        disk.write_at(sb + 0x5c, &4u32.to_le_bytes())?;
        disk.write_at(sb + 0xe0, &0u32.to_le_bytes())?;
        disk.sync()?;
        drop(disk);
        let attached = fs::read(&path)?;
        let err = reclaim(&path, &opts).unwrap_err();
        assert!(err.to_string().contains("external journal"), "{err}");
        assert_eq!(fs::read(&path)?, attached);
        Ok(())
    }

    #[test]
    fn autogrow_deletion_returns_clusters_after_journal_commit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("growing.qcow2");
        let journal = extjournal::journal_path_for(&path);
        let mut opts = FormatOpts::default();
        opts.kind = FsKind::Ext4;
        // At 1 KiB a descriptor block covers at most 32 groups, i.e.
        // 8 MiB here. The file forces a second meta_bg descriptor block.
        opts.block_size = 1024;
        opts.blocks_per_group = 256;
        opts.autogrow = true;
        let mut disk = Qcow2Backend::create(&path, 4096, CS as u32)?;
        let mut ext = Ext::format_with(&mut disk, &opts)?;
        ext.flush(&mut disk)?;
        drop(ext);
        let mut ext = Ext::open(&mut disk)?;
        extjournal::begin_session(&mut ext, &mut disk, &journal)?;
        let bytes = vec![0x4a; 10 << 20];
        ext.add_file_to_streaming(
            &mut disk,
            2,
            b"gone",
            &mut &bytes[..],
            bytes.len() as u64,
            FileMeta::with_mode(0o644),
        )?;
        ext.flush(&mut disk)?;
        let size = disk.total_size();
        assert!(size > 8 << 20);
        let mut probe = ReclaimOpts::default();
        probe.dry_run = true;
        let before = disk.reclaim(&[], &probe)?.clusters_before;
        ext.remove_path(&mut disk, "/gone")?;
        extjournal::end_session(&mut ext, &mut disk, &journal)?;
        let after = disk.reclaim(&[], &probe)?.clusters_before;
        assert!(before >= after + 24, "{before} to {after}");
        assert_eq!(disk.total_size(), size);
        drop(disk);
        qemu_check(&path);
        let mut disk = Qcow2Backend::open(&path)?;
        let ext = Ext::open(&mut disk)?;
        assert!(ext.is_autogrow());
        assert!(ext.lookup_dir_entry(&mut disk, 2, b"gone")?.is_none());
        drop(disk);

        // Simulate a previous writer that left nonzero data in guest
        // free space. Reclaim it in the external snapshot only.
        let frozen = fs::read(&path)?;
        let branch = dir.path().join("branch.qcow2");
        let child = dir.path().join("work.qcow2");
        let mut disk = Qcow2Backend::create_snapshot(&path, &branch)?;
        let stale = free_space(&mut disk)?
            .ranges
            .iter()
            .find(|r| r.start > 8 << 20 && r.end - r.start >= 2 * CS)
            .unwrap()
            .start
            .next_multiple_of(CS);
        disk.write_at(stale, b"ancestor")?;
        disk.sync()?;
        drop(disk);
        let frozen_branch = fs::read(&branch)?;
        let mut disk = Qcow2Backend::create_snapshot(&branch, &child)?;
        disk.write_at(stale, b"old data")?;
        disk.sync()?;
        drop(disk);
        let report = reclaim(&child, &ReclaimOpts::default())?;
        assert_eq!(report.stats.clusters_released, 1);
        qemu_check(&child);
        assert_eq!(fs::read(&path)?, frozen);
        assert_eq!(fs::read(&branch)?, frozen_branch);
        let mut disk = Qcow2Backend::open(&child)?;
        let mut buf = [1; 8];
        disk.read_at(stale, &mut buf)?;
        assert_eq!(buf, [0; 8]);
        assert!(Ext::open(&mut disk)?.is_autogrow());
        Ok(())
    }
}
