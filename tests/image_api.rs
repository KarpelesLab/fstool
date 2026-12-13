#![cfg(feature = "ext")]

use fstool::block::FileBackend;
use fstool::fs::OpenFlags;
use fstool::fs::ext::{Ext, extjournal};
use fstool::{Image, Result};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

fn check_ext(path: &Path) {
    let result = std::process::Command::new("e2fsck")
        .arg("-fn")
        .arg(path)
        .output();
    if let Ok(result) = result {
        assert!(
            result.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

#[test]
fn read_write_streams_and_read_only_guards() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vol.raw");
    let journal = extjournal::journal_path_for(&path);
    let mut image = Image::builder().ext4().raw().create(&path)?;
    assert_eq!(image.path(), path);
    assert!(journal.exists());
    assert!(image.mkdir("relative").is_err());
    assert!(image.mkdir("/missing/child").is_err());
    assert!(image.mkdir("/bad\0dir").is_err());
    assert!(image.write("/../escape", b"bad").is_err());
    assert!(image.remove("/..").is_err());

    image.mkdir("/d")?;
    assert!(image.mkdir("/d").is_err());
    image.write("/d/a", "abcdef")?;
    assert!(image.write("/d/a/file", b"bad").is_err());
    assert!(image.remove("/d").is_err());
    assert_eq!(image.read("/d/a")?, b"abcdef");
    image.write("/d/a", b"xyz")?;
    {
        let mut stream = image.open_file_rw("/d/a", OpenFlags::default())?;
        stream.seek(SeekFrom::Start(1))?;
        stream.write_all(b"q")?;
        stream.flush()?;
    }
    assert_eq!(image.metadata("/d/a")?.size, 3);
    assert!(image.list("/d")?.iter().any(|e| e.name == "a"));
    image.flush()?;
    assert!(journal.exists());
    image.close()?;
    assert!(!journal.exists());
    let before = std::fs::read(&path)?;
    let mut image = Image::open_read_only(&path)?;
    assert!(image.is_read_only());
    assert!(image.write("/d/a", b"no").is_err());
    assert!(image.mkdir("/no").is_err());
    assert!(image.remove("/d/a").is_err());
    assert!(image.open_file_rw("/d/a", OpenFlags::default()).is_err());
    assert!(image.growth_limit().is_none());
    {
        let mut reader = image.open_file("/d/a")?;
        assert_eq!(reader.len(), 3);
        reader.seek(SeekFrom::End(-2))?;
        let mut buf = String::new();
        reader.read_to_string(&mut buf)?;
        assert_eq!(buf, "qz");
    }
    image.flush()?;
    image.close()?;
    assert_eq!(std::fs::read(&path)?, before);

    let mut image = Image::open(&path)?;
    image.remove("/d/a")?;
    image.remove("/d")?;
    drop(image);
    assert!(!journal.exists());
    assert!(Image::open_read_only(&path)?.list("/d").is_err());
    check_ext(&path);
    Ok(())
}

#[test]
fn refuse_existing_and_unusable_destinations() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vol.raw");
    assert!(Image::builder().max_size(1).create(&path).is_err());
    assert!(!path.exists());
    let journal = extjournal::journal_path_for(&path);
    std::fs::write(&journal, b"unrelated")?;
    assert!(Image::builder().create(&path).is_err());
    assert_eq!(std::fs::read(&journal)?, b"unrelated");
    assert!(!path.exists());
    let occupied = dir.path().join("occupied.raw");
    std::fs::write(&occupied, b"original")?;
    assert!(Image::builder().create(&occupied).is_err());
    assert_eq!(std::fs::read(&occupied)?, b"original");
    Ok(())
}

#[test]
fn allocation_stops_at_a_session_limit_and_keeps_a_valid_prefix() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("max.ext4");
    let max = 4 << 20;
    let mut image = Image::builder().max_size(max + 1).create(&path)?;
    assert_eq!(image.growth_limit(), Some(max));
    assert!(image.virtual_size() < max);
    let payload = vec![0x53; max as usize];
    assert!(image.write("/large", &payload).is_err());
    assert_eq!(image.virtual_size(), max);
    let before = image.statfs()?;
    assert!(image.mkdir("/full").is_err());
    assert_eq!(image.statfs()?, before);
    image.close()?;
    check_ext(&path);
    assert!(Image::builder().max_size(max - 1).open(&path).is_err());
    let mut image = Image::open(&path)?;
    let prefix = image.read("/large")?;
    assert!(!prefix.is_empty() && prefix.len() < payload.len());
    assert_eq!(prefix, payload[..prefix.len()]);
    assert!(image.growth_limit().unwrap() > max);
    image.write("/larger", payload)?;
    assert!(image.virtual_size() > max);
    image.close()?;
    check_ext(&path);
    Ok(())
}

#[test]
fn freed_directory_block_can_be_reused_immediately() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("reuse.img");
    let mut image = Image::builder().create(&path)?;
    image.mkdir("/temp")?;
    image.remove("/temp")?;
    image.write("/reused", b"contents")?;
    image.close()?;
    assert_eq!(Image::open_read_only(&path)?.read("/reused")?, b"contents");
    check_ext(&path);
    Ok(())
}

#[test]
fn failed_resize_keeps_existing_file_and_releases_partial_allocation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("resize.ext4");
    let mut image = Image::builder().max_size(3 << 20).create(&path)?;
    image.write("/a", b"hello")?;
    let used = image.statfs()?;
    {
        let mut stream = image.open_file_rw("/a", OpenFlags::default())?;
        assert!(stream.set_len(4 << 20).is_err());
        assert_eq!(stream.len(), 5);
        stream.seek(SeekFrom::Start((1u64 << 32) * 4096))?;
        assert!(stream.write_all(b"oops").is_err());
        stream.seek(SeekFrom::Start(u64::MAX))?;
        assert!(stream.seek(SeekFrom::Current(1)).is_err());
        assert!(stream.set_len(u64::MAX).is_err());
        stream.flush()?;
    }
    let now = image.statfs()?;
    assert_eq!(used.blocks - used.blocks_free, now.blocks - now.blocks_free);
    assert_eq!(image.read("/a")?, b"hello");
    image.close()?;
    check_ext(&path);
    Ok(())
}

#[test]
fn fixed_volume_uses_internal_journal() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("fixed.img");
    assert!(Image::builder().autogrow(false).create(&path).is_err());
    let mut image = Image::builder()
        .autogrow(false)
        .max_size(8 << 20)
        .create(&path)?;
    assert_eq!(image.virtual_size(), 8 << 20);
    assert_eq!(image.growth_limit(), None);
    assert!(!extjournal::journal_path_for(&path).exists());
    image.write("/a", b"hi")?;
    image.close()?;
    assert!(Image::builder().autogrow(true).open(&path).is_err());
    assert_eq!(Image::open_read_only(&path)?.read("/a")?, b"hi");
    check_ext(&path);
    Ok(())
}

#[test]
fn recovers_a_session_left_attached() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("interrupted.img");
    let journal = extjournal::journal_path_for(&path);
    let mut image = Image::builder().create(&path)?;
    image.write("/state", b"safe")?;
    image.close()?;
    {
        let mut dev = FileBackend::open(&path)?;
        let mut ext = Ext::open(&mut dev)?;
        extjournal::begin_session(&mut ext, &mut dev, &journal)?;
        // Process exited after a checkpoint, before detaching its journal.
    }
    assert!(journal.exists());
    let mut image = Image::open(&path)?;
    assert_eq!(image.read("/state")?, b"safe");
    image.write("/state", b"new")?;
    image.close()?;
    assert!(!journal.exists());
    assert_eq!(Image::open_read_only(&path)?.read("/state")?, b"new");
    check_ext(&path);
    Ok(())
}

#[cfg(unix)]
#[test]
fn only_one_writer_or_multiple_readers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vol.img");
    let writer = Image::builder().create(&path)?;
    assert!(Image::open(&path).is_err());
    assert!(Image::open_read_only(&path).is_err());
    writer.close()?;
    let reader = Image::open_read_only(&path)?;
    let other = Image::open_read_only(&path)?;
    assert!(Image::open(&path).is_err());
    reader.close()?;
    other.close()
}

#[cfg(feature = "qcow2")]
#[test]
fn snapshot_settles_and_keeps_each_ancestor_unchanged() -> Result<()> {
    for raw in [true, false] {
        let dir = tempfile::tempdir()?;
        let base = dir.path().join("vol.img");
        let work = dir.path().join("work");
        let retry = dir.path().join("retry");
        let options = Image::builder().max_size(16 << 20);
        let mut image = if raw { options.raw() } else { options.qcow2() }.create(&base)?;
        image.write("/config", b"base")?;
        let mut child = image.snapshot(&work)?;
        assert_eq!(child.growth_limit(), Some(16 << 20));
        assert!(!extjournal::journal_path_for(&base).exists());
        assert!(extjournal::journal_path_for(&work).exists());
        assert_eq!(child.read("/config")?, b"base");
        let contents = std::fs::read(&base)?;
        let before = child.virtual_size();
        child.write("/config", b"child")?;
        child.write("/data", vec![42; 4 << 20])?;
        assert!(child.virtual_size() > before);
        #[cfg(unix)]
        assert!(Image::open(&base).is_err());
        assert_eq!(Image::open_read_only(&base)?.read("/config")?, b"base");
        child.close()?;
        assert!(!extjournal::journal_path_for(&work).exists());
        assert!(Image::builder().raw().open(&work).is_err());
        assert_eq!(Image::open_read_only(&work)?.read("/config")?, b"child");
        let mut retry = Image::open_read_only(&base)?.snapshot(retry)?;
        assert_eq!(retry.read("/config")?, b"base");
        assert!(retry.read("/data").is_err());
        retry.close()?;
        assert_eq!(std::fs::read(&base)?, contents);
    }
    Ok(())
}

#[test]
fn capacity_report_matches_shared_inspection() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("stats.ext4");
    let mut image = Image::builder().max_size(8 << 20).create(&path)?;
    image.write("/data", vec![1; 1 << 20])?;
    image.verify()?;
    let live = image.stats()?;
    assert_eq!(live.growth_limit, Some(8 << 20));
    assert_eq!(live.free_bytes, Some(image.statfs()?.free_bytes()));
    assert!(live.reclaimable_bytes.is_none());
    image.close()?;

    let mut image = Image::open_read_only(&path)?;
    image.verify()?;
    let stats = image.stats()?;
    assert_eq!(stats.container, "raw");
    assert!(!stats.encrypted);
    assert_eq!(stats.filesystem, Some("ext4"));
    assert_eq!(stats.free_bytes, live.free_bytes);
    assert_eq!(stats.virtual_bytes, path.metadata()?.len());
    assert!(stats.growth_limit.unwrap() > 8 << 20);
    assert!(stats.backing_chain.is_empty());
    #[cfg(unix)]
    assert!(stats.allocated_bytes.is_some());
    let target = fstool::inspect::Target {
        path,
        partition: None,
        password: None,
    };
    assert_eq!(stats, fstool::image::stats(&target)?);
    Ok(())
}

#[test]
fn partition_selection_bounds_journal_and_snapshot() -> Result<()> {
    use fstool::block::BlockDevice;
    use fstool::part::{Mbr, Partition, PartitionKind, PartitionTable};
    let dir = tempfile::tempdir()?;
    let volume = dir.path().join("single.img");
    let path = dir.path().join("disk.img");
    Image::builder().create(&volume)?.close()?;
    assert!(Image::builder().partition(0).open(&volume).is_err());
    assert!(Image::builder().partition(0).create(&path).is_err());
    let bytes = std::fs::read(volume)?;
    let mut disk = FileBackend::create(&path, 12 << 20)?;
    let table = Mbr::new(vec![
        Partition::new(2048, 8192, PartitionKind::LinuxFilesystem),
        Partition::new(10240, 8192, PartitionKind::LinuxFilesystem),
    ])?;
    table.write(&mut disk)?;
    disk.write_at(1 << 20, &bytes)?;
    disk.write_at(5 << 20, &bytes)?;
    disk.sync()?;
    drop(disk);
    let mut target = fstool::inspect::Target {
        path: path.clone(),
        partition: None,
        password: None,
    };
    assert_eq!(fstool::image::stats(&target)?.filesystem, None);
    target.partition = Some(1);
    let journal = fstool::inspect::ext_journal_path(&target);
    let builder = Image::builder().partition(1);
    assert!(Image::builder().partition(2).open(&path).is_err());
    let mut image = builder.autogrow(true).open(&path)?;
    assert!(journal.exists());
    assert!(!extjournal::journal_path_for(&path).exists());
    assert_eq!(image.virtual_size(), 4 << 20);
    assert_eq!(image.growth_limit(), Some(4 << 20));
    image.write("/selected", vec![42; 1 << 20])?;
    image.close()?;
    assert!(!journal.exists());
    let mut first = Image::builder().partition(0).open_read_only(&path)?;
    assert!(first.read("/selected").is_err());
    first.close()?;
    let mut second = builder.open_read_only(&path)?;
    assert_eq!(second.read("/selected")?, vec![42; 1 << 20]);
    let stats = second.stats()?;
    assert_eq!(stats, fstool::image::stats(&target)?);
    assert_eq!(stats.partition, Some(1));
    assert_eq!(stats.virtual_bytes, 4 << 20);
    #[cfg(feature = "qcow2")]
    {
        let child = dir.path().join("work.qcow2");
        let mut overlay = second.snapshot(&child)?;
        assert_eq!(overlay.backing_chain()?, vec![path.clone()]);
        assert_eq!(overlay.stats()?.partition, Some(1));
        overlay.write("/selected", b"changed")?;
        overlay.close()?;
        let mut reopened = builder.open_read_only(&child)?;
        assert_eq!(reopened.read("/selected")?, b"changed");
        let stats = reopened.stats()?;
        assert_eq!(stats.container, "qcow2");
        assert!(stats.reclaimable_bytes.is_some());
        assert_eq!(stats.backing_chain, vec![path.clone()]);
        assert_eq!(
            builder.open_read_only(&path)?.read("/selected")?,
            vec![42; 1 << 20]
        );
    }
    Ok(())
}

#[cfg(feature = "luks")]
#[test]
fn encrypted_creation_and_opens_never_emit_plaintext_journals() -> Result<()> {
    use fstool::block::luks::{FormatOpts, Version};
    let dir = tempfile::tempdir()?;
    for qcow2 in [false, true] {
        if qcow2 && !cfg!(feature = "qcow2-crypto") {
            continue;
        }
        let path = dir
            .path()
            .join(if qcow2 { "secret.qcow2" } else { "secret.luks" });
        let mut opts = FormatOpts::fast_for_tests();
        if qcow2 {
            opts.version = Version::V1;
        }
        let pass = "testing-only";
        let builder = Image::builder()
            .password(pass)
            .luks_options(&opts)
            .max_size(8 << 20);
        assert!(!format!("{builder:?}").contains(pass));
        assert!(builder.autogrow(true).create(&path).is_err());
        let mut image = builder.create(&path)?;
        assert!(!extjournal::journal_path_for(&path).exists());
        image.write("/data", b"message")?;
        let stats = image.stats()?;
        assert!(stats.encrypted);
        assert_eq!(stats.container, if qcow2 { "qcow2" } else { "luks" });
        assert_eq!(stats.virtual_bytes, 8 << 20);
        image.close()?;
        assert!(Image::open(&path).is_err());
        assert!(
            Image::builder()
                .password("wrong")
                .open_read_only(&path)
                .is_err()
        );
        let mut editable = Image::builder().password(pass).open(&path)?;
        assert_eq!(editable.read("/data")?, b"message");
        editable.write("/data", b"changed")?;
        editable.close()?;
        let mut reader = builder.open_read_only(&path)?;
        assert_eq!(reader.read("/data")?, b"changed");
        reader.verify()?;
        let target = fstool::inspect::Target {
            path: path.clone(),
            partition: None,
            password: Some(pass.to_owned()),
        };
        assert_eq!(reader.stats()?, fstool::image::stats(&target)?);
        assert!(
            !serde_json::to_string(&reader.stats()?)
                .unwrap()
                .contains(pass)
        );
        #[cfg(feature = "qcow2")]
        assert!(reader.snapshot(dir.path().join("denied")).is_err());
        assert!(!dir.path().join("denied").exists());
    }
    Ok(())
}
