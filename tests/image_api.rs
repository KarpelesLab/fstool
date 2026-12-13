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
