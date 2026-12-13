#![cfg(all(feature = "std", feature = "fat"))]

use fstool::fs::{OpenFlags, StraightenOpts, StraightenStatus};
use fstool::{Image, ImageBuilder, Result};
use std::io::{Read, Seek, SeekFrom, Write};

fn formats() -> impl Iterator<Item = (&'static str, ImageBuilder)> {
    [
        ("fat32", Image::builder().fat32()),
        #[cfg(feature = "exfat")]
        ("exfat", Image::builder().exfat()),
    ]
    .into_iter()
}

const SIZE: u64 = 64 << 20;

#[test]
fn raw_auto_detection_and_relocation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for (kind, builder) in formats() {
        let path = dir.path().join(format!("card-{kind}.raw"));
        let mut image = builder.max_size(SIZE + 123).create(&path)?;
        assert_eq!(image.filesystem(), kind);
        let caps = image.capabilities();
        assert!(caps.writable && caps.straighten && !caps.autogrow);
        assert!(caps.verify);
        assert_eq!(caps.snapshot, cfg!(feature = "qcow2"));
        assert_eq!(image.virtual_size(), SIZE);
        assert!(image.growth_limit().is_none());
        let start = image.statfs()?;
        assert!(start.free_bytes() > SIZE / 2);
        let cluster = start.block_size as usize;
        let boot = "/firmware/boot.bin";
        image.mkdir("/firmware")?;
        assert!(image.mkdir("/firmware").is_err());
        image.write(boot, vec![42; cluster])?;
        image.write("/other", b"other")?;
        {
            let flags = OpenFlags {
                append: true,
                ..Default::default()
            };
            let mut stream = image.open_file_rw(boot, flags)?;
            stream.write_all(b"tail")?;
            stream.flush()?;
        }
        let data = [vec![42; cluster], b"tail".to_vec()].concat();
        assert!(image.statfs()?.free_bytes() < start.free_bytes());
        assert_eq!(image.metadata(boot)?.size, data.len() as u64);
        assert!(
            image
                .list("/firmware")?
                .iter()
                .any(|e| e.name == "boot.bin")
        );
        assert!(image.remove("/firmware").is_err());
        image.close()?;
        assert!(!path.with_extension("raw.journal").exists());

        let mut reader = Image::open_read_only(&path)?;
        assert_eq!(reader.filesystem(), kind);
        assert!(!reader.capabilities().writable);
        assert!(reader.write(boot, b"bad").is_err());
        assert!(reader.straighten(boot).is_err());
        let preview = reader.straighten_with(boot, &StraightenOpts { dry_run: true })?;
        assert_eq!(preview.status, StraightenStatus::WouldMove);
        assert_eq!(preview.fragments, 2);
        assert_eq!(reader.read(boot)?, data);
        let stats = reader.stats()?;
        assert_eq!(stats.filesystem, Some(kind));
        assert!(stats.growth_limit.is_none());
        let target = fstool::inspect::Target {
            path: path.clone(),
            partition: None,
            password: None,
        };
        assert_eq!(stats, fstool::image::stats(&target)?);
        reader.close()?;

        let mut image = Image::open(&path)?;
        let moved = image.straighten(boot)?;
        assert_eq!(moved.status, StraightenStatus::Moved);
        assert_eq!(image.read("/other")?, b"other");
        assert_eq!(image.read(boot)?, data);
        image.flush()?;
        if caps.verify {
            image.verify()?;
        } else {
            assert!(matches!(image.verify(), Err(fstool::Error::Unsupported(_))));
        }
        image.close()?;
        let mut file = std::fs::File::open(&path)?;
        let range = moved.contiguous_range().unwrap();
        file.seek(SeekFrom::Start(range.start))?;
        let mut raw = Vec::new();
        file.take(range.end - range.start).read_to_end(&mut raw)?;
        assert_eq!(raw, data);
        let mut reopened = builder.open(&path)?;
        assert_eq!(
            reopened.straighten(boot)?.status,
            StraightenStatus::AlreadyContiguous
        );
        reopened.remove(boot)?;
        reopened.remove("/firmware")?;
        reopened.close()?;
        assert_eq!(Image::open_read_only(&path)?.read("/other")?, b"other");
    }
    Ok(())
}

#[test]
fn creation_and_format_constraints() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for (name, builder) in formats() {
        let path = dir.path().join(name);
        assert!(builder.create(&path).is_err());
        assert!(builder.max_size(512).create(&path).is_err());
        assert!(builder.autogrow(true).max_size(SIZE).create(&path).is_err());
        assert!(!path.exists());
        builder.max_size(SIZE).create(&path)?.close()?;
        assert!(builder.max_size(SIZE).create(&path).is_err());
        assert!(Image::builder().autogrow(true).open(&path).is_err());
        assert!(Image::builder().max_size(SIZE - 1).open(&path).is_err());
        #[cfg(feature = "ext")]
        assert!(Image::builder().ext4().open(&path).is_err());
        #[cfg(feature = "exfat")]
        for (other, expected) in formats() {
            assert_eq!(expected.open_read_only(&path).is_ok(), name == other);
        }
    }
    Ok(())
}

#[cfg(feature = "qcow2")]
#[test]
fn snapshots_preserve_parent_files() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for (kind, builder) in formats() {
        for suffix in ["raw", "qcow2"] {
            let path = dir.path().join(format!("{kind}.{suffix}"));
            let work = dir.path().join(format!("{kind}-{suffix}.qcow2"));
            let mut parent = builder.max_size(SIZE).create(&path)?;
            parent.write("/name", "parent")?;
            let mut child = parent.snapshot(&work)?;
            assert_eq!(child.filesystem(), kind);
            child.write("/name", "child")?;
            child.close()?;
            assert_eq!(Image::open_read_only(&work)?.read("/name")?, b"child");
            assert_eq!(Image::open_read_only(&path)?.read("/name")?, b"parent");
        }
    }
    Ok(())
}

#[cfg(feature = "luks")]
#[test]
fn encrypted_fixed_size_images() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let opts = fstool::block::luks::FormatOpts::fast_for_tests();
    for (kind, builder) in formats() {
        let path = dir.path().join(format!("{kind}.luks"));
        let configured = builder.luks_options(&opts).max_size(SIZE);
        assert!(configured.create(&path).is_err());
        assert!(!path.exists());
        let encrypted = configured.password("test");
        let mut image = encrypted.create(&path)?;
        assert!(!image.capabilities().snapshot);
        image.write("/data", b"secret")?;
        image.close()?;
        assert!(Image::open_read_only(&path).is_err());
        let mut reopened = Image::builder().password("test").open_read_only(&path)?;
        assert_eq!(reopened.filesystem(), kind);
        assert_eq!(reopened.read("/data")?, b"secret");
    }
    Ok(())
}
