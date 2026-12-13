#![cfg(feature = "qcow2")]
//! Offline snapshots through the public library API, without a CLI or QEMU.

use std::fs;
use std::path::Path;

use fstool::block::{BlockDevice, Qcow2Backend, imageops};

#[test]
fn branch_move_rollback_and_flatten() -> fstool::Result<()> {
    let dir = tempfile::tempdir()?;
    let tree = dir.path().join("tree");
    fs::create_dir_all(tree.join("work"))?;
    let base = tree.join("base.raw");
    let child = tree.join("work/child.qcow2");
    let tip = tree.join("work/tip.qcow2");
    let data = vec![0x77; 1024 * 1024 + 512];
    fs::write(&base, &data)?;
    {
        let mut q = Qcow2Backend::create_snapshot(&base, &child)?;
        assert_eq!(q.total_size(), data.len() as u64);
        assert_eq!(
            Path::new(q.backing_file().unwrap()),
            Path::new("../base.raw")
        );
        assert_eq!(q.backing_format(), Some("raw"));
        assert!(child.metadata()?.len() < base.metadata()?.len());
        q.grow_to(2 << 20)?;
        q.write_at(0, b"branch")?;
        q.write_at((2 << 20) - 6, b"marker")?;
        q.sync()?;
    }
    let frozen = fs::read(&child)?;
    {
        let mut q = Qcow2Backend::create_snapshot(&child, &tip)?;
        assert_eq!(q.backing_file(), Some("child.qcow2"));
        assert_eq!(q.backing_format(), Some("qcow2"));
        assert_eq!(q.total_size(), 2 << 20);
        q.grow_to(3 << 20)?;
        q.zero_range(0, 65536)?;
        q.write_at(2 << 20, b"latest")?;
        q.sync()?;
    }
    // Rollback is a new branch. The old tip stays accessible.
    let sibling = tree.join("rollback.qcow2");
    let mut bytes = [0u8; 12];
    {
        let mut q = Qcow2Backend::create_snapshot(&child, sibling)?;
        assert_eq!(q.total_size(), 2 << 20);
        q.read_at(0, &mut bytes)?;
        assert_eq!(&bytes[..6], b"branch");
        q.write_at(0, b"other")?;
        q.sync()?;
    }
    assert_eq!(fs::read(&child)?, frozen);
    assert_eq!(fs::read(&base)?, data);
    let chain = Qcow2Backend::backing_chain(&tip)?;
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0], child);
    assert_eq!(chain[1].canonicalize()?, base.canonicalize()?);
    for ancestor in [&child, &base] {
        let err = imageops::convert_image(&tip, ancestor, &Default::default()).unwrap_err();
        assert!(err.to_string().contains("backing file"), "{err}");
    }
    #[cfg(unix)]
    {
        let link = dir.path().join("alias");
        fs::hard_link(&base, &link)?;
        assert!(imageops::check_conversion_paths(&tip, &link).is_err());
    }
    let moved = dir.path().join("moved");
    fs::rename(&tree, &moved)?;
    let flat = dir.path().join("flat.qcow2");
    imageops::convert_image(&moved.join("work/tip.qcow2"), &flat, &Default::default())?;
    fs::rename(moved, tree)?;
    let mut q = Qcow2Backend::open(flat)?;
    assert!(q.can_grow());
    assert!(q.backing_file().is_none());
    q.read_at(0, &mut bytes)?;
    assert_eq!(bytes, [0; 12]);
    q.read_at(65536, &mut bytes)?;
    assert_eq!(bytes, [0x77; 12]);
    q.read_at((2 << 20) - 6, &mut bytes)?;
    assert_eq!(&bytes, b"markerlatest");
    Ok(())
}

#[test]
fn refuses_collisions_and_missing_or_invalid_bases() -> fstool::Result<()> {
    let dir = tempfile::tempdir()?;
    let base = dir.path().join("source");
    let child = dir.path().join("out");
    let link = dir.path().join("alias");
    let other = dir.path().join("other");
    assert!(Qcow2Backend::create_snapshot(&base, &child).is_err());
    fs::write(&base, [])?;
    assert!(Qcow2Backend::create_snapshot(&base, &child).is_err());
    fs::write(&base, b"QFI\xfbmalformed")?;
    assert!(Qcow2Backend::create_snapshot(&base, &child).is_err());
    fs::write(&base, b"LUKS\xba\xbe")?;
    assert!(Qcow2Backend::create_snapshot(&base, &child).is_err());
    assert!(!child.exists());
    fs::write(&base, [42; 4096])?;
    fs::hard_link(&base, &link)?;
    fs::write(&other, b"keep")?;
    for path in [&base, &link, &other] {
        assert!(Qcow2Backend::create_snapshot(&base, path).is_err());
    }
    assert_eq!(fs::read(&base)?, [42; 4096]);
    assert_eq!(fs::read(&other)?, b"keep");
    Ok(())
}

#[cfg(feature = "ext")]
mod ext4 {
    use super::*;
    use fstool::fs::FileMeta;
    use fstool::fs::ext::{Ext, FormatOpts, FsKind, extjournal};
    use std::io::Read;

    fn format(dev: &mut dyn BlockDevice) -> fstool::Result<Ext> {
        let mut opts = FormatOpts::default();
        opts.kind = FsKind::Ext4;
        opts.autogrow = true;
        opts.blocks_per_group = 256;
        let mut ext = Ext::format_with(dev, &opts)?;
        ext.flush(dev)?;
        Ok(ext)
    }

    #[test]
    fn journalled_growth_across_snapshots() -> fstool::Result<()> {
        let dir = tempfile::tempdir()?;
        let base = dir.path().join("base.qcow2");
        let child = dir.path().join("child.qcow2");
        let tip = dir.path().join("tip.qcow2");
        {
            let mut q = Qcow2Backend::create(&base, 1024, 4096)?;
            format(&mut q)?;
            q.sync()?;
        }
        let base_bytes = fs::read(&base)?;
        let payload = vec![0x34; 2 << 20];
        for (from, to, name) in [(&base, &child, b"first"), (&child, &tip, b"later")] {
            let before = fs::read(from)?;
            let mut q = Qcow2Backend::create_snapshot(from, to)?;
            let size = q.total_size();
            let mut ext = Ext::open(&mut q)?;
            assert!(ext.is_autogrow());
            let journal = extjournal::journal_path_for(to);
            extjournal::begin_session(&mut ext, &mut q, &journal)?;
            ext.add_file_to_streaming(
                &mut q,
                2,
                name,
                &mut &payload[..],
                payload.len() as u64,
                FileMeta::with_mode(0o644),
            )?;
            extjournal::end_session(&mut ext, &mut q, &journal)?;
            q.sync()?;
            assert!(!journal.exists());
            assert!(q.total_size() > size);
            assert_eq!(fs::read(from)?, before);
        }
        let mut q = Qcow2Backend::open(&tip)?;
        let ext = Ext::open(&mut q)?;
        assert!(ext.is_autogrow());
        assert!(ext.external_journal_uuid().is_none());
        for path in ["/first", "/later"] {
            let mut actual = Vec::new();
            let ino = ext.path_to_inode(&mut q, path)?;
            ext.open_file_reader(&mut q, ino)?
                .read_to_end(&mut actual)?;
            assert_eq!(actual, payload);
        }
        assert_eq!(fs::read(&base)?, base_bytes);
        Ok(())
    }

    #[test]
    fn requires_settled_superblock_even_if_journal_is_elsewhere() -> fstool::Result<()> {
        let dir = tempfile::tempdir()?;
        let base = dir.path().join("base.qcow2");
        let child = dir.path().join("child.qcow2");
        let journal = dir.path().join("custom.journal");
        {
            let mut q = Qcow2Backend::create(&base, 1024, 4096)?;
            let mut ext = format(&mut q)?;
            extjournal::begin_session(&mut ext, &mut q, &journal)?;
            q.sync()?;
        }
        let before = fs::read(&base)?;
        let err = Qcow2Backend::create_snapshot(&base, &child).unwrap_err();
        assert!(err.to_string().contains("fstool settle"));
        assert!(!child.exists());
        assert!(journal.exists());
        assert_eq!(fs::read(&base)?, before);
        extjournal::settle_image(&mut Qcow2Backend::open(&base)?, &journal)?;
        Qcow2Backend::create_snapshot(&base, child)?;
        Ok(())
    }
}

#[test]
fn detects_pending_recovery_in_a_partition() -> fstool::Result<()> {
    use fstool::block::FileBackend;
    use fstool::part::{Mbr, Partition, PartitionKind, PartitionTable};
    let dir = tempfile::tempdir()?;
    let base = dir.path().join("disk.raw");
    let child = dir.path().join("child.qcow2");
    {
        let mut dev = FileBackend::create(&base, 1 << 20)?;
        Mbr::new(vec![Partition::new(8, 512, PartitionKind::LinuxFilesystem)])?.write(&mut dev)?;
        let sb = 8 * 512 + 1024;
        dev.write_at(sb + 0x38, &0xef53u16.to_le_bytes())?;
        dev.write_at(sb + 0x60, &4u32.to_le_bytes())?;
        dev.sync()?;
    }
    let err = Qcow2Backend::create_snapshot(base, &child).unwrap_err();
    assert!(err.to_string().contains("disk.raw:1"), "{err}");
    assert!(!child.exists());
    Ok(())
}
