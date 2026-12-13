#![cfg(feature = "std")]
//! Single-file outputs stay unpublished through all build and compression passes.

use fstool::block::{CreateOpts, imageops::write_image};
use fstool::{Error, Result};
use std::fs;
use std::path::Path;

fn files(dir: &Path) -> usize {
    fs::read_dir(dir).unwrap().count()
}

#[test]
fn ordinary_file_is_published_only_on_success() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let dst = dir.path().join("output.tar.gz");
    let opts = CreateOpts::default();
    for existing in [false, true] {
        if existing {
            fs::write(&dst, b"original")?;
        }
        let result = write_image(&dst, &opts, None, |tmp| {
            assert_ne!(dst, tmp);
            assert_eq!(dst.parent(), tmp.parent());
            assert!(tmp.to_string_lossy().ends_with(".tar.gz"));
            fs::write(tmp, b"incomplete")?;
            assert_eq!(dst.exists(), existing);
            Err(Error::InvalidImage("interrupted".into()))
        });
        assert!(matches!(result, Err(Error::InvalidImage(_))));
        assert_eq!(files(dir.path()), usize::from(existing));
    }
    let alias = dir.path().join("alias");
    fs::hard_link(&dst, &alias)?;
    write_image(&dst, &opts, None, |tmp| {
        fs::write(tmp, b"finished")?;
        assert_eq!(fs::read(&dst)?, b"original");
        Ok(())
    })?;
    assert_eq!(fs::read(&dst)?, b"finished");
    assert_eq!(fs::read(alias)?, b"original");
    assert_eq!(files(dir.path()), 2);
    Ok(())
}

#[test]
fn another_creator_wins_the_race_for_a_new_name() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let dst = dir.path().join("new.img");
    let result = write_image(&dst, &Default::default(), None, |tmp| {
        fs::write(tmp, b"finished")?;
        fs::write(&dst, b"other")?;
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(fs::read(&dst)?, b"other");
    assert_eq!(files(dir.path()), 1);
    Ok(())
}

#[cfg(unix)]
#[test]
fn locked_symlink_and_replaced_destinations_are_refused() -> Result<()> {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir()?;
    let dst = dir.path().join("leaf.raw");
    let link = dir.path().join("link.raw");
    let opts = CreateOpts::default();
    symlink(&dst, &link)?;
    assert!(write_image(&link, &opts, None, |_| panic!()).is_err());
    fs::write(&dst, b"old")?;
    assert!(write_image(&link, &opts, None, |_| panic!()).is_err());
    assert!(link.is_symlink());
    let reader = fstool::block::FileBackend::open_read_only(&dst)?;
    assert!(write_image(&dst, &opts, None, |_| panic!()).is_err());
    drop(reader);
    assert_eq!(fs::read(&dst)?, b"old");
    let result = write_image(&dst, &opts, None, |tmp| {
        fs::write(tmp, b"ours")?;
        fs::rename(&dst, dir.path().join("saved"))?;
        fs::write(&dst, b"other")?;
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(fs::read(dst)?, b"other");
    assert_eq!(files(dir.path()), 3);
    Ok(())
}

#[cfg(feature = "qcow2")]
#[test]
fn preserves_relative_backing_and_checks_final_ancestors() -> Result<()> {
    use fstool::block::{BlockDevice, Qcow2Backend, create_image};
    let dir = tempfile::tempdir()?;
    let base = dir.path().join("base.qcow2");
    let work = dir.path().join("sub/work.qcow2");
    fs::create_dir(work.parent().unwrap())?;
    let mut image = Qcow2Backend::create(&base, 1 << 20, 65536)?;
    image.write_at(0, b"ancestor")?;
    image.sync()?;
    drop(image);
    let mut opts = CreateOpts::default();
    opts.backing = Some(("../base.qcow2".into(), Some("qcow2".into())));
    write_image(&work, &opts, None, |tmp| {
        let mut dev = create_image(tmp, 0, &opts)?;
        dev.write_at(4096, b"child")?;
        dev.sync()
    })?;
    let mut child = Qcow2Backend::open_read_only(&work)?;
    assert_eq!(child.backing_file(), Some("../base.qcow2"));
    let mut data = [0; 8];
    child.read_at(0, &mut data)?;
    assert_eq!(&data, b"ancestor");
    drop(child);
    let original = fs::read(&base)?;
    for backing in ["base.qcow2", "sub/work.qcow2"] {
        opts.backing = Some((backing.into(), None));
        let err = write_image(&base, &opts, None, |_| panic!()).unwrap_err();
        assert!(err.to_string().contains("backing file"), "{err}");
    }
    assert_eq!(fs::read(base)?, original);
    Ok(())
}

#[cfg(all(feature = "spec", feature = "ext"))]
#[test]
fn late_partition_failure_preserves_the_old_image() -> Result<()> {
    use fstool::spec::{Spec, build};
    let dir = tempfile::tempdir()?;
    let dst = dir.path().join("disk.raw");
    let spec = Spec::parse(
        r#"
        [image]
        size = "32MiB"
        partition_table = "gpt"
        [[partitions]]
        type = "linux"
        size = "12MiB"
        [partitions.filesystem]
        type = "ext2"
        [[partitions]]
        type = "linux"
        size = "remaining"
        [partitions.filesystem]
        type = "invalid-filesystem"
    "#,
    )?;
    fs::write(&dst, b"old")?;
    let err = build(&spec, &dst).unwrap_err();
    assert!(err.to_string().contains("invalid-filesystem"), "{err}");
    assert_eq!(fs::read(&dst)?, b"old");
    assert_eq!(files(dir.path()), 1);
    Ok(())
}

#[cfg(all(feature = "spec", feature = "ext"))]
#[test]
fn output_inside_source_tree_is_rejected_before_walking() -> Result<()> {
    use fstool::spec::{Spec, build};
    let dir = tempfile::tempdir()?;
    let dst = dir.path().join("new.raw");
    let spec = Spec::parse(&format!(
        "[filesystem]\ntype='ext4'\nsource={:?}",
        dir.path().to_string_lossy()
    ))?;
    let err = build(&spec, &dst).unwrap_err();
    assert!(err.to_string().contains("source directory"), "{err}");
    assert_eq!(files(dir.path()), 0);
    Ok(())
}

#[cfg(all(feature = "qcow2", feature = "gzip", feature = "spec", feature = "ext"))]
#[test]
fn compression_is_part_of_atomic_build_and_cleans_both_temps() -> Result<()> {
    use fstool::block::Qcow2Backend;
    use fstool::spec::{Spec, build_with_compression};
    let dir = tempfile::tempdir()?;
    let dst = dir.path().join("out.qcow2");
    let old_temp = dst.with_extension("qcow2.tmp");
    fs::write(&old_temp, b"unrelated")?;
    fs::write(&dst, b"old")?;
    let opts = CreateOpts::default();
    let comp = Some((0, 6));
    let result = write_image(&dst, &opts, comp, |tmp| {
        fs::write(tmp, b"not a qcow2 file")?;
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(fs::read(&dst)?, b"old");
    assert_eq!(files(dir.path()), 2);
    let spec = Spec::parse("[filesystem]\ntype='ext4'\nsize='16MiB'")?;
    let report = build_with_compression(&spec, &dst, &opts, comp)?.unwrap();
    assert_eq!(report.written, dst.metadata()?.len());
    let mut disk = Qcow2Backend::open_read_only(&dst)?;
    fstool::fs::ext::Ext::open(&mut disk)?;
    assert_eq!(fs::read(old_temp)?, b"unrelated");
    assert_eq!(files(dir.path()), 2);
    Ok(())
}
