#![cfg(feature = "qcow2")]
use fstool::Result;
use fstool::block::imageops::{ContainerResizeOptions, ImageKind, ShrinkData, resize_container};
use fstool::block::{BlockDevice, Qcow2Backend};
use std::path::Path;
use std::process::Command;

fn check(path: &Path) -> Result<()> {
    Qcow2Backend::verify_chain(path)?;
    if let Ok(out) = Command::new("qemu-img").arg("check").arg(path).output() {
        assert!(out.status.success(), "{out:?}");
    }
    Ok(())
}

#[test]
fn shrink_checks_tail_and_growth_never_revives_discarded_bytes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("disk.qcow2");
    let old = 8 << 20;
    let new = (1 << 20) + 512;
    let mut disk = Qcow2Backend::create(&path, old, 4096)?;
    disk.write_at(new - 512, &[1; 1024])?;
    disk.write_at(old - 512, &[2; 512])?;
    disk.sync()?;
    drop(disk);

    let before = std::fs::read(&path)?;
    for size in [0, 8193, new, old - 512] {
        assert!(resize_container(&path, size, &Default::default()).is_err());
        assert_eq!(std::fs::read(&path)?, before);
    }
    let mut opts = ContainerResizeOptions::default();
    opts.shrink = ShrinkData::Discard;
    let report = resize_container(&path, new, &opts)?;
    assert_eq!(report.kind, ImageKind::Qcow2);
    assert_eq!((report.old_size, report.new_size), (old, new));
    assert!(report.discarded_data);
    check(&path)?;
    let report = resize_container(&path, old, &Default::default())?;
    assert!(!report.discarded_data);
    let mut disk = Qcow2Backend::open_read_only(&path)?;
    let mut data = vec![0; (old - new + 512) as usize];
    disk.read_at(new - 512, &mut data)?;
    assert_eq!(data[..512], [1; 512]);
    assert!(data[512..].iter().all(|&b| b == 0));
    drop(disk);
    let report = resize_container(&path, new, &Default::default())?;
    assert!(!report.discarded_data);
    check(&path)
}

#[test]
fn overlay_requires_backing_bytes_and_keeps_the_parent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("disk.qcow2");
    let base = dir.path().join("base.raw");
    std::fs::write(&base, vec![9; 1 << 20])?;
    drop(Qcow2Backend::create_snapshot(&base, &path)?);
    let mut opts = ContainerResizeOptions::default();
    opts.shrink = ShrinkData::Discard;
    assert!(resize_container(&path, 512, &opts).is_err());
    let big = 64 << 30;
    resize_container(&path, big, &opts)?;
    let mut disk = Qcow2Backend::open(&path)?;
    disk.write_at(big - 512, &[5; 512])?;
    disk.sync()?;
    drop(disk);
    check(&path)?;
    assert!(resize_container(&path, 1 << 20, &opts)?.discarded_data);
    check(&path)?;
    assert_eq!(std::fs::read(&base)?, vec![9; 1 << 20]);
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn resize_command_handles_qemu_created_image() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("demo.qcow2");
    let Ok(run) = Command::new("qemu-img")
        .args(["create", "-f", "qcow2"])
        .arg(&path)
        .arg("2M")
        .output()
    else {
        return Ok(());
    };
    assert!(run.status.success(), "{run:?}");
    for (size, bytes) in [("3G", 3 << 30), ("1M", 1 << 20)] {
        let out = Command::new(env!("CARGO_BIN_EXE_fstool"))
            .arg("resize")
            .arg(&path)
            .arg(size)
            .output()?;
        assert!(out.status.success(), "{out:?}");
        assert_eq!(Qcow2Backend::open_read_only(&path)?.total_size(), bytes);
        check(&path)?;
    }
    Ok(())
}

#[test]
fn interrupted_shrink_cannot_expose_stale_mappings() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("disk.qcow2");
    let old = 2 << 20;
    let mut disk = Qcow2Backend::create(&path, old, 4096)?;
    disk.write_at(old - 512, &[9; 512])?;
    disk.sync()?;
    drop(disk);
    // Simulate the point after publishing a shorter length and before
    // releasing the old data clusters.
    let mut bytes = std::fs::read(&path)?;
    bytes[24..32].copy_from_slice(&(1u64 << 20).to_be_bytes());
    std::fs::write(&path, &bytes)?;
    assert!(resize_container(&path, old, &Default::default()).is_err());
    assert_eq!(std::fs::read(path)?, bytes);
    Ok(())
}
