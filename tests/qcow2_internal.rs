#![cfg(feature = "qcow2")]

use fstool::Result;
use fstool::block::{BlockDevice, Qcow2Backend};
use std::{fs, path::Path, process::Command};

fn qemu(tool: &str, args: &[&str], path: &Path) {
    let out = Command::new(tool).args(args).arg(path).output().unwrap();
    assert!(out.status.success(), "{tool} {args:?} {out:?}");
}

fn tools() -> bool {
    ["qemu-img", "qemu-io"]
        .iter()
        .all(|tool| Command::new(tool).arg("--version").output().is_ok())
}

fn check_saved(path: &Path, selector: &str, pattern: u8) -> Result<()> {
    let mut disk = Qcow2Backend::open_internal_snapshot(path, selector)?;
    let mut data = [0; 4096];
    disk.read_at(0, &mut data)?;
    assert_eq!(data, [pattern; 4096]);
    assert!(disk.write_at(0, &[0; 512]).is_err());
    assert!(disk.read_at(disk.total_size(), &mut [0]).is_err());
    assert!(!disk.can_grow());
    Ok(())
}

#[test]
fn native_snapshot_preserves_the_saved_disk_when_qemu_writes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for cs in [512, 4096, 65536] {
        let path = dir.path().join(format!("{cs}.qcow2"));
        let size = 8 << 20;
        let mut disk = Qcow2Backend::create(&path, size, cs)?;
        disk.write_at(0, &[42; 4096])?;
        disk.write_at(size - 512, &[31; 512])?;
        disk.sync()?;
        assert!(Qcow2Backend::create_internal_snapshot(&path, "busy").is_err());
        drop(disk);
        assert!(Qcow2Backend::internal_snapshots(&path)?.is_empty());
        let saved = Qcow2Backend::create_internal_snapshot(&path, "café")?;
        assert_eq!(saved.name, "café");
        assert_eq!(saved.virtual_size, size);
        assert_eq!(saved.id, "1");
        assert_eq!(saved.vm_state_size, 0);
        assert_eq!(Qcow2Backend::internal_snapshots(&path)?, [saved]);
        assert!(Qcow2Backend::open(&path).is_err());
        check_saved(&path, "1", 42)?;
        let bytes = fs::read(&path)?;
        assert!(Qcow2Backend::create_internal_snapshot(&path, "second").is_err());
        assert_eq!(fs::read(&path)?, bytes);
        if tools() {
            qemu("qemu-img", &["check"], &path);
            qemu(
                "qemu-io",
                &["-f", "qcow2", "-c", "write -P 0xee 0 4k"],
                &path,
            );
            qemu("qemu-img", &["check"], &path);
            let mut data = [0; 4096];
            Qcow2Backend::open_read_only(&path)?.read_at(0, &mut data)?;
            assert_eq!(data, [0xee; 4096]);
            check_saved(&path, "café", 42)?;
            qemu("qemu-img", &["snapshot", "-a", "café"], &path);
            qemu("qemu-img", &["check"], &path);
            Qcow2Backend::open_read_only(&path)?.read_at(0, &mut data)?;
            assert_eq!(data, [42; 4096]);
        }
    }
    Ok(())
}

#[test]
fn reads_multiple_qemu_snapshots_and_exports_independent_disks() -> Result<()> {
    if !tools() {
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    for compat in ["0.10", "1.1"] {
        let path = dir.path().join(format!("{compat}.qcow2"));
        let raw = dir.path().join(format!("{compat}.raw"));
        let out = dir.path().join(format!("{compat}-saved.qcow2"));
        qemu(
            "qemu-img",
            &[
                "create",
                "-f",
                "qcow2",
                "-o",
                &format!("compat={compat},size=4M"),
            ],
            &path,
        );
        qemu(
            "qemu-io",
            &["-f", "qcow2", "-c", "write -P 0x42 0 4k"],
            &path,
        );
        qemu("qemu-img", &["snapshot", "-c", "first"], &path);
        qemu(
            "qemu-io",
            &["-f", "qcow2", "-c", "write -P 0x55 0 4k"],
            &path,
        );
        qemu("qemu-img", &["snapshot", "-c", "second"], &path);
        qemu(
            "qemu-io",
            &["-f", "qcow2", "-c", "write -P 0x99 0 4k"],
            &path,
        );
        let saved = Qcow2Backend::internal_snapshots(&path)?;
        assert_eq!(saved.len(), 2);
        assert_eq!(saved[0].name, "first");
        assert_eq!(saved[1].name, "second");
        assert_eq!(saved[0].virtual_size, 4 << 20);
        check_saved(&path, "first", 0x42)?;
        check_saved(&path, &saved[1].id, 0x55)?;
        assert!(Qcow2Backend::export_internal_snapshot(&path, "missing", &raw).is_err());
        assert!(!raw.exists());
        Qcow2Backend::export_internal_snapshot(&path, "first", &raw)?;
        assert!(Qcow2Backend::export_internal_snapshot(&path, "second", &raw).is_err());
        assert_eq!(fs::metadata(&raw)?.len(), 4 << 20);
        assert_eq!(fs::read(&raw)?[..4096], [0x42; 4096]);
        Qcow2Backend::export_internal_snapshot(&path, "second", &out)?;
        qemu("qemu-img", &["check"], &out);
        assert!(Qcow2Backend::backing_chain(&out)?.is_empty());
        let mut data = [0; 4096];
        Qcow2Backend::open(&out)?.read_at(0, &mut data)?;
        assert_eq!(data, [0x55; 4096]);
        Qcow2Backend::open_read_only(&path)?.read_at(0, &mut data)?;
        assert_eq!(data, [0x99; 4096]);
    }
    Ok(())
}

#[test]
fn rejects_invalid_tables_names_and_nonstandalone_creation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let src = dir.path().join("disk.qcow2");
    let child = dir.path().join("overlay.qcow2");
    drop(Qcow2Backend::create(&src, 8 << 20, 4096)?);
    drop(Qcow2Backend::create_snapshot(&src, &child)?);
    let before = fs::read(&child)?;
    assert!(Qcow2Backend::create_internal_snapshot(&child, "b").is_err());
    assert_eq!(fs::read(&child)?, before);
    for name in ["", "a\nb", &"x".repeat(256)] {
        assert!(Qcow2Backend::create_internal_snapshot(&src, name).is_err());
    }
    Qcow2Backend::create_internal_snapshot(&src, "ok")?;
    let bytes = fs::read(&src)?;
    let table = u64::from_be_bytes(bytes[64..72].try_into().unwrap()) as usize;
    for at in [60, 64, table, table + 8, table + 36, table + 48] {
        let mut damaged = bytes.clone();
        damaged[at..at + 4].fill(255);
        fs::write(&src, damaged)?;
        assert!(
            Qcow2Backend::internal_snapshots(&src).is_err(),
            "offset {at}"
        );
    }
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn internal_snapshot_commands() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let src = dir.path().join("disk.qcow2");
    drop(Qcow2Backend::create(&src, 4 << 20, 4096)?);
    let run = |cmd: &str, args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_fstool"))
            .current_dir(dir.path())
            .args(["snapshot", "internal", cmd, "disk.qcow2"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        out.stdout
    };
    run("create", &["init"]);
    let list: serde_json::Value = serde_json::from_slice(&run("list", &["--json"])).unwrap();
    assert_eq!(list[0]["name"], "init");
    run("export", &["1", "-o", "saved.raw"]);
    assert_eq!(fs::metadata(dir.path().join("saved.raw"))?.len(), 4 << 20);
    Ok(())
}

#[test]
fn backed_snapshot_obeys_saved_size_and_inherits_data() -> Result<()> {
    if !tools() {
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("disk.qcow2");
    let base = dir.path().join("base.raw");
    let out = dir.path().join("saved.raw");
    fs::write(&base, vec![87; 1 << 20])?;
    drop(Qcow2Backend::create_snapshot(&base, &path)?);
    qemu("qemu-img", &["snapshot", "-c", "backed"], &path);
    // Change only the active virtual size. A snapshot carries its own.
    let mut bytes = fs::read(&path)?;
    bytes[24..32].copy_from_slice(&(2u64 << 20).to_be_bytes());
    fs::write(&path, bytes)?;
    assert_eq!(Qcow2Backend::open_read_only(&path)?.total_size(), 2 << 20);
    Qcow2Backend::export_internal_snapshot(&path, "backed", &out)?;
    assert_eq!(fs::read(&out)?, fs::read(&base)?);
    fs::remove_file(&base)?;
    assert_eq!(Qcow2Backend::internal_snapshots(&path)?[0].name, "backed");
    assert!(Qcow2Backend::open_internal_snapshot(&path, "backed").is_err());
    Ok(())
}

#[cfg(feature = "gzip")]
#[test]
fn snapshot_shares_packed_compressed_clusters() -> Result<()> {
    if !tools() {
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("disk.qcow2");
    let raw = dir.path().join("data.raw");
    fs::write(&raw, vec![0x5f; 1 << 20])?;
    qemu(
        "qemu-img",
        &[
            "convert",
            "-c",
            "-f",
            "raw",
            "-O",
            "qcow2",
            raw.to_str().unwrap(),
        ],
        &path,
    );
    Qcow2Backend::create_internal_snapshot(&path, "packed")?;
    qemu("qemu-img", &["check"], &path);
    qemu(
        "qemu-io",
        &["-f", "qcow2", "-c", "write -P 0x7b 0 4k"],
        &path,
    );
    qemu("qemu-img", &["check"], &path);
    check_saved(&path, "packed", 0x5f)
}
