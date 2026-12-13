#![cfg(feature = "qcow2")]

use fstool::Result;
use fstool::block::{BlockDevice, Qcow2Backend};
use std::fs;
use std::process::Command;

const CS: u64 = 65536;

#[test]
fn changed_blocks_restore_without_intermediate_snapshots() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let base = dir.path().join("base.img");
    let mid = dir.path().join("middle.qcow2");
    let leaf = dir.path().join("leaf.qcow2");
    let backup = dir.path().join("delta.qcow2");
    let restored = dir.path().join("restored.raw");
    let mut expected = vec![0x37; 8 * CS as usize];
    fs::write(&base, &expected)?;
    let mut first = Qcow2Backend::create_snapshot(&base, &mid)?;
    first.zero_range(CS, CS)?;
    expected[CS as usize..2 * CS as usize].fill(0);
    first.write_at(4 * CS + 1, b"AB")?;
    expected[4 * CS as usize + 1..4 * CS as usize + 3].copy_from_slice(b"AB");
    first.sync()?;
    drop(first);
    let mut second = Qcow2Backend::create_snapshot(&mid, &leaf)?;
    second.grow_to(12 * CS)?;
    expected.resize(12 * CS as usize, 0);
    second.write_at(4 * CS + 2, b"Z")?;
    expected[4 * CS as usize + 2] = b'Z';
    second.write_at(9 * CS + 3, b"Y")?;
    expected[9 * CS as usize + 3] = b'Y';
    second.sync()?;
    drop(second);

    let changes = Qcow2Backend::changed_ranges(&leaf, &base)?;
    assert_eq!(changes.previous_bytes, 8 * CS);
    assert_eq!(changes.virtual_bytes, 12 * CS);
    assert_eq!(changes.changed_bytes, 3 * CS);
    assert_eq!(
        changes.ranges,
        [CS..2 * CS, 4 * CS..5 * CS, 9 * CS..10 * CS]
    );
    assert!(Qcow2Backend::backup(&leaf, &leaf, &backup).is_err());
    assert!(!backup.exists());
    assert_eq!(Qcow2Backend::backup(&leaf, &base, &backup)?, changes);
    assert_eq!(
        Qcow2Backend::backing_chain(&backup)?,
        std::slice::from_ref(&base)
    );
    assert!(Qcow2Backend::backup(&leaf, &base, &backup).is_err());
    fs::remove_file(&mid)?;
    fs::remove_file(&leaf)?;
    Qcow2Backend::verify_chain(&backup)?;
    if let Ok(o) = Command::new("qemu-img").arg("check").arg(&backup).output() {
        assert!(o.status.success(), "{o:?}");
    }
    Qcow2Backend::restore(&backup, &restored)?;
    assert_eq!(fs::read(&restored)?, expected);
    assert!(Qcow2Backend::restore(&backup, &base).is_err());
    fs::remove_file(base)?;
    let out = dir.path().join("missing.qcow2");
    assert!(Qcow2Backend::restore(&backup, &out).is_err());
    assert!(!out.exists());
    Ok(())
}

#[test]
fn empty_growth_and_intermediate_shrink_are_preserved() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = |name: &str| dir.path().join(name);
    let base = path("base.raw");
    let mid = path("mid.qcow2");
    let leaf = path("leaf.qcow2");
    let out = path("increment.qcow2");
    fs::write(&base, vec![0x5a; 6 * CS as usize])?;
    Qcow2Backend::create_with_backing(&mid, 2 * CS, 4096, Some((&base, Some("raw"))))?;
    let mut work = Qcow2Backend::create_snapshot(&mid, &leaf)?;
    work.grow_to(8 * CS)?;
    work.sync()?;
    drop(work);
    let changes = Qcow2Backend::changed_ranges(&leaf, &mid)?;
    assert!(changes.ranges.is_empty());
    assert_eq!(changes.virtual_bytes, 8 * CS);
    assert_eq!(changes.previous_bytes, 2 * CS);
    Qcow2Backend::backup(&leaf, &base, &out)?;
    let restored = path("restored.qcow2");
    Qcow2Backend::restore(&out, &restored)?;
    let mut disk = Qcow2Backend::open_read_only(restored)?;
    assert_eq!(disk.total_size(), 8 * CS);
    assert!(disk.backing_file().is_none());
    let mut read = vec![0; 8 * CS as usize];
    disk.read_at(0, &mut read)?;
    assert!(read[..2 * CS as usize].iter().all(|b| *b == 0x5a));
    assert!(read[2 * CS as usize..].iter().all(|b| *b == 0));
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn cli_branch_inspect_backup_restore_and_rebuild() -> Result<()> {
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("base.img"), vec![0xab; CS as usize])?;
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_fstool"))
            .current_dir(dir.path())
            .arg("snapshot")
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
        out.stdout
    };
    run(&["base.img", "-o", "child.qcow2"]);
    run(&["child.qcow2", "-o", "leaf.qcow2"]);
    let mut leaf = Qcow2Backend::open(dir.path().join("leaf.qcow2"))?;
    leaf.write_at(4096, b"abcd")?;
    leaf.sync()?;
    drop(leaf);
    let layers: serde_json::Value =
        serde_json::from_slice(&run(&["list", "leaf.qcow2", "--json"])).unwrap();
    assert_eq!(layers[2]["format"], "raw");
    run(&["verify", "leaf.qcow2"]);
    let changes: serde_json::Value = serde_json::from_slice(&run(&[
        "changes",
        "leaf.qcow2",
        "--since",
        "base.img",
        "--json",
    ]))
    .unwrap();
    assert_eq!(changes["changed_bytes"], CS);
    run(&[
        "backup",
        "leaf.qcow2",
        "--since",
        "base.img",
        "-o",
        "backup.qcow2",
    ]);
    run(&["restore", "backup.qcow2", "-o", "restore.raw"]);
    run(&[
        "rebase",
        "leaf.qcow2",
        "--new-base",
        "base.img",
        "-o",
        "rebased.qcow2",
    ]);
    run(&["merge", "leaf.qcow2", "-o", "merged.qcow2"]);
    run(&["export", "merged.qcow2", "-o", "export.raw"]);
    let restored = fs::read(dir.path().join("restore.raw"))?;
    assert_eq!(&restored[4096..4100], b"abcd");
    assert_eq!(fs::read(dir.path().join("export.raw"))?, restored);
    Ok(())
}
