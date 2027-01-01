//! FAT12/16 root capacity, partition offsets and content-fit sizing.
#![cfg(all(feature = "cli", feature = "fat"))]

use fstool::memconv::MemImage;
use fstool::memedit::Workspace;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn run(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fstool"))
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn fat12_and_fat16_use_planned_root_and_preserve_explicit_overrides() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::create_dir(dir.join("src")).unwrap();
    for i in 0..290 {
        fs::write(dir.join(format!("src/long-file-{i}.txt")), [i as u8]).unwrap();
    }
    for kind in ["fat12", "fat16"] {
        for size in [None, Some("8MiB")] {
            let mut args = vec!["create", "-t", kind, "src", "-o", "out.img"];
            if let Some(bytes) = size {
                args.extend(["--size", bytes]);
            }
            let out = run(dir, &args);
            assert!(out.status.success(), "{out:?}");
            let bytes = fs::read(dir.join("out.img")).unwrap();
            let n = u16::from_le_bytes(bytes[17..19].try_into().unwrap());
            assert!(n >= 3 * 290 + 2);
            let mut img = MemImage::open(bytes).unwrap();
            assert_eq!(img.read_file("/long-file-289.txt").unwrap(), [33]);
        }
    }
    let args = ["create", "-t", "fat12", "src", "-o", "explicit.img", "-O"];
    let out = run(dir, &[&args[..], &["root_entries=1024"]].concat());
    assert!(out.status.success(), "{out:?}");
    let bytes = fs::read(dir.join("explicit.img")).unwrap();
    assert_eq!(&bytes[17..19], &1024u16.to_le_bytes());
    assert!(
        !run(dir, &[&args[..], &["root_entries=224"]].concat())
            .status
            .success()
    );
    assert!(fs::read(dir.join("explicit.img")).unwrap() == bytes);
}

#[test]
fn fat_spec_options_apply_to_sizing_and_partition_boot_records() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::create_dir(dir.join("src")).unwrap();
    let payload = vec![2; 1_100_003];
    fs::write(dir.join("src/body"), &payload).unwrap();
    fs::hard_link(dir.join("src/body"), dir.join("src/copy")).unwrap();
    fs::write(
        dir.join("build.toml"),
        r#"
        [filesystem]
        type = "fat12"
        source = "src"
        [filesystem.options]
        fat_type = "fat16"
        root_entries = 2048
        volume_label = "label"
    "#,
    )
    .unwrap();
    let out = run(dir, &["build", "build.toml", "-o", "out.img"]);
    assert!(out.status.success(), "{out:?}");
    let bytes = fs::read(dir.join("out.img")).unwrap();
    assert_eq!(&bytes[17..19], &2048u16.to_le_bytes());
    assert_eq!(&bytes[43..54], b"LABEL      ");
    assert_eq!(&bytes[54..62], b"FAT16   ");
    let mut img = MemImage::open(bytes).unwrap();
    for name in ["/body", "/copy"] {
        assert!(img.read_file(name).unwrap() == payload);
    }
    fs::write(
        dir.join("build.toml"),
        r#"
        [image]
        size = "8MiB"
        partition_table = "mbr"
        [[partitions]]
        type = "0x0e"
        size = "remaining"
        [partitions.filesystem]
        type = "fat16"
    "#,
    )
    .unwrap();
    let out = run(dir, &["build", "build.toml", "-o", "disk.img"]);
    assert!(out.status.success(), "{out:?}");
    let disk = fs::read(dir.join("disk.img")).unwrap();
    let offset = (1 << 20) + 28;
    assert_eq!(&disk[offset..offset + 4], &2048u32.to_le_bytes());

    let mut ws = Workspace::new_disk(8 << 20, "mbr").unwrap();
    ws.add_partition(None, "0x0e", None, "fat16", "").unwrap();
    assert_eq!(
        &ws.export().unwrap()[offset..offset + 4],
        &2048u32.to_le_bytes()
    );
}
