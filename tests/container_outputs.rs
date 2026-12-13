#![cfg(all(feature = "cli", feature = "ext", feature = "qcow2"))]
//! Container settings must survive every CLI route to a new image.

use fstool::block::{BlockDevice, Qcow2Backend};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fstool"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

fn success(dir: &Path, args: &[&str]) -> Vec<u8> {
    let result = run(dir, args);
    assert!(
        result.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    result.stdout
}

const AUTOGROW: &str = r#"
[filesystem]
type = "ext4"
source = "tree"
block_size = 4096
[filesystem.options]
autogrow = true
"#;

fn tree(dir: &Path) {
    fs::create_dir(dir.join("tree")).unwrap();
    fs::write(dir.join("tree/note"), b"sample payload").unwrap();
    fs::write(dir.join("grow.toml"), AUTOGROW).unwrap();
}

// Check the first unused inode-table block. A formatter that assumes
// pre-zeroed storage leaves the parent's 0x55 pattern here.
fn check_ext(dev: &mut Qcow2Backend, start: u64) {
    let mut desc = [0; 32];
    dev.read_at(start + 4096, &mut desc).unwrap();
    let table = u32::from_le_bytes(desc[8..12].try_into().unwrap());
    assert!(table > 1);
    let mut block = [0xff; 4096];
    dev.read_at(start + (u64::from(table) + 1) * 4096, &mut block)
        .unwrap();
    assert!(
        block.iter().all(|&b| b == 0),
        "stale inode table at block {}",
        table + 1
    );
}

#[test]
fn format_repack_and_build_over_nonzero_parent() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    tree(dir);
    fs::write(dir.join("parent.raw"), vec![0x55; 16 << 20]).unwrap();
    fs::write(
        dir.join("gpt.toml"),
        r#"
[image]
size = "16MiB"
partition_table = "gpt"
[[partitions]]
type = "linux"
size = "remaining"
[partitions.filesystem]
type = "ext4"
source = "tree"
block_size = 4096
"#,
    )
    .unwrap();
    for (name, args, start) in [
        (
            "fixed.qcow2",
            vec![
                "create",
                "-t",
                "ext4",
                "tree",
                "-O",
                "block_size=4096",
                "--size",
                "16MiB",
                "-o",
            ],
            0,
        ),
        (
            "growing.qcow2",
            vec![
                "create",
                "-t",
                "ext4",
                "tree",
                "-O",
                "block_size=4096,autogrow=true",
                "-o",
            ],
            0,
        ),
        ("built.qcow2", vec!["build", "grow.toml", "-o"], 0),
        ("disk.qcow2", vec!["build", "gpt.toml", "-o"], 1 << 20),
        (
            "repacked.qcow2",
            vec!["repack", "--block-size", "4096", "fixed.qcow2"],
            0,
        ),
    ] {
        let mut args = args;
        args.extend([
            name,
            "--backing",
            "parent.raw",
            "--backing-format",
            "raw",
            "--cluster-size",
            "32KiB",
        ]);
        success(dir, &args);
        let mut dev = Qcow2Backend::open_read_only(dir.join(name)).unwrap();
        assert_eq!(dev.backing_file(), Some("parent.raw"));
        assert_eq!(dev.header().cluster_size(), 32768);
        assert_eq!(dev.total_size(), 16 << 20);
        check_ext(&mut dev, start);
        drop(dev);
        let target = if start == 0 { name } else { "disk.qcow2:1" };
        assert_eq!(success(dir, &["cat", target, "/note"]), b"sample payload");
    }
    assert!(
        fs::read(dir.join("parent.raw"))
            .unwrap()
            .iter()
            .all(|&b| b == 0x55)
    );
}

#[test]
fn convert_shadows_zero_chunk_partial_chunk_and_extended_tail() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let mut bytes = vec![0; (2 << 20) + 512];
    bytes[..4].copy_from_slice(b"data");
    fs::write(dir.join("src.raw"), &bytes).unwrap();
    fs::write(dir.join("parent.raw"), vec![0x55; 3 << 20]).unwrap();
    success(
        dir,
        &[
            "convert",
            "src.raw",
            "copy.qcow2",
            "--size",
            "3MiB",
            "--backing",
            "parent.raw",
            "--backing-format",
            "raw",
        ],
    );
    let mut dev = Qcow2Backend::open_read_only(dir.join("copy.qcow2")).unwrap();
    let mut result = vec![0xff; 3 << 20];
    dev.read_at(0, &mut result).unwrap();
    bytes.resize(3 << 20, 0);
    assert!(result == bytes);
}

#[test]
fn reject_invalid_container_settings_before_truncating_output() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    tree(dir);
    let dst = dir.join("output.qcow2");
    fs::write(&dst, b"keep").unwrap();
    for args in [
        vec!["--cluster-size", "4MiB"],
        vec!["--backing", "output.qcow2"],
        vec!["--backing", "base.raw", "--compress=zlib"],
    ] {
        let mut cmd = vec!["build", "grow.toml", "-o", "output.qcow2"];
        cmd.extend(args);
        assert!(!run(dir, &cmd).status.success());
        assert_eq!(fs::read(&dst).unwrap(), b"keep");
    }
}

#[cfg(feature = "qcow2-crypto")]
#[test]
fn build_enforces_encryption_for_raw_and_growing_qcow2() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    tree(dir);
    fs::write(
        dir.join("fixed.toml"),
        "[filesystem]\ntype='ext4'\nsource='tree'\nblock_size=4096\n",
    )
    .unwrap();
    for (spec, path) in [("fixed.toml", "secret.raw"), ("grow.toml", "secret.qcow2")] {
        success(
            dir,
            &[
                "build",
                spec,
                "-o",
                path,
                "--encrypt",
                "--password",
                "test",
                "--encrypt-format",
                "luks1",
                "--encrypt-kdf-iterations",
                "1000",
            ],
        );
        assert!(!run(dir, &["cat", path, "/note"]).status.success());
        assert_eq!(
            success(dir, &["cat", path, "/note", "--password", "test"]),
            b"sample payload"
        );
    }
}

#[test]
fn compact_and_reclaim_a_growing_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    tree(dir);
    success(dir, &["build", "grow.toml", "-o", "base.qcow2"]);
    success(dir, &["snapshot", "base.qcow2", "-o", "work.qcow2"]);
    let path = dir.join("work.qcow2");
    let parent = fs::read(dir.join("base.qcow2")).unwrap();
    let before = fs::read(&path).unwrap();
    let preview = success(dir, &["reclaim", "-n", "work.qcow2"]);
    assert!(String::from_utf8_lossy(&preview).contains("would release"));
    assert!(
        !run(dir, &["reclaim", "--zero-free", "work.qcow2"])
            .status
            .success()
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    success(dir, &["reclaim", "work.qcow2"]);
    success(dir, &["compact", "work.qcow2"]);
    assert_eq!(
        success(dir, &["cat", "work.qcow2", "/note"]),
        b"sample payload"
    );
    assert_eq!(fs::read(dir.join("base.qcow2")).unwrap(), parent);
}

#[test]
fn repack_and_spec_cannot_replace_a_source_ancestor() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    tree(dir);
    success(dir, &["build", "grow.toml", "-o", "base.qcow2"]);
    success(dir, &["snapshot", "base.qcow2", "-o", "child.qcow2"]);
    success(dir, &["snapshot", "child.qcow2", "-o", "tip.qcow2"]);
    let base = fs::read(dir.join("base.qcow2")).unwrap();
    fs::write(
        dir.join("from.toml"),
        "[filesystem]\ntype='ext4'\nsource='tip.qcow2'\n",
    )
    .unwrap();
    for args in [
        vec!["repack", "tip.qcow2", "base.qcow2"],
        vec!["repack", "child.qcow2", "tip.qcow2", "base.qcow2"],
        vec!["build", "from.toml", "-o", "base.qcow2"],
    ] {
        let out = run(dir, &args);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("backing file"));
        assert_eq!(fs::read(dir.join("base.qcow2")).unwrap(), base);
    }
}

#[cfg(all(feature = "luks", feature = "tar"))]
#[test]
fn tar_stream_cannot_silently_drop_encryption() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    tree(dir);
    success(dir, &["build", "grow.toml", "-o", "base.qcow2"]);
    success(dir, &["repack", "base.qcow2", "source.tar"]);
    for input in ["base.qcow2", "source.tar"] {
        let out = run(
            dir,
            &[
                "repack",
                input,
                "output.tar",
                "--encrypt",
                "--password",
                "test",
            ],
        );
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("--encrypt"));
        assert!(!dir.join("output.tar").exists());
    }
}

#[cfg(feature = "archive")]
#[test]
fn split_zip_cannot_cut_a_container_into_archive_volumes() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    tree(dir);
    let out = run(
        dir,
        &[
            "create",
            "-t",
            "zip",
            "tree",
            "-o",
            "archive.qcow2",
            "-O",
            "split=1MiB",
        ],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("split volumes"));
    assert!(!dir.join("archive.qcow2").exists());
}
