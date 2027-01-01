//! Fail writes deterministically, before the CLI starts emitting output.
#![cfg(all(feature = "cli", feature = "ext"))]

use std::process::{Command, Stdio};

const FSTOOL: &str = env!("CARGO_BIN_EXE_fstool");

fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(FSTOOL)
        .current_dir(dir.path())
        .args(["create", "-t", "ext4", "-o", "image", "--size", "8MiB"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    dir
}

#[test]
fn closed_stdout_never_panics() {
    let dir = fixture();
    for args in [
        &["info", "image"][..],
        &["info", "image", "--json"],
        &["ls", "image", "/"],
    ] {
        let (read, write) = std::io::pipe().unwrap();
        drop(read);
        let out = Command::new(FSTOOL)
            .current_dir(dir.path())
            .args(args)
            .stdout(Stdio::from(write))
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(if cfg!(unix) { 141 } else { 1 }),
            "{args:?}: {out:?}"
        );
        assert!(out.stderr.is_empty(), "{args:?}: {out:?}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn full_output_device_reports_an_io_error() {
    let dir = fixture();
    let out = Command::new(FSTOOL)
        .current_dir(dir.path())
        .args(["info", "image"])
        .stdout(std::fs::File::create("/dev/full").unwrap())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let message = String::from_utf8_lossy(&out.stderr);
    assert!(message.contains("fstool: io:"), "{message}");
    assert!(!message.contains("panicked"), "{message}");
}
