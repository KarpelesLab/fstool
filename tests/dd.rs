//! Resilient raw copy CLI on ordinary host files.
#![cfg(feature = "cli")]

use std::fs;
use std::process::Command;

#[test]
fn force_reinitializes_output_and_in_place_checks_size_first() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path();
    let run = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_fstool"))
            .current_dir(path)
            .args(["dd", "src", "dst", "--no-progress"])
            .args(extra)
            .output()
            .unwrap()
    };
    let dst = path.join("dst");
    let mut contents = vec![0; (2 << 20) + 3];
    contents[1 << 20] = 1;
    contents[2 << 20] = 2;
    fs::write(path.join("src"), &contents).unwrap();
    fs::write(&dst, b"seed").unwrap();
    for args in [
        &[][..],
        &["--preserve-unreadable"],
        &["--force", "--preserve-unreadable"],
    ] {
        let out = run(args);
        assert!(!out.status.success());
        assert_eq!(fs::read(&dst).unwrap(), b"seed");
    }
    let out = run(&["--force"]);
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("dd: done"));
    assert!(fs::read(&dst).unwrap() == contents);
    fs::write(&dst, vec![9; contents.len()]).unwrap();
    let out = run(&["--force", "--preserve-unreadable", "--queue", "1"]);
    assert!(out.status.success(), "{out:?}");
    assert!(fs::read(&dst).unwrap() == contents);
}
