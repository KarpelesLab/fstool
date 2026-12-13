#![cfg(feature = "qcow2")]
//! Growing qcow2 images past their L1 table, checked with `qemu-img`.
//! Each test skips silently when `qemu-img` isn't on PATH.

use std::path::Path;
use std::process::Command;

use fstool::block::{BlockDevice, Qcow2Backend};
use tempfile::NamedTempFile;

fn which(tool: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {tool}"))
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// `qemu-img check` must pass cleanly: no corruption, no leaked clusters.
fn qemu_check(path: &Path) {
    let check = Command::new("qemu-img")
        .args(["check", "-f", "qcow2"])
        .arg(path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&check.stdout);
    let stderr = String::from_utf8_lossy(&check.stderr);
    assert!(
        check.status.success(),
        "qemu-img check failed ({:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        check.status.code()
    );
    assert!(
        !stdout.contains("leaked"),
        "qemu-img check reports leaks:\n{stdout}"
    );
}

/// The virtual size `qemu-img info` reports.
fn qemu_virtual_size(path: &Path) -> u64 {
    let info = Command::new("qemu-img")
        .args(["info", "-f", "qcow2", "--output=json"])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        info.status.success(),
        "qemu-img info failed:\n{}",
        String::from_utf8_lossy(&info.stderr)
    );
    // The image's own size is the top-level key at the outermost
    // nesting depth. Newer qemu-img (11.x) also lists child nodes — the
    // protocol file, whose "virtual-size" is the host file's length —
    // and may print them first, so the first match is not enough.
    let s = String::from_utf8_lossy(&info.stdout);
    let key = "\"virtual-size\":";
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if in_str {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => in_str = false,
                _ => {}
            }
            continue;
        }
        match c {
            '{' | '[' => depth += 1,
            '}' | ']' => depth -= 1,
            '"' if depth == 1 && s[i..].starts_with(key) => {
                return s[i + key.len()..]
                    .trim_start()
                    .split(|c: char| !c.is_ascii_digit())
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap();
            }
            '"' => in_str = true,
            _ => {}
        }
    }
    panic!("no top-level virtual-size in qemu-img info:\n{s}");
}

/// Read `len` bytes at `offset` through `qemu-io` and compare them with
/// `pattern` (a byte that fills the whole range).
fn qemu_reads_pattern(path: &Path, offset: u64, len: u64, pattern: u8) {
    let out = Command::new("qemu-io")
        .args(["-f", "qcow2", "-c"])
        .arg(format!("read -P {pattern:#x} {offset} {len}"))
        .arg(path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // qemu-io reports a mismatch in its output, not always in its status.
    assert!(
        out.status.success()
            && !stdout.contains("Pattern verification failed")
            && !stderr.contains("Pattern verification failed"),
        "qemu-io read at {offset} failed:\n{stdout}\n{stderr}"
    );
}

/// A qemu-made image sizes its L1 table exactly: 64 MiB at 64 KiB
/// clusters is one entry, mapping 512 MiB. Growing to 4 GiB moves the
/// table; qemu then sees the new size, a clean image, and the data.
#[test]
fn grows_a_qemu_made_image_past_its_l1_table() {
    if !which("qemu-img") {
        eprintln!("skipping: qemu-img not installed");
        return;
    }
    let tmp = NamedTempFile::new().unwrap();
    let out = Command::new("qemu-img")
        .args(["create", "-q", "-f", "qcow2"])
        .arg(tmp.path())
        .arg("64M")
        .output()
        .unwrap();
    assert!(out.status.success());

    let mut q = Qcow2Backend::open(tmp.path()).unwrap();
    let old_l1 = q.header().l1_table_offset;
    assert_eq!(q.header().l1_size, 1);
    q.write_at(0, &[0x11; 65536]).unwrap();
    q.sync().unwrap();
    q.grow_to(4 << 30).unwrap();
    assert_eq!(q.total_size(), 4 << 30);
    assert!(q.header().l1_size >= 8);
    assert_ne!(q.header().l1_table_offset, old_l1);
    // The next data allocation reuses the old L1 cluster. Metadata
    // consistency checks alone cannot detect stale bytes around this write.
    q.write_at(65536 + 128, &[0x33; 7]).unwrap();
    q.write_at((4 << 30) - 65536, &[0x22; 65536]).unwrap();
    q.sync().unwrap();
    drop(q);

    qemu_check(tmp.path());
    assert_eq!(qemu_virtual_size(tmp.path()), 4 << 30);
    if which("qemu-io") {
        qemu_reads_pattern(tmp.path(), 0, 65536, 0x11);
        qemu_reads_pattern(tmp.path(), 65536, 128, 0);
        qemu_reads_pattern(tmp.path(), 65536 + 128, 7, 0x33);
        qemu_reads_pattern(tmp.path(), 65536 + 135, 65536 - 135, 0);
        qemu_reads_pattern(tmp.path(), (4 << 30) - 65536, 65536, 0x22);
        qemu_reads_pattern(tmp.path(), 1 << 30, 65536, 0);
    }
}

/// At 512-byte clusters a one-cluster refcount table tracks only 8 MiB of
/// file, so the 8 MiB L1 table a 32 GiB disk needs forces the refcount
/// table to move as well. qemu must still find everything consistent.
#[test]
fn grows_an_image_whose_refcount_table_has_to_move() {
    if !which("qemu-img") {
        eprintln!("skipping: qemu-img not installed");
        return;
    }
    let tmp = NamedTempFile::new().unwrap();
    let mut q = Qcow2Backend::create(tmp.path(), 1 << 20, 512).unwrap();
    let old_rt = q.header().refcount_table_offset;
    q.write_at(4096, &[0x33; 4096]).unwrap();
    q.grow_to(32 << 30).unwrap();
    assert_ne!(q.header().refcount_table_offset, old_rt);
    q.write_at((32 << 30) - 4096, &[0x44; 4096]).unwrap();
    q.sync().unwrap();
    drop(q);

    qemu_check(tmp.path());
    assert_eq!(qemu_virtual_size(tmp.path()), 32 << 30);
    if which("qemu-io") {
        qemu_reads_pattern(tmp.path(), 4096, 4096, 0x33);
        qemu_reads_pattern(tmp.path(), (32 << 30) - 4096, 4096, 0x44);
    }

    // qemu can keep growing what we grew.
    let out = Command::new("qemu-img")
        .args(["resize", "-f", "qcow2"])
        .arg(tmp.path())
        .arg("40G")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "qemu-img resize failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    qemu_check(tmp.path());
    assert_eq!(qemu_virtual_size(tmp.path()), 40 << 30);
}

/// An image grown by `qemu-img resize` and one grown here agree on size
/// and both pass `qemu-img check`; ours reopens with its data.
#[test]
fn matches_qemu_img_resize() {
    if !which("qemu-img") {
        eprintln!("skipping: qemu-img not installed");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let ours = dir.path().join("ours.qcow2");
    let theirs = dir.path().join("theirs.qcow2");
    for p in [&ours, &theirs] {
        let out = Command::new("qemu-img")
            .args(["create", "-q", "-f", "qcow2", "-o", "cluster_size=4096"])
            .arg(p)
            .arg("1M")
            .output()
            .unwrap();
        assert!(out.status.success());
    }
    let size: u64 = 3 << 30;
    let out = Command::new("qemu-img")
        .args(["resize", "-q", "-f", "qcow2"])
        .arg(&theirs)
        .arg(size.to_string())
        .output()
        .unwrap();
    assert!(out.status.success());

    let mut q = Qcow2Backend::open(&ours).unwrap();
    q.write_at(512, b"kept").unwrap();
    q.grow_to(size).unwrap();
    q.sync().unwrap();
    drop(q);

    qemu_check(&ours);
    qemu_check(&theirs);
    assert_eq!(qemu_virtual_size(&ours), qemu_virtual_size(&theirs));
    let mut q = Qcow2Backend::open(&ours).unwrap();
    let mut b = [0u8; 4];
    q.read_at(512, &mut b).unwrap();
    assert_eq!(&b, b"kept");
}
