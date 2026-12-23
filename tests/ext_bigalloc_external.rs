#![cfg(feature = "ext")]
//! Reading `bigalloc` volumes made by `mke2fs`.
//!
//! With `bigalloc` a group's block bitmap has one bit per cluster, so
//! `s_blocks_per_group` is `s_clusters_per_group` times the blocks of a
//! cluster and exceeds the bits of one bitmap block as soon as a cluster
//! is larger than a block. fstool 0.6.0 / 0.6.1 refused every such
//! volume at open. The crate's own formatter does not write bigalloc, so
//! the real thing comes from e2fsprogs; the tests skip without it.

use std::io::Read;
use std::path::Path;
use std::process::Command;

use fstool::block::FileBackend;
use fstool::fs::ext::Ext;
use fstool::fs::{EntryKind, Filesystem};
use tempfile::NamedTempFile;

fn which(tool: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {tool}"))
        .output()
        .ok()
        .is_some_and(|o| o.status.success())
}

/// Bytes that are neither constant nor a short repeat.
fn noise(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 24) as u8
        })
        .collect()
}

/// The files of the source tree, as (path in the image, content).
fn populate(dir: &Path) -> Vec<(&'static str, Vec<u8>)> {
    let files = vec![
        ("/a.txt", b"hello bigalloc\n".to_vec()),
        ("/r.bin", noise(300_000, 0x1234_5678)),
        ("/empty", Vec::new()),
        ("/sub/nested.bin", noise(70_001, 0x9E37_79B9)),
        // Larger than one 64 KiB cluster several times over.
        ("/sub/deep/big.bin", noise(1_500_000, 0xDEAD_BEEF)),
    ];
    for (path, body) in &files {
        let host = dir.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(host.parent().unwrap()).unwrap();
        std::fs::write(host, body).unwrap();
    }
    files
}

/// Open `img` read-only and compare every file with what went in.
fn read_back(img: &Path, files: &[(&str, Vec<u8>)]) {
    let mut dev = FileBackend::open_read_only(img).unwrap();
    let mut fs = Ext::open(&mut dev).expect("a bigalloc volume opens");
    assert!(
        fs.check_writable().is_err(),
        "a bigalloc volume must stay read-only"
    );
    for (path, body) in files {
        let mut got = Vec::new();
        fs.read_file(&mut dev, Path::new(path))
            .unwrap_or_else(|e| panic!("open {path}: {e}"))
            .read_to_end(&mut got)
            .unwrap_or_else(|e| panic!("read {path}: {e}"));
        assert_eq!(got.len(), body.len(), "{path}: length");
        assert!(got == *body, "{path}: content differs");
    }
    let root = fs.list(&mut dev, Path::new("/")).unwrap();
    for name in ["a.txt", "r.bin", "empty", "sub", "lost+found"] {
        assert!(
            root.iter().any(|e| e.name == name),
            "/ lacks {name}: {root:?}"
        );
    }
    let sub = fs.list(&mut dev, Path::new("/sub")).unwrap();
    assert!(
        sub.iter()
            .any(|e| e.name == "deep" && e.kind == EntryKind::Dir),
        "{sub:?}"
    );
}

/// The volume from the bug report: 4 KiB blocks, 64 KiB clusters, so
/// 32768 clusters and 524288 blocks per group.
#[test]
fn mke2fs_bigalloc_volume_reads_back() {
    if !which("mke2fs") {
        eprintln!("skipping: mke2fs not installed");
        return;
    }
    let src = tempfile::tempdir().unwrap();
    let files = populate(src.path());
    let img = NamedTempFile::new().unwrap();
    let out = Command::new("mke2fs")
        .args(["-q", "-F", "-t", "ext4", "-O", "bigalloc"])
        .args(["-C", "65536", "-b", "4096", "-d"])
        .arg(src.path())
        .arg(img.path())
        .arg("64M")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "mke2fs failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    read_back(img.path(), &files);
}

/// Run `mke2fs` with `args` over the populated tree and read the image
/// back. These geometries are less usual than the one above, so a
/// `mke2fs` that refuses one skips the test instead of failing it.
fn unusual_geometry(args: &[&str], size: &str) {
    if !which("mke2fs") {
        eprintln!("skipping: mke2fs not installed");
        return;
    }
    let src = tempfile::tempdir().unwrap();
    let files = populate(src.path());
    let img = NamedTempFile::new().unwrap();
    let out = Command::new("mke2fs")
        .args(["-q", "-F", "-t", "ext4"])
        .args(args)
        .args(["-E", "lazy_itable_init=1,lazy_journal_init=1", "-d"])
        .arg(src.path())
        .arg(img.path())
        .arg(size)
        .output()
        .unwrap();
    if !out.status.success() {
        eprintln!(
            "skipping: mke2fs refused the geometry:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    read_back(img.path(), &files);
}

/// 1 KiB blocks in 16 KiB clusters without flex_bg: several groups of
/// 131072 blocks, each with its bitmaps and a large inode table of its
/// own. With 1 KiB blocks bigalloc also puts `s_first_data_block` at 0,
/// which leaves the superblock in block 1 and group 0's descriptors in
/// block 2.
#[test]
fn mke2fs_bigalloc_1k_blocks_several_groups_read_back() {
    unusual_geometry(
        &["-O", "bigalloc,^flex_bg", "-C", "16384", "-b", "1024"],
        "400M",
    );
}

/// The same clusters with flex_bg and enough groups that mke2fs leaves
/// some `BLOCK_UNINIT`: their bitmaps are synthesised at open, in
/// clusters.
#[test]
fn mke2fs_bigalloc_uninit_groups_read_back() {
    unusual_geometry(&["-O", "bigalloc", "-C", "16384", "-b", "1024"], "700M");
}
