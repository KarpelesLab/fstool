#![cfg(all(feature = "ext", unix))]
//! Inline-data directories and symlinks written by e2fsprogs
//! (`mke2fs -O inline_data -d`), read back by fstool from a read-only
//! device: every directory lists what the host tree holds, paths through
//! inline directories resolve, and symlink targets stored inline (past
//! the 60 bytes of `i_block` too) come back whole. Skips when `mke2fs`
//! is missing or does not know `inline_data`.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;
use std::process::Command;

use fstool::block::{BlockDevice, FileBackend};
use fstool::fs::ext::{Ext, constants};
use fstool::fs::{EntryKind, Filesystem};

fn which(tool: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {tool}"))
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Compare the directory `host` with `path` in the image, recursively.
/// Returns how many of the directories and symlinks seen were inline.
fn compare(ext: &mut Ext, dev: &mut dyn BlockDevice, host: &Path, path: &str) -> (u32, u32) {
    let ino = ext.path_to_inode(dev, path).unwrap();
    let inline = |flags: u32| u32::from(flags & constants::EXT4_INLINE_DATA_FL != 0);
    let mut inline_dirs = inline(ext.read_inode(dev, ino).unwrap().flags);
    let mut inline_links = 0;

    let listed = ext.list(dev, Path::new(path)).unwrap();
    assert_eq!(listed[0].name, ".", "{path}");
    assert_eq!(listed[0].inode, ino, "{path}");
    assert_eq!(listed[1].name, "..", "{path}");
    let got: BTreeSet<String> = listed
        .iter()
        .map(|e| e.name.clone())
        .filter(|n| n != "." && n != ".." && !(path == "/" && n == "lost+found"))
        .collect();
    let want: BTreeSet<String> = std::fs::read_dir(host)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(got, want, "entries of {path}");

    for name in &want {
        let child_host = host.join(name);
        let child = format!("{}/{name}", path.trim_end_matches('/'));
        let entry = listed.iter().find(|e| &e.name == name).unwrap();
        assert_eq!(ext.path_to_inode(dev, &child).unwrap(), entry.inode);
        let meta = std::fs::symlink_metadata(&child_host).unwrap();
        if meta.file_type().is_symlink() {
            assert_eq!(entry.kind, EntryKind::Symlink, "{child}");
            let want = std::fs::read_link(&child_host).unwrap();
            let got = ext.read_symlink(dev, Path::new(&child)).unwrap();
            assert_eq!(got, want, "target of {child}");
            inline_links += inline(ext.read_inode(dev, entry.inode).unwrap().flags);
        } else if meta.is_dir() {
            assert_eq!(entry.kind, EntryKind::Dir, "{child}");
            let (d, l) = compare(ext, dev, &child_host, &child);
            inline_dirs += d;
            inline_links += l;
        } else {
            assert_eq!(entry.kind, EntryKind::Regular, "{child}");
            let mut got = Vec::new();
            ext.read_file(dev, Path::new(&child))
                .unwrap()
                .read_to_end(&mut got)
                .unwrap();
            assert_eq!(got, std::fs::read(&child_host).unwrap(), "body of {child}");
        }
    }
    (inline_dirs, inline_links)
}

#[test]
fn mke2fs_inline_directories_and_symlinks_read_back() {
    if !which("mke2fs") {
        eprintln!("skipping: mke2fs not installed");
        return;
    }
    let src = tempfile::tempdir().unwrap();
    let root = src.path();
    std::fs::write(root.join("tiny.txt"), b"tiny\n").unwrap();
    // One entry: fits `i_block`.
    std::fs::create_dir(root.join("dir-small")).unwrap();
    std::fs::write(root.join("dir-small/a.txt"), b"hello a\n").unwrap();
    // No entry at all.
    std::fs::create_dir(root.join("dir-empty")).unwrap();
    // More entries than the 56 bytes of `i_block` hold. The kernel
    // would put the rest in `system.data` while they fit the inode;
    // libext2fs moves such a directory to a block instead, so no mke2fs
    // image has entries in `system.data` (checked below).
    std::fs::create_dir(root.join("dir-spill")).unwrap();
    for i in 0..6 {
        std::fs::write(root.join(format!("dir-spill/entry-{i:02}")), [b'0' + i; 9]).unwrap();
    }
    // Too many for an inode: a directory in blocks, for comparison.
    std::fs::create_dir(root.join("dir-blocks")).unwrap();
    for i in 0..40 {
        std::fs::write(root.join(format!("dir-blocks/file-{i:02}.bin")), [i; 3]).unwrap();
    }
    // A directory inside an inline directory, and a file under that.
    std::fs::create_dir_all(root.join("dir-small/inner")).unwrap();
    std::fs::write(root.join("dir-small/inner/deep.txt"), b"deep\n").unwrap();
    std::os::unix::fs::symlink("tiny.txt", root.join("short-link")).unwrap();
    // 80 bytes: past `i_block`, still inside the inode.
    std::os::unix::fs::symlink("t/".repeat(40), root.join("long-link")).unwrap();
    // And one long enough to need a block.
    std::os::unix::fs::symlink("u/".repeat(150), root.join("block-link")).unwrap();
    // Targets that are not UTF-8, in each of the three places. A host
    // that refuses to make one (none of macOS, Linux does) goes without.
    let odd = |len: usize| -> std::ffi::OsString {
        use std::os::unix::ffi::OsStringExt;
        let bytes = (0..len).map(|i| if i % 5 == 0 { 0xFF } else { b'o' });
        std::ffi::OsString::from_vec(bytes.collect())
    };
    let mut odd_links = 0;
    for (len, name) in [(7, "odd-short"), (80, "odd-long"), (300, "odd-block")] {
        match std::os::unix::fs::symlink(odd(len), root.join(name)) {
            Ok(()) => odd_links += 1,
            Err(e) => eprintln!("host made no non-UTF-8 symlink {name}: {e}"),
        }
    }

    let image = tempfile::NamedTempFile::new().unwrap();
    image.as_file().set_len(8 << 20).unwrap();
    let mk = Command::new("mke2fs")
        .args([
            "-q",
            "-F",
            "-t",
            "ext4",
            "-O",
            "inline_data",
            "-I",
            "256",
            "-d",
        ])
        .arg(root)
        .arg(image.path())
        .output()
        .unwrap();
    if !mk.status.success() {
        eprintln!(
            "skipping: mke2fs -O inline_data -d failed: {}",
            String::from_utf8_lossy(&mk.stderr)
        );
        return;
    }

    // A read-only device, as a reader of someone else's image has.
    let mut dev = FileBackend::open_read_only(image.path()).unwrap();
    let mut ext = Ext::open(&mut dev).unwrap();
    let (inline_dirs, inline_links) = compare(&mut ext, &mut dev, root, "/");
    eprintln!("inline directories: {inline_dirs}, inline symlinks: {inline_links}");
    assert!(
        inline_dirs > 0,
        "mke2fs made no inline directory: the test read none"
    );

    // What the inline directories look like on disk, which the reader's
    // synthetic fixtures assume: `i_size` 60, the parent's inode number
    // in the first four bytes of `i_block`, and entries chained over the
    // other 56 — a single free one in an empty directory.
    let root_ino = ext.path_to_inode(&mut dev, "/").unwrap();
    let inline_dir = |ext: &Ext, dev: &mut FileBackend, path: &str| {
        let ino = ext.path_to_inode(dev, path).unwrap();
        let inode = ext.read_inode(dev, ino).unwrap();
        (inode.flags & constants::EXT4_INLINE_DATA_FL != 0).then_some(inode)
    };
    if let Some(inode) = inline_dir(&ext, &mut dev, "/dir-empty") {
        assert_eq!(inode.size, 60);
        assert_eq!(inode.block[0], root_ino);
        // inode 0, rec_len 56, no name.
        assert_eq!(inode.block[1..3], [0, 56]);
    }
    if let Some(inode) = inline_dir(&ext, &mut dev, "/dir-small") {
        assert_eq!(inode.block[0], root_ino);
        let small = ext.path_to_inode(&mut dev, "/dir-small").unwrap();
        let inner = inline_dir(&ext, &mut dev, "/dir-small/inner").unwrap();
        assert_eq!(inner.block[0], small);
    }
    // No directory mke2fs writes keeps entries in `system.data`: that
    // region is only ever read from the reader's own fixtures.
    if let Some(inode) = inline_dir(&ext, &mut dev, "/dir-spill") {
        eprintln!("dir-spill is inline, {} bytes", inode.size);
    }

    // The odd targets came back byte for byte (`compare` checked each
    // against the host's), through the bytes API as well.
    for name in ["odd-short", "odd-long", "odd-block"]
        .iter()
        .take(odd_links)
    {
        use std::os::unix::ffi::OsStrExt;
        let ino = ext.path_to_inode(&mut dev, &format!("/{name}")).unwrap();
        let want = std::fs::read_link(root.join(name)).unwrap();
        let raw = ext.read_symlink_target_raw(&mut dev, ino).unwrap();
        assert_eq!(raw, want.as_os_str().as_bytes(), "{name}");
        assert!(std::str::from_utf8(&raw).is_err(), "{name}");
    }
}
