#![cfg(feature = "ext")]
//! ext volumes that grow on demand (`FormatOpts::autogrow`), checked
//! against e2fsprogs: the minimal image and grown images (several
//! groups, across a meta-group boundary, reopened and grown again) must
//! be e2fsck-clean, advertise `meta_bg`, and read back through debugfs.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::Command;

use fstool::block::BlockDevice;
use fstool::fs::FileMeta;
use fstool::fs::ext::{Ext, FormatOpts, FsKind};
use tempfile::NamedTempFile;

fn which(tool: &str) -> Option<std::path::PathBuf> {
    let out = Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {tool}"))
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?;
    let p = s.trim();
    if p.is_empty() { None } else { Some(p.into()) }
}

fn have_tools() -> bool {
    for t in ["e2fsck", "dumpe2fs", "debugfs"] {
        if which(t).is_none() {
            eprintln!("skipping: {t} not installed");
            return false;
        }
    }
    true
}

/// A host file that grows through `grow_to` (`set_len`, so the new
/// range is a sparse hole reading as zeros) and refuses I/O past its
/// end, so a missed grow shows up as an error rather than being papered
/// over.
struct GrowFile {
    file: File,
    size: u64,
}

impl GrowFile {
    fn create(path: &Path) -> Self {
        let file = File::options()
            .read(true)
            .write(true)
            .truncate(true)
            .create(true)
            .open(path)
            .unwrap();
        Self { file, size: 0 }
    }

    fn open(path: &Path) -> Self {
        let file = File::options().read(true).write(true).open(path).unwrap();
        let size = file.metadata().unwrap().len();
        Self { file, size }
    }
}

impl Read for GrowFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.file.read(buf)
    }
}

impl Write for GrowFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let pos = self.file.stream_position()?;
        if pos + buf.len() as u64 > self.size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "write past the end of the device",
            ));
        }
        self.file.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

impl Seek for GrowFile {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.file.seek(pos)
    }
}

impl BlockDevice for GrowFile {
    fn block_size(&self) -> u32 {
        512
    }
    fn total_size(&self) -> u64 {
        self.size
    }
    fn sync(&mut self) -> fstool::Result<()> {
        self.file.sync_all()?;
        Ok(())
    }
    fn can_grow(&self) -> bool {
        true
    }
    fn grow_to(&mut self, new_size: u64) -> fstool::Result<()> {
        if new_size > self.size {
            self.file.set_len(new_size)?;
            self.size = new_size;
        }
        Ok(())
    }
}

fn e2fsck_clean(path: &Path) {
    let out = Command::new("e2fsck")
        .arg("-fn")
        .arg(path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "e2fsck -fn failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn dumpe2fs_header(path: &Path) -> String {
    let out = Command::new("dumpe2fs")
        .arg("-h")
        .arg(path)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn debugfs_cat(path: &Path, file: &str) -> Vec<u8> {
    let out = Command::new("debugfs")
        .arg("-R")
        .arg(format!("cat {file}"))
        .arg(path)
        .output()
        .unwrap();
    assert!(out.status.success());
    out.stdout
}

/// 1 KiB blocks, 256-block groups, 16 inodes per group: a meta group
/// is 32 groups (8 MiB), so a few MiB of data crosses it.
fn small_opts(kind: FsKind) -> FormatOpts {
    let mut opts = FormatOpts::default();
    opts.kind = kind;
    opts.block_size = 1024;
    opts.autogrow = true;
    opts.blocks_per_group = 256;
    opts.inodes_per_group = 16;
    opts.prezeroed = true;
    opts
}

fn add(ext: &mut Ext, dev: &mut GrowFile, name: &str, body: &[u8]) {
    ext.add_file_to_streaming(
        dev,
        2,
        name.as_bytes(),
        &mut &body[..],
        body.len() as u64,
        FileMeta::with_mode(0o644),
    )
    .unwrap();
}

fn pattern(len: usize, seed: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_mul(31).wrapping_add(seed) % 251) as u8)
        .collect()
}

#[test]
fn minimal_autogrow_images_are_clean() {
    if !have_tools() {
        return;
    }
    let mut cases = vec![small_opts(FsKind::Ext2), small_opts(FsKind::Ext4)];
    // Default geometry: 4 KiB blocks, 32768-block groups.
    let mut ext4 = FormatOpts::default();
    ext4.kind = FsKind::Ext4;
    ext4.block_size = 4096;
    ext4.inode_size = 256;
    ext4.autogrow = true;
    ext4.prezeroed = true;
    cases.push(ext4.clone());
    let mut ext4_64 = ext4;
    ext4_64.use_64bit = true;
    cases.push(ext4_64);
    for opts in cases {
        let tmp = NamedTempFile::new().unwrap();
        let mut dev = GrowFile::create(tmp.path());
        let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
        ext.flush(&mut dev).unwrap();
        drop(dev);
        let size = std::fs::metadata(tmp.path()).unwrap().len();
        assert!(size < 3 << 20, "initial image is {size} bytes");
        e2fsck_clean(tmp.path());
        let dump = dumpe2fs_header(tmp.path());
        assert!(dump.contains("meta_bg"), "missing meta_bg:\n{dump}");
        assert!(
            !dump.contains("resize_inode"),
            "unexpected resize_inode:\n{dump}"
        );
        assert!(!dump.contains("has_journal"), "unexpected journal:\n{dump}");
    }
}

#[test]
fn grown_autogrow_images_are_clean_and_readable() {
    if !have_tools() {
        return;
    }
    for kind in [FsKind::Ext2, FsKind::Ext4] {
        let tmp = NamedTempFile::new().unwrap();
        let big = pattern(9 << 20, 7);
        {
            let mut dev = GrowFile::create(tmp.path());
            let mut ext = Ext::format_with(&mut dev, &small_opts(kind)).unwrap();
            let initial = dev.total_size();
            // Enough files to run out of inodes several times (groups
            // filled and appended), then more than one meta group (32
            // groups of 256 KiB) of data.
            for i in 0..50 {
                add(&mut ext, &mut dev, &format!("f{i}"), &pattern(1500, i));
            }
            assert!(ext.layout.num_groups() >= 3);
            add(&mut ext, &mut dev, "big", &big);
            ext.flush(&mut dev).unwrap();
            assert!(dev.total_size() > initial);
            assert!(ext.layout.num_groups() > 33);
        }
        e2fsck_clean(tmp.path());
        assert!(dumpe2fs_header(tmp.path()).contains("meta_bg"));
        assert_eq!(debugfs_cat(tmp.path(), "/big"), big);
        assert_eq!(debugfs_cat(tmp.path(), "/f49"), pattern(1500, 49));

        // Reopen: growth resumes and the result stays clean.
        let more = pattern(3 << 20, 3);
        {
            let mut dev = GrowFile::open(tmp.path());
            let mut ext = Ext::open(&mut dev).unwrap();
            assert!(ext.is_autogrow());
            let groups = ext.layout.num_groups();
            add(&mut ext, &mut dev, "more", &more);
            for i in 0..20 {
                add(&mut ext, &mut dev, &format!("g{i}"), &pattern(700, 100 + i));
            }
            ext.flush(&mut dev).unwrap();
            assert!(ext.layout.num_groups() > groups);
        }
        e2fsck_clean(tmp.path());
        assert_eq!(debugfs_cat(tmp.path(), "/more"), more);
        assert_eq!(debugfs_cat(tmp.path(), "/g19"), pattern(700, 119));
        assert_eq!(debugfs_cat(tmp.path(), "/big"), big);
    }
}

#[test]
fn grown_default_geometry_ext4_is_clean() {
    if !have_tools() {
        return;
    }
    // Default 4 KiB blocks and 32768-block groups, but few inodes per
    // group: running out of inodes fills the last group (sparsely) and
    // appends another, so several full-size groups appear.
    let tmp = NamedTempFile::new().unwrap();
    let mut opts = FormatOpts::default();
    opts.kind = FsKind::Ext4;
    opts.block_size = 4096;
    opts.inode_size = 256;
    opts.autogrow = true;
    opts.inodes_per_group = 32;
    opts.prezeroed = true;
    {
        let mut dev = GrowFile::create(tmp.path());
        let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
        for i in 0..100 {
            add(&mut ext, &mut dev, &format!("f{i}"), &pattern(5000, i));
        }
        ext.flush(&mut dev).unwrap();
        assert!(ext.layout.num_groups() >= 4);
    }
    e2fsck_clean(tmp.path());
    assert_eq!(debugfs_cat(tmp.path(), "/f99"), pattern(5000, 99));
}
