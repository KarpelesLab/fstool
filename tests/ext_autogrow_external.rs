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

#[path = "ext_common/linked_crash.rs"]
mod linked_crash;
use linked_crash::Linked;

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

fn run_e2fsck(args: &[&std::ffi::OsStr]) -> std::process::Output {
    Command::new("e2fsck").args(args).output().unwrap()
}

fn show(o: &std::process::Output) -> String {
    format!(
        "exit {:?}\nstdout:\n{}\nstderr:\n{}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// `e2fsck -fn [-j journal] image` exits clean.
fn e2fsck_clean_with(image: &Path, journal: Option<&Path>) {
    let mut args: Vec<&std::ffi::OsStr> = vec!["-fn".as_ref()];
    if let Some(j) = journal {
        args.push("-j".as_ref());
        args.push(j.as_os_str());
    }
    args.push(image.as_os_str());
    let o = run_e2fsck(&args);
    assert!(o.status.success(), "e2fsck {args:?}: {}", show(&o));
}

/// An autogrow volume journaled into a sibling file: it grows across a
/// meta-group boundary while attached (e2fsck, given the journal, finds
/// it clean), then crashes between committing a further grow and
/// checkpointing it. Both e2fsck and fstool recover the grow from the
/// journal, and the settled images are clean.
#[test]
fn autogrow_with_external_journal_survives_a_crash() {
    use fstool::fs::ext::extjournal;
    if !have_tools() {
        return;
    }
    for kind in [FsKind::Ext3, FsKind::Ext4] {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("grow.img");
        let journal = extjournal::journal_path_for(&image);
        let big = pattern(9 << 20, 11);
        let late = pattern(3 << 20, 13);

        let mut opts = small_opts(kind);
        opts.external_journal = true;
        let mut dev = GrowFile::create(&image);
        let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
        // A session as `extjournal::begin_session` starts one, with the
        // journal file linked to the image's crash below.
        let flag = linked_crash::flag();
        let j = extjournal::create_journal_file(&journal, 1024, 1 << 16).unwrap();
        ext.attach_external_journal(&mut dev, Box::new(Linked::follower(j, flag.clone())))
            .unwrap();
        for i in 0..40 {
            add(&mut ext, &mut dev, &format!("f{i}"), &pattern(900, i));
        }
        ext.flush(&mut dev).unwrap();
        add(&mut ext, &mut dev, "big", &big);
        ext.flush(&mut dev).unwrap();
        let groups = ext.layout.num_groups();
        assert!(groups > 33, "{kind:?}: {groups} groups");
        e2fsck_clean_with(&image, Some(&journal));
        let dump = dumpe2fs_header(&image);
        assert!(dump.contains("has_journal"), "{dump}");
        assert!(dump.contains("meta_bg"), "{dump}");

        // Crash: the next grow is committed to the journal (and the
        // superblock flagged needs_recovery), and the machine stops.
        add(&mut ext, &mut dev, "late", &late);
        assert!(ext.layout.num_groups() > groups);
        let mut cdev = Linked::leader(dev, 1, flag.clone());
        ext.flush(&mut cdev).unwrap();
        assert!(linked_crash::crashed(&flag));
        drop(ext);
        drop(cdev);
        assert!(journal.exists());
        assert!(dumpe2fs_header(&image).contains("needs_recovery"));

        // A second copy of the crashed pair, for fstool's own recovery.
        let image2 = dir.path().join("grow2.img");
        let journal2 = extjournal::journal_path_for(&image2);
        std::fs::copy(&image, &image2).unwrap();
        std::fs::copy(&journal, &journal2).unwrap();

        // e2fsck replays the grow from the journal file.
        let o = run_e2fsck(&[
            "-fy".as_ref(),
            "-j".as_ref(),
            journal.as_os_str(),
            image.as_os_str(),
        ]);
        assert!(
            matches!(o.status.code(), Some(0 | 1)),
            "{kind:?}: e2fsck -fy -j: {}",
            show(&o)
        );
        e2fsck_clean_with(&image, Some(&journal));
        // fstool settles what e2fsck recovered.
        {
            let mut dev = GrowFile::open(&image);
            let mut ext = Ext::open(&mut dev).unwrap();
            extjournal::recover(&mut ext, &mut dev, &journal).unwrap();
            assert!(ext.layout.num_groups() > groups);
        }
        assert!(!journal.exists());
        e2fsck_clean(&image);
        assert_eq!(debugfs_cat(&image, "/late"), late);
        assert_eq!(debugfs_cat(&image, "/big"), big);

        // fstool recovers the other copy by itself.
        {
            let mut dev = GrowFile::open(&image2);
            let mut ext = Ext::open(&mut dev).unwrap();
            assert!(ext.needs_recovery());
            assert!(extjournal::recover(&mut ext, &mut dev, &journal2).unwrap());
            assert!(ext.layout.num_groups() > groups);
        }
        assert!(!journal2.exists());
        e2fsck_clean(&image2);
        assert_eq!(debugfs_cat(&image2, "/late"), late);
        assert_eq!(debugfs_cat(&image2, "/f39"), pattern(900, 39));
        let dump = dumpe2fs_header(&image2);
        assert!(!dump.contains("has_journal"), "{dump}");
    }
}
