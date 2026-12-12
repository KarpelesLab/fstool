//! ext images that grow on demand, and ext images journaling into an
//! external `IMAGE.journal`, mounted by the Linux kernel.
//!
//! * An autogrow image made by `fstool create` loop-mounts; files the
//!   kernel writes survive and the image stays e2fsck-clean; fstool then
//!   grows it past many groups and a meta-group boundary, and the kernel
//!   reads every file back.
//! * An image whose fstool write session is still open (attached to its
//!   journal file) mounts with `-o journal_path=` on a loop device of the
//!   journal; after the unmount fstool settles it and a plain mount works.
//! * An autogrow image grown by fstool, by `resize2fs` (offline and
//!   online) and by fstool again stays e2fsck-clean and growable, and the
//!   kernel reads it; one the kernel filled to ENOSPC is grown by fstool.
//! * A session that crashed inside a commit: `fstool cat` shows the
//!   recovered file without writing anything, and the kernel replays the
//!   journal file on mount.
//!
//! Needs passwordless `sudo` (GitHub's Linux runners have it), `mount`,
//! `losetup` and e2fsprogs; each test skips cleanly when any is missing.
//! Loop devices and mounts are released by guards, so a failing
//! assertion does not leave them behind.

#![cfg(all(target_os = "linux", feature = "cli", feature = "ext"))]

use std::path::{Path, PathBuf};

#[path = "ext_common/linked_crash.rs"]
mod linked_crash;
use linked_crash::Linked;
use std::process::{Command, Output, Stdio};

use fstool::block::{BlockDevice, FileBackend};
use fstool::fs::ext::extjournal;
use fstool::fs::ext::{Ext, FormatOpts, FsKind};
use fstool::fs::{FileMeta, FileSource, Filesystem};

const FSTOOL: &str = env!("CARGO_BIN_EXE_fstool");

fn have(tools: &[&str]) -> bool {
    for t in tools {
        let found = Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {t}"))
            .stdout(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !found {
            eprintln!("skipping: {t} not installed");
            return false;
        }
    }
    true
}

fn sudo_ok() -> bool {
    let ok = Command::new("sudo")
        .args(["-n", "true"])
        .stdin(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        eprintln!("skipping: passwordless sudo is not available");
    }
    ok
}

/// Everything a kernel mount test needs, or `false` (after saying why).
fn can_run() -> bool {
    have(&["sudo", "mount", "umount", "losetup", "e2fsck", "dumpe2fs"]) && sudo_ok()
}

fn show(o: &Output) -> String {
    format!(
        "exit {:?}\nstdout:\n{}\nstderr:\n{}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn sudo(args: &[&std::ffi::OsStr]) -> Output {
    Command::new("sudo")
        .arg("-n")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn sudo_ok_run(args: &[&std::ffi::OsStr]) -> Output {
    let o = sudo(args);
    assert!(o.status.success(), "sudo {args:?}: {}", show(&o));
    o
}

/// Run the fstool binary; it must succeed.
fn fstool(args: &[&std::ffi::OsStr]) -> Output {
    let o = Command::new(FSTOOL)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(o.status.success(), "fstool {args:?}: {}", show(&o));
    o
}

fn e2fsck_clean(image: &Path, journal: Option<&Path>) {
    let mut cmd = Command::new("e2fsck");
    cmd.arg("-fn");
    if let Some(j) = journal {
        cmd.arg("-j").arg(j);
    }
    let o = cmd.arg(image).output().unwrap();
    assert!(
        o.status.success(),
        "e2fsck -fn {}: {}",
        image.display(),
        show(&o)
    );
}

fn features(image: &Path) -> String {
    let o = Command::new("dumpe2fs")
        .arg("-h")
        .arg(image)
        .output()
        .unwrap();
    assert!(o.status.success(), "dumpe2fs: {}", show(&o));
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .find(|l| l.starts_with("Filesystem features:"))
        .unwrap_or_default()
        .to_string()
}

/// A loop device bound to a file; detached on drop.
struct LoopDev(PathBuf);

impl LoopDev {
    fn attach(file: &Path) -> Self {
        let o = sudo_ok_run(&[
            "losetup".as_ref(),
            "-f".as_ref(),
            "--show".as_ref(),
            file.as_os_str(),
        ]);
        let dev = String::from_utf8_lossy(&o.stdout).trim().to_string();
        assert!(dev.starts_with("/dev/loop"), "losetup printed {dev:?}");
        Self(PathBuf::from(dev))
    }
}

impl Drop for LoopDev {
    fn drop(&mut self) {
        for _ in 0..5 {
            if sudo(&["losetup".as_ref(), "-d".as_ref(), self.0.as_os_str()])
                .status
                .success()
            {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
}

/// A mounted filesystem; unmounted on drop. Declare it after the loop
/// devices it uses so it is dropped first.
struct Mounted(PathBuf);

impl Mounted {
    /// `mount -t ext4 -o OPTS SOURCE MP`.
    fn new(source: &Path, mp: &Path, opts: &str) -> Self {
        std::fs::create_dir_all(mp).unwrap();
        sudo_ok_run(&[
            "mount".as_ref(),
            "-t".as_ref(),
            "ext4".as_ref(),
            "-o".as_ref(),
            opts.as_ref(),
            source.as_os_str(),
            mp.as_os_str(),
        ]);
        Self(mp.to_path_buf())
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel.trim_start_matches('/'))
    }

    /// Read a file through the kernel (as root: whatever modes it has).
    fn read(&self, rel: &str) -> Vec<u8> {
        sudo_ok_run(&["cat".as_ref(), self.path(rel).as_os_str()]).stdout
    }

    /// Copy a host file in through the kernel.
    fn put(&self, host: &Path, rel: &str) {
        sudo_ok_run(&["cp".as_ref(), host.as_os_str(), self.path(rel).as_os_str()]);
    }

    fn mkdir(&self, rel: &str) {
        sudo_ok_run(&["mkdir".as_ref(), self.path(rel).as_os_str()]);
    }

    fn unmount(self) {
        // Drop does the work; a failure to unmount shows up in the next
        // step (losetup -d, e2fsck) anyway.
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        for _ in 0..5 {
            if sudo(&["umount".as_ref(), self.0.as_os_str()])
                .status
                .success()
            {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
}

fn pattern(len: usize, seed: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_mul(31).wrapping_add(seed) % 251) as u8)
        .collect()
}

fn write_host(dir: &Path, name: &str, body: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    p
}

/// Groups of the ext volume in `image`.
fn num_groups(image: &Path) -> u32 {
    let mut dev = FileBackend::open_read_only(image).unwrap();
    let ext = Ext::open(&mut dev).unwrap();
    ext.layout.num_groups()
}

/// (a) An autogrow image under the kernel and fstool in turn.
#[test]
fn autogrow_image_round_trips_through_the_kernel() {
    if !can_run() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let host = tmp.path().join("host");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&host).unwrap();
    std::fs::create_dir_all(&src).unwrap();
    let mut expect: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..3u32 {
        let body = pattern(20_000 + i as usize * 7_000, i);
        std::fs::write(src.join(format!("s{i}")), &body).unwrap();
        expect.push((format!("/s{i}"), body));
    }

    // 1 KiB blocks, 256-block groups: a meta group is 32 groups (8 MiB).
    let img = tmp.path().join("auto.ext4");
    fstool(&[
        "create".as_ref(),
        "-t".as_ref(),
        "ext4".as_ref(),
        "-O".as_ref(),
        "autogrow=true,blocks_per_group=256,inodes_per_group=16".as_ref(),
        src.as_os_str(),
        "-o".as_ref(),
        img.as_os_str(),
    ]);
    let initial = std::fs::metadata(&img).unwrap().len();
    assert!(
        initial < 2 << 20,
        "an autogrow image should start small: {initial} bytes"
    );
    e2fsck_clean(&img, None);
    let feats = features(&img);
    assert!(feats.contains("meta_bg"), "{feats}");
    assert!(!feats.contains("resize_inode"), "{feats}");

    // The kernel sees a fixed-size volume and can only use the free room
    // it has: make some by growing with fstool and freeing the pad.
    let pad = write_host(&host, "pad", &pattern(1 << 20, 99));
    fstool(&[
        "add".as_ref(),
        img.as_os_str(),
        pad.as_os_str(),
        "/pad".as_ref(),
    ]);
    fstool(&["rm".as_ref(), img.as_os_str(), "/pad".as_ref()]);
    assert!(std::fs::metadata(&img).unwrap().len() > initial);
    e2fsck_clean(&img, None);

    let mp = tmp.path().join("mnt");
    {
        let m = Mounted::new(&img, &mp, "loop,rw");
        for (p, body) in &expect {
            assert_eq!(&m.read(p), body, "{p} through the kernel");
        }
        m.mkdir("/kdir");
        for i in 0..3u32 {
            let body = pattern(40_000 + i as usize * 3_000, 50 + i);
            let h = write_host(&host, &format!("k{i}"), &body);
            m.put(&h, &format!("/kdir/k{i}"));
            expect.push((format!("/kdir/k{i}"), body));
        }
        m.unmount();
    }
    e2fsck_clean(&img, None);

    // fstool reads what the kernel wrote, then grows the volume well past
    // a meta-group boundary: one large file and a directory of small ones
    // (running out of inodes appends groups too).
    let o = fstool(&["cat".as_ref(), img.as_os_str(), "/kdir/k2".as_ref()]);
    assert_eq!(o.stdout, expect.last().unwrap().1);
    let groups_before = num_groups(&img);
    let big = pattern(9 << 20, 7);
    let big_host = write_host(&host, "big", &big);
    fstool(&[
        "add".as_ref(),
        img.as_os_str(),
        big_host.as_os_str(),
        "/big".as_ref(),
    ]);
    expect.push(("/big".into(), big));
    let many = host.join("many");
    std::fs::create_dir_all(&many).unwrap();
    for i in 0..40u32 {
        let body = pattern(1500 + i as usize * 10, 100 + i);
        std::fs::write(many.join(format!("m{i}")), &body).unwrap();
        expect.push((format!("/many/m{i}"), body));
    }
    fstool(&[
        "add".as_ref(),
        img.as_os_str(),
        many.as_os_str(),
        "/many".as_ref(),
    ]);
    let groups_after = num_groups(&img);
    assert!(
        groups_after > 33 && groups_after > groups_before,
        "expected growth past one meta group: {groups_before} -> {groups_after}"
    );
    e2fsck_clean(&img, None);

    // The kernel reads every file of the grown volume intact.
    {
        let m = Mounted::new(&img, &mp, "loop,ro");
        for (p, body) in &expect {
            assert_eq!(&m.read(p), body, "{p} through the kernel after growth");
        }
        m.unmount();
    }
    e2fsck_clean(&img, None);
}

fn format_external(image: &Path) -> (Ext, FileBackend) {
    let mut dev = FileBackend::create(image, 16 << 20).unwrap();
    let mut opts = FormatOpts::default();
    opts.kind = FsKind::Ext4;
    opts.block_size = 1024;
    opts.blocks_count = 16 << 10;
    opts.inodes_count = 1024;
    opts.uuid = *b"fstool-kernel-jr";
    opts.external_journal = true;
    opts.prezeroed = true;
    let ext = Ext::format_with(&mut dev, &opts).unwrap();
    (ext, dev)
}

fn put(ext: &mut Ext, dev: &mut dyn BlockDevice, path: &str, body: &[u8]) {
    ext.create_file(
        dev,
        Path::new(path),
        FileSource::Reader {
            reader: Box::new(std::io::Cursor::new(body.to_vec())),
            len: body.len() as u64,
        },
        FileMeta::with_mode(0o644),
    )
    .unwrap();
}

/// After the kernel is done with an attached image: fstool settles it
/// (replaying anything left, detaching and deleting the journal file),
/// and a plain loop mount — no journal — reads every file.
fn settle_and_check(tmp: &Path, img: &Path, journal: &Path, expect: &mut Vec<(String, Vec<u8>)>) {
    let body = pattern(30_000, 77);
    let h = write_host(tmp, "after", &body);
    fstool(&[
        "add".as_ref(),
        img.as_os_str(),
        h.as_os_str(),
        "/after".as_ref(),
    ]);
    expect.push(("/after".into(), body));
    assert!(
        !journal.exists(),
        "settling must delete {}",
        journal.display()
    );
    let feats = features(img);
    assert!(!feats.contains("has_journal"), "{feats}");
    assert!(!feats.contains("needs_recovery"), "{feats}");
    e2fsck_clean(img, None);

    let m = Mounted::new(img, &tmp.join("mnt-plain"), "loop,ro");
    for (p, b) in expect.iter() {
        assert_eq!(&m.read(p), b, "{p} on the settled image");
    }
    m.unmount();
}

/// (b) An open write session: the kernel mounts the image with its
/// journal file on a loop device.
#[test]
fn attached_image_mounts_with_journal_path() {
    if !can_run() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let img = tmp.path().join("att.ext4");
    let journal = extjournal::journal_path_for(&img);
    let mut expect: Vec<(String, Vec<u8>)> = Vec::new();
    {
        let (mut ext, mut dev) = format_external(&img);
        extjournal::begin_session(&mut ext, &mut dev, &journal).unwrap();
        for i in 0..5u32 {
            let body = pattern(10_000 + i as usize * 4_000, i);
            put(&mut ext, &mut dev, &format!("/f{i}"), &body);
            expect.push((format!("/f{i}"), body));
        }
        ext.flush(&mut dev).unwrap();
        // No end_session: the image stays attached, as a running (or
        // killed between two flushes) session leaves it.
    }
    assert!(journal.exists());
    assert!(features(&img).contains("has_journal"));
    e2fsck_clean(&img, Some(&journal));

    {
        let jloop = LoopDev::attach(&journal);
        let iloop = LoopDev::attach(&img);
        let opts = format!("rw,journal_path={}", jloop.0.display());
        let m = Mounted::new(&iloop.0, &tmp.path().join("mnt"), &opts);
        for (p, body) in &expect {
            assert_eq!(&m.read(p), body, "{p} through the kernel");
        }
        // A write the kernel journals into the external journal.
        let body = pattern(25_000, 42);
        let h = write_host(tmp.path(), "kfile", &body);
        m.put(&h, "/kfile");
        expect.push(("/kfile".into(), body));
        m.unmount();
        drop(iloop);
        drop(jloop);
    }
    e2fsck_clean(&img, Some(&journal));
    settle_and_check(tmp.path(), &img, &journal, &mut expect);
}

/// (b') A session that crashed inside a commit: read-only fstool shows
/// the recovered state without writing, and the kernel replays the
/// journal file itself.
#[test]
fn crashed_session_replays_in_fstool_view_and_in_the_kernel() {
    if !can_run() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let img = tmp.path().join("crash.ext4");
    let journal = extjournal::journal_path_for(&img);
    let kept = pattern(12_000, 1);
    let lost = pattern(5_000, 2);
    {
        let (mut ext, mut dev) = format_external(&img);
        // Start the session like `begin_session`, but with the journal
        // file behind a follower of the crash below: a commit that went
        // on to mark the log clean after the image stopped would leave a
        // pair no real crash produces.
        let flag = linked_crash::flag();
        let blocks = extjournal::default_journal_blocks(ext.layout.blocks_count as u64);
        let j = extjournal::create_journal_file(&journal, ext.layout.block_size, blocks).unwrap();
        ext.attach_external_journal(&mut dev, Box::new(Linked::follower(j, flag.clone())))
            .unwrap();
        put(&mut ext, &mut dev, "/kept", &kept);
        ext.flush(&mut dev).unwrap();
        put(&mut ext, &mut dev, "/crash", &lost);
        // Keep only the superblock flagging needs_recovery; the
        // checkpoint of the committed transaction never lands.
        let mut cdev = Linked::leader(dev, 1, flag.clone());
        ext.flush(&mut cdev).unwrap();
        assert!(linked_crash::crashed(&flag));
    }
    assert!(features(&img).contains("needs_recovery"));

    // Read-only commands replay into memory and leave both files alone.
    let img_before = std::fs::read(&img).unwrap();
    let journal_before = std::fs::read(&journal).unwrap();
    let o = fstool(&["cat".as_ref(), img.as_os_str(), "/crash".as_ref()]);
    assert_eq!(o.stdout, lost);
    let note = String::from_utf8_lossy(&o.stderr);
    assert!(note.contains("needs recovery"), "{note}");
    let o = fstool(&["ls".as_ref(), img.as_os_str(), "/".as_ref()]);
    assert!(String::from_utf8_lossy(&o.stdout).contains("crash"));
    assert!(
        std::fs::read(&img).unwrap() == img_before,
        "cat wrote the image"
    );
    assert!(
        std::fs::read(&journal).unwrap() == journal_before,
        "cat wrote the journal"
    );

    let mut expect = vec![("/kept".to_string(), kept), ("/crash".to_string(), lost)];
    {
        let jloop = LoopDev::attach(&journal);
        let iloop = LoopDev::attach(&img);
        let opts = format!("ro,journal_path={}", jloop.0.display());
        // A read-only mount still replays the log (the device is
        // writable), as the kernel does for any unclean ext4.
        let m = Mounted::new(&iloop.0, &tmp.path().join("mnt"), &opts);
        for (p, body) in &expect {
            assert_eq!(&m.read(p), body, "{p} after the kernel's replay");
        }
        m.unmount();
        drop(iloop);
        drop(jloop);
    }
    assert!(!features(&img).contains("needs_recovery"));
    e2fsck_clean(&img, Some(&journal));
    settle_and_check(tmp.path(), &img, &journal, &mut expect);
}

/// Blocks in the ext volume of `image`, and whether fstool still sees a
/// layout it can grow in place.
fn blocks_and_autogrow(image: &Path) -> (u32, bool) {
    let mut dev = FileBackend::open(image).unwrap();
    let ext = Ext::open(&mut dev).unwrap();
    (ext.layout.blocks_count, ext.is_autogrow())
}

/// The layout features autogrow depends on, as dumpe2fs reports them.
fn assert_growable_features(image: &Path) {
    let feats = features(image);
    assert!(feats.contains("meta_bg"), "{feats}");
    assert!(!feats.contains("resize_inode"), "{feats}");
    assert!(!feats.contains("flex_bg"), "{feats}");
}

/// Grow the file under `image` by `bytes`.
fn extend_file(image: &Path, bytes: u64) {
    let f = std::fs::OpenOptions::new().write(true).open(image).unwrap();
    let len = f.metadata().unwrap().len();
    f.set_len(len + bytes).unwrap();
}

/// (c) An autogrow image grown by fstool, then by `resize2fs` (offline,
/// and online under the kernel), is still one fstool grows in place.
///
/// resize2fs appends groups to a `meta_bg` filesystem without
/// `resize_inode` the same way fstool does: it keeps `meta_bg` from
/// descriptor block 0, adds no reserved GDT blocks and no `flex_bg`, and
/// keeps each new group's bitmaps and inode table inside the group (the
/// kernel's online resize too, with flex_bg off). Those are exactly the
/// superblock properties fstool's detection looks at, so the image stays
/// growable; the test asserts it.
#[test]
fn autogrow_image_survives_resize2fs() {
    if !can_run() || !have(&["resize2fs"]) {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let host = tmp.path().join("host");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&host).unwrap();
    std::fs::create_dir_all(&src).unwrap();
    let mut expect: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..3u32 {
        let body = pattern(30_000 + i as usize * 5_000, 200 + i);
        std::fs::write(src.join(format!("s{i}")), &body).unwrap();
        expect.push((format!("/s{i}"), body));
    }
    // 4 KiB blocks (online resize of meta_bg with 1 KiB blocks is not
    // something every kernel does), 1 MiB groups.
    let img = tmp.path().join("rs.ext4");
    fstool(&[
        "create".as_ref(),
        "-t".as_ref(),
        "ext4".as_ref(),
        "-O".as_ref(),
        "autogrow=true,block_size=4096,blocks_per_group=256".as_ref(),
        src.as_os_str(),
        "-o".as_ref(),
        img.as_os_str(),
    ]);
    // fstool grows it.
    let body = pattern(3 << 20, 11);
    let h = write_host(&host, "grown", &body);
    fstool(&[
        "add".as_ref(),
        img.as_os_str(),
        h.as_os_str(),
        "/grown".as_ref(),
    ]);
    expect.push(("/grown".into(), body));
    e2fsck_clean(&img, None);
    let (blocks0, auto0) = blocks_and_autogrow(&img);
    assert!(auto0);

    // Offline resize2fs. It wants a fresh check first; -fn above found
    // nothing, so a preen only records the check time.
    extend_file(&img, 8 << 20);
    let o = Command::new("e2fsck")
        .arg("-fp")
        .arg(&img)
        .output()
        .unwrap();
    assert!(o.status.success(), "e2fsck -fp: {}", show(&o));
    let o = Command::new("resize2fs").arg(&img).output().unwrap();
    assert!(o.status.success(), "resize2fs (offline): {}", show(&o));
    e2fsck_clean(&img, None);
    assert_growable_features(&img);
    let (blocks1, auto1) = blocks_and_autogrow(&img);
    assert!(
        blocks1 > blocks0,
        "resize2fs grew nothing: {blocks0} -> {blocks1}"
    );
    assert!(
        auto1,
        "after resize2fs the layout should still be one fstool grows in place"
    );

    // fstool keeps growing it past what resize2fs gave it.
    let body = pattern(12 << 20, 12);
    let h = write_host(&host, "past", &body);
    fstool(&[
        "add".as_ref(),
        img.as_os_str(),
        h.as_os_str(),
        "/past".as_ref(),
    ]);
    expect.push(("/past".into(), body));
    let (blocks2, _) = blocks_and_autogrow(&img);
    assert!(
        blocks2 > blocks1,
        "fstool did not grow: {blocks1} -> {blocks2}"
    );
    e2fsck_clean(&img, None);

    // Online: grow the file under a mounted loop device, refresh its
    // size, and let resize2fs ask the kernel to grow the filesystem.
    let mp = tmp.path().join("mnt");
    let online_ok;
    {
        let lo = LoopDev::attach(&img);
        let m = Mounted::new(&lo.0, &mp, "rw");
        extend_file(&img, 8 << 20);
        sudo_ok_run(&["losetup".as_ref(), "-c".as_ref(), lo.0.as_os_str()]);
        let o = sudo(&["resize2fs".as_ref(), lo.0.as_os_str()]);
        online_ok = o.status.success();
        if !online_ok {
            // Only a kernel that does not do this resize is tolerated.
            let err = String::from_utf8_lossy(&o.stderr);
            assert!(
                err.contains("not supported") || err.contains("Invalid argument"),
                "online resize2fs failed: {}",
                show(&o)
            );
            eprintln!("online resize2fs unsupported here: {}", show(&o));
        }
        let body = pattern(5 << 20, 13);
        let h = write_host(&host, "kern", &body);
        m.put(&h, "/kern");
        expect.push(("/kern".into(), body));
        m.unmount();
        drop(lo);
    }
    e2fsck_clean(&img, None);
    assert_growable_features(&img);
    let (blocks3, auto3) = blocks_and_autogrow(&img);
    if online_ok {
        assert!(blocks3 > blocks2, "online resize grew nothing");
    }
    assert!(auto3, "after an online resize the image should still grow");

    // fstool grows it again, and the kernel reads every file.
    let free_room = pattern(16 << 20, 14);
    let h = write_host(&host, "last", &free_room);
    fstool(&[
        "add".as_ref(),
        img.as_os_str(),
        h.as_os_str(),
        "/last".as_ref(),
    ]);
    expect.push(("/last".into(), free_room));
    let (blocks4, _) = blocks_and_autogrow(&img);
    assert!(
        blocks4 > blocks3,
        "fstool did not grow: {blocks3} -> {blocks4}"
    );
    e2fsck_clean(&img, None);
    {
        let m = Mounted::new(&img, &mp, "loop,ro");
        for (p, body) in &expect {
            assert_eq!(&m.read(p), body, "{p} through the kernel");
        }
        m.unmount();
    }
}

/// (d) Under the kernel an autogrow volume is fixed-size: writing until
/// it is full ends in ENOSPC. fstool then grows it, and the kernel reads
/// everything, the partial file included.
#[test]
fn kernel_fills_autogrow_volume_then_fstool_grows_it() {
    if !can_run() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let host = tmp.path().join("host");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&host).unwrap();
    std::fs::create_dir_all(&src).unwrap();
    let mut expect: Vec<(String, Vec<u8>)> = Vec::new();
    let body = pattern(10_000, 300);
    std::fs::write(src.join("s"), &body).unwrap();
    expect.push(("/s".into(), body));

    let img = tmp.path().join("full.ext4");
    fstool(&[
        "create".as_ref(),
        "-t".as_ref(),
        "ext4".as_ref(),
        "-O".as_ref(),
        "autogrow=true,blocks_per_group=256,inodes_per_group=16".as_ref(),
        src.as_os_str(),
        "-o".as_ref(),
        img.as_os_str(),
    ]);
    e2fsck_clean(&img, None);
    let size_before = std::fs::metadata(&img).unwrap().len();

    let mp = tmp.path().join("mnt");
    let fill_len;
    {
        let m = Mounted::new(&img, &mp, "loop,rw");
        let body = pattern(4_000, 301);
        let h = write_host(&host, "k", &body);
        m.put(&h, "/k");
        expect.push(("/k".into(), body));
        let fill = m.path("/fill");
        let mut of = std::ffi::OsString::from("of=");
        of.push(fill.as_os_str());
        let o = sudo(&[
            "dd".as_ref(),
            "if=/dev/zero".as_ref(),
            of.as_os_str(),
            "bs=4k".as_ref(),
        ]);
        assert!(
            !o.status.success(),
            "dd should run out of space: {}",
            show(&o)
        );
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("No space left"), "{}", show(&o));
        sudo_ok_run(&["sync".as_ref()]);
        let o = sudo_ok_run(&[
            "stat".as_ref(),
            "-c".as_ref(),
            "%s".as_ref(),
            fill.as_os_str(),
        ]);
        fill_len = String::from_utf8_lossy(&o.stdout)
            .trim()
            .parse::<usize>()
            .unwrap();
        assert!(fill_len > 0);
        m.unmount();
    }
    e2fsck_clean(&img, None);
    assert_eq!(
        std::fs::metadata(&img).unwrap().len(),
        size_before,
        "the kernel cannot grow the file"
    );

    // fstool grows the full volume to fit more.
    let body = pattern(2 << 20, 302);
    let h = write_host(&host, "after", &body);
    fstool(&[
        "add".as_ref(),
        img.as_os_str(),
        h.as_os_str(),
        "/after".as_ref(),
    ]);
    expect.push(("/after".into(), body));
    assert!(std::fs::metadata(&img).unwrap().len() > size_before);
    e2fsck_clean(&img, None);

    {
        let m = Mounted::new(&img, &mp, "loop,ro");
        for (p, body) in &expect {
            assert_eq!(&m.read(p), body, "{p} through the kernel");
        }
        let fill = m.read("/fill");
        assert_eq!(fill.len(), fill_len);
        assert!(fill.iter().all(|&b| b == 0), "/fill is not all zeros");
        m.unmount();
    }
}
