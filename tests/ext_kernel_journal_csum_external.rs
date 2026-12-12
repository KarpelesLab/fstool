//! A JBD2 log written by the Linux kernel, with its checksums, replayed by
//! fstool.
//!
//! The kernel switches the external journal of a `metadata_csum` ext4 to
//! checksum-v3 tags when it mounts it. A write session's image is mounted
//! with `-o journal_path=`, a file is written and synced, and the
//! filesystem is shut down with its log flushed (`EXT4_IOC_SHUTDOWN`,
//! `LOGFLUSH`): the log keeps committed, checksummed transactions that
//! were never checkpointed, as a crash leaves them. fstool then replays
//! that log, verifying every checksum, and sees the file. A copy of the
//! pair with one block-tail checksum broken is refused instead, and left
//! as it was.
//!
//! Needs passwordless `sudo` (GitHub's Linux runners have it), `mount`,
//! `losetup`, `dumpe2fs` and `xfs_io` or `python3` (for the shutdown
//! ioctl); the test skips cleanly when any is missing.

#![cfg(all(target_os = "linux", feature = "cli", feature = "ext"))]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use fstool::block::{BlockDevice, FileBackend};
use fstool::fs::ext::extjournal;
use fstool::fs::ext::{Ext, FormatOpts, FsKind};
use fstool::fs::{FileMeta, FileSource, Filesystem};

const FSTOOL: &str = env!("CARGO_BIN_EXE_fstool");
const BS: u64 = 1024;

fn have(t: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {t}"))
        .stdout(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn can_run() -> bool {
    for t in ["sudo", "mount", "umount", "losetup", "dumpe2fs"] {
        if !have(t) {
            eprintln!("skipping: {t} not installed");
            return false;
        }
    }
    if !have("xfs_io") && !have("python3") {
        eprintln!("skipping: neither xfs_io nor python3 is installed");
        return false;
    }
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

fn sudo_ok(args: &[&std::ffi::OsStr]) -> Output {
    let o = sudo(args);
    assert!(o.status.success(), "sudo {args:?}: {}", show(&o));
    o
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
        let o = sudo_ok(&[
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

/// A mount point; unmounted on drop. Declare it after the loop devices it
/// uses so it is dropped first.
struct Mounted(PathBuf);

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

/// Shut the filesystem at `mp` down after flushing its log
/// (`EXT4_IOC_SHUTDOWN` with `EXT4_GOING_FLAGS_LOGFLUSH`): what is
/// committed stays in the journal, nothing more is checkpointed.
fn shutdown_with_log_flush(mp: &Path) {
    if have("xfs_io") {
        let o = sudo(&[
            "xfs_io".as_ref(),
            "-x".as_ref(),
            "-c".as_ref(),
            "shutdown -f".as_ref(),
            mp.as_os_str(),
        ]);
        if o.status.success() {
            return;
        }
        eprintln!("xfs_io shutdown failed, trying python3: {}", show(&o));
    }
    // _IOR('X', 125, __u32), flag 1 = LOGFLUSH.
    let script = "import fcntl, os, struct, sys\n\
                  fd = os.open(sys.argv[1], os.O_RDONLY)\n\
                  fcntl.ioctl(fd, 0x8004587D, struct.pack('I', 1))\n";
    sudo_ok(&[
        "python3".as_ref(),
        "-c".as_ref(),
        script.as_ref(),
        mp.as_os_str(),
    ]);
}

fn pattern(len: usize, seed: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_mul(29).wrapping_add(seed) % 251) as u8)
        .collect()
}

/// Journal superblock of the journal file at `path`.
fn jsb(path: &Path) -> Vec<u8> {
    let raw = std::fs::read(path).unwrap();
    // 1 KiB blocks: the JBD2 superblock is device block 2.
    raw[2 * BS as usize..3 * BS as usize].to_vec()
}

fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(b[off..off + 4].try_into().unwrap())
}

#[test]
fn kernel_checksummed_log_is_verified_and_replayed() {
    if !can_run() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let img = tmp.path().join("k.ext4");
    let journal = extjournal::journal_path_for(&img);

    // An image with an open write session: its journal file attached.
    {
        let mut dev = FileBackend::create(&img, 16 << 20).unwrap();
        let mut opts = FormatOpts::default();
        opts.kind = FsKind::Ext4;
        opts.block_size = BS as u32;
        opts.blocks_count = 16 << 10;
        opts.inodes_count = 1024;
        opts.uuid = *b"fstool-jbd2-csum";
        opts.external_journal = true;
        opts.prezeroed = true;
        let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
        extjournal::begin_session(&mut ext, &mut dev, &journal).unwrap();
        let body = b"written by fstool".to_vec();
        ext.create_file(
            &mut dev,
            Path::new("/before"),
            FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(body.clone())),
                len: body.len() as u64,
            },
            FileMeta::with_mode(0o644),
        )
        .unwrap();
        ext.flush(&mut dev).unwrap();
        dev.sync().unwrap();
    }

    // The kernel writes a file through the journal, then stops with the
    // log flushed but not checkpointed.
    let body = pattern(40_000, 9);
    let host = tmp.path().join("kfile");
    std::fs::write(&host, &body).unwrap();
    {
        let jloop = LoopDev::attach(&journal);
        let iloop = LoopDev::attach(&img);
        let mp = tmp.path().join("mnt");
        std::fs::create_dir_all(&mp).unwrap();
        let opts = format!("rw,journal_path={}", jloop.0.display());
        sudo_ok(&[
            "mount".as_ref(),
            "-t".as_ref(),
            "ext4".as_ref(),
            "-o".as_ref(),
            opts.as_ref(),
            iloop.0.as_os_str(),
            mp.as_os_str(),
        ]);
        let m = Mounted(mp.clone());
        sudo_ok(&[
            "cp".as_ref(),
            host.as_os_str(),
            mp.join("kfile").as_os_str(),
        ]);
        sudo_ok(&["sync".as_ref()]);
        shutdown_with_log_flush(&mp);
        drop(m);
        drop(iloop);
        drop(jloop);
    }
    assert!(
        features(&img).contains("needs_recovery"),
        "{}",
        features(&img)
    );
    let sb = jsb(&journal);
    let incompat = be32(&sb, 40);
    assert_ne!(
        incompat & 0x18,
        0,
        "the kernel did not switch the journal to checksums (incompat {incompat:#x})"
    );
    let start = be32(&sb, 28);
    let sequence = be32(&sb, 24);
    assert_ne!(start, 0, "the shutdown left nothing in the log");

    // A copy of the pair whose first log block (a descriptor or revoke
    // block of the first transaction) has a broken block-tail checksum.
    let bad_img = tmp.path().join("bad.ext4");
    let bad_journal = extjournal::journal_path_for(&bad_img);
    std::fs::copy(&img, &bad_img).unwrap();
    std::fs::copy(&journal, &bad_journal).unwrap();
    {
        let mut raw = std::fs::read(&bad_journal).unwrap();
        let blk = &mut raw[start as usize * BS as usize..(start as usize + 1) * BS as usize];
        assert_eq!(be32(blk, 0), 0xC03B_3998, "log block {start} has no magic");
        assert_eq!(be32(blk, 8), sequence);
        let ty = be32(blk, 4);
        assert!(ty == 1 || ty == 5, "first log block has type {ty}");
        blk[BS as usize - 1] ^= 0xFF;
        std::fs::write(&bad_journal, &raw).unwrap();
    }

    // fstool replays the kernel's log, checksums and all.
    {
        let mut dev = FileBackend::open(&img).unwrap();
        let replayed = extjournal::settle_image(&mut dev, &journal).unwrap();
        assert!(
            replayed,
            "the kernel's committed transactions were replayed"
        );
    }
    assert!(!features(&img).contains("needs_recovery"));
    for (path, want) in [
        ("/kfile", &body[..]),
        ("/before", &b"written by fstool"[..]),
    ] {
        let o = Command::new(FSTOOL)
            .args(["cat".as_ref(), img.as_os_str(), path.as_ref()])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(o.status.success(), "fstool cat {path}: {}", show(&o));
        assert!(o.stdout == want, "{path} differs after replay");
    }

    // The broken copy is refused, and stays as it was.
    let img_before = std::fs::read(&bad_img).unwrap();
    let journal_before = std::fs::read(&bad_journal).unwrap();
    {
        let mut dev = FileBackend::open(&bad_img).unwrap();
        let err = extjournal::settle_image(&mut dev, &bad_journal).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(&format!("transaction {sequence} is corrupt")),
            "{msg}"
        );
        assert!(msg.contains("fails its checksum"), "{msg}");
    }
    assert!(
        std::fs::read(&bad_img).unwrap() == img_before,
        "image written"
    );
    assert!(
        std::fs::read(&bad_journal).unwrap() == journal_before,
        "journal written"
    );
}
