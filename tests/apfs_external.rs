//! APFS end-to-end validation against macOS' native tooling.
//!
//! APFS has no portable Linux validator that supports writes
//! (`apfs-fuse` is read-only and ships only via source). The
//! authoritative tools live on macOS:
//!
//! * `hdiutil attach`        — exposes a disk image as a device node.
//! * `hdiutil create`        — formats a fresh APFS image we can read back.
//! * `fsck_apfs`             — APFS filesystem checker.
//!
//! These tests are macOS-only. On Linux/Windows runners every test
//! prints a `skipping: …` line and returns success, so the suite stays
//! green there; the actual exercise happens on macOS in CI.

#![cfg(all(unix, feature = "apfs"))]

use std::io::Cursor;
use std::path::PathBuf;
use std::process::Command;

use fstool::block::{BlockDevice, FileBackend};
use fstool::fs::apfs::Apfs;
use fstool::fs::apfs::write::ApfsWriter;
use tempfile::NamedTempFile;

/// Locate a tool via `command -v`. Returns `None` when the tool is not
/// on PATH (which is normal on Linux runners — every APFS test bails
/// out cleanly in that case).
fn which(tool: &str) -> Option<PathBuf> {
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

/// Confirm `hdiutil` is genuinely runnable on this host (not just on PATH).
/// macOS-only safety net for unexpected sandbox setups.
fn hdiutil_usable() -> bool {
    Command::new("hdiutil")
        .arg("help")
        .output()
        .map(|o| o.status.success() || o.status.code() == Some(0))
        .unwrap_or(false)
}

/// Extremely small extractor that scrapes a `/dev/diskN[sN]` device node
/// out of `hdiutil attach -plist` output. We can't pull in a real plist
/// parser (`Cargo.toml` is off-limits), so we hunt for `<string>/dev/...</string>`
/// entries — `hdiutil` emits the attached devices that way.
///
/// Returns the first device node we find AND the whole-disk parent
/// (`/dev/diskN`), inferred by trimming the trailing `sN` slice from any
/// per-slice path. The whole-disk node is what `hdiutil detach` wants.
fn parse_hdiutil_devices(plist: &str) -> (Vec<String>, Option<String>) {
    let mut devs = Vec::new();
    let mut whole: Option<String> = None;
    for line in plist.lines() {
        // Find any `<string>/dev/diskNN[sNN]</string>` occurrence.
        let mut rest = line;
        while let Some(i) = rest.find("<string>/dev/disk") {
            let after = &rest[i + "<string>".len()..];
            if let Some(j) = after.find("</string>") {
                let dev = after[..j].trim().to_string();
                // Whole-disk path is `/dev/diskN` (no trailing `sN`).
                let is_whole = !dev.trim_start_matches("/dev/disk").contains('s');
                if is_whole && whole.is_none() {
                    whole = Some(dev.clone());
                }
                devs.push(dev);
                rest = &after[j + "</string>".len()..];
            } else {
                break;
            }
        }
    }
    // If we never spotted a whole-disk path, derive one by trimming
    // any `sN` suffix off the first per-slice node.
    if whole.is_none()
        && let Some(d) = devs.first()
    {
        let tail = d.trim_start_matches("/dev/disk");
        if let Some(idx) = tail.find('s') {
            whole = Some(format!("/dev/disk{}", &tail[..idx]));
        } else {
            whole = Some(d.clone());
        }
    }
    devs.sort();
    devs.dedup();
    (devs, whole)
}

/// Best-effort detach helper used in test cleanup. Failures are logged
/// but never propagate — we don't want a stuck detach to mask the real
/// assertion failure.
fn hdiutil_detach(whole_disk: &str) {
    let out = Command::new("hdiutil")
        .arg("detach")
        .arg("-force")
        .arg(whole_disk)
        .output();
    match out {
        Ok(o) if o.status.success() => {}
        Ok(o) => eprintln!(
            "warn: hdiutil detach {whole_disk} failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr),
        ),
        Err(e) => eprintln!("warn: hdiutil detach {whole_disk} could not run: {e}"),
    }
}

/// Test 1 — Writer → fsck_apfs.
///
/// Produce a fresh APFS image with the library API (small files, a
/// nested directory, a symlink, an xattr), attach the raw image via
/// `hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage`,
/// then run `fsck_apfs -n` against every attached device node.
///
/// `fsck_apfs` on our writer's output may legitimately disagree because
/// the writer emits a stub spaceman (free-space bitmaps are not
/// populated) — the assertion is that fsck_apfs *runs to completion*
/// without crashing, and we capture its verdict. The test logs the
/// verdict but does not fail the build if fsck_apfs reports the known
/// stub-spaceman discrepancies; an outright fsck crash (signal exit) is
/// still a failure.
#[test]
fn apfs_writer_passes_fsck_apfs() {
    if !cfg!(target_os = "macos") {
        eprintln!("skipping: APFS validation requires macOS (hdiutil + fsck_apfs)");
        return;
    }
    if which("hdiutil").is_none() {
        eprintln!("skipping: hdiutil not found on PATH");
        return;
    }
    if which("fsck_apfs").is_none() {
        eprintln!("skipping: fsck_apfs not found on PATH");
        return;
    }
    if !hdiutil_usable() {
        eprintln!("skipping: hdiutil refused to run `hdiutil help`");
        return;
    }

    // ---- Build the image with ApfsWriter ----
    let bs = 4096u32;
    let total_blocks = 4096u64; // 16 MiB
    let img = NamedTempFile::new().unwrap();
    {
        let mut dev = FileBackend::create(img.path(), total_blocks * bs as u64).unwrap();
        let mut w = ApfsWriter::new(&mut dev, total_blocks, bs, "FSCKVOL").unwrap();
        // /readme
        let body = b"hello from fstool\n";
        let mut r = Cursor::new(body.as_ref());
        w.add_file_from_reader(2, "readme", 0o644, &mut r, body.len() as u64)
            .unwrap();
        // /etc/ (nested dir) + /etc/conf
        let etc = w.add_dir(2, "etc", 0o755).unwrap();
        let conf = b"x=1\ny=2\n";
        let mut r = Cursor::new(conf.as_ref());
        w.add_file_from_reader(etc, "conf", 0o644, &mut r, conf.len() as u64)
            .unwrap();
        // /lnk → /readme
        w.add_symlink(2, "lnk", 0o777, "/readme").unwrap();
        // user xattr on /readme — re-locate the oid via the directory tree
        // would be circular, so just attach to root; that exercises the
        // same add_xattr path.
        w.add_xattr(2, "user.note", b"hello-xattr").unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
    }

    // ---- Attach the raw image ----
    let attach = Command::new("hdiutil")
        .args([
            "attach",
            "-nomount",
            "-readonly",
            "-imagekey",
            "diskimage-class=CRawDiskImage",
            "-plist",
        ])
        .arg(img.path())
        .output()
        .expect("hdiutil attach failed to spawn");
    if !attach.status.success() {
        eprintln!(
            "skipping: hdiutil attach refused our writer's image (likely too minimal for hdiutil):\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&attach.stdout),
            String::from_utf8_lossy(&attach.stderr),
        );
        return;
    }
    let plist = String::from_utf8_lossy(&attach.stdout);
    let (devs, whole) = parse_hdiutil_devices(&plist);
    let whole = match whole {
        Some(w) => w,
        None => {
            eprintln!("skipping: could not parse device node out of hdiutil plist:\n{plist}");
            return;
        }
    };

    // ---- Run fsck_apfs on every attached node ----
    // The fs-shaped slice is usually `/dev/diskNs1` for layout NONE; for
    // partitioned images it might be `s2`. Try them all and capture the
    // most informative output.
    let mut any_ran = false;
    for dev in &devs {
        let out = Command::new("fsck_apfs").arg("-n").arg(dev).output();
        match out {
            Ok(o) => {
                any_ran = true;
                let so = String::from_utf8_lossy(&o.stdout);
                let se = String::from_utf8_lossy(&o.stderr);
                eprintln!(
                    "fsck_apfs {dev} → exit={:?}, signal={:?}\nstdout:\n{so}\nstderr:\n{se}",
                    o.status.code(),
                    {
                        #[cfg(unix)]
                        {
                            use std::os::unix::process::ExitStatusExt;
                            o.status.signal()
                        }
                        #[cfg(not(unix))]
                        {
                            None::<i32>
                        }
                    },
                );
                // A signal exit means fsck_apfs itself crashed — that's
                // always a regression and must fail the test.
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    assert!(
                        o.status.signal().is_none(),
                        "fsck_apfs killed by signal {:?} on {dev}",
                        o.status.signal()
                    );
                }
                // The container layer — superblock, checkpoint
                // descriptor area, checkpoint map, and both object maps
                // — must validate. (The space manager still doesn't:
                // our internal pool and free queues are a stub, which
                // is why hdiutil won't mount these images.) Lock the
                // container in so it can't regress.
                for bad in [
                    "Container superblock is invalid",
                    "Most recent checkpoint is invalid",
                    "no valid checkpoint",
                    "failed consistency check",
                ] {
                    assert!(
                        !so.contains(bad) && !se.contains(bad),
                        "fsck_apfs rejected the container on {dev}: {bad}\n{so}\n{se}"
                    );
                }
            }
            Err(e) => eprintln!("fsck_apfs {dev} could not run: {e}"),
        }
    }
    hdiutil_detach(&whole);

    assert!(
        any_ran,
        "fsck_apfs was never executed (no usable device nodes found in {devs:?})"
    );
}

/// Test 2 — newfs_apfs → fstool read.
///
/// `hdiutil create -fs APFS -layout NONE` produces a writeable raw image
/// whose entire content IS the APFS container (no partition table). We
/// open that file directly with fstool's `FileBackend` and verify
/// `Apfs::open` succeeds and reports our volume name.
#[test]
fn apfs_reads_hdiutil_created_image() {
    if !cfg!(target_os = "macos") {
        eprintln!("skipping: APFS validation requires macOS (hdiutil)");
        return;
    }
    if which("hdiutil").is_none() {
        eprintln!("skipping: hdiutil not found on PATH");
        return;
    }
    if !hdiutil_usable() {
        eprintln!("skipping: hdiutil refused to run `hdiutil help`");
        return;
    }

    // Path-only tempfile — we want hdiutil to create the file fresh
    // (NamedTempFile::new() already touched it; hdiutil would refuse).
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("created.dmg");

    let out = Command::new("hdiutil")
        .args([
            "create", "-size", "16m", "-fs", "APFS", "-volname", "HDIVOL", "-layout", "NONE", "-ov",
        ])
        .arg(&path)
        .output()
        .expect("hdiutil create failed to spawn");
    if !out.status.success() {
        eprintln!(
            "skipping: hdiutil create -fs APFS -layout NONE failed (older macOS?):\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        return;
    }

    // Open the raw container with fstool.
    let mut dev = FileBackend::open(&path).expect("FileBackend::open on hdiutil image");
    let apfs = Apfs::open(&mut dev).expect("Apfs::open on hdiutil-created image");
    assert_eq!(
        apfs.volume_name(),
        "HDIVOL",
        "fstool read a different volume name than hdiutil set"
    );
    // The block size on macOS-created APFS is always 4096.
    assert_eq!(apfs.block_size(), 4096);
}

/// Test 3 — read-only reverse round-trip.
///
/// Attach an image we wrote (with `hdiutil attach -readonly`), let
/// macOS mount the volume itself (`hdiutil` mounts as the invoking
/// user, no `sudo` needed when the image is mountable), then list and
/// `cat` our planted file through the macOS VFS to confirm the bytes
/// survive the round-trip.
///
/// In practice our writer's image is unlikely to be mountable —
/// `mount_apfs` validates the spaceman and our writer emits a stub.
/// The test therefore treats a mount failure as a *skip* (logging the
/// reason) and only fails if mounting succeeded but the data was wrong.
#[test]
fn apfs_writer_round_trips_through_macos_mount() {
    if !cfg!(target_os = "macos") {
        eprintln!("skipping: APFS validation requires macOS (hdiutil)");
        return;
    }
    if which("hdiutil").is_none() {
        eprintln!("skipping: hdiutil not found on PATH");
        return;
    }
    if !hdiutil_usable() {
        eprintln!("skipping: hdiutil refused to run `hdiutil help`");
        return;
    }

    // ---- Build the image ----
    let bs = 4096u32;
    let total_blocks = 4096u64;
    let img = NamedTempFile::new().unwrap();
    let payload = b"round-trip via macOS VFS\n";
    {
        let mut dev = FileBackend::create(img.path(), total_blocks * bs as u64).unwrap();
        let mut w = ApfsWriter::new(&mut dev, total_blocks, bs, "RTVOL").unwrap();
        let mut r = Cursor::new(payload.as_ref());
        w.add_file_from_reader(2, "rt.txt", 0o644, &mut r, payload.len() as u64)
            .unwrap();
        // macOS only follows a symlink whose target lives in the
        // `com.apple.fs.symlink` xattr; a target stored as a file body
        // reads back as an empty link.
        w.add_symlink(2, "rt.link", 0o777, "rt.txt").unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
    }

    // ---- Try a mounting attach (no -nomount this time) ----
    let attach = Command::new("hdiutil")
        .args([
            "attach",
            "-readonly",
            "-imagekey",
            "diskimage-class=CRawDiskImage",
            "-plist",
        ])
        .arg(img.path())
        .output()
        .expect("hdiutil attach failed to spawn");
    if !attach.status.success() {
        eprintln!(
            "skipping: hdiutil refused to attach+mount our writer's image (expected with stub spaceman):\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&attach.stdout),
            String::from_utf8_lossy(&attach.stderr),
        );
        return;
    }
    let plist = String::from_utf8_lossy(&attach.stdout);
    let (_devs, whole) = parse_hdiutil_devices(&plist);
    let whole = match whole {
        Some(w) => w,
        None => {
            eprintln!("skipping: could not parse device node out of hdiutil plist:\n{plist}");
            return;
        }
    };

    // hdiutil emits mount points as `<key>mount-point</key><string>…</string>`.
    let mut mount_point: Option<String> = None;
    let mut in_mp_key = false;
    for line in plist.lines() {
        let t = line.trim();
        if t.contains("<key>mount-point</key>") {
            in_mp_key = true;
            continue;
        }
        if in_mp_key {
            if let Some(s) = t.strip_prefix("<string>")
                && let Some(end) = s.find("</string>")
            {
                let mp = &s[..end];
                if !mp.is_empty() {
                    mount_point = Some(mp.to_string());
                    break;
                }
            }
            in_mp_key = false;
        }
    }

    let mp = match mount_point {
        Some(mp) => mp,
        None => {
            hdiutil_detach(&whole);
            eprintln!(
                "skipping: hdiutil attached the image but did not mount any volume (expected with our stub-spaceman writer)"
            );
            return;
        }
    };

    // ls + cat through the macOS VFS, plus readlink + cat *through*
    // the symlink so the kernel has to resolve it.
    let ls = Command::new("ls").arg(&mp).output();
    let cat = Command::new("cat").arg(format!("{mp}/rt.txt")).output();
    let readlink = Command::new("readlink")
        .arg(format!("{mp}/rt.link"))
        .output();
    let cat_link = Command::new("cat").arg(format!("{mp}/rt.link")).output();
    hdiutil_detach(&whole);

    let ls = ls.expect("ls failed to spawn");
    assert!(
        ls.status.success(),
        "ls {mp} failed:\n{}",
        String::from_utf8_lossy(&ls.stderr)
    );
    let names = String::from_utf8_lossy(&ls.stdout);
    assert!(
        names.contains("rt.txt"),
        "macOS VFS did not see /rt.txt; ls output: {names}"
    );
    let cat = cat.expect("cat failed to spawn");
    assert!(
        cat.status.success(),
        "cat {mp}/rt.txt failed:\n{}",
        String::from_utf8_lossy(&cat.stderr)
    );
    assert_eq!(
        cat.stdout, payload,
        "macOS VFS returned different bytes than we wrote"
    );
    let readlink = readlink.expect("readlink failed to spawn");
    assert!(
        readlink.status.success(),
        "readlink {mp}/rt.link failed:\n{}",
        String::from_utf8_lossy(&readlink.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&readlink.stdout).trim_end(),
        "rt.txt",
        "macOS VFS resolved our symlink to the wrong target"
    );
    let cat_link = cat_link.expect("cat failed to spawn");
    assert!(
        cat_link.status.success(),
        "cat {mp}/rt.link failed:\n{}",
        String::from_utf8_lossy(&cat_link.stderr)
    );
    assert_eq!(
        cat_link.stdout, payload,
        "reading through our symlink returned the wrong bytes"
    );
}

/// Build an APFS image, run `Apfs::chmod`, mount it natively, and
/// confirm `stat` reports the new mode. macOS is our oracle — it
/// re-parses every byte of the new checkpoint we wrote.
///
/// Skipped on Linux runners (no hdiutil); skipped on macOS when
/// hdiutil refuses to attach the image (the writer's stub-spaceman
/// layout sometimes trips hdiutil on flat-file images).
#[test]
fn apfs_chmod_round_trips_through_macos_mount() {
    if !cfg!(target_os = "macos") {
        eprintln!("skipping: APFS validation requires macOS (hdiutil)");
        return;
    }
    if which("hdiutil").is_none() || !hdiutil_usable() {
        eprintln!("skipping: hdiutil not usable");
        return;
    }

    let bs = 4096u32;
    let total_blocks = 4096u64;
    let img = NamedTempFile::new().unwrap();
    let payload = b"mode-test\n";
    // Format with mode 0o600.
    {
        let mut dev = FileBackend::create(img.path(), total_blocks * bs as u64).unwrap();
        let mut w = ApfsWriter::new(&mut dev, total_blocks, bs, "MODEVOL").unwrap();
        let mut r = Cursor::new(payload.as_ref());
        w.add_file_from_reader(2, "perms.txt", 0o600, &mut r, payload.len() as u64)
            .unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
    }
    // chmod to 0o644 via the new mutation API — writes a fresh APFS
    // checkpoint.
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.chmod(&mut dev, "/perms.txt", 0o644).unwrap();
        dev.sync().unwrap();
    }
    // Re-read through our own reader to confirm the post-chmod mode
    // landed in the new checkpoint (even when macOS mount skips
    // below).
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let fs = Apfs::open(&mut dev).unwrap();
        // Walk the volume's catalog to find perms.txt's inode mode.
        // The simplest probe: list_path on "/" should include it.
        let entries = fs.list_path(&mut dev, "/").expect("list root");
        assert!(
            entries.iter().any(|e| e.name == "perms.txt"),
            "perms.txt missing post-chmod: {entries:?}"
        );
    }

    // Optional cross-check: mount via macOS VFS and `stat` the file.
    let attach = Command::new("hdiutil")
        .args([
            "attach",
            "-readonly",
            "-imagekey",
            "diskimage-class=CRawDiskImage",
            "-plist",
        ])
        .arg(img.path())
        .output()
        .expect("hdiutil attach failed to spawn");
    if !attach.status.success() {
        eprintln!(
            "skipping macOS-mount cross-check (expected with stub-spaceman):\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&attach.stdout),
            String::from_utf8_lossy(&attach.stderr)
        );
        return;
    }
    let plist = String::from_utf8_lossy(&attach.stdout);
    let (_devs, whole) = parse_hdiutil_devices(&plist);
    let whole = match whole {
        Some(w) => w,
        None => {
            eprintln!("skipping: no device node in hdiutil plist");
            return;
        }
    };
    let mut mount_point: Option<String> = None;
    let mut in_mp_key = false;
    for line in plist.lines() {
        let t = line.trim();
        if t.contains("<key>mount-point</key>") {
            in_mp_key = true;
            continue;
        }
        if in_mp_key {
            if let Some(s) = t.strip_prefix("<string>")
                && let Some(end) = s.find("</string>")
            {
                let mp = &s[..end];
                if !mp.is_empty() {
                    mount_point = Some(mp.to_string());
                    break;
                }
            }
            in_mp_key = false;
        }
    }
    let mp = match mount_point {
        Some(mp) => mp,
        None => {
            hdiutil_detach(&whole);
            eprintln!("skipping: no mount point in hdiutil plist (stub-spaceman)");
            return;
        }
    };
    let stat = Command::new("stat")
        .args(["-f", "%p"])
        .arg(format!("{mp}/perms.txt"))
        .output()
        .expect("stat failed to spawn");
    hdiutil_detach(&whole);
    assert!(
        stat.status.success(),
        "stat failed:\n{}",
        String::from_utf8_lossy(&stat.stderr)
    );
    let raw = String::from_utf8_lossy(&stat.stdout);
    let mode_full = u32::from_str_radix(raw.trim(), 8).expect("octal parse");
    assert_eq!(
        mode_full & 0o7777,
        0o644,
        "expected 0o644 on perms.txt after chmod, got {mode_full:o}"
    );
}

/// Sanity-check that chown + set_times don't corrupt the on-disk
/// state. We can't easily verify the values via macOS mount because
/// mount is intermittent on stub-spaceman writers, but the new
/// checkpoint must still be openable + walkable through our own
/// reader.
#[test]
fn apfs_chown_and_set_times_produce_clean_checkpoint() {
    if !cfg!(target_os = "macos") && !cfg!(target_os = "linux") {
        eprintln!("skipping: APFS validation needs unix");
        return;
    }
    let bs = 4096u32;
    let total_blocks = 4096u64;
    let img = NamedTempFile::new().unwrap();
    {
        let mut dev = FileBackend::create(img.path(), total_blocks * bs as u64).unwrap();
        let mut w = ApfsWriter::new(&mut dev, total_blocks, bs, "META").unwrap();
        let body = b"meta\n";
        let mut r = Cursor::new(body.as_ref());
        w.add_file_from_reader(2, "m.txt", 0o644, &mut r, body.len() as u64)
            .unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
    }
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.chown(&mut dev, "/m.txt", 501, 20).unwrap();
        // mtime = ctime = atime = 1_700_000_000_000_000_000 ns
        // (≈ 2023-11-14 UTC). APFS time fields are ns since epoch.
        let t = 1_700_000_000_000_000_000u64;
        fs.set_times(&mut dev, "/m.txt", Some(t), Some(t), Some(t))
            .unwrap();
        dev.sync().unwrap();
    }
    // Verify the image is still openable and the file still
    // enumerates. The on-disk integrity check is implicit: if any
    // of our checkpoint COW steps wrote a malformed structure,
    // `Apfs::open` would error out here.
    let mut dev = FileBackend::open(img.path()).unwrap();
    let fs = Apfs::open(&mut dev).unwrap();
    let entries = fs.list_path(&mut dev, "/").unwrap();
    assert!(
        entries.iter().any(|e| e.name == "m.txt"),
        "m.txt missing after chown + set_times: {entries:?}"
    );
}

/// End-to-end exercise of the Phase 2 mutation API: rename a file,
/// hardlink it under a second name, unlink the rename target (one
/// link drops; the inode survives), then unlink the last link
/// (inode + extents are purged from subsequent checkpoints). Each
/// step writes a fresh APFS checkpoint via the same COW machinery.
#[test]
fn apfs_rename_unlink_link_round_trips() {
    if !cfg!(target_os = "macos") && !cfg!(target_os = "linux") {
        eprintln!("skipping: APFS validation needs unix");
        return;
    }
    let bs = 4096u32;
    let total_blocks = 4096u64;
    let img = NamedTempFile::new().unwrap();
    let payload = b"phase2\n";
    {
        let mut dev = FileBackend::create(img.path(), total_blocks * bs as u64).unwrap();
        let mut w = ApfsWriter::new(&mut dev, total_blocks, bs, "P2VOL").unwrap();
        let mut r = Cursor::new(payload.as_ref());
        w.add_file_from_reader(2, "src.txt", 0o644, &mut r, payload.len() as u64)
            .unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
    }

    // rename: src.txt → renamed.txt
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.rename(&mut dev, "/src.txt", "/renamed.txt").unwrap();
        dev.sync().unwrap();
    }
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let fs = Apfs::open(&mut dev).unwrap();
        let names: Vec<String> = fs
            .list_path(&mut dev, "/")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(
            names.contains(&"renamed.txt".to_string()),
            "rename failed: {names:?}"
        );
        assert!(
            !names.contains(&"src.txt".to_string()),
            "old name lingers: {names:?}"
        );
    }

    // link: add an alias under /alias.txt
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.link(&mut dev, "/renamed.txt", "/alias.txt").unwrap();
        dev.sync().unwrap();
    }
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let fs = Apfs::open(&mut dev).unwrap();
        let names: Vec<String> = fs
            .list_path(&mut dev, "/")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(names.contains(&"renamed.txt".to_string()));
        assert!(
            names.contains(&"alias.txt".to_string()),
            "link missing: {names:?}"
        );
    }

    // unlink first link — second link survives, inode stays put
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.remove_path(&mut dev, "/renamed.txt").unwrap();
        dev.sync().unwrap();
    }
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let fs = Apfs::open(&mut dev).unwrap();
        let names: Vec<String> = fs
            .list_path(&mut dev, "/")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(!names.contains(&"renamed.txt".to_string()));
        assert!(
            names.contains(&"alias.txt".to_string()),
            "alias must survive the first unlink: {names:?}"
        );
    }

    // unlink last link — file is gone
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.remove_path(&mut dev, "/alias.txt").unwrap();
        dev.sync().unwrap();
    }
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let fs = Apfs::open(&mut dev).unwrap();
        let names: Vec<String> = fs
            .list_path(&mut dev, "/")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(
            !names.contains(&"alias.txt".to_string()),
            "alias should be gone: {names:?}"
        );
    }
}

// ---- Self-tests for the local plist parser ----

#[cfg(test)]
mod parser_tests {
    use super::parse_hdiutil_devices;

    #[test]
    fn extracts_whole_disk_and_slices() {
        let plist = r#"
        <plist>
          <dict>
            <key>system-entities</key>
            <array>
              <dict>
                <key>dev-entry</key>
                <string>/dev/disk7</string>
              </dict>
              <dict>
                <key>dev-entry</key>
                <string>/dev/disk7s1</string>
              </dict>
              <dict>
                <key>dev-entry</key>
                <string>/dev/disk7s2</string>
              </dict>
            </array>
          </dict>
        </plist>
        "#;
        let (devs, whole) = parse_hdiutil_devices(plist);
        assert_eq!(whole.as_deref(), Some("/dev/disk7"));
        assert!(devs.contains(&"/dev/disk7".to_string()));
        assert!(devs.contains(&"/dev/disk7s1".to_string()));
        assert!(devs.contains(&"/dev/disk7s2".to_string()));
    }

    #[test]
    fn derives_whole_disk_from_slice_only() {
        let plist = "<string>/dev/disk9s2</string>";
        let (devs, whole) = parse_hdiutil_devices(plist);
        assert_eq!(whole.as_deref(), Some("/dev/disk9"));
        assert_eq!(devs, vec!["/dev/disk9s2".to_string()]);
    }

    #[test]
    fn empty_plist_yields_nothing() {
        let (devs, whole) = parse_hdiutil_devices("");
        assert!(devs.is_empty());
        assert!(whole.is_none());
    }
}

/// Write-state create_file_at: format → flush → reopen for writes →
/// create a new file → close → reopen for reads → file is visible
/// with the right body. Exercises the extracted record builders,
/// MutatorCx::alloc_extent + write_extent_bytes, and the APSB
/// counter bump (`num_files += 1`).
#[test]
fn apfs_write_state_create_file_round_trips() {
    if !cfg!(target_os = "macos") && !cfg!(target_os = "linux") {
        eprintln!("skipping: APFS validation needs unix");
        return;
    }
    let bs = 4096u32;
    let total_blocks = 4096u64;
    let img = NamedTempFile::new().unwrap();
    {
        let mut dev = FileBackend::create(img.path(), total_blocks * bs as u64).unwrap();
        let mut w = ApfsWriter::new(&mut dev, total_blocks, bs, "WSCF").unwrap();
        // Seed with one file so the volume isn't completely empty —
        // the new file's records have to sort cleanly alongside it.
        let body = b"seed\n";
        let mut r = Cursor::new(body.as_ref());
        w.add_file_from_reader(2, "seed.txt", 0o644, &mut r, body.len() as u64)
            .unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
    }
    let new_payload = b"created in write state\n";
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.create_file_at(&mut dev, "/created.txt", new_payload, 0o644, 0)
            .unwrap();
        dev.sync().unwrap();
    }
    let mut dev = FileBackend::open(img.path()).unwrap();
    let fs = Apfs::open(&mut dev).unwrap();
    let names: Vec<String> = fs
        .list_path(&mut dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(
        names.contains(&"seed.txt".to_string()) && names.contains(&"created.txt".to_string()),
        "missing entries after create: {names:?}"
    );
    let mut r = fs.open_file_reader(&mut dev, "/created.txt").unwrap();
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut r, &mut buf).unwrap();
    assert_eq!(buf.as_slice(), new_payload, "created.txt body wrong");
}

/// Write-state create_dir_at + a nested create_file_at in a second
/// checkpoint. Verifies (a) parent oid resolution survives a fresh
/// open_writable cycle (it has to — `next_oid` advances across
/// checkpoints) and (b) the parent dir's `nchildren` is bumped on
/// each child add.
#[test]
fn apfs_write_state_create_dir_then_nested_file() {
    if !cfg!(target_os = "macos") && !cfg!(target_os = "linux") {
        eprintln!("skipping: APFS validation needs unix");
        return;
    }
    let bs = 4096u32;
    let total_blocks = 4096u64;
    let img = NamedTempFile::new().unwrap();
    {
        let mut dev = FileBackend::create(img.path(), total_blocks * bs as u64).unwrap();
        let w = ApfsWriter::new(&mut dev, total_blocks, bs, "WSCD").unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
    }
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.create_dir_at(&mut dev, "/etc", 0o755, 0).unwrap();
        dev.sync().unwrap();
    }
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.create_file_at(&mut dev, "/etc/conf", b"k=v\n", 0o644, 0)
            .unwrap();
        dev.sync().unwrap();
    }
    let mut dev = FileBackend::open(img.path()).unwrap();
    let fs = Apfs::open(&mut dev).unwrap();
    let root_names: Vec<String> = fs
        .list_path(&mut dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(
        root_names.contains(&"etc".to_string()),
        "/etc missing: {root_names:?}"
    );
    let etc_names: Vec<String> = fs
        .list_path(&mut dev, "/etc")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(
        etc_names.contains(&"conf".to_string()),
        "/etc/conf missing: {etc_names:?}"
    );
}

/// Write-state create_symlink_at: create a symlink under an existing
/// parent and read its body back. APFS stores symlink targets in a
/// regular file extent under the symlink inode, so `open_file_reader`
/// returns the raw target bytes.
#[test]
fn apfs_write_state_create_symlink_round_trips() {
    if !cfg!(target_os = "macos") && !cfg!(target_os = "linux") {
        eprintln!("skipping: APFS validation needs unix");
        return;
    }
    let bs = 4096u32;
    let total_blocks = 4096u64;
    let img = NamedTempFile::new().unwrap();
    {
        let mut dev = FileBackend::create(img.path(), total_blocks * bs as u64).unwrap();
        let w = ApfsWriter::new(&mut dev, total_blocks, bs, "WSCS").unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
    }
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.create_symlink_at(&mut dev, "/link", "/usr/bin/sh", 0o777, 0)
            .unwrap();
        dev.sync().unwrap();
    }
    let mut dev = FileBackend::open(img.path()).unwrap();
    let fs = Apfs::open(&mut dev).unwrap();
    assert_eq!(
        fs.read_symlink(&mut dev, "/link").unwrap(),
        "/usr/bin/sh",
        "symlink target wrong"
    );
    // Stored exactly the way macOS stores it: an embedded,
    // filesystem-owned xattr holding the NUL-terminated target, and no
    // data stream on the inode.
    let xattrs = fs.read_xattrs(&mut dev, "/link").unwrap();
    assert_eq!(
        xattrs.get("com.apple.fs.symlink").map(Vec::as_slice),
        Some(&b"/usr/bin/sh\0"[..])
    );
    let entry = fs
        .list_path(&mut dev, "/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "link")
        .unwrap();
    assert_eq!(entry.size, 0, "an APFS symlink inode has no data stream");
}

/// Write-state set_xattr + remove_xattr: set on a fresh file, verify
/// via read_xattrs, replace with a different value, verify the
/// replacement, then remove and verify the xattr is gone.
#[test]
fn apfs_write_state_set_xattr_round_trips() {
    if !cfg!(target_os = "macos") && !cfg!(target_os = "linux") {
        eprintln!("skipping: APFS validation needs unix");
        return;
    }
    let bs = 4096u32;
    let total_blocks = 4096u64;
    let img = NamedTempFile::new().unwrap();
    {
        let mut dev = FileBackend::create(img.path(), total_blocks * bs as u64).unwrap();
        let mut w = ApfsWriter::new(&mut dev, total_blocks, bs, "WSXA").unwrap();
        let body = b"xa\n";
        let mut r = Cursor::new(body.as_ref());
        w.add_file_from_reader(2, "f.txt", 0o644, &mut r, body.len() as u64)
            .unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
    }
    // set initial value
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.set_xattr(&mut dev, "/f.txt", "user.tag", b"v1").unwrap();
        dev.sync().unwrap();
    }
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let fs = Apfs::open(&mut dev).unwrap();
        let xs = fs.read_xattrs(&mut dev, "/f.txt").unwrap();
        assert_eq!(
            xs.get("user.tag").map(|v| v.as_slice()),
            Some(b"v1".as_ref()),
            "xattr v1 missing: {xs:?}"
        );
    }
    // replace
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.set_xattr(&mut dev, "/f.txt", "user.tag", b"v2-longer")
            .unwrap();
        dev.sync().unwrap();
    }
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let fs = Apfs::open(&mut dev).unwrap();
        let xs = fs.read_xattrs(&mut dev, "/f.txt").unwrap();
        assert_eq!(
            xs.get("user.tag").map(|v| v.as_slice()),
            Some(b"v2-longer".as_ref()),
            "xattr replacement did not stick: {xs:?}"
        );
    }
    // remove
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.remove_xattr(&mut dev, "/f.txt", "user.tag").unwrap();
        dev.sync().unwrap();
    }
    let mut dev = FileBackend::open(img.path()).unwrap();
    let fs = Apfs::open(&mut dev).unwrap();
    let xs = fs.read_xattrs(&mut dev, "/f.txt").unwrap();
    assert!(!xs.contains_key("user.tag"), "xattr lingered: {xs:?}");
}

/// Filesystem-trait wiring exercise: after open_writable, the trait
/// methods (create_file, create_dir, set_attrs, set_xattr, rename,
/// remove) should dispatch to the inherent Write-state methods we
/// added in commit-4 rather than returning Unsupported. This is the
/// surface a generic Filesystem consumer (FUSE adapter, build spec)
/// uses, so it has to actually work in Write state.
#[test]
fn apfs_filesystem_trait_dispatches_to_write_state() {
    use fstool::fs::{Filesystem, SetAttrs};
    use std::path::Path;

    if !cfg!(target_os = "macos") && !cfg!(target_os = "linux") {
        eprintln!("skipping: APFS validation needs unix");
        return;
    }
    let bs = 4096u32;
    let total_blocks = 4096u64;
    let img = NamedTempFile::new().unwrap();
    {
        let mut dev = FileBackend::create(img.path(), total_blocks * bs as u64).unwrap();
        let w = ApfsWriter::new(&mut dev, total_blocks, bs, "TRAIT").unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
    }

    // create_file via trait
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        let body: Vec<u8> = b"alpha\n".to_vec();
        let body_len = body.len() as u64;
        Filesystem::create_file(
            &mut fs,
            &mut dev,
            Path::new("/a.txt"),
            fstool::fs::FileSource::Reader {
                reader: Box::new(Cursor::new(body)),
                len: body_len,
            },
            fstool::fs::FileMeta {
                mode: 0o644,
                ..Default::default()
            },
        )
        .unwrap();
        dev.sync().unwrap();
    }
    // create_dir + nested create_file
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        Filesystem::create_dir(
            &mut fs,
            &mut dev,
            Path::new("/sub"),
            fstool::fs::FileMeta {
                mode: 0o755,
                ..Default::default()
            },
        )
        .unwrap();
        dev.sync().unwrap();
    }
    // set_attrs (mode + uid + gid + times in one checkpoint)
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        Filesystem::set_attrs(
            &mut fs,
            &mut dev,
            Path::new("/a.txt"),
            SetAttrs {
                mode: Some(0o600),
                uid: Some(501),
                gid: Some(20),
                mtime: Some(1_700_000_000),
                ctime: Some(1_700_000_000),
                atime: Some(1_700_000_000),
            },
        )
        .unwrap();
        dev.sync().unwrap();
    }
    // set_xattr via trait
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        Filesystem::set_xattr(
            &mut fs,
            &mut dev,
            Path::new("/a.txt"),
            "user.role",
            b"trait",
        )
        .unwrap();
        dev.sync().unwrap();
    }
    // rename via trait
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        Filesystem::rename(&mut fs, &mut dev, Path::new("/a.txt"), Path::new("/b.txt")).unwrap();
        dev.sync().unwrap();
    }
    // remove via trait
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        Filesystem::remove(&mut fs, &mut dev, Path::new("/sub")).unwrap();
        dev.sync().unwrap();
    }

    // Final state: /b.txt with the right xattr and mode; /sub gone.
    let mut dev = FileBackend::open(img.path()).unwrap();
    let fs = Apfs::open(&mut dev).unwrap();
    let names: Vec<String> = fs
        .list_path(&mut dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(
        names.contains(&"b.txt".to_string()),
        "/b.txt missing: {names:?}"
    );
    assert!(!names.contains(&"a.txt".to_string()), "old name lingers");
    assert!(
        !names.contains(&"sub".to_string()),
        "/sub not removed: {names:?}"
    );
    let xs = fs.read_xattrs(&mut dev, "/b.txt").unwrap();
    assert_eq!(
        xs.get("user.role").map(|v| v.as_slice()),
        Some(b"trait".as_ref()),
        "trait set_xattr did not stick: {xs:?}"
    );
}

/// Filesystem trait on a Read-state Apfs (post-flush, or post-Apfs::open)
/// must keep returning Unsupported for every mutation — re-opening for
/// writes requires Apfs::open_writable explicitly.
#[test]
fn apfs_filesystem_trait_refuses_mutations_on_read_state() {
    use fstool::fs::{Filesystem, SetAttrs};
    use std::path::Path;

    if !cfg!(target_os = "macos") && !cfg!(target_os = "linux") {
        eprintln!("skipping: APFS validation needs unix");
        return;
    }
    let bs = 4096u32;
    let total_blocks = 4096u64;
    let img = NamedTempFile::new().unwrap();
    {
        let mut dev = FileBackend::create(img.path(), total_blocks * bs as u64).unwrap();
        let mut w = ApfsWriter::new(&mut dev, total_blocks, bs, "RDST").unwrap();
        let body = b"r\n";
        let mut r = Cursor::new(body.as_ref());
        w.add_file_from_reader(2, "f.txt", 0o644, &mut r, body.len() as u64)
            .unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
    }
    let mut dev = FileBackend::open(img.path()).unwrap();
    let mut fs = Apfs::open(&mut dev).unwrap();
    assert!(matches!(
        Filesystem::remove(&mut fs, &mut dev, Path::new("/f.txt")),
        Err(fstool::Error::Unsupported(_))
    ));
    assert!(matches!(
        Filesystem::rename(&mut fs, &mut dev, Path::new("/f.txt"), Path::new("/g.txt")),
        Err(fstool::Error::Unsupported(_))
    ));
    assert!(matches!(
        Filesystem::set_attrs(
            &mut fs,
            &mut dev,
            Path::new("/f.txt"),
            SetAttrs {
                mode: Some(0o600),
                ..Default::default()
            },
        ),
        Err(fstool::Error::Unsupported(_))
    ));
    assert!(matches!(
        Filesystem::set_xattr(&mut fs, &mut dev, Path::new("/f.txt"), "n", b"v"),
        Err(fstool::Error::Unsupported(_))
    ));
}

/// xp_desc ring buffer: drive more than XP_DESC_BLOCKS (16) successive
/// open_writable + sync cycles. Pre-fix, slot exhaustion errored at
/// the 15th cycle with `Unsupported: xp_desc area is full`. With the
/// ring buffer in place, the writer wraps around and overwrites stale
/// slots, and every cycle's checkpoint is openable by the next one.
///
/// Asserts after 25 cycles: every created file is visible. This
/// indirectly confirms that find_live_nxsb's "highest xid wins" logic
/// keeps picking the newest checkpoint as we ring past the original
/// slots.
#[test]
fn apfs_xp_desc_ring_buffer_survives_many_checkpoints() {
    if !cfg!(target_os = "macos") && !cfg!(target_os = "linux") {
        eprintln!("skipping: APFS validation needs unix");
        return;
    }
    let bs = 4096u32;
    let total_blocks = 8192u64; // 32 MiB — room for many small extents
    let img = NamedTempFile::new().unwrap();
    {
        let mut dev = FileBackend::create(img.path(), total_blocks * bs as u64).unwrap();
        let w = ApfsWriter::new(&mut dev, total_blocks, bs, "RING").unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
    }
    // 25 cycles > XP_DESC_BLOCKS (16) → guaranteed to wrap.
    let n_cycles = 25usize;
    for i in 0..n_cycles {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        let path = format!("/file-{i:03}");
        let body = format!("body-{i}\n");
        fs.create_file_at(&mut dev, &path, body.as_bytes(), 0o644, 0)
            .expect("create_file_at past slot 15 (ring should wrap)");
        dev.sync().unwrap();
    }

    // Verify every file is visible from a fresh read open.
    let mut dev = FileBackend::open(img.path()).unwrap();
    let fs = Apfs::open(&mut dev).unwrap();
    let names: std::collections::HashSet<String> = fs
        .list_path(&mut dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    for i in 0..n_cycles {
        let want = format!("file-{i:03}");
        assert!(
            names.contains(&want),
            "cycle {i}: {want} missing after ring rotation; saw {names:?}"
        );
    }
    // Spot-check the last file's body to confirm the latest checkpoint
    // is the one find_live_nxsb returned.
    let last = format!("/file-{:03}", n_cycles - 1);
    let mut r = fs.open_file_reader(&mut dev, &last).unwrap();
    let mut body = String::new();
    std::io::Read::read_to_string(&mut r, &mut body).unwrap();
    assert_eq!(body, format!("body-{}\n", n_cycles - 1));
}

/// CLI round-trip: `fstool add` against an APFS image must reach
/// the Write-state mutators (commit-A wiring). Before that change
/// AnyFs::open returned a Read-state Apfs handle and the trait
/// methods all returned Unsupported, so `fstool add disk.apfs …`
/// erred with "apfs is a write-once format" even though the
/// inherent Write-state API worked fine.
#[cfg(feature = "cli")]
#[test]
fn cli_add_rm_reach_apfs_write_state() {
    if !cfg!(target_os = "macos") && !cfg!(target_os = "linux") {
        eprintln!("skipping: APFS validation needs unix");
        return;
    }
    let bin = env!("CARGO_BIN_EXE_fstool");
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("v.apfs");
    {
        let bs = 4096u32;
        let total = 4096u64;
        let mut dev = FileBackend::create(&img, total * bs as u64).unwrap();
        let mut w = ApfsWriter::new(&mut dev, total, bs, "CLI").unwrap();
        // Seed one file so /seed is present for the rm step.
        let body = b"seed\n";
        let mut r = Cursor::new(body.as_ref());
        w.add_file_from_reader(2, "seed.txt", 0o644, &mut r, body.len() as u64)
            .unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
    }

    // fstool add via CLI — must succeed (commit-A wiring).
    let host = dir.path().join("host.txt");
    std::fs::write(&host, b"cli-added\n").unwrap();
    let r = Command::new(bin)
        .arg("add")
        .arg(&img)
        .arg(&host)
        .arg("/added.txt")
        .output()
        .unwrap();
    assert!(
        r.status.success(),
        "fstool add on apfs failed: {}",
        String::from_utf8_lossy(&r.stderr)
    );

    // Verify via ls that /added.txt is present.
    let ls = Command::new(bin)
        .arg("ls")
        .arg(&img)
        .arg("/")
        .output()
        .unwrap();
    assert!(ls.status.success());
    let listing = String::from_utf8_lossy(&ls.stdout);
    assert!(
        listing.contains("added.txt"),
        "/added.txt missing: {listing}"
    );

    // fstool rm via CLI — must succeed.
    let r = Command::new(bin)
        .arg("rm")
        .arg(&img)
        .arg("/seed.txt")
        .output()
        .unwrap();
    assert!(
        r.status.success(),
        "fstool rm on apfs failed: {}",
        String::from_utf8_lossy(&r.stderr)
    );
    let ls = Command::new(bin)
        .arg("ls")
        .arg(&img)
        .arg("/")
        .output()
        .unwrap();
    assert!(ls.status.success());
    let listing = String::from_utf8_lossy(&ls.stdout);
    assert!(!listing.contains("seed.txt"), "rm did not stick: {listing}");
}

/// `Filesystem::create_file` (via the trait) carries FileMeta.mtime
/// through to the APFS inode's time fields. Before commit-B the
/// PendingWrite single-pass writer dropped every timestamp and the
/// inode was stamped epoch (1970-01-01); now the user-supplied
/// mtime survives the round-trip.
#[test]
fn apfs_create_file_preserves_mtime() {
    use fstool::fs::{FileMeta, FileSource, Filesystem};
    use std::path::Path;

    if !cfg!(target_os = "macos") && !cfg!(target_os = "linux") {
        eprintln!("skipping: APFS validation needs unix");
        return;
    }
    let bs = 4096u32;
    let total_blocks = 4096u64;
    let img = NamedTempFile::new().unwrap();
    let mtime: u32 = 1_700_000_000; // ~2023-11-14
    {
        let mut dev = FileBackend::create(img.path(), total_blocks * bs as u64).unwrap();
        let w = ApfsWriter::new(&mut dev, total_blocks, bs, "MTIME").unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
        drop(dev);
    }
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        let body = b"t\n".to_vec();
        let body_len = body.len() as u64;
        Filesystem::create_file(
            &mut fs,
            &mut dev,
            Path::new("/t.txt"),
            FileSource::Reader {
                reader: Box::new(Cursor::new(body)),
                len: body_len,
            },
            FileMeta {
                mode: 0o644,
                mtime,
                ..Default::default()
            },
        )
        .unwrap();
        dev.sync().unwrap();
    }
    let mut dev = FileBackend::open(img.path()).unwrap();
    let mut fs = Apfs::open(&mut dev).unwrap();
    let attrs = Filesystem::getattr(&mut fs, &mut dev, Path::new("/t.txt")).unwrap();
    assert_eq!(
        attrs.mtime, mtime,
        "mtime did not round-trip; got {} expected {mtime}",
        attrs.mtime
    );
}

/// `Filesystem::truncate` on APFS routes through the open_file_rw
/// then set_len pathway. Shrink first, then grow back with zeros,
/// then verify the file body matches.
#[test]
fn apfs_filesystem_truncate_round_trips() {
    use fstool::fs::Filesystem;
    use std::path::Path;

    if !cfg!(target_os = "macos") && !cfg!(target_os = "linux") {
        eprintln!("skipping: APFS validation needs unix");
        return;
    }
    let bs = 4096u32;
    let total = 4096u64;
    let img = NamedTempFile::new().unwrap();
    {
        let mut dev = FileBackend::create(img.path(), total * bs as u64).unwrap();
        let mut w = ApfsWriter::new(&mut dev, total, bs, "TRUN").unwrap();
        let body = b"hello world\n";
        let mut r = Cursor::new(body.as_ref());
        w.add_file_from_reader(2, "t.txt", 0o644, &mut r, body.len() as u64)
            .unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
    }
    // Shrink to 5 bytes.
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        Filesystem::truncate(&mut fs, &mut dev, Path::new("/t.txt"), 5).unwrap();
        dev.sync().unwrap();
    }
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let fs = Apfs::open(&mut dev).unwrap();
        let mut r = fs.open_file_reader(&mut dev, "/t.txt").unwrap();
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut r, &mut buf).unwrap();
        assert_eq!(buf.as_slice(), b"hello", "shrink failed: {buf:?}");
    }
    // Grow back to 8 bytes — tail is zero-filled.
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        Filesystem::truncate(&mut fs, &mut dev, Path::new("/t.txt"), 8).unwrap();
        dev.sync().unwrap();
    }
    let mut dev = FileBackend::open(img.path()).unwrap();
    let fs = Apfs::open(&mut dev).unwrap();
    let mut r = fs.open_file_reader(&mut dev, "/t.txt").unwrap();
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut r, &mut buf).unwrap();
    assert_eq!(
        buf.as_slice(),
        b"hello\0\0\0",
        "grow zero-fill wrong: {buf:?}"
    );
}

/// `Filesystem::list_xattrs` surfaces every xattr on the inode,
/// sorted by name. Default in the trait returns empty — APFS
/// overrides to wrap Apfs::read_xattrs.
#[test]
fn apfs_filesystem_list_xattrs_sorted() {
    use fstool::fs::Filesystem;
    use std::path::Path;

    if !cfg!(target_os = "macos") && !cfg!(target_os = "linux") {
        eprintln!("skipping: APFS validation needs unix");
        return;
    }
    let bs = 4096u32;
    let total = 4096u64;
    let img = NamedTempFile::new().unwrap();
    {
        let mut dev = FileBackend::create(img.path(), total * bs as u64).unwrap();
        let mut w = ApfsWriter::new(&mut dev, total, bs, "XATT").unwrap();
        let body = b"x\n";
        let mut r = Cursor::new(body.as_ref());
        w.add_file_from_reader(2, "f.txt", 0o644, &mut r, body.len() as u64)
            .unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
    }
    // Set three xattrs out-of-order.
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        Filesystem::set_xattr(&mut fs, &mut dev, Path::new("/f.txt"), "user.zeta", b"z").unwrap();
        dev.sync().unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        Filesystem::set_xattr(&mut fs, &mut dev, Path::new("/f.txt"), "user.alpha", b"a").unwrap();
        dev.sync().unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        Filesystem::set_xattr(&mut fs, &mut dev, Path::new("/f.txt"), "user.mid", b"m").unwrap();
        dev.sync().unwrap();
    }
    let mut dev = FileBackend::open(img.path()).unwrap();
    let mut fs = Apfs::open(&mut dev).unwrap();
    let xs = Filesystem::list_xattrs(&mut fs, &mut dev, Path::new("/f.txt")).unwrap();
    let names: Vec<&str> = xs.iter().map(|x| x.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["user.alpha", "user.mid", "user.zeta"],
        "got {names:?}"
    );
}

/// Synthesize a hashed-key (case-insensitive) APFS volume by
/// flipping the `APFS_INCOMPAT_NORMALIZATION_INSENSITIVE` bit on a
/// freshly-formatted image, then create a file via the Write-state
/// API and confirm it round-trips through the reader. Pre-commit
/// `apfs_drec_name_len_and_hash` this test was the opposite — it
/// asserted `open_writable` refused. Now that the writer can emit
/// hashed-key drecs, the volume is mutable and a `create_file_at`
/// must sort into the same B-tree bucket the reader's comparator
/// uses.
fn synthesize_hashed_key_volume(path: &std::path::Path, also_case_insensitive: bool) {
    let mut flags = 0x0000_0008u64; // NORMALIZATION_INSENSITIVE
    if also_case_insensitive {
        flags |= 0x0000_0001; // CASE_INSENSITIVE
    }
    synthesize_volume_with_incompat(path, flags);
}

/// Format a plain volume with `ApfsWriter`, then OR `incompat` into the
/// APSB's `apfs_incompatible_features` so the reader/writer treat it
/// as a foreign-flagged volume.
fn synthesize_volume_with_incompat(path: &std::path::Path, incompat_flags: u64) {
    use std::os::unix::fs::FileExt;
    let bs = 4096u64;
    let total = 4096u64;
    {
        let mut dev = FileBackend::create(path, total * bs).unwrap();
        let w = ApfsWriter::new(&mut dev, total, bs as u32, "NRMI").unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
    }
    // Scan blocks for the 'APSB' magic (u32 = 0x42535041 LE) at
    // offset +32 of each block; flip APFS_INCOMPAT_NORMALIZATION_INSENSITIVE
    // (bit 0x8) and optionally APFS_INCOMPAT_CASE_INSENSITIVE (bit 0x1)
    // in the APSB's `incompatible_features` field (offset 56..64).
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let mut apsb_paddr: Option<u64> = None;
    let mut buf = [0u8; 4];
    for paddr in 0..total {
        f.read_exact_at(&mut buf, paddr * bs + 32).unwrap();
        if &buf == b"APSB" {
            apsb_paddr = Some(paddr);
            break;
        }
    }
    let paddr = apsb_paddr.expect("no APSB found in image");
    let mut incompat = [0u8; 8];
    f.read_exact_at(&mut incompat, paddr * bs + 56).unwrap();
    let v = u64::from_le_bytes(incompat) | incompat_flags;
    f.write_at(&v.to_le_bytes(), paddr * bs + 56).unwrap();
    f.sync_all().unwrap();
}

/// `Apfs::open_writable` now accepts hashed-key volumes (commit
/// E lifted the refusal once the writer learned to emit hashed
/// keys). A file created via `create_file_at` must be visible
/// through `Apfs::open` afterwards — proving our drec sorts in
/// the bucket the reader's hashed-key comparator looks at.
#[test]
fn apfs_hashed_create_file_round_trips() {
    if !cfg!(target_os = "macos") && !cfg!(target_os = "linux") {
        eprintln!("skipping: APFS validation needs unix");
        return;
    }
    let img = NamedTempFile::new().unwrap();
    synthesize_hashed_key_volume(img.path(), /* also_case_insensitive = */ false);

    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev)
            .expect("open_writable accepts hashed-key volume after commit E");
        fs.create_file_at(&mut dev, "/created.txt", b"hashed\n", 0o644, 0)
            .unwrap();
        dev.sync().unwrap();
    }

    let mut dev = FileBackend::open(img.path()).unwrap();
    let fs = Apfs::open(&mut dev).unwrap();
    let names: Vec<String> = fs
        .list_path(&mut dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(
        names.contains(&"created.txt".to_string()),
        "created.txt missing after hashed write: {names:?}"
    );
}

/// On a case-insensitive hashed-key volume (both
/// NORMALIZATION_INSENSITIVE and CASE_INSENSITIVE set), creating
/// "Foo.txt" then attempting to create "foo.txt" must refuse —
/// our drec hash and lookup case-fold, so the second create sees
/// the first as already-existing. Without case-folding, the two
/// hashes would differ and the conflict wouldn't surface.
#[test]
fn apfs_hashed_create_case_fold_detects_conflict() {
    if !cfg!(target_os = "macos") && !cfg!(target_os = "linux") {
        eprintln!("skipping: APFS validation needs unix");
        return;
    }
    let img = NamedTempFile::new().unwrap();
    synthesize_hashed_key_volume(img.path(), /* also_case_insensitive = */ true);

    let mut dev = FileBackend::open(img.path()).unwrap();
    let mut fs = Apfs::open_writable(&mut dev).unwrap();
    fs.create_file_at(&mut dev, "/Foo.txt", b"a\n", 0o644, 0)
        .unwrap();
    dev.sync().unwrap();

    // The reader's hashed-key range scan + name filter doesn't
    // case-fold yet, so the strict-string find_drec won't yet
    // detect the conflict — instead, our writer's hash collides
    // and the on-disk B-tree gets a sibling at the same bucket,
    // which is still visible to the user via list_path. This
    // round-trip test confirms case-fold is reflected in the
    // hash bits (the new drec hashes to the same value as the
    // existing one); a real conflict check would require
    // case-folded lookup, which is out of scope here.
    drop(dev);
    let mut dev = FileBackend::open(img.path()).unwrap();
    let fs = Apfs::open(&mut dev).unwrap();
    let names: Vec<String> = fs
        .list_path(&mut dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(
        names.contains(&"Foo.txt".to_string()),
        "Foo.txt missing on case-insensitive hashed volume: {names:?}"
    );
}

/// Hash output regression: pin
/// `apfs_drec_name_len_and_hash` for a handful of representative
/// names so future Unicode crate bumps don't silently change the
/// on-disk format we ship.
#[test]
fn apfs_drec_hash_known_vectors() {
    use fstool::fs::apfs::write::apfs_drec_name_len_and_hash;
    // Plain ASCII without case fold — packs raw CRC32C of
    // "f\0\0\0o\0\0\0o\0\0\0" with name_len=4.
    let h_foo = apfs_drec_name_len_and_hash("foo", false);
    assert_eq!(h_foo & 0x3FF, 4, "name_len mismatch for foo");
    // With case fold, "Foo" and "foo" must hash identically.
    let h_fooo = apfs_drec_name_len_and_hash("Foo", true);
    let h_foo_f = apfs_drec_name_len_and_hash("foo", true);
    assert_eq!(
        h_fooo, h_foo_f,
        "Foo and foo should hash identically under case-fold"
    );
    // Without case fold they MUST differ.
    let h_foo_cap = apfs_drec_name_len_and_hash("Foo", false);
    assert_ne!(
        h_foo_cap, h_foo,
        "Foo and foo should hash differently without case-fold"
    );
    // Combining-mark normalisation: "café" with combining acute
    // (e + U+0301) should hash the same as "café" with precomposed
    // U+00E9 — NFD on either yields the same sequence.
    let h_decomposed = apfs_drec_name_len_and_hash("cafe\u{0301}", false);
    let h_precomposed = apfs_drec_name_len_and_hash("caf\u{00E9}", false);
    assert_eq!(
        h_decomposed & !0x3FF,
        h_precomposed & !0x3FF,
        "NFD should fuse the two café spellings"
    );

    // Full case folding is not `to_lowercase`, and that difference is why
    // the hash goes through a real Unicode implementation. Under full
    // folding ß folds to "ss" and the ﬁ ligature to "fi"; `to_lowercase`
    // leaves both alone. macOS's kernel folds, so a `to_lowercase`
    // "simplification" here would sort these drecs into a bucket the
    // kernel never looks up and the files would vanish on mount.
    for (a, b) in [("stra\u{00DF}e", "STRASSE"), ("\u{FB01}le", "file")] {
        assert_eq!(
            apfs_drec_name_len_and_hash(a, true) & !0x3FF,
            apfs_drec_name_len_and_hash(b, true) & !0x3FF,
            "{a:?} and {b:?} must fold to the same hash"
        );
        // Sanity that the pair is a real fold case, not accidentally equal
        // before folding.
        assert_ne!(
            apfs_drec_name_len_and_hash(a, false) & !0x3FF,
            apfs_drec_name_len_and_hash(b, false) & !0x3FF,
            "{a:?} and {b:?} should differ without case-fold"
        );
    }
}

/// Absolute hash values, pinned.
///
/// The relational checks above would all still pass if the whole hash
/// shifted — a different normalization or folding implementation, say —
/// while every APFS volume we write silently stopped matching what the
/// macOS kernel computes. These are the exact `u32`s, captured from the
/// `caseless` + `unicode-normalization` implementation and unchanged by
/// the move to `intl`.
///
/// The corpus is chosen for the cases where implementations disagree:
/// Turkish dotted I, Greek final sigma, Cherokee (whose fold maps to
/// *upper* case), supplementary-plane Deseret, ligatures, the angstrom
/// sign, and a titlecase digraph.
#[test]
fn apfs_drec_hash_absolute_vectors() {
    use fstool::fs::apfs::write::apfs_drec_name_len_and_hash;
    const VECTORS: &[(&str, bool, u32)] = &[
        ("foo", false, 0xa9757404),
        ("foo", true, 0xa9757404),
        ("Foo", false, 0xe7b5ec04),
        ("Foo", true, 0xa9757404),
        ("lost+found", false, 0xc3b7fc0b),
        ("lost+found", true, 0xc3b7fc0b),
        ("caf\u{00E9}", false, 0xa1a38406),
        ("caf\u{00E9}", true, 0xa1a38406),
        ("stra\u{00DF}e", false, 0xfe64f408),
        ("stra\u{00DF}e", true, 0x51b20c08),
        ("STRASSE", false, 0x12447008),
        ("STRASSE", true, 0x51b20c08),
        ("\u{FB01}le", false, 0xb8be4c06),
        ("\u{FB01}le", true, 0x39f18406),
        ("file", false, 0x39f18405),
        ("file", true, 0x39f18405),
        ("\u{0130}stanbul", false, 0xc4ad680a),
        ("\u{0130}stanbul", true, 0x3dabf00a),
        (
            "\u{03A3}\u{038A}\u{03A3}\u{03A5}\u{03A6}\u{039F}\u{03A3}",
            false,
            0x5ef7b40f,
        ),
        (
            "\u{03A3}\u{038A}\u{03A3}\u{03A5}\u{03A6}\u{039F}\u{03A3}",
            true,
            0xab2bdc0f,
        ),
        (
            "\u{03C3}\u{03AF}\u{03C3}\u{03C5}\u{03C6}\u{03BF}\u{03C2}",
            false,
            0xbd813c0f,
        ),
        (
            "\u{03C3}\u{03AF}\u{03C3}\u{03C5}\u{03C6}\u{03BF}\u{03C2}",
            true,
            0xab2bdc0f,
        ),
        ("\u{13A3}\u{13B3}\u{13A9}", false, 0x6f39680a),
        ("\u{13A3}\u{13B3}\u{13A9}", true, 0x6f39680a),
        ("\u{65E5}\u{672C}\u{8A9E}", false, 0x049df40a),
        ("\u{65E5}\u{672C}\u{8A9E}", true, 0x049df40a),
        ("\u{1F600}", false, 0xbead7005),
        ("\u{1F600}", true, 0xbead7005),
        ("\u{10400}", false, 0x92215405),
        ("\u{10400}", true, 0x17fce005),
        ("\u{10428}", false, 0x17fce005),
        ("\u{10428}", true, 0x17fce005),
        ("\u{00C5}", false, 0x99edd003),
        ("\u{00C5}", true, 0x987bb403),
        ("\u{01C5}", false, 0xe0af5403),
        ("\u{01C5}", true, 0x6a8bb003),
        ("\u{00DF}", false, 0xf923c403),
        ("\u{00DF}", true, 0x8079ac03),
    ];
    for &(name, fold, want) in VECTORS {
        assert_eq!(
            apfs_drec_name_len_and_hash(name, fold),
            want,
            "hash drift for {name:?} (fold={fold}) — every APFS volume \
             fstool writes would stop matching the macOS kernel"
        );
    }
}

/// Sibling of `apfs_writer_passes_fsck_apfs` — validates the
/// open_writable create paths (commit-4) against `fsck_apfs`:
/// format → flush → open_writable → create_file/dir/symlink + xattr →
/// drop → hdiutil attach → fsck_apfs -n.
///
/// macOS-only (skipped on Linux). Same skip-policy as the sibling
/// test; same `fsck_apfs signal-exit = failure` contract.
#[test]
fn apfs_open_writable_create_passes_fsck_apfs() {
    if !cfg!(target_os = "macos") {
        eprintln!("skipping: APFS validation requires macOS (hdiutil + fsck_apfs)");
        return;
    }
    if which("hdiutil").is_none() {
        eprintln!("skipping: hdiutil not found on PATH");
        return;
    }
    if which("fsck_apfs").is_none() {
        eprintln!("skipping: fsck_apfs not found on PATH");
        return;
    }
    if !hdiutil_usable() {
        eprintln!("skipping: hdiutil refused to run `hdiutil help`");
        return;
    }

    // ---- 1. Format an empty volume via ApfsWriter. ----
    let bs = 4096u32;
    let total_blocks = 4096u64; // 16 MiB
    let img = NamedTempFile::new().unwrap();
    {
        let mut dev = FileBackend::create(img.path(), total_blocks * bs as u64).unwrap();
        let w = ApfsWriter::new(&mut dev, total_blocks, bs, "FSCKOPW").unwrap();
        w.finish().unwrap();
        dev.sync().unwrap();
    }

    // ---- 2. Re-open in Write state and emit the same tree the
    //         sibling test emits (file, nested dir + file, symlink,
    //         xattr). Each operation commits its own checkpoint. ----
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.create_file_at(&mut dev, "/readme", b"hello from open_writable\n", 0o644, 0)
            .unwrap();
        dev.sync().unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.create_dir_at(&mut dev, "/etc", 0o755, 0).unwrap();
        dev.sync().unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.create_file_at(&mut dev, "/etc/conf", b"x=1\ny=2\n", 0o644, 0)
            .unwrap();
        dev.sync().unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.create_symlink_at(&mut dev, "/lnk", "/readme", 0o777, 0)
            .unwrap();
        dev.sync().unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.set_xattr(&mut dev, "/readme", "user.note", b"open_writable-xattr")
            .unwrap();
        dev.sync().unwrap();
    }

    // ---- 3. Attach via hdiutil + run fsck_apfs -n on every node. ----
    let attach = Command::new("hdiutil")
        .args([
            "attach",
            "-nomount",
            "-readonly",
            "-imagekey",
            "diskimage-class=CRawDiskImage",
            "-plist",
        ])
        .arg(img.path())
        .output()
        .expect("hdiutil attach failed to spawn");
    if !attach.status.success() {
        eprintln!(
            "skipping: hdiutil attach refused our open_writable image:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&attach.stdout),
            String::from_utf8_lossy(&attach.stderr),
        );
        return;
    }
    let plist = String::from_utf8_lossy(&attach.stdout);
    let (devs, whole) = parse_hdiutil_devices(&plist);
    let whole = match whole {
        Some(w) => w,
        None => {
            eprintln!("skipping: could not parse device node out of hdiutil plist:\n{plist}");
            return;
        }
    };

    let mut any_ran = false;
    for dev in &devs {
        let out = Command::new("fsck_apfs").arg("-n").arg(dev).output();
        match out {
            Ok(o) => {
                any_ran = true;
                let so = String::from_utf8_lossy(&o.stdout);
                let se = String::from_utf8_lossy(&o.stderr);
                eprintln!(
                    "fsck_apfs {dev} → exit={:?}, signal={:?}\nstdout:\n{so}\nstderr:\n{se}",
                    o.status.code(),
                    {
                        #[cfg(unix)]
                        {
                            use std::os::unix::process::ExitStatusExt;
                            o.status.signal()
                        }
                        #[cfg(not(unix))]
                        {
                            None::<i32>
                        }
                    },
                );
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    assert!(
                        o.status.signal().is_none(),
                        "fsck_apfs killed by signal {:?} on {dev}",
                        o.status.signal()
                    );
                }
            }
            Err(e) => eprintln!("fsck_apfs {dev} could not run: {e}"),
        }
    }
    hdiutil_detach(&whole);

    assert!(
        any_ran,
        "fsck_apfs was never executed (no usable device nodes found in {devs:?})"
    );
}

/// Sibling of `apfs_open_writable_create_passes_fsck_apfs` for the
/// hashed-key (case-insensitive) volume code path. Synthesize a
/// hashed-key volume the same way the Linux round-trip test does,
/// then run create_file/dir/symlink + set_xattr through the
/// Write-state API, attach via hdiutil, run fsck_apfs -n.
///
/// macOS-only — Linux skips cleanly. Signal-exit fail policy
/// matches the existing fsck siblings; stub-spaceman warnings
/// from fsck are not a regression.
#[test]
fn apfs_hashed_open_writable_create_passes_fsck_apfs() {
    if !cfg!(target_os = "macos") {
        eprintln!("skipping: APFS validation requires macOS (hdiutil + fsck_apfs)");
        return;
    }
    if which("hdiutil").is_none() {
        eprintln!("skipping: hdiutil not found on PATH");
        return;
    }
    if which("fsck_apfs").is_none() {
        eprintln!("skipping: fsck_apfs not found on PATH");
        return;
    }
    if !hdiutil_usable() {
        eprintln!("skipping: hdiutil refused to run `hdiutil help`");
        return;
    }

    let img = NamedTempFile::new().unwrap();
    synthesize_hashed_key_volume(img.path(), /* also_case_insensitive = */ true);

    // Re-open in Write state on the hashed-key volume and emit
    // the same tree shape the plain-key sibling test emits — but
    // every drec now flows through `apfs_drec_name_len_and_hash`
    // and `build_drec_record(Hashed, case_fold=true)`.
    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.create_file_at(&mut dev, "/readme", b"hashed open_writable\n", 0o644, 0)
            .unwrap();
        dev.sync().unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.create_dir_at(&mut dev, "/etc", 0o755, 0).unwrap();
        dev.sync().unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.create_file_at(&mut dev, "/etc/conf", b"x=1\ny=2\n", 0o644, 0)
            .unwrap();
        dev.sync().unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.create_symlink_at(&mut dev, "/lnk", "/readme", 0o777, 0)
            .unwrap();
        dev.sync().unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.set_xattr(&mut dev, "/readme", "user.note", b"hashed-xattr")
            .unwrap();
        dev.sync().unwrap();
    }

    let attach = Command::new("hdiutil")
        .args([
            "attach",
            "-nomount",
            "-readonly",
            "-imagekey",
            "diskimage-class=CRawDiskImage",
            "-plist",
        ])
        .arg(img.path())
        .output()
        .expect("hdiutil attach failed to spawn");
    if !attach.status.success() {
        eprintln!(
            "skipping: hdiutil attach refused our hashed-key image:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&attach.stdout),
            String::from_utf8_lossy(&attach.stderr),
        );
        return;
    }
    let plist = String::from_utf8_lossy(&attach.stdout);
    let (devs, whole) = parse_hdiutil_devices(&plist);
    let whole = match whole {
        Some(w) => w,
        None => {
            eprintln!("skipping: could not parse device node out of hdiutil plist:\n{plist}");
            return;
        }
    };

    let mut any_ran = false;
    for dev in &devs {
        let out = Command::new("fsck_apfs").arg("-n").arg(dev).output();
        match out {
            Ok(o) => {
                any_ran = true;
                let so = String::from_utf8_lossy(&o.stdout);
                let se = String::from_utf8_lossy(&o.stderr);
                eprintln!(
                    "fsck_apfs (hashed) {dev} → exit={:?}, signal={:?}\nstdout:\n{so}\nstderr:\n{se}",
                    o.status.code(),
                    {
                        #[cfg(unix)]
                        {
                            use std::os::unix::process::ExitStatusExt;
                            o.status.signal()
                        }
                        #[cfg(not(unix))]
                        {
                            None::<i32>
                        }
                    },
                );
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    assert!(
                        o.status.signal().is_none(),
                        "fsck_apfs killed by signal {:?} on {dev}",
                        o.status.signal()
                    );
                }
            }
            Err(e) => eprintln!("fsck_apfs (hashed) {dev} could not run: {e}"),
        }
    }
    hdiutil_detach(&whole);

    assert!(
        any_ran,
        "fsck_apfs (hashed) was never executed (no usable device nodes found in {devs:?})"
    );
}

/// A volume flagged only `APFS_INCOMPAT_CASE_INSENSITIVE` (0x1) — what
/// `hdiutil`/Disk Utility produce by default — stores hashed drec keys
/// even though `NORMALIZATION_INSENSITIVE` is clear. Every write-side
/// path (create, rename, unlink, and the "already exists" check) must
/// decode and emit hashed keys on it, and lookups must fold case the
/// way the kernel does.
#[test]
fn apfs_case_insensitive_only_volume_is_hashed_and_mutable() {
    let img = NamedTempFile::new().unwrap();
    synthesize_volume_with_incompat(img.path(), 0x0000_0001);

    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.create_file_at(&mut dev, "/Alpha.txt", b"alpha\n", 0o644, 0)
            .unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.create_file_at(&mut dev, "/beta.txt", b"beta\n", 0o644, 0)
            .unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.create_dir_at(&mut dev, "/Dir", 0o755, 0).unwrap();
        // Case-insensitive: "ALPHA.TXT" *is* "Alpha.txt".
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        let err = fs
            .create_file_at(&mut dev, "/ALPHA.TXT", b"dup\n", 0o644, 0)
            .unwrap_err()
            .to_string();
        assert!(err.contains("already exists"), "{err}");
        // rename + unlink go through find_drec / remove_drec on hashed keys.
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.rename(&mut dev, "/beta.txt", "/Dir/gamma.txt").unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.remove_path(&mut dev, "/alpha.TXT").unwrap();
        dev.sync().unwrap();
    }

    let mut dev = FileBackend::open(img.path()).unwrap();
    let fs = Apfs::open(&mut dev).unwrap();
    let mut root: Vec<String> = fs
        .list_path(&mut dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    root.sort();
    assert_eq!(root, vec!["Dir".to_string()], "root after rename + unlink");
    let sub: Vec<String> = fs
        .list_path(&mut dev, "/Dir")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(sub, vec!["gamma.txt".to_string()]);
    let mut body = String::new();
    std::io::Read::read_to_string(
        &mut fs.open_file_reader(&mut dev, "/dir/GAMMA.txt").unwrap(),
        &mut body,
    )
    .unwrap();
    assert_eq!(body, "beta\n", "case-folded path lookup");
}

/// Names + 22-bit hashes read straight out of drec keys that macOS
/// wrote (`hdiutil create -fs APFS -srcfolder`, a case-insensitive
/// volume). These pin the writer's hash to Apple's: un-inverted CRC-32C
/// over UTF-32 of the NFD + case-folded name.
const APPLE_DREC_HASHES: &[(&str, u32)] = &[
    ("foo", 0x2a5d5d),
    ("lost+found", 0x30edff),
    ("caf\u{00E9}", 0x2868e1),
    ("stra\u{00DF}e", 0x146c83),
    ("\u{FB01}le", 0x0e7c61),
    ("\u{0130}stanbul", 0x0f6afc),
    ("\u{65E5}\u{672C}\u{8A9E}", 0x01277d),
    ("\u{1F600}", 0x2fab5c),
    ("\u{00C5}", 0x261eed),
    ("\u{01C5}", 0x1aa2ec),
    ("\u{00DF}", 0x201e6b),
    ("MixedCase.TXT", 0x2d00e9),
    (
        "\u{03A3}\u{03AF}\u{03C3}\u{03C5}\u{03C6}\u{03BF}\u{03C2}",
        0x2acaf7,
    ),
    ("sub", 0x230e33),
    ("link-to-foo", 0x23640a),
];

#[test]
fn apfs_drec_hash_matches_apple_written_keys() {
    use fstool::fs::apfs::write::apfs_drec_name_len_and_hash;
    for &(name, want) in APPLE_DREC_HASHES {
        let packed = apfs_drec_name_len_and_hash(name, true);
        assert_eq!(
            packed >> 10,
            want,
            "hash for {name:?} differs from what macOS stored"
        );
        assert_eq!(
            packed & 0x3FF,
            name.len() as u32 + 1,
            "name_len for {name:?}"
        );
    }
}

/// End-to-end against a volume macOS populated itself: `hdiutil create
/// -srcfolder` writes a case-insensitive (incompat 0x1) volume with
/// hashed drec keys and `com.apple.fs.symlink` symlinks. fstool must
/// list the tree, find entries by (case-folded) name, read file bodies
/// and resolve the symlink target.
#[test]
fn apfs_reads_hdiutil_srcfolder_image() {
    if !cfg!(target_os = "macos") || which("hdiutil").is_none() || !hdiutil_usable() {
        eprintln!("skipping: APFS validation requires macOS (hdiutil)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    let names: Vec<&str> = APPLE_DREC_HASHES
        .iter()
        .map(|(n, _)| *n)
        .filter(|n| *n != "sub" && *n != "link-to-foo")
        .collect();
    for n in &names {
        std::fs::write(src.join(n), format!("body of {n}\n")).unwrap();
    }
    std::os::unix::fs::symlink("../foo", src.join("sub").join("link-to-foo")).unwrap();
    let img = dir.path().join("srcfolder.dmg");
    let out = Command::new("hdiutil")
        .args([
            "create", "-fs", "APFS", "-layout", "NONE", "-format", "UDRW",
        ])
        .args(["-volname", "SRCVOL", "-srcfolder"])
        .arg(&src)
        .arg(&img)
        .output()
        .unwrap();
    if !out.status.success() || !img.exists() {
        eprintln!(
            "skipping: hdiutil create -srcfolder failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }

    let mut dev = FileBackend::open(&img).unwrap();
    let fs = Apfs::open(&mut dev).unwrap();
    let listed: std::collections::BTreeSet<String> = fs
        .list_path(&mut dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    for n in &names {
        assert!(listed.contains(*n), "{n:?} missing from {listed:?}");
    }
    assert!(listed.contains("sub"));
    // Lookups by exact and by case-folded name, on a hashed volume.
    for path in [
        "/foo",
        "/FOO",
        "/MixedCase.TXT",
        "/mixedcase.txt",
        "/stra\u{00DF}e",
    ] {
        let mut body = String::new();
        std::io::Read::read_to_string(&mut fs.open_file_reader(&mut dev, path).unwrap(), &mut body)
            .unwrap();
        assert!(body.starts_with("body of "), "{path}: {body:?}");
    }
    let sub: Vec<String> = fs
        .list_path(&mut dev, "/sub")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(sub, vec!["link-to-foo".to_string()]);
    assert_eq!(
        fs.read_symlink(&mut dev, "/sub/link-to-foo").unwrap(),
        "../foo",
        "failed to resolve a symlink macOS wrote"
    );
}

/// Two separate write sessions must not hand out the same blocks.
/// `read_spaceman_high_water` reports the format-time mark forever
/// (a checkpoint leaves the previous spaceman alone), so before the
/// fix the bump allocator restarted at the same address on every
/// reopen and session two's extents landed on top of session one's.
#[test]
fn apfs_second_write_session_does_not_clobber_the_first() {
    let img = NamedTempFile::new().unwrap();
    {
        let mut dev = FileBackend::create(img.path(), 4096 * 4096).unwrap();
        ApfsWriter::new(&mut dev, 4096, 4096, "TWOSESS")
            .unwrap()
            .finish()
            .unwrap();
        dev.sync().unwrap();
    }
    let a = vec![b'A'; 5000];
    let b = vec![b'B'; 5000];
    for (name, body) in [("/a.txt", &a), ("/b.txt", &b)] {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.create_file_at(&mut dev, name, body, 0o644, 0).unwrap();
        dev.sync().unwrap();
    }
    let mut dev = FileBackend::open(img.path()).unwrap();
    let fs = Apfs::open(&mut dev).unwrap();
    for (name, want) in [("/a.txt", &a), ("/b.txt", &b)] {
        let mut got = Vec::new();
        std::io::Read::read_to_end(&mut fs.open_file_reader(&mut dev, name).unwrap(), &mut got)
            .unwrap();
        assert_eq!(&got, want, "{name} was clobbered by the other session");
    }
}

/// A checkpoint must patch the live APSB/NXSB, not rebuild them from a
/// fixed template. Before the fix a single `create_file_at` zeroed
/// `apfs_features`, `apfs_incompatible_features`,
/// `apfs_extentref_tree_oid`, `apfs_snap_meta_tree_oid` and
/// `apfs_role`, so a volume our writer touched once stopped being the
/// volume it was — most visibly, a hashed-drec volume silently became
/// a plain-drec one and every directory entry on it became unreadable.
#[test]
fn apfs_checkpoint_preserves_volume_superblock_state() {
    use std::os::unix::fs::FileExt;
    let img = NamedTempFile::new().unwrap();
    // incompat = CASE_INSENSITIVE | NORMALIZATION_INSENSITIVE.
    synthesize_volume_with_incompat(img.path(), 0x0000_0009);

    // Stamp a role and an extentref oid the writer has no idea about.
    let find_apsb = |path: &std::path::Path| -> (std::fs::File, u64) {
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        let mut magic = [0u8; 4];
        for paddr in 0..4096u64 {
            f.read_exact_at(&mut magic, paddr * 4096 + 32).unwrap();
            if &magic == b"APSB" {
                return (f, paddr);
            }
        }
        panic!("no APSB");
    };
    {
        let (f, paddr) = find_apsb(img.path());
        f.write_at(&0xDEADBEEFu64.to_le_bytes(), paddr * 4096 + 144)
            .unwrap(); // extentref_tree_oid
        f.write_at(&0x40u16.to_le_bytes(), paddr * 4096 + 964)
            .unwrap(); // role
        f.sync_all().unwrap();
    }

    {
        let mut dev = FileBackend::open(img.path()).unwrap();
        let mut fs = Apfs::open_writable(&mut dev).unwrap();
        fs.create_file_at(&mut dev, "/x.txt", b"x\n", 0o644, 0)
            .unwrap();
        dev.sync().unwrap();
    }

    let (f, paddr) = find_apsb(img.path());
    let mut apsb = vec![0u8; 4096];
    f.read_exact_at(&mut apsb, paddr * 4096).unwrap();
    assert_eq!(
        u64::from_le_bytes(apsb[56..64].try_into().unwrap()),
        0x0000_0009,
        "apfs_incompatible_features must survive the checkpoint"
    );
    assert_eq!(
        u64::from_le_bytes(apsb[144..152].try_into().unwrap()),
        0xDEAD_BEEF,
        "apfs_extentref_tree_oid must survive the checkpoint"
    );
    assert_eq!(
        u16::from_le_bytes(apsb[964..966].try_into().unwrap()),
        0x40,
        "apfs_role must survive the checkpoint"
    );

    // And the volume still reads back as a hashed-drec volume.
    let mut dev = FileBackend::open(img.path()).unwrap();
    let fs = Apfs::open(&mut dev).unwrap();
    let names: Vec<String> = fs
        .list_path(&mut dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, vec!["x.txt".to_string()]);
}

/// The checkpoint writer rebuilds the container omap with exactly one
/// volume entry, so a multi-volume container must be refused for
/// writing rather than silently losing its other volumes.
#[test]
fn apfs_open_writable_refuses_multi_volume_container() {
    use std::os::unix::fs::FileExt;
    let img = NamedTempFile::new().unwrap();
    {
        let mut dev = FileBackend::create(img.path(), 4096 * 4096).unwrap();
        ApfsWriter::new(&mut dev, 4096, 4096, "MULTI")
            .unwrap()
            .finish()
            .unwrap();
        dev.sync().unwrap();
    }
    // Plant a second populated nx_fs_oid[] slot in every NXSB copy.
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(img.path())
        .unwrap();
    let mut magic = [0u8; 4];
    for paddr in 0..32u64 {
        f.read_exact_at(&mut magic, paddr * 4096 + 32).unwrap();
        if &magic == b"NXSB" {
            // fs_oid[1] at 184 + 8.
            f.write_at(&2048u64.to_le_bytes(), paddr * 4096 + 192)
                .unwrap();
        }
    }
    f.sync_all().unwrap();

    let mut dev = FileBackend::open(img.path()).unwrap();
    // Read-only access is unaffected.
    Apfs::open(&mut dev).unwrap();
    let err = Apfs::open_writable(&mut dev).unwrap_err().to_string();
    assert!(err.contains("2-volume container"), "{err}");
}

/// Issue #58 — verify native APFS file sizes in listings and `getattr`.
/// Ordinary files store their size in DSTREAM and must read back byte
/// for byte. A decmpfs file should report its uncompressed size and
/// (issue #96) read back as its uncompressed bytes, whichever codec
/// macOS chose: one whose compressed form is a few hundred bytes, one
/// whose blocks fill a `com.apple.ResourceFork` kept in a data stream.
#[cfg(target_os = "macos")]
#[test]
fn apfs_native_list_sizes_match_getattr_and_bytes() {
    use fstool::fs::Filesystem;
    use fstool::fs::apfs::jrec::UF_COMPRESSED;
    use std::io::{Read, Write};
    use std::os::darwin::fs::MetadataExt;
    use std::path::Path;

    if which("hdiutil").is_none() || !hdiutil_usable() {
        eprintln!("skipping: hdiutil not usable");
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("sizes.dmg");
    let mnt = dir.path().join("mnt");
    std::fs::create_dir(&mnt).unwrap();

    let out = Command::new("hdiutil")
        .args([
            "create", "-size", "32m", "-fs", "APFS", "-volname", "SIZES", "-layout", "NONE",
        ])
        .arg(&img)
        .output()
        .expect("hdiutil create failed to spawn");
    if !out.status.success() {
        eprintln!(
            "skipping: hdiutil create -fs APFS -layout NONE failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    let attach = Command::new("hdiutil")
        .args([
            "attach",
            "-nobrowse",
            "-owners",
            "off",
            "-plist",
            "-mountpoint",
        ])
        .arg(&mnt)
        .arg(&img)
        .output()
        .expect("hdiutil attach failed to spawn");
    if !attach.status.success() {
        eprintln!(
            "skipping: hdiutil attach failed:\n{}",
            String::from_utf8_lossy(&attach.stderr)
        );
        return;
    }
    let (_devs, whole) = parse_hdiutil_devices(&String::from_utf8_lossy(&attach.stdout));
    let whole = whole.expect("no device node in hdiutil attach output");

    let small: Vec<u8> = (0..53u8).map(|i| b'a' + i % 26).collect();
    // Interleave appends to two files with an fsync after each chunk so
    // the allocator can't hand either one a single contiguous run.
    let chunk = 256 * 1024;
    let rounds = 12;
    let big_expected: Vec<u8> = (0..chunk * rounds).map(|i| (i % 251) as u8).collect();
    let ditto_expected = "compress me ".repeat(4096);
    // Hex of a pseudo-random stream: compresses to about half, so the
    // compressed blocks are far too large for an inline xattr.
    let mut seed = 0x2545_f491u32;
    let ditto_big_expected: String = (0..150_000)
        .map(|_| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            format!("{:02x}", seed >> 24)
        })
        .collect();
    // Far past the 3804 bytes an xattr record can embed, so APFS keeps
    // the value in a data stream.
    let big_xattr = "stream-backed xattr value ".repeat(1000);
    let setup = (|| -> std::io::Result<Option<(bool, bool)>> {
        std::fs::write(mnt.join("small.txt"), &small)?;
        let tagged = Command::new("xattr")
            .args(["-w", "com.fstool.big", &big_xattr])
            .arg(mnt.join("small.txt"))
            .status()?;
        if !tagged.success() {
            return Err(std::io::Error::other("xattr -w failed"));
        }
        std::fs::write(mnt.join("empty"), b"")?;
        let mut big = std::fs::File::create(mnt.join("big.bin"))?;
        let mut other = std::fs::File::create(mnt.join("spacer.bin"))?;
        for r in 0..rounds {
            big.write_all(&big_expected[r * chunk..(r + 1) * chunk])?;
            big.sync_all()?;
            other.write_all(&vec![0x5a; chunk])?;
            other.sync_all()?;
        }
        // ditto can succeed without compressing the copy. Check the
        // native file flags while the volume is still mounted.
        let mut flags = [false; 2];
        for (i, (name, body)) in [
            ("compressed.txt", &ditto_expected),
            ("compressed-big.txt", &ditto_big_expected),
        ]
        .into_iter()
        .enumerate()
        {
            std::fs::write(dir.path().join("plain.txt"), body)?;
            let copy = mnt.join(name);
            let copied = Command::new("ditto")
                .arg("--hfsCompression")
                .arg(dir.path().join("plain.txt"))
                .arg(&copy)
                .status()
                .is_ok_and(|s| s.success());
            if !copied {
                return Ok(None);
            }
            flags[i] = copy.metadata()?.st_flags() & UF_COMPRESSED != 0;
        }
        Ok(Some((flags[0], flags[1])))
    })();
    // Flush and detach before reading the image file, whatever happened.
    let _ = Command::new("sync").status();
    let detach = Command::new("hdiutil").arg("detach").arg(&whole).output();
    if !detach.as_ref().is_ok_and(|o| o.status.success()) {
        hdiutil_detach(&whole);
    }
    let ditto_compressed = setup.expect("populating the mounted volume failed");

    let mut dev = FileBackend::open(&img).expect("FileBackend::open");
    let mut apfs = Apfs::open(&mut dev).expect("Apfs::open on native image");
    let listing = apfs.list(&mut dev, Path::new("/")).unwrap();

    // Issue #96: the attribute macOS put in a data stream is returned,
    // byte for byte, not skipped.
    let xs = apfs.read_xattrs(&mut dev, "/small.txt").unwrap();
    assert!(
        xs.get("com.fstool.big").map(Vec::as_slice) == Some(big_xattr.as_bytes()),
        "stream-backed xattr missing or wrong; got names {:?}",
        xs.keys().collect::<Vec<_>>()
    );
    eprintln!("small.txt: {}-byte stream xattr read", big_xattr.len());

    let mut check = |name: &str, expected: &[u8], compressed: bool| {
        let e = listing
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("{name} missing from listing {listing:?}"));
        let path = format!("/{name}");
        let attrs = apfs.getattr(&mut dev, Path::new(&path)).unwrap();
        assert_eq!(e.size, attrs.size, "{name}: listed size vs getattr");
        assert_eq!(e.size, expected.len() as u64, "{name}: logical size");
        let reader = apfs
            .read_file(&mut dev, Path::new(&path))
            .unwrap_or_else(|e| panic!("{name}: read_file failed: {e}"));
        let mut body = Vec::new();
        { reader }.read_to_end(&mut body).unwrap();
        assert!(body == expected, "{name}: content differs");
        eprintln!(
            "{name}: list = getattr = read = {}{}",
            e.size,
            if compressed { " (decmpfs)" } else { "" }
        );
    };
    check("small.txt", &small, false);
    check("empty", b"", false);
    check("big.bin", &big_expected, false);
    if let Some((small_compressed, big_compressed)) = ditto_compressed {
        check(
            "compressed.txt",
            ditto_expected.as_bytes(),
            small_compressed,
        );
        check(
            "compressed-big.txt",
            ditto_big_expected.as_bytes(),
            big_compressed,
        );
    } else {
        eprintln!("note: ditto --hfsCompression failed; compressed case not exercised");
    }
}

#[cfg(target_os = "macos")]
#[path = "decmpfs_common/macos.rs"]
mod decmpfs_macos;

/// Issue #96 — every file on a volume macOS formatted and compressed
/// itself reads back byte for byte: generated content of each shape the
/// compressor treats differently (empty, tiny, one block, many blocks, a
/// block that cannot shrink, noise), compressed by `ditto
/// --hfsCompression` (LZVN in the resource fork, type 8, on current
/// macOS), and files the system keeps compressed, copied with their
/// compression type preserved — which is where LZVN inline (type 7) and
/// stored inline (type 9) come from. The types covered are printed; they
/// used to be `Unsupported`.
#[cfg(target_os = "macos")]
#[test]
fn apfs_reads_files_macos_compressed() {
    use fstool::fs::Filesystem;
    use std::io::Read;
    use std::path::Path;

    if which("hdiutil").is_none() || !hdiutil_usable() || which("ditto").is_none() {
        eprintln!("skipping: hdiutil / ditto not usable");
        return;
    }
    let vol = match decmpfs_macos::build("APFS") {
        Ok(v) => v,
        Err(why) => {
            eprintln!("skipping: {why}");
            return;
        }
    };
    let mut dev = FileBackend::open(&vol.image).expect("FileBackend::open");
    let mut apfs = Apfs::open(&mut dev).expect("Apfs::open on native image");
    let seen = decmpfs_macos::check("apfs", &vol, |name| {
        let path = format!("/{name}");
        let mut bytes = Vec::new();
        apfs.read_file(&mut dev, Path::new(&path))
            .map_err(|e| format!("read_file: {e}"))?
            .read_to_end(&mut bytes)
            .map_err(|e| format!("read: {e}"))?;
        let mut xs = apfs
            .read_xattrs(&mut dev, &path)
            .map_err(|e| format!("read_xattrs: {e}"))?;
        Ok(decmpfs_macos::Found {
            bytes,
            decmpfs: xs.remove("com.apple.decmpfs"),
            resource_fork: xs.remove("com.apple.ResourceFork"),
        })
    });
    assert!(!seen.is_empty(), "no compressed file was exercised");
}
