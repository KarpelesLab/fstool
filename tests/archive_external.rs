//! End-to-end validation of the archive backends (zip / cpio / ar)
//! through the `fstool` CLI, plus cross-checks against the system
//! `unzip` / `cpio` / `ar` / `zip` tools when they are installed.
//!
//! Tests that need an external tool print a `skipping: …` line and
//! return success when it is absent, so the suite stays green on
//! minimal runners. The CLI round-trips (create → ls/cat) need no
//! external tool — they exercise fstool's own reader against its own
//! writer, including the post-flush truncation to the true archive
//! length.

// Every test here drives the `fstool` binary, which only exists when
// the `cli` feature builds it (see `[[bin]] required-features`).
#![cfg(all(feature = "cli", feature = "archive"))]

use std::path::Path;
use std::process::Command;

const FSTOOL: &str = env!("CARGO_BIN_EXE_fstool");

fn which(tool: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {tool}"))
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn run(args: &[&str]) -> (bool, String, String) {
    let (ok, out, err) = run_raw(args);
    (ok, String::from_utf8_lossy(&out).into_owned(), err)
}

/// [`run`] with stdout as raw bytes, for `cat` of binary members.
fn run_raw(args: &[&str]) -> (bool, Vec<u8>, String) {
    let out = Command::new(FSTOOL)
        .args(args)
        .output()
        .expect("spawn fstool");
    (
        out.status.success(),
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Stage a small tree: a top-level file, a binary blob, and a nested file.
fn stage_tree(root: &Path) {
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("greeting.txt"), b"hello world\n").unwrap();
    std::fs::write(root.join("blob.bin"), vec![0x42u8; 5000]).unwrap();
    std::fs::write(root.join("sub/deep.txt"), b"nested file contents\n").unwrap();
}

#[test]
fn zip_create_and_self_round_trip() {
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    stage_tree(&src);
    let out = work.path().join("out.zip");

    let (ok, _, err) = run(&[
        "create",
        "-t",
        "zip",
        src.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
    ]);
    assert!(ok, "create zip failed: {err}");

    // info reports the kind.
    let (ok, info, _) = run(&["info", out.to_str().unwrap()]);
    assert!(ok);
    assert!(info.contains("zip"), "info missing kind: {info}");

    // ls root + nested.
    let (ok, root, _) = run(&["ls", out.to_str().unwrap(), "/"]);
    assert!(ok);
    assert!(root.contains("greeting.txt") && root.contains("blob.bin") && root.contains("sub"));
    let (ok, sub, _) = run(&["ls", out.to_str().unwrap(), "/sub"]);
    assert!(ok);
    assert!(sub.contains("deep.txt"), "nested listing wrong: {sub}");

    // cat matches source bytes.
    let (ok, cat, _) = run(&["cat", out.to_str().unwrap(), "/sub/deep.txt"]);
    assert!(ok);
    assert_eq!(cat, "nested file contents\n");

    // The output must be truncated to the exact archive length (a zero
    // tail would break the EOCD-at-EOF invariant our reader relies on).
    let provisioned = std::fs::metadata(&out).unwrap().len();
    assert!(
        provisioned < 1_000_000,
        "zip not truncated: {provisioned} bytes"
    );
}

#[test]
fn zip_cross_check_with_unzip() {
    if !which("unzip") {
        eprintln!("skipping: unzip not installed");
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    stage_tree(&src);
    let out = work.path().join("out.zip");
    let (ok, _, err) = run(&[
        "create",
        "-t",
        "zip",
        src.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
    ]);
    assert!(ok, "create zip failed: {err}");

    // `unzip -t` validates the archive structure end-to-end.
    let status = Command::new("unzip")
        .arg("-t")
        .arg(&out)
        .status()
        .expect("spawn unzip");
    assert!(status.success(), "unzip -t rejected fstool's zip");

    // Extract and diff against the source tree.
    let dest = work.path().join("unz");
    std::fs::create_dir_all(&dest).unwrap();
    let status = Command::new("unzip")
        .arg("-q")
        .arg(&out)
        .arg("-d")
        .arg(&dest)
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        std::fs::read(dest.join("sub/deep.txt")).unwrap(),
        b"nested file contents\n"
    );
    assert_eq!(
        std::fs::read(dest.join("blob.bin")).unwrap(),
        vec![0x42u8; 5000]
    );
}

/// Every non-default method the writer offers, checked by 7-Zip (`7zz t`
/// verifies CRCs, so a mis-framed body fails here even if it round-trips
/// through our own reader). Zstandard is skipped: 7-Zip's zip handler
/// does not decode method 93.
#[test]
fn zip_methods_cross_check_with_7zip() {
    let tool = ["7zz", "7z"].into_iter().find(|t| which(t));
    let Some(tool) = tool else {
        eprintln!("skipping: 7-Zip not installed");
        return;
    };
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    stage_tree(&src);
    for method in ["deflate64", "bzip2", "lzma", "xz"] {
        let out = work.path().join(format!("{method}.zip"));
        let (ok, _, err) = run(&[
            "create",
            "-t",
            "zip",
            src.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
            "-O",
            &format!("compression={method}"),
        ]);
        if !ok && err.contains("is disabled") {
            eprintln!("skipping {method}: {}", err.trim());
            continue;
        }
        assert!(ok, "create zip ({method}) failed: {err}");
        let status = Command::new(tool)
            .args(["t", "-bso0", "-bsp0"])
            .arg(&out)
            .status()
            .expect("spawn 7-Zip");
        assert!(status.success(), "7-Zip rejected fstool's {method} zip");

        // And the content survives a 7-Zip extraction byte for byte.
        let dest = work.path().join(format!("x-{method}"));
        std::fs::create_dir_all(&dest).unwrap();
        let status = Command::new(tool)
            .args(["x", "-bso0", "-bsp0"])
            .arg(format!("-o{}", dest.display()))
            .arg(&out)
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(
            std::fs::read(dest.join("sub/deep.txt")).unwrap(),
            b"nested file contents\n"
        );
        assert_eq!(
            std::fs::read(dest.join("blob.bin")).unwrap(),
            vec![0x42u8; 5000]
        );
    }
}

/// Encrypted output: traditional PKWARE checked by Info-ZIP's `unzip`
/// (which cannot read AES), WinZip AES-256 by 7-Zip. A wrong passphrase
/// must be refused by both tools and by `fstool cat`.
#[test]
fn zip_encryption_cross_check() {
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    stage_tree(&src);
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/fs/archive/testdata");

    // Reading what other tools encrypted, through the CLI's --password.
    let (ok, out, err) = run(&[
        "--password",
        "secret",
        "cat",
        fixtures.join("zip_crypt_infozip.zip").to_str().unwrap(),
        "/sub/deep.txt",
    ]);
    assert!(ok, "cat encrypted member failed: {err}");
    assert_eq!(out, "nested file contents\n");
    let (ok, _, err) = run(&[
        "--password",
        "nope",
        "cat",
        fixtures.join("zip_crypt_infozip.zip").to_str().unwrap(),
        "/sub/deep.txt",
    ]);
    assert!(!ok && err.contains("wrong passphrase"), "{err}");

    for enc in ["zipcrypto", "aes256"] {
        let out = work.path().join(format!("{enc}.zip"));
        let (ok, _, err) = run(&[
            "--password",
            "secret",
            "create",
            "-t",
            "zip",
            src.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
            "-O",
            &format!("encryption={enc}"),
        ]);
        if !ok && err.contains("is disabled") {
            eprintln!("skipping {enc}: {}", err.trim());
            continue;
        }
        assert!(ok, "create encrypted zip ({enc}) failed: {err}");

        // Our own reader, right and wrong passphrase.
        let (ok, got, err) = run(&[
            "--password",
            "secret",
            "cat",
            out.to_str().unwrap(),
            "/sub/deep.txt",
        ]);
        assert!(ok, "{enc}: cat failed: {err}");
        assert_eq!(got, "nested file contents\n");
        let (ok, _, err) = run(&[
            "--password",
            "nope",
            "cat",
            out.to_str().unwrap(),
            "/sub/deep.txt",
        ]);
        assert!(!ok && err.contains("wrong passphrase"), "{enc}: {err}");

        if enc == "zipcrypto" && which("unzip") {
            let status = Command::new("unzip")
                .args(["-P", "secret", "-t"])
                .arg(&out)
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "unzip rejected fstool's ZipCrypto zip");
            let status = Command::new("unzip")
                .args(["-P", "nope", "-t"])
                .arg(&out)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(!status.success(), "unzip accepted a wrong passphrase");
        }
        if let Some(tool) = ["7zz", "7z"].into_iter().find(|t| which(t)) {
            let status = Command::new(tool)
                .args(["t", "-psecret", "-bso0", "-bsp0"])
                .arg(&out)
                .status()
                .unwrap();
            assert!(status.success(), "7-Zip rejected fstool's {enc} zip");
            let dest = work.path().join(format!("x-{enc}"));
            std::fs::create_dir_all(&dest).unwrap();
            let status = Command::new(tool)
                .args(["x", "-psecret", "-bso0", "-bsp0"])
                .arg(format!("-o{}", dest.display()))
                .arg(&out)
                .status()
                .unwrap();
            assert!(status.success());
            assert_eq!(
                std::fs::read(dest.join("blob.bin")).unwrap(),
                vec![0x42u8; 5000]
            );
            let status = Command::new(tool)
                .args(["t", "-pnope", "-bso0", "-bsp0"])
                .arg(&out)
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(!status.success(), "7-Zip accepted a wrong passphrase");
        }
    }
}

/// Split archives: a set Info-ZIP wrote reads through the `.zip` name,
/// and the set we write (`-O split=`) is read by 7-Zip and by us.
#[test]
fn zip_split_cross_check() {
    let work = tempfile::tempdir().unwrap();
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/fs/archive/testdata");
    let noise = std::fs::read(fixtures.join("zip_split_noise.bin")).unwrap();

    // Info-ZIP's set, by its final volume.
    let (ok, out, err) = run_raw(&[
        "cat",
        fixtures.join("zip_split.zip").to_str().unwrap(),
        "/noise.bin",
    ]);
    assert!(ok, "cat from split set failed: {err}");
    assert_eq!(out, noise, "split set content");
    // 7-Zip's byte split, by its first volume.
    let (ok, out, err) = run_raw(&[
        "cat",
        fixtures.join("zip_sevz.zip.001").to_str().unwrap(),
        "/noise.bin",
    ]);
    assert!(ok, "cat from .001 set failed: {err}");
    assert_eq!(out, noise, ".001 set content");

    // Our own split output.
    let src = work.path().join("src");
    stage_tree(&src);
    let big: Vec<u8> = (0..150_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    std::fs::write(src.join("big.bin"), &big).unwrap();
    let out = work.path().join("set.zip");
    let (ok, _, err) = run(&[
        "create",
        "-t",
        "zip",
        src.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
        "-O",
        "split=64k,compression=stored",
    ]);
    assert!(ok, "create split zip failed: {err}");
    let z01 = work.path().join("set.z01");
    let z02 = work.path().join("set.z02");
    assert!(z01.exists() && z02.exists(), "volumes missing");
    assert!(std::fs::metadata(&z01).unwrap().len() <= 64 * 1024);
    assert!(std::fs::metadata(&out).unwrap().len() <= 64 * 1024);

    let (ok, got, err) = run_raw(&["cat", out.to_str().unwrap(), "/big.bin"]);
    assert!(ok, "cat from our split set failed: {err}");
    assert_eq!(got, big);
    let (ok, got, _) = run(&["cat", z01.to_str().unwrap(), "/sub/deep.txt"]);
    assert!(ok && got == "nested file contents\n", "cat by a .zNN name");

    if let Some(tool) = ["7zz", "7z"].into_iter().find(|t| which(t)) {
        let status = Command::new(tool)
            .args(["t", "-bso0", "-bsp0"])
            .arg(&out)
            .status()
            .unwrap();
        assert!(status.success(), "7-Zip rejected fstool's split set");
        let dest = work.path().join("x-split");
        std::fs::create_dir_all(&dest).unwrap();
        let status = Command::new(tool)
            .args(["x", "-bso0", "-bsp0"])
            .arg(format!("-o{}", dest.display()))
            .arg(&out)
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(std::fs::read(dest.join("big.bin")).unwrap(), big);
    }
    // Info-ZIP can only test a split set once merged (`zip -s 0`), and
    // its merge truncates any member spanning three or more volumes —
    // its own `zip -s 64k` sets included — so merge a two-volume set.
    if which("unzip") && which("zip") {
        let src2 = work.path().join("src2");
        std::fs::create_dir_all(&src2).unwrap();
        std::fs::write(src2.join("big.bin"), &big[..100_000]).unwrap();
        std::fs::write(src2.join("tail.txt"), b"tail\n").unwrap();
        let out2 = work.path().join("two.zip");
        let (ok, _, err) = run(&[
            "create",
            "-t",
            "zip",
            src2.to_str().unwrap(),
            "-o",
            out2.to_str().unwrap(),
            "-O",
            "split=64k,compression=stored",
        ]);
        assert!(ok, "create two-volume zip failed: {err}");
        assert!(work.path().join("two.z01").exists());
        assert!(!work.path().join("two.z02").exists());
        let merged = work.path().join("merged.zip");
        let status = Command::new("zip")
            .args(["-q", "-s", "0"])
            .arg(&out2)
            .arg("--out")
            .arg(&merged)
            .status()
            .unwrap();
        assert!(status.success(), "zip -s 0 could not merge fstool's set");
        let status = Command::new("unzip")
            .arg("-t")
            .arg(&merged)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "unzip rejected the merged set");
    }
}

#[test]
fn read_zip_made_by_system_zip() {
    if !which("zip") {
        eprintln!("skipping: zip not installed");
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("ascii.txt"), b"deflate me deflate me deflate me\n").unwrap();
    // A non-ASCII (UTF-8) name exercises the encoding path.
    std::fs::write(src.join("café.txt"), b"unicode name\n").unwrap();
    let out = work.path().join("sys.zip");
    // -r recurse, default DEFLATE.
    let status = Command::new("zip")
        .arg("-r")
        .arg("-q")
        .arg(&out)
        .arg(".")
        .current_dir(&src)
        .status()
        .expect("spawn zip");
    assert!(status.success(), "system zip failed");

    let (ok, root, err) = run(&["ls", out.to_str().unwrap(), "/"]);
    assert!(ok, "fstool ls on system zip failed: {err}");
    assert!(root.contains("ascii.txt"), "missing ascii entry: {root}");
    assert!(
        root.contains("café.txt"),
        "missing/garbled unicode entry: {root}"
    );

    let (ok, cat, _) = run(&["cat", out.to_str().unwrap(), "/ascii.txt"]);
    assert!(ok, "fstool cat (deflate) failed");
    assert_eq!(cat, "deflate me deflate me deflate me\n");
}

#[test]
fn cpio_create_and_round_trip() {
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    stage_tree(&src);
    let out = work.path().join("out.cpio");
    let (ok, _, err) = run(&[
        "create",
        "-t",
        "cpio",
        src.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
    ]);
    assert!(ok, "create cpio failed: {err}");

    let (ok, root, _) = run(&["ls", out.to_str().unwrap(), "/"]);
    assert!(ok && root.contains("greeting.txt") && root.contains("sub"));
    let (ok, cat, _) = run(&["cat", out.to_str().unwrap(), "/sub/deep.txt"]);
    assert!(ok);
    assert_eq!(cat, "nested file contents\n");

    if which("cpio") {
        let dest = work.path().join("cpx");
        std::fs::create_dir_all(&dest).unwrap();
        let bytes = std::fs::read(&out).unwrap();
        let mut child = Command::new("cpio")
            .args(["-idm", "--quiet"])
            .current_dir(&dest)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("spawn cpio");
        use std::io::Write;
        child.stdin.take().unwrap().write_all(&bytes).unwrap();
        assert!(child.wait().unwrap().success(), "system cpio -i failed");
        assert_eq!(
            std::fs::read(dest.join("sub/deep.txt")).unwrap(),
            b"nested file contents\n"
        );
    } else {
        eprintln!("skipping cpio cross-check: cpio not installed");
    }
}

#[test]
fn ar_create_and_round_trip() {
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("flat");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("short.o"), b"alpha\n").unwrap();
    // A name > 15 chars exercises the GNU long-name table.
    std::fs::write(src.join("a_long_member_name.txt"), b"beta contents\n").unwrap();
    let out = work.path().join("out.a");
    let (ok, _, err) = run(&[
        "create",
        "-t",
        "ar",
        src.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
    ]);
    assert!(ok, "create ar failed: {err}");

    let (ok, root, _) = run(&["ls", out.to_str().unwrap(), "/"]);
    assert!(ok, "ar ls failed");
    assert!(
        root.contains("short.o") && root.contains("a_long_member_name.txt"),
        "ar listing: {root}"
    );
    let (ok, cat, _) = run(&["cat", out.to_str().unwrap(), "/a_long_member_name.txt"]);
    assert!(ok);
    assert_eq!(cat, "beta contents\n");

    if which("ar") {
        let listing = Command::new("ar").arg("t").arg(&out).output().unwrap();
        assert!(listing.status.success());
        let names = String::from_utf8_lossy(&listing.stdout);
        // fstool emits GNU-format `ar` (long names indexed through the
        // `//` table). GNU `ar` on Linux decodes that and prints the
        // full long name; BSD `ar` on macOS doesn't follow the GNU
        // long-name lookup, so it prints `/0` (the raw table-offset
        // marker) in place of the long name. We assert what each
        // dialect actually emits: the short name on every flavour,
        // the decoded long name only where the system `ar` knows how
        // to decode it.
        assert!(
            names.contains("short.o"),
            "system ar t didn't list short.o: {names}"
        );
        if cfg!(target_os = "linux") {
            assert!(
                names.contains("a_long_member_name.txt"),
                "GNU ar t: {names}"
            );
        }
    } else {
        eprintln!("skipping ar cross-check: ar not installed");
    }
}

#[test]
fn ar_rejects_nested_paths() {
    // `ar` is flat; a source tree with a subdirectory must fail clearly
    // rather than produce a malformed archive.
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    stage_tree(&src); // has sub/deep.txt
    let out = work.path().join("bad.a");
    let (ok, _, err) = run(&[
        "create",
        "-t",
        "ar",
        src.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
    ]);
    assert!(!ok, "ar create should reject a nested tree");
    assert!(
        err.contains("flat archive") || err.contains("subdirectory"),
        "unhelpful error: {err}"
    );
}

#[test]
fn cross_format_repack_zip_to_cpio() {
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    stage_tree(&src);
    let zip = work.path().join("a.zip");
    assert!(
        run(&[
            "create",
            "-t",
            "zip",
            src.to_str().unwrap(),
            "-o",
            zip.to_str().unwrap()
        ])
        .0
    );

    let cpio = work.path().join("b.cpio");
    let (ok, _, err) = run(&[
        "repack",
        zip.to_str().unwrap(),
        cpio.to_str().unwrap(),
        "--fs-type",
        "cpio",
    ]);
    assert!(ok, "repack zip->cpio failed: {err}");
    let (ok, cat, _) = run(&["cat", cpio.to_str().unwrap(), "/sub/deep.txt"]);
    assert!(ok);
    assert_eq!(cat, "nested file contents\n");
}

#[cfg(feature = "sevenz")]
#[test]
fn malformed_archive_is_handled_gracefully() {
    // The archive readers must detect the format and never panic on a
    // degenerate / garbage archive — an empty or clean `InvalidImage`
    // result, not a crash. (7z used to be a detection-only scaffold; it is a
    // real reader now, so this exercises graceful failure instead.)
    let work = tempfile::tempdir().unwrap();

    // (a) Empty 7z — a valid archive with a zero-length next header. The
    // start header's CRC covers the 20 bytes after it (all zero here);
    // 7-Zip, like fstool, refuses the archive when it doesn't match.
    let f = work.path().join("empty.7z");
    let mut bytes = b"7z\xBC\xAF\x27\x1C\x00\x04".to_vec();
    bytes.extend_from_slice(&fstool::crc::crc32(&[0u8; 20]).to_le_bytes());
    bytes.extend(std::iter::repeat_n(0u8, 196));
    std::fs::write(&f, &bytes).unwrap();
    let (ok, info, _) = run(&["info", f.to_str().unwrap()]);
    assert!(info.contains("7z"), "7z not detected: {info} (ok={ok})");
    let (_ok, _out, err) = run(&["ls", f.to_str().unwrap(), "/"]);
    assert!(!err.contains("panic"), "ls panicked on empty 7z: {err}");

    // (b) Garbage next-header — must fail cleanly, not panic.
    let g = work.path().join("garbage.7z");
    let mut gb = b"7z\xBC\xAF\x27\x1C\x00\x04".to_vec();
    gb.extend_from_slice(&[0, 0, 0, 0]); // StartHeaderCRC
    gb.extend_from_slice(&4u64.to_le_bytes()); // NextHeaderOffset
    gb.extend_from_slice(&8u64.to_le_bytes()); // NextHeaderSize
    gb.extend_from_slice(&[0, 0, 0, 0]); // NextHeaderCRC
    gb.extend(std::iter::repeat_n(0xFFu8, 64)); // junk header body
    std::fs::write(&g, &gb).unwrap();
    let (_ok, _out, err) = run(&["ls", g.to_str().unwrap(), "/"]);
    assert!(!err.contains("panic"), "ls panicked on garbage 7z: {err}");
}

#[test]
fn detect_fs_recognises_every_archive_magic() {
    use fstool::block::{BlockDevice, MemoryBackend};
    use fstool::inspect::{FsKind, detect_fs};

    // (header bytes, offset, expected kind). Headers are written into a
    // small zeroed device — detection only inspects the first sector.
    let cases: &[(&[u8], usize, FsKind)] = &[
        (b"PK\x03\x04", 0, FsKind::Zip),
        (b"070701", 0, FsKind::Cpio),
        (b"070707", 0, FsKind::Cpio),
        (b"!<arch>\n", 0, FsKind::Ar),
        #[cfg(feature = "sevenz")]
        (b"7z\xBC\xAF\x27\x1C", 0, FsKind::SevenZ),
        #[cfg(feature = "rar")]
        (b"Rar!\x1A\x07\x00", 0, FsKind::Rar),
        #[cfg(feature = "rar")]
        (b"Rar!\x1A\x07\x01\x00", 0, FsKind::Rar),
        #[cfg(feature = "cab")]
        (b"MSCF", 0, FsKind::Cab),
        // LHA: header-size + checksum byte, then "-lh5-" at offset 2.
        #[cfg(feature = "lha")]
        (b"\x20\x00-lh5-", 0, FsKind::Lha),
        #[cfg(feature = "amiga-lzx")]
        (b"LZX\x00", 0, FsKind::Lzx),
        #[cfg(feature = "sit")]
        (b"SIT!", 0, FsKind::Sit),
        #[cfg(feature = "sit")]
        (b"StuffIt (c)1997", 0, FsKind::Sit),
        // ARC: 0x1A + method byte, heuristic, checked last.
        #[cfg(feature = "arc")]
        (b"\x1A\x08", 0, FsKind::Arc),
    ];

    for (bytes, off, want) in cases {
        let mut dev = MemoryBackend::new(4096);
        dev.write_at(*off as u64, bytes).unwrap();
        let got = detect_fs(&mut dev).unwrap_or_else(|e| panic!("detect {want:?} failed: {e}"));
        assert_eq!(got, *want, "magic {bytes:?} → {got:?}, expected {want:?}");
    }
}

#[test]
fn split_zip_toml_replaces_only_declared_parts() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let run = |args: &[&str]| {
        Command::new(FSTOOL)
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };
    let success = |args: &[&str]| {
        let r = run(args);
        assert!(
            r.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&r.stderr)
        );
        r.stdout
    };
    std::fs::create_dir(dir.join("src")).unwrap();
    let big = vec![42u8; 180 << 10];
    std::fs::write(dir.join("src/body"), &big).unwrap();
    std::fs::write(
        dir.join("split.toml"),
        r#"
[filesystem]
type = "zip"
source = "src"
[filesystem.options]
compression = "stored"
split = "64KiB"
"#,
    )
    .unwrap();
    let build = ["build", "split.toml", "-o", "ARCHIVE.ZIP"];
    success(&build);
    for name in ["ARCHIVE.z01", "ARCHIVE.z02"] {
        assert_eq!(dir.join(name).metadata().unwrap().len(), 65536);
    }
    std::fs::write(dir.join("ARCHIVE.z03"), b"unrelated").unwrap();
    for name in ["ARCHIVE.ZIP", "ARCHIVE.z02"] {
        assert_eq!(success(&["cat", name, "/body"]), big);
    }
    // Growth into an unrelated sibling must preserve the complete old set.
    std::fs::write(dir.join("src/body"), vec![0u8; 200 << 10]).unwrap();
    let result = run(&build);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("unrelated volume"));
    assert_eq!(success(&["cat", "ARCHIVE.ZIP", "/body"]), big);

    // Replace three volumes by two, then one. Keep an unrelated suffix.
    let smaller = &big[..96 << 10];
    std::fs::write(dir.join("src/body"), smaller).unwrap();
    success(&build);
    assert_eq!(success(&["cat", "ARCHIVE.ZIP", "/body"]), smaller);
    assert!(!dir.join("ARCHIVE.z02").exists());
    std::fs::write(dir.join("src/body"), b"small").unwrap();
    success(&[
        "create",
        "-t",
        "zip",
        "src",
        "-o",
        "ARCHIVE.ZIP",
        "-O",
        "compression=stored,split=64KiB",
    ]);
    assert!(!dir.join("ARCHIVE.z01").exists());
    assert_eq!(
        std::fs::read(dir.join("ARCHIVE.z03")).unwrap(),
        b"unrelated"
    );
    std::fs::write(dir.join("ARCHIVE.z01"), b"different set").unwrap();
    assert_eq!(success(&["cat", "ARCHIVE.ZIP", "/body"]), b"small");
    assert!(std::fs::read_dir(dir).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".fstool-")
    }));

    let result = run(&["build", "split.toml", "-o", "split.qcow2"]);
    assert!(!result.status.success());
    assert!(!dir.join("split.qcow2").exists());
}
