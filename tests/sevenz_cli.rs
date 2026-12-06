//! 7z output through the `fstool` CLI and the TOML spec engine:
//! `create -t 7z` (with writer options), `repack … out.7z` on the plain,
//! streamed-tar and layered paths, and `type = "7z"` specs.
//!
//! Every archive is read back with fstool's own reader (`ls` / `cat`),
//! checked to be truncated to the exact archive length, and — when 7-Zip
//! is installed — tested and extracted with `7zz`. Without `7zz` the
//! external half prints `skipping: …` and the rest still runs.

#![cfg(all(unix, feature = "cli", feature = "sevenz-write"))]

use std::path::{Path, PathBuf};
use std::process::Command;

const FSTOOL: &str = env!("CARGO_BIN_EXE_fstool");

fn find_7zz() -> Option<PathBuf> {
    for name in ["7zz", "7z", "7za"] {
        let out = Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {name}"))
            .output()
            .ok()?;
        let s = String::from_utf8_lossy(&out.stdout);
        let p = s.trim();
        if out.status.success() && !p.is_empty() {
            return Some(p.into());
        }
    }
    None
}

fn fstool(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(FSTOOL)
        .args(args)
        .output()
        .expect("run fstool");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn fstool_ok(args: &[&str]) -> String {
    let (ok, out, err) = fstool(args);
    assert!(ok, "fstool {args:?} failed: {err}");
    out
}

/// Deterministic, incompressible bytes.
fn noise(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).max(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

const BLOB_LEN: usize = 200_000;

/// greeting.txt, sub/deep.txt, sub/blob.bin (incompressible), text.log
/// (very compressible).
fn stage_tree(root: &Path) {
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("greeting.txt"), b"hello from 7z\n").unwrap();
    std::fs::write(root.join("sub/deep.txt"), b"nested file contents\n").unwrap();
    std::fs::write(root.join("sub/blob.bin"), noise(BLOB_LEN, 7)).unwrap();
    std::fs::write(root.join("text.log"), "line of log text\n".repeat(4000)).unwrap();
}

/// The archive length the start header claims: 32 + next header offset
/// + next header size. The output file must be exactly that long.
fn assert_exact_length(archive: &Path) {
    let bytes = std::fs::read(archive).unwrap();
    assert_eq!(&bytes[..6], b"7z\xbc\xaf\x27\x1c", "not a 7z signature");
    let off = u64::from_le_bytes(bytes[12..20].try_into().unwrap());
    let size = u64::from_le_bytes(bytes[20..28].try_into().unwrap());
    assert_eq!(
        bytes.len() as u64,
        32 + off + size,
        "7z output not truncated to the archive length"
    );
}

/// fstool's own reader sees the staged tree.
fn assert_fstool_reads(archive: &Path) {
    let a = archive.to_str().unwrap();
    let root = fstool_ok(&["ls", a, "/"]);
    for name in ["greeting.txt", "sub", "text.log"] {
        assert!(root.contains(name), "ls / misses {name}: {root}");
    }
    let sub = fstool_ok(&["ls", a, "/sub"]);
    assert!(
        sub.contains("deep.txt") && sub.contains("blob.bin"),
        "{sub}"
    );
    assert_eq!(fstool_ok(&["cat", a, "/greeting.txt"]), "hello from 7z\n");
    assert_eq!(
        fstool_ok(&["cat", a, "/sub/deep.txt"]),
        "nested file contents\n"
    );
    let out = Command::new(FSTOOL)
        .args(["cat", a, "/sub/blob.bin"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, noise(BLOB_LEN, 7), "blob.bin differs");
}

/// `7zz t` passes and `7zz x` reproduces the staged tree. Returns the
/// `7zz l -slt` technical listing, or `None` when 7-Zip is absent.
fn check_with_7zz(archive: &Path, src: &Path) -> Option<String> {
    let Some(sz) = find_7zz() else {
        eprintln!("skipping 7zz checks: 7zz not installed");
        return None;
    };
    let t = Command::new(&sz).arg("t").arg(archive).output().unwrap();
    let t_out = String::from_utf8_lossy(&t.stdout).into_owned();
    assert!(
        t.status.success() && t_out.contains("Everything is Ok"),
        "7zz t failed: {t_out}{}",
        String::from_utf8_lossy(&t.stderr)
    );
    let dest = tempfile::tempdir().unwrap();
    let x = Command::new(&sz)
        .arg("x")
        .arg("-y")
        .arg(format!("-o{}", dest.path().display()))
        .arg(archive)
        .output()
        .unwrap();
    assert!(
        x.status.success(),
        "7zz x failed: {}",
        String::from_utf8_lossy(&x.stderr)
    );
    for rel in ["greeting.txt", "sub/deep.txt", "sub/blob.bin", "text.log"] {
        assert_eq!(
            std::fs::read(dest.path().join(rel)).unwrap(),
            std::fs::read(src.join(rel)).unwrap(),
            "{rel} differs after 7zz x"
        );
    }
    let l = Command::new(&sz)
        .args(["l", "-slt"])
        .arg(archive)
        .output()
        .unwrap();
    assert!(l.status.success(), "7zz l -slt failed");
    Some(String::from_utf8_lossy(&l.stdout).into_owned())
}

/// The archive's folder count (`Blocks = N` in `7zz l -slt`).
fn folder_count(listing: &str) -> usize {
    listing
        .lines()
        .find_map(|l| l.strip_prefix("Blocks = "))
        .and_then(|n| n.trim().parse().ok())
        .unwrap_or_else(|| panic!("no block count in: {listing}"))
}

fn create_7z(src: &Path, out: &Path, opts: &[&str]) {
    let mut args = vec![
        "create",
        "-t",
        "7z",
        src.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
    ];
    for o in opts {
        args.extend(["-O", o]);
    }
    fstool_ok(&args);
}

#[test]
fn create_7z_default_lzma2_solid() {
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    stage_tree(&src);
    let out = work.path().join("out.7z");
    create_7z(&src, &out, &[]);

    assert_exact_length(&out);
    assert_fstool_reads(&out);
    // LZMA2 squeezes the repetitive log: the archive is well under the
    // raw total.
    let raw = BLOB_LEN as u64 + 64_000;
    assert!(std::fs::metadata(&out).unwrap().len() < raw - 50_000);
    if let Some(t) = check_with_7zz(&out, &src) {
        assert_eq!(folder_count(&t), 1, "default is one solid folder");
    }
}

#[test]
fn create_7z_with_copy_and_non_solid_options() {
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    stage_tree(&src);

    // Copy: stored verbatim, so at least as large as the file data.
    let copy = work.path().join("copy.7z");
    create_7z(&src, &copy, &["compression=copy"]);
    assert_exact_length(&copy);
    assert_fstool_reads(&copy);
    assert!(std::fs::metadata(&copy).unwrap().len() >= BLOB_LEN as u64 + 64_000);
    if let Some(t) = check_with_7zz(&copy, &src) {
        assert!(t.contains("Method = Copy"), "expected the Copy method: {t}");
    }

    // Non-solid: one folder per file with data.
    let ns = work.path().join("nonsolid.7z");
    create_7z(&src, &ns, &["solid=false", "level=9"]);
    assert_exact_length(&ns);
    assert_fstool_reads(&ns);
    if let Some(t) = check_with_7zz(&ns, &src) {
        assert_eq!(folder_count(&t), 4, "solid=false: a folder per file");
    }

    // An unknown option is refused rather than ignored.
    let bad = work.path().join("bad.7z");
    let (ok, _, err) = fstool(&[
        "create",
        "-t",
        "7z",
        src.to_str().unwrap(),
        "-o",
        bad.to_str().unwrap(),
        "-O",
        "bogus=1",
    ]);
    assert!(!ok, "unknown -O key accepted");
    assert!(err.contains("bogus"), "{err}");
}

#[test]
fn repack_zip_and_tar_to_7z() {
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    stage_tree(&src);
    let zip = work.path().join("in.zip");
    fstool_ok(&[
        "create",
        "-t",
        "zip",
        src.to_str().unwrap(),
        "-o",
        zip.to_str().unwrap(),
    ]);

    // zip → 7z, the destination type inferred from `.7z`.
    let from_zip = work.path().join("from_zip.7z");
    fstool_ok(&["repack", zip.to_str().unwrap(), from_zip.to_str().unwrap()]);
    assert_exact_length(&from_zip);
    assert_fstool_reads(&from_zip);
    check_with_7zz(&from_zip, &src);

    // tar → 7z goes through the streamed-tar repack path.
    let tar = work.path().join("in.tar");
    fstool_ok(&["repack", zip.to_str().unwrap(), tar.to_str().unwrap()]);
    let from_tar = work.path().join("from_tar.7z");
    fstool_ok(&[
        "repack",
        "-t",
        "7z",
        tar.to_str().unwrap(),
        from_tar.to_str().unwrap(),
    ]);
    assert_exact_length(&from_tar);
    assert_fstool_reads(&from_tar);
    check_with_7zz(&from_tar, &src);

    // 7z → 7z round trip (reader into writer).
    let again = work.path().join("again.7z");
    fstool_ok(&[
        "repack",
        from_tar.to_str().unwrap(),
        again.to_str().unwrap(),
    ]);
    assert_exact_length(&again);
    assert_fstool_reads(&again);
}

#[test]
fn layered_repack_to_7z() {
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    stage_tree(&src);
    let tar = work.path().join("base.tar");
    let zip = work.path().join("base.zip");
    fstool_ok(&[
        "create",
        "-t",
        "zip",
        src.to_str().unwrap(),
        "-o",
        zip.to_str().unwrap(),
    ]);
    fstool_ok(&["repack", zip.to_str().unwrap(), tar.to_str().unwrap()]);
    // A host-directory layer on top overrides one file and adds another.
    let top = work.path().join("top");
    std::fs::create_dir_all(&top).unwrap();
    std::fs::write(top.join("greeting.txt"), b"overridden\n").unwrap();
    std::fs::write(top.join("added.txt"), b"from the top layer\n").unwrap();

    let out = work.path().join("layered.7z");
    fstool_ok(&[
        "repack",
        tar.to_str().unwrap(),
        top.to_str().unwrap(),
        out.to_str().unwrap(),
    ]);
    assert_exact_length(&out);
    let a = out.to_str().unwrap();
    assert_eq!(fstool_ok(&["cat", a, "/greeting.txt"]), "overridden\n");
    assert_eq!(fstool_ok(&["cat", a, "/added.txt"]), "from the top layer\n");
    assert_eq!(
        fstool_ok(&["cat", a, "/sub/deep.txt"]),
        "nested file contents\n"
    );
    if let Some(sz) = find_7zz() {
        let t = Command::new(sz).arg("t").arg(&out).output().unwrap();
        assert!(t.status.success(), "7zz t failed on the layered archive");
    } else {
        eprintln!("skipping 7zz check: 7zz not installed");
    }
}

#[cfg(feature = "spec")]
#[test]
fn spec_builds_7z_with_options() {
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    stage_tree(&src);
    let spec = fstool::spec::Spec::parse(&format!(
        r#"
        [filesystem]
        type = "7z"
        source = "{}"

        [filesystem.options]
        solid = false
        header_compression = false
        "#,
        src.display()
    ))
    .unwrap();
    let out = work.path().join("spec.7z");
    fstool::spec::build(&spec, &out).unwrap();
    assert_exact_length(&out);
    assert_fstool_reads(&out);
    if let Some(t) = check_with_7zz(&out, &src) {
        assert_eq!(folder_count(&t), 4);
    }

    // The writer's option check applies to specs too.
    let bad = fstool::spec::Spec::parse(&format!(
        r#"
        [filesystem]
        type = "7z"
        source = "{}"

        [filesystem.options]
        level = 12
        "#,
        src.display()
    ))
    .unwrap();
    assert!(fstool::spec::build(&bad, &work.path().join("bad.7z")).is_err());
}

/// `fstool --password … ls/cat` reads the staged tree back.
fn assert_fstool_reads_with(archive: &Path, password: &str) {
    let a = archive.to_str().unwrap();
    let ls = fstool_ok(&["--password", password, "ls", a, "/sub"]);
    assert!(ls.contains("deep.txt") && ls.contains("blob.bin"), "{ls}");
    assert_eq!(
        fstool_ok(&["--password", password, "cat", a, "/greeting.txt"]),
        "hello from 7z\n"
    );
    let out = Command::new(FSTOOL)
        .args(["--password", password, "cat", a, "/sub/blob.bin"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, noise(BLOB_LEN, 7), "blob.bin differs");
}

#[cfg(feature = "sevenz-aes")]
#[test]
fn create_encrypted_7z_with_password() {
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    stage_tree(&src);
    let pw = "s3cr\u{e9}t \u{1f511}";

    // Default: contents and file names encrypted.
    let out = work.path().join("enc.7z");
    let (ok, _, err) = fstool(&[
        "create",
        "-t",
        "7z",
        src.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
        "--password",
        pw,
    ]);
    assert!(ok, "create --password failed: {err}");
    assert_exact_length(&out);
    let bytes = std::fs::read(&out).unwrap();
    let utf16: Vec<u8> = "greeting"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert!(
        !bytes.windows(utf16.len()).any(|w| w == utf16),
        "file names visible in an encrypted-header archive"
    );
    assert_fstool_reads_with(&out, pw);
    let o = out.to_str().unwrap();
    let (ok, _, err) = fstool(&["ls", o, "/"]);
    assert!(!ok && err.contains("password"), "no password: {err}");
    let (ok, _, err) = fstool(&["--password", "nope", "ls", o, "/"]);
    assert!(
        !ok && err.contains("wrong password"),
        "wrong password: {err}"
    );

    // Names in the clear, contents encrypted, behind a BCJ filter.
    let plain_hdr = work.path().join("enc-names.7z");
    let (ok, _, err) = fstool(&[
        "create",
        "-t",
        "7z",
        src.to_str().unwrap(),
        "-o",
        plain_hdr.to_str().unwrap(),
        "--password",
        pw,
        "-O",
        "encrypt_header=false,filter=bcj",
    ]);
    assert!(ok, "create encrypt_header=false failed: {err}");
    let p = plain_hdr.to_str().unwrap();
    assert!(fstool_ok(&["ls", p, "/"]).contains("greeting.txt"));
    let (ok, _, err) = fstool(&["cat", p, "/greeting.txt"]);
    assert!(!ok && err.contains("password"), "no password: {err}");
    assert_fstool_reads_with(&plain_hdr, pw);

    let Some(sz) = find_7zz() else {
        eprintln!("skipping 7zz checks: 7zz not installed");
        return;
    };
    for archive in [&out, &plain_hdr] {
        let dest = tempfile::tempdir().unwrap();
        let x = Command::new(&sz)
            .arg("x")
            .arg("-y")
            .arg(format!("-p{pw}"))
            .arg(format!("-o{}", dest.path().display()))
            .arg(archive)
            .output()
            .unwrap();
        assert!(
            x.status.success(),
            "7zz x -p failed: {}",
            String::from_utf8_lossy(&x.stderr)
        );
        for rel in ["greeting.txt", "sub/deep.txt", "sub/blob.bin", "text.log"] {
            assert_eq!(
                std::fs::read(dest.path().join(rel)).unwrap(),
                std::fs::read(src.join(rel)).unwrap(),
                "{rel} differs after 7zz x"
            );
        }
    }
}
