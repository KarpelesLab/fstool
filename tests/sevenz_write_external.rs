#![cfg(all(unix, feature = "sevenz-write"))]
//! 7z writer end-to-end validation against 7-Zip's `7zz`.
//!
//! Archives built with fstool's writer are checked with `7zz t` (CRCs,
//! structure, coder streams), then extracted with `7zz x -snl` and
//! compared with the source: contents byte for byte, names, empty files
//! and directories, symlink targets, Unix modes and mtimes.
//!
//! Encrypted archives (feature `sevenz-aes`) go through the same checks
//! with `-p<password>`; filters and atime/ctime are checked through
//! `7zz l -slt`.
//!
//! Each test returns early with `skipping: …` when `7zz` is missing.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use fstool::block::{BlockDevice, FileBackend};
use fstool::fs::archive::sevenz_write::{SevenZCompression, SevenZWriteOpts, SevenZWriterFs};
use fstool::fs::{FileMeta, FileSource, Filesystem};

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

const MTIME: u32 = 1_600_000_000;

struct FileSpec {
    path: &'static str,
    data: Vec<u8>,
    mode: u16,
}

fn fixture() -> Vec<FileSpec> {
    let f = |path, data, mode| FileSpec { path, data, mode };
    vec![
        f("etc/hostname", b"router\n".to_vec(), 0o644),
        f("etc/empty", Vec::new(), 0o600),
        f("bin/tool", noise(300_000, 1), 0o755),
        f("lib/text", b"seven zip ".repeat(50_000), 0o644),
        f("lib/readonly", b"do not touch\n".to_vec(), 0o444),
        f("deep/a/b/c/d", b"deep".to_vec(), 0o644),
        f(
            "unicode/héllo wörld €.txt",
            "ünïcödé\n".as_bytes().to_vec(),
            0o644,
        ),
    ]
}

const DIRS: &[(&str, u16)] = &[
    ("etc", 0o755),
    ("bin", 0o755),
    ("lib", 0o700),
    ("empty-dir", 0o755),
];

const LINKS: &[(&str, &str)] = &[("bin/sh", "tool"), ("etc/abs", "/etc/hostname")];

fn meta(mode: u16, mtime: u32) -> FileMeta {
    FileMeta {
        mode,
        mtime,
        ..FileMeta::default()
    }
}

fn build(img: &Path, opts: &SevenZWriteOpts, files: &[FileSpec]) -> u64 {
    let mut dev = FileBackend::create(img, 256 * 1024 * 1024).unwrap();
    let mut fs = SevenZWriterFs::format(&mut dev, opts).unwrap();
    for (i, (d, mode)) in DIRS.iter().enumerate() {
        fs.create_dir(
            &mut dev,
            Path::new(&format!("/{d}")),
            meta(*mode, MTIME + i as u32),
        )
        .unwrap();
    }
    for (i, f) in files.iter().enumerate() {
        let src = FileSource::Reader {
            reader: Box::new(std::io::Cursor::new(f.data.clone())),
            len: f.data.len() as u64,
        };
        fs.create_file(
            &mut dev,
            Path::new(&format!("/{}", f.path)),
            src,
            meta(f.mode, MTIME + 100 + i as u32),
        )
        .unwrap();
    }
    for (p, t) in LINKS {
        fs.create_symlink(
            &mut dev,
            Path::new(&format!("/{p}")),
            Path::new(t),
            meta(0o777, MTIME),
        )
        .unwrap();
    }
    fs.flush(&mut dev).unwrap();
    let len = fs.image_len().unwrap();
    dev.sync().unwrap();
    drop(dev);
    fs::OpenOptions::new()
        .write(true)
        .open(img)
        .unwrap()
        .set_len(len)
        .unwrap();
    len
}

/// Run a `7z x`. 7-Zip before 24 refuses to create a symlink with an
/// absolute target ("Dangerous link path was ignored") and exits non-zero;
/// newer ones re-root it under the output directory. Accept exactly that
/// refusal, and report whether it happened, so the caller can skip checking
/// those links; anything else must succeed.
fn extract(cmd: &mut Command) -> bool {
    let out = cmd.output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        return false;
    }
    let errors: Vec<&str> = text.lines().filter(|l| l.starts_with("ERROR")).collect();
    let only_abs_links = !errors.is_empty()
        && errors.iter().all(|l| {
            l.contains("Dangerous link path was ignored")
                && LINKS
                    .iter()
                    .any(|(p, t)| t.starts_with('/') && l.contains(p))
        });
    assert!(only_abs_links, "{cmd:?} failed:\n{text}");
    true
}

fn run(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{cmd:?} failed:\n{text}");
    text
}

/// Build, `7zz t`, `7zz x`, and compare everything with the fixture.
/// Returns the `7zz l -slt` listing for extra checks.
/// Whether `7z l -slt` lists an entry with these attribute letters and
/// Unix mode string. 7-Zip prints `Attributes = RA -r--r--r--`; p7zip pads
/// the letters with `_` (`RA_ -r--r--r--`).
fn has_attributes(list: &str, flags: &str, mode: &str) -> bool {
    list.lines().any(|l| {
        let mut it = l
            .strip_prefix("Attributes = ")
            .unwrap_or("")
            .split_whitespace();
        it.next().map(|f| f.trim_end_matches('_')) == Some(flags) && it.next() == Some(mode)
    })
}

/// The installed 7-Zip's major version, from its banner ("7-Zip 23.01 …").
fn sevenzip_major() -> Option<u32> {
    let out = Command::new(find_7zz()?).output().ok()?;
    let banner = String::from_utf8_lossy(&out.stdout);
    banner
        .split_whitespace()
        .find_map(|w| w.split_once('.').and_then(|(m, _)| m.parse().ok()))
}

fn roundtrip(opts: &SevenZWriteOpts, files: &[FileSpec]) -> Option<String> {
    let Some(sz) = find_7zz() else {
        eprintln!("skipping: 7zz not installed");
        return None;
    };
    let tmp = tempfile::tempdir().unwrap();
    let img = tmp.path().join("t.7z");
    build(&img, opts, files);

    // The next header is a kEncodedHeader (0x17) unless disabled; an
    // encrypted header always is one.
    let raw = fs::read(&img).unwrap();
    let next = u64::from_le_bytes(raw[12..20].try_into().unwrap()) as usize;
    let encoded = raw[32 + next] == 0x17;
    let hdr_enc = opts.password.is_some() && opts.encrypt_header;
    assert_eq!(encoded, opts.header_compression || hdr_enc);

    // `-p` with the right password, or an empty one (so 7zz never prompts).
    let pw = format!("-p{}", opts.password.as_deref().unwrap_or(""));

    let out = run(Command::new(&sz).arg("t").arg(&pw).arg(&img));
    assert!(out.contains("Everything is Ok"), "{out}");

    let x = tmp.path().join("x");
    let abs_skipped = extract(
        Command::new(&sz)
            .arg("x")
            .arg("-snl")
            .arg(&pw)
            .arg(format!("-o{}", x.display()))
            .arg(&img),
    );

    for f in files {
        let p = x.join(f.path);
        assert_eq!(fs::read(&p).unwrap(), f.data, "{}", f.path);
        let md = fs::symlink_metadata(&p).unwrap();
        assert!(md.is_file(), "{}", f.path);
        assert_eq!(
            md.permissions().mode() & 0o7777,
            u32::from(f.mode),
            "{}",
            f.path
        );
    }
    for (i, f) in files.iter().enumerate() {
        let md = fs::symlink_metadata(x.join(f.path)).unwrap();
        assert_eq!(md.mtime(), i64::from(MTIME + 100 + i as u32), "{}", f.path);
    }
    for (d, mode) in DIRS {
        let md = fs::symlink_metadata(x.join(d)).unwrap();
        assert!(md.is_dir(), "{d}");
        assert_eq!(md.permissions().mode() & 0o7777, u32::from(*mode), "{d}");
    }
    assert_eq!(fs::read_dir(x.join("empty-dir")).unwrap().count(), 0);
    for (p, t) in LINKS {
        if abs_skipped && t.starts_with('/') {
            continue;
        }
        let md = fs::symlink_metadata(x.join(p)).unwrap();
        assert!(md.file_type().is_symlink(), "{p}");
        // 7-Zip re-roots absolute targets under the output directory.
        if !t.starts_with('/') {
            assert_eq!(fs::read_link(x.join(p)).unwrap(), Path::new(t), "{p}");
        }
    }
    // The stored data of a link is its target, absolute ones included.
    for (p, t) in LINKS {
        let out = Command::new(&sz)
            .arg("e")
            .arg("-so")
            .arg(&pw)
            .arg(&img)
            .arg(p)
            .output()
            .unwrap();
        assert!(out.status.success(), "{p}");
        assert_eq!(out.stdout, t.as_bytes(), "{p}");
    }
    Some(run(Command::new(&sz)
        .arg("l")
        .arg("-slt")
        .arg(&pw)
        .arg(&img)))
}

#[test]
fn default_lzma2_solid_encoded_header() {
    let Some(list) = roundtrip(&SevenZWriteOpts::default(), &fixture()) else {
        return;
    };
    assert!(list.contains("Method = LZMA2:"), "{list}");
    assert!(list.contains("Solid = +"), "{list}");
    // One solid block: every stream lives in block 0.
    assert!(!list.contains("Block = 1"), "{list}");
    assert!(has_attributes(&list, "A", "lrwxrwxrwx"), "{list}");
    assert!(has_attributes(&list, "RA", "-r--r--r--"), "{list}");
    assert!(list.contains("Path = empty-dir"), "{list}");
}

#[test]
fn copy_plain_header() {
    let mut opts = SevenZWriteOpts::default();
    opts.compression = SevenZCompression::Copy;
    opts.header_compression = false;
    let Some(list) = roundtrip(&opts, &fixture()) else {
        return;
    };
    assert!(list.contains("Method = Copy"), "{list}");
}

#[test]
fn copy_encoded_header_non_solid() {
    let mut opts = SevenZWriteOpts::default();
    opts.compression = SevenZCompression::Copy;
    opts.solid = false;
    roundtrip(&opts, &fixture());
}

#[test]
fn lzma2_non_solid() {
    let mut opts = SevenZWriteOpts::default();
    opts.solid = false;
    let Some(list) = roundtrip(&opts, &fixture()) else {
        return;
    };
    assert!(list.contains("Block = 3"), "{list}");
}

#[test]
fn lzma2_solid_size_limit() {
    let mut opts = SevenZWriteOpts::default();
    opts.solid_size = Some(100_000);
    let Some(list) = roundtrip(&opts, &fixture()) else {
        return;
    };
    assert!(list.contains("Block = 1"), "{list}");
}

/// Repeats further back than the window: 5 MiB of noise followed by a
/// copy of its first MiB. A match reaching 5 MiB back would exceed the
/// advertised 4 MiB dictionary and fail to decode.
#[test]
fn lzma2_beyond_dictionary() {
    let mut big = noise(5 << 20, 7);
    big.extend_from_within(..1 << 20);
    big.extend_from_within(4 << 20..5 << 20);
    let files = vec![FileSpec {
        path: "big",
        data: big,
        mode: 0o644,
    }];
    roundtrip(&SevenZWriteOpts::default(), &files);
}

/// A small dictionary is advertised as such, and 7-Zip decodes with it.
#[test]
fn lzma2_small_dictionary() {
    let mut opts = SevenZWriteOpts::default();
    opts.dict_size = Some(64 << 10);
    let mut data = noise(100_000, 3);
    data.extend_from_within(..100_000);
    let mut files = fixture();
    files.push(FileSpec {
        path: "repeat",
        data,
        mode: 0o644,
    });
    let Some(list) = roundtrip(&opts, &files) else {
        return;
    };
    // 7-Zip prints the dictionary as log2: 64 KiB is `16`.
    assert!(list.contains("Method = LZMA2:16"), "{list}");
}

/// A dictionary over 4 MiB finds a repeat 5 MiB back: the second copy
/// costs next to nothing, and 7-Zip decodes it.
#[test]
fn lzma2_large_dictionary() {
    let mut opts = SevenZWriteOpts::default();
    opts.dict_size = Some(8 << 20);
    let mut data = noise(5 << 20, 7);
    data.extend_from_within(..5 << 20);
    let files = vec![FileSpec {
        path: "repeat",
        data,
        mode: 0o644,
    }];
    let Some(list) = roundtrip(&opts, &files) else {
        return;
    };
    assert!(list.contains("Method = LZMA2:23"), "{list}");
    let packed: u64 = list
        .lines()
        .find_map(|l| l.strip_prefix("Packed Size = "))
        .and_then(|v| v.trim().parse().ok())
        .expect("packed size listed");
    assert!(packed < 6 << 20, "packed {packed}");
}

/// Only empty-stream entries: no MainStreamsInfo at all.
#[test]
fn only_empty_entries() {
    roundtrip(
        &SevenZWriteOpts::default(),
        &[FileSpec {
            path: "nothing",
            data: Vec::new(),
            mode: 0o644,
        }],
    );
}

/// A writer that got no entries still produces an archive 7-Zip opens.
#[test]
fn empty_archive() {
    let Some(sz) = find_7zz() else {
        eprintln!("skipping: 7zz not installed");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let img = tmp.path().join("e.7z");
    let mut dev = FileBackend::create(&img, 1 << 20).unwrap();
    let mut fs = SevenZWriterFs::format(&mut dev, &SevenZWriteOpts::default()).unwrap();
    fs.flush(&mut dev).unwrap();
    let len = fs.image_len().unwrap();
    drop(dev);
    fs::OpenOptions::new()
        .write(true)
        .open(&img)
        .unwrap()
        .set_len(len)
        .unwrap();
    run(Command::new(&sz).arg("t").arg(&img));
}

// ─── filters ───────────────────────────────────────────────────────────

/// The fixture plus some real machine code (the test binary itself).
fn fixture_with_code() -> Vec<FileSpec> {
    let mut files = fixture();
    let mut exe = fs::read(std::env::current_exe().unwrap()).unwrap();
    exe.truncate(1 << 20);
    files.push(FileSpec {
        path: "bin/code",
        data: exe,
        mode: 0o755,
    });
    files
}

/// Every filter, chained in front of LZMA2 as `-mf=` does, round trips
/// through 7zz and is listed under 7-Zip's name for it.
#[test]
fn filters_roundtrip() {
    use fstool::fs::archive::sevenz_write::SevenZFilter;
    let files = fixture_with_code();
    for (filter, name) in [
        (SevenZFilter::X86, "BCJ LZMA2"),
        (SevenZFilter::Arm, "ARM LZMA2"),
        (SevenZFilter::ArmThumb, "ARMT LZMA2"),
        (SevenZFilter::Arm64, "ARM64 LZMA2"),
        (SevenZFilter::Ppc, "PPC LZMA2"),
        (SevenZFilter::Sparc, "SPARC LZMA2"),
        (SevenZFilter::Ia64, "IA64 LZMA2"),
        (SevenZFilter::RiscV, "RISCV LZMA2"),
        (SevenZFilter::Delta(4), "Delta:4 LZMA2"),
        (SevenZFilter::Delta(256), "Delta:256 LZMA2"),
    ] {
        // ARM64 arrived in 7-Zip 23, RISC-V in 24 (p7zip 17 has neither).
        let since = match filter {
            SevenZFilter::Arm64 => 23,
            SevenZFilter::RiscV => 24,
            _ => 0,
        };
        if sevenzip_major().is_some_and(|v| v < since) {
            eprintln!("skipping {filter:?}: 7-Zip older than {since}");
            continue;
        }
        let mut opts = SevenZWriteOpts::default();
        opts.filter = filter;
        let Some(list) = roundtrip(&opts, &files) else {
            return;
        };
        assert!(
            list.contains(&format!("Method = {name}")),
            "{filter:?}\n{list}"
        );
    }
}

/// A filter in front of Copy, one folder per file.
#[test]
fn filter_copy_non_solid() {
    use fstool::fs::archive::sevenz_write::SevenZFilter;
    let mut opts = SevenZWriteOpts::default();
    opts.filter = SevenZFilter::X86;
    opts.compression = SevenZCompression::Copy;
    opts.solid = false;
    let Some(list) = roundtrip(&opts, &fixture_with_code()) else {
        return;
    };
    assert!(list.contains("Method = BCJ Copy"), "{list}");
}

// ─── times ─────────────────────────────────────────────────────────────

/// kCTime / kATime are written for the entries that have them (partly
/// defined vectors included) and shown by `7zz l -slt`.
#[test]
fn atime_ctime() {
    let Some(sz) = find_7zz() else {
        eprintln!("skipping: 7zz not installed");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let img = tmp.path().join("t.7z");
    let mut dev = FileBackend::create(&img, 1 << 20).unwrap();
    let mut fs = SevenZWriterFs::format(&mut dev, &SevenZWriteOpts::default()).unwrap();
    let with = FileMeta {
        mode: 0o644,
        mtime: 1_600_000_000, // 2020-09-13 12:26:40 UTC
        atime: 1_600_000_500, // 2020-09-13 12:35:00
        ctime: 1_500_000_000, // 2017-07-14 02:40:00
        ..FileMeta::default()
    };
    let without = FileMeta {
        mode: 0o644,
        mtime: 1_600_000_000,
        ..FileMeta::default()
    };
    for (p, m) in [("/with", with), ("/without", without)] {
        let src = FileSource::Reader {
            reader: Box::new(std::io::Cursor::new(b"data".to_vec())),
            len: 4,
        };
        fs.create_file(&mut dev, Path::new(p), src, m).unwrap();
    }
    fs.flush(&mut dev).unwrap();
    let len = fs.image_len().unwrap();
    drop(dev);
    fs::OpenOptions::new()
        .write(true)
        .open(&img)
        .unwrap()
        .set_len(len)
        .unwrap();
    run(Command::new(&sz).arg("t").arg(&img));
    let list = run(Command::new(&sz)
        .env("TZ", "UTC")
        .arg("l")
        .arg("-slt")
        .arg(&img));
    let entry = |name: &str| {
        let at = list.find(&format!("Path = {name}\n")).unwrap();
        let rest = &list[at..];
        rest[..rest.find("\n\n").unwrap_or(rest.len())].to_string()
    };
    let w = entry("with");
    assert!(w.contains("Modified = 2020-09-13 12:26:40"), "{w}");
    assert!(w.contains("Accessed = 2020-09-13 12:35:00"), "{w}");
    assert!(w.contains("Created = 2017-07-14 02:40:00"), "{w}");
    let wo = entry("without");
    assert!(wo.contains("Modified = 2020-09-13 12:26:40"), "{wo}");
    assert!(!wo.contains("Accessed = 2"), "{wo}");
    assert!(!wo.contains("Created = 2"), "{wo}");
}

// ─── encryption ────────────────────────────────────────────────────────

/// Without `sevenz-aes`, asking for a password is a clean `Unsupported`.
#[cfg(not(feature = "sevenz-aes"))]
#[test]
fn password_needs_sevenz_aes() {
    let tmp = tempfile::tempdir().unwrap();
    let mut dev = FileBackend::create(tmp.path().join("t.7z"), 1 << 20).unwrap();
    let mut opts = SevenZWriteOpts::default();
    opts.password = Some("pw".into());
    let e = SevenZWriterFs::format(&mut dev, &opts).err().unwrap();
    assert!(matches!(e, fstool::Error::Unsupported(_)), "{e:?}");
}

#[cfg(feature = "sevenz-aes")]
mod encrypted {
    use super::*;

    fn encrypted(password: &str) -> SevenZWriteOpts {
        let mut o = SevenZWriteOpts::default();
        o.password = Some(password.into());
        o
    }

    /// Build the fixture, then run 7zz `cmd` on it with an arbitrary `-p`.
    /// Returns (success, output, archive bytes).
    fn sevenzip_with(opts: &SevenZWriteOpts, cmd: &str, pw: &str) -> (bool, String, Vec<u8>) {
        let sz = find_7zz().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let img = tmp.path().join("t.7z");
        build(&img, opts, &fixture());
        let out = Command::new(&sz)
            .arg(cmd)
            .arg(format!("-p{pw}"))
            .arg(&img)
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text, fs::read(&img).unwrap())
    }

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// Default with a password: solid LZMA2 folders behind 7zAES and an
    /// encrypted, LZMA-packed header (`-mhe=on`).
    #[test]
    fn lzma2_solid_encrypted_header() {
        let opts = encrypted("Secret123");
        let Some(list) = roundtrip(&opts, &fixture()) else {
            return;
        };
        assert!(list.contains("7zAES:19"), "{list}");
        assert!(list.contains("Encrypted = +"), "{list}");
        assert!(list.contains("Solid = +"), "{list}");

        // Neither no password nor a wrong one opens the header, and the
        // names are nowhere in the file.
        let name = utf16("hostname");
        for pw in ["", "secret123"] {
            let (ok, text, raw) = sevenzip_with(&opts, "l", pw);
            assert!(!ok, "7zz l -p{pw:?} listed an encrypted header:\n{text}");
            assert!(!raw.windows(name.len()).any(|w| w == name));
        }
    }

    /// Encrypted data, plain (LZMA-packed) header: the listing needs no
    /// password, testing the data does.
    #[test]
    fn plain_header() {
        let mut opts = encrypted("Secret123");
        opts.encrypt_header = false;
        let Some(list) = roundtrip(&opts, &fixture()) else {
            return;
        };
        assert!(list.contains("7zAES"), "{list}");
        let (ok, text, _) = sevenzip_with(&opts, "l", "");
        assert!(ok && text.contains("etc/hostname"), "{text}");
        let (ok, text, _) = sevenzip_with(&opts, "t", "wrong");
        assert!(!ok, "7zz t with a wrong password passed:\n{text}");
    }

    /// Encrypted header without LZMA: a lone 7zAES coder over the header.
    #[test]
    fn encrypted_uncompressed_header() {
        let mut opts = encrypted("Secret123");
        opts.header_compression = false;
        if roundtrip(&opts, &fixture()).is_none() {
            return;
        }
        let (ok, text, _) = sevenzip_with(&opts, "l", "");
        assert!(!ok, "{text}");
    }

    /// A non-BMP password (UTF-16 surrogate pair), Copy, one folder per
    /// file — every folder gets its own IV under the shared key.
    #[test]
    fn unicode_password_copy_non_solid() {
        let mut opts = encrypted("pä€🔑 x");
        opts.compression = SevenZCompression::Copy;
        opts.solid = false;
        let Some(list) = roundtrip(&opts, &fixture()) else {
            return;
        };
        assert!(list.contains("Method = Copy 7zAES:19"), "{list}");
        assert!(list.contains("Block = 3"), "{list}");
    }

    /// Filter + LZMA2 + AES, split solid folders.
    #[test]
    fn filter_and_solid_size() {
        use fstool::fs::archive::sevenz_write::SevenZFilter;
        let mut opts = encrypted("Secret123");
        opts.filter = SevenZFilter::X86;
        opts.solid_size = Some(100_000);
        let Some(list) = roundtrip(&opts, &fixture_with_code()) else {
            return;
        };
        assert!(list.contains("BCJ LZMA2:"), "{list}");
        assert!(list.contains("7zAES:19"), "{list}");
        assert!(list.contains("Block = 1"), "{list}");
    }
}
