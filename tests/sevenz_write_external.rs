#![cfg(all(unix, feature = "sevenz-write"))]
//! 7z writer end-to-end validation against 7-Zip's `7zz`.
//!
//! Archives built with fstool's writer are checked with `7zz t` (CRCs,
//! structure, coder streams), then extracted with `7zz x -snl` and
//! compared with the source: contents byte for byte, names, empty files
//! and directories, symlink targets, Unix modes and mtimes.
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
fn roundtrip(opts: &SevenZWriteOpts, files: &[FileSpec]) -> Option<String> {
    let Some(sz) = find_7zz() else {
        eprintln!("skipping: 7zz not installed");
        return None;
    };
    let tmp = tempfile::tempdir().unwrap();
    let img = tmp.path().join("t.7z");
    build(&img, opts, files);

    // The next header is a kEncodedHeader (0x17) unless disabled.
    let raw = fs::read(&img).unwrap();
    let next = u64::from_le_bytes(raw[12..20].try_into().unwrap()) as usize;
    let encoded = raw[32 + next] == 0x17;
    assert_eq!(encoded, opts.header_compression);

    let out = run(Command::new(&sz).arg("t").arg(&img));
    assert!(out.contains("Everything is Ok"), "{out}");

    let x = tmp.path().join("x");
    run(Command::new(&sz)
        .arg("x")
        .arg("-snl")
        .arg(format!("-o{}", x.display()))
        .arg(&img));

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
            .arg(&img)
            .arg(p)
            .output()
            .unwrap();
        assert!(out.status.success(), "{p}");
        assert_eq!(out.stdout, t.as_bytes(), "{p}");
    }
    Some(run(Command::new(&sz).arg("l").arg("-slt").arg(&img)))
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
    assert!(list.contains("Attributes = A lrwxrwxrwx"), "{list}");
    assert!(list.contains("Attributes = RA -r--r--r--"), "{list}");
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

/// A small dictionary resets the window every `dict_size` bytes and is
/// advertised as such.
#[test]
fn lzma2_small_dictionary() {
    let mut opts = SevenZWriteOpts::default();
    opts.dict_size = 64 << 10;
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
