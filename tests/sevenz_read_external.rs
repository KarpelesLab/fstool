//! Cross-check of the 7z reader against archives written by 7-Zip itself:
//! for each coder setup a real-world `.7z` uses (LZMA2, LZMA, BZip2,
//! Deflate, PPMd, the branch filters, Delta, BCJ2, solid and non-solid),
//! build an archive with `7zz` / `7z` and check that `fstool ls` / `fstool
//! cat` reproduce every member byte for byte. With `sevenz-aes`, the same
//! for password-protected archives (`-p`, with and without `-mhe=on`) read
//! via `fstool --password`. And metadata: `fstool repack` of a `7zz a -snl`
//! archive to tar keeps symlinks, modes and mtimes (checked with `tar tvf`).
//!
//! Skips (prints `skipping: …` and passes) when 7-Zip is not installed.

// Drives the `fstool` binary, which only exists with the `cli` feature.
#![cfg(all(feature = "cli", feature = "sevenz"))]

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

/// Pseudo machine code: x86 / ARM64 / ARM / PPC / SPARC / RISC-V branch
/// patterns between filler words, so every branch filter has work to do.
fn synth_code(n: usize) -> Vec<u8> {
    let mut s: u32 = 0x2468_ACE1;
    let mut next = || {
        s = s.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        s >> 8
    };
    let mut out = Vec::with_capacity(n + 8);
    while out.len() < n {
        let v = next();
        match next() % 10 {
            0 => {
                out.push(0xE8);
                out.extend_from_slice(&(v % 65536).to_le_bytes());
            }
            1 => {
                out.push(0xE9);
                out.extend_from_slice(&(v % 65536).to_le_bytes());
            }
            2 => {
                out.extend_from_slice(&[0x0F, 0x84]);
                out.extend_from_slice(&(v % 65536).to_le_bytes());
            }
            3 => out.extend_from_slice(&(0x9400_0000 | (v & 0xFFF)).to_le_bytes()),
            4 => out.extend_from_slice(&(0xEB00_0000 | (v & 0xFFF)).to_le_bytes()),
            5 => out.extend_from_slice(&(0x4800_0001 | ((v & 0xFFF) << 2)).to_be_bytes()),
            6 => out.extend_from_slice(&(0x4000_0000 | (v & 0xFFF)).to_be_bytes()),
            7 => out.extend_from_slice(&(0x0000_00EF | ((v & 0xFFF) << 21)).to_le_bytes()),
            _ => out.extend((0..4).map(|i| 0x41 + ((v >> (4 * i)) & 15) as u8)),
        }
    }
    out.truncate(n);
    out
}

/// Pseudo text, a bit over 1 MiB so 7-Zip keeps a 1 MiB PPMd model
/// instead of shrinking it to the input size.
fn synth_text(n: usize) -> Vec<u8> {
    const WORDS: [&str; 12] = [
        "lorem", "ipsum", "dolor", "sit", "amet", "seven", "zip", "folder", "coder", "stream",
        "bind", "pair",
    ];
    let mut s: u32 = 7;
    let mut out = Vec::with_capacity(n + 16);
    while out.len() < n {
        s = s.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        out.extend_from_slice(WORDS[(s >> 16) as usize % WORDS.len()].as_bytes());
        out.push(if (s >> 8).is_multiple_of(11) {
            b'\n'
        } else {
            b' '
        });
    }
    out.truncate(n);
    out
}

fn stage(root: &Path) -> Vec<(&'static str, Vec<u8>)> {
    let files = vec![
        ("hello.txt", b"Hello, 7-Zip!\n".repeat(4)),
        ("code.bin", synth_code(200_000)),
        ("sub/words.txt", synth_text(1_100_000)),
    ];
    for (name, data) in &files {
        let p = root.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }
    files
}

#[test]
fn sevenz_reader_matches_7zip_archives() {
    let Some(tool) = ["7zz", "7z"].into_iter().find(|t| which(t)) else {
        eprintln!("skipping: 7-Zip not installed");
        return;
    };
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    let files = stage(&src);

    let setups: &[(&str, &[&str])] = &[
        ("lzma2", &["-m0=lzma2"]),
        ("lzma2-nonsolid", &["-m0=lzma2", "-ms=off"]),
        ("lzma2-mt-chunks", &["-m0=lzma2:d=64k:c=64k", "-mmt=4"]),
        ("lzma", &["-m0=lzma"]),
        ("bzip2", &["-m0=bzip2"]),
        ("deflate", &["-m0=deflate"]),
        ("ppmd", &["-m0=PPMd:mem=1m:o=8"]),
        ("copy", &["-m0=copy"]),
        ("bcj", &["-mf=BCJ", "-m0=lzma2"]),
        ("bcj2", &["-mf=BCJ2"]),
        ("arm64", &["-mf=ARM64", "-m0=lzma2"]),
        ("arm", &["-mf=ARM", "-m0=lzma2"]),
        ("armt", &["-mf=ARMT", "-m0=lzma2"]),
        ("ppc", &["-mf=PPC", "-m0=lzma2"]),
        ("sparc", &["-mf=SPARC", "-m0=lzma2"]),
        ("ia64", &["-mf=IA64", "-m0=lzma2"]),
        ("riscv", &["-mf=RISCV", "-m0=lzma2"]),
        ("delta", &["-mf=Delta:4", "-m0=lzma2"]),
        ("bcj-lzma", &["-mf=BCJ", "-m0=lzma"]),
        ("ultra", &["-mx=9"]),
    ];
    for (label, args) in setups {
        let arc = work.path().join(format!("{label}.7z"));
        let out = Command::new(tool)
            .args(["a", "-t7z", "-bso0", "-bsp0"])
            .args(*args)
            .arg(&arc)
            .arg(".")
            .current_dir(&src)
            .output()
            .expect("spawn 7-Zip");
        if !out.status.success() {
            // An older 7-Zip may not know a filter (RISCV, ARM64).
            eprintln!(
                "skipping {label}: 7-Zip refused: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
            continue;
        }
        let ls = Command::new(FSTOOL)
            .args(["ls", arc.to_str().unwrap(), "/"])
            .output()
            .unwrap();
        assert!(
            ls.status.success(),
            "{label}: ls failed: {}",
            String::from_utf8_lossy(&ls.stderr)
        );
        for (name, data) in &files {
            let cat = Command::new(FSTOOL)
                .args(["cat", arc.to_str().unwrap(), &format!("/{name}")])
                .output()
                .unwrap();
            assert!(
                cat.status.success(),
                "{label}: cat {name} failed: {}",
                String::from_utf8_lossy(&cat.stderr)
            );
            assert!(cat.stdout == *data, "{label}: {name} differs");
        }
    }
}

/// Run `fstool [--password pw] <args>`.
#[cfg(feature = "sevenz-aes")]
fn fstool(password: Option<&str>, args: &[&str]) -> std::process::Output {
    let mut cmd = Command::new(FSTOOL);
    if let Some(pw) = password {
        cmd.args(["--password", pw]);
    }
    cmd.args(args).output().unwrap()
}

/// Encrypted archives (`7zz a -p…`), with and without encrypted headers:
/// the right `--password` reproduces every member, no password and a
/// wrong one fail with "password is required" / "wrong password".
#[cfg(feature = "sevenz-aes")]
#[test]
fn sevenz_reader_decrypts_7zip_archives() {
    let Some(tool) = ["7zz", "7z"].into_iter().find(|t| which(t)) else {
        eprintln!("skipping: 7-Zip not installed");
        return;
    };
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    let files = stage(&src);
    const PW: &str = "S3cret pass";

    // (label, 7-Zip switches, headers encrypted)
    let setups: &[(&str, &[&str], bool)] = &[
        ("aes-lzma2", &["-m0=lzma2", "-ms=off", "-mhe=off"], false),
        ("aes-lzma2-hdr", &["-m0=lzma2", "-ms=off", "-mhe=on"], true),
        ("aes-solid-hdr", &["-m0=lzma2", "-ms=on", "-mhe=on"], true),
        (
            "aes-bcj-lzma2-hdr",
            &["-mf=BCJ", "-m0=lzma2", "-mhe=on"],
            true,
        ),
        ("aes-bcj2", &["-mf=BCJ2", "-mhe=off"], false),
        ("aes-copy-hdr", &["-m0=copy", "-mhe=on"], true),
    ];
    for &(label, args, enc_header) in setups {
        let arc = work.path().join(format!("{label}.7z"));
        let out = Command::new(tool)
            .args(["a", "-t7z", "-bso0", "-bsp0"])
            .arg(format!("-p{PW}"))
            .args(args)
            .arg(&arc)
            .arg(".")
            .current_dir(&src)
            .output()
            .expect("spawn 7-Zip");
        assert!(
            out.status.success(),
            "{label}: 7-Zip failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let arc = arc.to_str().unwrap();

        let ls = fstool(Some(PW), &["ls", arc, "/"]);
        assert!(
            ls.status.success(),
            "{label}: ls failed: {}",
            String::from_utf8_lossy(&ls.stderr)
        );
        for (name, data) in &files {
            let cat = fstool(Some(PW), &["cat", arc, &format!("/{name}")]);
            assert!(
                cat.status.success(),
                "{label}: cat {name} failed: {}",
                String::from_utf8_lossy(&cat.stderr)
            );
            assert!(cat.stdout == *data, "{label}: {name} differs");
        }

        // No password: encrypted headers refuse to open; plain headers
        // list, but the data does not read.
        let ls = fstool(None, &["ls", arc, "/"]);
        assert_eq!(
            ls.status.success(),
            !enc_header,
            "{label}: ls without password"
        );
        let cat = fstool(None, &["cat", arc, "/hello.txt"]);
        assert!(!cat.status.success(), "{label}: cat without password");
        let err = String::from_utf8_lossy(&cat.stderr);
        assert!(err.contains("password is required"), "{label}: {err}");
        if enc_header {
            assert!(err.contains("headers are encrypted"), "{label}: {err}");
        }

        // Wrong password.
        let cat = fstool(Some("wrong"), &["cat", arc, "/hello.txt"]);
        assert!(!cat.status.success(), "{label}: cat with a wrong password");
        let err = String::from_utf8_lossy(&cat.stderr);
        assert!(err.contains("wrong password"), "{label}: {err}");
    }
}

/// Metadata survives `fstool repack x.7z out.tar`: a tree with a symlink,
/// a read-only file, an empty directory and fixed mtimes, archived by
/// `7zz a -snl`, comes out of the tar (as `tar tvf` lists it) with the
/// same link target, modes and mtimes.
#[cfg(unix)]
#[test]
fn sevenz_metadata_survives_repack_to_tar() {
    let Some(tool) = ["7zz", "7z"].into_iter().find(|t| which(t)) else {
        eprintln!("skipping: 7-Zip not installed");
        return;
    };
    if !which("tar") || !which("touch") {
        eprintln!("skipping: tar / touch not installed");
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    std::fs::create_dir_all(src.join("dir/empty")).unwrap();
    std::fs::write(src.join("dir/file.txt"), b"hello metadata\n").unwrap();
    std::fs::write(src.join("ro.txt"), b"read only\n").unwrap();
    std::os::unix::fs::symlink("dir/file.txt", src.join("link")).unwrap();
    let sh = |script: &str| {
        let out = Command::new("sh")
            .arg("-c")
            .arg(script)
            .current_dir(&src)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{script}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    sh("chmod 0640 dir/file.txt && chmod 0444 ro.txt");
    // POSIX `touch -t` under TZ=UTC: BSD touch (macOS) rejects GNU's
    // free-form `-d` dates.
    sh("TZ=UTC touch -h -t 200102030405.06 dir/file.txt ro.txt link dir/empty");
    sh("TZ=UTC touch -t 199912312359.58 dir");

    let arc = work.path().join("meta.7z");
    let out = Command::new(tool)
        .args(["a", "-t7z", "-bso0", "-bsp0", "-snl"])
        .arg(&arc)
        .args(["dir", "ro.txt", "link"])
        .current_dir(&src)
        .output()
        .expect("spawn 7-Zip");
    assert!(
        out.status.success(),
        "7-Zip failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // p7zip 17.05 accepts -snl but stores a regular file containing the
    // target. Ask the independent extractor which fixture it produced
    // and require the tar to preserve that exact type and content.
    let extracted = work.path().join("extracted");
    std::fs::create_dir(&extracted).unwrap();
    let result = Command::new(tool)
        .arg("x")
        .arg(&arc)
        .current_dir(&extracted)
        .output()
        .unwrap();
    assert!(result.status.success(), "fixture extraction: {result:?}");
    let fixture = extracted.join("link");
    let symlink = std::fs::symlink_metadata(&fixture).unwrap().is_symlink();

    let tar = work.path().join("out.tar");
    let out = Command::new(FSTOOL)
        .arg("repack")
        .arg(&arc)
        .arg(&tar)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "repack failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new("tar")
        .arg("tvf")
        .arg(&tar)
        .arg("--full-time")
        .env("TZ", "UTC")
        .output()
        .unwrap();
    if !out.status.success() {
        // A tar without `--full-time` (not GNU tar): nothing to compare.
        eprintln!(
            "skipping: tar tvf --full-time failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    let listing = String::from_utf8_lossy(&out.stdout);
    let line = |name: &str| {
        listing
            .lines()
            .find(|l| match l.split_once(" -> ") {
                // A symlink line: match its name, not its target.
                Some((head, _)) => head.ends_with(&format!(" {name}")),
                None => l.ends_with(&format!(" {name}")) || l.ends_with(&format!(" {name}/")),
            })
            .unwrap_or_else(|| panic!("{name} missing from:\n{listing}"))
            .to_owned()
    };
    const T: &str = "2001-02-03 04:05:06";
    let l = line("link");
    if symlink {
        assert!(
            l.starts_with('l') && l.contains("link -> dir/file.txt"),
            "{l}"
        );
    } else {
        assert!(l.starts_with('-'), "{l}");
        let data = Command::new("tar")
            .arg("xOf")
            .arg(&tar)
            .arg("link")
            .output()
            .unwrap();
        assert!(data.status.success());
        assert_eq!(data.stdout, std::fs::read(fixture).unwrap());
    }
    assert!(l.contains(T), "{l}");
    let l = line("dir/file.txt");
    assert!(l.starts_with("-rw-r-----") && l.contains(T), "{l}");
    let l = line("ro.txt");
    assert!(l.starts_with("-r--r--r--") && l.contains(T), "{l}");
    let l = line("dir/empty");
    assert!(l.starts_with('d') && l.contains(T), "{l}");
    let l = line("dir");
    assert!(
        l.starts_with("drwx") && l.contains("1999-12-31 23:59:58"),
        "{l}"
    );
}
