//! Cross-check of the 7z reader against archives written by 7-Zip itself:
//! for each coder setup a real-world `.7z` uses (LZMA2, LZMA, BZip2,
//! Deflate, PPMd, the branch filters, Delta, BCJ2, solid and non-solid),
//! build an archive with `7zz` / `7z` and check that `fstool ls` / `fstool
//! cat` reproduce every member byte for byte.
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
