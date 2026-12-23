//! Shared by the APFS and HFS+ external tests: a volume that macOS
//! itself formatted (`hdiutil`) and filled with files it compressed
//! (`ditto`), so the crate's decmpfs readers are checked against what
//! the system really writes rather than against fixtures of our own.
//!
//! Two kinds of file go in:
//!
//! * content generated here, copied with `ditto --hfsCompression`, which
//!   compresses it the way the running macOS does today (LZVN in the
//!   resource fork, type 8, on macOS 26);
//! * files the system already keeps compressed (man pages, tools, the
//!   Command Line Tools' headers), copied with `ditto
//!   --preserveHFSCompression`, which keeps their compression type. They
//!   are where the other types come from: 7 (LZVN inline), 9 (stored
//!   inline), 4 (zlib). Which of them exist depends on the machine.
//!
//! The decmpfs type macOS reports for each copy is recorded while the
//! volume is mounted, so a test can tell which types it exercised.

use std::ffi::{CString, c_char, c_int, c_void};
use std::os::darwin::fs::MetadataExt;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// `UF_COMPRESSED` in `st_flags`.
const UF_COMPRESSED: u32 = 0x20;
/// `getxattr` option that shows `com.apple.decmpfs`, otherwise hidden.
const XATTR_SHOWCOMPRESSION: c_int = 0x20;

unsafe extern "C" {
    fn getxattr(
        path: *const c_char,
        name: *const c_char,
        value: *mut c_void,
        size: usize,
        position: u32,
        options: c_int,
    ) -> isize;
}

/// The decmpfs compression type macOS reports for `path`: `None` for a
/// file that is not compressed (or cannot be examined).
pub fn native_type(path: &Path) -> Option<u32> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.st_flags() & UF_COMPRESSED == 0 {
        return None;
    }
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut buf = vec![0u8; 64 * 1024];
    // SAFETY: both strings are NUL-terminated and `buf` is writable for
    // the `buf.len()` bytes passed as its size.
    let n = unsafe {
        getxattr(
            c_path.as_ptr(),
            c"com.apple.decmpfs".as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            0,
            XATTR_SHOWCOMPRESSION,
        )
    };
    if n < 16 || &buf[..4] != b"fpmc" {
        return None;
    }
    Some(u32::from_le_bytes(buf[4..8].try_into().unwrap()))
}

/// One file on the volume.
pub struct Sample {
    /// Its name in the volume's root directory.
    pub name: String,
    /// What it must read back as.
    pub bytes: Vec<u8>,
    /// The decmpfs type macOS gave it, `None` when it left it alone.
    pub native_type: Option<u32>,
    /// Where it was copied from, for a system file.
    pub origin: Option<PathBuf>,
}

/// A detached image and what is on it.
pub struct Volume {
    /// Keeps the image alive.
    pub _dir: tempfile::TempDir,
    pub image: PathBuf,
    pub samples: Vec<Sample>,
}

impl Volume {
    /// The sample called `name`.
    pub fn sample(&self, name: &str) -> &Sample {
        self.samples
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("no sample {name}"))
    }
}

/// Deterministic pseudo-random bytes: incompressible.
fn noise(len: usize, mut seed: u32) -> Vec<u8> {
    (0..len)
        .map(|_| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 24) as u8
        })
        .collect()
}

/// The generated files: every shape the compressor treats differently.
pub fn generated() -> Vec<(&'static str, Vec<u8>)> {
    let text =
        |len: usize| -> Vec<u8> { b"compress me ".iter().copied().cycle().take(len).collect() };
    // Hex of noise: compresses to about half, so the compressed blocks
    // are large and the resource fork spans many filesystem blocks.
    let hex: Vec<u8> = noise(150_000, 0x2545_f491)
        .iter()
        .flat_map(|b| format!("{b:02x}").into_bytes())
        .collect();
    // A block of noise, then zeros, then noise again: the first 64 KiB
    // block cannot shrink and is stored as is.
    let mut mixed = noise(65_536, 7);
    mixed.extend_from_slice(&[0u8; 100_000]);
    mixed.extend_from_slice(&noise(30_000, 11));
    vec![
        ("empty", Vec::new()),
        ("tiny.txt", b"twenty bytes of text".to_vec()),
        ("mid.txt", text(20_000)),
        ("block.txt", text(65_536)),
        ("multi.txt", text(480_000)),
        ("hex.txt", hex),
        ("zeros.bin", vec![0u8; 1_000_000]),
        ("mixed.bin", mixed),
        ("noise.bin", noise(200_000, 3)),
    ]
}

/// Directories searched for files the system keeps compressed.
const SYSTEM_ROOTS: &[&str] = &[
    "/usr/share/man/man5",
    "/usr/share/man/man1",
    "/usr/bin",
    "/Library/Developer/CommandLineTools/usr/lib/clang",
    "/Applications/Xcode.app/Contents/Developer/usr/bin",
];
/// Files taken per compression type.
const PER_TYPE: usize = 6;
/// Directory entries examined under each root.
const SCAN_BUDGET: usize = 4000;

/// Up to [`PER_TYPE`] compressed system files of each type the crate
/// decodes, each at most 1 MiB.
fn system_files() -> Vec<(PathBuf, u32)> {
    fn walk(dir: &Path, depth: usize, budget: &mut usize, out: &mut Vec<(PathBuf, u32)>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        entries.sort();
        for path in entries {
            if *budget == 0 {
                return;
            }
            *budget -= 1;
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                if depth < 4 {
                    walk(&path, depth + 1, budget, out);
                }
                continue;
            }
            if meta.len() > 1 << 20 {
                continue;
            }
            let Some(ty) = native_type(&path) else {
                continue;
            };
            if matches!(ty, 1 | 3 | 4 | 7 | 8 | 9 | 11 | 12)
                && out.iter().filter(|(_, t)| *t == ty).count() < PER_TYPE
            {
                out.push((path, ty));
            }
        }
    }
    let mut out = Vec::new();
    for root in SYSTEM_ROOTS {
        let mut budget = SCAN_BUDGET;
        walk(Path::new(root), 0, &mut budget, &mut out);
    }
    out
}

fn run(cmd: &mut Command) -> Result<(), String> {
    match cmd.output() {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!(
            "{cmd:?} failed: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => Err(format!("{cmd:?} could not run: {e}")),
    }
}

/// Format a `fs` volume ("APFS", "HFS+", …) with `hdiutil`, mount it,
/// fill it with the samples and detach it. `Err` carries the reason the
/// host cannot do that (the caller skips); a volume that mounted but
/// could not be populated or detached panics instead.
pub fn build(fs: &str) -> Result<Volume, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let image = dir.path().join("decmpfs.dmg");
    let mnt = dir.path().join("mnt");
    std::fs::create_dir(&mnt).map_err(|e| e.to_string())?;
    run(Command::new("hdiutil")
        .args(["create", "-size", "128m", "-fs", fs, "-volname", "DECMPFS"])
        .args(["-layout", "NONE"])
        .arg(&image))?;
    run(Command::new("hdiutil")
        .args(["attach", "-nobrowse", "-owners", "off", "-mountpoint"])
        .arg(&mnt)
        .arg(&image))?;

    let populate = || -> Result<Vec<Sample>, String> {
        let mut samples = Vec::new();
        let plain = dir.path().join("plain");
        for (name, bytes) in generated() {
            std::fs::write(&plain, &bytes).map_err(|e| e.to_string())?;
            let copy = mnt.join(name);
            run(Command::new("ditto")
                .arg("--hfsCompression")
                .arg(&plain)
                .arg(&copy))?;
            samples.push(Sample {
                name: name.to_string(),
                bytes,
                native_type: native_type(&copy),
                origin: None,
            });
        }
        for (i, (path, ty)) in system_files().into_iter().enumerate() {
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let name = format!("sys-{i:02}-type{ty}");
            let copy = mnt.join(&name);
            if run(Command::new("ditto")
                .arg("--preserveHFSCompression")
                .arg(&path)
                .arg(&copy))
            .is_err()
            {
                let _ = std::fs::remove_file(&copy);
                continue;
            }
            samples.push(Sample {
                name,
                bytes,
                native_type: native_type(&copy),
                origin: Some(path),
            });
        }
        Ok(samples)
    };
    let samples = populate();
    // Flush and detach before the image file is read, whatever happened.
    let _ = Command::new("sync").status();
    if run(Command::new("hdiutil").arg("detach").arg(&mnt)).is_err() {
        run(Command::new("hdiutil").args(["detach", "-force"]).arg(&mnt))
            .expect("hdiutil detach failed");
    }
    let samples = samples.expect("populating the mounted volume failed");
    Ok(Volume {
        _dir: dir,
        image,
        samples,
    })
}

/// What a reader found for one sample, for [`check`].
pub struct Found {
    /// The file's content as the crate read it.
    pub bytes: Vec<u8>,
    /// Its `com.apple.decmpfs` attribute as stored on the volume.
    pub decmpfs: Option<Vec<u8>>,
    /// Its resource fork as stored on the volume.
    pub resource_fork: Option<Vec<u8>>,
}

/// Check every sample of `vol` through `read` (name → what the crate
/// found on the image): the bytes must be exact and the compression type
/// on the image the one macOS reported. Then check the generated files
/// took the shapes they were made for, and print which decmpfs types the
/// run covered. Returns `(type, files)` pairs, sorted by type.
pub fn check(
    label: &str,
    vol: &Volume,
    mut read: impl FnMut(&str) -> Result<Found, String>,
) -> Vec<(u32, usize)> {
    let mut seen: Vec<(u32, usize)> = Vec::new();
    for s in &vol.samples {
        let what = match &s.origin {
            Some(p) => format!("{} (from {})", s.name, p.display()),
            None => s.name.clone(),
        };
        let found = read(&s.name).unwrap_or_else(|e| panic!("{label}: {what}: {e}"));
        assert!(
            found.bytes == s.bytes,
            "{label}: {what}: content differs ({} bytes read, {} expected, native type {:?})",
            found.bytes.len(),
            s.bytes.len(),
            s.native_type
        );
        let on_image = found
            .decmpfs
            .as_deref()
            .filter(|d| d.len() >= 16)
            .map(|d| u32::from_le_bytes(d[4..8].try_into().unwrap()));
        assert_eq!(
            on_image, s.native_type,
            "{label}: {what}: decmpfs type on the image vs the one macOS reported"
        );
        if let Some(ty) = on_image {
            match seen.iter_mut().find(|(t, _)| *t == ty) {
                Some((_, n)) => *n += 1,
                None => seen.push((ty, 1)),
            }
        }
    }
    seen.sort();
    eprintln!("{label}: decmpfs (type, files) read back byte-exact: {seen:?}");

    // The generated files, when `ditto` compressed them with LZVN in the
    // resource fork (what macOS 11 and later do), cover one block, many
    // blocks, and a block stored as is behind the 0x06 marker.
    for name in ["mid.txt", "block.txt", "multi.txt", "hex.txt", "zeros.bin"] {
        assert!(
            vol.sample(name).native_type.is_some(),
            "{label}: ditto --hfsCompression left {name} uncompressed"
        );
    }
    // Noise cannot shrink, so a type 8 `mixed.bin` that read back holds
    // such a block; where the reader exposes the fork, look at it.
    let mixed = vol.sample("mixed.bin").native_type;
    match read("mixed.bin").unwrap().resource_fork {
        Some(fork) if mixed == Some(8) => {
            let offset = |i: usize| u32::from_le_bytes(fork[4 * i..4 * i + 4].try_into().unwrap());
            assert_eq!(offset(0), 16, "{label}: mixed.bin has 3 blocks");
            let first = &fork[offset(0) as usize..offset(1) as usize];
            assert!(
                first.len() == 65_537 && first[0] == 0x06,
                "{label}: mixed.bin's first block should be stored as is"
            );
            eprintln!("{label}: mixed.bin holds a block stored behind the 0x06 marker");
        }
        _ => eprintln!("{label}: note: mixed.bin is type {mixed:?}, its fork was not examined"),
    }
    seen
}
