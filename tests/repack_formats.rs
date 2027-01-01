//! The same destination choices must work for each kind of repack input.
#![cfg(all(
    feature = "cli",
    feature = "filesystems",
    feature = "archive",
    feature = "gzip"
))]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fstool"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

fn success(dir: &Path, args: &[&str]) -> Vec<u8> {
    let output = run(dir, args);
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

#[test]
fn repack_all_inputs_into_new_destinations() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    fs::create_dir(dir.join("src")).unwrap();
    fs::create_dir(dir.join("upper")).unwrap();
    let body = b"test data".repeat(8000);
    fs::write(dir.join("src/data"), &body).unwrap();
    fs::write(dir.join("upper/more"), b"upper layer").unwrap();
    success(dir, &["repack", "src", "input.tar.gz"]);
    success(dir, &["repack", "src", "input.ext4"]);
    success(dir, &["repack", "upper", "upper.tar"]);
    for sources in [
        &["src"][..],
        &["input.tar.gz"],
        &["input.ext4"],
        &["src", "upper.tar"],
    ] {
        for kind in ["apfs", "exfat", "hfs", "affs", "ffs", "ofs", "ar", "ntfs"] {
            let mut args = vec!["repack", "--shrink"];
            let dest = format!("out.{kind}");
            // Alternate between type inference and an explicit override.
            let path = if sources[0] == "input.ext4" {
                args.extend(["-t", kind]);
                "overridden.ext2"
            } else {
                &dest
            };
            args.extend_from_slice(sources);
            args.push(path);
            success(dir, &args);
            assert_eq!(success(dir, &["cat", path, "/data"]), body, "{args:?}");
            if sources.len() > 1 {
                assert_eq!(success(dir, &["cat", path, "/more"]), b"upper layer");
            }
            if matches!(kind, "ofs" | "ffs") {
                let data = fs::read(dir.join(path)).unwrap();
                assert_eq!(&data[..3], b"DOS");
                assert_eq!(data[3] & 1, u8::from(kind == "ffs"));
            }
            fs::remove_file(dir.join(path)).unwrap();
        }
    }
}

#[test]
fn repack_validates_options_and_honours_format_overrides() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    fs::create_dir(dir.join("src")).unwrap();
    success(
        dir,
        &[
            "repack",
            "src",
            "out.apfs",
            "-O",
            "volume_label=Sample,block_size=16KiB",
            "--size",
            "4MiB",
        ],
    );
    let path = dir.join("out.apfs");
    let mut dev = fstool::block::MemoryBackend::from_bytes(fs::read(&path).unwrap());
    let apfs = fstool::fs::apfs::Apfs::open(&mut dev).unwrap();
    assert_eq!(apfs.volume_name(), "Sample");
    assert_eq!(apfs.block_size(), 16 << 10);
    assert_eq!(path.metadata().unwrap().len(), 4 << 20);
    fs::write(&path, b"original").unwrap();
    for args in [
        &["repack", "src", "out.apfs", "-O", "unknown=true"][..],
        &["repack", "src", "out.apfs", "-t", "tar", "--size", "1MiB"],
    ] {
        let result = run(dir, args);
        assert!(!result.status.success(), "{args:?}");
        assert_eq!(fs::read(&path).unwrap(), b"original");
    }
}

#[test]
fn repack_split_zip_and_replace_with_a_single_archive() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    fs::create_dir(dir.join("src")).unwrap();
    let body = vec![b'x'; 180 << 10];
    fs::write(dir.join("src/data"), &body).unwrap();
    success(
        dir,
        &[
            "repack",
            "src",
            "out.zip",
            "-O",
            "compression=stored,split=64KiB",
        ],
    );
    for name in ["out.z01", "out.z02"] {
        assert_eq!(dir.join(name).metadata().unwrap().len(), 65536);
    }
    assert_eq!(success(dir, &["cat", "out.zip", "/data"]), body);
    success(dir, &["repack", "src", "out.zip"]);
    assert!(!dir.join("out.z01").exists());
    assert!(!dir.join("out.z02").exists());
    assert_eq!(success(dir, &["cat", "out.zip", "/data"]), body);
}

#[test]
fn empty_f2fs_gets_a_complete_main_area() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    success(dir, &["create", "-t", "f2fs", "-o", "out.f2fs"]);
    success(dir, &["ls", "out.f2fs", "/"]);
}

fn linked_archive(dir: &Path, body: &[u8], replace_original: bool) {
    use fstool::compression::{Algo, make_writer};
    use fstool::fs::tar::TarStreamWriter;
    let file = fs::File::create(dir.join("links.tar.gz")).unwrap();
    let mut w = TarStreamWriter::new(make_writer(Algo::Gzip, file).unwrap());
    w.add_file(
        "original",
        &mut &body[..],
        body.len() as u64,
        Default::default(),
        &[],
    )
    .unwrap();
    w.add_hardlink("second", "original", Default::default(), &[])
        .unwrap();
    if replace_original {
        w.add_file("original", &mut &b"new"[..], 3, Default::default(), &[])
            .unwrap();
    }
    w.add_hardlink("third", "second", Default::default(), &[])
        .unwrap();
    w.finish().unwrap();
}

#[test]
fn shrink_charges_and_replays_each_copy_of_a_hard_link() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    let body = b"replay!".repeat(48_000);
    linked_archive(dir, &body, false);
    fs::create_dir(dir.join("upper")).unwrap();
    fs::write(dir.join("upper/.wh.original"), b"").unwrap();
    // A compressed archive has no seekable source. Several writers have
    // no readable directory index until flush, including HFS+ and F2FS.
    for kind in [
        "hfs", "hfsplus", "affs", "littlefs", "xfs", "ntfs", "f2fs", "apfs", "zip",
    ] {
        let dest = format!("out.{kind}");
        for layered in [false, true] {
            let mut args = vec!["repack", "--shrink", "links.tar.gz"];
            if layered {
                args.push("upper");
            }
            args.push(&dest);
            success(dir, &args);
            for path in ["/second", "/third"] {
                assert_eq!(success(dir, &["cat", &dest, path]), body, "{args:?}");
            }
            if layered {
                assert!(!run(dir, &["cat", &dest, "/original"]).status.success());
            }
            fs::remove_file(dir.join(&dest)).unwrap();
        }
    }
}

#[test]
fn linked_copy_refers_to_the_old_entry_after_replacement() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    let body = b"first version".repeat(10_000);
    linked_archive(dir, &body, true);
    success(dir, &["repack", "--shrink", "links.tar.gz", "out.exfat"]);
    assert_eq!(success(dir, &["cat", "out.exfat", "/original"]), b"new");
    assert_eq!(success(dir, &["cat", "out.exfat", "/third"]), body);
}

#[test]
fn apfs_reserves_checkpoint_space_unless_shrinking() {
    use fstool::memconv::MemImage;
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    fs::create_dir(dir.join("src")).unwrap();
    fs::write(dir.join("src/data"), vec![1u8; 2 << 20]).unwrap();
    fs::write(dir.join("more"), b"extra").unwrap();
    success(dir, &["repack", "src", "min.apfs", "--shrink"]);
    let min = fs::metadata(dir.join("min.apfs")).unwrap().len();
    assert!((2 << 20..3 << 20).contains(&min));
    success(dir, &["create", "-t", "apfs", "src", "-o", "new.apfs"]);
    success(dir, &["repack", "min.apfs", "copy.apfs"]);
    let mut input = MemImage::open(fs::read(dir.join("min.apfs")).unwrap()).unwrap();
    fs::write(dir.join("memory.apfs"), input.convert("apfs").unwrap()).unwrap();
    for name in ["new.apfs", "copy.apfs", "memory.apfs"] {
        let len = fs::metadata(dir.join(name)).unwrap().len();
        assert!(
            (min + (1 << 20)..min + (2 << 20)).contains(&len),
            "{name}: {len}"
        );
        success(dir, &["add", name, "more", "/more"]);
        assert_eq!(success(dir, &["cat", name, "/more"]), b"extra");
        assert_eq!(success(dir, &["cat", name, "/data"]), vec![1u8; 2 << 20]);
    }
}
