//! CLI container selection and size-limit checks, independent of native tools.
#![cfg(feature = "cli")]

use std::process::Command;

fn run(dir: &std::path::Path, args: &[&str], success: bool) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_fstool"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.success(), success, "{args:?}: {stderr}");
    stderr
}

#[test]
fn explicit_format_round_trips_without_a_matching_suffix() {
    use fstool::block::imageops::ImageKind;
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    let bytes = vec![17; 2 << 20];
    std::fs::write(dir.join("disk.raw"), &bytes).unwrap();
    for kind in [
        ImageKind::Raw,
        ImageKind::AndroidSparse,
        #[cfg(feature = "qcow2")]
        ImageKind::Qcow2,
        #[cfg(feature = "sparse-image")]
        ImageKind::SparseBundle,
        #[cfg(feature = "sparse-image")]
        ImageKind::SparseImage,
        #[cfg(feature = "vmdk")]
        ImageKind::Vmdk,
        #[cfg(feature = "vhdx")]
        ImageKind::Vhdx,
    ] {
        let name = format!("{}.out", kind.name());
        run(
            dir,
            &[
                "convert",
                "disk.raw",
                &name,
                "--to",
                kind.name(),
                "--max-size",
                "2MiB",
            ],
            true,
        );
        assert_eq!(ImageKind::detect(&dir.join(&name)).unwrap(), kind);
        run(dir, &["convert", &name, "back.qcow2", "--to", "raw"], true);
        assert!(
            std::fs::read(dir.join("back.qcow2")).unwrap() == bytes,
            "{kind:?}"
        );
    }
}

#[cfg(feature = "dmg-write")]
#[test]
fn logical_size_limit_applies_to_dmg_in_both_directions() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    std::fs::write(dir.join("disk.raw"), vec![0; 2 << 20]).unwrap();
    run(
        dir,
        &[
            "convert",
            "disk.raw",
            "disk.dmg",
            "--dmg-format",
            "UDRO",
            "--max-size",
            "2MiB",
        ],
        true,
    );
    for (from, to) in [("disk.raw", "small.dmg"), ("disk.dmg", "small.raw")] {
        std::fs::write(dir.join(to), b"original").unwrap();
        let err = run(dir, &["convert", from, to, "--max-size", "1KiB"], false);
        assert!(err.contains("growth limit"), "{err}");
        assert_eq!(std::fs::read(dir.join(to)).unwrap(), b"original");
    }
}

#[cfg(all(feature = "tar", feature = "ext"))]
#[test]
fn streaming_tar_rejects_image_capacity_limit() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    run(
        dir,
        &["create", "-t", "ext4", "--size", "8MiB", "-o", "source.img"],
        true,
    );
    let err = run(
        dir,
        &["repack", "source.img", "out.tar", "--max-size", "1KiB"],
        false,
    );
    assert!(err.contains("--max-size"), "{err}");
    assert!(!dir.join("out.tar").exists());
}

#[cfg(any(
    not(feature = "sparse-image"),
    not(feature = "qcow2"),
    not(feature = "dmg")
))]
#[test]
fn unavailable_containers_are_never_copied_as_raw_sectors() {
    let dir = tempfile::tempdir().unwrap();
    let check = |magic: &[u8]| {
        std::fs::write(dir.path().join("disk.bin"), magic).unwrap();
        let message = run(dir.path(), &["convert", "disk.bin", "disk.raw"], false);
        assert!(message.contains("feature"), "{message}");
        assert!(!dir.path().join("disk.raw").exists());
    };
    #[cfg(not(feature = "sparse-image"))]
    check(b"sprs");
    #[cfg(not(feature = "qcow2"))]
    check(b"QFI\xfb");
    #[cfg(not(feature = "dmg"))]
    {
        check(b"encrcdsa");
        let mut bytes = [0; 1024];
        bytes[512..516].copy_from_slice(b"koly");
        check(&bytes);
    }
}

#[cfg(not(feature = "dmg-write"))]
#[test]
fn unavailable_udif_writer_never_falls_back_to_raw() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    std::fs::write(dir.join("source.raw"), [37; 512]).unwrap();
    std::fs::write(dir.join("image.DMG"), b"original").unwrap();
    let message = run(dir, &["convert", "source.raw", "image.DMG"], false);
    assert!(message.contains("dmg-write"), "{message}");
    assert_eq!(std::fs::read(dir.join("image.DMG")).unwrap(), b"original");
    run(
        dir,
        &["convert", "source.raw", "image.DMG", "--to", "raw"],
        true,
    );
    assert_eq!(std::fs::read(dir.join("image.DMG")).unwrap(), [37; 512]);
}

#[test]
fn progress_includes_zero_extension_and_explicit_formats() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("source.raw"), vec![0u8; 4096]).unwrap();
    for (opts, n) in [
        (["--size", "16KiB"], 16384),
        (["--to", "android-sparse"], 4096),
    ] {
        let stderr = run(
            dir.path(),
            &[
                "convert",
                "source.raw",
                "dest.bin",
                "--progress",
                opts[0],
                opts[1],
            ],
            true,
        );
        assert!(stderr.contains(&format!("convert 0/{n} bytes")), "{stderr}");
        assert!(
            stderr.contains(&format!("convert {n}/{n} bytes")),
            "{stderr}"
        );
    }
}

#[cfg(all(feature = "qcow2", feature = "gzip"))]
#[test]
fn compress_explicit_and_inferred_qcow2_directly() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    let mut disk = vec![0; 4 << 20];
    disk[1 << 20..2 << 20].fill(65);
    disk[3 << 20..].fill(90);
    std::fs::write(dir.join("disk.raw"), &disk).unwrap();
    for name in ["a.qcow2", "b.bin"] {
        let mut args = vec![
            "convert",
            "disk.raw",
            name,
            "--compress=zlib:1",
            "--cluster-size",
            "32KiB",
            "--progress",
        ];
        if name.ends_with(".bin") {
            args.extend(["--to", "qcow2"]);
        }
        let out = run(dir, &args, true);
        assert!(out.contains("convert 4194304/4194304"), "{out}");
        assert!(dir.join(name).metadata().unwrap().len() < 512 << 10);
        run(dir, &["convert", name, "recovered.raw"], true);
        assert!(std::fs::read(dir.join("recovered.raw")).unwrap() == disk);
    }
    run(
        dir,
        &[
            "convert",
            "disk.raw",
            "bad.qcow2",
            "--compress=zlib",
            "--to",
            "raw",
        ],
        false,
    );
    assert!(!dir.join("bad.qcow2").exists());
}

#[test]
fn grow_explicit_targets_and_check_capacity_before_publication() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    let mut expected = vec![0; (1 << 20) + 512];
    expected[0] = 42;
    expected[1 << 20..].fill(19);
    std::fs::write(dir.join("disk.raw"), &expected).unwrap();
    expected.resize(2 << 20, 0);
    for target in [
        "raw",
        "android-sparse",
        #[cfg(feature = "qcow2")]
        "qcow2",
        #[cfg(feature = "sparse-image")]
        "sparseimage",
        #[cfg(feature = "sparse-image")]
        "sparsebundle",
        #[cfg(feature = "vmdk")]
        "vmdk",
        #[cfg(feature = "vhdx")]
        "vhdx",
        #[cfg(feature = "dmg-write")]
        "dmg",
    ] {
        let name = format!("{target}.out");
        let mut args = vec![
            "convert",
            "disk.raw",
            &name,
            "--to",
            target,
            "--size",
            "2MiB",
            "--max-size",
            "2MiB",
            "--progress",
        ];
        if target == "dmg" {
            args.extend(["--dmg-format", "UDRO"]);
        }
        if target == "qcow2" && cfg!(feature = "gzip") {
            args.push("--compress=zlib");
        }
        let msg = run(dir, &args, true);
        assert!(msg.contains("convert 2097152/2097152"), "{msg}");
        run(dir, &["convert", &name, "back.raw", "--to", "raw"], true);
        assert!(
            std::fs::read(dir.join("back.raw")).unwrap() == expected,
            "{target}"
        );
    }
    for size in ["1MiB", "3MiB"] {
        std::fs::write(dir.join("keep"), b"keep").unwrap();
        run(
            dir,
            &[
                "convert",
                "disk.raw",
                "keep",
                "--to",
                "raw",
                "--size",
                size,
                "--max-size",
                "2MiB",
            ],
            false,
        );
        assert_eq!(std::fs::read(dir.join("keep")).unwrap(), b"keep");
    }
}
