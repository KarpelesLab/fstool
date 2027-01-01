#![cfg(all(feature = "cli", feature = "tar"))]
//! End-to-end validation of `Source::Layered` flattening + whiteouts.
//!
//! Drives the public `fstool repack` CLI with `+`-separated layered
//! source specs. Verifies that:
//!
//! - upper-layer files override lower-layer files of the same path,
//! - `.wh.<name>` tombstones delete the named entry from the merge,
//! - `.wh..wh..opq` opaque markers wipe lower-layer children before
//!   the upper layer's own children land.

use std::process::Command;

fn which(tool: &str) -> Option<std::path::PathBuf> {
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

/// The `fstool` binary Cargo built for this test run — under whatever
/// target directory (`CARGO_TARGET_DIR`) and with the same features.
fn fstool() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_fstool"))
}

fn make_tar(dir: &std::path::Path, members: &[(&str, &[u8])]) -> std::path::PathBuf {
    let stage = tempfile::tempdir().unwrap();
    for (name, body) in members {
        let p = stage.path().join(name);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, body).unwrap();
    }
    let tar_path = dir.join(format!(
        "layer-{}.tar",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let args: Vec<String> = members.iter().map(|(name, _)| name.to_string()).collect();
    let mut cmd = Command::new("tar");
    cmd.arg("cf")
        .arg(&tar_path)
        .current_dir(stage.path())
        .args(&args);
    let status = cmd.status().expect("spawn tar");
    assert!(status.success(), "tar cf failed");
    tar_path
}

fn list_tar(path: &std::path::Path) -> Vec<String> {
    let out = Command::new("tar")
        .arg("tf")
        .arg(path)
        .output()
        .expect("spawn tar tf");
    assert!(out.status.success(), "tar tf failed");
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|s| s.trim_end_matches('/').trim_start_matches('/').to_string())
        .collect()
}

fn extract_tar_file(path: &std::path::Path, member: &str) -> Vec<u8> {
    // fstool's tar writer prefixes a leading `/` on each entry; pass
    // both the prefixed and unprefixed candidate so the test reads
    // through whichever GNU tar accepts.
    let candidate = format!("/{member}");
    let out = Command::new("tar")
        .arg("xOf")
        .arg(path)
        .arg(&candidate)
        .output()
        .expect("spawn tar xOf");
    if out.status.success() && !out.stdout.is_empty() {
        return out.stdout;
    }
    let out = Command::new("tar")
        .arg("xOf")
        .arg(path)
        .arg(member)
        .output()
        .expect("spawn tar xOf");
    assert!(out.status.success(), "tar xOf {member} failed");
    out.stdout
}

#[test]
fn merge_two_tars_override_and_whiteout() {
    if which("tar").is_none() {
        eprintln!("skipping: tar not installed");
        return;
    }
    let work = tempfile::tempdir().unwrap();

    // base: etc/conf=v1, etc/keep=k, etc/sub/x=x1
    let base = make_tar(
        work.path(),
        &[
            ("etc/conf", b"v1"),
            ("etc/keep", b"k"),
            ("etc/sub/x", b"x1"),
        ],
    );
    // top: etc/conf=v2 (override), etc/.wh.keep (delete keep), etc/new=n
    let top = make_tar(
        work.path(),
        &[
            ("etc/conf", b"v2"),
            ("etc/.wh.keep", b""),
            ("etc/new", b"n"),
        ],
    );

    let out_tar = work.path().join("merged.tar");

    let status = Command::new(fstool())
        .arg("repack")
        .arg(&base)
        .arg(&top)
        .arg(&out_tar)
        .status()
        .expect("spawn fstool repack");
    assert!(status.success(), "fstool repack failed");

    let members = list_tar(&out_tar);
    assert!(members.iter().any(|m| m == "etc/conf"), "etc/conf present");
    assert!(members.iter().any(|m| m == "etc/new"), "etc/new present");
    assert!(members.iter().any(|m| m == "etc/sub/x"), "etc/sub/x kept");
    assert!(
        !members.iter().any(|m| m == "etc/keep"),
        "etc/keep should be deleted by .wh.keep"
    );
    assert!(
        !members.iter().any(|m| m.contains(".wh.")),
        "no .wh.* tombstones leak through"
    );

    let conf = extract_tar_file(&out_tar, "etc/conf");
    assert_eq!(conf, b"v2", "etc/conf must come from top layer");
}

#[test]
fn merge_opaque_dir_drops_lower_children() {
    if which("tar").is_none() {
        eprintln!("skipping: tar not installed");
        return;
    }
    let work = tempfile::tempdir().unwrap();

    // base: etc/a=A, etc/b=B
    let base = make_tar(work.path(), &[("etc/a", b"A"), ("etc/b", b"B")]);
    // top: etc/.wh..wh..opq (opaque), etc/c=C
    let top = make_tar(work.path(), &[("etc/.wh..wh..opq", b""), ("etc/c", b"C")]);

    let out_tar = work.path().join("merged.tar");

    let status = Command::new(fstool())
        .arg("repack")
        .arg(&base)
        .arg(&top)
        .arg(&out_tar)
        .status()
        .expect("spawn fstool repack");
    assert!(status.success(), "fstool repack failed");

    let members = list_tar(&out_tar);
    assert!(members.iter().any(|m| m == "etc/c"), "etc/c kept");
    assert!(
        !members.iter().any(|m| m == "etc/a"),
        "etc/a wiped by opaque marker"
    );
    assert!(
        !members.iter().any(|m| m == "etc/b"),
        "etc/b wiped by opaque marker"
    );
    assert!(
        !members.iter().any(|m| m.contains(".wh.")),
        "no .wh.* tombstones leak through"
    );
}

/// Build members in a fixed order, independent of host directory iteration.
fn write_layer(
    dir: &std::path::Path,
    name: &str,
    f: impl FnOnce(&mut fstool::fs::tar::TarStreamWriter<Vec<u8>>),
) {
    let mut w = fstool::fs::tar::TarStreamWriter::new(Vec::new());
    f(&mut w);
    w.finish().unwrap();
    std::fs::write(dir.join(name), w.into_inner()).unwrap();
}

fn layer_file(w: &mut fstool::fs::tar::TarStreamWriter<Vec<u8>>, name: &str, mut data: &[u8]) {
    let size = data.len() as u64;
    w.add_file(name, &mut data, size, Default::default(), &[])
        .unwrap();
}

fn merge_to(dir: &std::path::Path, output: &str, ty: &str) -> std::path::PathBuf {
    let out = Command::new(fstool())
        .current_dir(dir)
        .args(["repack", "lower.tar", "upper.tar", output, "-t", ty])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    dir.join(output)
}

#[test]
fn merge_whiteouts_only_affect_lower_layers_in_either_order() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    write_layer(dir, "lower.tar", |w| {
        layer_file(w, "d/old", b"gone");
        layer_file(w, "a", b"old");
    });
    for order in 0..4 {
        write_layer(dir, "upper.tar", |w| {
            if order == 0 {
                layer_file(w, "d/.wh..wh..opq", b"");
                layer_file(w, ".wh.a", b"");
            }
            layer_file(w, "d/new", b"new");
            layer_file(w, "a", b"kept");
            if order == 1 {
                layer_file(w, "d/.wh..wh..opq", b"");
                layer_file(w, ".wh.a", b"");
            }
            if order >= 2 {
                let key = if order == 2 {
                    "trusted.overlay.opaque"
                } else {
                    "user.overlay.opaque"
                };
                w.add_dir(
                    "d",
                    Default::default(),
                    &[fstool::fs::xattr::Xattr::new(key, b"y")],
                )
                .unwrap();
            }
        });
        let mut img = fstool::memconv::MemImage::open(
            std::fs::read(merge_to(dir, "output.tar", "tar")).unwrap(),
        )
        .unwrap();
        assert_eq!(img.read_file("/a").unwrap(), b"kept");
        assert_eq!(img.read_file("/d/new").unwrap(), b"new");
        assert!(img.read_file("/d/old").is_err(), "case {order}");
        assert!(img.read_file("/.wh.a").is_err());
    }
}

#[test]
fn merge_retains_old_body_when_target_is_deleted_or_replaced() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    write_layer(dir, "lower.tar", |w| {
        layer_file(w, "a", b"original");
        w.add_hardlink("b", "a", Default::default(), &[]).unwrap();
        w.add_hardlink("c", "b", Default::default(), &[]).unwrap();
    });
    for replace in [false, true] {
        write_layer(dir, "upper.tar", |w| {
            if replace {
                layer_file(w, "a", b"replacement");
            } else {
                layer_file(w, ".wh.a", b"");
            }
        });
        let mut img = fstool::memconv::MemImage::open(
            std::fs::read(merge_to(dir, "output.tar", "tar")).unwrap(),
        )
        .unwrap();
        assert_eq!(img.read_file("/b").unwrap(), b"original");
        if replace {
            assert_eq!(img.read_file("/a").unwrap(), b"replacement");
        } else {
            assert!(img.read_file("/a").is_err());
        }
        #[cfg(feature = "ext")]
        {
            let mut disk =
                fstool::Image::open_read_only(merge_to(dir, "output.img", "ext4")).unwrap();
            assert_eq!(disk.read("/b").unwrap(), b"original");
            assert_eq!(disk.read("/c").unwrap(), b"original");
            let files = disk.list("/").unwrap();
            let ino = |name: &str| files.iter().find(|e| e.name == name).unwrap().inode;
            assert_eq!(ino("b"), ino("c"));
            if replace {
                assert_ne!(ino("a"), ino("b"));
            }
        }
    }
}

#[test]
fn merge_handles_forward_links_and_refuses_dangling_or_cyclic_links() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    write_layer(dir, "lower.tar", |w| layer_file(w, "other", b"ok"));
    write_layer(dir, "upper.tar", |w| {
        for i in 0..12 {
            w.add_hardlink(
                &format!("link{i}"),
                &format!("link{}", i + 1),
                Default::default(),
                &[],
            )
            .unwrap();
        }
        layer_file(w, "link12", b"original");
    });
    let mut img =
        fstool::memconv::MemImage::open(std::fs::read(merge_to(dir, "output.tar", "tar")).unwrap())
            .unwrap();
    assert_eq!(img.read_file("/link0").unwrap(), b"original");
    let old = std::fs::read(dir.join("output.tar")).unwrap();
    for target in ["missing", "a"] {
        write_layer(dir, "upper.tar", |w| {
            w.add_hardlink("a", "b", Default::default(), &[]).unwrap();
            w.add_hardlink("b", target, Default::default(), &[])
                .unwrap();
        });
        let out = Command::new(fstool())
            .current_dir(dir)
            .args(["repack", "lower.tar", "upper.tar", "output.tar"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("hard link"));
        assert!(std::fs::read(dir.join("output.tar")).unwrap() == old);
    }
}

#[cfg(feature = "iso9660")]
#[test]
fn merge_iso_with_tar_and_infer_destinations() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::create_dir(dir.join("root")).unwrap();
    for name in ["keep", "change", "delete"] {
        std::fs::write(dir.join("root").join(name), b"old").unwrap();
    }
    write_layer(dir, "patch.tar", |w| {
        layer_file(w, "change", b"patched");
        layer_file(w, ".wh.delete", b"");
    });
    for args in [
        &["root", "disc.iso"][..],
        &["disc.iso", "patch.tar", "updated.ISO"],
        &["updated.ISO", "final.tar"],
    ] {
        let out = Command::new(fstool())
            .current_dir(dir)
            .arg("repack")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let mut img =
        fstool::memconv::MemImage::open(std::fs::read(dir.join("final.tar")).unwrap()).unwrap();
    assert_eq!(img.read_file("/keep").unwrap(), b"old");
    assert_eq!(img.read_file("/change").unwrap(), b"patched");
    assert!(img.read_file("/delete").is_err());
}

#[cfg(all(feature = "ext", feature = "archive"))]
#[test]
fn merge_images_and_host_directories_with_suffix_overrides() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::create_dir(dir.join("tree")).unwrap();
    std::fs::write(dir.join("tree/.wh.literal"), b"literal").unwrap();
    std::fs::write(dir.join("tree/one"), b"1").unwrap();
    let mut ws = fstool::memedit::Workspace::new_disk(24 << 20, "gpt").unwrap();
    ws.add_partition(Some(8 << 20), "linux", None, "ext4", "")
        .unwrap();
    ws.add_file("/two", b"2".to_vec()).unwrap();
    std::fs::write(dir.join("disk.img"), ws.export().unwrap()).unwrap();
    for args in [
        &["tree", "single.zip"][..],
        &["disk.img:1", "tree", "both.zip"],
        &["disk.img:1", "convert.ZIP"],
        &["tree", "override.iso", "-t", "zip"],
    ] {
        let out = Command::new(fstool())
            .current_dir(dir)
            .arg("repack")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let zip = |name: &str| {
        let bytes = std::fs::read(dir.join(name)).unwrap();
        assert!(bytes.starts_with(b"PK"), "{name}");
        fstool::memconv::MemImage::open(bytes).unwrap()
    };
    assert_eq!(
        zip("single.zip").read_file("/.wh.literal").unwrap(),
        b"literal"
    );
    assert_eq!(zip("override.iso").read_file("/one").unwrap(), b"1");
    assert_eq!(zip("convert.ZIP").read_file("/two").unwrap(), b"2");
    let mut both = zip("both.zip");
    assert_eq!(both.read_file("/one").unwrap(), b"1");
    assert_eq!(both.read_file("/two").unwrap(), b"2");
    assert!(both.read_file("/.wh.literal").is_err());
}

#[cfg(feature = "archive")]
#[test]
fn merge_reads_only_surviving_image_bodies() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::write(
        dir.join("unsupported.zip"),
        include_bytes!("../src/fs/archive/testdata/zip_ppmd.zip"),
    )
    .unwrap();
    let run = || {
        Command::new(fstool())
            .current_dir(dir)
            .args(["repack", "unsupported.zip", "top.tar", "out.tar"])
            .output()
            .unwrap()
    };
    write_layer(dir, "top.tar", |w| layer_file(w, "a.txt", b"replacement"));
    let result = run();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let before = std::fs::read(dir.join("out.tar")).unwrap();
    assert_eq!(
        fstool::memconv::MemImage::open(before.clone())
            .unwrap()
            .read_file("/a.txt")
            .unwrap(),
        b"replacement"
    );
    write_layer(dir, "top.tar", |w| layer_file(w, "other", b"ok"));
    let result = run();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("/a.txt"));
    assert_eq!(before, std::fs::read(dir.join("out.tar")).unwrap());
}
