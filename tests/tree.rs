#![cfg(all(feature = "std", feature = "fat"))]

use fstool::{
    Error, Image, Result,
    inspect::Target,
    tree::{self, Difference},
};
use std::path::Path;

fn floppy(path: &Path, entries: &[(&str, &[u8])]) -> Result<Target> {
    use fstool::block::MemoryBackend;
    use fstool::fs::fat::{Fat32, FatFormatOpts, FatKind};
    let mut disk = MemoryBackend::new(1440 * 1024);
    let mut opts = FatFormatOpts::default();
    opts.kind = FatKind::Fat12;
    opts.total_sectors = 2880;
    let mut fs = Fat32::format(&mut disk, &opts)?;
    for &(path, mut body) in entries {
        if let Some(dir) = path.strip_suffix('/') {
            fs.add_dir(&mut disk, dir, 0)?;
        } else {
            let len = body.len() as u64;
            fs.add_file_from_reader(&mut disk, path, &mut body, len, 0)?;
        }
        fs.flush(&mut disk)?;
    }
    std::fs::write(path, disk.as_slice())?;
    Ok(Target::parse(path.to_str().unwrap()))
}

#[test]
fn case_aliases_and_type_conflicts_are_not_overwrites() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for (source, destination) in [
        ("/version", "/VERSION"),
        ("/résumé", "/RÉSUMÉ"),
        ("/folder/", "/FOLDER/"),
        ("/item/", "/item"),
        ("/item", "/item/"),
    ] {
        let src = floppy(&dir.path().join("src.img"), &[(source, b"new")])?;
        let dst = floppy(&dir.path().join("dst.img"), &[(destination, b"old")])?;
        let original = std::fs::read(&dst.path)?;
        let changes = tree::diff(&src, &dst, &mut |_| true)?;
        if source.ends_with('/') != destination.ends_with('/') {
            assert_eq!(changes[0].difference, Difference::Type);
        } else {
            assert_eq!(changes.len(), 2);
        }
        assert!(tree::sync(&src, &dst, &mut |_| true).is_err(), "{source}");
        assert!(std::fs::read(&dst.path)? == original);
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 2);
    }
    Ok(())
}

#[test]
fn truncated_cluster_chain_cannot_be_synced_or_extracted() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let damaged = floppy(&dir.path().join("damaged.img"), &[("/BROKEN.BIN", b"bad")])?;
    // The directory advertises two clusters but the file owns only one.
    let mut bytes = std::fs::read(&damaged.path)?;
    let size = u32::from(bytes[13]) * 512 * 2;
    let short = bytes
        .as_chunks_mut::<32>()
        .0
        .iter_mut()
        .find(|e| &e[..11] == b"BROKEN  BIN")
        .unwrap();
    short[28..32].copy_from_slice(&size.to_le_bytes());
    std::fs::write(&damaged.path, &bytes)?;
    let healthy = floppy(&dir.path().join("healthy.img"), &[("/BROKEN.BIN", b"good")])?;
    let original = std::fs::read(&healthy.path)?;
    for (src, dst) in [(&damaged, &healthy), (&healthy, &damaged)] {
        assert!(matches!(
            tree::diff(src, dst, &mut |_| true),
            Err(Error::InvalidImage(_))
        ));
        assert!(matches!(
            tree::sync(src, dst, &mut |_| true),
            Err(Error::InvalidImage(_))
        ));
        assert!(std::fs::read(&healthy.path)? == original);
        assert!(std::fs::read(&damaged.path)? == bytes);
    }
    assert!(tree::extract(&damaged, "/", &dir.path().join("files"), &mut |_| true).is_err());
    Ok(())
}

#[test]
fn missing_destination_only_entry_aborts_publication() -> Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let dir = tempfile::tempdir()?;
    let src = floppy(&dir.path().join("src.img"), &[("/version", b"new")])?;
    let dst = floppy(&dir.path().join("dst.img"), &[("/KEEP.BIN", b"keep")])?;
    let original = std::fs::read(&dst.path)?;
    let offset = original
        .as_chunks::<32>()
        .0
        .iter()
        .position(|e| &e[..11] == b"KEEP    BIN")
        .unwrap()
        * 32;
    // Simulate a failed directory update on the temporary image. The source
    // files still match, but the destination-only name has vanished.
    let mut applied = false;
    let mut injected = false;
    let result = tree::sync(&src, &dst, &mut |p| {
        applied |= p.operation == "sync" && p.bytes > 0;
        if applied && !injected && p.operation == "scan" {
            let temp = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|path| path != &src.path && path != &dst.path)
                .unwrap();
            let mut disk = std::fs::File::options().write(true).open(temp).unwrap();
            disk.seek(SeekFrom::Start(offset as u64)).unwrap();
            disk.write_all(&[0xe5]).unwrap();
            injected = true;
        }
        true
    });
    assert!(injected);
    assert!(matches!(result, Err(Error::InvalidImage(_))));
    assert!(std::fs::read(&dst.path)? == original);
    assert_eq!(std::fs::read_dir(dir.path())?.count(), 2);
    Ok(())
}

#[test]
fn cancellation_through_final_verification_and_late_journal_preserve_image() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let src = floppy(&dir.path().join("src.img"), &[("/version", b"new")])?;
    let dst = floppy(&dir.path().join("dst.img"), &[("/version", b"old")])?;
    let original = std::fs::read(&dst.path)?;
    for phase in ["scan", "stage", "compare", "sync"] {
        let err = tree::sync(&src, &dst, &mut |p| {
            p.operation != phase || (phase == "sync" && p.path != "/")
        })
        .unwrap_err();
        assert!(matches!(err, Error::Cancelled { operation } if operation == phase));
        assert!(std::fs::read(&dst.path)? == original);
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 2);
    }
    let journal = fstool::inspect::ext_journal_path(&dst);
    let result = tree::sync(&src, &dst, &mut |p| {
        if p.operation == "sync" && p.path == "/" {
            std::fs::write(&journal, b"pending").unwrap();
        }
        true
    });
    assert!(matches!(result, Err(Error::InvalidArgument(_))));
    assert!(std::fs::read(&dst.path)? == original);
    assert_eq!(std::fs::read(journal)?, b"pending");
    Ok(())
}

#[cfg(feature = "ext")]
#[test]
fn sync_case_distinct_names_only_to_a_capable_destination() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let target = |name| Target::parse(dir.path().join(name).to_str().unwrap());
    let src = target("src.img");
    let mut image = Image::builder().ext4().create(&src.path)?;
    image.write("/É", b"upper")?;
    image.write("/é", b"lower")?;
    image.close()?;
    let dst = target("dest.img");
    Image::builder().ext4().create(&dst.path)?.close()?;
    tree::sync(&src, &dst, &mut |_| true)?;
    let mut image = Image::open_read_only(&dst.path)?;
    assert_eq!(image.read("/É")?, b"upper");
    assert_eq!(image.read("/é")?, b"lower");

    #[cfg(feature = "exfat")]
    {
        let dst = target("card.img");
        Image::builder()
            .exfat()
            .max_size(4 << 20)
            .create(&dst.path)?
            .close()?;
        let original = std::fs::read(&dst.path)?;
        assert!(matches!(
            tree::sync(&src, &dst, &mut |_| true),
            Err(Error::InvalidArgument(_))
        ));
        assert!(std::fs::read(&dst.path)? == original);
    }
    Ok(())
}

#[cfg(feature = "ext")]
#[test]
fn symlinks_and_hard_links_are_not_replaced() -> Result<()> {
    use fstool::fs::{Filesystem, ext::Ext};
    let dir = tempfile::tempdir()?;
    let src = floppy(&dir.path().join("src.img"), &[("/name", b"new")])?;
    let dst = Target::parse(dir.path().join("dst.img").to_str().unwrap());
    let mut img = Image::builder().ext4().create(&dst.path)?;
    img.write("/name", b"old")?;
    img.close()?;
    fstool::inspect::with_target_device(&dst, |dev| {
        let mut ext = Ext::open(dev)?;
        ext.hardlink(dev, Path::new("/name"), Path::new("/alias"))?;
        ext.create_symlink(
            dev,
            Path::new("/link"),
            Path::new("/name"),
            Default::default(),
        )?;
        ext.flush(dev)
    })?;
    let original = std::fs::read(&dst.path)?;
    let err = tree::sync(&src, &dst, &mut |_| true).unwrap_err();
    assert!(matches!(err, Error::Unsupported(s) if s.contains("hard-linked")));
    assert!(std::fs::read(&dst.path)? == original);
    let original = std::fs::read(&src.path)?;
    assert!(matches!(
        tree::sync(&dst, &src, &mut |_| true),
        Err(Error::Unsupported(_))
    ));
    assert!(std::fs::read(&src.path)? == original);
    let out = dir.path().join("files");
    assert!(tree::extract(&dst, "/", &out, &mut |_| true).is_err());
    assert!(!out.exists());
    Ok(())
}

fn card(path: &Path, source: bool) -> Result<Target> {
    let mut image = Image::builder().fat32().max_size(40 << 20).create(path)?;
    image.write("/version", if source { b"new" } else { b"old" })?;
    image.write("/same", b"unchanged")?;
    if source {
        image.mkdir("/folder")?;
        image.write("/folder/file.bin", vec![7; 300000])?;
    } else {
        image.write("/keep", b"destination only")?;
    }
    image.close()?;
    Ok(Target::parse(path.to_str().unwrap()))
}

#[test]
fn compare_extract_cancel_and_sync() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let src = card(&dir.path().join("source.img"), true)?;
    let dst = card(&dir.path().join("dest.img"), false)?;
    let mut go = |_: tree::Progress<'_>| true;
    let plan = tree::diff(&src, &dst, &mut go)?;
    assert_eq!(plan.len(), 4);
    assert!(
        plan.iter()
            .any(|e| e.path == "/version" && e.difference == Difference::Content)
    );
    let out = dir.path().join("files");
    tree::extract(&src, "/folder", &out, &mut go)?;
    assert_eq!(std::fs::read(out.join("file.bin"))?, vec![7; 300000]);
    assert!(tree::extract(&src, "/", &out, &mut go).is_err());
    let err = tree::sync(&src, &dst, &mut |p| p.operation != "sync" || p.bytes < 1).unwrap_err();
    assert!(matches!(err, Error::Cancelled { operation: "sync" }));
    assert_eq!(plan, tree::diff(&src, &dst, &mut go)?);
    assert_eq!(tree::sync(&src, &dst, &mut go)?, plan);
    let after = tree::diff(&src, &dst, &mut go)?;
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].difference, Difference::DestinationOnly);
    let mut image = Image::open_read_only(&dst.path)?;
    assert_eq!(image.read("/version")?, b"new");
    assert_eq!(image.read("/folder/file.bin")?, vec![7; 300000]);
    assert_eq!(image.read("/keep")?, b"destination only");
    assert!(tree::sync(&src, &dst, &mut go).is_err());
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn json_cli() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    card(&root.join("a.img"), true)?;
    card(&root.join("b.img"), false)?;
    let cmd = |args: &[&str]| {
        let r = std::process::Command::new(env!("CARGO_BIN_EXE_fstool"))
            .args(args)
            .current_dir(root)
            .output()
            .unwrap();
        assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
        serde_json::from_slice::<serde_json::Value>(&r.stdout).unwrap()
    };
    assert_eq!(
        cmd(&["ls", "a.img", "-R", "--json"])
            .as_array()
            .unwrap()
            .len(),
        4
    );
    let changes = cmd(&["diff", "a.img", "b.img", "--json"]);
    assert_eq!(
        changes,
        cmd(&["sync", "a.img", "b.img", "--dry-run", "--json"])
    );
    assert_eq!(changes, cmd(&["sync", "a.img", "b.img", "--json"]));
    Ok(())
}

#[cfg(all(unix, feature = "ext"))]
#[test]
fn compare_exact_symlink_targets() -> Result<()> {
    use fstool::fs::{Filesystem, ext::Ext};
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir()?;
    let make = |name: &str, raw: &[u8], text: &str| -> Result<Target> {
        let dst = Target::parse(dir.path().join(name).to_str().unwrap());
        Image::builder().ext4().create(&dst.path)?.close()?;
        fstool::inspect::with_target_device(&dst, |dev| {
            let mut ext = Ext::open(dev)?;
            for (name, bytes) in [("/raw", raw), ("/text", text.as_bytes())] {
                let target = Path::new(std::ffi::OsStr::from_bytes(bytes));
                ext.create_symlink(dev, Path::new(name), target, Default::default())?;
            }
            ext.flush(dev)
        })?;
        Ok(dst)
    };
    let a = make("a.img", b"\x80", "a/./b")?;
    let b = make("b.img", b"\x81", "a/b")?;
    let changes = tree::diff(&a, &b, &mut |_| true)?;
    assert_eq!(changes.len(), 2);
    assert!(changes.iter().all(|c| c.difference == Difference::Content));
    assert!(tree::sync(&a, &b, &mut |_| true).is_err());
    Ok(())
}

#[test]
fn staging_keeps_sparse_space_and_unaligned_trailers() -> Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let dir = tempfile::tempdir()?;
    let src = floppy(&dir.path().join("a.img"), &[("/file", b"new")])?;
    let dst = floppy(&dir.path().join("b.img"), &[("/file", b"old")])?;
    let mut disk = std::fs::OpenOptions::new().write(true).open(&dst.path)?;
    disk.seek(SeekFrom::Start((40 << 20) + 3))?;
    disk.write_all(b"trailer")?;
    let before = disk.metadata()?;
    drop(disk);
    let mut positions = Vec::new();
    tree::sync(&src, &dst, &mut |p| {
        if p.operation == "stage" {
            positions.push(p.bytes);
        }
        true
    })?;
    assert_eq!(positions.first(), Some(&0));
    assert_eq!(positions.last(), Some(&before.len()));
    assert!(positions.windows(2).all(|w| w[0] < w[1]));
    let mut disk = std::fs::File::open(&dst.path)?;
    assert_eq!(disk.metadata()?.len(), before.len());
    disk.seek(SeekFrom::End(-7))?;
    let mut trailer = [0; 7];
    disk.read_exact(&mut trailer)?;
    assert_eq!(&trailer, b"trailer");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.blocks() * 512 < before.len() / 2 {
            assert!(disk.metadata()?.blocks() * 512 < before.len() / 2);
        }
    }
    Ok(())
}

#[test]
fn delete_is_opt_in_child_first_and_cancellable() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let src = floppy(&dir.path().join("a.img"), &[("/same", b"ok")])?;
    let dst = floppy(
        &dir.path().join("b.img"),
        &[
            ("/same", b"ok"),
            ("/extra/", b""),
            ("/extra/sub/", b""),
            ("/extra/sub/a", b"a"),
            ("/extra/sub/b", b"b"),
            ("/extra.txt", b"C"),
        ],
    )?;
    let plan = tree::diff(&src, &dst, &mut |_| true)?;
    assert_eq!(plan.len(), 5);
    tree::sync(&src, &dst, &mut |_| true)?;
    assert_eq!(tree::diff(&src, &dst, &mut |_| true)?, plan);
    let original = std::fs::read(&dst.path)?;
    let mut options = tree::SyncOptions::default();
    options.delete = true;
    let mut seen = Vec::new();
    let result = tree::sync_with_options(&src, &dst, &options, &mut |p| {
        if p.operation == "delete" {
            seen.push(p.path.to_owned());
            return p.path != "/extra";
        }
        true
    });
    assert!(matches!(
        result,
        Err(Error::Cancelled {
            operation: "delete"
        })
    ));
    assert_eq!(seen.len(), 5);
    assert!(std::fs::read(&dst.path)? == original);
    assert_eq!(std::fs::read_dir(dir.path())?.count(), 2);
    assert_eq!(
        tree::sync_with_options(&src, &dst, &options, &mut |_| true)?,
        plan
    );
    assert!(tree::diff(&src, &dst, &mut |_| true)?.is_empty());
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn delete_preview_and_apply() -> Result<()> {
    let dir = tempfile::tempdir()?;
    floppy(&dir.path().join("a.img"), &[("/added", b"new")])?;
    let dst = floppy(&dir.path().join("b.img"), &[("/extra", b"old")])?;
    let original = std::fs::read(&dst.path)?;
    let run = |args: &[&str]| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_fstool"))
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    let preview = run(&["sync", "a.img", "b.img", "--delete", "--dry-run"]);
    assert!(preview.contains("Delete\t/extra"), "{preview}");
    assert!(std::fs::read(&dst.path)? == original);
    assert_eq!(run(&["sync", "a.img", "b.img", "--delete"]), preview);
    assert_eq!(run(&["diff", "a.img", "b.img", "--json"]).trim(), "[]");
    Ok(())
}

#[cfg(feature = "ext")]
#[test]
fn delete_refuses_extra_symlinks_and_hard_links_after_regular_files() -> Result<()> {
    use fstool::fs::{Filesystem, ext::Ext};
    let dir = tempfile::tempdir()?;
    let src = floppy(&dir.path().join("empty.img"), &[])?;
    let mut opts = tree::SyncOptions::default();
    opts.delete = true;
    for kind in ["symlink", "hardlink"] {
        let dst = Target::parse(dir.path().join(kind).to_str().unwrap());
        let mut img = Image::builder().ext4().create(&dst.path)?;
        img.write("/z", b"ordinary")?;
        img.write("/a", b"payload")?;
        img.close()?;
        fstool::inspect::with_target_device(&dst, |dev| {
            let mut fs = Ext::open(dev)?;
            if kind == "symlink" {
                fs.create_symlink(dev, Path::new("/b"), Path::new("/a"), Default::default())?;
            } else {
                fs.hardlink(dev, Path::new("/a"), Path::new("/b"))?;
            }
            fs.flush(dev)
        })?;
        let original = std::fs::read(&dst.path)?;
        let mut visited = Vec::new();
        let result = tree::sync_with_options(&src, &dst, &opts, &mut |p| {
            if p.operation == "delete" {
                visited.push(p.path.to_owned());
            }
            true
        });
        assert!(matches!(result, Err(Error::Unsupported(_))), "{result:?}");
        assert_eq!(visited.first().unwrap(), "/z");
        assert_eq!(visited.last().unwrap(), "/b");
        assert!(std::fs::read(&dst.path)? == original);
    }
    Ok(())
}
