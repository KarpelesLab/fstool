#![cfg(all(feature = "std", feature = "fat"))]

use fstool::{
    Error, Image, Result,
    inspect::Target,
    tree::{self, Difference},
};
use std::path::Path;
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
