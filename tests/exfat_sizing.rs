//! Source-sized hosted exFAT outputs and in-memory conversion.
#![cfg(all(feature = "cli", feature = "exfat"))]

use fstool::memconv::MemImage;
use std::fs;
use std::process::Command;

#[test]
fn populated_create_can_outgrow_default_without_an_explicit_size() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let src = dir.join("src");
    fs::create_dir(&src).unwrap();
    let body = vec![29; (16 << 20) + 17];
    fs::write(src.join("large"), &body).unwrap();
    fs::write(src.join("small"), b"file").unwrap();
    let size = fstool::analyze::size_for_source(&fstool::repack::Source::HostDir(src), "exfat")
        .unwrap()
        .unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_fstool"))
        .current_dir(dir)
        .args(["create", "-t", "exfat", "src", "-o", "volume.img"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let raw = fs::read(dir.join("volume.img")).unwrap();
    assert_eq!(raw.len() as u64, size);
    let mut image = MemImage::open(raw).unwrap();
    assert!(image.read_file("/large").unwrap() == body);
    let converted = image.convert("exfat").unwrap();
    assert_eq!(converted.len() as u64, size);
    let mut reopened = MemImage::open(converted).unwrap();
    assert_eq!(reopened.read_file("/small").unwrap(), b"file");
    assert!(reopened.read_file("/large").unwrap() == body);
}
