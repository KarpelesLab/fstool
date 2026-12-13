#![cfg(all(feature = "std", feature = "exfat"))]

use fstool::block::MemoryBackend;
use fstool::fs::Filesystem;
use fstool::fs::exfat::{Exfat, FormatOpts, boot::BootSector, dir, verify::verify};
use fstool::fs::verify::{DiagCode, Truncation, VerifyOpts, VerifyReport, verify_volume};
use std::io;

struct Fixture {
    image: Vec<u8>,
    bs: BootSector,
    first: u32,
    primary: usize,
    free: u64,
}

fn fixture() -> Fixture {
    let mut dev = MemoryBackend::new(4 << 20);
    let mut fs = Exfat::format(&mut dev, &FormatOpts::default()).unwrap();
    let first = fs
        .create_file(&mut dev, "/one", &mut io::repeat(1), 4100, 0)
        .unwrap();
    fs.create_file(&mut dev, "/two", &mut io::repeat(2), 4100, 0)
        .unwrap();
    fs.create_dir(&mut dev, "/sub", 0).unwrap();
    for i in 0..50 {
        fs.create_file(&mut dev, &format!("/sub/test{i}"), &mut io::empty(), 0, 0)
            .unwrap();
    }
    let free = fs.statfs(&mut dev).unwrap().blocks_free;
    fs.flush(&mut dev).unwrap();
    let image = dev.into_bytes();
    let bs = BootSector::decode(image[..512].try_into().unwrap()).unwrap();
    let root = bs.cluster_byte_offset(bs.first_cluster_of_root_directory) as usize;
    let primary = (root..root + 4096)
        .step_by(32)
        .find(|&i| image[i] == dir::ENTRY_FILE)
        .unwrap();
    Fixture {
        image,
        bs,
        first,
        primary,
        free,
    }
}

fn check(bytes: Vec<u8>) -> VerifyReport {
    let mut dev = MemoryBackend::from_bytes(bytes.clone());
    let report = verify_volume(&mut dev, &VerifyOpts::default()).unwrap();
    assert_eq!(report.fs, "exfat");
    assert!(bytes == dev.as_slice());
    report
}

fn checksum(bytes: &mut [u8], start: usize) {
    let sum = dir::set_checksum(&bytes[start..start + 96]);
    bytes[start + 2..start + 4].copy_from_slice(&sum.to_le_bytes());
}

#[test]
fn checks_nested_directories_and_no_fat_chain_allocations() {
    let Fixture {
        mut image,
        bs,
        first,
        primary,
        free,
    } = fixture();
    let report = check(image.clone());
    assert!(report.is_clean(), "{:?}", report.diagnostics);
    assert_eq!(report.stats.files, 52);
    assert_eq!(report.stats.folders, 2);
    assert_eq!(report.stats.free_blocks, free);
    assert_eq!(report.stats.total_blocks, u64::from(bs.cluster_count));
    image[primary + 33] |= dir::SECFLAG_NO_FAT_CHAIN;
    checksum(&mut image, primary);
    let fat = bs.fat_byte_offset() as usize + 4 * first as usize;
    image[fat..fat + 8].fill(0);
    let report = check(image);
    assert!(report.is_clean(), "{:?}", report.diagnostics);
}

#[test]
fn rejects_cross_links_loops_short_chains_and_broken_entries() {
    let Fixture {
        image,
        bs,
        first,
        primary,
        ..
    } = fixture();
    let mut alias = image.clone();
    let second = primary + 96;
    alias[second + 52..second + 56].copy_from_slice(&first.to_le_bytes());
    checksum(&mut alias, second);
    assert!(check(alias).has(DiagCode::ExtentOverlap));
    let fat = bs.fat_byte_offset() as usize + 4 * first as usize;
    for (next, code) in [
        (first, DiagCode::ExtentOverlap),
        (0, DiagCode::ChainInvalid),
        (u32::MAX, DiagCode::ForkSizeMismatch),
    ] {
        let mut bad = image.clone();
        bad[fat..fat + 4].copy_from_slice(&next.to_le_bytes());
        assert!(check(bad).has(code));
    }
    let mut bad = image.clone();
    bad[primary + 2] ^= 1;
    let report = check(bad);
    assert!(report.has(DiagCode::ChecksumMismatch));
    assert!(!report.has(DiagCode::BitmapLeakedBlocks));
    let mut bad = image;
    bad[primary + 40..primary + 48].copy_from_slice(&9999u64.to_le_bytes());
    checksum(&mut bad, primary);
    assert!(check(bad).has(DiagCode::RecordInvalid));
}

#[test]
fn detects_leaked_and_missing_allocations_and_bad_metadata_checksums() {
    let Fixture {
        mut image,
        bs,
        first,
        ..
    } = fixture();
    let bitmap = bs.cluster_heap_byte_offset() as usize;
    let bit = (first - 2) as usize;
    let mut bad = image.clone();
    bad[bitmap + bit / 8] &= !(1 << (bit % 8));
    assert!(check(bad).has(DiagCode::BitmapMissingAllocation));
    let mut bad = image.clone();
    let bit = (bs.cluster_count - 1) as usize;
    bad[bitmap + bit / 8] |= 1 << (bit % 8);
    assert!(check(bad).has(DiagCode::BitmapLeakedBlocks));
    let mut bad = image.clone();
    bad[bitmap + 4096] ^= 1;
    assert!(check(bad).has(DiagCode::ChecksumMismatch));
    image[100] ^= 1;
    let report = check(image);
    assert!(report.has(DiagCode::ChecksumMismatch));
    assert!(report.has(DiagCode::AlternateHeaderMismatch));
}

#[test]
fn respects_verifier_limits_without_spurious_leaks() {
    let mut dev = MemoryBackend::from_bytes(fixture().image);
    for limit in [
        Truncation::Memory,
        Truncation::Nodes,
        Truncation::Records,
        Truncation::Extents,
    ] {
        let mut opts = VerifyOpts::default();
        match limit {
            Truncation::Memory => opts.max_bitmap_bytes = 0,
            Truncation::Nodes => opts.max_nodes = 1,
            Truncation::Records => opts.max_records = 2,
            Truncation::Extents => opts.max_extents = 3,
            _ => unreachable!(),
        }
        let report = verify(&mut dev, &opts).unwrap();
        assert!(report.truncated.contains(&limit));
        assert!(!report.is_clean());
        assert_eq!(report.error_count, 0, "{:?}", report.diagnostics);
    }
}

#[cfg(unix)]
#[test]
fn accepts_external_mkfs_exfat() {
    let image = tempfile::NamedTempFile::new().unwrap();
    image.as_file().set_len(8 << 20).unwrap();
    let result = std::process::Command::new("mkfs.exfat")
        .arg(image.path())
        .output();
    if matches!(&result, Err(e) if e.kind()==io::ErrorKind::NotFound) {
        return;
    }
    let output = result.unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = check(std::fs::read(image.path()).unwrap());
    assert!(report.is_clean(), "{:?}", report.diagnostics);
}
