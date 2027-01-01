#![cfg(feature = "std")]

use fstool::block::imageops::{
    ChecksumAlgorithm, ChecksumOptions, ChecksumScope, image_checksum, image_checksum_with_progress,
};

fn exercise(path: &std::path::Path) {
    for scope in [ChecksumScope::LogicalSectors, ChecksumScope::StoredBytes] {
        let mut opts = ChecksumOptions::default();
        opts.scope = scope;
        let alg = ChecksumAlgorithm::Crc32;
        let expected = image_checksum(path, alg, &opts).unwrap();
        let mut seen = Vec::new();
        let result = image_checksum_with_progress(path, alg, &opts, |done, total| {
            assert_eq!(expected.bytes, total);
            seen.push(done);
            true
        })
        .unwrap();
        assert_eq!(result, expected);
        assert_eq!(seen.first(), Some(&0));
        assert_eq!(seen.last(), Some(&expected.bytes));
        assert!(seen.windows(2).all(|w| w[0] < w[1]));
        for boundary in seen {
            let mut last = None;
            let error = image_checksum_with_progress(path, alg, &opts, |done, _| {
                last = Some(done);
                done < boundary
            })
            .unwrap_err();
            assert!(matches!(
                error,
                fstool::Error::Cancelled {
                    operation: "checksum"
                }
            ));
            assert_eq!(last, Some(boundary));
        }
    }
}

#[test]
fn check_progress_and_cancel_each_chunk() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk.raw");
    std::fs::write(&path, vec![17u8; (2 << 20) + 512]).unwrap();
    exercise(&path);
    #[cfg(feature = "dmg-write-zlib")]
    {
        let dmg = dir.path().join("disk.dmg");
        fstool::block::imageops::convert_image(&path, &dmg, &Default::default()).unwrap();
        exercise(&dmg);
    }
}

#[cfg(feature = "cli")]
#[test]
fn cli_reports_progress_separately() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk.raw");
    std::fs::write(&path, [12u8; 512]).unwrap();
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_fstool"));
    cmd.arg("checksum").arg(path);
    let plain = cmd.output().unwrap();
    let verbose = cmd.arg("--progress").output().unwrap();
    assert!(plain.status.success() && verbose.status.success());
    assert_eq!(plain.stdout, verbose.stdout);
    assert!(String::from_utf8_lossy(&verbose.stderr).contains("512/512 bytes"));
}

#[test]
fn crc_zero_runs_include_prefix_and_unaligned_tail() {
    use fstool::block::imageops::ChecksumHasher;
    for zeros in [0, 3, 4, 1023, 1024, 1025, 1026, 1027, 1_234_567] {
        let mut dense = ChecksumHasher::new(ChecksumAlgorithm::Crc32);
        dense.update(b"prefix");
        let mut sparse = dense.clone();
        dense.update(&vec![0; zeros]);
        sparse.update_zeros(zeros as u64);
        dense.update(b"suffix");
        sparse.update(b"suffix");
        assert_eq!(sparse.finish(), dense.finish(), "{zeros} zeros");
    }
    let mut huge = ChecksumHasher::new(ChecksumAlgorithm::Crc32);
    huge.update_zeros(1 << 43);
    assert_eq!(huge.finish(), 0xf1e8_ba9eu32.to_be_bytes());
}

#[test]
fn checksum_and_shrink_respect_data_beyond_sparse_gaps() -> fstool::Result<()> {
    use fstool::block::{BlockDevice, FileBackend, imageops::resize_container};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("disk.raw");
    let mut disk = FileBackend::create(&path, (5 << 20) + 7)?;
    disk.write_at(0, b"begin")?;
    disk.write_at(4 << 20, b"end")?;
    disk.sync()?;
    drop(disk);
    for algorithm in [ChecksumAlgorithm::Crc32, ChecksumAlgorithm::Md5] {
        let logical = image_checksum(&path, algorithm, &Default::default())?;
        let mut opts = ChecksumOptions::default();
        opts.scope = ChecksumScope::StoredBytes;
        let stored = image_checksum(&path, algorithm, &opts)?;
        assert_eq!(logical.value, stored.value);
        assert_eq!(logical.bytes, stored.bytes);
    }
    assert!(resize_container(&path, 512, &Default::default()).is_err());
    resize_container(&path, (4 << 20) + 512, &Default::default())?;
    assert_eq!(path.metadata()?.len(), (4 << 20) + 512);
    Ok(())
}
