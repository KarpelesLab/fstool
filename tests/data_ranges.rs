#![cfg(feature = "std")]

use fstool::Result;
use fstool::block::{BlockDevice, FileBackend, MemoryBackend, SlicedBackend};
use std::io::{Seek, SeekFrom};

#[test]
fn raw_and_partition_ranges_cover_data_and_leave_the_cursor_alone() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("sparse");
    let mut disk = FileBackend::create(&path, (8 << 20) + 7)?;
    let last = disk.total_size() - 1;
    for at in [1, 985_321, 2 << 20, last] {
        disk.write_at(at, &[1])?;
    }
    disk.sync()?;
    disk.seek(SeekFrom::Start(29))?;
    for start in [0, 1, 2, 100_000, 985_321, 2 << 20, last, last + 1, u64::MAX] {
        let mut pos = start;
        while let Some(range) = disk.next_data_range(pos)? {
            assert!(pos <= range.start && range.start < range.end && range.end <= last + 1);
            assert!(
                ![1, 985_321, 2 << 20, last]
                    .iter()
                    .any(|off| (pos..range.start).contains(off))
            );
            pos = range.end;
        }
        assert!(pos > last);
        assert_eq!(disk.stream_position()?, 29);
    }
    let mut slice = SlicedBackend::new(&mut disk, 985_320, 3)?;
    let r = slice.next_data_range(1)?.unwrap();
    assert_eq!(r.start, 1);
    assert!(r.end <= 3);
    assert!(slice.next_data_range(3)?.is_none());
    assert_eq!(MemoryBackend::new(10).next_data_range(3)?, Some(3..10));
    Ok(())
}

#[test]
fn android_sparse_holes_and_nonzero_fills() -> Result<()> {
    use fstool::block::{AndroidSparse, android};
    let dir = tempfile::tempdir()?;
    let mut disk = MemoryBackend::new(4096 * 5);
    disk.write_at(4096, &[1; 4096])?;
    disk.write_at(4096 * 3 + 100, b"raw")?;
    let path = dir.path().join("disk.img");
    android::encode_seekable(&mut disk, &mut std::fs::File::create(&path)?, 4096)?;
    let mut boxed: Box<dyn BlockDevice> = Box::new(AndroidSparse::open(&path)?);
    assert_eq!(boxed.next_data_range(0)?, Some(4096..8192));
    assert_eq!(boxed.next_data_range(4099)?, Some(4099..8192));
    assert_eq!(boxed.next_data_range(8192)?, Some(12288..16384));
    assert_eq!(boxed.next_data_range(16384)?, None);
    Ok(())
}

#[cfg(feature = "qcow2")]
#[test]
fn qcow2_skips_absent_tables_but_never_skips_backing_data() -> Result<()> {
    use fstool::block::Qcow2Backend;
    let dir = tempfile::tempdir()?;
    let parent = dir.path().join("disk.qcow2");
    let child = dir.path().join("overlay.qcow2");
    let cs = 4096;
    let end = 8u64 << 30;
    let mut disk = Qcow2Backend::create(&parent, end, cs)?;
    disk.write_at(8234, &[2; 4096])?;
    disk.write_at(end - 1, &[1])?;
    assert_eq!(disk.next_data_range(0)?, Some(8192..16384));
    assert_eq!(disk.next_data_range(8200)?, Some(8200..16384));
    assert_eq!(disk.next_data_range(16384)?, Some(end - 4096..end));
    assert!(disk.next_data_range(end)?.is_none());
    disk.discard(8192, 4096)?;
    assert_eq!(disk.next_data_range(0)?, Some(12288..16384));
    disk.sync()?;
    drop(disk);
    let mut overlay = Qcow2Backend::create_snapshot(&parent, &child)?;
    assert!(
        overlay
            .next_data_range(end - 1)?
            .unwrap()
            .contains(&(end - 1))
    );
    Ok(())
}

#[test]
fn copy_skips_only_known_holes_and_zeroes_a_nonempty_destination() -> Result<()> {
    use fstool::block::imageops::copy_device;
    let dir = tempfile::tempdir()?;
    let len = 3 * (1 << 20) + 13;
    let mut src = FileBackend::create(dir.path().join("source.raw"), len)?;
    let mut bytes = vec![0u8; len as usize + 10];
    for at in [500, 1 << 20, len - 5] {
        src.write_at(at, b"bytes")?;
        bytes[at as usize..][..5].copy_from_slice(b"bytes");
    }
    bytes[len as usize + 5..].fill(89);
    for prezeroed in [true, false] {
        let mut dst = MemoryBackend::from_bytes(vec![89; len as usize + 10]);
        if prezeroed {
            dst.zero_range(0, len + 5)?;
        }
        let mut points = Vec::new();
        copy_device(&mut src, &mut dst, len + 5, prezeroed, |done, total| {
            assert_eq!(total, len + 5);
            points.push(done);
            true
        })?;
        assert!(dst.as_slice() == bytes);
        assert_eq!(points[0], 0);
        assert_eq!(points.last(), Some(&(len + 5)));
        assert!(points.windows(2).all(|pair| pair[0] < pair[1]));
        for invalid in [len - 1, len + 11] {
            assert!(copy_device(&mut src, &mut dst, invalid, false, |_, _| panic!()).is_err());
        }
        assert!(matches!(
            copy_device(&mut src, &mut dst, len, prezeroed, |done, _| done == 0),
            Err(fstool::Error::Cancelled { .. })
        ));
    }
    Ok(())
}

#[test]
fn cancelling_conversion_even_on_the_final_chunk_does_not_publish() -> Result<()> {
    use fstool::block::imageops::{ConvertOptions, ImageKind, convert_image_with_progress};
    use std::fs;
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("disk.raw");
    let size = 5 << 20;
    fs::write(&source, vec![17; size])?;
    for target in [
        ImageKind::Raw,
        ImageKind::AndroidSparse,
        #[cfg(feature = "qcow2")]
        ImageKind::Qcow2,
        #[cfg(feature = "sparse-image")]
        ImageKind::SparseImage,
        #[cfg(feature = "sparse-image")]
        ImageKind::SparseBundle,
        #[cfg(feature = "dmg-write")]
        ImageKind::Udif,
        #[cfg(feature = "vmdk")]
        ImageKind::Vmdk,
        #[cfg(feature = "vhdx")]
        ImageKind::Vhdx,
    ] {
        let mut opts = ConvertOptions::default();
        opts.target = Some(target);
        let dst = dir.path().join(target.name());
        if target != ImageKind::SparseBundle {
            fs::write(&dst, b"keep")?;
        }
        for limit in [0, 1, size] {
            let mut points = Vec::new();
            let result = convert_image_with_progress(&source, &dst, &opts, |done, total| {
                assert_eq!(total, size as u64);
                points.push(done);
                done < limit as u64
            });
            assert!(
                matches!(
                    result,
                    Err(fstool::Error::Cancelled {
                        operation: "convert"
                    })
                ),
                "{target:?}: {result:?}"
            );
            assert_eq!(points.first(), Some(&0));
            assert!(points.windows(2).all(|p| p[0] < p[1]));
            if limit == size {
                assert_eq!(points.last(), Some(&(size as u64)));
                assert!(points.len() >= 3, "{target:?}");
            }
            if target == ImageKind::SparseBundle {
                assert!(!dst.exists());
            } else {
                assert_eq!(fs::read(&dst)?, b"keep");
            }
        }
    }
    assert!(
        !fs::read_dir(dir.path())?.any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with('.'))
    );
    Ok(())
}

#[cfg(all(feature = "qcow2", feature = "gzip"))]
#[test]
fn cancel_compression_before_publication() -> Result<()> {
    use fstool::block::imageops::{ConvertOptions, ImageKind, convert_image_with_progress};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("disk.raw");
    let out = dir.path().join("disk.qcow2");
    std::fs::write(&path, vec![42; 1 << 20])?;
    std::fs::write(&out, b"original")?;
    let mut opts = ConvertOptions::default();
    opts.target = Some(ImageKind::Qcow2);
    opts.qcow2_compression = Some((0, 1));
    let result = convert_image_with_progress(&path, &out, &opts, |done, total| done < total);
    assert!(matches!(
        result,
        Err(fstool::Error::Cancelled {
            operation: "convert"
        })
    ));
    assert_eq!(std::fs::read(&out)?, b"original");
    assert_eq!(std::fs::read_dir(dir.path())?.count(), 2);
    Ok(())
}
