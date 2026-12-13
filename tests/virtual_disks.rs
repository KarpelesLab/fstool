#![cfg(any(feature = "vmdk", feature = "vhdx"))]

use fstool::Result;
use fstool::block::{
    BlockDevice,
    imageops::{ImageKind, convert_image},
    open_image, open_image_read_only,
};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    path::Path,
    process::Command,
};

fn kinds() -> &'static [ImageKind] {
    &[
        #[cfg(feature = "vmdk")]
        ImageKind::Vmdk,
        #[cfg(feature = "vhdx")]
        ImageKind::Vhdx,
    ]
}

fn qemu(args: &[&str]) {
    let out = Command::new("qemu-img").args(args).output().unwrap();
    assert!(out.status.success(), "{args:?}: {out:?}");
}

const LEN: usize = (3 << 20) + 512;
fn input() -> Vec<u8> {
    let mut b = vec![0; LEN];
    b[4..32].fill(0x42);
    b[65534..65540].fill(0xa1);
    b[LEN - 70..].fill(0x73);
    b
}

fn assert_disk(path: &Path, raw: &[u8], kind: ImageKind) -> Result<()> {
    assert_eq!(ImageKind::detect(path)?, kind);
    let mut disk = open_image(path)?;
    assert_eq!(disk.total_size(), raw.len() as u64);
    assert!(disk.write_at(0, &[0]).is_err());
    let mut b = [0; 128];
    disk.read_at(65480, &mut b)?;
    assert_eq!(b, raw[65480..65608]);
    disk.seek(SeekFrom::End(-100))?;
    assert_eq!(disk.read(&mut b)?, 100);
    assert_eq!(b[..100], raw[raw.len() - 100..]);
    assert!(disk.read_at(raw.len() as u64 - 2, &mut b).is_err());
    let mut buf = Vec::new();
    open_image_read_only(path)?.read_to_end(&mut buf)?;
    assert_eq!(buf, raw);
    Ok(())
}

#[test]
fn convert_roundtrip_and_qemu_interop() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("input.raw");
    let raw = input();
    fs::write(&source, &raw)?;
    for &kind in kinds() {
        let out = dir.path().join(format!("out.{}", kind.name()));
        let report = convert_image(&source, &out, &Default::default())?;
        assert_eq!((report.source, report.target), (ImageKind::Raw, kind));
        assert_disk(&out, &raw, kind)?;
        let restored = dir.path().join("restored.raw");
        let report = convert_image(&out, &restored, &Default::default())?;
        assert_eq!((report.source, report.target), (kind, ImageKind::Raw));
        assert_eq!(fs::read(&restored)?, raw);
        if Command::new("qemu-img").arg("--version").output().is_err() {
            continue;
        }
        let a = source.to_str().unwrap();
        let b = out.to_str().unwrap();
        qemu(&["compare", "-f", "raw", "-F", kind.name(), a, b]);
        if kind == ImageKind::Vmdk {
            qemu(&["check", b]);
        }
        let foreign = dir.path().join("foreign.img");
        let p = foreign.to_str().unwrap();
        qemu(&["convert", "-f", "raw", "-O", kind.name(), a, p]);
        assert_disk(&foreign, &raw, kind)?;
        if kind == ImageKind::Vhdx {
            qemu(&[
                "convert",
                "-f",
                "raw",
                "-O",
                "vhdx",
                "-o",
                "subformat=fixed",
                a,
                p,
            ]);
            assert_disk(&foreign, &raw, kind)?;
        }
    }
    Ok(())
}

#[test]
fn invalid_size_and_bare_prefix_never_overwrite_outputs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let src = dir.path().join("data.img");
    for &kind in kinds() {
        let dst = dir.path().join(format!("out.{}", kind.name()));
        fs::write(&dst, b"keep")?;
        let mut data = vec![0; 8193];
        if kind == ImageKind::Vmdk {
            data[..4].copy_from_slice(b"KDMV");
        } else {
            data[..8].copy_from_slice(b"vhdxfile");
        }
        fs::write(&src, data)?;
        assert_eq!(ImageKind::detect(&src)?, ImageKind::Raw);
        assert!(convert_image(&src, &dst, &Default::default()).is_err());
        assert_eq!(fs::read(&dst)?, b"keep");
    }
    Ok(())
}

#[cfg(feature = "vhdx")]
#[test]
fn checks_vhdx_redundancy_bounds_and_dirty_log() -> Result<()> {
    use fstool::{block::VhdxBackend, crc::crc32c};
    let dir = tempfile::tempdir()?;
    let raw = dir.path().join("data.raw");
    let disk = dir.path().join("out.vhdx");
    fs::write(&raw, input())?;
    convert_image(&raw, &disk, &Default::default())?;
    let bytes = fs::read(&disk)?;
    let mut corrupt = bytes.clone();
    for page in [1, 3] {
        corrupt[page * 65536 + 5] ^= 1;
    }
    fs::write(&disk, &corrupt)?;
    assert_disk(&disk, &input(), ImageKind::Vhdx)?;
    for page in [2, 4] {
        let mut bad = corrupt.clone();
        bad[page * 65536 + 5] ^= 1;
        fs::write(&disk, &bad)?;
        assert!(VhdxBackend::open_read_only(&disk).is_err());
    }
    let mut bad = bytes.clone();
    let head = &mut bad[131072..131072 + 4096];
    head[48] = 42;
    head[4..8].fill(0);
    let crc = crc32c(head);
    head[4..8].copy_from_slice(&crc.to_le_bytes());
    fs::write(&disk, &bad)?;
    assert!(VhdxBackend::open_read_only(&disk).is_err());
    for mapping in [6u64 | (3 << 20), 6 | (100 << 20), 7, 0x86] {
        let mut bad = bytes.clone();
        bad[2 << 20..(2 << 20) + 8].copy_from_slice(&mapping.to_le_bytes());
        fs::write(&disk, &bad)?;
        assert!(
            VhdxBackend::open_read_only(&disk)?
                .read_at(0, &mut [0; 512])
                .is_err()
        );
    }
    Ok(())
}

#[cfg(feature = "vmdk")]
#[test]
fn refuses_vmdk_parents_and_reads_across_grain_tables() -> Result<()> {
    use fstool::block::VmdkBackend;
    let dir = tempfile::tempdir()?;
    let src = dir.path().join("disk.img");
    let dst = dir.path().join("disk.vmdk");
    let mut raw = vec![0; (32 << 20) + 512];
    raw[(32 << 20) - 8..(32 << 20) + 8].fill(7);
    fs::write(&src, &raw)?;
    convert_image(&src, &dst, &Default::default())?;
    assert!(dst.metadata()?.len() < 1 << 20);
    let mut b = [0; 16];
    VmdkBackend::open_read_only(&dst)?.read_at((32 << 20) - 8, &mut b)?;
    assert_eq!(b, [7; 16]);
    let mut h = fs::read(&dst)?;
    let off = h.windows(10).position(|w| w == b"parentCID=").unwrap();
    h[off + 10] = b'1';
    fs::write(&dst, &h)?;
    assert!(VmdkBackend::open_read_only(&dst).is_err());
    h[off + 10] = b'f';
    h[56..64].fill(255);
    fs::write(&dst, &h)?;
    assert!(VmdkBackend::open_read_only(&dst).is_err());
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn cli_converts_in_both_directions() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let src = dir.path().join("input.raw");
    let dst = dir.path().join("restored.raw");
    let raw = input();
    fs::write(&src, &raw)?;
    for &kind in kinds() {
        let mid = dir.path().join(format!("virtual.{}", kind.name()));
        for (a, b) in [(&src, &mid), (&mid, &dst)] {
            let out = Command::new(env!("CARGO_BIN_EXE_fstool"))
                .arg("convert")
                .arg(a)
                .arg(b)
                .output()?;
            assert!(out.status.success(), "{out:?}");
        }
        assert_eq!(ImageKind::detect(&mid)?, kind);
        assert_eq!(fs::read(&dst)?, raw);
        let before = fs::read(&mid)?;
        let out = Command::new(env!("CARGO_BIN_EXE_fstool"))
            .arg("convert")
            .arg(&mid)
            .arg(&mid)
            .output()?;
        assert!(!out.status.success());
        assert_eq!(fs::read(&mid)?, before);
    }
    Ok(())
}

#[cfg(feature = "vhdx")]
#[test]
fn vhdx_skips_bitmap_slots_between_chunks() -> Result<()> {
    use fstool::block::VhdxBackend;
    let dir = tempfile::tempdir()?;
    let src = dir.path().join("raw");
    let dst = dir.path().join("disk.vhdx");
    fs::write(&src, input())?;
    convert_image(&src, &dst, &Default::default())?;
    // Enlarge the disk metadata without creating a multi-GiB raw file.
    // With 2 MiB blocks and 512-byte sectors, BAT entry 2048 is the
    // bitmap and entry 2049 is the payload for byte 2^32.
    let mut bytes = fs::read(&dst)?;
    let disk_size = (3 << 20) + 65536 + 8;
    bytes[disk_size..disk_size + 8].copy_from_slice(&((1u64 << 32) + 512).to_le_bytes());
    let bat = 2 << 20;
    bytes.copy_within(bat..bat + 8, bat + 2049 * 8);
    bytes[bat..bat + 8].fill(0);
    fs::write(&dst, bytes)?;
    let mut disk = VhdxBackend::open_read_only(&dst)?;
    let mut data = [0u8; 32];
    disk.read_at(1 << 32, &mut data)?;
    assert_eq!(&data[4..], &[0x42; 28]);
    Ok(())
}

#[test]
fn explicitly_selected_target_and_failed_publication() -> Result<()> {
    use fstool::block::imageops::ConvertOptions;
    let dir = tempfile::tempdir()?;
    let src = dir.path().join("raw");
    let dst = dir.path().join("disk.img");
    let raw = input();
    fs::write(&src, &raw)?;
    for &kind in kinds() {
        let mut opts = ConvertOptions::default();
        opts.target = Some(kind);
        convert_image(&src, &dst, &opts)?;
        assert_disk(&dst, &raw, kind)?;
        // An invalid input recognized by its signature must never be
        // converted as raw container bytes over an existing destination.
        let bad = dir.path().join(format!("bad.{}", kind.name()));
        let mut data = fs::read(&dst)?;
        data.truncate(512);
        fs::write(&bad, data)?;
        assert!(convert_image(&bad, &dst, &opts).is_err());
        assert_disk(&dst, &raw, kind)?;
    }
    Ok(())
}

#[cfg(any(feature = "ext", feature = "fat"))]
#[test]
fn builder_does_not_create_bare_disks_under_container_suffixes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for ext in ["vmdk", "VHDX"] {
        let dst = dir.path().join(format!("test.{ext}"));
        let outcome = fstool::Image::builder().max_size(64 << 20).create(&dst);
        assert!(matches!(outcome, Err(fstool::Error::Unsupported(_))));
        assert!(!dst.exists());
        assert!(fstool::block::create_image(&dst, 1 << 20, &Default::default()).is_err());
        assert!(!dst.exists());
    }
    Ok(())
}

#[test]
fn conversion_refuses_aliases_and_respects_destination_locks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let src = dir.path().join("source.raw");
    let original = input();
    fs::write(&src, &original)?;
    for &kind in kinds() {
        let disk = dir.path().join(format!("disk.{}", kind.name()));
        fs::write(&disk, b"old")?;
        #[cfg(any(unix, windows))]
        {
            let reader = fstool::block::LockedFile::open(&disk, true)?;
            assert!(convert_image(&src, &disk, &Default::default()).is_err());
            assert_eq!(fs::read(&disk)?, b"old");
            drop(reader);
        }
        // convert_image replaces an unrelated regular destination only
        // once the full virtual disk has been synced.
        convert_image(&src, &disk, &Default::default())?;
        let bytes = fs::read(&disk)?;
        assert!(convert_image(&disk, &disk, &Default::default()).is_err());
        assert_eq!(fs::read(&disk)?, bytes);
        let alias = dir.path().join(format!("alias.{}", kind.name()));
        fs::hard_link(&src, &alias)?;
        assert!(convert_image(&src, &alias, &Default::default()).is_err());
        assert_eq!(fs::read(&alias)?, original);
        #[cfg(unix)]
        {
            let link = dir.path().join(format!("link.{}", kind.name()));
            std::os::unix::fs::symlink(&disk, &link)?;
            assert!(convert_image(&src, &link, &Default::default()).is_err());
            assert!(link.is_symlink());
            assert_eq!(fs::read(&disk)?, bytes);
        }
        assert_eq!(fs::read(&src)?, original);
    }
    Ok(())
}

#[cfg(feature = "qcow2")]
#[test]
fn qcow2_flatten_preserves_ancestors() -> Result<()> {
    use fstool::block::Qcow2Backend;
    let dir = tempfile::tempdir()?;
    let src = dir.path().join("parent.raw");
    let overlay = dir.path().join("overlay.qcow2");
    let original = input();
    fs::write(&src, &original)?;
    let mut dev = Qcow2Backend::create_snapshot(&src, &overlay)?;
    dev.write_at(1024, &[0x5f; 512])?;
    dev.sync()?;
    drop(dev);
    let mut current = original.clone();
    current[1024..1536].fill(0x5f);
    for &kind in kinds() {
        let alias = dir.path().join(format!("alias.{}", kind.name()));
        fs::hard_link(&src, &alias)?;
        assert!(convert_image(&overlay, &alias, &Default::default()).is_err());
        assert_eq!(fs::read(&alias)?, original);
        let out = dir.path().join(format!("flat.{}", kind.name()));
        convert_image(&overlay, &out, &Default::default())?;
        assert_disk(&out, &current, kind)?;
    }
    Ok(())
}
