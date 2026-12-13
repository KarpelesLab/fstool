#![cfg(feature = "std")]

use fstool::block::android::{self, AndroidSparse};
use fstool::block::imageops::{ConvertOptions, ImageKind, convert_image, resize_container};
use fstool::block::{self, BlockDevice, MemoryBackend};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::process::Command;

fn header(bs: u32, blocks: u32, chunks: u32, checksum: u32, extra: u16) -> Vec<u8> {
    let mut out = b"\x3a\xff\x26\xed\x01\0\x02\0".to_vec();
    out.extend((28 + extra).to_le_bytes());
    out.extend((12 + extra).to_le_bytes());
    for value in [bs, blocks, chunks, checksum] {
        out.extend(value.to_le_bytes());
    }
    out.extend(vec![0xaa; extra as usize]);
    out
}

fn chunk(out: &mut Vec<u8>, kind: u16, count: u32, data: &[u8], extra: u16) {
    out.extend(kind.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(count.to_le_bytes());
    out.extend((12 + u32::from(extra) + data.len() as u32).to_le_bytes());
    out.extend(vec![0xbb; extra as usize]);
    out.extend(data);
}

// Independently calculated zlib CRCs for the prefix and whole expanded image.
fn fixture(extra: u16) -> Vec<u8> {
    let mut bytes = header(8, 4, 5, 0x3b20_9dde, extra);
    chunk(&mut bytes, 0xcac1, 1, b"Android!", extra);
    chunk(&mut bytes, 0xcac2, 2, &[0xab, 0x88, 0xfe, 0x20], extra);
    chunk(&mut bytes, 0xcac4, 0, &0x3069_40b2u32.to_le_bytes(), extra);
    chunk(&mut bytes, 0xcac3, 1, &[], extra);
    chunk(&mut bytes, 0xcac4, 0, &0x3b20_9ddeu32.to_le_bytes(), extra);
    bytes
}

#[test]
fn reference_bytes_extensions_unaligned_reads_and_write_guards() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("plain.img");
    let bytes = fixture(4);
    fs::write(&path, &bytes).unwrap();
    let mut expanded = b"Android!".to_vec();
    expanded.extend([0xab, 0x88, 0xfe, 0x20].repeat(4));
    expanded.extend([0; 8]);
    assert!(android::probe(&path).unwrap());
    assert_eq!(ImageKind::detect(&path).unwrap(), ImageKind::AndroidSparse);
    assert_eq!(AndroidSparse::open(&path).unwrap().sparse_block_size(), 8);
    for mut dev in [
        block::open_image(&path).unwrap(),
        block::open_image_read_only(&path).unwrap(),
    ] {
        assert_eq!(dev.total_size(), 32);
        for offset in 0..=32 {
            let mut data = vec![0xff; 32 - offset];
            dev.read_at(offset as u64, &mut data).unwrap();
            assert_eq!(data, expanded[offset..]);
        }
        assert!(dev.read_at(31, &mut [0; 2]).is_err());
        assert!(dev.seek(SeekFrom::End(-33)).is_err());
        dev.seek(SeekFrom::End(-1)).unwrap();
        let mut data = [0xab; 10];
        assert_eq!(dev.read(&mut data).unwrap(), 1);
        assert_eq!(data[0], 0);
        assert_eq!(dev.read(&mut data).unwrap(), 0);
        assert!(dev.write_all(b"x").is_err());
        assert!(dev.write_at(0, b"x").is_err());
        assert!(dev.discard(0, 4).is_err());
        assert!(dev.zero_range(0, 4).is_err());
        assert!(dev.grow_to(512).is_err());
    }
    assert!(resize_container(&path, 1024, &Default::default()).is_err());
    assert_eq!(fs::read(&path).unwrap(), bytes);
    let raw = dir.path().join("unpacked");
    assert_eq!(android::unpack(&path, &raw).unwrap(), 32);
    assert_eq!(fs::read(&raw).unwrap(), expanded);
}

#[test]
fn small_file_with_eight_tib_chunk_and_crc_needs_no_expansion() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("large.img");
    for (kind, payload, crc, tail) in [
        (0xcac2, &[1, 2, 3, 4][..], 0x5a4a_1109, [2, 3, 4]),
        (0xcac3, &[][..], 0xf1e8_ba9e, [0; 3]),
    ] {
        let mut bytes = header(4096, 1 << 31, 1, crc, 0);
        chunk(&mut bytes, kind, 1 << 31, payload, 0);
        fs::write(&path, bytes).unwrap();
        let mut dev = AndroidSparse::open(&path).unwrap();
        assert_eq!(dev.total_size(), 1 << 43);
        let mut data = [0; 3];
        dev.read_at((1 << 43) - 3, &mut data).unwrap();
        assert_eq!(data, tail);
    }
}

#[test]
fn malformed_inputs_rejected_before_publication_or_raw_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad");
    let output = dir.path().join("output");
    let mut invalid = vec![
        header(0, 1, 0, 0, 0),
        header(6, 1, 0, 0, 0),
        header(4, 0, u32::MAX, 0, 0),
        header(4, 1, 0, 0, 0),
    ];
    let bytes = fixture(0);
    // Header fields, raw chunk type/size/data, fill size, both CRCs,
    // CRC block count and skip size.
    for pos in [
        4, 8, 10, 12, 16, 20, 24, 28, 32, 36, 40, 56, 68, 76, 88, 104,
    ] {
        let mut b = bytes.clone();
        b[pos] ^= 0x04;
        invalid.push(b);
    }
    invalid.push([bytes.clone(), vec![0]].concat());
    invalid.extend((4..bytes.len()).map(|end| bytes[..end].to_vec()));
    for (i, bad) in invalid.iter().enumerate() {
        fs::write(&path, bad).unwrap();
        assert!(block::open_image(&path).is_err(), "input {i}");
        assert!(android::unpack(&path, &output).is_err(), "input {i}");
        assert!(!output.exists());
    }
}

#[test]
fn encoder_is_streaming_and_file_publication_is_create_only() {
    let dir = tempfile::tempdir().unwrap();
    let raw = dir.path().join("disk.raw");
    let packed = dir.path().join("disk.img");
    let expanded = dir.path().join("new.raw");
    let mut bytes = vec![0; 4096 * 16];
    bytes.extend([9, 8, 7, 6].repeat(4096));
    bytes.extend((0..(4096 * 257)).map(|i| i as u8));
    bytes.extend([0; 4096]);
    fs::write(&raw, &bytes).unwrap();
    let len = bytes.len() as u64;
    for bs in [0, 7, 28, 1 << 21] {
        assert!(android::pack(&raw, &packed, bs).is_err());
        assert!(!packed.exists());
    }
    let mut stream = Vec::new();
    let mut src = MemoryBackend::from_bytes(bytes.clone());
    assert_eq!(android::encode(&mut src, &mut stream, 4096).unwrap(), len);
    assert_eq!(android::pack(&raw, &packed, 4096).unwrap(), len);
    assert_eq!(fs::read(&packed).unwrap(), stream);
    assert!(stream.len() < bytes.len());
    assert_eq!(&stream[28..30], &0xcac3u16.to_le_bytes());
    assert_eq!(&stream[40..42], &0xcac2u16.to_le_bytes());
    assert_eq!(&stream[56..58], &0xcac1u16.to_le_bytes());
    assert_eq!(&stream[stream.len() - 16..][..2], &0xcac4u16.to_le_bytes());
    assert_eq!(android::unpack(&packed, &expanded).unwrap(), len);
    assert_eq!(fs::read(&expanded).unwrap(), bytes);
    assert!(android::pack(&expanded, &packed, 4096).is_err());
    assert!(android::pack(&raw, &raw, 4096).is_err());
    assert!(android::unpack(&packed, &raw).is_err());
    assert_eq!(fs::read(raw).unwrap(), bytes);
    assert_eq!(fs::read(packed).unwrap(), stream);
}

#[test]
fn accepts_unchecksummed_images_and_rejects_unknown_chunks() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("unverified");
    let mut bytes = header(512, 2, 2, 0, 0);
    chunk(&mut bytes, 0xcac3, 1, &[], 0);
    chunk(&mut bytes, 0xcac1, 1, &[7; 512], 0);
    fs::write(&path, &bytes).unwrap();
    let mut data = [1; 4];
    AndroidSparse::open(&path)
        .unwrap()
        .read_at(510, &mut data)
        .unwrap();
    assert_eq!(data, [0, 0, 7, 7]);
    bytes[28] = 0xff;
    fs::write(&path, &bytes).unwrap();
    assert!(AndroidSparse::open(&path).is_err());
}

#[cfg(feature = "qcow2")]
#[test]
fn pack_preserves_qcow2_overlay_and_inherited_sectors() -> fstool::Result<()> {
    use fstool::block::Qcow2Backend;
    let dir = tempfile::tempdir()?;
    let base = dir.path().join("base.raw");
    let child = dir.path().join("child.qcow2");
    let packed = dir.path().join("packed");
    let mut expected = vec![0xab; 262144];
    fs::write(&base, &expected)?;
    let mut dev = Qcow2Backend::create_snapshot(&base, &child)?;
    dev.write_at(65535, b"overlay")?;
    expected[65535..65542].copy_from_slice(b"overlay");
    dev.zero_range(131072, 65536)?;
    expected[131072..196608].fill(0);
    dev.sync()?;
    drop(dev);
    assert_eq!(android::pack(&child, &packed, 4096)?, expected.len() as u64);
    let mut actual = Vec::new();
    AndroidSparse::open(&packed)?.read_to_end(&mut actual)?;
    assert_eq!(actual, expected);
    Ok(())
}

#[test]
fn explicit_conversion_target_and_automatic_source() {
    let dir = tempfile::tempdir().unwrap();
    let raw = dir.path().join("raw.img");
    let packed = dir.path().join("packed.img");
    let expanded = dir.path().join("expanded.img");
    let mut options = ConvertOptions::default();
    options.target = Some(ImageKind::AndroidSparse);
    fs::write(&raw, [0; 512]).unwrap();
    fs::write(&packed, b"preserve").unwrap();
    assert!(convert_image(&raw, &packed, &options).is_err());
    assert_eq!(fs::read(&packed).unwrap(), b"preserve");
    let mut source = vec![0; 8192];
    source[128] = 42;
    fs::write(&raw, &source).unwrap();
    let report = convert_image(&raw, &packed, &options).unwrap();
    assert_eq!(report.target, ImageKind::AndroidSparse);
    let report = convert_image(&packed, &expanded, &Default::default()).unwrap();
    assert_eq!(report.source, ImageKind::AndroidSparse);
    assert_eq!(report.target, ImageKind::Raw);
    assert_eq!(fs::read(expanded).unwrap(), source);
}

#[test]
fn android_tools_agree_when_installed() {
    let dir = tempfile::tempdir().unwrap();
    let raw = dir.path().join("raw");
    let packed = dir.path().join("packed");
    let expanded = dir.path().join("expanded");
    let mut bytes = [1, 2, 3, 4].repeat(2048);
    bytes.extend([0; 4096]);
    bytes.extend((0..4096).map(|v| v as u8));
    fs::write(&raw, &bytes).unwrap();
    android::pack(&raw, &packed, 4096).unwrap();
    let simg2img = Command::new("simg2img")
        .arg(&packed)
        .arg(&expanded)
        .output();
    match simg2img {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        result => {
            let out = result.unwrap();
            assert!(out.status.success(), "{out:?}");
            assert_eq!(fs::read(&expanded).unwrap(), bytes);
        }
    }
    let android = dir.path().join("android");
    let img2simg = Command::new("img2simg").arg(&raw).arg(&android).output();
    match img2simg {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        result => {
            let out = result.unwrap();
            assert!(out.status.success(), "{out:?}");
            let mut image = AndroidSparse::open(&android).unwrap();
            let mut decoded = Vec::new();
            image.read_to_end(&mut decoded).unwrap();
            assert_eq!(decoded, bytes);
        }
    }
}

#[cfg(feature = "cli")]
#[test]
fn cli_roundtrip_uses_selected_block_size_and_refuses_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let raw = dir.path().join("source.raw");
    let sparse = dir.path().join("system.img");
    let out = dir.path().join("restored.raw");
    let data = [
        vec![0; 512],
        vec![42; 512],
        (0..512).map(|n| n as u8).collect(),
    ]
    .concat();
    fs::write(&raw, &data).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_fstool"))
        .args(["android-sparse", "pack"])
        .arg(&raw)
        .arg(&sparse)
        .args(["--block-size", "512"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{:?}", result);
    assert_eq!(
        AndroidSparse::open(&sparse).unwrap().sparse_block_size(),
        512
    );
    let mut unpack = Command::new(env!("CARGO_BIN_EXE_fstool"));
    unpack
        .args(["android-sparse", "unpack"])
        .arg(&sparse)
        .arg(&out);
    let result = unpack.output().unwrap();
    assert!(result.status.success(), "{:?}", result);
    assert_eq!(fs::read(&out).unwrap(), data);
    fs::write(&out, b"keep").unwrap();
    assert!(!unpack.output().unwrap().status.success());
    assert_eq!(fs::read(out).unwrap(), b"keep");
}
