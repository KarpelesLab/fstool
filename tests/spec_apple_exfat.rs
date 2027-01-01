//! TOML construction of exFAT and APFS volumes.
#![cfg(all(feature = "spec", any(feature = "apfs", feature = "exfat")))]

use fstool::memconv::MemImage;
use fstool::spec::{Spec, build};
use std::fs;

fn build_with_payload(text: &str) -> Vec<u8> {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("payload"), [23; 65_537]).unwrap();
    let spec = Spec::parse(&text.replace("@src@", &src.to_string_lossy())).unwrap();
    let out = tmp.path().join("result.img");
    build(&spec, &out).unwrap();
    fs::read(out).unwrap()
}

fn check_payload(bytes: &[u8]) {
    let mut img = MemImage::open(bytes.to_vec()).unwrap();
    assert!(img.read_file("/payload").unwrap() == [23; 65_537]);
}

#[cfg(feature = "exfat")]
#[test]
fn bare_exfat_uses_format_options_and_can_be_reopened() {
    let bytes = build_with_payload(
        r#"
        [filesystem]
        type = "exfat"
        volume_label = "MEDIA"
        source = '@src@'
        volume_id = 1234
        [filesystem.options]
        sectors_per_cluster_shift = 2
    "#,
    );
    assert_eq!(bytes.len(), 16 << 20);
    assert_eq!(bytes[109], 2);
    assert_eq!(&bytes[64..72], &[0; 8]);
    assert_eq!(&bytes[100..104], &1234u32.to_le_bytes());
    check_payload(&bytes);
}

#[cfg(feature = "apfs")]
#[test]
fn bare_apfs_uses_block_size_and_volume_name() {
    let bytes = build_with_payload(
        r#"
        [filesystem]
        type = "apfs"
        volume_label = "Mac"
        size = "8MiB"
        block_size = 8192
        source = '@src@'
    "#,
    );
    assert_eq!(bytes.len(), 8 << 20);
    assert_eq!(&bytes[36..40], &8192u32.to_le_bytes());
    assert_eq!(&bytes[40..48], &1024u64.to_le_bytes());
    check_payload(&bytes);
}

#[cfg(all(feature = "exfat", feature = "apfs"))]
#[test]
fn gpt_both_filesystems_and_partition_types() {
    let bytes = build_with_payload(
        r#"
        [image]
        size = "32MiB"
        partition_table = "gpt"
        [[partitions]]
        type = "exfat"
        size = "8MiB"
        [partitions.filesystem]
        type = "exfat"
        source = '@src@'
        [partitions.filesystem.options]
        bytes_per_sector_shift = 12
        [[partitions]]
        type = "apfs"
        size = "remaining"
        [partitions.filesystem]
        type = "apfs"
        source = '@src@'
    "#,
    );
    assert_eq!(
        &bytes[1024..1040],
        &uuid::uuid!("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7").to_bytes_le()
    );
    assert_eq!(
        &bytes[1152..1168],
        &uuid::uuid!("7c3457ef-0000-11aa-aa11-00306543ecac").to_bytes_le()
    );
    let exfat = &bytes[1 << 20..9 << 20];
    assert_eq!(&exfat[64..72], &256u64.to_le_bytes());
    assert!(exfat[..12 * 4096] == exfat[12 * 4096..24 * 4096]);
    check_payload(exfat);
    check_payload(&bytes[9 << 20..bytes.len() - 33 * 512]);
}

#[cfg(feature = "exfat")]
#[test]
fn workspace_mbr_exfat_sets_the_correct_disk_offset() {
    let mut ws = fstool::memedit::Workspace::new_disk(8 << 20, "mbr").unwrap();
    ws.add_partition(None, "exfat", None, "exfat", "").unwrap();
    let bytes = ws.export().unwrap();
    assert_eq!(bytes[446 + 4], 7);
    let exfat = &bytes[1 << 20..];
    assert_eq!(&exfat[64..72], &2048u64.to_le_bytes());
    assert!(exfat[..12 * 512] == exfat[12 * 512..24 * 512]);
}

#[test]
fn unknown_options_are_rejected_before_publication() {
    let formats: &[&str] = &[
        #[cfg(feature = "apfs")]
        "apfs",
        #[cfg(feature = "exfat")]
        "exfat",
    ];
    for name in formats {
        let spec = Spec::parse(&format!(
            r#"
            [filesystem]
            type = "{name}"
            size = "8MiB"
            [filesystem.options]
            unused_key = 123
        "#
        ))
        .unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("result.img");
        let msg = build(&spec, &path).unwrap_err().to_string();
        assert!(msg.contains("unused_key"), "{msg}");
        assert!(!path.exists());
    }
}
