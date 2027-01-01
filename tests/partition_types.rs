//! Refuse types that would otherwise disappear when the table is reopened.
#![cfg(feature = "std")]

use fstool::memedit::Workspace;

const INCOMPATIBLE: &[(&str, &str)] = &[
    ("mbr", "bios-boot"),
    ("mbr", "7c3457ef-0000-11aa-aa11-00306543ecac"),
    ("gpt", "0x99"),
];

#[test]
fn rejected_appends_leave_the_disk_unchanged() {
    for &(label, kind) in INCOMPATIBLE {
        let mut ws = Workspace::new_disk(4 << 20, label).unwrap();
        let before = ws.export().unwrap();
        ws.add_partition(None, kind, None, "", "").unwrap_err();
        assert!(ws.export().unwrap() == before);
        assert_eq!(ws.add_partition(None, "linux", None, "", "").unwrap(), 1);
    }
}

#[cfg(feature = "spec")]
#[test]
fn incompatible_spec_does_not_publish() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("disk.img");
    std::fs::write(&file, b"original").unwrap();
    for &(label, kind) in INCOMPATIBLE
        .iter()
        .chain(&[("gpt", "empty"), ("mbr", "0x00")])
    {
        let spec = fstool::spec::Spec::parse(&format!(
            r#"
            [image]
            size = "4MiB"
            partition_table = "{label}"
            [[partitions]]
            type = "{kind}"
            size = "remaining"
            [partitions.filesystem]
            type = "ext2"
        "#
        ))
        .unwrap();
        let msg = fstool::spec::build(&spec, &file).unwrap_err().to_string();
        assert!(
            msg.contains("encoding") || msg.contains("empty partition"),
            "{msg}"
        );
        assert_eq!(std::fs::read(&file).unwrap(), b"original");
    }
}
