//! Storage reports must use the same container decoding as read-only opens.
#![cfg(all(
    feature = "cli",
    any(
        feature = "apfs",
        feature = "ext",
        feature = "archive",
        all(feature = "tar", feature = "gzip")
    )
))]

use std::path::Path;
use std::process::Command;

fn run(dir: &Path, args: &[&str]) -> Vec<u8> {
    let out = Command::new(env!("CARGO_BIN_EXE_fstool"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn report(dir: &Path, path: &str) -> serde_json::Value {
    serde_json::from_slice(&run(dir, &["info", "--json", path])).unwrap()
}

#[cfg(any(feature = "ext", feature = "apfs"))]
#[test]
fn converted_images_report_the_selected_filesystem() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let fs = if cfg!(feature = "ext") {
        "ext4"
    } else {
        "apfs"
    };
    run(dir, &["create", "-t", fs, "-o", "base", "--size", "8MiB"]);
    let original = report(dir, "base");
    assert_eq!(original["container"], "raw");
    assert_eq!(original["filesystem"], fs);
    assert!(original["free_bytes"].as_u64().unwrap() > 0);
    let kinds: &[&str] = &[
        "android-sparse",
        #[cfg(feature = "vmdk")]
        "vmdk",
        #[cfg(feature = "vhdx")]
        "vhdx",
        #[cfg(all(feature = "dmg-write", feature = "gzip"))]
        "udif",
        #[cfg(feature = "sparse-image")]
        "sparseimage",
        #[cfg(feature = "sparse-image")]
        "sparsebundle",
        #[cfg(feature = "qcow2")]
        "qcow2",
    ];
    for &kind in kinds {
        let name = format!("converted-{kind}.bin");
        run(dir, &["convert", "base", &name, "--to", kind]);
        let info = report(dir, &name);
        assert_eq!(info["container"], kind);
        assert_eq!(info["virtual_bytes"], 8 << 20);
        assert_eq!(info["filesystem"], fs);
        assert_eq!(info["free_bytes"], original["free_bytes"]);
        assert_eq!(info["encrypted"], false);
        if kind == "sparsebundle" {
            assert!(info["allocated_bytes"].is_null());
        }
        let fast: serde_json::Value =
            serde_json::from_slice(&run(dir, &["info", "--json", "--fast", &name])).unwrap();
        let mut expected = info;
        expected["reclaimable_bytes"] = serde_json::Value::Null;
        assert_eq!(fast, expected);
    }
}

#[cfg(all(feature = "tar", feature = "gzip"))]
#[test]
fn compressed_tar_report_uses_expanded_size() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("data")).unwrap();
    std::fs::write(dir.join("data/test"), vec![5; 16384]).unwrap();
    run(dir, &["repack", "data", "data.tar.gz"]);
    let info = report(dir, "data.tar.gz");
    assert_eq!(info["container"], "gzip");
    assert_eq!(info["filesystem"], "tar");
    assert!(info["virtual_bytes"].as_u64().unwrap() > 16384);
}

#[cfg(feature = "archive")]
#[test]
fn split_reports_do_not_claim_a_single_volumes_allocation() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("data")).unwrap();
    std::fs::write(dir.join("data/test"), vec![5; 180 << 10]).unwrap();
    run(
        dir,
        &[
            "create",
            "-t",
            "zip",
            "data",
            "-o",
            "out.zip",
            "-O",
            "compression=stored,split=64KiB",
        ],
    );
    let info = report(dir, "out.z01");
    assert_eq!(info["container"], "split");
    assert!(info["allocated_bytes"].is_null());
    assert!(info["virtual_bytes"].as_u64().unwrap() > 180 << 10);
    assert_eq!(info, report(dir, "out.zip"));
}
