#![cfg(feature = "qcow2")]

use fstool::Result;
#[cfg(feature = "qcow2-crypto")]
use fstool::block::BlockDevice;
use fstool::block::Qcow2Backend;
use fstool::block::qcow2::ParentDigest;
use std::fs;

#[test]
fn strict_restore_refuses_a_plain_delta() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let base = dir.path().join("base.img");
    let leaf = dir.path().join("leaf.qcow2");
    let plain = dir.path().join("plain.qcow2");
    let out = dir.path().join("out.raw");
    fs::write(&base, [7; 65536])?;
    drop(Qcow2Backend::create_snapshot(&base, &leaf)?);
    Qcow2Backend::backup(&leaf, &base, &plain)?;
    assert!(Qcow2Backend::restore_with_digest(&plain, &out, ParentDigest::Required).is_err());
    assert!(!out.exists());
    #[cfg(feature = "qcow2-crypto")]
    {
        // Trusted hash of the raw checkpoint, supplied out of band.
        let sha = "07dcb6d11a03624831513672ffdb84d6b1730f54e90aaace444fe3a8ea9b2163";
        let checked = dir.path().join("checked.raw");
        Qcow2Backend::restore_with_digest(&plain, &checked, ParentDigest::Expected(sha))?;
        assert_eq!(fs::read(checked)?, [7; 65536]);
    }
    Qcow2Backend::restore(&plain, &out)?;
    assert_eq!(fs::read(&out)?, [7; 65536]);
    #[cfg(not(feature = "qcow2-crypto"))]
    {
        let checked = dir.path().join("checked.qcow2");
        assert!(Qcow2Backend::backup_with_digest(&leaf, &base, &checked).is_err());
        assert!(!checked.exists());
    }
    Ok(())
}

#[test]
#[cfg(feature = "qcow2-crypto")]
fn verifies_logical_checkpoint_including_its_ancestors() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = |n: &str| dir.path().join(n);
    let base = path("base.raw");
    let checkpoint = path("checkpoint.qcow2");
    let leaf = path("leaf.qcow2");
    let delta = path("delta.qcow2");
    let out = path("out.raw");
    let mut expected = vec![7; 2 * 1024 * 1024 + 512];
    fs::write(&base, &expected)?;
    let mut parent = Qcow2Backend::create_snapshot(&base, &checkpoint)?;
    parent.write_at(512, &[8; 512])?;
    parent.sync()?;
    drop(parent);
    expected[512..1024].fill(8);
    let hash = "2ee36b9eb8716a1ff1398e414265091cc0468ebad7ff290529491770af567e54";
    let mut child = Qcow2Backend::create_snapshot(&checkpoint, &leaf)?;
    child.write_at(1 << 20, &[9; 512])?;
    child.sync()?;
    drop(child);
    expected[1 << 20..(1 << 20) + 512].fill(9);
    Qcow2Backend::backup_with_digest(&leaf, &checkpoint, &delta)?;
    assert_eq!(
        Qcow2Backend::inspect_chain(&delta)?[0]
            .parent_sha256
            .as_deref(),
        Some(hash)
    );
    if let Ok(check) = std::process::Command::new("qemu-img")
        .arg("check")
        .arg(&delta)
        .output()
    {
        assert!(check.status.success(), "{check:?}");
    }
    assert!(
        Qcow2Backend::restore_with_digest(&delta, &out, ParentDigest::Expected(&"0".repeat(64)))
            .is_err()
    );
    assert!(!out.exists());
    Qcow2Backend::verify_chain_with_digest(&delta, ParentDigest::Expected(hash))?;
    Qcow2Backend::restore_with_digest(&delta, &out, ParentDigest::Required)?;
    assert_eq!(fs::read(out)?, expected);

    // A replacement of the same length with one changed byte in an
    // ancestor must fail even if the delta would mask that byte.
    let mut replacement = fs::read(&base)?;
    replacement[1 << 20] ^= 1;
    fs::write(&base, replacement)?;
    assert!(Qcow2Backend::verify_chain(&delta).is_err());
    let bad = path("refused.img");
    assert!(Qcow2Backend::restore(&delta, &bad).is_err());
    assert!(!bad.exists());
    Ok(())
}

#[test]
#[cfg(all(feature = "qcow2-crypto", feature = "cli"))]
fn cli_digest_policy() -> Result<()> {
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("base"), [0; 65536])?;
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_fstool"))
            .current_dir(dir.path())
            .arg("snapshot")
            .args(args)
            .output()
            .unwrap()
    };
    for args in [
        &["base", "-o", "leaf.qcow2"][..],
        &[
            "backup",
            "leaf.qcow2",
            "--since",
            "base",
            "--parent-sha256",
            "-o",
            "delta.qcow2",
        ],
        &["verify", "delta.qcow2", "--require-parent-sha256"],
        &[
            "restore",
            "delta.qcow2",
            "--require-parent-sha256",
            "-o",
            "out",
        ],
    ] {
        let out = run(args);
        assert!(out.status.success(), "{args:?} {out:?}");
    }
    fs::write(dir.path().join("base"), [1; 65536])?;
    let out = run(&["verify", "delta.qcow2"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("SHA-256"));
    Ok(())
}
