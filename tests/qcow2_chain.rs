#![cfg(feature = "qcow2")]

use fstool::Result;
use fstool::block::{BlockDevice, Qcow2Backend as Qcow};
use std::fs;
use std::path::Path;
use std::process::Command;

fn contents(path: &Path) -> Result<Vec<u8>> {
    let mut q = Qcow::open_read_only(path)?;
    let mut data = vec![0; q.total_size() as usize];
    q.read_at(0, &mut data)?;
    Ok(data)
}

fn qemu_check(path: &Path) {
    if let Ok(out) = Command::new("qemu-img")
        .args(["check", "-f", "qcow2"])
        .arg(path)
        .output()
    {
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn merge_rebase_and_export_preserve_guest_data_and_original_files() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = |file: &str| dir.path().join(file);
    let root = name("root.raw");
    let parent = name("parent.qcow2");
    let src = name("sub/tip.qcow2");
    let new_base = name("replacement.raw");
    fs::create_dir(name("sub"))?;
    fs::write(&root, vec![0x33; 1 << 20])?;
    fs::write(&new_base, vec![0x99; 3 << 20])?;
    {
        let mut p = Qcow::create_snapshot(&root, &parent)?;
        p.write_at(0, b"parent bytes")?;
        p.write_at(4 << 16, b"overwritten")?;
        p.sync()?;
    }
    {
        let mut tip = Qcow::create_snapshot(&parent, &src)?;
        tip.zero_range(1 << 16, 1 << 16)?;
        tip.write_at(4 << 16, b"tip")?;
        tip.grow_to(2 << 20)?;
        tip.write_at((2 << 20) - 4, b"tail")?;
        tip.sync()?;
    }
    let chain = Qcow::inspect_chain(&src)?;
    assert_eq!(chain.len(), 3);
    assert_eq!(chain[0].virtual_size, 2 << 20);
    assert_eq!(chain[0].cluster_size, Some(65536));
    assert_eq!(chain[1].path.canonicalize()?, parent.canonicalize()?);
    assert_eq!(chain[2].format, "raw");
    assert_eq!(chain[2].cluster_size, None);
    Qcow::verify_chain(&src)?;
    let original = [&root, &parent, &src, &new_base].map(|p| fs::read(p).unwrap());
    let expected = contents(&src)?;
    let merged = name("sub/merged.qcow2");
    let twice = name("twice.qcow2");
    let rebased = name("sub/rebased.qcow2");
    let exported = name("flat.q2");
    let raw = name("flat.raw");
    Qcow::merge(&src, &merged)?;
    Qcow::merge(&merged, &twice)?;
    Qcow::rebase(&src, &new_base, &rebased)?;
    Qcow::export(&src, &exported)?;
    Qcow::export(&src, &raw)?;
    assert_eq!(fs::read(&raw)?, expected);
    for out in [&merged, &twice, &rebased, &exported] {
        assert_eq!(contents(out)?, expected);
        Qcow::verify_chain(out)?;
        qemu_check(out);
    }
    assert_eq!(
        Qcow::inspect_chain(&merged)?[1].path.canonicalize()?,
        root.canonicalize()?
    );
    assert_eq!(
        Qcow::inspect_chain(&rebased)?[1].path.canonicalize()?,
        new_base.canonicalize()?
    );
    assert_eq!(Qcow::inspect_chain(&twice)?.len(), 1);
    assert_eq!(Qcow::inspect_chain(&exported)?.len(), 1);
    assert!(Qcow::merge(&twice, name("no-parent")).is_err());
    assert!(!name("no-parent").exists());
    assert!(Qcow::merge(&src, &parent).is_err());
    assert!(Qcow::rebase(&src, &new_base, &root).is_err());
    assert!(Qcow::export(&src, &new_base).is_err());
    assert!(Qcow::export(&src, &src).is_err());
    assert_eq!(
        [&root, &parent, &src, &new_base].map(|p| fs::read(p).unwrap()),
        original
    );
    Ok(())
}

#[test]
fn a_short_middle_layer_hides_the_rest_of_a_shared_raw_parent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let base = dir.path().join("base");
    let parent = dir.path().join("parent");
    let leaf = dir.path().join("leaf");
    let merged = dir.path().join("merged");
    let mut bytes = vec![0xaa; 65536 * 4];
    // Explicit raw declarations take priority over the bytes on disk.
    bytes[..4].copy_from_slice(b"QFI\xfb");
    fs::write(&base, &bytes)?;
    Qcow::create_with_backing(&parent, 5457, 4096, Some((&base, Some("raw"))))?;
    Qcow::create_with_backing(&leaf, 65536 * 3 + 5, 65536, Some((&parent, Some("qcow2"))))?;
    Qcow::merge(&leaf, &merged)?;
    assert_eq!(Qcow::inspect_chain(&merged)?[1].format, "raw");
    let got = contents(&merged)?;
    assert_eq!(&got[..5457], &bytes[..5457]);
    assert!(got[5457..].iter().all(|&b| b == 0));
    Qcow::verify_chain(&merged)?;
    Ok(())
}

#[test]
fn chain_diagnostics_report_missing_parents_cycles_and_bad_refcounts() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let base = dir.path().join("base");
    let leaf = dir.path().join("leaf");
    let output = dir.path().join("out");
    let mut root = Qcow::create(&base, 1 << 20, 4096)?;
    root.write_at(0, b"base data")?;
    root.sync()?;
    drop(root);
    let mut child = Qcow::create_snapshot(&base, &leaf)?;
    child.zero_range(0, 65536)?;
    let off = child.header().backing_file_offset as usize;
    drop(child);

    let mut bytes = fs::read(&base)?;
    fs::remove_file(&base)?;
    let err = Qcow::inspect_chain(&leaf).unwrap_err();
    assert!(err.to_string().contains("base"), "{err}");
    fs::hard_link(&leaf, &base)?;
    assert!(
        Qcow::verify_chain(&leaf)
            .unwrap_err()
            .to_string()
            .contains("cyclic")
    );
    fs::remove_file(&base)?;
    assert_eq!(&fs::read(&leaf)?[off..off + 4], b"base");

    // The child shadows the damaged data. Checking only the visible
    // bytes would miss this error in a parent.
    bytes[2 * 4096..2 * 4096 + 2].fill(0);
    fs::write(&base, bytes)?;
    assert!(
        Qcow::verify_chain(&leaf)
            .unwrap_err()
            .to_string()
            .contains("refcount")
    );
    assert!(Qcow::export(&leaf, &output).is_err());
    assert!(!output.exists());
    assert_eq!(fs::read_dir(dir.path())?.count(), 2);
    Ok(())
}

#[test]
fn validates_and_exports_an_external_qemu_chain() -> Result<()> {
    if Command::new("qemu-img").arg("--version").output().is_err() {
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let base = dir.path().join("base.raw");
    let compressed = dir.path().join("parent.qcow2");
    let leaf = dir.path().join("tip.qcow2");
    let flat = dir.path().join("flat.qcow2");
    let bytes: Vec<_> = (0..(1 << 20)).map(|i| (i % 251) as u8).collect();
    fs::write(&base, &bytes)?;
    let status = Command::new("qemu-img")
        .args(["convert", "-q", "-f", "raw", "-c", "-O", "qcow2"])
        .arg(&base)
        .arg(&compressed)
        .status()?;
    assert!(status.success());
    let status = Command::new("qemu-img")
        .args([
            "create",
            "-q",
            "-f",
            "qcow2",
            "-F",
            "qcow2",
            "-b",
            "parent.qcow2",
        ])
        .arg(&leaf)
        .status()?;
    assert!(status.success());
    #[cfg(feature = "gzip")]
    {
        Qcow::verify_chain(&leaf)?;
        Qcow::export(&leaf, &flat)?;
        qemu_check(&flat);
        assert_eq!(contents(&flat)?, bytes);
    }
    #[cfg(not(feature = "gzip"))]
    assert!(Qcow::export(&leaf, &flat).is_err());
    Ok(())
}

#[cfg(feature = "ext")]
#[test]
fn dirty_hidden_parent_blocks_rebuild_until_settled() -> Result<()> {
    use fstool::fs::ext::{Ext, FormatOpts, FsKind, extjournal};

    let dir = tempfile::tempdir()?;
    let base = dir.path().join("base.qcow2");
    let leaf = dir.path().join("child.qcow2");
    let output = dir.path().join("out.qcow2");
    let journal = dir.path().join("unrelated-name");
    {
        let mut q = Qcow::create(&base, 1024, 4096)?;
        let mut opts = FormatOpts::default();
        opts.kind = FsKind::Ext4;
        opts.autogrow = true;
        opts.blocks_per_group = 256;
        let mut ext = Ext::format_with(&mut q, &opts)?;
        ext.flush(&mut q)?;
        extjournal::begin_session(&mut ext, &mut q, &journal)?;
        q.sync()?;
    }
    {
        // The unchecked constructor permits a custom overlay. Hide the
        // parent's superblock to make the leaf alone appear clean.
        let mut q = Qcow::create_with_backing(&leaf, 0, 4096, Some((&base, Some("qcow2"))))?;
        q.zero_range(0, 4096)?;
        q.sync()?;
    }
    let before = fs::read(&base)?;
    assert!(
        Qcow::verify_chain(&leaf)
            .unwrap_err()
            .to_string()
            .contains("settle")
    );
    assert!(Qcow::merge(&leaf, &output).is_err());
    assert!(Qcow::create_snapshot(&base, &output).is_err());
    assert!(!output.exists());
    assert_eq!(fs::read_dir(dir.path())?.count(), 3);
    assert_eq!(fs::read(&base)?, before);
    extjournal::settle_image(&mut Qcow::open(&base)?, &journal)?;
    Qcow::merge(&leaf, &output)?;
    assert_eq!(contents(&leaf)?, contents(&output)?);
    Ok(())
}

#[test]
fn verifies_metadata_pointers_and_reserved_bits() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("corrupt.qcow2");
    let mut q = Qcow::create(&image, 65536, 4096)?;
    q.write_at(0, b"data")?;
    q.sync()?;
    let l1 = q.header().l1_table_offset as usize;
    drop(q);
    let mut bytes = fs::read(&image)?;
    let l2 = (u64::from_be_bytes(bytes[l1..l1 + 8].try_into().unwrap())
        & fstool::block::qcow2::l1l2::OFFSET_MASK) as usize;
    bytes[l2 + 7] |= 2;
    fs::write(&image, &bytes)?;
    assert!(
        Qcow::verify_chain(&image)
            .unwrap_err()
            .to_string()
            .contains("reserved")
    );
    bytes[l2..l2 + 8].copy_from_slice(&(l1 as u64).to_be_bytes());
    fs::write(&image, bytes)?;
    assert!(
        Qcow::verify_chain(&image)
            .unwrap_err()
            .to_string()
            .contains("overlaps metadata")
    );
    Ok(())
}

#[test]
fn max_depth_includes_a_terminal_raw_parent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut parent = dir.path().join("base.raw");
    fs::write(&parent, [0u8; 4096])?;
    let depth = fstool::block::qcow2::MAX_BACKING_DEPTH;
    for n in 0..depth {
        let child = dir.path().join(format!("{n}.qcow2"));
        Qcow::create_snapshot(&parent, &child)?;
        parent = child;
    }
    assert_eq!(Qcow::inspect_chain(&parent)?.len(), depth + 1);
    let too_deep = dir.path().join("too-deep.qcow2");
    assert!(Qcow::create_snapshot(&parent, &too_deep).is_err());
    assert!(!too_deep.exists());
    assert_eq!(fs::read_dir(dir.path())?.count(), depth + 1);
    Ok(())
}
