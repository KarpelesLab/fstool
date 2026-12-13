#![cfg(all(feature = "std", any(unix, windows)))]

//! Lock lifetime across raw files, qcow2 chains, the high-level API and CLI.

use fstool::Result;
use fstool::block::{BlockDevice, FileBackend, LockedFile};
use std::io::ErrorKind;

fn assert_locked<T>(result: Result<T>) {
    match result {
        Err(fstool::Error::Io(e)) if e.kind() == ErrorKind::WouldBlock => {}
        Err(e) => panic!("expected image lock conflict, got {e}"),
        Ok(_) => panic!("unexpectedly opened a locked file"),
    }
}

#[test]
fn regular_file_aliases_are_locked_before_truncation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("a.raw");
    let alias = dir.path().join("b.raw");
    let mut writer = FileBackend::create_new(&path, 4096)?;
    writer.write_at(0, b"protected")?;
    std::fs::hard_link(&path, &alias)?;
    assert_locked(FileBackend::open(&path));
    assert_locked(FileBackend::open_read_only(&alias));
    assert_locked(FileBackend::create(&alias, 0));
    assert_eq!(
        LockedFile::create(&path).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    drop(writer);

    let mut reader = FileBackend::open_read_only(&path)?;
    let other = FileBackend::open_read_only(&alias)?;
    for size in [2048, 8192] {
        assert_locked(fstool::block::imageops::resize_container(
            &path,
            size,
            &Default::default(),
        ));
    }
    assert_locked(FileBackend::create(&path, 1));
    drop(other);
    assert_locked(FileBackend::open(&alias));
    let mut buf = [0; 9];
    reader.read_at(0, &mut buf)?;
    assert_eq!(&buf, b"protected");
    assert_eq!(reader.total_size(), 4096);
    drop(reader);
    FileBackend::open(&path)?;
    Ok(())
}

#[cfg(feature = "qcow2")]
#[test]
fn children_hold_shared_locks_on_every_ancestor() -> Result<()> {
    use fstool::block::{MemoryBackend, Qcow2Backend, qcow2::compress};
    let dir = tempfile::tempdir()?;
    let base = dir.path().join("base.raw");
    let parent = dir.path().join("parent.qcow2");
    let first = dir.path().join("first.qcow2");
    let second = dir.path().join("second.qcow2");
    std::fs::write(&base, vec![0x5a; 1 << 20])?;
    Qcow2Backend::create_snapshot(&base, &parent)?;
    let parent_reader = Qcow2Backend::open_read_only(&parent)?;
    let mut a = Qcow2Backend::create_snapshot(&parent, &first)?;
    let mut b = Qcow2Backend::create_snapshot(&parent, &second)?;
    a.write_at(0, b"a")?;
    b.write_at(0, b"b")?;
    drop(parent_reader);
    let unchanged = std::fs::read(&parent)?;
    assert_locked(FileBackend::open(&base));
    assert_locked(Qcow2Backend::open(&parent));
    assert_locked(Qcow2Backend::open_read_only(&first));
    assert_locked(Qcow2Backend::create(&parent, 1 << 20, 65536));
    let mut source = MemoryBackend::new(4096);
    assert_locked(compress::write_compressed_image(
        &mut source,
        &parent,
        65536,
        compress::CTYPE_ZLIB,
        1,
    ));
    assert_eq!(std::fs::read(&parent)?, unchanged);
    drop(a);
    assert_locked(FileBackend::open(&base));
    drop(b);
    let writer = FileBackend::open(&base)?;
    // Failure at the last ancestor must release both child locks.
    assert_locked(Qcow2Backend::open(&first));
    FileBackend::open(&first)?;
    FileBackend::open(&parent)?;
    drop(writer);
    let mut a = Qcow2Backend::open_read_only(&first)?;
    let mut bytes = [0; 2];
    a.read_at(0, &mut bytes)?;
    assert_eq!(bytes, [b'a', 0x5a]);
    Ok(())
}

#[cfg(all(feature = "qcow2", feature = "ext", feature = "cli"))]
#[test]
fn cli_cannot_modify_a_live_images_backing_chain() -> Result<()> {
    use fstool::Image;
    use std::process::Command;

    for ext in ["raw", "qcow2"] {
        let dir = tempfile::tempdir()?;
        let base = dir.path().join(format!("parent.{ext}"));
        let child = dir.path().join("child.qcow2");
        let mut parent = Image::builder().create(&base)?;
        parent.write("/original", b"protected")?;
        parent.snapshot(&child)?.close()?;
        let mut image = Image::open_read_only(&child)?;

        let cli = |command: &str| {
            Command::new(env!("CARGO_BIN_EXE_fstool"))
                .arg(command)
                .arg(&base)
                .arg("/original")
                .output()
        };
        let out = cli("rm")?;
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("locked"),
            "rm failed for another reason: {stderr}"
        );
        let out = cli("cat")?;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, b"protected");
        assert_eq!(image.read("/original")?, b"protected");
        image.close()?;
        assert_eq!(
            Image::open_read_only(&base)?.read("/original")?,
            b"protected"
        );
    }
    Ok(())
}
