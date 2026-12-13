//! Run with `cargo run --example qcow2_snapshots --no-default-features --features ext,qcow2`.
//! All images live in a temporary directory for the duration of the example.

use std::io::Read;
use std::path::Path;

use fstool::Result;
use fstool::block::{BlockDevice, Qcow2Backend, imageops};
use fstool::fs::ext::{Ext, FormatOpts, FsKind, extjournal};
use fstool::fs::{FileMeta, Filesystem};

fn main() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let base = dir.path().join("base.qcow2");
    let work = dir.path().join("work.qcow2");
    let retry = dir.path().join("retry.qcow2");
    let flat = dir.path().join("flat.qcow2");

    // Format only the root of the chain. The formatter grows the device
    // from one filesystem block to fit the initial metadata.
    {
        let mut opts = FormatOpts::default();
        opts.kind = FsKind::Ext4;
        opts.block_size = 4096;
        opts.autogrow = true;
        let mut disk = Qcow2Backend::create(&base, u64::from(opts.block_size), 65536)?;
        let mut ext = Ext::format_with(&mut disk, &opts)?;
        ext.flush(&mut disk)?;
        disk.sync()?;
    }
    add(&base, Qcow2Backend::open(&base)?, "/original", b"shared")?;

    // From here on, keep base unchanged. Each child is already formatted.
    let child = Qcow2Backend::create_snapshot(&base, &work)?;
    let before = child.total_size();
    add(&work, child, "/update", &vec![0x42; 4 << 20])?;
    assert!(Qcow2Backend::open_read_only(&work)?.total_size() > before);

    // Roll back to the original and take a different path, keeping work.
    let child = Qcow2Backend::create_snapshot(&base, &retry)?;
    assert_eq!(child.total_size(), before);
    add(&retry, child, "/alternative", b"second attempt")?;
    let mut disk = Qcow2Backend::open_read_only(&retry)?;
    let ext = Ext::open(&mut disk)?;
    assert!(ext.lookup_dir_entry(&mut disk, 2, b"update")?.is_none());

    // Flatten the successful branch to a fresh, independent file.
    imageops::convert_image(&work, &flat, &Default::default())?;
    let mut disk = Qcow2Backend::open(&flat)?;
    assert!(disk.backing_file().is_none());
    let ext = Ext::open(&mut disk)?;
    assert!(ext.is_autogrow());
    let ino = ext.path_to_inode(&mut disk, "/original")?;
    let mut body = String::new();
    ext.open_file_reader(&mut disk, ino)?
        .read_to_string(&mut body)?;
    assert_eq!(body, "shared");
    ext.path_to_inode(&mut disk, "/update")?;
    Ok(())
}

/// Own the writable device so it closes before the next snapshot.
/// On an interrupted session, keep the journal with the image. A later
/// begin_session recovers it before accepting new writes.
fn add(image: &Path, mut disk: Qcow2Backend, name: &str, bytes: &[u8]) -> Result<()> {
    let mut ext = Ext::open(&mut disk)?;
    assert!(ext.is_autogrow());
    let journal = extjournal::journal_path_for(image);
    extjournal::begin_session(&mut ext, &mut disk, &journal)?;
    ext.create_file_streaming(
        &mut disk,
        Path::new(name),
        &mut &bytes[..],
        bytes.len() as u64,
        FileMeta::with_mode(0o644),
    )?;
    extjournal::end_session(&mut ext, &mut disk, &journal)?;
    disk.sync()?;
    println!(
        "{} after adding {name} has {} virtual bytes",
        image.display(),
        disk.total_size()
    );
    Ok(())
}
