//! Run with `cargo run --example image --no-default-features --features ext,qcow2`.

use fstool::block::Qcow2Backend;
use fstool::{Image, Result};

fn main() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let base = dir.path().join("base.qcow2");
    let work = dir.path().join("work.qcow2");
    let mut image = Image::builder()
        .ext4()
        .autogrow(true)
        .max_size(64 << 20)
        .qcow2()
        .create(&base)?;
    image.mkdir("/etc")?;
    image.write("/etc/hostname", b"base\n")?;

    // Close the parent's journal and continue in a writable child.
    let mut child = image.snapshot(&work)?;
    child.write("/etc/hostname", b"work\n")?;
    child.write("/payload", vec![42; 4 << 20])?;
    child.close()?;

    // Read-only inspection can also estimate reclaimable qcow2 space.
    let mut reader = Image::open_read_only(&work)?;
    reader.verify()?;
    let stats = reader.stats()?;
    assert_eq!(stats.backing_chain, vec![base.clone()]);
    println!(
        "{} virtual bytes, {:?} allocated on host, {:?} reclaimable",
        stats.virtual_bytes, stats.allocated_bytes, stats.reclaimable_bytes
    );
    assert_eq!(
        Image::open_read_only(&base)?.read("/etc/hostname")?,
        b"base\n"
    );
    assert_eq!(reader.read("/etc/hostname")?, b"work\n");
    reader.close()?;

    // Keep the checkpoint and its delta together. A restore makes an
    // independent file that no longer needs either of them.
    let delta = dir.path().join("changes.qcow2");
    let restored = dir.path().join("restored.raw");
    let changes = Qcow2Backend::backup(&work, &base, &delta)?;
    assert!(changes.changed_bytes > 0);
    Qcow2Backend::verify_chain(&delta)?;
    Qcow2Backend::restore(&delta, &restored)?;
    let mut copy = Image::open_read_only(restored)?;
    copy.verify()?;
    assert_eq!(copy.read("/etc/hostname")?, b"work\n");
    assert_eq!(copy.read("/payload")?, vec![42; 4 << 20]);
    Ok(())
}
