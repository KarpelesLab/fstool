//! Run with `cargo run --example image_fat`.
use fstool::fs::{OpenFlags, StraightenOpts};
use fstool::{Image, Result};
use std::io::Write;

fn main() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for (name, builder) in [
        ("fat32.img", Image::builder().fat32()),
        ("exfat.img", Image::builder().exfat()),
    ] {
        let path = dir.path().join(name);
        let mut card = builder.max_size(64 << 20).create(&path)?;
        card.mkdir("/firmware")?;
        let boot = "/firmware/boot.bin";
        let cluster = card.statfs()?.block_size as usize;
        // Another file between two writes splits the firmware into two runs.
        card.write(boot, vec![42; cluster])?;
        card.write("/version.txt", b"v1")?;
        {
            let flags = OpenFlags {
                append: true,
                ..Default::default()
            };
            let mut tail = card.open_file_rw(boot, flags)?;
            tail.write_all(b"tail")?;
            tail.flush()?;
        }
        card.flush()?;

        let plan = card.straighten_with(boot, &StraightenOpts { dry_run: true })?;
        println!("{} has {} fragment(s)", card.filesystem(), plan.fragments);
        let report = card.straighten(boot)?;
        if let Some(bytes) = report.contiguous_range() {
            println!("volume-relative bytes {bytes:?}");
        }
        card.close()?;

        let mut reader = Image::open_read_only(&path)?;
        assert_eq!(&reader.read(boot)?[cluster..], b"tail");
        if reader.capabilities().verify {
            reader.verify()?;
        }
    }
    Ok(())
}
