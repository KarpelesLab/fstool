//! cargo run --example placement -- card.img
//! Creates a new FAT32 image and leaves it available for inspection.
use fstool::fs::{OpenFlags, Placement};
use fstool::{Image, Result};
use std::io::Write;

fn main() -> Result<()> {
    let Some(path) = std::env::args_os().nth(1) else {
        return Err(fstool::Error::InvalidArgument(
            "provide a new image path".into(),
        ));
    };
    let mut image = Image::builder().fat32().max_size(64 << 20).create(path)?;
    let placement = Placement {
        alignment: 1 << 20,
        min_offset: 8 << 20,
        end: Some(16 << 20),
    };
    let path = "/firmware.bin";
    image.create_contiguous_in(path, 2 << 20, placement)?;
    {
        // Keep the initial reservation. Opening with truncate would discard it.
        let mut file = image.open_file_rw(path, OpenFlags::default())?;
        file.write_all(b"Firmware data")?;
        file.sync()?;
    }
    image.flush()?;
    let layout = image.file_layout(path)?;
    assert_eq!(layout.extents.len(), 1);
    let extent = layout.extents[0];
    assert!(placement.accepts(extent.offset, extent.length));
    println!(
        "{} initialized bytes at volume offset {}",
        extent.valid_bytes, extent.offset
    );

    image.write("/events.log", b"Header")?;
    image.preallocate("/events.log", 4 << 20)?;
    image.flush()?;
    let space = image.free_space_stats()?;
    println!(
        "{} free bytes, largest run {} bytes",
        space.free_bytes, space.largest_bytes
    );
    image.verify()?;
    image.close()
}
