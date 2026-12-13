# FAT and exFAT images in Rust

Use [`Image`](../src/image.rs) for a file-backed volume. For a card connected directly to a microcontroller, use the allocator-free [`Volume` and `Straighten` traits](../src/fs/volume/mod.rs).

## Create a volume

The default build includes both filesystems. For a smaller build, select `std` and `fat` for FAT, or `std` and `exfat` for both. Enable `qcow2` for overlays. The `ext` feature is optional for FAT users.

```rust
use fstool::{Image, Result};

fn make_card() -> Result<()> {
    let mut card = Image::builder()
        .fat32()
        .max_size(64 << 20)
        .create("card.img")?;
    card.mkdir("/firmware")?;
    card.write("/firmware/boot.bin", b"firmware bytes")?;
    card.close()
}
```

Use `.exfat()` in place of `.fat32()` for exFAT. Both create fixed-size filesystems. `max_size` includes metadata and rounds down to whole 512-byte sectors. The formatter rejects sizes that cannot hold the requested filesystem. A 64 MiB volume works for either. Automatic growth is specific to ext. With `ext` enabled, the default for creation remains ext4. Without it, choose a filesystem explicitly.

Creation refuses existing paths. The suffixes `.qcow2`, `.qcow` and `.q2` choose qcow2. Use `.raw()` or `.qcow2()` to override that choice.

## Open and edit

`Image::open("card.img")?` opens an existing volume for editing. `Image::open_read_only("card.img")?` permits reads and dry runs. Both detect the container and filesystem by content, including FAT12 and FAT16. An explicit `.fat32()` or `.exfat()` on the builder requires that exact format.

For an existing partition use `Image::builder().partition(0).open("disk.img")?`. Rust partition indexes start at zero. The same partition in the CLI is `disk.img:1`. Encryption applies to the container. Set `.password(passphrase)` on creation or open with `luks` for raw images or `qcow2-crypto` for qcow2.

`filesystem()` returns the detected name. `capabilities()` reports the current handle's operations.

| Flag | Meaning |
| --- | --- |
| `writable` | Edits are allowed on this handle. |
| `autogrow` | Automatic growth is active. Always false for FAT and exFAT. |
| `straighten` | The filesystem supports contiguous relocation. Read-only handles allow previews only. |
| `verify` | A native metadata verifier is available. FAT12/16/32 and exFAT support it. |
| `snapshot` | The qcow2 feature is enabled and the image is unencrypted. |

Use absolute paths within the volume. `read`, `write`, `mkdir`, `remove`, `list` and `metadata` operate on guest paths. For large files use `open_file` or `open_file_rw`. Flush a writable stream and drop it before calling `Image::flush`. The latter persists the directory and allocation metadata. Use `close` to receive any final write errors.

## Obtain a contiguous byte range

```rust
use fstool::fs::{StraightenOpts, StraightenStatus};
use fstool::{Image, Result};

fn locate_boot() -> Result<()> {
    let mut card = Image::open("card.img")?;
    let path = "/firmware/boot.bin";
    let preview = card.straighten_with(path, &StraightenOpts { dry_run: true })?;
    let report = match preview.status {
        StraightenStatus::WouldMove => card.straighten(path)?,
        _ => preview,
    };
    if let Some(range) = report.contiguous_range() {
        println!("file occupies {range:?}");
    } else {
        println!("no data range available ({:?})", report.status);
    }
    card.close()
}
```

Flush pending edits before a preview. It reserves no space. Moving a fragmented file requires a separate free run large enough for the entire file. `NoSpace` leaves the file in place. `contiguous_range()` returns a range only for `Moved` and `AlreadyContiguous`. It excludes cluster padding. Recheck after later edits.

The range starts at byte zero of the mounted **logical volume**. For a partition on a raw, unencrypted disk, add the partition start in bytes. For encrypted or qcow2 images, use the decrypted or virtual device to read the range. Do not use it as an offset in the host container file.

FAT and exFAT have no journal. Keep exclusive access during edits. An interruption during relocation can leave lost clusters or incomplete metadata. Check the volume before editing again. For an unencrypted raw or qcow2 image, `let mut work = card.snapshot("work.qcow2")?;` closes the parent and opens a writable overlay. Subsequent edits affect the child. Keep the parent available and unchanged while any child depends on it.

Run [the complete example](../examples/image_fat.rs) with `cargo run --example image_fat`. It fragments a file on each format, previews and performs the move, and checks the contents after reopening.
