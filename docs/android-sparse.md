# Android sparse images

Use Android sparse images for storing or transferring a disk with long
zero or repeated-word ranges. fstool detects the format by its magic number
even when the filename ends in `.img`. A raw image with the same extension
stays raw. Support is built into any hosted (`std`) build, including builds
with a single filesystem and no compression codecs.

## Command line

```sh
fstool android-sparse pack system.raw system.img --block-size 4096
fstool android-sparse unpack system.img recovered.raw
cmp system.raw recovered.raw
```

The default block size is 4096 bytes. The expanded size must be an exact
multiple of the chosen block size. Use `--block-size 512` for a sector-aligned
disk whose size is not a multiple of 4096. Packing preserves the complete
logical disk, including partition tables, boot sectors and unused sectors.

Both commands require a new output path. fstool creates a temporary file in
the same directory, syncs it, then publishes it using a hard link. The
destination filesystem must support hard links. The input stays open for
shared reading. Keep it stable until the operation finishes.

The sparse container is read-only. To make changes, unpack to a raw file,
edit that file, flush all changes, then pack it under a new name. A zero
range can be represented by a hole in the raw output on supporting filesystems.
A nonzero fill expands to its full size, so check free space before unpacking.

## Rust API

```rust
use fstool::block::{AndroidSparse, BlockDevice, android};
use std::path::Path;

fn example(raw: &Path, packed: &Path, restored: &Path) -> fstool::Result<()> {
    let bytes = android::pack(raw, packed, 4096)?;
    let mut disk = AndroidSparse::open(packed)?;
    assert_eq!(disk.total_size(), bytes);
    assert_eq!(disk.sparse_block_size(), 4096);
    if bytes >= 512 {
        let mut sector = [0u8; 512];
        disk.read_at(0, &mut sector)?;
    }
    drop(disk);
    assert_eq!(android::unpack(packed, restored)?, bytes);
    Ok(())
}
```

`android::probe(path)?` only checks the magic. `AndroidSparse::open` validates
the image before exposing its logical bytes. The same backend is selected by
`block::open_image_read_only` and `block::open_image`. Both reject writes,
discard, zeroing and resizing. A read can start inside any chunk and
`BlockDevice::read_at` can span chunk boundaries.

`pack` reads the logical disk through fstool's image backends. Packing a
qcow2 overlay flattens the backing chain. To encode an already open device,
including a decrypted one, pass it to `android::encode`. The destination
can be any `Write` implementation, including a pipe.

```rust
use fstool::block::{BlockDevice, android};
use std::io::Write;

fn send(device: &mut dyn BlockDevice, output: &mut impl Write) -> fstool::Result<u64> {
    let bytes = android::encode(device, output, 4096)?;
    output.flush()?;
    Ok(bytes)
}
```

For a fresh file or an in-memory cursor, use `android::encode_seekable`.
It reads the disk once, writes the final CRC32 chunk, then fills in the
header and restores the output position. Both `pack` and `convert` use
this path. Consecutive skip blocks and matching fill blocks share one
chunk even when they span multiple read buffers. On backends that report
holes, both encoders skip entire empty windows and include their zeros in
the checksum in logarithmic time. RAW chunk boundaries stay the same as
for an equivalent fully allocated image.

The pipe-compatible `encode` reads its source twice with a 1 MiB buffer. The first pass
calculates the chunk count and CRC32 needed for the header. The second
writes the chunks, checks the count and checksum again, then writes a final
CRC32 chunk. If `encode` fails, discard any bytes already written to the stream.
Use `pack` to get automatic cleanup and create-only file publication.

For conversions through `block::imageops::convert_image`, set
`ConvertOptions.target` to `Some(ImageKind::AndroidSparse)` explicitly.
This uses 4096-byte blocks and follows the usual conversion policy of
replacing an existing destination only on success. An Android sparse source
is detected automatically.

## Format and limits

fstool follows the [Android sparse v1 format](https://android.googlesource.com/platform/system/core/+/refs/heads/main/libsparse/sparse_format.h)
and the [AOSP sparse reader](https://android.googlesource.com/platform/system/core/+/refs/heads/main/libsparse/sparse_read.cpp).
It reads longer file and chunk headers by skipping their extensions.

| Chunk | Logical result |
| --- | --- |
| RAW | The payload bytes |
| FILL | A four-byte pattern repeated over the range |
| DON'T CARE | Zeros |
| CRC32 | No output bytes. Checks the expanded prefix through the preceding chunk. |

Each CRC covers the expanded bytes, including zero ranges. A nonzero
header checksum covers the entire disk. A zero header checksum means the
header gives no checksum. fstool checks every CRC32 chunk, even if its
value is zero. Without supplied checksums it validates the structure, but
cannot detect an otherwise valid payload change. CRC32 does not provide
authentication.

A sparse file is interpreted as one complete image. Skip ranges read as
zeros even when another tool might leave the corresponding sectors untouched
during flashing. Do not use this workflow to merge multiple sparse fragments
whose skipped sectors should inherit data from other fragments.

The format allows up to 4,294,967,295 blocks. fstool accepts up to 1,048,576
chunks including checksums and requires the declared block count and file
length to match the chunks exactly. The reader indexes chunks in memory and
reads RAW data from the file. It checks repeated data in logarithmic time
without allocating the expanded image. The encoder accepts block sizes from
4 bytes through 1 MiB in multiples of four. It never pads or truncates a disk.
