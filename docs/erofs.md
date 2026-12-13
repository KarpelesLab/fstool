# Reading EROFS

The `erofs` feature enables a native, read-only reader for uncompressed
single-device EROFS filesystems. It is included in the `filesystems`
feature group. No mount, privileges or external utilities are required to
read an image.

```sh
fstool info tests/erofs_plain.img
fstool ls tests/erofs_plain.img /
fstool cat tests/erofs_plain.img /conf/message
```

The same reader is available through `inspect::open`, `AnyFs::open` and
`fs::erofs::Erofs::open`. Pass a block device starting at the volume.
When reading a partition, slice the device first.

```rust
use fstool::{block::MemoryBackend, inspect};
use std::{io::Read, path::Path};

let bytes = std::fs::read("tests/erofs_plain.img")?;
let mut dev = MemoryBackend::from_bytes(bytes);
let mut fs = inspect::open(&mut dev)?;
let mut file = fs.open_file_ro(&mut dev, Path::new("/conf/message"))?;
let mut text = String::new();
file.read_to_string(&mut text)?;
assert_eq!(text, "example\n");
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Coverage and limits

- Compact and extended inodes, flat data blocks and inline tails are
  supported. Seekable reads cross the boundary between blocks and an
  inline tail without buffering entire files.
- Directory listings, attributes, hard-link identities and symbolic link
  targets are available. Paths and targets must be UTF-8. Read links
  explicitly with `read_symlink` as lookup never follows them.
- Opening checks the superblock checksum when present and validates the
  root. Inode offsets, data bounds and directory records are checked when
  accessed. This is not a whole-volume consistency check.
- The reader skips inline xattrs when locating data. It does not expose
  xattrs, compressed or chunked files, multi-device volumes, 48-bit
  addressing, metaboxes or custom directory blocks. Listing a directory
  can return `Unsupported` when a child has an unsupported layout.
- The filesystem is immutable. There is no EROFS formatter or writer.

## Reproducing the fixture

`tests/erofs_plain.img` was made with erofs-utils 1.8.10. The image contains
a small file with a hard link and a relative symbolic link.

```sh
root=$(mktemp -d)
mkdir "$root/conf"
printf 'example\n' >"$root/conf/message"
ln "$root/conf/message" "$root/alias"
ln -s conf/message "$root/current"
chmod 755 "$root" "$root/conf"
chmod 644 "$root/conf/message"
mkfs.erofs -T1700000000 --all-root -b4096 -Lfstool \
  -U12345678-9abc-def0-1234-56789abcdef0 tests/erofs_plain.img "$root"
cargo test --locked --no-default-features --features erofs --test erofs
```

The integration suite also generates multi-block directories and files
with `mkfs.erofs` when it is on PATH.
