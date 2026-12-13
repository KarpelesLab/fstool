# Reading Btrfs

The `btrfs` feature includes a native, read-only reader for the top-level
filesystem on a single device. It is part of the `filesystems` feature
group. You can list and read files in images without mounting them,
installing Btrfs utilities or using administrator privileges.

```sh
fstool info disk.btrfs
fstool ls disk.btrfs /
fstool cat disk.btrfs /sub/hello
```

Use `inspect::open` for the common filesystem API. To read the label,
UUID and sector or node size, use `fs::btrfs::Btrfs::open`. The device must
start at the volume. For a partition, pass a slice of the underlying disk.

```rust
use fstool::{block::FileBackend, inspect};
use std::{io::{Read, Seek, SeekFrom}, path::Path};

let mut dev = FileBackend::open_read_only("disk.btrfs")?;
let mut fs = inspect::open(&mut dev)?;
let mut file = fs.open_file_ro(&mut dev, Path::new("/sub/hello"))?;
file.seek(SeekFrom::Start(1))?;
let mut buffer = [0; 256];
let n = file.read(&mut buffer)?;
println!("Read {n} bytes");
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Coverage and limits

- The reader uses the primary superblock at 64 KiB. It resolves logical
  addresses through the system chunk array and chunk tree, then visits
  the root and filesystem trees by key. Single and DUP chunk profiles
  are supported. For DUP it uses the first copy only.
- CRC32C checksums, tree block addresses, generations and owners are
  checked for metadata as it is read. File payload checksums are not
  verified. This reader does not perform scrubbing, log replay or repair.
- Inline and regular uncompressed extents, shared extent offsets,
  preallocated ranges and sparse holes are supported. Seeks use an
  in-memory extent map built on file open. A single lookup visits at most
  65,536 tree blocks. The reader accepts up to 1,048,576 chunks and
  1,048,576 extents per file.
- Paths and symlink targets must be UTF-8. Read symbolic links explicitly
  with `read_symlink`. Hard links share the same inode identity. Inode
  numbers must fit the common API's 32-bit fields. The reader does not
  report extended attributes or calculate allocatable free space.
- Volumes requiring multiple devices, RAID, other checksum algorithms,
  log replay or a different default subvolume are unsupported. A directory
  with a nested subvolume cannot be enumerated. File opens reject
  compressed and encrypted data. The backend does not write images.

## Testing with btrfs-progs

The integration tests generate temporary images with `mkfs.btrfs` when
it is on PATH. They cover single and duplicated metadata, a multi-level
directory index, data and metadata reads, and checksum failures.

```sh
cargo test --locked --no-default-features --features btrfs --test btrfs
```

To create a small example in a fresh temporary directory, run

```sh
d=$(mktemp -d)
mkdir -p "$d/root/sub"
printf 'hello\n' >"$d/root/sub/hello"
ln -s sub/hello "$d/root/link"
truncate -s 128M "$d/disk.btrfs"
mkfs.btrfs --rootdir "$d/root" "$d/disk.btrfs"
fstool cat "$d/disk.btrfs" /sub/hello
```
