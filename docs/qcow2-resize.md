# Resize the qcow2 container

`fstool resize` changes the virtual device in place. It leaves partition boundaries and filesystem sizes alone. Close all writers first. Keep a backup and leave every image used as a backing file unchanged.

```sh
fstool resize work.qcow2 8G
fstool resize work.qcow2 4G
qemu-img check work.qcow2
```

Sizes must be positive multiples of 512 bytes. Growth adds zero-filled space. Extend any partition or filesystem afterwards as appropriate. Before shrinking, reduce the filesystem and partition first and account for any partition table at the end of the disk.

By default a shrink refuses to drop nonzero bytes. Only use `--discard` if every byte beyond the new end can be lost. Zero bytes can still be required by a filesystem or partition. A successful shrink releases whole data clusters for reuse inside the image. The host file may stay the same length.

```rust
use fstool::block::imageops::resize_container;
use std::path::Path;

let report = resize_container(Path::new("work.qcow2"), 8 << 30, &Default::default())?;
println!("{} to {} virtual bytes", report.old_size, report.new_size);
```

`ContainerResizeOptions::shrink` accepts `ShrinkData::Discard` for the same behavior as `--discard`. The return value records any actual loss of nonzero guest bytes in `discarded_data`.

This operation validates the image's active mappings and reference counts before changing capacity. It supports unencrypted qcow2 images without internal snapshots or persistent bitmaps. An overlay cannot shrink below its backing size. Flatten the active image first if needed. After an interrupted resize check the image before continuing. Growth refuses hidden full-cluster mappings left beyond the previous end.
