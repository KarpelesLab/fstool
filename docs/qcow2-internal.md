# Internal qcow2 snapshots

An internal snapshot stores a saved disk in the same qcow2 file as the active disk. Both disks can share data clusters. A backup needs the entire file and any external backing images. Use an [incremental backup](qcow2-backup-digests.md) or export a separate copy to protect against losing the container.

## Inspect and extract

Stop the VM and close all writers. With the `qcow2` feature, fstool can inspect v2 and v3 snapshot tables created by QEMU.

```sh
fstool snapshot internal list vm.qcow2
fstool snapshot internal list vm.qcow2 --json
fstool snapshot internal export vm.qcow2 before-update -o saved.raw
fstool snapshot internal export vm.qcow2 1 -o saved.qcow2
```

Supply a unique UTF-8 name or ID. Ambiguous selectors fail. Listing reads metadata only, including timestamps, virtual sizes and saved VM state sizes. It works without backing files or a decryption key. Reading the disk requires an unencrypted image, its backing chain and any required compression codecs. The snapshot's recorded size applies even if the active disk was resized. Older v2 records without a disk size use the active size.

Export copies guest disk bytes only. It excludes RAM and CPU state. The output is standalone qcow2 for `.qcow2`, `.qcow` or `.q2` and raw otherwise. Export refuses existing destinations and detected ext volumes with pending recovery or an attached external journal. It publishes a completed file using a hard link, which requires host filesystem support.

```rust
use fstool::block::{BlockDevice, Qcow2Backend};

fn inspect() -> fstool::Result<()> {
    for point in Qcow2Backend::internal_snapshots("vm.qcow2")? {
        println!("{} {:?} ({} bytes)", point.id, point.name, point.virtual_size);
    }
    let mut disk = Qcow2Backend::open_internal_snapshot("vm.qcow2", "before-update")?;
    let mut sector = [0; 512];
    disk.read_at(0, &mut sector)?;
    drop(disk);
    Qcow2Backend::export_internal_snapshot("vm.qcow2", "before-update", "saved.qcow2")
}
```

## Create the first internal snapshot

```sh
fstool snapshot internal create vm.qcow2 before-update
```

The Rust equivalent is `Qcow2Backend::create_internal_snapshot("vm.qcow2", "before-update")?`. Use a closed standalone unencrypted image without existing snapshots or autoclear features such as persistent dirty bitmaps. Close all filesystems cleanly and settle external journals first. Names can contain 1–255 UTF-8 bytes without control characters.

Creation locks the original file, builds a complete temporary copy in the same directory, checks mappings and reference counts, shares the saved clusters, syncs and atomically replaces the original directory entry. Allow space for a full additional copy. Symlinks and, on Unix, files with multiple hard links are refused. Host metadata such as ownership, extended attributes and ACLs may change when the file is replaced. Keep the directory stable and stop other tools, including QEMU, for the whole operation.

**Creating a snapshot makes the container read-only in fstool.** Use `Qcow2Backend::open_read_only` to read the active disk. QEMU can continue writing to the active disk and can apply, delete or add snapshots. For further writes in fstool, export a saved disk to a new file or start with an external snapshot using `Qcow2Backend::create_snapshot`. The internal snapshot format follows the [QEMU qcow2 specification](https://www.qemu.org/docs/master/interop/qcow2.html#snapshots).
