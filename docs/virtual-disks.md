# VMDK and VHDX conversion

fstool reads standalone VMware VMDK and Microsoft VHDX images, and can write new images by converting an existing disk. The `vmdk` and `vhdx` Cargo features each enable `std` and are included in `containers`. QEMU is optional for interoperability tests.

## Command line

Shut down the guest, close all writers and settle any external filesystem journal before copying a disk. Choose a fresh destination. A successful conversion replaces an existing regular destination file.

```sh
fstool convert system.raw system.vmdk
fstool convert system.vmdk system.vhdx
fstool convert system.vhdx independent.qcow2
fstool convert system.vmdk restored.raw
```

The destination extension selects the writer. Converting a qcow2 overlay copies its logical sectors, including inherited data. The new disk does not depend on the qcow2 backing chain. Conversion copies the partition table and filesystems without mounting them. VM configuration, internal snapshots, external journals and saved CPU or memory state are outside that byte stream.

The VMDK and VHDX backends are read-only. To edit a filesystem in fstool, convert to raw or qcow2, make and sync the changes there, then convert to a fresh VMDK or VHDX. This also applies to automatic filesystem growth.

## Rust API

```rust
use fstool::block::{BlockDevice, VmdkBackend, VhdxBackend};
use fstool::block::imageops::{convert_image, ConvertOptions, ImageKind};
use std::path::Path;

fn convert() -> fstool::Result<()> {
    let src = Path::new("system.vmdk");
    let dst = Path::new("system.vhdx");
    let input = VmdkBackend::open_read_only(src)?;
    let mut options = ConvertOptions::default();
    options.target = Some(ImageKind::Vhdx);
    let report = convert_image(src, dst, &options)?;
    let mut disk = VhdxBackend::open_read_only(dst)?;
    assert_eq!(report.bytes, input.total_size());
    assert_eq!(disk.total_size(), report.bytes);
    let mut sector = vec![0; disk.block_size() as usize];
    disk.read_at(0, &mut sector)?;
    Ok(())
}
```

Use `fstool::block::open_image_read_only` for automatic detection. Either reader supports positional access and standard `Read` and `Seek`, holding a shared file lock while open. Reads resolve only the required grain tables or block allocation entries. Writers stream the logical disk and skip allocating all-zero grains or payload blocks. They publish a synced temporary file from the destination directory.

## Format coverage

| Format | Inputs | Conversion outputs |
| --- | --- | --- |
| VMDK | Single-file, uncompressed `monolithicSparse` with an embedded UTF-8 descriptor and no parent | `monolithicSparse` with 64 KiB grains, 512-byte sectors and redundant grain tables |
| VHDX | Standalone fixed or dynamic disks with a clean log and 512-byte or 4 KiB logical sectors | Dynamic, 2 MiB payload blocks, 4 KiB logical sectors when the input reports 4 KiB and is aligned, otherwise 512 bytes |

Both writers require a nonempty whole number of 512-byte sectors. VMDK supports virtual sizes up to 2 TiB and requires all allocated grain offsets to fit in 32-bit sector numbers. Metadata uses some of that address space. VHDX supports virtual sizes through 64 TiB. A change in reported logical sector size can make a partitioned disk unusable even with identical bytes. Check the guest's sector size before and after conversion, particularly for a 4 KiB disk converted to VMDK or raw.

VMDK descriptors referring to other extents or parents are unsupported. The reader never opens descriptor-supplied paths. Split, flat, legacy COWD, compressed and stream-optimized images require conversion using a tool that supports that variant. VHDX differencing disks, unknown required regions or metadata, and pending log replay are refused. Clean up the source in a compatible VM manager first. VHDX parsing checks CRC32C on redundant headers and region tables and follows the [Microsoft VHDX layout](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-vhdx/89270f3c-94c9-4363-a678-92b1ca7990a0) and [block allocation table](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-vhdx/af7334e6-ad2c-4378-9b81-afc1334a6ee7). For the supported VMware layout, see [QEMU's VMDK implementation](https://github.com/qemu/qemu/blob/master/block/vmdk.c).
