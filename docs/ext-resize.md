# Offline ext verification and resizing

Use `fstool check` to inspect the committed ext2, ext3 or ext4 filesystem.
Use `resize-fs` to change its length. Both work on a bare filesystem or on
a selected partition. An ext filesystem inside qcow2 uses the same block
addresses as the guest would see.

## Before a resize

Unmount the filesystem, close open handles and settle any journal recovery.
Keep exclusive access for the entire operation. Keep an independent backup,
or work on a new qcow2 child of an immutable base. Changing a backing file
can change the contents of snapshots that depend on it.

```sh
fstool check work.qcow2
fstool resize-fs work.qcow2 3GiB --dry-run
```

The size is an exact target in bytes or a size such as `3GiB`. It must
align to the filesystem block size. The preview reports old and new group
counts, size limits and any reason the operation would be refused. A group
must either disappear entirely or retain enough room for its local metadata
and data. Some sizes between the printed limits are therefore unavailable.

By default the planner refuses to cut through allocated blocks. If the only
obstacle is live ext4 extents near the end, ask for relocation explicitly.

```sh
fstool resize-fs work.qcow2 3GiB --relocate --dry-run
fstool resize-fs work.qcow2 3GiB --relocate
fstool check work.qcow2
```

The plan reports the number of occupied blocks to evacuate, including
extent tree blocks. The preview performs the allocation simulation without
writing. Apply rechecks the plan, streams data into free blocks below the
requested end, synchronizes the copies, then commits the new mappings and
filesystem geometry. Hard links retain their inode numbers. Holes stay
sparse and unwritten extents retain their zero-read semantics.

A bare raw image is shortened by the CLI after a successful shrink.
A container such as qcow2 keeps its virtual size. Free space inside the
filesystem, virtual disk size and allocated host bytes are separate values.
To change a partition and its filesystem together, use the partition
selector, for example `fstool resize-fs disk.raw:1 3GiB --relocate --dry-run`.
Use `--shrink-disk` only when you also want to trim unused space after the
last partition on a raw image.

## Rust API

The `ext` feature enables the verifier and planner. Use `qcow2` as well
when opening an image of that type.

```rust
use fstool::block::{BlockDevice, open_image};
use fstool::fs::ext::{resize, verify};
use std::path::Path;

fn shrink(path: &Path, target_bytes: u64) -> fstool::Result<()> {
    let mut dev = open_image(path)?;
    let mut opts = resize::ResizeOpts::default();
    opts.relocate = true;
    let plan = resize::plan_resize(dev.as_mut(), target_bytes, &opts)?;
    for reason in &plan.refusals {
        eprintln!("{reason}");
    }
    // Apply refuses an infeasible or stale plan before copying any data.
    resize::apply_resize(dev.as_mut(), &plan)?;
    dev.sync()?;
    let report = verify::verify(dev.as_mut(), &opts.verify_opts)?;
    if !report.is_clean() {
        return Err(fstool::Error::InvalidImage(format!("{report:?}")));
    }
    Ok(())
}
```

The library leaves the device length unchanged on shrink. Its
`plan_resize_in_partition` and `apply_resize_in_partition` functions use a
zero-based partition index. For a grow, extend the disk as required before
applying a partition plan. For a shrink, truncate only after the filesystem
and partition changes have succeeded and been synchronized.

## Limits and recovery

- A classic layout with local metadata can change the final group's
  length. The autogrow layout can add groups or remove trailing groups.
  A group with occupied inode slots must stay. Relocation cannot move
  inode tables, indirect block maps, journal blocks or external xattr
  blocks. Packed group metadata and unsupported write features are refused.
- Relocation requires enough free blocks below the new end for the data
  and any extra extent tree nodes. The planner checks that all occupied
  blocks in the removed region are accounted for. When a plan fails, try
  a larger aligned target or copy into a freshly sized filesystem.
- Verification checks primary and backup superblock geometry, descriptor
  locations and checksums, bitmaps, block ownership, inode maps, directory
  reachability, link counts and xattr storage. Backup mount-time counters
  can legitimately be stale. Directory link counts using the ext4 overflow
  marker cannot be compared exactly. Special reserved inodes and journal
  contents do not receive a complete offline check. External EA-inode
  values are unsupported.
- Inspect `VerifyReport::is_clean()` and `truncated`. A run that reaches
  a node, record, extent or memory limit cannot authorize a resize. Adjust
  `ResizeOpts::verify_opts` for large images when resources permit.
- A power loss or I/O error during metadata commit can require recovery.
  Stop writing, keep the original device length and check a copy with
  `e2fsck` on the logical ext device. Never pass a qcow2 container file
  directly to a raw filesystem checker.
