# fstool roadmap

This is a working checklist for the library and CLI. Checked items describe
the current source tree. Open items are proposals in priority order. A change
to the public API should include a runnable example, coverage for reduced
feature sets, and a CLI equivalent where it makes sense.

## Image integrity

- [x] Honor encryption, backing file and cluster size options in TOML builds
  for both bare filesystems and partitioned images. Reject incompatible
  compression options before opening the destination for writing.
- [x] Initialize recycled qcow2 clusters before partial writes, including
  encrypted writes and clusters formerly occupied by a relocated L1 table.
- [x] Protect source images and their backing chains from being overwritten
  by overlay creation, conversion, repacking or a TOML build.
- [x] Refuse container settings that streaming tar and split ZIP output
  cannot preserve.
- [x] Preserve zero chunks and zero-extend the tail when converting onto
  a nonzero parent. Cover raw LUKS output and block devices too.
- [x] Clear ext metadata on nonzero storage in create, build and repack.
- [x] Inherit the parent's capacity when formatting a growing overlay
  without an explicit size.
- [x] Enforce power-of-two qcow2 clusters from 512 bytes to 2 MiB in
  the library, compressed writer and CLI.
- [x] Report unsupported APFS compressed file access explicitly.
- [x] Preserve requested FAT modification times when updating attributes.
- [x] Preserve a valid ext file prefix on a short write, roll back failed
  extensions and directory allocations, and reject oversized writes.
- [x] Drop stale staged directory blocks before ext reuses their storage.

Regression coverage lives in [container output tests](tests/container_outputs.rs),
[qcow2 growth tests](tests/qcow2_grow_external.rs) and the backend unit tests.
Check byte contents as well as structure with QEMU, then verify the flattened
filesystem with e2fsprogs.

## File-backed images and space recovery

- [x] Expose a high-level [Image API](src/image.rs) for a whole ext
  filesystem on raw or qcow2. Support creation, read-only and writable
  opens, streaming file I/O, growth limits, journal cleanup and snapshots.
- [x] Implement qcow2 discard for whole clusters and separate zero-only
  compaction from filesystem-aware reclamation. Include previews and
  partition selection in the library and CLI.
- [x] Map free blocks on growing ext4 volumes across `meta_bg` descriptor
  boundaries. Test deletion and reclamation through a chain of overlays.
- [x] Take shared reader and exclusive writer locks across the API, CLI and
  qcow2 backing chain on Unix and Windows. Exercise conflicting writer,
  resize and alias opens in [locking tests](tests/image_locking.rs).
- [x] Stage regular-file builds, conversion, repacking and new snapshots
  before publication. See [output failure tests](tests/atomic_outputs.rs).
- [x] Cap virtual capacity per CLI write session with `--max-size`.
- [x] Select partitions and open encrypted ext images through `ImageBuilder`.
- [x] Report virtual, host-allocated, free and reclaimable bytes and the
  growth ceiling with `Image::stats` and `fstool info --json`.
- [x] Stream growing ext destinations in `repack` for images, tar streams
  and merged layers. Replay source journals in a private view.
- [ ] Extend the high-level API to other writable filesystems and expose
  supported operations per volume.
- [ ] Add structured errors, progress and cancellation for long jobs.
- [ ] Resize a qcow2 container explicitly without changing any filesystem.
  A growing ext volume can already extend its qcow2 device.
- [ ] Add native publication on filesystems without hard-link support and
  additional fault injection for power loss and full host filesystems.

See the [API example](examples/image.rs), [image lifecycle tests](tests/image_api.rs),
[reclamation tests](tests/qcow2_reclaim.rs) and
[operating instructions](README.md#reclaiming-qcow2-space).

## Snapshots, recovery and automation

- [x] Inspect and validate backing chains and document safe relocation.
- [x] Rebase, merge and export to fresh outputs while leaving the inputs
  available to other children. See [chain tests](tests/qcow2_chain.rs).
- [x] Track changed ranges since an immutable external snapshot, write
  incremental qcow2 backups, and [test restores](tests/qcow2_backup.rs).
- [x] Check committed ext metadata with bounded diagnostics and plan
  offline filesystem and partition resizing. See the [verification
  tests](tests/ext_verify.rs) and [resize tests](tests/ext_resize.rs).
- [ ] Verify backup contents against trusted parent digests.
- [ ] Extend native ext verification to reachability, exact link counts,
  xattrs and backup metadata. Move occupied extents during shrink.
- [ ] Evaluate internal qcow2 snapshots and coordinated live snapshots.
  The current external snapshot workflow requires a quiescent image.
- [ ] Extend ext writes beyond the 32-bit block count.
- [ ] Add noninteractive tree extraction, image diff and sync, and
  machine-readable directory listings.
- [ ] Test reproducible builds and expand cross-tool round trips in CI.

## Filesystem coverage

- [x] Straighten individual FAT12/16/32 and exFAT files with a dry run,
  byte offsets and a no-space report. Cover hosted and heapless drivers,
  [the CLI](tests/straighten_cli.rs) and [raw card reads](examples/straighten.rs).
- [ ] Offer alignment and placement constraints for contiguous allocations.

- [ ] APFS — decode decmpfs, walk multilevel snapshot trees, support
  partial-extent copy-on-write and validate checkpoints with `fsck_apfs`.
- [ ] NTFS — handle compressed streams and `$ATTRIBUTE_LIST`, then
  validate generated volumes with Windows and ntfs-3g.
- [ ] HFS+ — add LZVN and LZFSE decmpfs support.
- [ ] XFS — support deeper directory trees and writing node-form xattrs.
- [ ] F2FS — expand in-place editing and recovery coverage.
- [ ] littlefs — evaluate metadata relocation and wear leveling.
- [ ] Evaluate reflink or clone support where the filesystem can share extents.

## Candidate formats and API stability

- [ ] Prioritize EROFS and Android sparse images for system image builds.
- [ ] Evaluate Btrfs, VMDK and VHD/VHDX interoperability. Scope ZFS
  independently given its storage pool and dataset model.
- [ ] Before 1.0, document API compatibility, error guarantees, feature
  combinations and recovery semantics for each writable backend.
