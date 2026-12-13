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
- [x] Coordinate concurrent `Image` handles on Unix with advisory locks
  on the open image and its backing files.
- [ ] Coordinate writers across CLI, library and the backing chain. Prevent
  mutation of a parent while another process uses a descendant.
- [ ] Expose a per-session growth cap in CLI write commands alongside
  the existing initial size option.
- [ ] Extend the high-level API to partitions, encrypted images and other
  writable filesystems. Expose supported operations per volume.
- [ ] Report guest capacity, allocated host bytes and growth limits together.
  Add structured errors, progress and cancellation for long jobs.
- [ ] Support growing ext destinations in `repack` and explicit qcow2
  container resizing. Keep filesystem resizing a separate operation.

See the [API example](examples/image.rs), [image lifecycle tests](tests/image_api.rs),
[reclamation tests](tests/qcow2_reclaim.rs) and
[operating instructions](README.md#reclaiming-qcow2-space).

## Snapshots, recovery and automation

- [ ] Inspect and validate backing chains. List ancestors, detect missing
  parents, and explain how to relocate a chain safely.
- [ ] Add safe rebase, merge and export operations with recovery tests.
  Require explicit handling of other children before changing a parent.
- [ ] Track changed blocks for incremental backups and verify restores.
- [ ] Evaluate internal qcow2 snapshots and coordinated live snapshots.
  The current external snapshot workflow requires a quiescent image.
- [ ] Add native ext verification and offline resize, then extend ext
  writes beyond the 32-bit block count.
- [ ] Add noninteractive tree extraction, image diff and sync, and
  machine-readable listings and image information.
- [ ] Stage regular-file outputs and publish atomically. Exercise failed
  writes, full disks and interruptions between metadata updates.
- [ ] Test reproducible builds and expand cross-tool round trips in CI.

## Filesystem coverage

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
