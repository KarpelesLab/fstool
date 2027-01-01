# fstool

[![CI](https://github.com/KarpelesLab/fstool/actions/workflows/ci.yml/badge.svg)](https://github.com/KarpelesLab/fstool/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/fstool.svg)](https://crates.io/crates/fstool)
[![docs.rs](https://docs.rs/fstool/badge.svg)](https://docs.rs/fstool)

**Try it in your browser (no install): <https://karpeleslab.github.io/fstool/>**

Build, inspect, modify, and repack disk images and filesystem images.
In the spirit of `genext2fs`, but covering whole disks, multiple filesystems,
and round-tripping between formats — all from a TOML spec or directly from
the command line.

fstool ships as a Rust library (`fstool`) plus a thin CLI binary (`fstool`).
The Rust API is pre-1.0. See the [roadmap](ROADMAP.md) for current work
and the [image API](#rust-api) for growing ext4 images and snapshots.

```sh
cargo install fstool
fstool create -t ext4 ./src -o out.img           # build an ext4 image from a dir
fstool create -t squashfs ./src -o out.sqsh \
       -O compression=zstd,block_size=128KiB     # FS-specific knobs via -O
fstool info out.img                              # what's inside
fstool ls   out.img /                            # walk it
fstool repack out.img out.tar                    # convert ext4 → tar (and back)
fstool repack base.tar patch.tar flat.tar        # OCI-style layer merge with .wh.* whiteouts
```

## Web UI (runs in your browser)

**▶ Live demo: <https://karpeleslab.github.io/fstool/>**

The web app runs fstool locally in WebAssembly. Your files stay on your device.

- **Create** builds ZIP, 7z, tar, compressed tar, cpio, ar, ISO 9660, UDF,
  SquashFS, cramfs and GRF from files or folders. Select a format, add
  files, then choose **Create & download**. Keep editing or switch formats
  to export the same selection again.
- **Repack** converts an existing archive, filesystem or selected disk
  partition to any of those formats. It reads the source in chunks and
  can decompress a tar stream while writing the new archive.
- **Inspect** opens an image in memory to browse, extract files or convert
  to additional formats such as ext4.
- **Disk builder** creates and edits filesystems and MBR/GPT disks in memory.

For large files, use **Create** or **Repack**. A worker reads slices of local
files and writes to temporary browser storage. Allow space for both the
temporary output and the download. Browsers without private file storage
use a 256 MiB in-memory output limit. Each file in an ISO must be smaller
than 4 GiB. For larger entries, choose UDF, ZIP or tar.

### Web implementation

- Site: `web/` — a Vue 3 + Vite app (deployed to GitHub Pages by
  `.github/workflows/pages.yml`).
- Bindings: [`src/wasm.rs`](src/wasm.rs), built as a `cdylib`
  behind the `wasm` feature (`--features wasm --target wasm32-unknown-unknown`).
- File-backed workers use [`src/wasm/files.rs`](src/wasm/files.rs) and the
  [streaming writers](src/memconv/streaming.rs) shared with in-memory conversion.
- In-memory library surface: [`fstool::memconv`](src/memconv.rs) — a byte-in / byte-out
  API (`probe(&[u8])`, `MemImage::open(Vec<u8>)`, `.list()`, `.read_file()`,
  `.convert(target) -> Vec<u8>`) built on the first-class in-memory
  [`MemoryBackend`](src/block/memory.rs). For uncompressed input, `probe`
  reads directly from the supplied slice through `BorrowedBackend`, and
  `MemImage::open` takes ownership of the input buffer. Partition selection
  inspects bounded views and keeps only the selected partition. An outer
  compression layer still needs a buffer for the expanded data.

  ```rust
  let mut img = fstool::memconv::MemImage::open(std::fs::read("in.tar.gz")?)?;
  let ext4 = img.convert("ext4")?;         // repack to an ext4 image, in RAM
  std::fs::write("out.img", ext4)?;
  ```

See [web/README.md](web/README.md) for the build and local-dev steps.

## Working with images

For the APIs introduced on `master` since the last release, use a checkout
of this repository. Run `cargo run --example placement -- card.img` with
a new path to try the FAT32 example. These guides cover both Rust and the
CLI.

- [Create, inspect and edit FAT and exFAT images](docs/image-fat.md),
  [control file placement](#file-placement-and-capacity) or
  [grow ext filesystems on demand](#growing-ext-images-autogrow).
- [Compare and sync images or extract a directory](docs/tree.md).
- [Check and shrink an ext filesystem](docs/ext-resize.md) or
  [resize the containing qcow2 disk](docs/qcow2-resize.md).
- [Branch a disk](#qcow2-snapshots-with-growing-ext4),
  [inspect internal snapshots](docs/qcow2-internal.md) or
  [verify a backup's parent](docs/qcow2-backup-digests.md).
- [Pack and expand Android sparse images](docs/android-sparse.md) or
  [convert VMDK and VHDX disks](docs/virtual-disks.md).

## Filesystem support

| Filesystem | Read | Write | In-place edits | Notes                                                                                                              |
|------------|------|-------|----------------|--------------------------------------------------------------------------------------------------------------------|
| ext2       | ✅    | ✅     | ✅              | byte-exact with `genext2fs` on the same input                                                                      |
| ext3       | ✅    | ✅     | ✅              | + JBD2 journal — real transactions on `open_file_rw` (Path A)                                                      |
| ext4       | ✅    | ✅     | ✅              | extents (read + write: any depth), FILETYPE, `metadata_csum`, xattrs, JBD2; images that **grow on demand** (`-O autogrow=true`) and an **external journal** file (`-O external_journal=true`) — see [Growing ext images](#growing-ext-images-autogrow) |
| [EROFS](docs/erofs.md) | ✅ | — | — | Single-device, uncompressed flat and inline data |
| [Btrfs](docs/btrfs.md) | ✅ | — | — | Top-level filesystem on one device, uncompressed files |
| FAT12/16/32 | ✅    | ✅     | ✅              | one backend for all three widths; the flavour follows the data-cluster count, not the `fs_type` string. VFAT LFN entries, 8.3 short-name aliases. FAT12/16 have fixed roots. Populated builds size the root from the input, including long names. Blank images default to 224 entries on floppy-sized media or 512 otherwise. Override with `-O root_entries=` in multiples of 16; validated against `fsck.vfat` + `mtools` both ways |
| exFAT      | ✅    | ✅     | ✅              | format + create + remove + flush + `open_file_rw`                                                                  |
| tar        | ✅    | ✅     | —              | ustar + PAX, `SCHILY.xattr.*` for xattrs; streaming-only                                                           |
| XFS        | ✅    | ✅     | ✅              | shortform + block / leaf / node + multi-level B-tree dirs + BMBT; leaf-form xattrs; real XLOG transactions (Path A); passes `xfs_repair -n` single + multi-AG |
| HFS+/HFSX  | ✅    | ✅     | ✅              | inline + extents-overflow, symlinks, hard links; decmpfs read (stored, zlib, LZVN, LZFSE); **resource forks** (`cat --rsrc`, `resources`, `com.apple.ResourceFork` xattr); real journal (Path A); **authoring metadata** (library: Finder info incl. root, streaming resource-fork writes, xattrs in the attributes B-tree, CNIDs + creation dates readable before flush, HFS+ name normalisation, capacity budget via `HfsPlusSizePlan`); passes `fsck.hfsplus` |
| HFS        | ✅    | ✅     | ✅              | classic HFS (Mac OS ≤ 8): MDB + catalog/extents B-trees with continuation maps for large catalogs, MacRoman names, data + **resource** fork read; transparently unwraps **DiskCopy 4.2** images. **Write**: `create -t hfs` / `build` / `repack` generate fresh volumes, and `add` / `rm` / shell `put`/`mkdir` mutate an existing image in place (catalog rebuilt on flush) |
| AFFS       | ✅    | ✅     | ✅              | Amiga OFS/FFS (`.adf`): boot-block variant detect (`DOS\0`..`DOS\5`; the OS 3.1.4+ long-filename `DOS\6`/`DOS\7` are refused rather than misread), hash-table dirs, file header + extension blocks, OFS (24-byte data headers) + FFS raw data, BCPL/Latin-1 names, Amiga 1978 epoch dates; read validated against real OFS/FFS Workbench volumes. **Write**: `create -t affs` / `-t ofs` / `build` / `repack` generate fresh OFS or FFS volumes (default DOS\3 FFS+INTL; `-O fstype=ofs,intl=false`), and `add` / `rm` / shell `put`/`mkdir` mutate an existing image **incrementally on disk** — only the affected blocks (volume bitmap, the parent directory's hash chain, and the new/removed file's header + data + extension blocks; on `DOS\4`/`DOS\5` also the parent's directory-cache chain, regenerated so AmigaDOS listings see the change) are touched; untouched files keep their exact blocks, and RAM use is bounded by the bitmap, not file contents. Spec-conformant (block checksums + name-hash placement + bitmap, the invariants the Linux kernel `affs` driver enforces) |
| APFS       | ✅    | ✅     | 🚧             | **Read**: multi-level omap + fs-tree, directory listings + file extents, embedded and stream-backed xattrs, decmpfs, shared container capacity and read-only snapshots (single-leaf snap-meta). **Write**: multi-level file trees, extent-reference trees and object maps on fresh formats and checkpoint edits. Supports `create_dir`/`create_file`/`create_symlink` + `chmod`/`chown`/`set_times`/`rename`/`unlink`/`link` via fresh COW checkpoints (spaceman with IP ring + SFQ free-queues), round-tripped through a real macOS mount. **Gaps**: in-place writes operate on whole files. Compressed files and stream-backed xattrs are read-only. Encryption, sealed volumes and Fusion drives are unsupported. `fsck_apfs` can still report inconsistencies |
| NTFS       | ✅    | ✅     | ✅              | MFT, attributes, $DATA + ADS, indexes; xattr map; multi-class `$Secure` ($SDS/$SDH/$SII); real `$LogFile` LFS records (Path A) |
| F2FS       | ✅    | ✅     | —              | CP / NAT / dnodes / inline data + dentries; writer passes `fsck.f2fs`; **build-once** — the writer serializes the whole FS from memory at flush, so a re-opened image is read-only (reports `Immutable`) |
| littlefs   | ✅    | ✅     | ✅              | The embedded-flash filesystem (`lfs2`, disk versions 2.0 + 2.1): metadata pairs with CRC-committed logs, CTZ skip-list files, inline small files, user attributes (surfaced as `user.littlefs.<type>` xattrs). Every mutation is a real littlefs commit, so `create` / `repack` / `add` / `rm` / `open_file_rw` all write images the reference C implementation mounts and keeps writing to — cross-validated both directions against `littlefs-python` (upstream `lfs.c`), including block-for-block agreement on which blocks are live. No symlinks, device nodes or POSIX metadata: the format has none |
| SquashFS   | ✅    | ✅     | —              | gzip / xz / lz4 / zstd / lzo / lzma via Cargo features; writer round-trips via `unsquashfs`; repack-only           |
| cramfs     | ✅    | ✅     | —              | Linux compressed ROM FS: zlib blocks, either byte order on read, superblock at byte 0 or 512; `create -t cramfs` / `repack` write v2 images (sorted dirs, CRC) in either byte order (`-O endian=big`), optionally behind a 512-byte boot pad (`-O boot_pad=true`), and pass `fsck.cramfs`; `info` checks the CRC. Format limits: 16 MiB per file, every file must start within the first 256 MiB, uid 16-bit / gid 8-bit (truncated like `mkfs.cramfs`), device major/minor ≤ 255, no timestamps; repack-only |
| ISO 9660   | ✅    | ✅     | —              | PVD + Joliet (UCS-2) + Rock Ridge (PX/NM/SL/TF) + El Torito boot catalog; repack-only                              |
| UDF        | ✅    | ✅     | —              | **Read**: UDF 1.02–2.60 on 512/1024/2048/4096-byte blocks — physical, sparable, virtual (VAT, write-once media) and metadata (2.50+, mirror fallback) partitions; FE/EFE, ICB strategy 4/4096, short/long/extended/embedded ADs + AED chains, sparse extents, CS0 8/16-bit names, symlinks, hard links, devices, permissions, timestamps; every tag checksum + CRC verified, hostile input bounded. **Write**: 1.02 / 1.50 / 2.01 / 2.50 (metadata partition + duplicated mirror), each validated with `fsck_udf` and a macOS kernel mount; >4 GiB and sparse files, labels; xattrs are reported as unsupported. `fstool::fs::udf::layout` records a UDF view over payload a hybrid-image planner already placed; repack-only |
| GRF        | ✅    | ✅     | ✅              | Gravity Ragnarok Online archive. Reads v0x102, v0x103 and v0x200. Writes v0x200. Permutation cipher (`MIXCRYPT` / `DES`); CP949 filenames |
| zip        | ✅    | ✅     | —              | central-directory index, ZIP64, Unix mode/symlinks, uid/gid + Unix timestamps (`UT` / `ux` / NTFS extras), UTF-8/Shift-JIS/EUC-JP filename detection (+ Unicode-path extra); every method id recognised — Stored always, Deflate / Deflate64 / bzip2 / LZMA / XZ / Zstandard read **and** written, the PKZIP 1.x methods (Shrink / Reduce / Implode) read, each behind its codec feature; PPMd lists but has no decoder; encrypted members (traditional PKWARE, WinZip AES) read and written with `--password`; split archives (`.z01`…, `.001`…) read as a set and written with `-O split=`; repack-only writer |
| cpio       | ✅    | ✅     | —              | newc / newc-crc / odc read; newc write; repack-only                                                              |
| ar         | ✅    | ✅     | —              | GNU + BSD long names (read), GNU write; flat (no directories); repack-only                                       |
| cab        | ✅    | —     | —              | Microsoft Cabinet read-only: Store / MSZIP / LZX / Quantum folders decode via `compcol` (cross-checked with `cabextract`). Spanned cabinets and creation are unsupported |
| lzx        | ✅    | —     | —              | Amiga LZX read-only: Store + LZX (mode 2) merged groups via `compcol::amiga_lzx`; container cross-checked with `unlzx`. Creation unsupported |
| rar        | ✅    | —     | —              | RAR5 read-only incl. **solid** archives (a sequential walk / `repack` decodes the group once): Store + compressed (no-filter / x86 E8E9) via `compcol::rar5`; cross-checked with `unrar`. RAR4, encryption, stored-in-solid, other filters and creation are unsupported |
| lha        | ✅    | —     | —              | LHA / LZH read-only: walks level-0/1/2 headers (long names + directories). `-lh0-` store decodes + is cross-checked with `lha`; the lh1/4/5/6/7 LZSS+Huffman methods list but read as `Unsupported` pending an `lha` codec in `compcol`. Creation unsupported |
| arc        | ✅    | —     | —              | SEA ARC read-only: walks the flat header chain. Stored methods (1 old / 2) decode; the compressed methods (RLE90 / squeeze / crunch / squash) list but read as `Unsupported` pending ARC codecs in `compcol`. Creation unsupported |
| sit        | ✅    | —     | —              | StuffIt read-only: classic `SIT!` container (data-fork indexing, folder markers). Method 0 (store) decodes; compressed methods + StuffIt 5 list/detect but read as `Unsupported` pending StuffIt codecs in `compcol`. Creation unsupported |
| 7z         | ✅    | ✅     | —              | 7-Zip: parses the container (incl. packed headers + solid folders sliced per substream) and runs each folder's coder graph (bind pairs, multiple packed streams), streaming. Decodes **LZMA2** (the default), **LZMA**, **PPMd**, **BZip2**, **Deflate** and **Copy**, through the **BCJ** (x86), **PPC**, **IA64**, **ARM**, **ARMT**, **SPARC**, **ARM64**, **RISC-V** and **Delta** filters and the 4-stream **BCJ2** (cross-checked against archives written by `7zz`). PPMd models up to 256 MiB. **Encrypted** (7zAES) archives read with `--password` / `--password-file` (`sevenz-aes`), including encrypted headers (`-mhe=on`); a wrong password is reported as such (CRC / decode check after decryption). File and header CRCs are verified. Metadata is read: Unix modes (or read-only DOS attributes), mtime / atime / ctime and symlinks (targets decoded from their data stream), so `repack in.7z out.tar` keeps them. **Write** (`sevenz-write`): `create -t 7z` / `build` / `repack … out.7z` stream **LZMA2** solid folders (or one per file with `-O solid=false`; `solid_size=` caps a folder) or **Copy** (`compression=copy` / `level=0`), with an LZMA-packed header as 7-Zip writes it (`header_compression=false` for a plain one); `level=0..9` (LZMA2 effort and default dictionary, xz presets: 8 MiB at 6, 64 MiB at 9), `dict_size=` up to 1.5 GiB; `filter=bcj|arm|armt|arm64|ppc|sparc|ia64|riscv|delta:N` puts a branch / Delta filter in front; `--password` (with `sevenz-aes`) encrypts with 7zAES, file names included unless `-O encrypt_header=false`; Unix modes, mtime / atime / ctime and symlinks kept, device nodes dropped on repack |

`🚧` marks writers / mutation paths with known gaps (see Limitations).
See [Cross-FS repack](#cross-fs-repack) for command and TOML support.
An in-place edit changes an existing image. Read each backend's notes for
the supported operations and journaling limits.

`qcow2`, `LUKS`, `dmg` and Apple's sparse images are **not** in the table above: they aren't
filesystems but *disk-image containers*. They live one layer down, as
`BlockDevice` backends (see the architecture diagram and "Partitions,
block devices, qcow2, LUKS"), presenting a flat byte-addressable device that
any of the filesystems above is then laid down *inside* — fstool reads
and writes through them transparently. qcow2 is read/write (v2 + v3,
allocate-on-write), including **compressed** clusters — reads zlib and zstd
transparently (writing to a compressed cluster copies it out to a plain one)
— plus **backing files**, [external snapshots](#qcow2-snapshots-with-growing-ext4)
and **encryption**. LUKS1 / LUKS2 volumes are
read/write and can be created; dmg reads UDIF v4 mish chunks (zero /
raw / zlib / ADC / bzip2 / LZFSE / LZMA, plus encrypted v2 `encrcdsa`)
and *writes* UDRO / UDCO / UDZO / UDBZ / ULMO / UFBI / UDRW images (see
"DMG writing"); `.sparseimage` and `.sparsebundle` are read/write and can
be created, allocating bands only as they are written.

The reader for each FS streams: file contents are never fully resident in
memory regardless of size. The writers do the same, two-pass: scan to size
the geometry, then stream bytes from each source file into the image.

NTFS metadata that has no POSIX analogue (DOS attributes, ADS, security
descriptors, NT-FILETIME timestamps, short names, reparse data) round-trips
through xattrs under `user.ntfs.*` and `system.ntfs_security`.

## CLI commands

| Command       | What it does                                                            |
|---------------|-------------------------------------------------------------------------|
| `create`      | Build a bare image of any supported FS (`-t ext4` / `fat12` / `fat16` / `fat32` / `xfs` / `hfs+` / `ntfs` / `f2fs` / `littlefs` / `squashfs` / `cramfs` / `iso` / `apfs` / `exfat` / `grf` / `zip` / `7z` / `cpio` / `ar`) from a host directory tree. FS-specific knobs go through `-O key=val,key=val`; ext's `-O autogrow=true` starts minimal and grows the image as the tree is copied in. |
| `build`       | Build a bare filesystem or partitioned disk from TOML with optional encryption or qcow2 backing. |
| `info`        | Print partition table (whole-disk) or FS summary + root listing. Use `--json` for [storage statistics](#storage-statistics) and the backing chain. |
| `ls`          | List a directory inside an image; `-R` walks subdirectories recursively. [`--json` emits structured entries](docs/tree.md). |
| `extract` | Copy regular files and directories from an image to a new host directory. |
| `diff` | [Compare two image trees](docs/tree.md) by path, type, file contents and symlink targets. Use `--json` in scripts. |
| `sync` | Apply file and directory changes to a staged copy of an offline image. Keep extra entries by default. Preview removals with [`--delete --dry-run`](docs/tree.md#remove-extra-files). |
| `cat`         | Stream a file's bytes out of an image to stdout. `--rsrc` streams the resource fork (HFS / HFS+). |
| `resources`   | Inventory an HFS / HFS+ file's resource fork (ResEdit-style: `vers`/`ICN#`/`DITL`/… with decoded summaries); `--extract TYPE:ID` dumps one resource. |
| `add`         | Copy a host file / tree into an existing image (any mutable FS). An ext autogrow image grows to fit; an ext4 image without a journal of its own is protected by a temporary `IMAGE.journal` while fstool writes (`--no-journal` to skip); an ext image a crashed write session left attached to its journal file is recovered first. |
| `rm`          | Unlink a file, symlink, device, or empty directory.                     |
| `layout` | [List the runs of a FAT or exFAT file](#file-placement-and-capacity) in logical file order. |
| `free-space` | Report free bytes, the largest available run and a histogram of run sizes. |
| `create-contiguous` | Create a zero-filled FAT or exFAT file in a single run with optional alignment and bounds. |
| `preallocate` | Grow an existing FAT or exFAT file to at least the requested size. |
| `straighten`  | [Place a FAT or exFAT file in one contiguous run](#straightening-a-file-on-fat-or-exfat). Preview with `--dry-run` and get byte offsets with `--json`. |
| `settle`      | Make an ext image standalone again after an interrupted write: apply what its leftover `IMAGE.journal` holds, drop the image's reference to it and delete the file. Prints what it did; a no-op on a clean image. See [External journal](#external-journal-imagejournal). |
| `snapshot`    | Branch, inspect, verify, rebase, merge, export or back up a raw or qcow2 chain. See [qcow2 snapshots with growing ext4](#qcow2-snapshots-with-growing-ext4). |
| `shell`       | SFTP-style REPL — `ls cd pwd cat put get rm mkdir info` (`get` copies a file/dir out of the image to the host — the inverse of `put`), plus `find` (name/type/mtime filters, `-sort`/`-limit` for e.g. the N newest files) and `grep` (`-i`/`-n`/`-r`/`-v`/`-l`/`-c`; binary matches print as `hexdump -C`). Ctrl-C cancels a running `find`/`grep` without leaving the shell. `--with-cache` preloads all inodes into RAM so `find`/`ls` are instant; `--ro` browses read-only (incl. tar/ISO/SquashFS). On a TTY it has line editing + ↑/↓ command history (rustyline). |
| `android-sparse` | [Pack or unpack Android sparse v1](docs/android-sparse.md) at a new path. The `.img` suffix alone selects raw output in `convert`. |
| `convert`     | Copy logical disk bytes across supported containers including [VMDK and VHDX](docs/virtual-disks.md). Flattens a qcow2 backing chain into an independent image by default. |
| `compact`     | Release all-zero qcow2 clusters or Apple sparse image bands. |
| `reclaim`     | Find unused space on clean filesystems inside qcow2 and Apple sparse images. Use `-n` for a preview. See [Reclaiming qcow2 space](#reclaiming-qcow2-space). |
| `check`       | Read-only filesystem check (`fsck -n`) with structured, bounded diagnostics; exits nonzero on errors. ext2/3/4, HFS+ / HFSX, FAT12/16/32 and exFAT. |
| `resize-fs`   | Grow or shrink an ext or HFS+ / HFSX filesystem — and with `IMG:N` its GPT / MBR / APM partition, keeping neighbours and GUIDs. Preview with `--dry-run`. Use [`--relocate`](docs/ext-resize.md) to move eligible ext4 data. |
| `repack`      | Walk one or more source FSes, merge bottom→top with whiteouts, rebuild into a fresh image. Use `-O autogrow=true` for growing ext2 or ext4 destinations. |
| `mount`       | Mount an image at a host directory through FUSE (`fuse` feature). An ext4 image without a journal of its own journals its metadata into `IMAGE.journal` while mounted and is settled on unmount (`--ext-journal` does this for ext2 too, `--no-journal` turns it off); `df` on a growing ext image counts the host's free space. |
| `dd`          | Resilient raw block copy (file/device → file/device), `ddrescue`-style: reads in 1 MiB blocks that halve on error down to the source sector and skip unreadable spots. A partial copy exits with status 3. See [Copying from damaged media](#copying-from-damaged-media). |

Use `--password` / `--password-file` to open encrypted images and
`--encrypt` to create one. The `snapshot` command works on whole,
unencrypted images. See [Encryption](#encryption) and
[Backing files](#backing-files).

Filesystem commands accept a `disk.img:N` (1-indexed)
target to walk into a partition of a GPT, MBR, or Apple Partition Map disk
image. `fstool info disk.img` without the suffix prints the partition table
itself.

### Path style (`--path-style`)

Classic Mac filesystems separate path components with `:`, so `/` is a legal
*filename* character (a real directory can be named `A/ROSE Includes`). The
global `--path-style` flag picks how paths are spelled:

- **`unix`** (default) — `/` separates everywhere; a literal `/` inside an
  HFS/HFS+ name is shown as `:` (the convention macOS itself uses). So
  `fstool ls disk.toast:2 …` lists `A:ROSE Includes`, and **repack to a tar/zip
  renders the name the same way** (`A:ROSE Includes`) — a literal `/` can't go
  in an archive member name without being read as a directory separator.
- **`native`** — the filesystem's own separator (`:` for HFS/HFS+, `\` for
  FAT/exFAT/NTFS, `/` elsewhere); real filenames are preserved. Navigate with
  the native separator, e.g.
  `fstool ls --path-style native disk.toast:2 ':Apple Software Library:…:A/ROSE Includes'`.

`native` only changes how the CLI and shell *display and accept* paths; on-disk
formats (and the canonical names used by `repack`/`add`) are unaffected.

### FS-specific options (`-O`)

Most filesystems expose tunables (block size, label, compression codec,
volume name, journaling on/off, etc.) through a generic `-O
key=value,key=value` flag that is repeatable, modelled on `mke2fs -O`:

```sh
# 4 KiB blocks + custom label on ext4
fstool create -t ext4 ./rootfs -o out.img -O block_size=4096,volume_label=ROOT

# Pick a SquashFS codec and tighten the block size
fstool create -t squashfs ./rootfs -o out.sqsh \
       -O compression=zstd,block_size=128KiB

# A big-endian cramfs for an old MIPS board, with a volume name
fstool create -t cramfs ./rootfs -o out.cramfs -O endian=big,name=rootfs

# exFAT grows past the 16 MiB default to fit the input tree
fstool create -t exfat ./rootfs -o disk.exfat --label MEDIA

# APFS uses all complete 4096-byte blocks unless -O total_blocks=… is set
fstool create -t apfs ./rootfs -o disk.apfs --size 32MiB -O volume_name=Work

# Write a v0x200 GRF with deflate level 9
fstool create -t grf ./rootfs -o out.grf -O version=0x200,compression_level=9

# littlefs sized to a flash part: 64 KiB erase blocks, 256-byte pages
fstool create -t littlefs ./rootfs -o out.img -O block_size=65536,prog_size=256

# A 7z archive: LZMA2 level 9, one folder per file
fstool create -t 7z ./rootfs -o out.7z -O level=9,solid=false

# An encrypted 7z (contents and file names) of ARM binaries
fstool create -t 7z ./armbins -o bins.7z --password-file key.txt -O filter=arm
```

Each backend's `apply_options` validates keys; unknown keys are rejected
with a clear error citing the FS type. The same options are available
through the TOML spec — see "[filesystem.options]" below.

APFS sizing counts rounded file extents, directory records, every level
of the file tree and object map, and the container's reserved blocks.
`repack --shrink` can leave **zero free blocks**. For ordinary builds
without an explicit size or block count, fstool budgets another copy
of the trees plus 1 MiB for small edits. For repeated edits or a large
replacement, specify `--size` to leave more free space.

APFS builds stream each file into its final extent with at most 1 MiB of
file buffering in the writer. Directory entries and other metadata remain
in memory until the image is finalized. Rust callers can choose
`Apfs::format_streaming` (also used by `FilesystemFactory`) or defer all
writes, including file contents, with `Apfs::format`. Keep using the same
device until `flush` succeeds. A short input file aborts its creation.

## Copying from damaged media

`fstool dd SRC DST` copies raw bytes. A qcow2 file stays qcow2.
On a read error, fstool halves the request down to the minimum block
size (normally 512 bytes), skips unreadable blocks and continues.
Adjacent skipped blocks count as a single bad range.

```sh
fstool dd source.img recovered.img --block-size 1MiB --min-block-size 512
# Try another pass without discarding bytes recovered on the first one
fstool dd source.img recovered.img --force --preserve-unreadable
```

| Destination | Bytes at unreadable source offsets |
| --- | --- |
| New file | Zero |
| Existing file with `--force` | Zero. This truncates the old file before copying. |
| Existing file with `--force --preserve-unreadable` | Unchanged. The file must be the same length as the source. |
| Block device with `--force` | Unchanged. The device must be at least as large as the source. |

Every successful read replaces the corresponding destination bytes,
including zeros. Check the final summary on stderr. Exit status 0 means
a complete copy, 3 means unreadable bytes remain, 130 means interrupted
and 1 means a copy or setup error. An interrupted copy can leave an
unprocessed tail. `--no-progress` hides the live display only.

## Partitions, block devices, qcow2, LUKS

- **Partition tables** — MBR (4 primaries) and GPT (128-entry, CRC32 on
  header + entry array, primary + backup, protective MBR). Cross-checked
  against `sgdisk -v` and `fdisk -l`. **Apple Partition Map** (the classic
  Mac / `.toast` scheme) is read-only: `info` lists the `Apple_HFS` /
  `Apple_Free` / `Apple_partition_map` entries and `disk.toast:N` slices one.
- **Block devices** — on Unix, fstool can format and mutate real block
  devices (`/dev/sdX`, `/dev/nvme0n1`, loop devices). Capacity is queried via
  the kernel ioctl (`BLKGETSIZE64` on Linux, `DKIOCGETBLOCK*` on macOS) and
  open uses `O_EXCL` so the kernel refuses if any partition is mounted.
  Build commands require `--force` when the output is a block device.
- **qcow2** — `Qcow2Backend` reads QEMU v2 / v3 images and writes fresh v3
  ones with allocate-on-write. **Compressed clusters** are read transparently
  (zlib/deflate and zstd, decoded with a 4 KiB window to match qemu and bound
  RAM); a write to a compressed cluster copies it out to a plain cluster. To
  *produce* a compressed image, pass `--compress` to `create` / `build` /
  `repack` / `convert` (e.g. `--compress`, `--compress=9`, `--compress=zstd`,
  `--compress=zstd:9`). Conversion compresses directly from the
  source without an uncompressed temporary disk. This also works with
  `--size`, `--to qcow2` and an arbitrary output suffix.
  In Rust, set `ConvertOptions::qcow2_compression` to `Some((0, 6))` for
  deflate or `Some((1, 0))` for zstd. The writer streams payloads, keeping
  one L2 table, the L1 table and two bytes per host cluster for refcounts.
  It can write refcount tables spanning multiple clusters. Path-based
  factories (`block::open_image`, `block::create_image`) auto-dispatch by qcow2
  magic or file extension, so `fstool create -t ext4 src -o out.qcow2` Just
  Works.
- **LUKS** — `LuksBackend` unlocks a LUKS1 or LUKS2 volume with a passphrase
  and presents the decrypted payload as an ordinary device, so any filesystem
  above can live inside one. Read/write in place, and `luks::format` (or
  `fstool create --encrypt`) writes a fresh volume that `cryptsetup` opens.
  See "Encryption".
- **Apple sparse images** — `SparseImageBackend` (`.sparseimage`, a single
  `sprs` v3 file, including the chained extension headers past the first
  1,008 bands) and `SparseBundleBackend` (`.sparsebundle`, a directory of
  `bands/<hex>` files) read and write what `hdiutil create -type SPARSE` /
  `SPARSEBUNDLE` makes: unwritten bands read as zeros and the first write to
  one allocates it. `create_image` / `open_image` dispatch on the extension
  and on content, so `fstool create -t hfsplus src -o out.sparseimage` works.
  Writers take the same `flock` hdiutil does (an attached image can't be
  opened, and vice versa); band data is flushed before the table entry that
  points at it; nothing inside a bundle may be a symlink. `resize` (grow, or
  shrink — refused over nonzero data unless `ShrinkPolicy::Discard`) and
  `compact` (drop all-zero bands) are explicit and leave the image intact on
  failure. `reclaim` is the filesystem-aware one, like `hdiutil compact`
  without attaching: it reads the allocation bitmaps of the volumes inside
  (HFS+, HFS, FAT12/16/32, exFAT, ext2/3/4 — via `fs::free_space`, through
  the partition table) and releases bands holding only free space, so a
  deleted file's leftover bytes go too; it refuses volumes that weren't
  cleanly unmounted. On the CLI: `fstool compact IMG`, `fstool reclaim
  IMG[:N] [--zero-free] [--dry-run]`, `fstool resize IMG SIZE [--discard]`.
  Cross-checked against `hdiutil attach` + `fsck_hfs` both ways, and
  against `hdiutil compact`. Encrypted sparse images are not supported.

### DMG writing

`block::dmg::UdifWriter` (feature `dmg-write`) encodes any sector stream —
a `BlockDevice`, or a `Read` of known length — into a single-segment
UDIF image in a caller-owned `Write + Seek` sink. It only encodes: it
never creates, renames or publishes files, so a caller can finish into a
temp file, close it, sign it and move it into place itself. `finish()`
writes the `blkx` plist, `hdiutil`'s `plst` resource and the koly
trailer with CRC-32 (or MD5) partition, data-fork and master checksums;
all-zero sectors become zero-fill (or "ignore") entries instead of being
compressed. The `blkx` map is either one whole-device entry
(`UdifLayout::WholeDevice`, the default) or, for a disk with a GPT / APM /
MBR, one entry per region with `hdiutil`'s names and IDs
(`Protective Master Boot Record (MBR : 0)`, `disk image (Apple_HFS : 4)`,
` (Apple_Free : 5)` …) — `UdifLayout::Auto` picks it from the source, or
`udif_partition_map` builds it for `UdifLayout::Map`.

| Format | Chunk codec | Feature |
|--------|-------------|---------|
| `UDRO` | raw | `dmg-write` |
| `UDCO` | ADC (built in) | `dmg-write` |
| `UDZO` | zlib, level 1–9 | `dmg-write-zlib` |
| `UDBZ` | bzip2, level 1–9 | `dmg-write-bzip2` |
| `ULMO` | LZMA (XZ-framed, as `hdiutil`), level 0–9 | `dmg-write-lzma` |
| `UFBI` | raw, every sector, MD5 checksums | `dmg-write` |
| `UDRW` | bare sectors, no trailer (as current `hdiutil`) | `dmg-write` |
| `ULFO` | LZFSE | `dmg-write-lzfse` |

Every format passes `hdiutil verify`, attach + raw readback and a real
mount on macOS, whole-device and over GPT / APM / MBR disks, with the
same `blkx` map `hdiutil convert` writes (`tests/dmg_write_external.rs`).
From the CLI: `fstool convert disk.img out.dmg [--dmg-format UDBZ]
[--dmg-level 9] [--dmg-checksum md5] [--dmg-layout preserve|auto|whole]`.

```rust
use fstool::block::dmg::{UdifFormat, UdifWriteOptions, write_udif};

let mut opts = UdifWriteOptions::default(); // UDZO, 1 MiB chunks, CRC-32
opts.format = UdifFormat::Udzo;
opts.level = Some(9);
let tmp = std::fs::File::create("out.dmg.partial")?;
let (tmp, summary) = write_udif(&mut volume, tmp, &opts)?;
tmp.sync_all()?; // then sign / rename — the caller's call
```

### Container operations

`block::imageops` and `block::dmg` work on images *as containers*,
streaming sectors through `BlockDevice` without touching the filesystem
inside. Outputs are built beside the destination and renamed on success,
so a failure never clobbers an existing file; credentials, checksum
algorithms and anything that loses data (a shrink over data, a code
signature, resources a target can't hold) are explicit options.

Use `convert --to` for standalone conversions when the filename does
not indicate the destination format. The available
formats depend on the compiled features. A build without `dmg-write`
refuses a `.dmg` destination unless you explicitly select another format.
The library equivalent is `ConvertOptions::target`. Both interfaces check the logical capacity
against `--max-size` or `ConvertOptions::max_size` before writing.
Set `--size` or `ConvertOptions::size` to grow the destination with zeros
in the same pass. The requested size must satisfy the output format's
alignment and capacity limits. Partitions and filesystems retain their
original sizes. Conversion refuses to truncate the source.

```sh
fstool convert disk.raw machine.bin --to qcow2 --cluster-size 128KiB --progress
fstool convert machine.bin android.img --to android-sparse --size 4GiB
fstool convert android.img backup.bin --to raw --max-size 4GiB
```

`convert --progress` reports logical bytes on stderr, including skipped
holes and a requested zero tail. On hosts with interrupt support, Ctrl-C
cancels the copy between chunks. The Rust API
`imageops::convert_image_with_progress` takes a callback returning
`false` to cancel. A cancelled staged conversion leaves the destination
unchanged. Writes directly to a device can leave a partial copy. Wait for
success before using the output, since finalization can follow the last
progress event.

Use `BlockDevice::next_data_range` to scan potentially nonzero regions
and `imageops::copy_device` for an already open destination. Raw files
on Linux and macOS with `unix-host` can skip holes reported by the host.
Standalone qcow2 and Android sparse sources also report logical holes.
An overlay includes inherited data. The logical CRC-32 checksum incorporates
reported zero runs in logarithmic time. Raw image shrink checks skip holes
while checking allocated extents for data before truncation.

The other target names are `vmdk`, `vhdx`, `dmg`, `sparseimage` and
`sparsebundle`. Android sparse output uses 4096-byte blocks. Use
`android-sparse pack` to choose a different block size. Streaming tar
output has no image capacity, so `repack` rejects `--max-size` for tar.

| Operation | Library | CLI |
|---|---|---|
| Convert raw / UDIF (any format, segmented too) / sparse / qcow2 / encrypted `.dmg` → raw / UDIF / sparse / qcow2, logical sectors exact; a partitioned `.dmg` keeps its `blkx` map, other resources (SLA…) carried | `imageops::convert_image` | `fstool convert` |
| Branch an image and inspect its dependencies | `Qcow2Backend::create_snapshot`, `Qcow2Backend::backing_chain` | `fstool snapshot`, `fstool info` |
| CRC-32 / MD5 over logical sectors (= `hdiutil checksum`) or stored bytes; others are `Unsupported` | `imageops::image_checksum`, `image_checksum_with_progress` | `fstool checksum [--progress]` |
| Verify embedded partition, data-fork (per segment) and master checksums (= `hdiutil verify`) | `dmg::verify_udif` | `fstool verify` |
| Resize the **container only** (raw, sparse, UDIF, [qcow2](docs/qcow2-resize.md)): grow with zeros, shrink only over zeros unless `ShrinkData::Discard`; filesystem and partition table untouched | `imageops::resize_container` | `fstool resize` |
| Segment (`out.dmg`, `out.002.dmgpart`, …) / join, validating segment IDs, numbers, ranges and checksums; segmented images also open directly | `dmg::segment_udif`, `dmg::join_udif` | `fstool segment`, `fstool join` |
| Export / import resources (`udifderez -xml` form); `blkx` is protected | `dmg::UdifResources`, `dmg::edit_udif_resources` | `fstool udif-derez`, `fstool udif-rez` |
| Code-signed images: rewrites refuse unless `SignaturePolicy::Remove` (re-signing is out of scope — use `codesign`) | `dmg::UdifRewritePolicy`, `dmg::remove_code_signature` | `--remove-signature`, `fstool unsign` |

Cross-checked against `hdiutil verify` / `attach` / `checksum` / `segment`
/ `udifrez` / `udifderez` / `imageinfo` and `codesign` in
`tests/dmg_ops_external.rs`.

### Output and locking guarantees

`fstool create`, `build`, `repack` and `convert` build a regular file in
the destination directory, sync it, and publish it after success. This
includes the optional qcow2 compression pass. A failed build leaves the
previous destination intact. Plan for both copies during replacement.
Avoid symlink destinations and keep the directory stable. Replacement
changes the directory entry, so other hard links retain the previous
file. New output names require host hard-link support.

Use `block::imageops::write_image` for this behavior in a custom builder.
Check all source paths against the final destination before entering the
closure. `ImageBuilder::create` and snapshot operations always require
a fresh name. Low-level `block::create_image` can truncate an existing
file. Block devices and sparsebundle directories are written directly.
Split ZIPs are staged in full, with the final `.zip` published last.
Replacing multiple files cannot be atomic. Keep backups and avoid
concurrent access during replacement.
In-place writes and filesystem resizing also require a backup.

On Unix and Windows, fstool opens regular images with shared reader
locks or an exclusive writer lock. An open qcow2 child holds shared
locks on its backing chain. A conflict returns `WouldBlock` immediately.
These are cooperative locks. Keep other programs, mounts and renames
away from open images. On other platforms coordinate access yourself.
**A closed child releases its locks.** Keep its parents unchanged until
the last dependent copy has been retired.

### Backing files

A qcow2 image may name a **backing file**. This base image supplies every
cluster the overlay has not allocated. `fstool` reads overlays produced
by `qemu-img create -b` and can create them itself.

```sh
# Inherit the entire filesystem, including its files and autogrow layout.
fstool snapshot base.qcow2 -o work.qcow2

# Format a NEW ext2 filesystem in an overlay. This replaces filesystem metadata.
fstool create -t ext2 --size 32M -o overlay.qcow2 \
       --backing base.qcow2 --backing-format qcow2
```

A relative `--backing` path is resolved against the *overlay's* directory
when the overlay is opened, so the pair stays movable together. Recording
`--backing-format` is what stops a raw base that happens to start with
qcow2 magic from being read as qcow2; without it the format is probed.
Writes copy the whole cluster up from the base first — a qcow2 cluster
shadows the base all-or-nothing — and zeroing a range over a base sets the
v3 ZERO flag rather than leaving the base showing through. Chains nest
(`MAX_BACKING_DEPTH` = 32) and a cycle is refused rather than followed.
Cross-checked against `qemu-img check` and `qemu-io` in both directions.

### Monitoring long reads

`imageops::image_checksum_with_progress(path, algorithm, &options, callback)`
passes the bytes hashed and total bytes to the callback before reading and
after each chunk or skipped CRC-32 zero run. Return `false` to receive
`Error::Cancelled` without a partial digest.
`fstool checksum disk.img --progress` writes progress to
stderr and keeps the checksum on stdout. [Tree operations](docs/tree.md)
also support progress and cancellation.

### Container options for TOML builds

`fstool build` accepts the same container options for a bare filesystem
and for a partitioned disk. Pass them at runtime to keep secrets out of
the spec. The equivalent Rust function is
`fstool::spec::build_with_options(&spec, path, &create_opts)`.
`spec::build` uses the default `block::CreateOpts`.

```sh
fstool build root.toml -o secret.qcow2 --encrypt --password-file pw
fstool build root.toml -o overlay.qcow2 --cluster-size 32KiB \
    --backing base.raw --backing-format raw
```

Use a power of two from 512 bytes to 2 MiB for qcow2 clusters. The default
is 64 KiB. A growing filesystem with a backing file and no initial size
inherits the parent's virtual capacity. Formatting an overlay writes new
filesystem metadata. To preserve the existing tree, use `snapshot`.
A byte-for-byte `convert` explicitly masks zero regions and any extension
requested with `--size`, even when the parent has nonzero data there.

Encryption and backing files are mutually exclusive. The qcow2
`--compress` writer produces a standalone plaintext image, so combining
it with `--encrypt` or `--backing` fails before the output is created.
Streaming tar output and split ZIP volumes require plain file destinations.
When rebuilding from an image, choose a fresh path outside the source
and its backing chain. A parent has no record of its children.

### Encryption

Three encrypted containers are supported, all served by
[`purecrypto`](https://github.com/KarpelesLab/purecrypto) — pure Rust, no
foreign code:

| Container | Read | Write | Create |
|-----------|------|-------|--------|
| **LUKS1 / LUKS2** | ✅ | ✅ | ✅ |
| **qcow2 `crypt_method = 2`** (embedded LUKS) | ✅ | ✅ | ✅ |
| **qcow2 `crypt_method = 1`** (legacy AES) | ✅ | ✅ | ❌ by design |
| **DMG `encrcdsa` v2** | ✅ | — | ✅ (library API) |

```sh
# Put ext4 inside a fresh LUKS2 volume that `cryptsetup open` will unlock.
fstool create -t ext4 --size 1G -o secret.img tree/ --encrypt --password-file pw

# …or inside an encrypted qcow2 (a LUKS header embedded in the image, as
# `qemu-img create -o encrypt.format=luks` produces).
fstool create -t ext4 --size 1G -o secret.qcow2 tree/ --encrypt --password-file pw

# Every read/inspect/mutate command takes the same passphrase.
fstool ls   secret.img / --password-file pw
fstool info secret.img   --password-file pw
fstool add  secret.img ./new-file /new-file --password-file pw
```

Ciphers follow dm-crypt's `cipher-mode-ivgen` spelling: `aes`, `camellia`,
`aria` and `sm4` in `xts` / `cbc` / `ctr` / `ecb`, with the `plain`,
`plain64`, `plain64be`, `benbi`, `null` and `essiv:<hash>` IV generators.
`serpent` and `twofish` are recognised only well enough to refuse cleanly.
Keyslots derive through Argon2id / Argon2i (LUKS2) or PBKDF2 (either);
`--encrypt-kdf-iterations` and `--encrypt-kdf-memory` tune the cost, which
is the whole thing standing between a passphrase and a wordlist.

Two limits worth stating plainly. None of these modes **authenticate** —
a tampered sector decrypts to garbage rather than failing, exactly as
under dm-crypt — and LUKS `--integrity` volumes, which add a
`dm-integrity` layer, are refused rather than misread. And an encrypted
image opened without a passphrase is an error, not a device full of
ciphertext that a filesystem probe would misreport.

Cross-validated against `cryptsetup` (it recovers the same master key from
volumes each side wrote) and `qemu-io` / `qemu-img` (plaintext written by
one implementation reads back through the other).

#### Encrypted DMG (`encrcdsa` v2) creation and passphrase management

With the `dmg-encrypted-write` feature (part of `containers`), the library
can wrap any payload — a raw image, a UDIF `.dmg`, a bare filesystem — in
a passphrase-protected AES-128 or AES-256 `encrcdsa` v2 container that
`hdiutil attach` opens, inspect an image's key records without a
passphrase, change a passphrase in place (`hdiutil chpass`: only the key
record is rewritten, the payload is not re-encrypted), and remove a key
record or add another passphrase (`hdiutil` opens images with several).
The `dmg-encrypted-recovery` feature (also in `containers`) adds
certificate recovery: an image can be created for — or given later — a
recipient certificate, as `hdiutil create -certificate` does, and opened
with that certificate's RSA private key alone, as `hdiutil attach
-recover` does. The API lives in `fstool::block::dmg::encrypted`
(`create_encrypted_image[_with]`, `inspect_encrypted_image`,
`change_passphrase`, `add_passphrase`, `add_recipient`,
`remove_key_record[_with]`, `EncryptedDmgBackend::open_with_recovery_key`);
it takes passphrases, certificates, private keys (DER/PEM), content keys
and the randomness source as explicit arguments — no prompts, no
keychain — and writes to a caller-owned `Write + Seek`. There is no CLI
for it yet.

```rust
use fstool::block::dmg::encrypted::*;

let cert = RecipientKey::from_certificate_der(&std::fs::read("recovery.cer")?)?;
let keys = ContentKeys::generate(ContentCipher::Aes256, &mut OsRandom);
create_encrypted_image_with(&mut out_file, &mut payload_file, payload_len,
                            &[Protector::Recipient(&cert), Protector::Passphrase("passphrase")],
                            &keys, &CreateOptions::default(), &mut OsRandom)?;
change_passphrase(&mut out_file, "passphrase", "new passphrase",
                  &RekeyOptions::default(), &mut OsRandom)?;
// Later, without the passphrase:
let key = RecoveryKey::from_der(&std::fs::read("recovery-key.der")?)?;
let image = EncryptedDmgBackend::open_with_recovery_key(path, &key)?;
```

Plainly, the format's limits:

- **The payload is not authenticated.** `encrcdsa` v2 is legacy AES-CBC
  with no MAC: corruption decrypts to garbage instead of failing, and
  someone who can write the file can alter or swap chunks undetected.
- **Changing or removing a key record is not secure erasure.** The
  content key never changes (that is what makes rotation cheap), so any
  earlier copy of the image — a backup, a snapshot, a copy-on-write or
  flash-remapped block — still opens with the old passphrase (or
  recovery key).
- Work requested by an image is bounded (at most 10 000 000 PBKDF2
  rounds per record, 8 passphrase records, 8 RSA attempts per recovery
  key, 1024–4096-bit RSA keys, 64 key records of at most 64 KiB) so a
  hostile image cannot pin the CPU, and key material — private keys
  included — is wiped on drop and kept out of `Debug` output and errors.
- A wrong passphrase or key, or a damaged record, fails before an
  in-place edit writes anything.

Cross-validated against `hdiutil`: images fstool creates (wrapping raw
HFS+ and zlib UDIF payloads) attach with `hdiutil attach -stdinpass`, and
passphrases rotated by either tool open in the other; fstool-made
certificate images (and certificates fstool adds to `hdiutil` images)
recover with `hdiutil attach -recover`, `hdiutil create -certificate`
images open in fstool with the private key, and every passphrase of a
multi-passphrase image attaches.

## TOML spec

Declarative image descriptions — either a bare filesystem (`[filesystem]`)
or a partitioned disk (`[image]` + `[[partitions]]`):

```toml
[image]
size = "64MiB"
partition_table = "gpt"

[[partitions]]
name = "EFI"
type = "esp"
size = "16MiB"

[[partitions]]
name = "root"
type = "linux"
size = "remaining"

[partitions.filesystem]
type = "ext4"
source = "./rootfs"
```

```sh
fstool build disk.toml -o disk.img
sgdisk -v disk.img             # "No problems found."
```

Partition starts are 1 MiB aligned. The last partition can use
`size = "remaining"` to fill every usable sector, so its end may fall
between alignment boundaries. Specify a multiple of 1 MiB for its size
if you need both ends aligned.

For example, build a shared exFAT volume and an APFS volume on one GPT
disk with the following spec. The outer `type` selects the partition
type and the nested `type` selects the formatter. `exfat` maps to Microsoft
Basic Data on GPT and to 0x07 on MBR. `apfs` selects the Apple APFS GUID
on GPT. An incompatible table and type combination fails before writing.

```toml
[image]
size = "64MiB"
partition_table = "gpt"

[[partitions]]
type = "exfat"
name = "Exchange"
size = "16MiB"
[partitions.filesystem]
type = "exfat"
source = "./media"
volume_label = "MEDIA"
[partitions.filesystem.options]
bytes_per_sector_shift = 12

[[partitions]]
type = "apfs"
name = "Documents"
size = "remaining"
[partitions.filesystem]
type = "apfs"
source = "./docs"
volume_label = "Work"
```

Both formats also work in a bare `[filesystem]` table. exFAT records
the partition offset in logical sectors in both boot regions. FAT records
the offset in the 32-bit hidden-sector field when it fits. APFS uses
the whole number of blocks that fit unless you specify `total_blocks`
in the options table.

### `source` — what to populate the FS with

`source` accepts three shapes, auto-detected by what the string points at:

```toml
[partitions.filesystem]
type = "ext4"
source = "./rootfs"            # a host directory — walk it recursively
```

```toml
[partitions.filesystem]
type = "ext4"
source = "./rootfs.tar.gz"     # a tar archive — repack entries into the FS
```

```toml
[partitions.filesystem]
type = "ext4"
source = "./old-disk.img:2"    # an existing image, optional :N partition
                               # — walks the source FS, copies every
                               # entry into the new partition
```

Recognised tar extensions: `.tar`, `.tar.gz`, `.tgz`, `.tar.xz`, `.txz`, `.tar.bz2`, `.tbz2`,
`.tar.zst`, `.tar.lz4`, `.tar.lzma`, `.tar.lzo` (codecs gated on the
matching Cargo feature). For images, the `:N` suffix selects partition
*N* (1-indexed); without it, the source is opened as a bare filesystem.
The source FS may be any readable type — `ext{2,3,4}`, FAT12/16/32, exFAT,
XFS, HFS+, APFS, NTFS, F2FS, littlefs, SquashFS, cramfs, ISO 9660, tar, or GRF — and the
partition size always takes precedence over a nested filesystem size.
For bare builds, ext and FAT can size from the source. exFAT starts at
16 MiB and grows to fit. Other factory-based formats default to 256 MiB
and can grow beyond it if the backend supplies a size estimate. For example,
APFS uses the larger of 256 MiB and its default planned size.

### `[filesystem.options]` — FS-specific tunables

The same `-O key=val` knobs the CLI exposes are available in TOML
through a free-form `[filesystem.options]` table:

```toml
[filesystem]
type = "squashfs"
source = "./rootfs"

[filesystem.options]
compression = "zstd"
block_size  = 131072

[partitions.filesystem]
type = "ext4"
source = "./rootfs"

[partitions.filesystem.options]
block_size   = 4096
volume_label = "ROOT"
```

Recognised keys are documented next to each backend's
`FormatOpts::apply_options`; unknown keys are rejected at spec parse
time with a clear error citing the FS type. The existing flat fields
(`block_size`, `volume_label`, `mtime`, …) continue to work for
backward compatibility.

## Architecture

```
              ┌────────────────────────────────────────────┐
              │           CLI (clap) — bin/fstool          │
              └────────────────────────────────────────────┘
                                  │
              ┌────────────────────────────────────────────┐
              │  Spec layer (TOML → ImageSpec / FsSpec)    │
              └────────────────────────────────────────────┘
                                  │
              ┌────────────────────────────────────────────┐
              │  Filesystem trait → ext, fat, xfs, ntfs, … │
              └────────────────────────────────────────────┘
                                  │
              ┌────────────────────────────────────────────┐
              │  PartitionTable trait → Mbr, Gpt           │
              └────────────────────────────────────────────┘
                                  │
              ┌────────────────────────────────────────────┐
              │  BlockDevice trait → File, Mem, Sliced,    │
              │                       Qcow2, Dmg           │
              └────────────────────────────────────────────┘
```

Each layer is substitutable. A filesystem implementation talks only to a
`BlockDevice`; it doesn't know or care whether the device is a real file,
an in-memory buffer in a test, a slice carved out of a larger disk by a
partition table, or a qcow2-backed sparse container. DMG (`.dmg`) is
treated the same way: open the image, walk the mish table for the
chunk layout, and the rest of the stack reads through it as if it were
a flat block device — including the encrypted (`encrcdsa` v2) variant
when an unlock password is supplied.

## Growing ext images (autogrow)

`-O autogrow=true` makes an ext2 / ext4 image that starts as small as the
format allows (one partial block group) and **extends itself — and the
image file — while fstool writes to it**: `create` from a tree, `add`,
`shell put`, a FUSE `mount`. The file ends up about as large as
what it holds, and nothing has to be sized up front.
Use a `.qcow2` output for copy-on-write storage and
[external snapshots](#qcow2-snapshots-with-growing-ext4).

```sh
# Start with the minimum layout, then add to it.
fstool create -t ext4 -O autogrow=true -o grow.ext4
fstool add grow.ext4 ./photos /photos        # the file grows as needed

# Populate from a tree; the size follows the contents, not a plan.
fstool create -t ext4 -O autogrow=true,block_size=4096 ./rootfs -o root.ext4

# Small groups / few inodes per group, e.g. for tests or tiny images.
fstool create -t ext4 -O autogrow=true,blocks_per_group=256,inodes_per_group=16 -o t.ext4
```

| Option | Meaning |
|---|---|
| `autogrow` | Grow on demand (ext2 / ext4; ext3 is refused — the volume has no journal inode). `flex_bg` is off. |
| `blocks_per_group` | Group size, a multiple of 8 in `256..=8×block_size` (default `8×block_size`, as mke2fs). |
| `inodes_per_group` | Inodes per group (default one per 16 KiB of group, mke2fs's ratio). |

In a TOML spec put the same keys in `[filesystem.options]`. `--size` (or
a spec `size`) reserves initial room. On a block device, a partition,
or a raw LUKS volume, growth stops at the container boundary. Supply an
initial size for raw LUKS. An encrypted qcow2 can extend as it grows.

The result is a standard ext2 / ext4 that the Linux kernel and e2fsprogs
accept: `meta_bg` from the first descriptor block on (`s_first_meta_bg =
0`), classic `sparse_super` backups and no `resize_inode`, which is what
lets a group be appended without moving anything. fstool recognises such
a layout on reopen (also one made by `mke2fs -O meta_bg,^resize_inode,^flex_bg`)
and keeps growing it when the device can grow. Caveats:

- **Growth happens only while fstool writes.** Under the kernel the volume
  is a fixed size: a loop mount sees what is there and `ENOSPC` when it
  fills. To give the kernel room, extend the file and the filesystem:
  `truncate -s +1G grow.ext4 && resize2fs grow.ext4` (unmounted), or grow
  the file and run `resize2fs` on the mounted device.
- Space comes in steps of a sixteenth of the volume (1 MiB to 64 MiB), so a
  grown image carries up to one step of slack.
- **Inodes only come with new groups.** Running out of inodes fills the
  last group to full size and appends another — a sparse hole until used,
  but it counts towards the file's apparent size. A volume meant for many
  small files wants a larger `inodes_per_group`.
- `repack -t ext4 -O autogrow=true` grows while copying from a filesystem
  image, a streaming tar archive or merged directory and tar layers.
  The input's capacity is irrelevant. `--size` reserves initial room.
  `--shrink` needs no sizing pass for a growing destination.
- On raw files, blocks freed by deleting or truncating files are given back to the
  host as holes after the flush that freed them (Linux, macOS and
  Windows, where the host filesystem supports it: not on HFS+ or FAT).
  The file keeps its length; only its storage shrinks.
- A FUSE mount's `df` counts the host's free space on top of the volume's,
  capped at what the format and the container can reach.

### Growth caps and repacking

`--max-size` limits virtual capacity for one command. It includes filesystem
metadata. Host allocation can also include container metadata, the temporary
journal and any staged output files. Existing images larger than the cap are
refused. Before starting a new external journal, `add` and `rm` check
the destination path. If an edit fails after writing starts, keep the
journal beside the image and run `fstool settle IMAGE[:N]` before using it
outside fstool. Recovery replays committed metadata. A session that runs
out of space may leave a partial file.

```sh
fstool repack old.img growing.qcow2 -t ext4 -O autogrow=true --max-size 2GiB
fstool repack root.tar.gz from-tar.qcow2 -t ext4 -O autogrow=true
fstool repack ./lower ./upper layered.qcow2 -t ext4 -O autogrow=true
fstool add growing.qcow2 ./payload /payload --max-size 2GiB
```

Repeat the cap on `create`, `build`, `repack` and writable `add`, `rm`,
`shell` or `mount` sessions as needed. The allocator rounds down to whole
filesystem blocks. Rust callers can set `ImageBuilder::max_size`,
`block::CreateOpts::max_size` or `Ext::limit_autogrow` on an already
opened filesystem.

### Checking and resizing ext filesystems

Close all writers and unmount the volume. Run `fstool settle` first if
there was an interrupted journal session. Keep a backup before resizing.

```sh
fstool check growing.qcow2
fstool resize-fs growing.qcow2 3GiB --dry-run
fstool resize-fs growing.qcow2 3GiB
fstool check growing.qcow2
fstool resize-fs disk.img:1 512MiB --dry-run
```

`fstool check` reads ext2/3/4 superblock and group metadata, allocation
bitmaps, inodes, file block mappings and directory entries, including
supported checksums. Errors and incomplete checks return a nonzero
status. It leaves the disk untouched. [Native ext checks](docs/ext-resize.md)
include directory reachability, link counts, supported extended attributes
and backup metadata. Use `e2fsck` for a full offline check and repairs.

On an `Image`, call `verify()` or `verify_with(&VerifyOpts)` for a report.
Verification reads committed metadata. Finish writes and close the
journal session first. Lower-level APIs live in `fs::ext::verify` and
`fs::ext::resize`. `plan_resize` returns size bounds and refusal reasons.
`apply_resize` checks the plan again before modifying the volume.

```rust
use fstool::block::{BlockDevice, Qcow2Backend};
use fstool::fs::ext::resize::{apply_resize, plan_resize};

fn extend(path: &std::path::Path) -> fstool::Result<()> {
    let mut disk = Qcow2Backend::open(path)?;
    let plan = plan_resize(&mut disk, 3 << 30, &Default::default())?;
    if !plan.is_feasible() {
        return Err(fstool::Error::InvalidArgument(format!("{:?}", plan.refusals)));
    }
    apply_resize(&mut disk, &plan)?;
    disk.sync()
}
```

Growing ext layouts can add groups and drop empty trailing groups.
Classic layouts with local group metadata can change size within the
last group. The default shrink keeps occupied blocks in place. Run
`fstool resize-fs work.qcow2 3GiB --relocate --dry-run` to see whether
moving ext4 data and extent tree blocks makes a smaller size possible.
Review [the relocation limits](docs/ext-resize.md) first. Inode tables,
hidden system files, indirect blocks and external xattr blocks cannot be
moved. Use `repack` for a fresh layout. A bare ext filesystem can
extend a growable qcow2 disk. Shrinking it leaves qcow2 virtual capacity
unchanged. The CLI truncates a bare raw file after a successful shrink.
For partitioned disks use `plan_resize_in_partition` and
`apply_resize_in_partition` or a CLI target like `disk.img:1`. Review
the plan before applying it. An interrupted resize can require repair.

### External journal (`IMAGE.journal`)

ext3 / ext4 stay consistent across a crash only through a journal: a log of
each change written before the change itself. An image formatted without a
journal inode — an autogrow image, `-O external_journal=true` (ext3 / ext4),
or one another tool made without `has_journal` — gets one from a file that
exists only while fstool writes to it. Every fstool **write** session on such
an ext4 image — `add`, `rm`, `shell`, `mount` — journals its metadata into a
sparse file next to the image (`disk.ext4.journal`; `disk.img.p2.journal` for
partition 2), laid out like `mke2fs -O journal_dev`. On a clean close the
session **settles**: the journal is checkpointed, detached and deleted, and
the image is a plain, self-contained, journal-less ext again. So the journal
costs nothing at rest and protects every write that is in flight.

```sh
fstool create -t ext4 -O external_journal=true ./tree -o disk.ext4
fstool add disk.ext4 ./more /more              # disk.ext4.journal while it runs
fstool mount disk.ext4 /mnt/x                  # ... and while mounted
fstool --no-journal add disk.ext4 ./f /f       # no journal file (read-only dir, say)
```

- ext4 is recognised by its extents. ext2 has no journal by design, and a
  journal-less ext3 looks exactly like ext2, so neither gets one unless asked
  with `--ext-journal`. An image with its own (internal) journal never needs
  the file.
- `--no-journal` writes without it: for an image in a directory fstool cannot
  create the file in (it says so and points at the flag), or when you accept
  that an interrupted write may need `e2fsck` to repair the image.
- A block device (`/dev/sdX`) gets no journal file by default (`/dev` is no
  place for one); `--ext-journal` asks for it anyway.
- Read-only commands never create one.

If a session dies (crash, `kill -9`, power loss), the image still names its
journal and may say `needs_recovery`:

- **`fstool settle disk.ext4`** finishes the job: replays the journal file,
  detaches it and deletes it, printing what it did (a no-op on a clean
  image). If the journal file is gone and the image needs it, it says how to
  repair the image without it.
- Any fstool **write** command (`add`, `rm`, `shell`, `mount`) does the same
  before doing anything else.
- **Read-only** commands (`ls`, `cat`, `info`, `shell --ro`, and `repack` /
  `analyze` sources) replay the journal into memory only and show the
  recovered tree, with a note; neither the image nor the journal is
  written. The in-memory library surfaces (`memconv`, `memedit`) have no
  journal file and refuse such an image with instructions instead.
- e2fsprogs: `e2fsck -fy -j disk.ext4.journal disk.ext4`.
- The kernel: attach both files to loop devices and mount with
  `journal_path=`:

  ```sh
  J=$(sudo losetup -f --show disk.ext4.journal)
  I=$(sudo losetup -f --show disk.ext4)
  sudo mount -o journal_path=$J $I /mnt/x
  ```

  The kernel replays the log and journals into the same file while mounted.
  After unmounting, `fstool settle disk.ext4` (or the next fstool write)
  settles the image.

A lost journal file is reported with how to repair the image without it
(`e2fsck -fy disk.ext4`, losing the interrupted transaction). A settled
image needs no journal and mounts anywhere.

## qcow2 snapshots with growing ext4

**The parent is the snapshot point. The child is where you write next.**
An external snapshot creates a new qcow2 file containing metadata and a
reference to its parent. It inherits the parent's files, free space and
virtual disk size. You can branch directly from an existing raw `.ext4`
file or from a qcow2 image, including another overlay.

### Rust API

Enable `ext` and `qcow2` for this workflow. Both are included by default.
For a library-only build against this checkout, use the following dependency
with the path adjusted to your project.

```toml
[dependencies]
fstool = { path = "../fstool", default-features = false, features = ["ext", "qcow2"] }
```

For a whole ext filesystem or one partition, `fstool::Image` owns the device and journal
session. Creation defaults to a growing ext4 volume with 4 KiB blocks.
`create` and `snapshot` require fresh output paths. The extension selects raw
or qcow2 on creation, or you can specify `.raw()` or `.qcow2()` explicitly.

```rust
use fstool::{Image, Result};

fn main() -> Result<()> {
    let mut base = Image::builder()
        .ext4()
        .autogrow(true)
        .max_size(512 << 20)
        .qcow2()
        .create("base.qcow2")?;
    base.mkdir("/etc")?;
    base.write("/etc/hostname", b"base\n")?;

    // Settle the parent and continue writing through the returned child.
    let mut work = base.snapshot("work.qcow2")?;
    work.write("/etc/hostname", b"work\n")?;
    work.close()?;

    let mut saved = Image::open_read_only("base.qcow2")?;
    assert_eq!(saved.read("/etc/hostname")?, b"base\n");
    Ok(())
}
```

Run [the complete example](examples/image.rs) in a temporary directory with
`cargo run --example image --no-default-features --features ext,qcow2`.

- `Image::open` edits an existing unencrypted raw or qcow2 ext2/3/4
  image. `Image::open_read_only` refuses pending journal recovery. Keep
  any `IMAGE.journal` beside its image and reopen for writing to recover.
- For large files, use the seekable `open_file` and `open_file_rw` handles.
  Flush and release a writer before calling `image.flush()` for durability.
  `image.close()` also detaches the temporary journal and reports errors.
  A failed in-place write may leave a partial file.
- `max_size` caps virtual bytes, including filesystem metadata, for this
  handle and children created through it. **Reapply the cap on reopen**
  with `Image::builder().max_size(bytes).open(path)`. Use `statfs()`,
  `virtual_size()` and `growth_limit()` to inspect capacity. Host usage
  also includes qcow2 metadata and any external journal. For a fixed volume
  use `.autogrow(false).max_size(bytes)` with at least 8 MiB.
- `snapshot` consumes the handle even on failure. To branch again, open
  the parent read-only. Keep every ancestor immutable while any child
  depends on it. See [output and locking guarantees](#output-and-locking-guarantees).

### Partitions and encrypted images

The builder's partition index is zero-based. `partition(0)` selects
`disk.img:1` on the CLI. The selected filesystem stays within its
partition. A snapshot branches the entire disk and reopens that partition
in the child. Use `fstool build` or `spec::build` to create a partition table.

```rust
use fstool::{Image, Result};

fn inspect_and_create(passphrase: &str) -> Result<()> {
    let mut first = Image::builder().partition(0).open_read_only("disk.img")?;
    first.verify()?;
    println!("{:?}", first.stats()?);
    let mut private = Image::builder()
        .password(passphrase)
        .max_size(128 << 20)
        .create("private.qcow2")?;
    private.write("/message", b"hello")?;
    private.close()?;
    let mut saved = Image::builder().password(passphrase).open_read_only("private.qcow2")?;
    assert_eq!(saved.read("/message")?, b"hello");
    Ok(())
}
```

You can store a copy of `ImageBuilder` in your configuration and supply
the passphrase when opening the image. Calling `password` or `luks_options`
returns `fstool::image::ImageBuilderWithCredentials<'_>`, which borrows
those arguments. The opened `Image` retains neither reference.

Encrypted creation uses LUKS2 on raw files (feature `luks`) or embedded
LUKS1 on qcow2 (`qcow2-crypto`). Use `luks_options` to customize it.
Supply the plaintext capacity with `max_size`. The high-level API creates
fixed-size ext4 with an internal journal so metadata stays encrypted.
It refuses encrypted autogrow and encrypted snapshot parents. Use
`--password-file` to unlock from the CLI. See [Encryption](#encryption).

### Storage statistics

`fstool info --json work.qcow2` and `fstool info --json disk.img:1`
report the same fields as `fstool::inspect::stats(&target)`. These work
with any compiled filesystem reader, including builds without `ext`.
The read-only opener recognizes raw, LUKS, qcow2, VMDK, VHDX, Android
sparse, UDIF, Apple sparse images and bundles, DiskCopy and split sets.
Compressed inputs are expanded into memory. CLI partition numbers start
at one. Rust indices start at zero. Missing measurements serialize to
`null`.

`Image::stats()` reports the same fields for an open handle.
`fstool::image::stats` remains available as a re-export.

| Field | Meaning |
|---|---|
| `container`, `encrypted`, `partition`, `filesystem` | Selected volume and container type |
| `virtual_bytes` | Capacity visible after decryption and partition selection |
| `allocated_bytes` | Unix host allocation of the current file, excluding parents and journals. Unavailable for bundles and split sets |
| `free_bytes` | Free space reported by the selected filesystem |
| `growth_limit` | Ceiling for the open session, or the potential layout and backend limit on read-only opens |
| `reclaimable_bytes` | Private qcow2 guest bytes eligible for reclamation according to a dry run on a supported settled read-only volume |
| `backing_chain` | Resolved parent paths from immediate parent to oldest base |

Collecting reclaimable bytes scans allocation metadata and can be
expensive. Use `fstool info --json --fast work.qcow2` or
`fstool::inspect::stats_fast(&target)` to skip this scan and return
`null` for `reclaimable_bytes`. The storage the host actually recovers
may differ.

### Working directly with the block device

This example starts with fresh names. `Qcow2Backend::create` truncates
an existing file. `create_snapshot` refuses an existing destination.

```rust
use std::path::Path;
use fstool::block::{BlockDevice, Qcow2Backend, imageops};
use fstool::fs::ext::{Ext, FormatOpts, FsKind, extjournal};
use fstool::fs::{FileMeta, Filesystem};

fn main() -> fstool::Result<()> {
    let base = Path::new("base.qcow2");
    let work = Path::new("work.qcow2");
    {
        let mut opts = FormatOpts::default();
        opts.kind = FsKind::Ext4;
        opts.block_size = 4096;
        opts.autogrow = true;
        // Start with one ext block. The qcow2 cluster size is 64 KiB.
        let mut disk = Qcow2Backend::create(base, 4096, 65536)?;
        let mut ext = Ext::format_with(&mut disk, &opts)?;
        ext.flush(&mut disk)?;
        disk.sync()?;
    }

    {
        let mut disk = Qcow2Backend::create_snapshot(base, work)?;
        let mut ext = Ext::open(&mut disk)?;
        assert!(ext.is_autogrow());
        let log = extjournal::journal_path_for(work);
        extjournal::begin_session(&mut ext, &mut disk, &log)?;
        ext.create_file_streaming(
            &mut disk, Path::new("/payload"), &mut std::io::repeat(42),
            4 << 20, FileMeta::with_mode(0o644),
        )?;
        extjournal::end_session(&mut ext, &mut disk, &log)?;
        disk.sync()?;
    }

    // Preserve work and return to the original state on another branch.
    let retry = Qcow2Backend::create_snapshot(base, "retry.qcow2")?;
    drop(retry);
    assert_eq!(Qcow2Backend::backing_chain(work)?.len(), 1);
    imageops::convert_image(work, Path::new("standalone.qcow2"), &Default::default())?;
    Ok(())
}
```

For an existing image, skip the initial format block and pass its path
as `base`. Use `Qcow2Backend::open` and `Ext::open` to resume writing a leaf.
Use `Qcow2Backend::open_read_only` to inspect a parent. Formatting a child
would replace the inherited filesystem. The library caller controls the
journal session explicitly. A successful `end_session` flushes the filesystem,
detaches the journal and removes the journal file.

The [runnable example](examples/qcow2_snapshots.rs) uses a temporary
directory and checks that the branches diverge and the flattened
filesystem still grows. Run it from this repository.

```sh
cargo run --example qcow2_snapshots --no-default-features --features ext,qcow2
```

### CLI walkthrough

Run in an empty directory. The first two commands create the initial
filesystem and put one file in it. Each successful `add` settles its
own journal before it exits.

```sh
printf 'shared\n' > original
fstool create -t ext4 -O autogrow=true,block_size=4096 -o base.qcow2
fstool add base.qcow2 original /original

# Preserve base and continue in work.
fstool snapshot base.qcow2 -o work.qcow2
printf 'only on work\n' > update
fstool add work.qcow2 update /update
fstool cat work.qcow2 /original

# Preserve work too. Changes to next leave work and base untouched.
fstool snapshot work.qcow2 -o next.qcow2
fstool rm next.qcow2 /original
fstool info next.qcow2
fstool cat work.qcow2 /original

# Roll back to base by starting another branch. It has no /update.
fstool snapshot base.qcow2 -o retry.qcow2
fstool ls retry.qcow2 /

# Export next with no dependency on work or base.
fstool convert next.qcow2 standalone.qcow2
fstool cat standalone.qcow2 /update
```

```text
base.qcow2  /original
├── work.qcow2  /original, /update
│   └── next.qcow2  /update
└── retry.qcow2  /original

standalone.qcow2  /update  (independent copy of next)
```

### Operating a snapshot chain

- **Take snapshots offline.** Unmount and close every writer first.
  The API and CLI open ancestors read-only. They leave permissions unchanged
  and take shared locks on Unix and Windows. Keep each parent unchanged as long as a child
  depends on it. A second writer to a parent can change data visible to
  every descendant. Multiple independent leaves can share the same parents.
- **Settle before branching or flattening.** Each writable leaf has its
  own temporary journal, e.g. `work.qcow2.journal`. After an interrupted
  session keep that file with its image. Run `fstool settle work.qcow2`
  or open the writable device and call `extjournal::settle_image` with
  the original journal path. Snapshot creation refuses an attached
  external journal even when its log is clean, and refuses ext volumes
  marked for recovery. The check includes detected partitions. Settle
  a partition with `fstool settle disk.qcow2:2`, then snapshot the whole
  disk. Conversion copies logical sectors and cannot include a sidecar.
- **Track dependencies.** `backing_file()` and `backing_format()` report
  the immediate parent's header entry. `Qcow2Backend::backing_chain(path)`
  returns resolved paths from nearest parent to oldest base. `fstool info`
  shows the immediate parent and any further ancestors. The snapshot
  constructor takes ordinary host paths and records a relative path where
  possible. Preserve the directory layout when moving a chain. Backing
  names must fit in 1023 UTF-8 bytes. Keep your own record of children,
  since the parent has no list of them.
- **Roll back or delete.** Branch from the desired earlier state into a
  fresh filename and switch your application to it. This preserves the
  old branch for comparison. To discard a branch, close it and remove
  only files no surviving child uses, starting at the leaves.
- **Flatten for export.** Use a fresh path outside the chain. Conversion
  reads the entire logical disk and preserves the filesystem layout,
  including autogrow. A `.qcow2` target is standalone qcow2 and a `.raw`
  target is a raw disk. Both conversion interfaces reject a destination
  that names an ancestor. Flatten periodically to bound lookup costs and
  stay within `MAX_BACKING_DEPTH` (32). A standalone copy can start a new
  chain.

### Inspecting and rebuilding a chain

Continue with the `base.qcow2` → `work.qcow2` → `next.qcow2` chain above.
All output names must be fresh. Close any writers before these operations.

```sh
fstool snapshot list next.qcow2 --json
fstool snapshot verify next.qcow2
fstool snapshot merge next.qcow2 -o combined.qcow2
fstool snapshot rebase next.qcow2 --new-base retry.qcow2 -o moved.qcow2
fstool snapshot export next.qcow2 -o independent.raw
```

| Command | `Qcow2Backend` method | Result |
|---|---|---|
| `list` | `inspect_chain(path)` | The leaf first, then each ancestor, with format, size, cluster size and the stored backing name |
| `verify` | `verify_chain(path)` | Checks backing paths, cycles, depth, qcow2 metadata, mappings, reference counts and pending ext recovery |
| `merge` | `merge(src, output)` | Folds the leaf and immediate parent into a new file backed by the grandparent, standalone if there is none |
| `rebase` | `rebase(src, new_base, output)` | Preserves guest bytes on a different immutable parent, copying differences and masking inherited data with zeros |
| `export` | `export(src, output)` | Independent qcow2 for `.qcow2`, `.qcow` or `.q2`, otherwise raw |

These operations leave originals and siblings alone. Chain verification
checks structure. Use `fstool check` separately for filesystem metadata.
A valid chain cannot prove the identity of an altered parent. When
relocating a chain, preserve relative paths or rebase **while the old
chain is still accessible**. Check the result before retiring anything.

### Incremental backups

Take an external snapshot to establish a checkpoint. Keep the checkpoint
and all its parents immutable. Write to the child and close it before
collecting changes. `--since` must name an actual ancestor.

```sh
fstool snapshot changes next.qcow2 --since base.qcow2 --json
fstool snapshot backup next.qcow2 --since base.qcow2 -o delta.qcow2
fstool snapshot verify delta.qcow2
fstool snapshot restore delta.qcow2 -o restored.qcow2
fstool check restored.qcow2
fstool cat restored.qcow2 /update
```

```rust
use fstool::block::Qcow2Backend;

fn save() -> fstool::Result<()> {
    let changes = Qcow2Backend::changed_ranges("next.qcow2", "base.qcow2")?;
    println!("{} bytes to inspect", changes.changed_bytes);
    Qcow2Backend::backup("next.qcow2", "base.qcow2", "delta.qcow2")?;
    Qcow2Backend::verify_chain("delta.qcow2")?;
    Qcow2Backend::restore("delta.qcow2", "restored.qcow2")?;
    fstool::Image::open_read_only("restored.qcow2")?.verify()
}
```

The qcow2 allocation tables track changes across all intervening layers.
`ChangeSet` reports `previous_bytes`, `virtual_bytes`, `changed_bytes` and
sorted half-open byte `ranges`. Ranges include zero overrides, compressed
clusters and data hidden by a shorter intermediate layer. They can include
bytes rewritten with the same values. To update a separate copy yourself,
resize it to `virtual_bytes` first, zero-fill any extension and copy each
range from the unchanged leaf. A resize can have zero changed ranges.

`backup` writes a standard qcow2 overlay directly on the checkpoint.
Only differences from the checkpoint need storage. The delta no longer
depends on intermediate layers. **Keep the checkpoint with the delta**
and preserve the backing paths. Retain separate trusted checksums for
the checkpoint and its parents. `restore` combines them into an independent
image. For one self-contained backup use `snapshot export`.

To detect a replaced checkpoint, use `snapshot backup --parent-sha256`
with `qcow2-crypto`. This reads the full logical checkpoint, including
inherited bytes. `snapshot verify` and `snapshot restore` check recorded
digests automatically. Pass `--require-parent-sha256` to require a record
or `--expected-parent-sha256 HEX` to supply a separately trusted value.
The digest covers the parent only. See [backup verification in Rust and
the CLI](docs/qcow2-backup-digests.md).

### Internal disk snapshots

`fstool snapshot internal list vm.qcow2 --json` lists disk states saved
inside one file. `fstool snapshot internal export vm.qcow2 before -o saved.raw`
extracts one by name or ID. To create the first on a supported standalone,
unencrypted disk, run `fstool snapshot internal create vm.qcow2 before`.
This makes the image read-only in fstool. Use external snapshots for
continued editing. See [internal snapshots](docs/qcow2-internal.md) for
the API, image restrictions and QEMU interoperability.

### Growth and limits

An autogrowing ext4 filesystem asks its writable device for more blocks
when it runs out of space or inodes. qcow2 extends the child's virtual
size and leaves the new range sparse. Reads beyond the parent's end
return zeros. Changes to inherited clusters copy data into the child at
64 KiB granularity by default. Physical usage includes metadata and
copied clusters. Removing files frees ext blocks for reuse and leaves the
virtual size unchanged. Whole freed clusters can also be returned to
the host as described below.

The high-level constructor creates qcow2 v3 children. For custom cluster
sizes or explicit backing formats, `Qcow2Backend::create_with_backing`
is the lower-level constructor. It truncates the output and leaves
filesystem consistency to the caller. A virtual size of zero inherits the
parent's size. A shorter overlay cannot grow because extending it could
expose previously hidden parent data.

Snapshots preserve the original filesystem's growth policy. A fixed
filesystem stays fixed, and a partition still bounds its filesystem.
Automatic growth runs during fstool writes. A guest kernel sees the
current size. This workflow supports unencrypted raw and qcow2 files
and external disk snapshots. VM memory and live writers are outside its
scope. An image with internal qcow2 snapshots opens read-only at its
active state.

### Reclaiming qcow2 space

ext sends discard hints after a deletion or truncation is committed.
The qcow2 backend can release whole private data clusters covered by
those hints. A released cluster in a v3 overlay reads as zero, so bytes
from a deleted file in a parent stay hidden. The parent is unchanged.

For an offline pass, **close the image, detach any mounts and use only a
leaf**. A leaf has no dependent images. Never reclaim or compact a
snapshot parent. Finish interrupted ext sessions with `fstool settle`
first. Keep exclusive access throughout the operation.

```sh
fstool reclaim -n work.qcow2       # preview, no changes
fstool reclaim work.qcow2          # apply to all supported volumes
fstool reclaim -n disk.qcow2:2     # preview only the second partition
fstool compact work.qcow2          # independent scan for zero clusters
```

`reclaim` reads the allocation maps of clean ext2/3/4 (including growing
ext4), FAT12/16/32, exFAT, HFS and HFS+ filesystems. It releases a cluster
only when all its visible bytes are free or zero and the cluster is
inside one mapped volume. Unsupported partitions are listed and skipped
when scanning the whole disk. At least one volume must be supported.
`--zero-free` applies only to Apple sparse images. `compact` works without
a filesystem and releases only clusters already reading entirely as zero.

```rust
use fstool::block::qcow2::{reclaim, ReclaimOpts};
use std::path::Path;

fn preview(path: &Path) -> fstool::Result<u64> {
    let mut options = ReclaimOpts::default();
    options.dry_run = true;
    let report = reclaim(path, &options)?;
    Ok(report.stats.clusters_released * report.stats.cluster_size)
}
```

Set `options.dry_run = false` to apply. `options.partition` is zero-based
in Rust. `Qcow2Backend::reclaim` accepts a caller-supplied sorted map of
free byte ranges, and `Qcow2Backend::compact` performs the zero-only pass.
Use the [integration tests](tests/qcow2_reclaim.rs) for examples.

Freed clusters are reusable within the image. With the `unix-host`
feature, fstool also asks the host to punch holes where supported.
`bytes_punched` counts successful requests. Actual disk savings vary.
The virtual size and file length stay unchanged. Reclamation skips
compressed mappings and refuses encrypted images, v2 overlays and images
with internal snapshots. Automatic discard ignores unsupported cases.
An interruption between unmapping and updating refcounts can leave
leaked clusters. Check with `qemu-img check` before continuing.
Reclamation does not securely erase data.

## ext-specific niceties

- `BuildPlan` auto-sizes a filesystem to fit a source tree exactly
  (genext2fs-style "size to fit").
- `Ext::populate_rootdevs` drops a `Minimal` or `Standard` `/dev/*` tree
  (console, null, zero, ptmx, tty, fuse, random, urandom — plus tty0..15,
  ttyS0..3, kmsg, mem, port, hda..hdd, sda..sdd + partitions for
  `Standard`), so a non-root user can build a Linux root FS without
  `CAP_MKNOD`.
- xattrs round-trip through repack: both inline (extended-inode-body) and
  external `file_acl`-block sources are read; the destination writes to an
  external block with a correctly-computed CRC32C when `metadata_csum` is on.
  `debugfs ea_get` confirms identical values after repack.

## Cross-FS repack

`fstool repack` rebuilds a host directory, filesystem or archive into a
fresh image. `--fs-type` overrides the output suffix. Recognized suffixes
include `.iso`, `.udf`, `.zip`, `.7z`, `.tar`, `.tar.gz`, `.ext4` and
`.squashfs`. Generic names such as `.img` retain the source filesystem,
with ext4 as the default for directories, tar inputs and layered builds.
For a read-only source format, select a writable destination explicitly.

`--shrink` plans a fresh layout for the content. Fixed-size destinations
normally retain at least the source filesystem's capacity. Archive inputs
have no free space to preserve. Use `--size` for a specific capacity.
Streaming tar accepts neither `--size` nor `--max-size`. A compressed or
sequential writer may only know the final length after the last file.

Destination options use the same `-O key=value` syntax as `create`.
`--password` on `repack` opens the **source**. Set output archive options
separately. For split ZIP output, choose a plain `.zip` destination.

```sh
fstool repack root.tar.gz boot.exfat --shrink -O volume_label=BOOT
fstool repack ./src data.apfs --size 128MiB -O block_size=4096,volume_label=Data
fstool repack base.img:1 patch.tar result.zip -O compression=stored,split=64MiB
fstool repack ./files disk.adf -t ofs --size 880KiB
```

The default build accepts these output types. In the TOML columns, “bare”
means a top-level `[filesystem]` and “partition” means a filesystem inside
an MBR or GPT disk. See the [format table](#filesystem-support) for individual limits.

| Output type | Repack | Create | Bare TOML | Partition TOML | In-place edits |
| --- | --- | --- | --- | --- | --- |
| `ext2`, `ext3`, `ext4`, `fat12`, `fat16`, `fat32`, `exfat` | Yes | Yes | Yes | Yes | Yes |
| `xfs`, `hfs`, `hfsplus`, `ntfs`, `littlefs`, `affs`, `ffs`, `ofs` | Yes | Yes | Yes | Yes | Yes |
| `apfs` | Yes | Yes | Yes | Yes | Limited |
| `f2fs`, `squashfs`, `cramfs` | Yes | Yes | Yes | Yes | No |
| `grf` | Yes | Yes | Yes | No | Yes |
| `iso`, `udf`, `zip`, `7z`, `cpio`, `ar` | Yes | Yes | Yes | No | No |
| `tar` and compressed tar | Yes | No | No | No | No |

By default, `repack`, TOML builds and `MemImage::convert` fail if the
source walker skips an unreadable entry or has to zero-fill a file after a
read error. For partial recovery, run `fstool repack damaged.img recovered.tar
--salvage` and check stderr for affected paths. Rust callers can use
`MemImage::convert_salvage` to receive the bytes and the list of paths.
Destination write errors still fail the operation.

Repack uses one source walker and either a streaming tar writer or a
filesystem writer. The destination determines which metadata can be kept.
For example, ext and tar can preserve hard links, while FAT stores
separate copies. For copies of earlier tar entries the source must be
reopened. A compressed tar may need to decode the prefix again for each
copy. Some writers warn and skip unsupported symlinks, devices
or attributes. Others reject them. The ar format only accepts a flat
file list. Streaming writers copy file bodies directly. Writers that
defer work until the image is complete may buffer file bodies in memory.

Every reader surfaces the metadata its format actually stores:
ext, tar, the archive formats, F2FS, XFS, SquashFS, APFS, and HFS+ carry
full POSIX mode/uid/gid + timestamps (HFS+ converts its 1904 epoch);
ISO 9660 does too when Rock Ridge is present (plain/Joliet have none);
cramfs carries mode + uid/gid (16-bit / 8-bit on disk) but no timestamps;
littlefs stores none at all — no mode, owner, timestamps, symlinks or
device nodes — so it reports synthesised modes on read and refuses
symlink / device creation on write, and its user attributes ride through
repack as `user.littlefs.<type>` xattrs;
NTFS — which has no POSIX ownership — surfaces real timestamps + a mode
synthesised from its DOS attributes, and carries its native metadata
(DOS attrs, ADS, security descriptor, reparse data, …) through repack as
`user.ntfs.*` / `system.ntfs_security` xattrs.

GRF stores directory paths in member names, so empty directories do
not survive a GRF round trip. fstool preserves zero-length regular files
with compressed bodies. Some readers, including libgrf, omit these files.

## Layered merge with whiteouts

`repack` takes one or more source positional arguments followed by the
destination. With one source it behaves as before; with two or more
it merges the sources bottom→top before writing — later layers
override files of the same path, and tombstones from the upper
layer remove paths from the lower one. Two tombstone conventions are
auto-detected:

| Convention | Marker | Effect |
|------------|--------|--------|
| tar-OCI    | `.wh.<name>` in directory D | delete `D/<name>` |
| tar-OCI    | `.wh..wh..opq` in directory D | drop all lower-layer children of D before this layer's own land |
| OverlayFS  | character device with major=0, minor=0 | delete this path |
| OverlayFS  | directory PAX or image xattr `trusted.overlay.opaque=y` or `user.overlay.opaque=y` | omit children from lower layers |

The tombstones themselves never appear in the output. Sources may be
host directories, tar archives (compressed or plain), or filesystem
images — any mix works.

```sh
# OCI-style: rebuild a stack of layers into a flat tar
fstool repack base.tar layer1.tar layer2.tar flat.tar

# Patch an ISO with a tar of replacement files
fstool repack disc.iso patch.tar updated.iso --fs-type iso

# Shell globs work — last positional is the destination
fstool repack layer*.tar merged.tar
```

Markers apply only to earlier layers, even if the archive puts the marker
after a new file. When a layer deletes or replaces one name of a hard
link, the other names keep the original bytes. Cyclic or missing hard-link
targets stop the merge.

The merge keeps a metadata index in memory. It reads the surviving tar
bodies in archive order and opens surviving host files and image entries
directly. Image layers support the same `disk.img:N` partition selection
as single-image reads. A layer
with no surviving file data needs no second pass.

## ISO 9660

ISO 9660 reads cover the bare ECMA-119 layout plus three of the four
common extensions:

- **Joliet** (Microsoft) — UCS-2 BE long names via the supplementary
  volume descriptor.
- **Rock Ridge** (IEEE P1282) — POSIX mode + uid + gid via `PX`, long
  names via `NM`, symlinks via `SL`, timestamps via `TF`. Continuation
  areas (`CE`) are followed across sector boundaries.
- **El Torito** — boot catalog: validation entry, default entry, and
  section headers (`0x90` / `0x91`); the parsed catalog is surfaced
  in `fstool info`.

The writer is repack-only — ISO is sequential and a single `flush()`
writes the whole image. It emits a PVD plus optional Joliet SVD,
both L-type and M-type path tables, dual directory record trees (one
for PVD, one for Joliet), and Rock Ridge System Use Areas (`NM` /
`PX` / `SL`) attached to the PVD records. The output round-trips
through `isoinfo -lR` and back through fstool's own reader.

```sh
# Build an ISO from a host directory
fstool repack ./rootfs disc.iso --fs-type iso

# Walk an existing ISO
fstool ls   disc.iso /
fstool cat  disc.iso /README.TXT

# Round-trip ISO → tar → ISO
fstool repack disc.iso plain.tar
fstool repack plain.tar disc2.iso --fs-type iso
```

### Hybrid images (ISO 9660 + Joliet + HFS+ + UDF)

`fstool makehybrid` (library: `fs::hybrid`, feature `hybrid`) plans one
sector space for every view and writes each file's bytes once: the
ISO 9660 / Rock Ridge and Joliet records, the HFS+ catalog and the UDF
File Entries all point at the same sectors. The layout is `hdiutil
makehybrid`'s — an Apple Partition Map in the system area, the ISO 9660
descriptors from LBA 16 followed by UDF's BEA01/NSR0x/TEA01, the
ISO 9660 metadata and UDF's volume descriptor sequences, the UDF anchor
at 256, then an `Apple_HFS` partition holding the HFS+ metadata and the
shared file data, UDF's read-only partition spanning the payloads and its
own metadata, and a last anchor in the final sector — so macOS mounts
HFS+, DVD players and Windows UDF, everything else ISO 9660. UDF
(feature `udf`, revisions 1.02 / 1.50 / 2.01 / 2.50, 1.50 by default as
with `hdiutil`) is on in the CLI unless views are named. Per-view
labels and `--hide-*` / `--only-*` globs shape each view; whatever a view
cannot represent (a symlink in Joliet, a name mapped for level 1, a
4 GiB file below level 3) is reported, not dropped silently.

```sh
fstool makehybrid ./dist -o app.iso -V "My App" --hide-hfs '*.exe' --hide-joliet '*.app'
fstool makehybrid ./dist -o app.iso --dry-run    # print the layout and the report
fstool makehybrid ./dist -o dvd.iso --iso --udf --udf-version 2.01 --hide-udf '*.txt'
```

## Archive formats

Archives are treated as filesystems through the same `Filesystem` trait as
tar and GRF, so `info` / `ls` / `cat` / `repack` work on them uniformly. They
share a common core (`src/fs/archive/`): each format supplies a *scanner* that
indexes the archive into an in-memory tree, and — where writable — a *builder*;
the core provides the generic read path and decodes each entry's byte range
through the existing compression codecs.

```sh
fstool create -t zip ./rootfs -o out.zip          # build a zip from a dir
fstool create -t zip ./rootfs -o out.zip -O compression=stored
fstool create -t zip ./rootfs -o out.zip -O compression=lzma,level=9   # or deflate64 / bzip2 / xz / zstd
fstool --password-file pw create -t zip ./rootfs -o out.zip             # AES-256; -O encryption=zipcrypto for PKWARE
fstool create -t zip ./rootfs -o out.zip -O split=100m                  # out.z01, out.z02, …, out.zip
fstool --password-file pw cat secret.zip /etc/config                    # encrypted members need the passphrase
fstool ls out.zip /                                                     # a split set is found by its .z01… siblings
fstool ls   app.zip /                             # walk any zip/cpio/ar
fstool cat  app.zip /etc/config
fstool repack app.zip out.cpio --fs-type cpio     # convert between archives
```

For a split ZIP, use a regular file ending in `.zip` (case insensitive).
The same options work with `fstool build split.toml -o out.zip`.

```toml
[filesystem]
type = "zip"
source = "./rootfs"
[filesystem.options]
compression = "stored"
split = "100MiB"
```

Replacing a split set removes obsolete parts listed in the previous ZIP.
If the new archive would overwrite an unrelated part, choose a fresh name.

| Format | Read | Write | Notes |
|--------|------|-------|-------|
| zip    | ✅    | ✅     | ZIP64, Unix mode + symlinks; reads archives from any tool; filenames decoded as UTF-8 (flagged) else auto-detected (Shift-JIS / EUC-JP / Latin-9). On write the UTF-8 flag is set only for non-ASCII names. Methods: Stored and Deflate (`gzip`) by default; `-O compression=` also picks Deflate64 (`deflate64`), bzip2 (`bzip2`), LZMA (`lzma`), XZ (`xz`) or Zstandard (`zstd`); Shrink / Reduce / Implode (`zip-legacy`) are read-only, there being no encoders. A member whose method was compiled out still lists; reading it names the feature to enable. PPMd (method 98) is refused: zip uses PPMd variant I, which `compcol` does not implement (its `ppmd` is variant H). Every member carries Info-ZIP's `UT` (mtime, atime) and `ux` (uid, gid) extras, and those plus NTFS timestamps and the Unicode-path extra are read. **Encryption:** traditional PKWARE (always) and WinZip AES-128/192/256 (`zip-aes`) members read with `--password` / `--password-file` and are written when `create` gets a passphrase (AES-256 unless `-O encryption=zipcrypto`); a wrong passphrase is refused by the scheme's own check, never decoded into garbage. **Split archives:** an Info-ZIP `.z01`…`.zip` set or a 7-Zip `.zip.001`… byte split is opened as one device when any volume is named; `-O split=SIZE` (≥ 64 KiB) writes one, with headers never straddling a volume. |
| cpio   | ✅    | ✅     | newc / newc-crc / odc read; newc write. |
| ar     | ✅    | ✅     | GNU + BSD long names on read, GNU on write. Flat — a nested source tree is rejected with a pointer to tar/zip/cpio. |

The writers are repack-only (`MutationCapability::Streaming`, like tar): an
existing archive can't be edited in place — `add` / `rm` steer you to
`repack`, which rebuilds. `cab` (Store/MSZIP/LZX/Quantum), `lzx` (Amiga
LZX), and `rar` (RAR5 Store/compressed, incl. **solid** groups) are read-only
readers via `compcol`, behind the `cab` / `amiga-lzx` / `rar` features. A
solid RAR group is decoded as one continuous stream; a sequential walk such
as `repack` decompresses it exactly once (a backward/random read of an
earlier member re-decodes from the group start, bounded memory). `lha`
(LHA/LZH, behind the `lha` feature) walks level-0/1/2 headers and reads
`-lh0-` store members; its LZSS+Huffman methods list but read as
`Unsupported` pending an `lha` codec in `compcol`. `arc` (SEA ARC, behind the
`arc` feature) walks the flat header chain and reads stored members; its
compressed methods list but read as `Unsupported` pending ARC codecs in
`compcol`. `sit` (StuffIt, behind the `sit` feature) parses the classic
`SIT!` container and reads stored members; its compressed methods and the
whole StuffIt 5 format list/detect but read as `Unsupported` pending StuffIt
codecs in `compcol`. `7z` (behind the `sevenz` feature) parses the full
container (packed headers, solid folders sliced per substream) and decodes
each folder's coder graph as a stream: LZMA2 (the default), LZMA, PPMd, BZip2,
Deflate and Copy, behind any chain of the x86 / PPC / IA64 / ARM / ARMT /
SPARC / ARM64 / RISC-V branch filters, Delta, or the 4-stream BCJ2. PPMd
folders whose model is not a whole number of MiB (7-Zip shrinks the model for
small inputs) or which exceed 64 MiB read as `Unsupported` (`compcol`
limits). Encrypted (7zAES) folders and headers decrypt with `--password` /
`--password-file` (the `sevenz-aes` feature); without the password,
encrypted files list but don't read and encrypted headers don't open, and a
wrong password is caught by the CRC or decoder after decryption. Header and
per-file CRCs are verified as members stream. The first file in a solid
folder streams on demand. For repeated reads in the same unencrypted
folder, fstool caches up to 16 MiB of decoded data per open archive.
Larger members still stream. Every archive format now has a reader — there are no detection-only scaffolds left.
(`rar` and `sit` are read-only-at-best — their creation is proprietary; RAR4,
encrypted, stored-in-solid, and filtered-but-unsupported RAR5 streams stay
`Unsupported`.)

zip's Deflate support rides the existing `gzip` Cargo feature (raw DEFLATE via
`compcol`); a build without it falls back to Stored. `cpio` and `ar` need no
codec. Archive sources use the same repack path as other inputs, so
`fstool repack app.zip root.ext4 --shrink` and `fstool repack app.zip files.tar`
both work for decodable members.

## Using fstool as a library

See [qcow2 snapshots with growing ext4](#qcow2-snapshots-with-growing-ext4)
for a library-only example of creating, branching and flattening images.

The crate is a library first and a command second. The binary's
dependencies — `clap`, and `rustyline` for the shell's line editing — sit
behind the `cli` and `readline` features, and `[[bin]] required-features`
keeps the binary itself out of a library build. Depend on it like this:

```toml
[dependencies]
fstool = { version = "0.6", default-features = false,
           features = ["filesystems", "containers", "codecs"] }
```

`filesystems` is every filesystem backend, `containers` every disk-image
container (qcow2, DMG, DiskCopy, LUKS and the encrypted variants), and
`codecs` every compression codec — so that line keeps each supported
format while dropping the CLI and its ~26 transitive crates. Take fewer,
or hand-pick individual features from the tables below, to trim further.

### One feature per format

Every filesystem and container has its own feature, and each one pulls
exactly what it needs. The default build turns them all on; a consumer
that only ever mounts SD cards asks for `fat` and `exfat` and compiles
none of the other 130 000 lines.

| Feature | Backend | Notes |
|---------|---------|-------|
| `fat` | FAT12 / FAT16 / FAT32 | needs neither `std` nor `alloc`: on its own it is the heapless driver ([below](#no-allocator-at-all)), and `alloc` adds the hosted one beside it |
| `exfat` | exFAT | needs neither `std` nor `alloc`: on its own it is the heapless driver ([below](#no-allocator-at-all)), and `alloc` adds the hosted one beside it. Implies `fat`, whose `SectorDriver` it shares |
| `littlefs` | littlefs 2.0 / 2.1 | needs neither `std` nor `alloc`: on its own it is the heapless flash driver ([below](#no-allocator-at-all)), and `alloc` adds the hosted one beside it |
| `ext` | ext2 / ext3 / ext4 | |
| `erofs`, `btrfs` | EROFS, Btrfs | Read-only, included in `filesystems` |
| `xfs`, `ntfs`, `f2fs`, `affs`, `iso9660`, `udf`, `squashfs` | as named | |
| `cramfs` | cramfs | implies `gzip` (every block is zlib-compressed) |
| `hfs` | classic HFS | |
| `hfs-plus` | HFS+ / HFSX | pulls `intl` for HFS+ name normalisation (decomposition) |
| `hybrid` | ISO 9660 / Joliet / HFS+ hybrid images | implies `iso9660` and `hfs-plus` |
| `apfs` | APFS | pulls `intl` for the directory-record hash |
| `grf` | GRF | pulls `charcode` for CP949 names; implies `gzip` (every member is zlib-compressed) |
| `tar` | tar (streaming reader / writer, tar-as-filesystem) | |
| `archive` | zip / cpio / ar, plus the per-format readers | pulls `charcode`; `cab`, `lha`, `arc`, `sit`, `sevenz`, `rar`, `amiga-lzx` each imply it. On its own zip handles Stored members (and PKWARE-encrypted ones, and split sets); each compression method is a codec feature (`gzip` for Deflate, then `deflate64`, `bzip2`, `lzma`, `xz`, `zstd`, `zip-legacy`) and WinZip AES is `zip-aes` (pulls `purecrypto`), so `--features archive,gzip` is the slim everyday zip build |
| `ramfs` | the in-memory scratch filesystem `repack` / `merge` / FUSE build on | |
| `vmdk`, `vhdx` | Standalone virtual disks | Read and convert, included in `containers` |
| `std` | Android sparse | Includes the v1 reader, encoder and pack/unpack operations |
| `qcow2`, `dmg`, `diskcopy` | disk-image containers | `qcow2-crypto` implies `qcow2`; `dmg-encrypted` / `dmg-bzip2` / `dmg-lzfse` / `dmg-write` imply `dmg`; `dmg-write-zlib` / `-bzip2` / `-lzma` / `-lzfse` add one write codec each to `dmg-write`; `dmg-encrypted-write` and `dmg-encrypted-recovery` imply `dmg-encrypted` |
| `sparse-image` | Apple `.sparseimage` / `.sparsebundle` | |
| `luks` | LUKS1 / LUKS2 | pulls `purecrypto`; implies `json` (LUKS2 metadata is JSON) |

Every feature in the table except the three `no_std` ones implies
`std`, and every one except `fat`, `exfat` and `littlefs` implies `alloc`. The dispatch layers (`inspect`, `repack`, the TOML spec,
`memconv`, the CLI) are gated per backend as well: a format that was
compiled out is still *recognised* by its magic and refused with an error
naming the feature to enable, never mistaken for an unknown image. The
`cli` feature implies no filesystem, so a slim `fstool` that handles
exactly the formats you need is `--no-default-features --features
cli,readline,fat,exfat`.

Four more features carve up what is left, all on by default:

| Feature | Enables | Pulls |
|---------|---------|-------|
| `spec` | the TOML spec engine — `spec::Spec`, `spec::build`, `-O` from a file | `tomlproc`, `serde` |
| `json` | `Serialize` on the report types, `--json` output, the wasm bridge, and LUKS2 (whose metadata *is* JSON) | `serde`, `serde_json` |
| `log` | the `log` facade — four call sites, all reporting something recovered from | `log` |
| `unix-host` | block-device capacity ioctls, `O_EXCL` on a mounted disk, terminal width, the CLI's Ctrl-C | `oscall` |

Dropping one costs only what it names: without `spec` the library is
driven through its Rust API (`spec::parse_size` and the other pure
helpers stay), without `json` there is no `--json` and no LUKS2, without
`log` those four sites compile to nothing, and without `unix-host` a
block device is refused the same way it already is on Windows. Image
*files* work in every configuration.

That makes the hosted floor `--features std,filesystems` — the crate,
`uuid`, and the three of ours a backend asks for:
[`charcode`](https://github.com/KarpelesLab/charcode) for legacy
character encodings (`archive`, `grf`), and
[`intl`](https://github.com/KarpelesLab/intlrs) for the Unicode
normalization and case folding the APFS directory-record hash needs
(`apfs`). Add `codecs` and
[`compcol`](https://github.com/KarpelesLab/compcol) serves every codec;
add `spec` and [`tomlproc`](https://github.com/KarpelesLab/tomlproc)
parses the TOML; add `containers` and
[`purecrypto`](https://github.com/KarpelesLab/purecrypto) joins them for
every cipher, hash and KDF. All of them are pure Rust with no foreign
code. CI asserts the floor stays there, builds each filesystem on its
own, and builds the `no_std` core for a Cortex-M target.

The default feature set adds `cli` + `readline` on top, so `cargo install
fstool` and `cargo build` still produce a working command with no extra
flags. CI asserts the library-only resolve contains neither `clap` nor
`rustyline`.

## File placement and capacity

Use `create_contiguous` for a new file that needs one run of clusters,
or `straighten` for an existing file. The `_in` variants accept limits in
**bytes from the start of the logical volume**. Alignment must be a power
of two. The entire allocation including cluster padding must fit between
`min_offset` and the exclusive `end`. Even an already contiguous file
can move if its current location fails those constraints.

```rust
use fstool::{Image, Result, fs::Placement};

fn reserve() -> Result<()> {
    let mut card = Image::builder().fat32().max_size(64 << 20).create("card.img")?;
    let limits = Placement {
        alignment: 1 << 20,
        min_offset: 8 << 20,
        end: Some(16 << 20),
    };
    card.create_contiguous_in("/boot.bin", 2 << 20, limits)?;
    card.flush()?;
    let layout = card.file_layout("/boot.bin")?;
    assert_eq!(layout.summary.fragments, 1);
    println!("boot starts at byte {}", layout.extents[0].offset);
    let space = card.free_space_stats()?;
    println!("largest free run has {} bytes", space.largest_bytes);
    card.close()
}
```

```sh
fstool free-space card.img --json
fstool create-contiguous card.img /second.bin 2MiB --align 1MiB --min-offset 8MiB --end 16MiB
fstool layout card.img /second.bin --json
fstool straighten card.img /second.bin --align 1MiB --dry-run
fstool preallocate card.img /second.bin 4MiB
```

Creation requires an unused name and zeroes the allocation. Write through
`open_file_rw` without truncating to keep the reservation. `preallocate`
extends an existing file with zeros and can add fragments. It never
shortens a file. Close file handles before changing placement, then flush
edits before querying the layout. Check again after any extension.
Insufficient space for a new allocation gives `Error::NoSpace`. An
unsatisfied move returns `StraightenStatus::NoSpace`.

`file_layout` returns runs in file order. Each `FileExtent` gives
`file_offset`, volume `offset`, `length` and `valid_bytes`. For exFAT,
read only the first `valid_bytes` from the device and supply zeros for
the rest of the run. For raw partitions add the partition start to the
volume offset. Never treat these offsets as host positions in qcow2 or
encrypted files.

On embedded FAT and exFAT volumes use `fs::volume::FilePlacement`.
`visit_extents(path, &mut |run| { /* use run */ })` streams runs without
allocating and returns a `LayoutSummary`. Discard partial results on
error. `free_space_stats` reports total and largest free ranges.
`fragmentation_percent()` measures the share of free bytes outside the
largest run. The six histogram buckets count runs starting at 0, 4 KiB,
64 KiB, 1 MiB, 16 MiB and 256 MiB. These measurements do not reserve space.

See the [placement example](examples/placement.rs) and
[FAT and exFAT image guide](docs/image-fat.md). Run `fstool check card.img`
after an interrupted write. The native exFAT checker tests checksums,
directory entries, chains, allocation bitmap consistency, lost allocations
and cross-links. It diagnoses problems without repairing them.

## Straightening a file on FAT or exFAT

Some embedded readers load a file by its starting sector and length.
`straighten` makes **one regular file** occupy consecutive clusters on
FAT12, FAT16, FAT32 or exFAT. It can also check the existing layout without
writing. The drivers work without an allocator and use one additional
sector of scratch space for the move.

### Embedded driver API

With `default-features = false`, enable `fat` for FAT or `exfat` for both
drivers. Use `vol.straighten("/boot.bin")` directly on a FAT or exFAT
`Volume`, or on the `AnyVolume` returned by `fs::mount`. Generic code can
use the `fs::volume::Straighten` trait.

```rust
use fstool::fs::{StraightenOpts, StraightenReport, StraightenStatus};
use fstool::fs::volume::Straighten;

fn prepare<V: Straighten>(vol: &mut V) -> Result<StraightenReport, V::Error> {
    let path = "/boot.bin";
    let plan = vol.straighten_with(path, &StraightenOpts { dry_run: true })?;
    if plan.status == StraightenStatus::WouldMove {
        vol.straighten(path)
    } else {
        Ok(plan)
    }
}
```

The [runnable example](examples/straighten.rs) fragments a file on two
simulated memory cards, straightens it, unmounts the volume and verifies
the bytes with one direct read. Run it with
`cargo run --example straighten --no-default-features --features exfat`.

### Hosted API and CLI

For a disk image or card, `inspect::Target` opens the selected volume
and holds the device for the operation. A preview opens it read-only.

```rust
use fstool::fs::{StraightenOpts, StraightenStatus};
use fstool::inspect::Target;

fn prepare_card() -> fstool::Result<()> {
    let card = Target::parse("card.img:1");
    let plan = card.straighten_with("/boot.bin", &StraightenOpts { dry_run: true })?;
    println!("{} fragments, proposed offset {:?}", plan.fragments, plan.offset);
    let result = card.straighten("/boot.bin")?;
    if result.status == StraightenStatus::NoSpace {
        println!("Need a run of {} free clusters", result.clusters);
    } else if let Some(bytes) = result.contiguous_range() {
        println!("Read {} bytes at offset {}", result.file_size, bytes.start);
    }
    Ok(())
}
```

On an already-open `Fat32`, `Exfat`, or `dyn Filesystem`, import
`fstool::fs::Filesystem` and call `fs.straighten(&mut dev, path)` or
`fs.straighten_with(&mut dev, path, &opts)` with a `&Path`. `AnyFs` has
the same methods. Flush pending edits before a preview.

```sh
fstool straighten card.img:1 /boot.bin --dry-run --json
fstool straighten card.img:1 /boot.bin --json
fstool straighten card.img:1 /boot.bin --dry-run
```

The last command should report one fragment. Omit `:1` for a bare
filesystem. A dry run reserves nothing, so use the **final** report to
configure the reader. The API returns `Err` for an invalid file, unsupported
filesystem, corrupt chain or I/O failure. Inspect `StraightenReport.status`
even on `Ok`.

| Rust status | JSON status | Meaning |
|---|---|---|
| `Empty` | `empty` | No clusters or start offset |
| `AlreadyContiguous` | `already_contiguous` | The existing run was left alone |
| `WouldMove` | `would_move` | Preview only, `offset` is a candidate |
| `Moved` | `moved` | The new run is in use and the original clusters were released |
| `NoSpace` | `no_space` | No separate free run fits. Nothing moved and the CLI exits nonzero |

`fragments` counts the **original** runs. `clusters` and `cluster_size`
describe the allocation and `file_size` excludes tail padding.
`original_offset` and `offset` are **byte offsets from the start of the
volume**. To locate a file on a partitioned card, add the partition start
LBA times the sector size. For a sector address divide that sum by the
sector size. A file inside qcow2 is contiguous in the guest filesystem.
The report cannot locate its bytes in the host container or guarantee
physical flash placement.

Use `contiguous_range()` for a directly readable half-open byte range.
On exFAT the initialized prefix (`valid_data_length`) can be shorter than
the file. An existing contiguous file can still contain stale bytes in
the uninitialized tail. In that case `contiguous_range()` returns `None`.
Read only `valid_data_range()` and supply zeros for the remaining bytes.
A move explicitly zeroes the tail while preserving the valid data length.

**Use exclusive access on a clean volume.** Unmount it from other systems,
flush and retire all file handles, then reopen handles after the move.
The search needs enough consecutive free clusters for the entire file.
The driver copies the data and flushes the new allocation before switching
the directory entry, then releases the old chain. Other files stay in
place. Neither filesystem journals these changes. Keep a backup and run
`fsck.fat` or `fsck.exfat` after an interrupted write. The operation assumes
files do not share clusters and does not support two-table TexFAT volumes.
Recheck the range after modifying or replacing the file.

## Embedded targets (`no_std`)

Turn the `std` feature off and fstool is `#![no_std]` (with `alloc`).
What remains is the core an SD-card or flash reader needs:

- [`device`](src/device/mod.rs) — `SectorDriver` for cards and `FlashDriver`
  for raw flash: the two traits a driver implements, and the whole contract
  between your hardware and the filesystems. Beside them,
  [`device::mbr`](src/device/mbr.rs) and [`device::gpt`](src/device/gpt.rs)
  read and write the partition tables that say where on a card a volume
  starts, and
  [`device::SectorFlash`](src/device/sector_flash.rs) puts flash on a card. The layer allocates nothing and is
  compiled in every configuration, which is why the allocator-free
  filesystems are written against it;
- the [`BlockDevice`](src/block/mod.rs) trait, with the in-memory
  [`MemoryBackend`](src/block/memory.rs), the partition view
  [`SlicedBackend`](src/block/sliced.rs), and
  [`SectorDevice`](src/block/sector.rs) — an adapter that turns any
  sector-addressed driver (implement the four-method `SectorIo` trait
  over your SD/SDIO/eMMC driver) into a full byte-addressed device;
- MBR, GPT and APM partition tables ([`part`](src/part/mod.rs));
- the [`Filesystem`](src/fs/mod.rs) trait and the three formats that
  carry no host dependency: **FAT12/16/32**, **exFAT** and **littlefs**,
  each with format, create, list, read, in-place edit and remove — and for
  each of them, a second driver that needs no heap at all
  ([below](#no-allocator-at-all)), behind one interface and one `fs::mount`
  ([below](#one-interface-over-all-of-them-and-a-mount-that-finds-the-volume));
- `fstool::io` and `fstool::path`, which are `std::io` / `std::path` on a
  hosted build and small equivalents (same names, same semantics) without
  one, so a driver implements the `Read` / `Write` / `Seek` it already
  knows.

```toml
[dependencies]
fstool = { version = "0.6", default-features = false,
           features = ["fat", "exfat"] }
```

```rust
use fstool::block::{BlockDevice, SectorDevice, SectorIo};
use fstool::fs::fat::Fat32;
use fstool::fs::Filesystem;
use fstool::io::Read;
use fstool::part::{Mbr, slice_partition};
use fstool::path::Path;

struct SdCard { /* your driver */ }

impl SectorIo for SdCard {
    fn sector_size(&self) -> u32 { 512 }
    fn sector_count(&self) -> u64 { /* CSD capacity */ 0 }
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> fstool::Result<()> { todo!() }
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> fstool::Result<()> { todo!() }
}

fn read_config(card: SdCard) -> fstool::Result<alloc::vec::Vec<u8>> {
    let mut disk = SectorDevice::new(card);
    let table = Mbr::read(&mut disk)?;                  // or Gpt::read
    let mut part = slice_partition(&table, &mut disk, 0)?;
    let mut fs = Fat32::open(&mut part)?;
    let mut out = alloc::vec::Vec::new();
    fs.read_file(&mut part, Path::new("/config.txt"))?
        .read_to_end(&mut out)?;
    Ok(out)
}
```

What it costs: a `#![no_std] #![no_main]` program for a Cortex-M4F
(`thumbv7em-none-eabihf`) that formats a FAT volume, creates a file,
lists the root and reads the file back links to **~50 KB of flash**
(`opt-level = "z"`, fat LTO, `panic = "abort"`; ~54 KB at `"s"`, ~65 KB
at `3`), bump allocator included. RAM is whatever your allocator hands
out: the FAT driver keeps the allocation table resident, so budget
roughly the FAT's size plus a cluster for a mounted volume. The only
dependency in this configuration is `uuid` (no `getrandom`, no OS): GPT
*reading* needs nothing more, and GPT *formatting* takes its GUIDs from
you through `Gpt::build_with_guids` instead of a random source.

The rest of the crate — every other filesystem, the containers, `inspect`
/ `repack` / the spec engine, host paths — needs `std` and is gated on
it; enabling any of those features turns `std` back on. The unit tests
of the core run in the `no_std` configuration too
(`cargo test --lib --no-default-features --features fat,exfat,littlefs`).

### No allocator at all

The core above still wants a heap, because the hosted `Filesystem` API
hands back `Vec`s and `String`s. Underneath it is a floor with no heap at
all: `alloc` is itself a (default) feature, and turning it off removes the
layers that need one. What is left is the three drivers a device with
storage actually needs — **FAT** and **exFAT** for memory cards, and
**littlefs** for raw flash — each at the same path it always had:

```toml
[dependencies]
fstool = { version = "0.6", default-features = false,
           features = ["fat", "exfat", "littlefs"] }
```

Those are the *same* features a hosted build uses, and `fstool::fs::fat` /
`fstool::fs::exfat` / `fstool::fs::littlefs` are the same modules — none of
the three formats needs an allocator, so none of them asks for one. `alloc`
is purely additive here: it brings the hosted [`Fat32`], [`Exfat`] and
[`LittleFs`] (the `Filesystem` implementations that `inspect`, `repack`,
the spec engine and the CLI dispatch through) and it makes the drivers
below *faster* — FAT keeps the allocation table in memory instead of
reading a sector per lookup, exFAT keeps the up-case table decoded instead
of walking it on the card, littlefs keeps an exact in-use bitmap of the
volume instead of re-traversing the filesystem when its lookahead window
runs dry. Not one call or type changes shape. (Every other backend still
requires `alloc` today and says so in its feature.) With `alloc` off
nothing that can allocate is compiled, so the crate links on a target with
no `#[global_allocator]` — a guarantee CI checks by linking exactly such
binaries on every push. Every buffer is a fixed array or comes from the
caller: the FAT and the allocation bitmap are read a sector at a time from
the card, so mounting a 256 GB exFAT card costs one sector of RAM rather
than the megabytes its tables occupy, and littlefs works out of one block
of scratch plus a staging buffer the size of a program page. All three read
*and write*: create, remove, append, extend, truncate and subdirectories,
plus long names and MBR partitions on FAT and exFAT, UTF-16 names compared
through the volume's own up-case table on exFAT, and format, user
attributes and inline small files on littlefs.

The driver is written against [`device::SectorDriver`](src/device/mod.rs) — the
storage layer below the filesystems, shared with the exFAT driver, so one
implementation over your card serves both. (The hosted `SectorIo` returns a
`crate::Error`, which owns a `String`; this one carries your driver's error
type.) Its own error type is generic over that:

```rust
use fstool::device::SectorDriver;
use fstool::fs::fat::Volume;

struct SdCard { /* your driver */ }

impl SectorDriver for SdCard {
    type Error = MyDriverError;
    fn sector_size(&self) -> u32 { 512 }
    fn sector_count(&self) -> u64 { /* CSD capacity */ 0 }
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), MyDriverError> { todo!() }
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), MyDriverError> { todo!() }
}

fn log_boot(card: SdCard) -> Result<(), fstool::fs::fat::Error<MyDriverError>> {
    // Mounts the whole card, or its first FAT partition if it has an MBR.
    let mut vol = Volume::<_, 512>::mount_auto(card)?;

    let mut cfg = vol.open_file("/config/wifi.txt")?;
    let mut buf = [0u8; 256];
    let n = cfg.read(&mut vol, &mut buf)?;
    let _ = &buf[..n];

    let mut log = vol.open_or_create_file("/boot.log")?;
    log.seek_to_end(&mut vol)?;
    log.write_all(&mut vol, b"booted\n")?;
    log.flush(&mut vol)
}
```

The same program on a Cortex-M4F links to **~19 KB of flash** and needs
well under 1 KiB of RAM for the volume, whatever the size of the card —
one sector of scratch, plus the handles you hold. Give it `alloc` and the
identical program keeps the allocation table resident instead
(`Volume::fat_cache_bytes` reports how much), trading RAM for transfers
without a line of it changing. `examples/embedded-cortex-m` builds the
same demo against each half.

exFAT is the same driver shape over the same
[`device::SectorDriver`](src/device/mod.rs) — which is the point, because a card
reader does not know in advance which of the two it has been handed:

```rust
use fstool::fs::exfat::{Error, Volume as Exfat};
use fstool::fs::fat::Volume as Fat;

fn open_a_card(mut card: SdCard) -> Result<(), Error<MyDriverError>> {
    // SDXC cards arrive formatted exFAT, SDHC ones FAT32. `probe` answers
    // which — by reading the boot sector, not by trusting a partition type
    // byte — and hands the card back either way.
    if let Some(lba) = Exfat::<_, 512>::probe(&mut card)? {
        let mut vol = Exfat::<_, 512>::mount_at(card, lba)?;
        let mut photo = vol.open_file("/DCIM/100MSDCF/DSC00001.JPG")?;
        let mut buf = [0u8; 512];
        let _ = photo.read(&mut vol, &mut buf)?;
    } else if let Ok(mut vol) = Fat::<_, 512>::mount_auto(card) {
        let _ = vol.free_clusters();
    }
    Ok(())
}
```

`mount_auto` finds the volume wherever it is: the whole card if sector 0 is a
boot sector, otherwise the first partition that mounts — read out of a GPT if
the card carries one (the header's CRC checked, the backup at the end used if
the primary fails it), or out of the MBR if not. Its footprint is the same one
sector of scratch, whatever the size of the card: the FAT, the allocation bitmap and the up-case table are all read
from the card as they are needed. A directory lookup compares UTF-16 names
through the volume's *own* up-case table, so a card formatted by a camera
behaves the way that camera expects; the ASCII range of that table is read
once at mount, which covers almost every name, and `alloc` decodes the rest
into memory when it is there (`Volume::upcase_cache_bytes` reports how
much). What the driver writes is checked by `fsck.exfat` from exfatprogs in
CI, in both directions: volumes `mkfs.exfat` created that the driver then
extends, and volumes the driver populated from scratch.

littlefs has the same shape one layer down, over `device::FlashDriver` — the
erase/program/read triple raw flash actually offers, rather than a sector
device:

```rust
use fstool::device::FlashDriver;
use fstool::fs::littlefs::Volume;

struct Nor { /* your QSPI driver */ }

impl FlashDriver for Nor {
    type Error = MyDriverError;
    fn block_size(&self) -> u32 { 4096 }      // the erase block
    fn block_count(&self) -> u32 { 512 }      // 2 MiB of flash
    fn prog_size(&self) -> u32 { 256 }        // the page
    fn read(&mut self, block: u32, off: u32, buf: &mut [u8]) -> Result<(), MyDriverError> { todo!() }
    fn prog(&mut self, block: u32, off: u32, data: &[u8]) -> Result<(), MyDriverError> { todo!() }
    fn erase(&mut self, block: u32) -> Result<(), MyDriverError> { todo!() }
}

fn log_boot(flash: Nor) -> Result<(), fstool::fs::littlefs::Error<MyDriverError>> {
    // `format` lays a fresh volume down; `mount` takes an existing one.
    let mut vol = Volume::<_, 4096, 256>::mount(flash)?;

    let mut log = vol.open_or_create_file("/boot.log")?;
    log.seek_to_end(&mut vol);
    log.write_all(&mut vol, b"booted\n")?;

    // littlefs keeps no timestamps, so a program that wants one puts it in
    // a user attribute — the same ones the hosted half surfaces as
    // `user.littlefs.<type>` xattrs.
    vol.set_attr("/boot.log", 1, &0u32.to_le_bytes())
}
```

That program links to **~28 KB of flash** and holds one block of scratch
(4 KiB here) plus a 256-byte staging buffer and a 32-byte allocation
window — the driver's entire footprint, whatever the size of the flash.
The const parameters are those two buffers: `Volume::<_, 4096, 256>` is a
4 KiB erase block with 256-byte pages. Every metadata change is a real
littlefs commit, and both directions of the round trip are validated
against the reference C implementation through `littlefs-python` — images
the driver writes mount there, images it writes read back identically, and
the two agree block for block on which blocks are live.

### One interface over all of them, and a mount that finds the volume

The three drivers are shaped alike but typed apart — sizes are `u32` on FAT
and littlefs and `u64` on exFAT, names are `&str` on the FAT family and bytes
on littlefs, each has its own error. [`fs::volume`](src/fs/volume/mod.rs) is
the common ground, and it needs no allocator either: every driver implements
its `Volume`, `VolumeFile` and `VolumeDirIter` traits, so code written once
runs on any of them. The traits are generic, not `dyn`, so a call through them
is the driver's own method.

`fs::mount` is the card reader's half. It probes a `SectorDriver` — the whole
card first, then every GPT or MBR partition in order — recognises what is
there by its own signature (the exFAT boot sector, a FAT BPB that validates,
a littlefs superblock), and hands back an `AnyVolume`, which implements the
same traits:

```rust
use fstool::fs::volume::{Volume, VolumeDirIter, VolumeFile};

/// On whatever filesystem the card holds.
fn log_boot<V: Volume>(vol: &mut V) -> Result<(), V::Error> {
    let mut log = vol.open_or_create_file("/boot.log")?;
    log.seek_to_end(vol)?;
    log.write_all(vol, b"booted\n")?;
    log.flush(vol)?;

    let root = vol.root();
    let mut it = vol.iter_dir(root);
    while let Some(entry) = it.next()? {
        let _ = (entry.name_str(), entry.len(), entry.is_dir());
    }
    Ok(())
}

fn on_insert(card: SdCard) -> Result<SdCard, fstool::fs::volume::AnyError<MyDriverError>> {
    // `SECTOR` scratch for the card drivers; `BLOCK` bounds a littlefs block.
    let mut vol = fstool::fs::mount::<_, 512, 4096>(card)?;
    log_boot(&mut vol)?;
    vol.unmount()
}
```

`statfs()` answers capacity the same way on every one of them — the
`fs::StatFs` struct the hosted `Filesystem::statfs` returns, compiled without
a heap: allocation unit, units in all and free, longest name, plus
`total_bytes()` / `free_bytes()` helpers.

Errors keep their driver's detail — `AnyError::Fat(fat::Error::NoSpace)` —
and every one of them also answers `kind()` with a shared `ErrorKind`, so
generic code can tell `NotFound` from `Io` without knowing whose error it
holds. `fs::volume::probe` answers the same question without taking the card,
for a program that wants to format it when nothing is found.

littlefs is on that list because it is a sound choice on a card, too: it
never overwrites live metadata, which is what a card pulled mid-write needs.
[`device::SectorFlash`](src/device/sector_flash.rs) presents sectors as erase
blocks, and is how `mount` puts littlefs on a card — or how you format one
there yourself. On raw flash there is nothing to probe: `littlefs::Volume`
implements `Volume` directly.

### Partitioning and formatting a blank card

A device that is handed a blank card — or asked to wipe one — needs no heap
for that either. [`device::mbr`](src/device/mbr.rs) and
[`device::gpt`](src/device/gpt.rs) write tables as well as read them: `write`
lays a whole table down, `set_entry` adds, resizes or removes one partition of
the table already there (a GPT's two copies both rewritten, which repairs one
that was damaged), and `gpt::erase` clears a GPT before the card takes an MBR.
Every layout is checked — inside the medium, no overlaps, within the format's
limits — before a byte is written, and a GPT's GUIDs come from the caller
(`Guid::random_v4` over sixteen bytes of whatever entropy the board has), since
a random source is the one thing a driver cannot assume.

Each driver formats: `fat::Volume::format_at(card, start, sectors, &opts)`
picks FAT12, FAT16 or FAT32 and a cluster size from the volume's size the way
`mkfs.fat` and Windows do; `exfat::Volume::format_at` takes Microsoft's
cluster-size defaults and writes the specification's full up-case table, so
non-ASCII names fold exactly as on a card formatted anywhere else; littlefs
formatted already. `fs::volume::format` does any of them by name, and
`FormatAs::sd_card` picks what the SD specification requires — FAT up to
32 GiB, exFAT above:

```rust
use fstool::device::mbr;
use fstool::fs::volume::{self, FormatAs};

fn prepare(mut card: SdCard) -> Result<(), fstool::fs::volume::AnyError<MyDriverError>> {
    let sectors = card.sector_count() - mbr::FIRST_LBA as u64;
    let how = FormatAs::sd_card(sectors, card.sector_size());
    let kind = if matches!(how, FormatAs::Exfat(_)) { mbr::EXFAT } else { mbr::FAT32_LBA };
    let mut scratch = [0u8; 512];
    mbr::write(&mut card, &mut scratch,
               &[Some(mbr::Entry::new(kind, mbr::FIRST_LBA, sectors as u32)), None, None, None],
               0x5DCA_4D00)
        .map_err(|_| volume::AnyError::NotRecognised)?;
    let mut vol = volume::format::<_, 512, 4096>(card, mbr::FIRST_LBA as u64, sectors, how)?;
    // …and it is mounted, ready for files.
    let _ = &mut vol;
    Ok(())
}
```

A format writes only metadata — the boot region, the FATs or the FAT and
bitmap, the root directory — a sector at a time through one sector of stack,
and puts the boot sector down last, so a format cut short does not leave a
boot sector describing structures that were never written. It is checked by
the tools that own each format: `fsck.vfat` passes FAT12, FAT16 and FAT32
volumes the driver formatted at 512- and 4096-byte sectors, fresh and after
being filled; `fsck.exfat` — which verifies the boot checksum and the up-case
table's — passes exFAT volumes from 8 MiB to 4 GiB at both sector sizes and a
1 MiB cluster size; both pass volumes formatted inside a partition the writers
laid down, and the crate's hosted implementations read every one. `sgdisk -v`
passes the GPTs, `sgdisk -i` reads back every field, `sfdisk` reads back the
MBRs, and changes are made to tables those tools wrote. The partition-table
fuzz target runs `set_entry` over arbitrary media too.

`fs::mount` is checked against the tools that made the volumes: a FAT32
volume `mkfs.fat` wrote inside an `sgdisk` GPT partition and an exFAT volume
`mkfs.exfat` wrote, on a whole card and in an MBR slot, are each found,
edited through the traits and passed by `fsck.vfat` / `fsck.exfat`; littlefs
images the C implementation wrote and churned are found at 512-, 1024- and
4096-byte blocks, read identically, and read back identically by it after the
edit. A fuzz target feeds `probe` and `mount_found` arbitrary media.

## Compression

`fstool` ships with every compression codec enabled by default. Each has
its own Cargo feature flag so you can trim the binary down; all of them
are served by the pure-Rust `compcol` crate:

| Codec | Feature | Used for |
|-------|---------|----------|
| gzip  | `gzip`  | SquashFS, cramfs, `.tar.gz` / `.tgz`, zip Deflate (method 8), DMG zlib, HFS+ decmpfs |
| xz    | `xz`    | SquashFS, `.tar.xz` / `.txz`, zip method 95 |
| lzma  | `lzma`  | SquashFS, `.tar.lzma`, zip method 14 |
| lz4   | `lz4`   | SquashFS, `.tar.lz4` |
| zstd  | `zstd`  | SquashFS, `.tar.zst`, zip method 93 |
| lzo   | `lzo`   | SquashFS, `.tar.lzo` |
| bzip2 | `bzip2` | `.tar.bz2` / `.tbz2`, zip method 12 |
| Deflate64 | `deflate64` | zip method 9 |
| Shrink / Reduce / Implode | `zip-legacy` | zip methods 1–6, the PKZIP 1.x formats (read-only) |

Not a codec but gated the same way: `zip-aes` adds WinZip AES-encrypted
zip members (read and write) on top of the always-available traditional
PKWARE scheme; it pulls `purecrypto` for AES-CTR, HMAC-SHA1 and PBKDF2.

Crypto is feature-gated the same way, all served by `purecrypto`:

| Feature | What it enables |
|---------|-----------------|
| `luks` | LUKS1 / LUKS2 volumes: unlock, read/write, format |
| `qcow2-crypto` | qcow2 encryption, both `crypt_method` values (implies `luks`) |
| `dmg-encrypted` | Password-protected DMG (`encrcdsa` v2), read-only |
| `dmg-encrypted-write` | Create `encrcdsa` v2 images, inspect key records, change / remove passphrases (library API; implies `dmg-encrypted`) |
| `dmg-encrypted-recovery` | Certificate / public-key recovery records for `encrcdsa` images: open with an RSA private key, add recipient certificates (library API; implies `dmg-encrypted`) |

A build without them refuses encrypted containers rather than silently
handing back ciphertext.

Compressed tar input / output is detected by filename extension (or by
magic for inputs without a recognisable extension): `fstool ls
disk.tar.zst /` and `fstool repack ext.img out.tar.gz` Just Work.
Internally the codec is streamed through a temp file so the whole
archive is never resident in RAM.

To disable a codec at build time, e.g. to avoid the bundled C `zstd`
build on a constrained system:

```sh
cargo install fstool --no-default-features --features gzip,lz4,xz,lzma
```

## Limitations

Things explicitly out of scope today, in rough order of likely-to-change:

- **ext4 growth** requires a layout without `flex_bg`. Fixed-size ext4 supports `flex_bg`.
- **littlefs metadata**: the format stores no modes, owners, timestamps,
  symlinks or device nodes, so `create_symlink` / `create_device` return
  `Unsupported` (a repack sink skips those entries) and modes are
  synthesised on read. A metadata pair that empties out mid-chain is left
  in place rather than merged back into its predecessor — it costs one
  spare pair until the directory is removed. Wear-levelling relocation
  (`block_cycles`) is not modelled: an image tool rewrites a pair in
  place, which is a decision for the device that mounts it.
- **APFS in-place edits**: `open_file_rw` rebuilds a fresh COW
  checkpoint over the entire file content, so it's whole-file
  granularity — partial-extent COW is not yet implemented, and
  `create_file` / `remove` over the rw path piggyback on the same
  checkpoint. The writer rotates checkpoint slots, but appends new
  data and metadata without reclaiming blocks from previous checkpoints.
  It requires a single volume with the layout produced by fstool.
- **APFS capacity** in `info` and `statfs` is shared by the container.
  Free space falls as checkpoints consume new blocks, even after
  removing files on fstool-created images. Counts are unavailable if the
  live checkpoint has no readable space-manager mapping.
- **APFS reader** supports read-only snapshots with a single-leaf snapshot
  metadata tree and stream-backed xattrs of up to 256 MiB per call. See
  the decmpfs limits below for compressed files. Encrypted and sealed
  volumes and Fusion drives are unsupported.
- **APFS / NTFS strict-checker pass**: the spaceman + `$Secure` /
  `$LogFile` structures are now populated, but `fsck_apfs` and
  `ntfs-3g` mount can still flag the images for finer points
  (free-queue B-trees, journal metadata layout). Read + write work
  end-to-end; the host-tool gate is the remaining polish.
- **NTFS reader**: compressed and encrypted `$DATA`, `$ATTRIBUTE_LIST`
  spill, and security-descriptor indirection through `$Secure`
  beyond what the resident path handles all return `Unsupported`.
- **XFS reader**: B-tree-format (`di_format=BTREE`) directories
  deeper than one level above the leaves return `Error::Unsupported`
  (shortform / block / leaf / node and single-level B-tree dirs are
  covered); writer assumes shortform / extent dirs. Node-form
  (multi-leaf dabtree) xattrs are read-only.
- **HFS+ and APFS decmpfs** read stored data (types 1 and 9), zlib
  (3 and 4, `gzip` feature), LZVN (7 and 8) and LZFSE (11 and 12,
  `lzfse` feature). Other types return `Unsupported`. Compressed files
  cannot be opened for writing.
- **DMG**: encrypted v1 (`cdsaencr` legacy 3DES) chunks return
  `Unsupported`; v2 is covered. The UDIF writer itself emits single-segment,
  unencrypted images; segmenting (`segment_udif`) and encryption
  (`dmg::encrypted`) are separate operations, and sparse images are
  the `sparse-image` backends.
- **Partial-file rewrites** on the trait surface — `open_file_rw`
  exists everywhere it's safe, but a typed "patch this byte range
  on a known-large file" API is not surfaced beyond `Read + Write +
  Seek` on the handle.

## Try it

```sh
cargo install fstool                          # or: cargo install --path .
mkdir -p /tmp/src/etc && echo hi > /tmp/src/greeting.txt
fstool create -t ext4 /tmp/src -o /tmp/out.img
fstool info /tmp/out.img
fstool ls   /tmp/out.img /
fstool cat  /tmp/out.img /greeting.txt
e2fsck -fn  /tmp/out.img                      # must report clean
```

Run the test suite:

```sh
cargo test                    # unit tests + external cross-checks if tools present
```

CI runs the full suite on Linux (with `apt`-installed `e2fsprogs`,
`dosfstools`, `mtools`, `gdisk`, `qemu-utils` for cross-validation) plus a
build + test pass on macOS (Homebrew `qemu`) and Windows.

### Cross-format repack checks

[The matrix tool](tools/repack_matrix.py) generates a temporary directory
of regular files, builds each selected format, then repacks every ordered
pair, including each format into itself. Python's tar reader checks the
exported paths and SHA-256 digests after each conversion. A missing,
duplicate, extra or changed regular file fails the run. This checks file
contents only. Use the external filesystem validators for disk structure.

```sh
cargo build --locked --release
python3 tools/repack_matrix.py --formats ext4 exfat hfs zip
python3 tools/repack_matrix.py --files 2048
python3 tools/repack_matrix.py --files 8192 --exclude fat12
```

Use Python 3.9 or newer. The default run uses 64 files and all 25
formats. Large runs can take tens of minutes and need temporary space
for one image per format, an output image and a tar export. The
8,192-file tree exceeds FAT12 capacity. Use `--binary PATH` for a build
outside `target/release`.

## Licence

MIT. Copyright © 2026 Karpelès Lab Inc. See [LICENSE](LICENSE).
