# fstool web UI

This Vue 3 and Vite app runs fstool locally in WebAssembly. Files stay on
the device. Try it at <https://karpeleslab.github.io/fstool/>.

## Choose a tool

- **Create** builds an archive or disc image. Drop files or folders, use
  **Add folder** for a directory tree, or create empty folders with
  **New folder**. Pick a format and choose **Create & download**. ZIP
  supports uncompressed storage. ISO and UDF accept a volume label.
  The selection stays available for edits and repeat exports.
- **Repack** converts the contents of an archive or filesystem. Choose a
  source, select a partition if prompted, pick a target and choose
  **Repack & download**. The original stays unchanged. Repacking copies
  the file tree. Boot sectors, free space and unsupported metadata or
  special files may be lost.
- **Inspect** loads the input into memory to browse, extract files or
  convert to additional targets such as ext4. For inputs over 256 MiB,
  **Open in Repack** switches tools before reading the file into memory.
- **Disk builder** creates or edits a filesystem or an MBR/GPT disk in
  memory. Automatic partition types follow the filesystem and table.
  Select EFI System explicitly for EFI boot volumes and GPT for APFS.
  APFS edits append checkpoints and consume space even when deleting files.

## Large files and temporary storage

**Create** and **Repack** share the streaming outputs enabled in the build.
The public site supports ZIP, 7z, tar, tar.gz, tar.xz, tar.zst, tar.lz4,
cpio, ar, ISO 9660, UDF, SquashFS, cramfs and GRF.

The browser retains references to the selected files. A dedicated worker
reads slices on demand. On HTTPS or localhost with the Origin Private File
System (OPFS) and Web Locks, the worker writes a temporary file on disk.
Allow space for this file within the browser's storage quota and for the
download in your destination folder. The progress display counts bytes
read and the output size so far. A source may be read more than once.

Wait for the download to finish before choosing **Clear output**, starting
another export in the same tool or changing the source. **Last export**
downloads the result again. Cancelling a job stops its worker and starts
cleanup. A later visit removes abandoned files once their locks are free.
If private storage is unavailable, the worker uses memory and limits the
output to 256 MiB.

- Each ISO 9660 or newc cpio entry must be smaller than 4 GiB. Use ZIP,
  tar or UDF for larger files. Some readers have limited support for
  sparse UDF files. For example, 7-Zip 17.05 could not open a test image
  containing a sparse file over 4 GiB.
- Repack reads plain and compressed tar sequentially. Decompress wrapped
  raw disk images before repacking them. Use the CLI for qcow2 and DMG.
- File lists, indexes and codec dictionaries still use memory. Some
  formats buffer individual entries. GRF buffers one file at a time and
  omits empty directories. The ar format accepts only top-level files.
- Inspect and Disk builder require enough memory for the entire image,
  plus space for decompression and export copies.

## Architecture

The workers load the generated `wasm-bindgen` bundle on their first request.
`App.vue` keeps the two `Pack.vue` panels mounted so switching tools preserves
the selected files.

- `pack.js` manages staged paths, worker lifetime, locks and temporary files.
  `pack.worker.js` calls `filePartitions` and `packFiles` from
  [the file bindings](../src/wasm/files.rs). `file-io.js` uses
  `FileReaderSync` with up to 4 MiB of read-ahead and batches adjacent
  writes into 1 MiB blocks. The Rust device uses 64-bit file offsets.
- `fstool.js` and `fstool.worker.js` handle Inspect and Disk builder.
  [memconv](../src/memconv.rs) provides the in-memory probe, reader and
  converter. [memedit](../src/memedit.rs) owns the editable workspace and
  writes the current partition back on export or partition change.

## Building locally

Requires the `wasm32-unknown-unknown` target, a matching `wasm-bindgen-cli`
(the version pinned in the root `Cargo.toml`), and Node 20+.

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --locked --version 0.2.130   # match the crate

# from the repo root — build the wasm and generate bindings into web/src/wasm:
cargo rustc --release --lib --crate-type cdylib --target wasm32-unknown-unknown \
  --no-default-features \
  --features wasm,filesystems,qcow2,dmg,diskcopy,gzip,xz,lzma,lz4,zstd,lzo,cab,amiga-lzx,lha,arc,sit,sevenz-write,rar,dmg-bzip2,dmg-lzfse,dmg-encrypted
wasm-bindgen --target bundler --no-typescript \
  --out-dir web/src/wasm \
  target/wasm32-unknown-unknown/release/fstool.wasm

# then the site:
cd web
npm ci
npm test           # client protocol, staging and bounded I/O
npm run test:wasm  # exercise the generated bindings through the worker
npm run build
CHROME_PATH="$(command -v google-chrome)" npm run test:browser
npm run dev        # dev server with HMR
# or: npm run preview
```

The browser test starts a local preview of the production build and runs
creation, repack, extraction and storage cleanup in headless Chromium. Set
`CHROME_PATH` to your Chrome or Chromium executable, or omit it if the
matching Playwright Chromium headless shell is installed.

`npm run dev`/`preview` serve under the `/fstool/` base (matching GitHub
Pages). To serve at the root instead, set `BASE_PATH=/`.

The size fields accept binary units such as `64M` or `64MiB` and decimal
units such as `64MB`. A blank field uses its displayed default. Clear drops
the open image and its input buffer. If the worker fails to start, requests
report the same failure immediately. Reload the page to start a new worker.

## Deployment

`.github/workflows/pages.yml` rebuilds the wasm + site and publishes `web/dist`
to GitHub Pages on every push to `master` touching `src/`, `web/`, or
`Cargo.toml`.
