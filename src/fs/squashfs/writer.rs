//! SquashFS v4 writer.
//!
//! The writer is a two-phase builder:
//!
//! 1. **Buffering phase** — `create_dir`, `create_file`, `create_symlink`,
//!    etc. record entries in an in-memory tree. Regular file payloads
//!    live as [`crate::fs::FileSource`]s, never as `Vec<u8>` — large
//!    files are streamed on flush.
//! 2. **Flush phase** — `flush` performs the actual on-disk layout in a
//!    single pass:
//!    a. Data blocks (file payloads, then fragment block).
//!    b. Inode table metablocks.
//!    c. Directory table metablocks.
//!    d. Fragment table (one entry + L1 location array).
//!    e. Export table (1 ref per inode + L1 location array).
//!    f. Id lookup table (deduped uid/gid array + L1 location array).
//!    g. Xattr table (K/V metablocks, lookup metablocks, header).
//!    h. Superblock (last — needs every other section's location).
//!
//! On-disk addresses inside metadata are *relative* to their table's
//! base (matching the read path), except for the L1 arrays which carry
//! absolute byte offsets.
//!
//! Streaming invariant: regular files are read through a 64 KiB scratch
//! buffer; full block payloads (≤ block_size, default 128 KiB) are
//! held in memory only briefly during compression.

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::Result;
use crate::block::BlockDevice;
use crate::fs::DeviceKind;
use crate::fs::FileSource;
use crate::fs::squashfs::Compression;
use crate::fs::squashfs::inode::{
    INODE_BASIC_BLOCK, INODE_BASIC_CHAR, INODE_BASIC_DIR, INODE_BASIC_FIFO, INODE_BASIC_FILE,
    INODE_BASIC_SOCKET, INODE_BASIC_SYMLINK, INODE_EXT_BLOCK, INODE_EXT_CHAR, INODE_EXT_DIR,
    INODE_EXT_FIFO, INODE_EXT_FILE, INODE_EXT_SOCKET, INODE_EXT_SYMLINK,
};
use crate::fs::squashfs::metablock::{
    compression_to_algo, encode_metablock, encode_metablock_with,
};
use crate::fs::squashfs::xattr::Xattr;

/// Maximum bytes per data block. We mirror the SquashFS default of 128 KiB.
pub const DEFAULT_BLOCK_SIZE: u32 = 131_072;

/// Per-entry metadata captured up front. Mirrors the public `FileMeta`
/// closely but kept private so the writer's user-facing API stays
/// minimal.
#[derive(Debug, Clone, Copy)]
pub struct EntryMeta {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u32,
}

impl Default for EntryMeta {
    fn default() -> Self {
        Self {
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
        }
    }
}

/// Per-file on-disk layout, recorded as each file's data is streamed to
/// the output device during the data phase. Phase B reads these to build
/// the file inodes. Carried at module scope because the data phase now
/// runs incrementally (one file at a time) rather than in a single
/// `flush` loop.
struct FileLayout {
    blocks_start: u64,
    block_size_words: Vec<u32>,
    fragment_index: u32,
    fragment_offset: u32,
    file_size: u64,
}

/// Buffered entry kinds. Regular file payloads are streamed to disk the
/// moment they are added (see [`WriteState::stream_file`]); the on-disk
/// layout lives in [`WriteState::file_layouts`], so the `File` variant
/// itself carries no data.
#[allow(dead_code)]
enum BuiltKind {
    /// Reserved for future use (e.g. device nodes); not currently emitted.
    Dir,
    File,
    Symlink(String),
    /// A second directory entry pointing at an existing inode. The `String`
    /// is the *normalised* path of the source entry. We resolve it at
    /// flush() time and share its inode number + position.
    Hardlink(String),
    /// Device node (block / char / fifo / socket). Major/minor are packed
    /// using the Linux MKDEV formula at emission time.
    Device {
        kind: DeviceKind,
        major: u32,
        minor: u32,
    },
}

struct BuiltEntry {
    kind: BuiltKind,
    meta: EntryMeta,
    xattrs: Vec<Xattr>,
}

/// In-memory state held by [`super::Squashfs`] during writing.
pub struct WriteState {
    /// FS block size for data blocks.
    pub block_size: u32,
    /// Algorithm used to compress data, fragment, metablock, and lookup
    /// tables.
    pub compression: Compression,
    /// Directories created by the caller (parents are inserted implicitly).
    /// Key: absolute path with leading "/"; value: directory metadata.
    dirs: BTreeMap<String, EntryDir>,
    /// Files / symlinks indexed by their absolute path.
    files: BTreeMap<String, BuiltEntry>,
    /// Forces the compression worker count at `flush`; `None` reads
    /// [`compress_threads`] (env / CPU count). Tests use this to compare
    /// serial vs parallel output without racing on a process-global env.
    compress_threads: Option<usize>,

    // ---- Incremental data-phase state ----
    //
    // File payloads are written to the output device the moment they are
    // added rather than buffered (in RAM or a temp file) until `flush`.
    // The only data-side memory we hold is the current fragment block
    // (≤ `block_size`) plus whatever the parallel pipeline keeps in
    // flight (bounded by back-pressure).
    /// Parallel compression + ordered-write pipeline for data/fragment
    /// blocks. Created lazily by [`Self::ensure_data_phase`] and consumed
    /// in [`Self::flush`]. `None` until the first file (or `flush`) runs.
    data_pipe: Option<BlockPipeline>,
    /// Running disk offset for the data phase (start of the next section
    /// once the pipeline drains). Mirrors the old `next_disk_offset`.
    data_next_offset: u64,
    /// Current fragment-block accumulator. Tails / sub-block files pack
    /// here until appending would exceed `block_size`, at which point the
    /// buffer is submitted as one fragment block.
    frag_buf: Vec<u8>,
    /// Fragment-table entries (disk_offset, size_word), back-patched once
    /// the pipeline drains in `flush`.
    fragment_entries: Vec<(u64, u32)>,
    /// Count of fragment blocks submitted so far == the index the *next*
    /// fragment block will occupy. Matches the serial code's
    /// `fragment_entries.len()` for files whose tail lands in the current
    /// (not-yet-flushed) buffer.
    frag_block_count: u32,
    /// Per-file on-disk layout, recorded as each file streams. Data blocks
    /// in flight name their file by index here (no per-block path).
    file_layouts: Vec<FileLayout>,
    /// Path → index into `file_layouts` (the latest layout for a path).
    file_layout_index: BTreeMap<String, usize>,
    /// 64 KiB staging buffer reused for copying tails into `frag_buf`.
    data_scratch: Vec<u8>,
    /// Whether [`Self::ensure_data_phase`] has run (placeholder superblock
    /// + LZ4 options written, pipeline created).
    data_started: bool,
}

struct EntryDir {
    meta: EntryMeta,
    xattrs: Vec<Xattr>,
}

impl WriteState {
    pub fn new(block_size: u32, compression: Compression) -> Self {
        let mut dirs = BTreeMap::new();
        dirs.insert(
            "/".to_string(),
            EntryDir {
                meta: EntryMeta {
                    mode: 0o755,
                    ..Default::default()
                },
                xattrs: Vec::new(),
            },
        );
        Self {
            block_size,
            compression,
            dirs,
            files: BTreeMap::new(),
            compress_threads: None,
            data_pipe: None,
            data_next_offset: 0,
            frag_buf: Vec::new(),
            fragment_entries: Vec::new(),
            frag_block_count: 0,
            file_layouts: Vec::new(),
            file_layout_index: BTreeMap::new(),
            data_scratch: Vec::new(),
            data_started: false,
        }
    }

    pub fn create_dir(&mut self, path: &str, meta: EntryMeta, xattrs: Vec<Xattr>) -> Result<()> {
        let p = normalise_path(path)?;
        if p == "/" {
            // Update root metadata if caller chose to.
            if let Some(d) = self.dirs.get_mut("/") {
                d.meta = meta;
                d.xattrs = xattrs;
            }
            return Ok(());
        }
        let parent = parent_path(&p);
        self.ensure_parent(parent)?;
        self.dirs.insert(p, EntryDir { meta, xattrs });
        Ok(())
    }

    pub fn create_file(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        src: FileSource,
        meta: EntryMeta,
        xattrs: Vec<Xattr>,
    ) -> Result<()> {
        let p = normalise_path(path)?;
        if p == "/" {
            return Err(crate::Error::InvalidArgument(
                "squashfs: cannot create file at /".into(),
            ));
        }
        let parent = parent_path(&p);
        self.ensure_parent(parent)?;
        // Stream the payload to the data area immediately; only bounded
        // metadata (and the current fragment block) stays in RAM.
        self.ensure_data_phase(dev)?;
        let (mut r, total) = src
            .open()
            .map_err(|e| crate::Error::Io(std::io::Error::other(e)))?;
        self.stream_file(dev, &p, &mut r, total)?;
        self.files.insert(
            p,
            BuiltEntry {
                kind: BuiltKind::File,
                meta,
                xattrs,
            },
        );
        Ok(())
    }

    /// Like [`Self::create_file`] but streams the payload directly from a
    /// borrowed reader — no `FileSource`, no temp file. The data area
    /// receives exactly `len` bytes from `body`.
    pub fn create_file_streaming(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        body: &mut dyn Read,
        len: u64,
        meta: EntryMeta,
        xattrs: Vec<Xattr>,
    ) -> Result<()> {
        let p = normalise_path(path)?;
        if p == "/" {
            return Err(crate::Error::InvalidArgument(
                "squashfs: cannot create file at /".into(),
            ));
        }
        let parent = parent_path(&p);
        self.ensure_parent(parent)?;
        self.ensure_data_phase(dev)?;
        self.stream_file(dev, &p, body, len)?;
        self.files.insert(
            p,
            BuiltEntry {
                kind: BuiltKind::File,
                meta,
                xattrs,
            },
        );
        Ok(())
    }

    /// Start the data phase if it has not begun: write the placeholder
    /// superblock (96 zeros) and, for LZ4, the compressor-options
    /// metablock, set the running disk offset, and create the parallel
    /// block pipeline. Idempotent.
    fn ensure_data_phase(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        if self.data_started {
            return Ok(());
        }
        let mut next_disk_offset: u64 = 96; // immediately after superblock
        // Write a placeholder superblock space (zeros).
        ensure_size(dev, 96)?;
        dev.write_at(0, &[0u8; 96])?;

        // LZ4 needs a compressor-options metablock immediately after the
        // superblock: 8 bytes of payload (`u32 version=1, u32 flags=0`)
        // wrapped in a 2-byte uncompressed-metablock header. We must
        // also set the SQUASHFS_COMP_OPT flag in the superblock (done
        // later, when we encode `sb`).
        if matches!(self.compression, Compression::Lz4) {
            // 2-byte header: length=8, high bit set (uncompressed).
            let header = ((8u16) | 0x8000).to_le_bytes();
            let body = [
                1u32.to_le_bytes(),
                0u32.to_le_bytes(), // flags: 0 = standard LZ4 (no HC)
            ]
            .concat();
            ensure_size(dev, 96 + 2 + body.len() as u64)?;
            dev.write_at(96, &header)?;
            dev.write_at(98, &body)?;
            next_disk_offset = 96 + 2 + body.len() as u64;
        }

        // Compression runs on a pool of worker threads (one per logical
        // CPU by default; `FSTOOL_COMPRESS_THREADS` overrides, `1` keeps
        // the old serial path). The pool compresses blocks in parallel
        // but the pipeline writes them to `dev` in submission order, so
        // `data_next_offset`, every file's `block_size_words`, and the
        // fragment-table indices are byte-identical to the serial build.
        let threads = self.compress_threads.unwrap_or_else(compress_threads);
        self.data_pipe = Some(BlockPipeline::new(
            self.compression,
            next_disk_offset,
            threads,
            self.block_size as usize,
        ));
        self.data_next_offset = next_disk_offset;
        if self.data_scratch.is_empty() {
            self.data_scratch = vec![0u8; 65_536];
        }
        self.data_started = true;
        Ok(())
    }

    /// Flush the current fragment buffer (if any) into the pipeline as one
    /// fragment block and reserve its `fragment_entries` slot.
    fn submit_frag(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        if self.frag_buf.is_empty() {
            return Ok(());
        }
        let buf = std::mem::take(&mut self.frag_buf);
        let entry_idx = self.frag_block_count;
        self.fragment_entries.push((0, 0)); // back-patched after the pool drains
        self.frag_block_count += 1;
        let pipe = self.data_pipe.as_mut().expect("data phase started");
        pipe.submit(dev, buf, EmitTarget::Fragment { entry_idx })?;
        // The next fragment block accumulates in a recycled buffer.
        self.frag_buf = pipe.take_empty();
        Ok(())
    }

    /// Stream one file's payload to the data area: full blocks via the
    /// pipeline, the tail (or a sub-block file) packed into the fragment
    /// buffer. Records the resulting layout under `path`.
    fn stream_file(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        reader: &mut dyn Read,
        total: u64,
    ) -> Result<()> {
        // The layout is registered up front so in-flight data blocks can
        // name it by index; it is filled in as the file streams.
        let layout_idx = self.file_layouts.len();
        self.file_layouts.push(FileLayout {
            // `blocks_start` is back-patched from the first data block's
            // actual write offset; left 0 for fragment-only and empty
            // files (where it is unused).
            blocks_start: 0,
            block_size_words: Vec::new(),
            fragment_index: 0xFFFF_FFFF,
            fragment_offset: 0,
            file_size: total,
        });
        self.stream_into_layout(dev, layout_idx, reader, total)?;
        // Only a fully streamed file replaces the layout a path resolves to.
        self.file_layout_index.insert(path.to_string(), layout_idx);
        Ok(())
    }

    /// The body of [`Self::stream_file`]: stream `total` bytes of `reader`
    /// into the data area, recording them in `file_layouts[layout_idx]`.
    fn stream_into_layout(
        &mut self,
        dev: &mut dyn BlockDevice,
        layout_idx: usize,
        reader: &mut dyn Read,
        total: u64,
    ) -> Result<()> {
        let block_size = self.block_size;
        if total == 0 {
            return Ok(());
        }
        if total < block_size as u64 {
            // Whole file goes to a fragment. Flush the current frag buffer
            // first if appending this tail would push it past `block_size`.
            if self.frag_buf.len() as u64 + total > block_size as u64 {
                self.submit_frag(dev)?;
            }
            let off = self.frag_buf.len();
            let mut scratch = std::mem::take(&mut self.data_scratch);
            let res = copy_to_buf(reader, &mut scratch, total, &mut self.frag_buf);
            self.data_scratch = scratch;
            res?;
            let layout = &mut self.file_layouts[layout_idx];
            layout.fragment_index = self.frag_block_count;
            layout.fragment_offset = off as u32;
            return Ok(());
        }
        let mut consumed: u64 = 0;
        while total - consumed >= block_size as u64 {
            let pipe = self.data_pipe.as_mut().expect("data phase started");
            // The buffer is moved to a worker thread; the pipeline hands
            // back written blocks for reuse.
            let mut block_buf = pipe.take_block(block_size as usize);
            read_exact(reader, &mut block_buf)?;
            let words = &mut self.file_layouts[layout_idx].block_size_words;
            words.push(0); // back-patched with the size word
            let block_idx = words.len() - 1;
            pipe.submit(
                dev,
                block_buf,
                EmitTarget::Data {
                    layout: layout_idx,
                    block_idx,
                    first: block_idx == 0,
                },
            )?;
            consumed += block_size as u64;
        }
        let tail = (total - consumed) as usize;
        if tail > 0 {
            if self.frag_buf.len() + tail > block_size as usize {
                self.submit_frag(dev)?;
            }
            let off = self.frag_buf.len();
            let mut scratch = std::mem::take(&mut self.data_scratch);
            let res = copy_to_buf(reader, &mut scratch, tail as u64, &mut self.frag_buf);
            self.data_scratch = scratch;
            res?;
            let layout = &mut self.file_layouts[layout_idx];
            layout.fragment_index = self.frag_block_count;
            layout.fragment_offset = off as u32;
        }
        Ok(())
    }

    pub fn create_symlink(
        &mut self,
        path: &str,
        target: &str,
        meta: EntryMeta,
        xattrs: Vec<Xattr>,
    ) -> Result<()> {
        let p = normalise_path(path)?;
        if p == "/" {
            return Err(crate::Error::InvalidArgument(
                "squashfs: cannot create symlink at /".into(),
            ));
        }
        let parent = parent_path(&p);
        self.ensure_parent(parent)?;
        self.files.insert(
            p,
            BuiltEntry {
                kind: BuiltKind::Symlink(target.to_string()),
                meta,
                xattrs,
            },
        );
        Ok(())
    }

    /// Register a hard link at `dst_path` pointing at the existing inode of
    /// `src_path`. SquashFS rejects hard links to directories, so the source
    /// must resolve to a regular file or symlink — anything else returns
    /// [`crate::Error::InvalidArgument`].
    pub fn create_hardlink(&mut self, src_path: &str, dst_path: &str) -> Result<()> {
        let src = normalise_path(src_path)?;
        let dst = normalise_path(dst_path)?;
        if dst == "/" {
            return Err(crate::Error::InvalidArgument(
                "squashfs: cannot create hardlink at /".into(),
            ));
        }
        if dst == src {
            return Err(crate::Error::InvalidArgument(
                "squashfs: hardlink source and destination are identical".into(),
            ));
        }
        // Resolve the source: must be a non-dir file/symlink/device.
        let (real_src, src_meta) = {
            let Some(entry) = self.files.get(&src) else {
                if self.dirs.contains_key(&src) {
                    return Err(crate::Error::InvalidArgument(
                        "squashfs: hardlinks to directories are not allowed".into(),
                    ));
                }
                return Err(crate::Error::InvalidArgument(format!(
                    "squashfs: hardlink source {src:?} does not exist"
                )));
            };
            // Disallow nesting hardlinks (collapse to the ultimate source).
            let real_src = match &entry.kind {
                BuiltKind::Hardlink(s) => s.clone(),
                _ => src.clone(),
            };
            (real_src, entry.meta)
        };
        let parent = parent_path(&dst);
        self.ensure_parent(parent)?;
        // Copy metadata + xattrs from source for completeness; consumers
        // who want different metadata should attach it to the source. The
        // hardlinked entry won't materialise its own inode anyway — the
        // shared inode wins.
        self.files.insert(
            dst,
            BuiltEntry {
                kind: BuiltKind::Hardlink(real_src),
                meta: src_meta,
                xattrs: Vec::new(),
            },
        );
        Ok(())
    }

    /// Buffer a new device node, FIFO or socket. `major`/`minor` are packed
    /// per the Linux `MKDEV(major, minor)` formula; only the low 20 bits of
    /// `minor` and low 12 bits of `major` are preserved (matching the
    /// SquashFS legacy 32-bit device format).
    pub fn create_device(
        &mut self,
        path: &str,
        kind: DeviceKind,
        major: u32,
        minor: u32,
        meta: EntryMeta,
        xattrs: Vec<Xattr>,
    ) -> Result<()> {
        let p = normalise_path(path)?;
        if p == "/" {
            return Err(crate::Error::InvalidArgument(
                "squashfs: cannot create device at /".into(),
            ));
        }
        let parent = parent_path(&p);
        self.ensure_parent(parent)?;
        self.files.insert(
            p,
            BuiltEntry {
                kind: BuiltKind::Device { kind, major, minor },
                meta,
                xattrs,
            },
        );
        Ok(())
    }

    fn ensure_parent(&mut self, parent: String) -> Result<()> {
        if parent == "/" {
            return Ok(());
        }
        if !self.dirs.contains_key(&parent) {
            // Recursively ensure the parent's parent, then insert.
            let pp = parent_path(&parent);
            self.ensure_parent(pp)?;
            self.dirs.insert(
                parent,
                EntryDir {
                    meta: EntryMeta {
                        mode: 0o755,
                        ..Default::default()
                    },
                    xattrs: Vec::new(),
                },
            );
        }
        Ok(())
    }

    /// Lay everything out on `dev` and return the populated superblock.
    pub fn flush(&mut self, dev: &mut dyn BlockDevice) -> Result<super::Superblock> {
        // ---- 1) Assign inode numbers in deterministic order. ----
        //
        // Inode 1 = root; the rest follow the BTreeMap's natural order so
        // listings are alphabetical inside each directory. Hardlinks share
        // the source's inode number — they don't consume a slot.
        let mut inode_numbers: BTreeMap<String, u32> = BTreeMap::new();
        // Count hard links per source path so we can populate link_count
        // correctly when we emit the source inode.
        let mut hardlink_count: BTreeMap<String, u32> = BTreeMap::new();
        for entry in self.files.values() {
            if let BuiltKind::Hardlink(src) = &entry.kind {
                *hardlink_count.entry(src.clone()).or_insert(0) += 1;
            }
        }
        let mut next_inode: u32 = 1;
        inode_numbers.insert("/".into(), next_inode);
        next_inode += 1;
        // Combine dirs + files into a sorted path list, skipping "/" and
        // hardlinks (the latter are filled in below).
        let mut all_paths: Vec<&String> = Vec::new();
        for p in self.dirs.keys() {
            if p != "/" {
                all_paths.push(p);
            }
        }
        for (p, e) in &self.files {
            if !matches!(e.kind, BuiltKind::Hardlink(_)) {
                all_paths.push(p);
            }
        }
        all_paths.sort();
        for p in &all_paths {
            inode_numbers.insert((*p).clone(), next_inode);
            next_inode += 1;
        }
        // Now fill in inode numbers for hardlinks (they alias the source).
        for (p, e) in &self.files {
            if let BuiltKind::Hardlink(src) = &e.kind {
                let src_inode = *inode_numbers.get(src).ok_or_else(|| {
                    crate::Error::InvalidArgument(format!(
                        "squashfs: hardlink source {src:?} not found at flush time"
                    ))
                })?;
                inode_numbers.insert(p.clone(), src_inode);
            }
        }
        let total_inodes = next_inode - 1;

        // ---- 2) Build the id table (dedup uid/gid). ----
        let mut id_table: Vec<u32> = Vec::new();
        let mut id_index: BTreeMap<u32, u16> = BTreeMap::new();
        let mut intern_id = |v: u32| -> Result<u16> {
            if let Some(&i) = id_index.get(&v) {
                return Ok(i);
            }
            if id_table.len() >= u16::MAX as usize {
                return Err(crate::Error::InvalidArgument(
                    "squashfs: id table overflow (>65535 distinct uids/gids)".into(),
                ));
            }
            let i = id_table.len() as u16;
            id_table.push(v);
            id_index.insert(v, i);
            Ok(i)
        };

        // ---- 3) Build the xattr lookup. Each distinct set => one entry. ----
        let mut xattr_sets: Vec<Vec<Xattr>> = Vec::new();
        let mut xattr_set_index: BTreeMap<Vec<(String, Vec<u8>)>, u32> = BTreeMap::new();
        let intern_xattr = |xs: &Vec<Xattr>,
                            xattr_sets: &mut Vec<Vec<Xattr>>,
                            xattr_set_index: &mut BTreeMap<Vec<(String, Vec<u8>)>, u32>|
         -> u32 {
            if xs.is_empty() {
                return u32::MAX;
            }
            let key: Vec<(String, Vec<u8>)> = xs
                .iter()
                .map(|x| (x.key.clone(), x.value.clone()))
                .collect();
            if let Some(&i) = xattr_set_index.get(&key) {
                return i;
            }
            let i = xattr_sets.len() as u32;
            xattr_sets.push(xs.clone());
            xattr_set_index.insert(key, i);
            i
        };

        // ---- 4) Phase A — finish the incremental data phase. ----
        //
        // File payloads were streamed to the data area as each file was
        // added (see `stream_file`); `file_layouts` / `fragment_entries`
        // already carry every file's metadata except the disk offsets and
        // size words that the pipeline back-patches once it drains. Here we
        // flush the trailing fragment block, drain the pool, and back-patch.
        //
        // `ensure_data_phase` is idempotent — calling it here covers the
        // empty-filesystem case (no files were ever added) by writing the
        // placeholder superblock + LZ4 options and creating the pipeline.
        let block_size = self.block_size;
        self.ensure_data_phase(dev)?;

        // Emit the final (possibly only) fragment block, if any.
        self.submit_frag(dev)?;

        // Drain the pool (compress + ordered write all remaining blocks),
        // then back-patch each block's size word + disk offset into the
        // file layouts and fragment table.
        let mut data_next_offset = self.data_next_offset;
        let (targets, results) = self
            .data_pipe
            .take()
            .expect("data phase started")
            .finish(dev, &mut data_next_offset)?;
        self.data_next_offset = data_next_offset;
        for (seq, target) in targets.iter().enumerate() {
            let (off, size_word) = results[seq];
            match target {
                EmitTarget::Data {
                    layout,
                    block_idx,
                    first,
                } => {
                    let layout = &mut self.file_layouts[*layout];
                    layout.block_size_words[*block_idx] = size_word;
                    if *first {
                        layout.blocks_start = off;
                    }
                }
                EmitTarget::Fragment { entry_idx } => {
                    self.fragment_entries[*entry_idx as usize] = (off, size_word);
                }
            }
        }

        // Hand the streamed state off to the locals Phase B+ expects.
        let mut next_disk_offset = self.data_next_offset;
        let file_layouts = std::mem::take(&mut self.file_layouts);
        let file_layout_index = std::mem::take(&mut self.file_layout_index);
        let fragment_entries = std::mem::take(&mut self.fragment_entries);
        // `file_keys` preserves the deterministic iteration order Phase B
        // relies on.
        let file_keys: Vec<String> = self.files.keys().cloned().collect();

        // ---- 5) Phase B — assign uid/gid + xattr indices, build inode metablocks. ----
        //
        // Inodes are laid out in the same order as inode numbers: root,
        // then each path in `all_paths` order. We record (block_rel,
        // offset_in_block) for each inode so directory entries can point
        // at them.

        // Helper: encode a directory inode header + payload.
        let mut inode_table_raw: Vec<u8> = Vec::new();
        // We need to know each directory's listing-byte position in the
        // directory table before we can write its inode. So: defer the
        // *directory* inode emission until after the directory table is
        // built. To do that in one pass we instead build the directory
        // table first.
        //
        // Strategy:
        //  1. Compute the inode-table layout for every *non-directory*
        //     inode, so that directory listings can know where the file
        //     inodes live.
        //  2. Build the directory listings — they reference
        //     non-directory inodes' (block, offset) directly, and
        //     reference subdirectory inodes via placeholder (back-patched
        //     once dir inodes are written).
        //
        // Simpler approach: write inodes in two passes. Pass 1 emits all
        // non-directory inodes (file/symlink). Pass 2 emits directory
        // inodes after we know listing offsets.
        let mut inode_positions: BTreeMap<String, (u32, u16)> = BTreeMap::new(); // path -> (block_rel, in_block_offset)

        // Helper: append a non-dir inode and return its raw_offset.
        let emit_inode = |raw: &mut Vec<u8>, bytes: &[u8]| -> usize {
            let off = raw.len();
            raw.extend_from_slice(bytes);
            off
        };

        // Track per-path raw byte offsets for non-dir inodes.
        let mut nondir_raw_offsets: BTreeMap<String, usize> = BTreeMap::new();
        // Track per-path raw byte offsets for dir inodes (filled in pass 2).
        // Root inode is laid out first to satisfy the "root inode at
        // inode_table offset (0,0)" convention.
        // Pass A: reserve the root inode slot (we don't know listing
        // offset yet); but we can still emit a placeholder if needed.
        //
        // Easier approach: emit file/symlink inodes first, then all dir
        // inodes (root last, so it ends up *not* at offset 0). The spec
        // doesn't require the root to be first — only that root_inode in
        // the superblock points at it. So we emit dirs *after* non-dirs.

        // ---- Build all non-directory inodes (skip hardlinks — they alias). ----
        for path in &file_keys {
            let entry = self.files.get(path).unwrap();
            // Hardlinks alias an existing inode; no inode emission.
            if matches!(entry.kind, BuiltKind::Hardlink(_)) {
                continue;
            }
            let uid_idx = intern_id(entry.meta.uid)?;
            let gid_idx = intern_id(entry.meta.gid)?;
            let inode_no = inode_numbers[path];
            // 1 (the entry itself) + N hardlinks pointing at it.
            let link_count: u32 = 1 + hardlink_count.get(path).copied().unwrap_or(0);
            // Intern the xattr set up front so we know whether we need
            // the extended inode form (which carries an xattr_index).
            let xattr_idx = intern_xattr(&entry.xattrs, &mut xattr_sets, &mut xattr_set_index);
            // Hardlinks force the extended form on the target so the
            // link_count field is materialised on disk.
            let force_ext = link_count > 1;
            match &entry.kind {
                BuiltKind::File => {
                    let layout = &file_layouts[file_layout_index[path]];
                    if layout.blocks_start > u32::MAX as u64 {
                        return Err(crate::Error::InvalidImage(
                            "squashfs: blocks_start > 4GiB not supported by writer".into(),
                        ));
                    }
                    if layout.file_size > u32::MAX as u64 {
                        return Err(crate::Error::InvalidImage(
                            "squashfs: file > 4GiB not supported by writer".into(),
                        ));
                    }
                    let mut bytes = Vec::with_capacity(64 + layout.block_size_words.len() * 4);
                    if xattr_idx == u32::MAX && !force_ext {
                        // Basic file inode.
                        bytes.extend_from_slice(&INODE_BASIC_FILE.to_le_bytes());
                        bytes.extend_from_slice(&entry.meta.mode.to_le_bytes());
                        bytes.extend_from_slice(&uid_idx.to_le_bytes());
                        bytes.extend_from_slice(&gid_idx.to_le_bytes());
                        bytes.extend_from_slice(&entry.meta.mtime.to_le_bytes());
                        bytes.extend_from_slice(&inode_no.to_le_bytes());
                        bytes.extend_from_slice(&(layout.blocks_start as u32).to_le_bytes());
                        bytes.extend_from_slice(&layout.fragment_index.to_le_bytes());
                        bytes.extend_from_slice(&layout.fragment_offset.to_le_bytes());
                        bytes.extend_from_slice(&(layout.file_size as u32).to_le_bytes());
                    } else {
                        // Extended file inode: u64 blocks_start, u64 file_size,
                        // u64 sparse=0, u32 link_count, u32 fragment_index,
                        // u32 fragment_offset, u32 xattr_index.
                        bytes.extend_from_slice(&INODE_EXT_FILE.to_le_bytes());
                        bytes.extend_from_slice(&entry.meta.mode.to_le_bytes());
                        bytes.extend_from_slice(&uid_idx.to_le_bytes());
                        bytes.extend_from_slice(&gid_idx.to_le_bytes());
                        bytes.extend_from_slice(&entry.meta.mtime.to_le_bytes());
                        bytes.extend_from_slice(&inode_no.to_le_bytes());
                        bytes.extend_from_slice(&layout.blocks_start.to_le_bytes());
                        bytes.extend_from_slice(&layout.file_size.to_le_bytes());
                        bytes.extend_from_slice(&0u64.to_le_bytes()); // sparse
                        bytes.extend_from_slice(&link_count.to_le_bytes());
                        bytes.extend_from_slice(&layout.fragment_index.to_le_bytes());
                        bytes.extend_from_slice(&layout.fragment_offset.to_le_bytes());
                        bytes.extend_from_slice(&xattr_idx.to_le_bytes());
                    }
                    for sw in &layout.block_size_words {
                        bytes.extend_from_slice(&sw.to_le_bytes());
                    }
                    let off = emit_inode(&mut inode_table_raw, &bytes);
                    nondir_raw_offsets.insert(path.clone(), off);
                }
                BuiltKind::Symlink(target) => {
                    let mut bytes = Vec::new();
                    if xattr_idx == u32::MAX {
                        bytes.extend_from_slice(&INODE_BASIC_SYMLINK.to_le_bytes());
                    } else {
                        bytes.extend_from_slice(&INODE_EXT_SYMLINK.to_le_bytes());
                    }
                    bytes.extend_from_slice(&entry.meta.mode.to_le_bytes());
                    bytes.extend_from_slice(&uid_idx.to_le_bytes());
                    bytes.extend_from_slice(&gid_idx.to_le_bytes());
                    bytes.extend_from_slice(&entry.meta.mtime.to_le_bytes());
                    bytes.extend_from_slice(&inode_no.to_le_bytes());
                    bytes.extend_from_slice(&link_count.to_le_bytes());
                    bytes.extend_from_slice(&(target.len() as u32).to_le_bytes());
                    bytes.extend_from_slice(target.as_bytes());
                    if xattr_idx != u32::MAX {
                        bytes.extend_from_slice(&xattr_idx.to_le_bytes());
                    }
                    let off = emit_inode(&mut inode_table_raw, &bytes);
                    nondir_raw_offsets.insert(path.clone(), off);
                }
                BuiltKind::Device { kind, major, minor } => {
                    // Pack into u32 per Linux MKDEV: top 12 bits = major,
                    // bottom 20 bits = minor (legacy SquashFS format).
                    let dev_word: u32 = ((*major & 0xFFF) << 20) | (*minor & 0xF_FFFF);
                    let (basic_id, ext_id) = match kind {
                        DeviceKind::Block => (INODE_BASIC_BLOCK, INODE_EXT_BLOCK),
                        DeviceKind::Char => (INODE_BASIC_CHAR, INODE_EXT_CHAR),
                        DeviceKind::Fifo => (INODE_BASIC_FIFO, INODE_EXT_FIFO),
                        DeviceKind::Socket => (INODE_BASIC_SOCKET, INODE_EXT_SOCKET),
                    };
                    let use_ext = xattr_idx != u32::MAX || force_ext;
                    let mut bytes = Vec::new();
                    if use_ext {
                        bytes.extend_from_slice(&ext_id.to_le_bytes());
                    } else {
                        bytes.extend_from_slice(&basic_id.to_le_bytes());
                    }
                    bytes.extend_from_slice(&entry.meta.mode.to_le_bytes());
                    bytes.extend_from_slice(&uid_idx.to_le_bytes());
                    bytes.extend_from_slice(&gid_idx.to_le_bytes());
                    bytes.extend_from_slice(&entry.meta.mtime.to_le_bytes());
                    bytes.extend_from_slice(&inode_no.to_le_bytes());
                    bytes.extend_from_slice(&link_count.to_le_bytes());
                    // Block/char carry a device word; fifo/socket spec is
                    // device-less but we still write the word as 0 for
                    // block/char-shaped on-disk layout consistency. The
                    // SquashFS spec defines fifo/socket inodes as
                    // header + link_count only (no device field). To
                    // remain spec-correct, only emit the device word for
                    // block/char.
                    match kind {
                        DeviceKind::Block | DeviceKind::Char => {
                            bytes.extend_from_slice(&dev_word.to_le_bytes());
                        }
                        DeviceKind::Fifo | DeviceKind::Socket => {}
                    }
                    if use_ext {
                        bytes.extend_from_slice(&xattr_idx.to_le_bytes());
                    }
                    let off = emit_inode(&mut inode_table_raw, &bytes);
                    nondir_raw_offsets.insert(path.clone(), off);
                }
                BuiltKind::Hardlink(_) => unreachable!(),
                BuiltKind::Dir => unreachable!(),
            }
        }

        // ---- 6) Build directory listings. ----
        //
        // A directory listing per directory: each entry refers to a child
        // inode by (block_rel, in_block_offset). For child directories,
        // we don't know the offset yet — we'll patch later. To keep the
        // first pass simple, we collect listings as lists of
        // `(name, child_path, child_kind)`, then encode them once all
        // child inode positions are known.
        let mut listings: BTreeMap<String, Vec<(String, String, u16)>> = BTreeMap::new();
        for d in self.dirs.keys() {
            listings.insert(d.clone(), Vec::new());
        }
        for p in &file_keys {
            let parent = parent_path(p);
            let name = leaf_name(p).to_string();
            // For a hardlink, the directory entry points at the *source*
            // path's inode position. We resolve that here so the listing
            // emitter further down uses the right (block_rel, offset).
            let (kind, target_path) = match &self.files[p].kind {
                BuiltKind::File => (INODE_BASIC_FILE, p.clone()),
                BuiltKind::Symlink(_) => (INODE_BASIC_SYMLINK, p.clone()),
                BuiltKind::Dir => (INODE_BASIC_DIR, p.clone()),
                BuiltKind::Hardlink(src) => {
                    // Source kind: peek at the source entry.
                    let k = match &self.files[src].kind {
                        BuiltKind::File => INODE_BASIC_FILE,
                        BuiltKind::Symlink(_) => INODE_BASIC_SYMLINK,
                        BuiltKind::Device { kind, .. } => match kind {
                            DeviceKind::Block => INODE_BASIC_BLOCK,
                            DeviceKind::Char => INODE_BASIC_CHAR,
                            DeviceKind::Fifo => INODE_BASIC_FIFO,
                            DeviceKind::Socket => INODE_BASIC_SOCKET,
                        },
                        BuiltKind::Dir | BuiltKind::Hardlink(_) => INODE_BASIC_FILE,
                    };
                    (k, src.clone())
                }
                BuiltKind::Device { kind, .. } => {
                    let id = match kind {
                        DeviceKind::Block => INODE_BASIC_BLOCK,
                        DeviceKind::Char => INODE_BASIC_CHAR,
                        DeviceKind::Fifo => INODE_BASIC_FIFO,
                        DeviceKind::Socket => INODE_BASIC_SOCKET,
                    };
                    (id, p.clone())
                }
            };
            listings
                .get_mut(&parent)
                .unwrap()
                .push((name, target_path, kind));
        }
        for d in self.dirs.keys() {
            if d == "/" {
                continue;
            }
            let parent = parent_path(d);
            let name = leaf_name(d).to_string();
            listings
                .get_mut(&parent)
                .unwrap()
                .push((name, d.clone(), INODE_BASIC_DIR));
        }
        for v in listings.values_mut() {
            v.sort_by(|a, b| a.0.cmp(&b.0));
        }

        // ---- 7) Build directory inodes (with placeholder listing offsets). ----
        //
        // We need each directory inode's (block_rel, in_block_offset). To
        // get those we must emit inodes one by one into `inode_table_raw`
        // and convert raw offsets to (block_rel, in_block_offset) using
        // the per-block size map. But block sizes are only known after
        // encoding. So we encode raw bytes first, then re-chunk to compute
        // (block_rel, in_block_offset) for every recorded raw offset.

        // Reserve directory inode slots. We patch listing-block index and
        // listing-byte offset (which we don't know yet) later — but that
        // means we have to rewrite the inode metablocks afterwards. Two
        // options:
        //  A) Emit dir inodes after the directory table is fully built.
        //  B) Emit dir inodes with placeholders, then back-patch raw bytes
        //     and re-encode metablocks.
        // (A) is cleaner. So we leave dir-inode emission for last and
        // simply record the post-non-dir-inode raw_offset for each dir.
        let mut dir_raw_offsets: BTreeMap<String, usize> = BTreeMap::new();
        // Encode directory listings into a single raw byte buffer; record
        // each directory's (raw_offset, raw_size) in `listing_offsets`. One
        // or more runs per listing — see step 8.
        let mut dir_table_raw: Vec<u8> = Vec::new();

        // Decide which directories need the extended-dir inode form
        // (40 bytes instead of 32). We promote a dir to ext form when its
        // listing-size upper bound, OR its xattr set, requires it.
        //
        // Upper bound per directory: in the worst case every entry lives
        // in its own run, so each entry costs `12 (header) + 8 + name_len`
        // bytes. A basic-dir's `file_size` field is a u16 storing size+3,
        // so it caps at 65532 bytes of listing data.
        let mut dir_is_ext: BTreeMap<String, bool> = BTreeMap::new();
        for d in self.dirs.keys() {
            let mut upper: usize = 0;
            if let Some(entries) = listings.get(d) {
                for (name, _, _) in entries {
                    upper += 12 + 8 + name.len();
                }
            }
            let needs_ext_for_size = upper > 65_532;
            let needs_ext_for_xattr = !self.dirs[d].xattrs.is_empty();
            dir_is_ext.insert(d.clone(), needs_ext_for_size || needs_ext_for_xattr);
        }

        // Reserve appropriate space per directory inode (32 basic, 40 ext).
        for d in self.dirs.keys() {
            let off = inode_table_raw.len();
            let sz = if dir_is_ext[d] { 40 } else { 32 };
            inode_table_raw.extend_from_slice(&vec![0u8; sz]);
            dir_raw_offsets.insert(d.clone(), off);
        }

        // ---- 8-11) Assemble inode + directory metadata to a fixpoint. ----
        //
        // Back-patching the directory inodes with their listing offsets
        // (step 10) changes the inode metablocks' *compressed* sizes, which
        // shifts the on-disk block offsets (`block_rel`) that directory
        // headers, the export table, and the root ref all reference — and
        // those offsets feed the listing refs stored back inside the inodes.
        // It's a fixpoint: rebuild the directory table, re-chunk, and re-patch
        // until the inode table stops changing (2-3 rounds in practice; the
        // cap guards against a pathological compressor that never settles).
        // A single pass — the old behaviour — left `start_block` pointing at
        // the pre-patch offsets, so any directory whose children's inodes
        // landed in the 2nd+ dir-inode metablock read back as garbage.
        let mut dir_disk_payload: Vec<u8> = Vec::new();
        const MAX_META_ITERS: usize = 16;
        let mut converged = false;
        // The compression the inode and directory metablocks get. Patching
        // the directory inodes changes how well their metablocks compress,
        // which moves the offsets the next patch writes: on a big tree (a
        // stock Ubuntu root) they creep a byte per round and don't settle in
        // the budget. Past half of it the metablocks are stored uncompressed:
        // their sizes then don't depend on what's in them, and the next round
        // settles.
        let mut meta_compression = self.compression;
        // Rounds re-chunk both tables; only the slices a round changed
        // are compressed again.
        let mut inode_chunker = MetablockChunker::default();
        let mut dir_chunker = MetablockChunker::default();

        // What a round needs, resolved once. A round only moves metablock
        // boundaries: each listed child's raw inode offset, inode number
        // and name, and each directory's ids, xattr index and link count
        // stay the same, so the rounds index plain vectors instead of
        // rebuilding path-keyed maps.
        struct ListEntry<'a> {
            name: &'a str,
            /// Raw offset of the child's inode in `inode_table_raw`.
            raw: usize,
            ino: u32,
            kind: u16,
        }
        struct DirPlan<'a> {
            entries: Vec<ListEntry<'a>>,
            /// Raw offset of the directory's own inode.
            raw: usize,
            is_ext: bool,
            ino: u32,
            parent_ino: u32,
            uid_idx: u16,
            gid_idx: u16,
            xattr_idx: u32,
            link_count: u32,
            mode: u16,
            mtime: u32,
        }
        // A directory's inode wins over a non-directory of the same path,
        // as when both were keyed into one map.
        let raw_of = |p: &str| -> usize {
            *dir_raw_offsets
                .get(p)
                .or_else(|| nondir_raw_offsets.get(p))
                .expect("listed child has an inode")
        };
        let mut plans: Vec<DirPlan> = Vec::with_capacity(self.dirs.len());
        for d in self.dirs.keys() {
            let listing = &listings[d];
            let mut entries = Vec::with_capacity(listing.len());
            for (name, child_path, kind) in listing {
                // SQUASHFS_NAME_LEN: a directory entry name is at most 256
                // bytes; the kernel and unsquashfs reject longer ones, so
                // refuse to emit them.
                if name.is_empty() || name.len() > 256 {
                    return Err(crate::Error::InvalidArgument(format!(
                        "squashfs: entry name {name:?} is {} bytes; limit is 256",
                        name.len()
                    )));
                }
                entries.push(ListEntry {
                    name,
                    raw: raw_of(child_path),
                    ino: inode_numbers[child_path],
                    kind: *kind,
                });
            }
            let parent_ino = if d == "/" {
                inode_numbers["/"]
            } else {
                inode_numbers[&parent_path(d)]
            };
            let dir_meta = &self.dirs[d];
            plans.push(DirPlan {
                entries,
                raw: dir_raw_offsets[d],
                is_ext: dir_is_ext[d],
                ino: inode_numbers[d],
                parent_ino,
                uid_idx: 0,
                gid_idx: 0,
                xattr_idx: 0,
                link_count: count_subdirs(&listings, d) as u32 + 2,
                mode: dir_meta.meta.mode,
                mtime: dir_meta.meta.mtime,
            });
        }
        // Intern directory ids and xattr sets in the order the patch pass
        // visits them (uid, gid, xattrs per directory), so the id and
        // xattr tables come out as they always have.
        for (plan, dir_meta) in plans.iter_mut().zip(self.dirs.values()) {
            plan.uid_idx = intern_id(dir_meta.meta.uid)?;
            plan.gid_idx = intern_id(dir_meta.meta.gid)?;
            plan.xattr_idx = intern_xattr(&dir_meta.xattrs, &mut xattr_sets, &mut xattr_set_index);
        }
        // Per directory: (raw offset, raw size) of its listing this round.
        let mut listing_offsets: Vec<(usize, usize)> = vec![(0, 0); plans.len()];

        for iter in 0..MAX_META_ITERS {
            if iter == MAX_META_ITERS / 2 {
                meta_compression = Compression::Unknown(0);
            }
            let (inode_block_rel_map, _) =
                inode_chunker.chunk(&inode_table_raw, meta_compression)?;
            let raw_to_pos = |raw_off: usize| -> (u32, u16) {
                (inode_block_rel_map[raw_off / 8192], (raw_off % 8192) as u16)
            };
            dir_table_raw.clear();

            // ---- 8) Encode directory listings. ----
            //
            // Each listing is one or more "runs", each starting with a 12-byte
            // header. We emit a single run per directory whose entries share
            // the same inode-table metablock; if a directory's children
            // straddle multiple inode blocks we split into runs accordingly.
            for (plan, slot) in plans.iter().zip(listing_offsets.iter_mut()) {
                let entries = &plan.entries;
                let raw_start = dir_table_raw.len();
                // Group entries by their child's inode metablock (block_rel)
                // — within a run the entries' signed inode_number_offset is
                // also bounded to fit i16.
                let mut idx = 0;
                while idx < entries.len() {
                    let (start_block, _) = raw_to_pos(entries[idx].raw);
                    let base_inode = entries[idx].ino;
                    let run_start = idx;
                    while idx < entries.len() {
                        let e = &entries[idx];
                        let (cb, _co) = raw_to_pos(e.raw);
                        if cb != start_block {
                            break;
                        }
                        let diff = e.ino as i64 - base_inode as i64;
                        if !(-32768..=32767).contains(&diff) {
                            break;
                        }
                        // Limit run size to 256 entries (spec: count is u32
                        // stored as count-1, so up to 256 entries per run is
                        // conservative).
                        if idx - run_start >= 256 {
                            break;
                        }
                        idx += 1;
                    }
                    // Header
                    let count_minus_one = (idx - run_start - 1) as u32;
                    dir_table_raw.extend_from_slice(&count_minus_one.to_le_bytes());
                    dir_table_raw.extend_from_slice(&start_block.to_le_bytes());
                    dir_table_raw.extend_from_slice(&base_inode.to_le_bytes());
                    // Entries
                    for e in &entries[run_start..idx] {
                        let (_b, in_off) = raw_to_pos(e.raw);
                        let diff = e.ino as i64 - base_inode as i64;
                        let signed = diff as i16;
                        dir_table_raw.extend_from_slice(&in_off.to_le_bytes());
                        dir_table_raw.extend_from_slice(&signed.to_le_bytes());
                        dir_table_raw.extend_from_slice(&e.kind.to_le_bytes());
                        // Stored as len-1 (names were checked above).
                        let name_size = (e.name.len() - 1) as u16;
                        dir_table_raw.extend_from_slice(&name_size.to_le_bytes());
                        dir_table_raw.extend_from_slice(e.name.as_bytes());
                    }
                }
                *slot = (raw_start, dir_table_raw.len() - raw_start);
            }

            // ---- 9) Chunk directory raw into metablocks. ----
            let (dir_block_rel_map, payload) =
                dir_chunker.chunk(&dir_table_raw, meta_compression)?;
            dir_disk_payload = payload;
            let dir_raw_to_pos = |raw_off: usize| -> (u32, u16) {
                // An image whose every directory is empty has no directory
                // table at all (the map is empty); its listings point at
                // block 0, offset 0, which is what mksquashfs writes too.
                let entry = dir_block_rel_map.get(raw_off / 8192).copied().unwrap_or(0);
                (entry, (raw_off % 8192) as u16)
            };

            // ---- 10) Patch directory inodes with real listing offsets. ----
            let mut changed = false;
            for (plan, &(raw_off, listing_size)) in plans.iter().zip(&listing_offsets) {
                let (block_index, block_offset) = dir_raw_to_pos(raw_off);
                let off = plan.raw;
                if plan.is_ext {
                    // ExtDir: 16-byte header + 24-byte payload + 0 index entries.
                    let mut buf = [0u8; 40];
                    buf[0..2].copy_from_slice(&INODE_EXT_DIR.to_le_bytes());
                    buf[2..4].copy_from_slice(&plan.mode.to_le_bytes());
                    buf[4..6].copy_from_slice(&plan.uid_idx.to_le_bytes());
                    buf[6..8].copy_from_slice(&plan.gid_idx.to_le_bytes());
                    buf[8..12].copy_from_slice(&plan.mtime.to_le_bytes());
                    buf[12..16].copy_from_slice(&plan.ino.to_le_bytes());
                    // Payload: u32 link_count, u32 file_size (size+3),
                    //          u32 block_index, u32 parent_inode,
                    //          u16 index_count=0, u16 block_offset, u32 xattr.
                    buf[16..20].copy_from_slice(&plan.link_count.to_le_bytes());
                    let stored: u32 = (listing_size as u32).saturating_add(3);
                    buf[20..24].copy_from_slice(&stored.to_le_bytes());
                    buf[24..28].copy_from_slice(&block_index.to_le_bytes());
                    buf[28..32].copy_from_slice(&plan.parent_ino.to_le_bytes());
                    buf[32..34].copy_from_slice(&0u16.to_le_bytes()); // index_count
                    buf[34..36].copy_from_slice(&block_offset.to_le_bytes());
                    buf[36..40].copy_from_slice(&plan.xattr_idx.to_le_bytes());
                    if inode_table_raw[off..off + 40] != buf {
                        inode_table_raw[off..off + 40].copy_from_slice(&buf);
                        changed = true;
                    }
                } else {
                    // BasicDir: 16-byte header + 16-byte payload.
                    let mut buf = [0u8; 32];
                    buf[0..2].copy_from_slice(&INODE_BASIC_DIR.to_le_bytes());
                    buf[2..4].copy_from_slice(&plan.mode.to_le_bytes());
                    buf[4..6].copy_from_slice(&plan.uid_idx.to_le_bytes());
                    buf[6..8].copy_from_slice(&plan.gid_idx.to_le_bytes());
                    buf[8..12].copy_from_slice(&plan.mtime.to_le_bytes());
                    buf[12..16].copy_from_slice(&plan.ino.to_le_bytes());
                    buf[16..20].copy_from_slice(&block_index.to_le_bytes());
                    buf[20..24].copy_from_slice(&plan.link_count.to_le_bytes());
                    let stored = if listing_size == 0 {
                        3u16
                    } else {
                        (listing_size as u16).saturating_add(3)
                    };
                    buf[24..26].copy_from_slice(&stored.to_le_bytes());
                    buf[26..28].copy_from_slice(&block_offset.to_le_bytes());
                    buf[28..32].copy_from_slice(&plan.parent_ino.to_le_bytes());
                    if inode_table_raw[off..off + 32] != buf {
                        inode_table_raw[off..off + 32].copy_from_slice(&buf);
                        changed = true;
                    }
                }
            }
            // Fixpoint reached once a full patch pass rewrites nothing: the
            // inode table (and thus every block_rel it induces) is stable.
            if !changed {
                converged = true;
                break;
            }
        }
        if !converged {
            return Err(crate::Error::InvalidImage(
                "squashfs: metadata block offsets did not converge".into(),
            ));
        }

        // ---- 11) Final inode-table payload. ----
        // `inode_table_raw` is now the converged content (the last fixpoint
        // round rewrote nothing), so this chunking reproduces exactly the
        // `block_rel` offsets the last round wrote into the listings; the
        // export table and root ref resolve through the same map.
        let (inode_block_rel_map, inode_disk_payload) =
            inode_chunker.chunk(&inode_table_raw, meta_compression)?;
        let raw_to_pos = |raw_off: usize| -> (u32, u16) {
            (inode_block_rel_map[raw_off / 8192], (raw_off % 8192) as u16)
        };
        for (path, &ro) in &nondir_raw_offsets {
            inode_positions.insert(path.clone(), raw_to_pos(ro));
        }
        for (path, &ro) in &dir_raw_offsets {
            inode_positions.insert(path.clone(), raw_to_pos(ro));
        }
        let inode_table_start = next_disk_offset;
        ensure_size(dev, next_disk_offset + inode_disk_payload.len() as u64)?;
        dev.write_at(inode_table_start, &inode_disk_payload)?;
        next_disk_offset += inode_disk_payload.len() as u64;

        // Directory table
        let directory_table_start = next_disk_offset;
        ensure_size(dev, next_disk_offset + dir_disk_payload.len() as u64)?;
        dev.write_at(directory_table_start, &dir_disk_payload)?;
        next_disk_offset += dir_disk_payload.len() as u64;

        // ---- 12) Fragment table. ----
        let fragment_count = fragment_entries.len() as u32;
        let fragment_table_start = if fragment_count == 0 {
            u64::MAX
        } else {
            // Fragment entries are 16 bytes each, packed 512 to an 8 KiB
            // metablock; the L1 array holds one u64 per metablock (that is
            // how readers, including ours, locate entry `idx`: metablock
            // `idx / 512`, slot `idx % 512`).
            let mut frag_raw = Vec::with_capacity(fragment_entries.len() * 16);
            for (start, size_word) in &fragment_entries {
                frag_raw.extend_from_slice(&start.to_le_bytes());
                frag_raw.extend_from_slice(&size_word.to_le_bytes());
                frag_raw.extend_from_slice(&0u32.to_le_bytes()); // unused
            }
            let mut mb_offsets_abs: Vec<u64> = Vec::new();
            let mut pos = 0usize;
            while pos < frag_raw.len() {
                let end = (pos + 8192).min(frag_raw.len());
                let mb = encode_metablock(&frag_raw[pos..end], self.compression)?;
                let mb_off = next_disk_offset;
                ensure_size(dev, next_disk_offset + mb.len() as u64)?;
                dev.write_at(mb_off, &mb)?;
                next_disk_offset += mb.len() as u64;
                mb_offsets_abs.push(mb_off);
                pos = end;
            }
            let l1_offset = next_disk_offset;
            let mut l1 = Vec::with_capacity(mb_offsets_abs.len() * 8);
            for o in &mb_offsets_abs {
                l1.extend_from_slice(&o.to_le_bytes());
            }
            ensure_size(dev, next_disk_offset + l1.len() as u64)?;
            dev.write_at(l1_offset, &l1)?;
            next_disk_offset += l1.len() as u64;
            l1_offset
        };

        // ---- 13) Export table. ----
        // One u64 inode ref per inode number (in order 1..=total_inodes).
        let export_table_start = if total_inodes == 0 {
            u64::MAX
        } else {
            // Inverse map: inode_number -> path.
            // Build inv: inode number → path. Skip hardlink aliases so a
            // hard link's path doesn't shadow the real entry (which is the
            // one that has an `inode_positions` mapping).
            let mut inv: BTreeMap<u32, String> = BTreeMap::new();
            for (p, &i) in &inode_numbers {
                if let Some(e) = self.files.get(p)
                    && matches!(e.kind, BuiltKind::Hardlink(_))
                {
                    continue;
                }
                inv.insert(i, p.clone());
            }
            let mut raw: Vec<u8> = Vec::with_capacity(total_inodes as usize * 8);
            for i in 1..=total_inodes {
                let p = inv.get(&i).ok_or_else(|| {
                    crate::Error::InvalidImage("squashfs: gap in inode numbers".into())
                })?;
                let (block_rel, in_off) = inode_positions[p];
                let iref = ((block_rel as u64) << 16) | (in_off as u64);
                raw.extend_from_slice(&iref.to_le_bytes());
            }
            // Chunk into metablocks (8 KiB → 1024 entries).
            let mut mb_offsets_abs: Vec<u64> = Vec::new();
            let mut pos = 0usize;
            while pos < raw.len() {
                let end = (pos + 8192).min(raw.len());
                let mb = encode_metablock(&raw[pos..end], self.compression)?;
                let mb_off = next_disk_offset;
                ensure_size(dev, next_disk_offset + mb.len() as u64)?;
                dev.write_at(mb_off, &mb)?;
                next_disk_offset += mb.len() as u64;
                mb_offsets_abs.push(mb_off);
                pos = end;
            }
            let l1_offset = next_disk_offset;
            let mut l1 = Vec::with_capacity(mb_offsets_abs.len() * 8);
            for o in &mb_offsets_abs {
                l1.extend_from_slice(&o.to_le_bytes());
            }
            ensure_size(dev, next_disk_offset + l1.len() as u64)?;
            dev.write_at(l1_offset, &l1)?;
            next_disk_offset += l1.len() as u64;
            l1_offset
        };

        // ---- 14) Id lookup table. ----
        let id_count = id_table.len() as u16;
        let id_table_start = if id_count == 0 {
            u64::MAX
        } else {
            let mut raw: Vec<u8> = Vec::with_capacity(id_table.len() * 4);
            for v in &id_table {
                raw.extend_from_slice(&v.to_le_bytes());
            }
            let mut mb_offsets_abs: Vec<u64> = Vec::new();
            let mut pos = 0usize;
            while pos < raw.len() {
                let end = (pos + 8192).min(raw.len());
                let mb = encode_metablock(&raw[pos..end], self.compression)?;
                let mb_off = next_disk_offset;
                ensure_size(dev, next_disk_offset + mb.len() as u64)?;
                dev.write_at(mb_off, &mb)?;
                next_disk_offset += mb.len() as u64;
                mb_offsets_abs.push(mb_off);
                pos = end;
            }
            let l1_offset = next_disk_offset;
            let mut l1 = Vec::with_capacity(mb_offsets_abs.len() * 8);
            for o in &mb_offsets_abs {
                l1.extend_from_slice(&o.to_le_bytes());
            }
            ensure_size(dev, next_disk_offset + l1.len() as u64)?;
            dev.write_at(l1_offset, &l1)?;
            next_disk_offset += l1.len() as u64;
            l1_offset
        };

        // ---- 15) Xattr table. ----
        let xattr_id_table_start = if xattr_sets.is_empty() {
            u64::MAX
        } else {
            let base = next_disk_offset;
            let (payload, hdr_off) =
                super::xattr::encode_xattr_table(&xattr_sets, base, self.compression)?;
            ensure_size(dev, base + payload.len() as u64)?;
            dev.write_at(base, &payload)?;
            next_disk_offset += payload.len() as u64;
            base + hdr_off
        };

        // ---- 16) Superblock. ----
        let bytes_used = next_disk_offset;
        let block_log = block_size.trailing_zeros() as u16;
        let root_ref = {
            let (b, o) = inode_positions["/"];
            ((b as u64) << 16) | (o as u64)
        };
        let comp_id = match self.compression {
            Compression::Gzip => 1,
            Compression::Lzma => 2,
            Compression::Lzo => 3,
            Compression::Xz => 4,
            Compression::Lz4 => 5,
            Compression::Zstd => 6,
            Compression::Unknown(_) => 0,
        };
        let mut sb = vec![0u8; 96];
        sb[0..4].copy_from_slice(&super::SQUASHFS_MAGIC.to_le_bytes());
        sb[4..8].copy_from_slice(&total_inodes.to_le_bytes());
        sb[8..12].copy_from_slice(&0u32.to_le_bytes()); // mkfs_time
        sb[12..16].copy_from_slice(&block_size.to_le_bytes());
        sb[16..20].copy_from_slice(&fragment_count.to_le_bytes());
        sb[20..22].copy_from_slice(&(comp_id as u16).to_le_bytes());
        sb[22..24].copy_from_slice(&block_log.to_le_bytes());
        // Flags: signal whether the export and id-table-uncompressed bits apply.
        // We always emit an export table + xattr table when applicable.
        let mut flags: u16 = 0;
        if export_table_start != u64::MAX {
            flags |= 0x0080;
        }
        if xattr_id_table_start == u64::MAX {
            flags |= 0x0200;
        }
        // LZ4 requires a compressor-options metablock immediately after
        // the superblock. It carries `u32 version=1` + `u32 flags` (we
        // emit flags=0 — non-HC). Set bit 0x0400 (SQUASHFS_COMP_OPT) so
        // unsquashfs reads the block.
        if matches!(self.compression, Compression::Lz4) {
            flags |= 0x0400;
        }
        sb[24..26].copy_from_slice(&flags.to_le_bytes());
        sb[26..28].copy_from_slice(&id_count.to_le_bytes());
        sb[28..30].copy_from_slice(&4u16.to_le_bytes()); // major
        sb[30..32].copy_from_slice(&0u16.to_le_bytes()); // minor
        sb[32..40].copy_from_slice(&root_ref.to_le_bytes());
        sb[40..48].copy_from_slice(&bytes_used.to_le_bytes());
        sb[48..56].copy_from_slice(&id_table_start.to_le_bytes());
        sb[56..64].copy_from_slice(&xattr_id_table_start.to_le_bytes());
        sb[64..72].copy_from_slice(&inode_table_start.to_le_bytes());
        sb[72..80].copy_from_slice(&directory_table_start.to_le_bytes());
        sb[80..88].copy_from_slice(&fragment_table_start.to_le_bytes());
        sb[88..96].copy_from_slice(&export_table_start.to_le_bytes());
        dev.write_at(0, &sb)?;
        dev.sync()?;

        super::Superblock::decode(&sb).ok_or_else(|| {
            crate::Error::InvalidImage("squashfs: writer produced invalid superblock".into())
        })
    }
}

/// Encode a raw byte stream as a sequence of 8 KiB metablocks. Returns the
/// concatenated on-disk payload (header+payload for each block) plus a
/// vector of *relative* block offsets — one per metablock, indexed by
/// `raw_offset / 8192`. The relative offsets are the bytes of the on-disk
/// payload (header + payload) preceding each metablock.
///
/// The metadata fixpoint in `flush` re-chunks the inode and directory
/// tables every round, but a round only rewrites the directory inodes and
/// the listing refs — most 8 KiB slices come back byte-identical. The
/// chunker remembers each slice it encoded and reuses the encoded block
/// when the slice is unchanged, so only the slices that moved are
/// compressed again (and the final chunking after convergence compresses
/// nothing). Encoding is deterministic, so the output is the same as
/// encoding every slice afresh.
#[derive(Default)]
struct MetablockChunker {
    compression: Option<Compression>,
    /// Per metablock index: the raw slice it was encoded from, and the
    /// encoded block.
    blocks: Vec<(Vec<u8>, Vec<u8>)>,
    /// Metablocks actually encoded (not reused).
    #[cfg_attr(not(test), allow(dead_code))]
    encoded: usize,
    /// Codec output buffer reused for every metablock encoded.
    scratch: Vec<u8>,
}

impl MetablockChunker {
    fn chunk(&mut self, raw: &[u8], compression: Compression) -> Result<(Vec<u32>, Vec<u8>)> {
        if self.compression != Some(compression) {
            self.blocks.clear();
            self.compression = Some(compression);
        }
        let mut rel_offsets: Vec<u32> = Vec::with_capacity(raw.len().div_ceil(8192));
        let mut out: Vec<u8> = Vec::with_capacity(raw.len() + raw.len() / 4096 + 2);
        for (i, piece) in raw.chunks(8192).enumerate() {
            rel_offsets.push(out.len() as u32);
            let hit = self.blocks.get(i).is_some_and(|(r, _)| r[..] == *piece);
            if !hit {
                let mb = encode_metablock_with(piece, compression, &mut self.scratch)?;
                self.encoded += 1;
                if let Some((r, enc)) = self.blocks.get_mut(i) {
                    // Keep the slot's raw-slice allocation.
                    r.clear();
                    r.extend_from_slice(piece);
                    *enc = mb;
                } else {
                    self.blocks.push((piece.to_vec(), mb));
                }
            }
            out.extend_from_slice(&self.blocks[i].1);
        }
        self.blocks.truncate(rel_offsets.len());
        Ok((rel_offsets, out))
    }
}

/// Compress one data/fragment block. Returns the payload to write and
/// the encoded size word for the block list: the compressed bytes when
/// they are strictly smaller, otherwise the original bytes with the
/// "uncompressed" high bit (`0x0100_0000`) set. Pure and `Send`-safe —
/// every SquashFS codec is either pure Rust or a C library with
/// stack-local state — so it runs on the compression worker pool.
///
/// Allocation-free once warmed up: the codec writes into `scratch` (a
/// buffer the caller keeps across blocks, one per worker thread), and the
/// compressed bytes — strictly shorter than the block — are copied back
/// into the block's own buffer. The payload is therefore always the input
/// allocation, which the pipeline recycles for a later block.
fn compress_block(
    compression: Compression,
    mut block: Vec<u8>,
    scratch: &mut Vec<u8>,
) -> CompressResult {
    let algo = compression_to_algo(compression);
    if let Some(a) = algo
        && a.enabled()
        && crate::compression::compress_into(a, &block, scratch).is_ok()
        && !scratch.is_empty()
        && scratch.len() < block.len()
    {
        let sw = scratch.len() as u32;
        block.clear();
        block.extend_from_slice(scratch);
        (block, sw)
    } else {
        // Uncompressed: high bit set in the size word.
        let sw = block.len() as u32 | 0x0100_0000;
        (block, sw)
    }
}

/// `(payload, size word)` — see [`compress_block`].
type CompressResult = (Vec<u8>, u32);

/// How many compression worker threads to run. `FSTOOL_COMPRESS_THREADS`
/// overrides (clamped to ≥1); otherwise one per logical CPU. `1` selects
/// the serial path (no threads spawned, identical behaviour).
fn compress_threads() -> usize {
    if let Ok(v) = std::env::var("FSTOOL_COMPRESS_THREADS")
        && let Ok(n) = v.trim().parse::<usize>()
    {
        return n.max(1);
    }
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

/// A written block's on-disk byte offset and its encoded size word.
type BlockResult = (u64, u32);

/// Where a submitted block's [`BlockResult`] is recorded once the pool
/// has compressed and the pipeline has written it in submission order.
enum EmitTarget {
    /// Full data block: `block_size_words[block_idx]` of
    /// `file_layouts[layout]`; when `first`, the block's offset is the
    /// file's `blocks_start`.
    Data {
        layout: usize,
        block_idx: usize,
        first: bool,
    },
    /// Fragment block: `fragment_entries[entry_idx]`.
    Fragment { entry_idx: u32 },
}

/// One compressed block coming back from a worker: `seq` and its
/// [`CompressResult`].
type CompressedBlock = (u64, CompressResult);

/// Bounded, order-preserving parallel compression pipeline for Phase A.
///
/// Worker threads compress blocks in parallel; the owning (main) thread
/// does **all** reading and `dev` writing, so neither the block device
/// nor the file sources cross a thread boundary — workers only handle
/// owned `Vec<u8>` payloads and a `Copy` [`Compression`]. Blocks are
/// written to `dev` strictly in submission (`seq`) order via a reorder
/// buffer, so the on-disk layout is byte-identical to a serial build.
///
/// Back-pressure: `submit` first drains any finished results, then sends
/// on the bounded work channel; if that channel is full it blocks on a
/// result instead — a full work channel means workers are busy and
/// therefore producing, so a result always arrives. This bounds in-flight
/// memory to O(threads) blocks and cannot deadlock.
struct BlockPipeline {
    parallel: bool,
    compression: Compression,
    work_tx: Option<SyncSender<(u64, Vec<u8>)>>,
    // Behind a `Mutex` only so `WriteState` (and with it `Squashfs`) stays
    // `Sync`; it is always reached through `&mut self` via `get_mut`.
    res_rx: Option<Mutex<Receiver<CompressedBlock>>>,
    workers: Vec<thread::JoinHandle<()>>,
    /// Where each submitted block's result belongs; index == `seq`.
    targets: Vec<EmitTarget>,
    /// Next `seq` to write (parallel path only).
    next_write_seq: u64,
    /// Results recv'd out of order, awaiting their turn to be written.
    reorder: HashMap<u64, CompressResult>,
    /// One [`BlockResult`] per `seq`, pushed in write order.
    results: Vec<BlockResult>,
    next_disk_offset: u64,
    /// Written block buffers kept for the next blocks (a data block is
    /// `block_size` bytes, so a fresh one per block is a large
    /// allocation each time).
    spare: Vec<Vec<u8>>,
    /// Capacity a buffer needs to be worth keeping.
    block_len: usize,
    /// Most buffers kept in `spare`.
    max_spare: usize,
    /// Block buffers allocated rather than reused.
    #[cfg_attr(not(test), allow(dead_code))]
    fresh_blocks: usize,
    /// Codec output buffer for the serial path (on the parallel path each
    /// worker thread keeps its own).
    scratch: Vec<u8>,
}

impl BlockPipeline {
    fn new(compression: Compression, start_offset: u64, threads: usize, block_len: usize) -> Self {
        let n = threads.max(1);
        let mut pipe = Self {
            parallel: n > 1,
            compression,
            work_tx: None,
            res_rx: None,
            workers: Vec::new(),
            targets: Vec::new(),
            next_write_seq: 0,
            reorder: HashMap::new(),
            results: Vec::new(),
            next_disk_offset: start_offset,
            spare: Vec::new(),
            block_len,
            // Enough for every block the bounded channels keep in flight.
            max_spare: 5 * n + 2,
            fresh_blocks: 0,
            scratch: Vec::new(),
        };
        if !pipe.parallel {
            return pipe;
        }
        let (work_tx, work_rx) = sync_channel::<(u64, Vec<u8>)>(n * 2);
        let (res_tx, res_rx) = sync_channel::<CompressedBlock>(n * 2);
        // A single mpsc receiver shared behind a mutex fans work out to N
        // workers; the lock is held only for the (immediate, when work is
        // queued) `recv`, never during compression, so contention is
        // negligible against the cost of compressing a 128 KiB block.
        let work_rx = Arc::new(Mutex::new(work_rx));
        for _ in 0..n {
            let rx = Arc::clone(&work_rx);
            let tx = res_tx.clone();
            pipe.workers.push(thread::spawn(move || {
                // Codec output buffer, reused for every block this worker
                // compresses.
                let mut scratch = Vec::new();
                loop {
                    let job = {
                        let guard = rx.lock().unwrap();
                        guard.recv()
                    };
                    match job {
                        Ok((seq, block)) => {
                            let res = compress_block(compression, block, &mut scratch);
                            if tx.send((seq, res)).is_err() {
                                break;
                            }
                        }
                        // Work channel closed: drain done, exit.
                        Err(_) => break,
                    }
                }
            }));
        }
        // Drop our extra sender clone so the result channel closes once
        // every worker has exited.
        drop(res_tx);
        pipe.work_tx = Some(work_tx);
        pipe.res_rx = Some(Mutex::new(res_rx));
        pipe
    }

    /// A `len`-byte buffer for the next data block, reused from a written
    /// block when one is spare. Its contents are stale: the caller fills
    /// all of it.
    fn take_block(&mut self, len: usize) -> Vec<u8> {
        let mut b = self.spare.pop().unwrap_or_default();
        if b.capacity() < len {
            self.fresh_blocks += 1;
        }
        b.truncate(len);
        b.resize(len, 0);
        b
    }

    /// An empty buffer with room for a block (for the fragment
    /// accumulator), reused when one is spare.
    fn take_empty(&mut self) -> Vec<u8> {
        let mut b = self.spare.pop().unwrap_or_default();
        b.clear();
        b
    }

    /// Keep a written buffer for reuse.
    fn recycle(&mut self, b: Vec<u8>) {
        if b.capacity() >= self.block_len && self.spare.len() < self.max_spare {
            self.spare.push(b);
        }
    }

    /// Write one fully-resolved block at the running offset and record
    /// its `(offset, size_word)`.
    fn write_block(&mut self, dev: &mut dyn BlockDevice, res: CompressResult) -> Result<()> {
        let (payload, sw) = res;
        let off = self.next_disk_offset;
        ensure_size(dev, off + payload.len() as u64)?;
        dev.write_at(off, &payload)?;
        self.results.push((off, sw));
        self.next_disk_offset += payload.len() as u64;
        // The payload is always the submitted block's own buffer.
        self.recycle(payload);
        Ok(())
    }

    /// Write every reorder-buffered result that is now contiguous from
    /// `next_write_seq`.
    fn flush_ready(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        while let Some(res) = self.reorder.remove(&self.next_write_seq) {
            self.write_block(dev, res)?;
            self.next_write_seq += 1;
        }
        Ok(())
    }

    /// The result channel (parallel path only).
    fn res_rx_mut(&mut self) -> &mut Receiver<CompressedBlock> {
        self.res_rx
            .as_mut()
            .expect("result channel exists on the parallel path")
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Non-blocking: move all currently-available results into the
    /// reorder buffer, then write any that are now in order.
    fn collect_ready(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        while let Ok((seq, res)) = self.res_rx_mut().try_recv() {
            self.reorder.insert(seq, res);
        }
        self.flush_ready(dev)
    }

    /// Block for one result, buffer it, then write any in-order results.
    fn drain_one(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        let (seq, res) = self.res_rx_mut().recv().map_err(|_| {
            crate::Error::Io(std::io::Error::other(
                "squashfs compression workers disconnected",
            ))
        })?;
        self.reorder.insert(seq, res);
        self.flush_ready(dev)
    }

    /// Submit one block for compression + ordered writing. In serial mode
    /// it compresses and writes inline.
    fn submit(
        &mut self,
        dev: &mut dyn BlockDevice,
        block: Vec<u8>,
        target: EmitTarget,
    ) -> Result<()> {
        let seq = self.targets.len() as u64;
        self.targets.push(target);
        if !self.parallel {
            let res = compress_block(self.compression, block, &mut self.scratch);
            return self.write_block(dev, res);
        }
        // Drain finished work first so memory stays bounded, then send —
        // falling back to a blocking drain whenever the work channel is
        // full (which can only happen while workers are producing).
        self.collect_ready(dev)?;
        let mut item = (seq, block);
        loop {
            match self.work_tx.as_ref().unwrap().try_send(item) {
                Ok(()) => break,
                Err(TrySendError::Full(back)) => {
                    item = back;
                    self.drain_one(dev)?;
                }
                Err(TrySendError::Disconnected(_)) => {
                    return Err(crate::Error::Io(std::io::Error::other(
                        "squashfs compression workers disconnected",
                    )));
                }
            }
        }
        Ok(())
    }

    /// Drain all remaining blocks (writing them in order), join the
    /// workers, and hand back the per-`seq` targets + `(offset,
    /// size_word)` results plus the final disk offset.
    fn finish(
        mut self,
        dev: &mut dyn BlockDevice,
        next_disk_offset: &mut u64,
    ) -> Result<(Vec<EmitTarget>, Vec<BlockResult>)> {
        if self.parallel {
            // Close the work channel so workers exit once it is drained.
            self.work_tx.take();
            let total = self.targets.len() as u64;
            while self.next_write_seq < total {
                self.drain_one(dev)?;
            }
            for h in self.workers.drain(..) {
                let _ = h.join();
            }
        }
        *next_disk_offset = self.next_disk_offset;
        Ok((self.targets, self.results))
    }
}

/// Make sure `dev` is at least `len` bytes long. Block backends with a
/// fixed capacity will already be sized correctly; the [`MemoryBackend`]
/// used for tests grows lazily, so this is a no-op when capacity is
/// sufficient.
fn ensure_size(dev: &mut dyn BlockDevice, len: u64) -> Result<()> {
    if dev.total_size() < len {
        if dev.can_grow() {
            return dev.grow_to(len);
        }
        return Err(crate::Error::OutOfBounds {
            offset: 0,
            len,
            size: dev.total_size(),
        });
    }
    Ok(())
}

/// Read exactly `out.len()` bytes from `r`. Errors with `InvalidImage`
/// (we treat truncated host files as a corrupt-input case).
fn read_exact(r: &mut dyn Read, out: &mut [u8]) -> Result<()> {
    let mut filled = 0;
    while filled < out.len() {
        let n = r.read(&mut out[filled..]).map_err(crate::Error::Io)?;
        if n == 0 {
            return Err(crate::Error::InvalidImage(
                "squashfs: source reader returned EOF before file size reached".into(),
            ));
        }
        filled += n;
    }
    Ok(())
}

/// Copy exactly `n` bytes from `r` into `dst`, using `scratch` as a 64 KiB
/// staging buffer (the streaming invariant).
fn copy_to_buf(r: &mut dyn Read, scratch: &mut [u8], n: u64, dst: &mut Vec<u8>) -> Result<()> {
    let mut remaining = n;
    while remaining > 0 {
        let want = remaining.min(scratch.len() as u64) as usize;
        let buf = &mut scratch[..want];
        let mut filled = 0;
        while filled < buf.len() {
            let m = r.read(&mut buf[filled..]).map_err(crate::Error::Io)?;
            if m == 0 {
                return Err(crate::Error::InvalidImage(
                    "squashfs: source reader returned EOF before declared length".into(),
                ));
            }
            filled += m;
        }
        dst.extend_from_slice(buf);
        remaining -= want as u64;
    }
    Ok(())
}

/// Normalise a user-supplied path to its canonical form: leading "/",
/// no trailing "/", no "//", no "." components. Rejects ".." (the writer
/// doesn't support relative-up references) and the empty string.
fn normalise_path(p: &str) -> Result<String> {
    if p.is_empty() {
        return Err(crate::Error::InvalidArgument("squashfs: empty path".into()));
    }
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => continue,
            ".." => {
                return Err(crate::Error::InvalidArgument(
                    "squashfs: '..' not allowed in writer paths".into(),
                ));
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

/// Return the parent directory of `p`. For "/foo" returns "/"; for "/"
/// returns "/".
fn parent_path(p: &str) -> String {
    if p == "/" {
        return "/".into();
    }
    let trimmed = p.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some(("", _)) => "/".into(),
        Some((parent, _)) => parent.into(),
        None => "/".into(),
    }
}

/// Return the leaf name (final path component) of `p`. For "/" returns "".
fn leaf_name(p: &str) -> &str {
    let trimmed = p.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some((_, leaf)) => leaf,
        None => trimmed,
    }
}

/// Count the number of direct subdirectories listed under `path`, used
/// to derive a directory inode's `link_count` (POSIX convention:
/// `2 + subdir_count`, where the "2" accounts for "." and "..").
fn count_subdirs(listings: &BTreeMap<String, Vec<(String, String, u16)>>, path: &str) -> usize {
    listings
        .get(path)
        .map(|v| v.iter().filter(|(_, _, k)| *k == INODE_BASIC_DIR).count())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;

    #[test]
    fn normalise_path_handles_common_inputs() {
        assert_eq!(normalise_path("/").unwrap(), "/");
        assert_eq!(normalise_path("/a").unwrap(), "/a");
        assert_eq!(normalise_path("/a/").unwrap(), "/a");
        assert_eq!(normalise_path("/a//b/./c/").unwrap(), "/a/b/c");
        assert!(normalise_path("").is_err());
        assert!(normalise_path("/a/../b").is_err());
    }

    #[test]
    fn parent_and_leaf_round_trip() {
        assert_eq!(parent_path("/"), "/");
        assert_eq!(parent_path("/a"), "/");
        assert_eq!(parent_path("/a/b"), "/a");
        assert_eq!(parent_path("/a/b/c"), "/a/b");
        assert_eq!(leaf_name("/"), "");
        assert_eq!(leaf_name("/a"), "a");
        assert_eq!(leaf_name("/a/b"), "b");
    }

    /// Cover the full-block path: a file larger than `block_size` causes
    /// the writer to emit at least one full block of file data followed
    /// by a fragment tail. The reader reassembles both.
    #[test]
    fn write_then_read_multi_block_file() {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        // Use 4 KiB blocks so we exercise the multi-block path without
        // allocating megabytes of test fixture.
        let mut state = WriteState::new(4096, Compression::Unknown(0));
        // 4096 + 1234 bytes = one full block + a tail.
        let mut payload = Vec::with_capacity(4096 + 1234);
        for i in 0..(4096 + 1234) {
            payload.push((i % 251) as u8);
        }
        state
            .create_file(
                &mut dev,
                "/big.bin",
                FileSource::Reader {
                    reader: Box::new(std::io::Cursor::new(payload.clone())),
                    len: payload.len() as u64,
                },
                EntryMeta::default(),
                Vec::new(),
            )
            .unwrap();
        state.flush(&mut dev).unwrap();
        let s = super::super::Squashfs::open(&mut dev).unwrap();
        let mut r = s.open_file_reader(&mut dev, "/big.bin").unwrap();
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut r, &mut buf).unwrap();
        drop(r);
        assert_eq!(buf, payload);
    }

    /// `compress_block` writes the same bytes `compression::compress`
    /// produces, hands back the input block's own allocation as the
    /// payload (compressed or not), and reuses its scratch buffer: after
    /// the first block, compressing more blocks allocates nothing.
    #[test]
    fn compress_block_reuses_buffers() {
        if !crate::compression::Algo::Zlib.enabled() {
            return;
        }
        let mut scratch = Vec::new();
        let mut scratch_ptr = None;
        for round in 0..4u8 {
            // Compressible block: the payload is the compressed stream.
            let plain: Vec<u8> = (0..4096u32).map(|i| (i / 7) as u8).collect();
            let block = plain.clone();
            let block_ptr = block.as_ptr();
            let (payload, sw) = compress_block(Compression::Gzip, block, &mut scratch);
            let expect =
                crate::compression::compress(crate::compression::Algo::Zlib, &plain).unwrap();
            assert!(expect.len() < plain.len());
            assert_eq!(payload, expect, "round {round}");
            assert_eq!(sw, expect.len() as u32);
            assert_eq!(payload.as_ptr(), block_ptr, "payload must reuse the block");
            match scratch_ptr {
                None => scratch_ptr = Some(scratch.as_ptr()),
                Some(p) => assert_eq!(scratch.as_ptr(), p, "scratch reallocated"),
            }
        }
        // Incompressible block: stored as-is, uncompressed bit set.
        let mut x = 0x1234_5678u32;
        let noise: Vec<u8> = (0..4096)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        let (payload, sw) = compress_block(Compression::Gzip, noise.clone(), &mut scratch);
        assert_eq!(payload, noise);
        assert_eq!(sw, 4096 | 0x0100_0000);
    }

    /// Data blocks are read into recycled buffers: on the serial path a
    /// 64-block file (stored or compressed) allocates one block buffer,
    /// not 64, and the files still read back.
    #[test]
    fn data_blocks_reuse_buffers() {
        for compression in [Compression::Unknown(0), Compression::Gzip] {
            if compression == Compression::Gzip && !crate::compression::Algo::Zlib.enabled() {
                continue;
            }
            let mut dev = MemoryBackend::new(4 * 1024 * 1024);
            let mut state = WriteState::new(4096, compression);
            state.compress_threads = Some(1);
            let files: Vec<(String, Vec<u8>)> = [4096 * 64 + 100, 3000, 4096 * 3, 5000]
                .iter()
                .enumerate()
                .map(|(i, &n)| {
                    let data = (0..n).map(|j| ((i * 7 + j) % 97) as u8).collect();
                    (format!("/f{i}"), data)
                })
                .collect();
            for (path, data) in &files {
                state
                    .create_file(
                        &mut dev,
                        path,
                        FileSource::Reader {
                            reader: Box::new(std::io::Cursor::new(data.clone())),
                            len: data.len() as u64,
                        },
                        EntryMeta::default(),
                        Vec::new(),
                    )
                    .unwrap();
            }
            let fresh = state.data_pipe.as_ref().unwrap().fresh_blocks;
            assert!(
                fresh <= 1,
                "{compression:?}: {fresh} block buffers allocated"
            );
            state.flush(&mut dev).unwrap();
            let s = super::super::Squashfs::open(&mut dev).unwrap();
            for (path, data) in &files {
                let mut r = s.open_file_reader(&mut dev, path).unwrap();
                let mut buf = Vec::new();
                std::io::Read::read_to_end(&mut r, &mut buf).unwrap();
                drop(r);
                assert!(buf == *data, "{compression:?}: {path} differs");
            }
        }
    }

    /// Parallel compression must produce a byte-identical image to the
    /// serial path: same blocks, same order, deterministic codec. Build
    /// a multi-file, multi-block tree (real gzip) once with one worker
    /// and once with four, and compare the raw devices.
    #[test]
    fn parallel_compression_matches_serial() {
        // Skip if gzip isn't compiled in (mirrors the codec guards used
        // elsewhere); the uncompressed path is exercised by other tests.
        if !crate::compression::Algo::Zlib.enabled() {
            return;
        }
        let build = |threads: usize| -> Vec<u8> {
            let cap = 16 * 1024 * 1024;
            let mut dev = MemoryBackend::new(cap);
            let mut state = WriteState::new(4096, Compression::Gzip);
            state.compress_threads = Some(threads);
            // A spread of file sizes: empty, sub-block (fragments),
            // several multi-block files with tails. Compressible content
            // so the codec actually shrinks blocks.
            let sizes = [
                0usize,
                100,
                4096,
                4096 + 7,
                4096 * 5 + 123,
                9000,
                200,
                4096 * 3,
            ];
            for (i, &n) in sizes.iter().enumerate() {
                let payload: Vec<u8> = (0..n).map(|j| ((i * 31 + j) % 97) as u8).collect();
                state
                    .create_file(
                        &mut dev,
                        &format!("/f{i:02}.bin"),
                        FileSource::Reader {
                            reader: Box::new(std::io::Cursor::new(payload.clone())),
                            len: payload.len() as u64,
                        },
                        EntryMeta::default(),
                        Vec::new(),
                    )
                    .unwrap();
            }
            let sb = state.flush(&mut dev).unwrap();
            // Read the whole written image back out (image length is the
            // end-of-superblock `bytes_used`).
            let len = sb.bytes_used as usize;
            let mut out = vec![0u8; len];
            crate::block::BlockDevice::read_at(&mut dev, 0, &mut out).unwrap();
            out
        };
        let serial = build(1);
        let parallel = build(4);
        assert_eq!(
            serial.len(),
            parallel.len(),
            "image length differs between 1 and 4 worker threads"
        );
        assert!(
            serial == parallel,
            "parallel compression produced a different image than serial"
        );
    }

    #[test]
    fn write_then_read_minimal_image() {
        // One regular file, one symlink, one nested dir.
        let mut dev = MemoryBackend::new(1024 * 1024);
        let mut state = WriteState::new(DEFAULT_BLOCK_SIZE, Compression::Unknown(0));
        state
            .create_dir(
                "/etc",
                EntryMeta {
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    mtime: 12345,
                },
                Vec::new(),
            )
            .unwrap();
        state
            .create_file(
                &mut dev,
                "/etc/hello.txt",
                FileSource::Reader {
                    reader: Box::new(std::io::Cursor::new(b"hello".to_vec())),
                    len: 5,
                },
                EntryMeta {
                    mode: 0o644,
                    uid: 1000,
                    gid: 1000,
                    mtime: 12345,
                },
                vec![Xattr {
                    key: "user.color".into(),
                    value: b"orange".to_vec(),
                }],
            )
            .unwrap();
        state
            .create_symlink(
                "/lnk",
                "etc/hello.txt",
                EntryMeta {
                    mode: 0o777,
                    uid: 0,
                    gid: 0,
                    mtime: 0,
                },
                Vec::new(),
            )
            .unwrap();
        let sb = state.flush(&mut dev).unwrap();
        assert_eq!(sb.magic, super::super::SQUASHFS_MAGIC);
        assert_eq!(sb.major, 4);
        // 4 inodes: root, /etc, /etc/hello.txt, /lnk.
        assert_eq!(sb.inode_count, 4);
        // Re-open and walk.
        let s = super::super::Squashfs::open(&mut dev).unwrap();
        let entries = s.list_path(&mut dev, "/").unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"etc"));
        assert!(names.contains(&"lnk"));
        let etc = s.list_path(&mut dev, "/etc").unwrap();
        assert_eq!(etc.len(), 1);
        assert_eq!(etc[0].name, "hello.txt");
        let mut r = s.open_file_reader(&mut dev, "/etc/hello.txt").unwrap();
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut r, &mut buf).unwrap();
        drop(r);
        assert_eq!(buf, b"hello");
        let tgt = s.read_symlink(&mut dev, "/lnk").unwrap();
        assert_eq!(tgt, "etc/hello.txt");
    }

    /// The fixpoint chunker re-encodes only the 8 KiB slices that changed
    /// since the previous round, and its output matches encoding every
    /// slice afresh.
    #[test]
    fn metablock_chunker_reencodes_only_changed_slices() {
        let fresh = |raw: &[u8], c: Compression| -> (Vec<u32>, Vec<u8>) {
            let mut rel = Vec::new();
            let mut out = Vec::new();
            for piece in raw.chunks(8192) {
                rel.push(out.len() as u32);
                out.extend_from_slice(&encode_metablock(piece, c).unwrap());
            }
            (rel, out)
        };
        let gz = Compression::Gzip;
        let raw: Vec<u8> = (0..5 * 8192 + 100).map(|i| (i % 97) as u8).collect();
        let mut ch = MetablockChunker::default();
        assert_eq!(ch.chunk(&raw, gz).unwrap(), fresh(&raw, gz));
        assert_eq!(ch.encoded, 6);

        // One changed byte: one slice re-encoded.
        let mut raw2 = raw.clone();
        raw2[3 * 8192 + 5] ^= 0xff;
        assert_eq!(ch.chunk(&raw2, gz).unwrap(), fresh(&raw2, gz));
        assert_eq!(ch.encoded, 7);
        // Unchanged: nothing re-encoded.
        assert_eq!(ch.chunk(&raw2, gz).unwrap(), fresh(&raw2, gz));
        assert_eq!(ch.encoded, 7);
        // A shorter table, then a compression switch.
        assert_eq!(
            ch.chunk(&raw2[..8192 + 7], gz).unwrap(),
            fresh(&raw2[..8192 + 7], gz)
        );
        assert_eq!(ch.encoded, 8);
        let plain = Compression::Unknown(0);
        assert_eq!(
            ch.chunk(&raw2[..8192 + 7], plain).unwrap(),
            fresh(&raw2[..8192 + 7], plain)
        );
        assert_eq!(ch.encoded, 10);
        assert_eq!(ch.chunk(&[], gz).unwrap(), (Vec::new(), Vec::new()));
    }

    /// An image with nothing but the root directory has an empty directory
    /// table; flushing it used to index an empty metablock map and panic.
    #[test]
    fn flush_root_only_image() {
        let mut dev = MemoryBackend::new(256 * 1024);
        let mut state = WriteState::new(DEFAULT_BLOCK_SIZE, Compression::Unknown(0));
        let sb = state.flush(&mut dev).unwrap();
        assert_eq!(sb.inode_count, 1);
        let s = super::super::Squashfs::open(&mut dev).unwrap();
        assert!(s.list_path(&mut dev, "/").unwrap().is_empty());

        // Same for a tree made only of empty directories.
        let mut dev = MemoryBackend::new(256 * 1024);
        let mut state = WriteState::new(DEFAULT_BLOCK_SIZE, Compression::Unknown(0));
        state
            .create_dir("/a", EntryMeta::default(), Vec::new())
            .unwrap();
        state.flush(&mut dev).unwrap();
        let s = super::super::Squashfs::open(&mut dev).unwrap();
        assert_eq!(s.list_path(&mut dev, "/").unwrap().len(), 1);
        assert!(s.list_path(&mut dev, "/a").unwrap().is_empty());
    }

    /// The fragment table spans several metablocks once there are more than
    /// 512 fragment blocks; the writer used to cram every entry into one
    /// metablock (and assert on >8 KiB). Files just under the block size each
    /// occupy their own fragment block, so 600 of them need 600 entries.
    #[test]
    fn more_than_512_fragments_round_trip() {
        const N: usize = 600;
        let block_size = 4096u32;
        let tail = block_size as usize - 1;
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let mut state = WriteState::new(block_size, Compression::Unknown(0));
        let body = |i: usize| -> Vec<u8> { vec![(i % 251) as u8; tail] };
        for i in 0..N {
            state
                .create_file(
                    &mut dev,
                    &format!("/f{i:04}"),
                    FileSource::Reader {
                        reader: Box::new(std::io::Cursor::new(body(i))),
                        len: tail as u64,
                    },
                    EntryMeta::default(),
                    Vec::new(),
                )
                .unwrap();
        }
        let sb = state.flush(&mut dev).unwrap();
        assert!(
            sb.fragment_count > 512,
            "expected >512 fragment blocks, got {}",
            sb.fragment_count
        );
        let s = super::super::Squashfs::open(&mut dev).unwrap();
        assert_eq!(s.list_path(&mut dev, "/").unwrap().len(), N);
        // Spot-check files from the first, second and last fragment
        // metablock, including the boundary entries 511/512.
        for i in [0usize, 1, 511, 512, 513, N - 1] {
            let mut r = s.open_file_reader(&mut dev, &format!("/f{i:04}")).unwrap();
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut r, &mut buf).unwrap();
            assert_eq!(buf, body(i), "file f{i:04} read back wrong");
        }
    }

    /// A tree of many small directories (a distro's `/usr/share/doc`): the
    /// directory inodes' listing offsets feed back into how well their
    /// metablocks compress, and on a tree this size the offsets used to creep
    /// a byte per round past the fixpoint budget ("did not converge").
    #[test]
    fn many_small_directories_converge() {
        let mut dev = MemoryBackend::new(32 * 1024 * 1024);
        let mut state = WriteState::new(DEFAULT_BLOCK_SIZE, Compression::Gzip);
        let n = 3000;
        for i in 0..n {
            let d = format!("/usr/share/doc/package-{i:04}-{}", "x".repeat(i % 23));
            state
                .create_dir(&d, EntryMeta::default(), Vec::new())
                .unwrap();
            for f in ["copyright", "changelog.Debian.gz"] {
                let body = format!("{d}/{f} {}", i * 7919).into_bytes();
                let len = body.len() as u64;
                state
                    .create_file(
                        &mut dev,
                        &format!("{d}/{f}"),
                        FileSource::Reader {
                            reader: Box::new(std::io::Cursor::new(body)),
                            len,
                        },
                        EntryMeta::default(),
                        Vec::new(),
                    )
                    .unwrap();
            }
        }
        state.flush(&mut dev).unwrap();
        let s = super::super::Squashfs::open(&mut dev).unwrap();
        assert_eq!(s.list_path(&mut dev, "/usr/share/doc").unwrap().len(), n);
        for i in [0usize, 1, n / 2, n - 1] {
            let d = format!("/usr/share/doc/package-{i:04}-{}", "x".repeat(i % 23));
            let mut r = s
                .open_file_reader(&mut dev, &format!("{d}/copyright"))
                .unwrap();
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut r, &mut buf).unwrap();
            assert_eq!(buf, format!("{d}/copyright {}", i * 7919).into_bytes());
        }
    }

    /// The layout fixpoint resolves listings through per-directory plans:
    /// a flat directory big enough for several runs and inode metablocks,
    /// a hard link (shares the source's inode) and a directory carrying
    /// xattrs all read back as written.
    #[test]
    fn layout_plans_resolve_runs_links_and_dirs() {
        let mut dev = MemoryBackend::new(16 * 1024 * 1024);
        let mut state = WriteState::new(DEFAULT_BLOCK_SIZE, Compression::Unknown(0));
        let n = 700;
        for i in 0..n {
            let body = format!("file {i}").into_bytes();
            let len = body.len() as u64;
            state
                .create_file(
                    &mut dev,
                    &format!("/flat/f{i:04}"),
                    FileSource::Reader {
                        reader: Box::new(std::io::Cursor::new(body)),
                        len,
                    },
                    EntryMeta::default(),
                    Vec::new(),
                )
                .unwrap();
        }
        state.create_hardlink("/flat/f0123", "/link").unwrap();
        state
            .create_dir(
                "/tagged/sub",
                EntryMeta {
                    uid: 1000,
                    gid: 100,
                    ..EntryMeta::default()
                },
                vec![Xattr {
                    key: "user.tag".into(),
                    value: b"dir".to_vec(),
                }],
            )
            .unwrap();
        state.flush(&mut dev).unwrap();

        let s = super::super::Squashfs::open(&mut dev).unwrap();
        let flat = s.list_path(&mut dev, "/flat").unwrap();
        assert_eq!(flat.len(), n);
        for (i, e) in flat.iter().enumerate() {
            assert_eq!(e.name, format!("f{i:04}"));
        }
        let root = s.list_path(&mut dev, "/").unwrap();
        let names: Vec<&str> = root.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["flat", "link", "tagged"]);
        let link = root.iter().find(|e| e.name == "link").unwrap();
        assert_eq!(link.inode, flat[123].inode);
        let tagged = s.list_path(&mut dev, "/tagged").unwrap();
        assert_eq!(tagged.len(), 1);
        assert_eq!(tagged[0].name, "sub");
        assert!(s.list_path(&mut dev, "/tagged/sub").unwrap().is_empty());
        for i in [0usize, 255, 256, 257, n - 1] {
            let mut r = s
                .open_file_reader(&mut dev, &format!("/flat/f{i:04}"))
                .unwrap();
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut r, &mut buf).unwrap();
            assert_eq!(buf, format!("file {i}").into_bytes());
        }
        let mut r = s.open_file_reader(&mut dev, "/link").unwrap();
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut r, &mut buf).unwrap();
        assert_eq!(buf, b"file 123");
    }

    /// Directory entry names are capped at 256 bytes on disk (the name_size
    /// field is stored as `len - 1` and the kernel enforces SQUASHFS_NAME_LEN).
    #[test]
    fn long_entry_name_is_rejected() {
        let mut dev = MemoryBackend::new(256 * 1024);
        let mut state = WriteState::new(DEFAULT_BLOCK_SIZE, Compression::Unknown(0));
        let long = "n".repeat(257);
        state
            .create_dir(&format!("/{long}"), EntryMeta::default(), Vec::new())
            .unwrap();
        assert!(matches!(
            state.flush(&mut dev),
            Err(crate::Error::InvalidArgument(_))
        ));
    }
}
