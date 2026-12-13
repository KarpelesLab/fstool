//! FAT32 modify-in-place: allocate clusters, insert/remove directory
//! entries, and prune cluster chains.
//!
//! Unlike the format-time writer in `mod.rs`, these operations work on an
//! [`Fat32`] that was opened from an existing image — they scan the FAT
//! for free clusters rather than handing them out from a sequential
//! counter, and they preserve directory-entry slack so an LFN run plus
//! its 8.3 entry land in consecutive slots as the spec requires.

use crate::io::Read;
#[cfg(feature = "std")]
use crate::path::Path;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::{DirLayout, Fat32, SECTOR, dir, table};
use crate::Result;
use crate::block::BlockDevice;

/// One child directory entry staged in [`Fat32`]'s directory-batch cache
/// instead of being written to the parent's cluster chain immediately.
/// `bytes` is the ready-to-write run of 32-byte slots (LFN + 8.3);
/// `name` / `first_cluster` / `is_dir` let path lookups resolve the
/// staged child as an in-memory overlay before it is serialized.
#[derive(Debug, Clone)]
pub(super) struct PendingEntry {
    pub(super) bytes: Vec<u8>,
    pub(super) name: String,
    pub(super) first_cluster: u32,
    pub(super) is_dir: bool,
}

/// What a directory's name index records about one child.
#[derive(Debug, Clone, Copy)]
pub(super) struct IndexedChild {
    /// First cluster — directories only (a file's can change under an
    /// open handle, so it is never cached; it reads as 0).
    pub(super) first_cluster: u32,
    pub(super) is_dir: bool,
    /// The key is the name a listing reports for this entry (its long
    /// name, or its short name when it has none) and the entry is not
    /// `.` / `..`. Path walks that match listing names only — the
    /// read-side resolvers — trust a hit only when this is set.
    pub(super) listed: bool,
}

/// One directory's names, built from a single scan of its slots and then
/// kept current as this session stages children into it. Replaces a
/// whole-directory read (and, for creates, a rebuild of the short-name
/// set) per path component per operation — which made copying a tree
/// into a volume quadratic in directory size.
#[derive(Debug, Default)]
pub(super) struct DirIndex {
    /// End of the last entry, including any pending batch. A retry after
    /// a partial append must start at the original slot.
    used: usize,
    /// Directory bytes, including growth reserved for the pending batch.
    capacity: usize,
    /// ASCII-lower-cased long and short names. When several entries
    /// answer to one key, the first in directory order wins — the one an
    /// on-disk scan would find.
    names: BTreeMap<String, IndexedChild>,
    /// Every 8.3 name in use, for generated-short-name uniqueness.
    shorts: BTreeSet<[u8; 11]>,
}

impl DirIndex {
    /// Record one entry. `long` is its assembled long name, if any.
    fn insert(&mut self, name_83: [u8; 11], short: &str, long: Option<&str>, child: IndexedChild) {
        let dot = short == "." || short == "..";
        let display = long.unwrap_or(short).to_ascii_lowercase();
        let short_key = short.to_ascii_lowercase();
        let short_key = (short_key != display).then_some(short_key);
        for key in [Some(display.clone()), short_key].into_iter().flatten() {
            let listed = !dot && key == display;
            self.names
                .entry(key)
                .or_insert(IndexedChild { listed, ..child });
        }
        self.shorts.insert(name_83);
    }

    /// Record a child staged this session (not yet on disk). Its 8.3
    /// entry is the last slot of its run.
    fn insert_staged(&mut self, e: &PendingEntry) {
        self.used += e.bytes.len();
        let Some(slot) = e.bytes.len().checked_sub(dir::ENTRY_SIZE) else {
            return;
        };
        let Some(decoded) = dir::DirEntry::decode(&e.bytes[slot..]) else {
            return;
        };
        self.insert(
            decoded.name_83,
            &decoded.short_name_string(),
            Some(&e.name),
            IndexedChild {
                first_cluster: if e.is_dir { e.first_cluster } else { 0 },
                is_dir: e.is_dir,
                listed: true,
            },
        );
    }

    /// Look `name` up, case-insensitively.
    pub(super) fn get(&self, name: &str) -> Option<IndexedChild> {
        self.names.get(&name.to_ascii_lowercase()).copied()
    }
}

/// Result of [`Fat32::find_entry`] — a directory's loaded byte buffer plus
/// the position of the named entry (and any preceding LFN run) within it.
pub(super) struct FoundEntry {
    /// Where the directory's slots live on the device.
    pub(super) layout: DirLayout,
    /// The whole directory, concatenated.
    pub(super) bytes: Vec<u8>,
    /// Byte offset of the first slot of the LFN run (== entry_pos if none).
    pub(super) run_start: usize,
    /// Byte offset of the 8.3 entry itself.
    pub(super) entry_pos: usize,
    /// Decoded 8.3 entry.
    pub(super) entry: dir::DirEntry,
}

impl Fat32 {
    // -- cluster allocation on opened volumes ----------------------------

    /// Allocate `n` free clusters by scanning the FAT, link them into one
    /// chain (last → EOC), and return the chain. Starts at the FSInfo
    /// `next_free` hint and wraps to cluster 2 if it hits the end.
    pub(super) fn alloc_free_clusters(&mut self, n: u32) -> Result<Vec<u32>> {
        if n == 0 {
            return Ok(Vec::new());
        }
        let clusters = self.boot.cluster_count();
        let mut found: Vec<u32> = Vec::with_capacity(n.min(clusters) as usize);
        // An out-of-range cursor (an opened volume starts with one past
        // the end) restarts the search at the first data cluster. Clamping
        // it to the *last* cluster instead handed that one out first and
        // then wrapped, splitting the session's first file in two.
        let mut cur = if (2..clusters + 2).contains(&self.next_free) {
            self.next_free
        } else {
            2
        };
        // Each cluster gets one visit, including across the wrap. We
        // record the chain only after the whole allocation succeeds, so
        // a second visit would count the same free cluster twice.
        for _ in 0..clusters {
            if cur >= clusters + 2 {
                cur = 2;
            }
            if self.fat.get(cur) == table::FREE {
                found.push(cur);
                if found.len() as u32 == n {
                    break;
                }
            }
            cur += 1;
        }
        if (found.len() as u32) < n {
            return Err(crate::Error::Unsupported(format!(
                "fat32: only {} free clusters available, need {n}",
                found.len()
            )));
        }
        for w in found.windows(2) {
            self.fat.set(w[0], w[1]);
        }
        let eoc = self.fat.eoc();
        self.fat.set(*found.last().unwrap(), eoc);
        // Hint the next search past the last cluster we just took.
        self.next_free = found.last().unwrap().saturating_add(1);
        Ok(found)
    }

    // -- directory-entry insertion / deletion ----------------------------

    /// Read the directory at `dir_cluster` as a flat byte buffer, together
    /// with the layout that maps positions in it back onto the device.
    fn read_dir_with_layout(
        &self,
        dev: &mut dyn BlockDevice,
        dir_cluster: u32,
    ) -> Result<(DirLayout, Vec<u8>)> {
        let layout = self.dir_layout(dir_cluster)?;
        let bytes = layout.read_all(dev)?;
        Ok((layout, bytes))
    }

    /// Insert `new_entries` (a run of 32-byte directory entries, ending
    /// with the 8.3 entry) into the directory at `dir_cluster`. Extends
    /// the directory's cluster chain if necessary — which the FAT12/16
    /// fixed root cannot do, so overflowing it fails instead.
    fn append_dir_entries(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_cluster: u32,
        new_entries: &[u8],
    ) -> Result<()> {
        let (mut layout, mut bytes) = self.read_dir_with_layout(dev, dir_cluster)?;
        let cb = self.cluster_bytes() as usize;
        let end = self.dir_index[&dir_cluster].used;
        let start = end - new_entries.len();
        let growth = end.saturating_sub(bytes.len()).div_ceil(cb) as u32;
        if growth != 0 {
            // Space was reserved before staging. The directory remains
            // extended if I/O fails, and the same batch retries in place.
            self.grow_dir(&mut layout, growth)?;
            self.dir_reserved -= growth;
            bytes.resize(layout.len(), 0);
        }
        bytes[start..end].copy_from_slice(new_entries);
        // The old terminator may have concealed stale slots. If we still
        // have room, terminate the new listing explicitly.
        let write_end = if end < bytes.len() {
            bytes[end] = 0;
            end + 1
        } else {
            end
        };
        layout.write_range(dev, &bytes, start, write_end)?;
        Ok(())
    }

    /// Locate the 8.3 entry whose long-or-short name equals `name` in the
    /// directory at `dir_cluster`. Returns the *byte position* of the 8.3
    /// entry within the directory's flat buffer, along with the position
    /// of the first slot of its preceding LFN run (== same position when
    /// there is no LFN run).
    pub(super) fn find_entry(
        &self,
        dev: &mut dyn BlockDevice,
        dir_cluster: u32,
        name: &str,
    ) -> Result<Option<FoundEntry>> {
        let (layout, bytes) = self.read_dir_with_layout(dev, dir_cluster)?;
        let mut lfn_start: Option<usize> = None;
        let mut lfn_run: Vec<dir::LfnFragment> = Vec::new();
        let mut i = 0;
        while i + dir::ENTRY_SIZE <= bytes.len() {
            let slot: &[u8; dir::ENTRY_SIZE] = (&bytes[i..i + dir::ENTRY_SIZE]).try_into().unwrap();
            match dir::classify_slot(slot) {
                dir::RawSlot::End => break,
                dir::RawSlot::Deleted => {
                    lfn_start = None;
                    lfn_run.clear();
                }
                dir::RawSlot::Lfn(frag) => {
                    if lfn_start.is_none() {
                        lfn_start = Some(i);
                    }
                    lfn_run.push(frag);
                }
                dir::RawSlot::ShortEntry(mut entry) => {
                    if entry.attr & dir::ATTR_VOLUME_ID != 0
                        && entry.attr & dir::ATTR_DIRECTORY == 0
                    {
                        lfn_start = None;
                        lfn_run.clear();
                        i += dir::ENTRY_SIZE;
                        continue;
                    }
                    entry.first_cluster = self.first_cluster_for_kind(entry.first_cluster);
                    let short = entry.short_name_string();
                    let long = dir::assemble_lfn(&lfn_run, &entry.name_83);
                    let matches_short = short.eq_ignore_ascii_case(name);
                    let matches_long = long
                        .as_deref()
                        .map(|l| l.eq_ignore_ascii_case(name))
                        .unwrap_or(false);
                    if matches_short || matches_long {
                        let run_start = lfn_start.unwrap_or(i);
                        return Ok(Some(FoundEntry {
                            layout,
                            bytes,
                            run_start,
                            entry_pos: i,
                            entry,
                        }));
                    }
                    lfn_start = None;
                    lfn_run.clear();
                }
            }
            i += dir::ENTRY_SIZE;
        }
        Ok(None)
    }

    /// Mark every slot in `[start_pos, end_pos_inclusive + ENTRY_SIZE)`
    /// as deleted (first byte 0xE5).
    fn mark_entries_deleted(
        &self,
        dev: &mut dyn BlockDevice,
        layout: &DirLayout,
        bytes: &mut [u8],
        start_pos: usize,
        end_pos: usize,
    ) -> Result<()> {
        let mut i = start_pos;
        while i <= end_pos {
            bytes[i] = 0xE5;
            i += dir::ENTRY_SIZE;
        }
        layout.write_range(dev, bytes, start_pos, end_pos + dir::ENTRY_SIZE)?;
        Ok(())
    }

    // -- public modify-in-place API --------------------------------------

    /// Add a regular file at `dest_path` populated from a host file. The
    /// parent directory must already exist; an existing entry at the same
    /// destination is an error.
    #[cfg(feature = "std")]
    pub fn add_file(
        &mut self,
        dev: &mut dyn BlockDevice,
        dest_path: &str,
        host_src: &Path,
    ) -> Result<()> {
        let md = std::fs::metadata(host_src)?;
        let size = md.len();
        let mtime = host_mtime_secs(&md);
        let mut file = std::fs::File::open(host_src)?;
        self.add_file_from_reader(dev, dest_path, &mut file, size, mtime)
    }

    /// Like `add_file` but pulls bytes from any [`Read`]
    /// instead of a host filesystem path. The reader must produce exactly
    /// `size` bytes; used by the repack path to stream content directly
    /// from another opened filesystem. `mtime` is Unix epoch seconds (`0`
    /// for none) and is stored in the directory entry's date/time fields.
    pub fn add_file_from_reader(
        &mut self,
        dev: &mut dyn BlockDevice,
        dest_path: &str,
        reader: &mut dyn Read,
        size: u64,
        mtime: u32,
    ) -> Result<()> {
        // The 8.3 entry stores the size in 32 bits; anything larger would
        // be recorded modulo 4 GiB.
        if size > u64::from(u32::MAX) {
            return Err(crate::Error::InvalidArgument(format!(
                "fat32: {dest_path:?} is {size} bytes; FAT files cannot exceed 4 GiB"
            )));
        }
        self.create_child(dev, dest_path, mtime, Some((reader, size as u32)))
    }

    /// Create a directory at `dest_path`. The parent must already exist.
    /// `mtime` is Unix epoch seconds (`0` for none).
    pub fn add_dir(
        &mut self,
        dev: &mut dyn BlockDevice,
        dest_path: &str,
        mtime: u32,
    ) -> Result<()> {
        self.create_child(dev, dest_path, mtime, None)
    }

    /// Hold the new chain only until the parent accepts its entry. An
    /// unpublished chain has no other owners, even after a partial copy.
    fn create_child(
        &mut self,
        dev: &mut dyn BlockDevice,
        dest_path: &str,
        mtime: u32,
        file: Option<(&mut dyn Read, u32)>,
    ) -> Result<()> {
        let (parent, leaf) = self.resolve_parent(dev, dest_path)?;
        validate_leaf_name(&leaf)?;
        if !self.scan_dir_for_create(dev, parent, &leaf)? {
            return Err(crate::Error::InvalidArgument(format!(
                "fat32: {dest_path:?} already exists"
            )));
        }
        let cb = self.cluster_bytes() as u32;
        let is_dir = file.is_none();
        let size = file.as_ref().map_or(0, |(_, len)| *len);
        let count = if is_dir { 1 } else { size.div_ceil(cb) };
        let hint = self.next_free;
        let chain = self.alloc_free_clusters(count)?;
        let first = chain.first().copied().unwrap_or(0);
        let result = (|| {
            let mut bytes = Vec::new();
            let attr = if is_dir {
                dir::ATTR_DIRECTORY
            } else {
                dir::ATTR_ARCHIVE
            };
            self.push_dir_entry(&mut bytes, &leaf, attr, first, size, mtime, parent)?;
            // Include all previously promised extensions in this check.
            // Otherwise a later file can consume the space needed to
            // publish an earlier child, leaving a batch impossible to flush.
            let ix = &self.dir_index[&parent];
            let need = bytes
                .len()
                .saturating_sub(ix.capacity.saturating_sub(ix.used));
            if need != 0 && self.is_fixed_root(parent) {
                return Err(self.fixed_root_full_err());
            }
            let growth = need.div_ceil(cb as usize) as u32;
            if self.dir_reserved + growth > self.count_free_clusters() {
                return Err(crate::Error::Unsupported(
                    "fat: no space for the parent directory".into(),
                ));
            }

            if let Some((reader, size)) = file {
                self.stream_into_chain(dev, reader, &chain, u64::from(size))?;
            } else {
                let mut body = Vec::with_capacity(cb as usize);
                body.extend_from_slice(&dot_entry(b".          ", first));
                let up = if parent == self.boot.root_cluster {
                    0
                } else {
                    parent
                };
                body.extend_from_slice(&dot_entry(b"..         ", up));
                body.resize(cb as usize, 0);
                dev.write_at(self.cluster_offset(first), &body)?;
            }
            self.stage_dir_entry(
                dev,
                parent,
                PendingEntry {
                    bytes,
                    name: leaf,
                    first_cluster: first,
                    is_dir,
                },
                growth,
            )
        })();
        if result.is_err() {
            for c in chain {
                self.fat.set(c, table::FREE);
            }
            self.next_free = hint;
        }
        result
    }

    /// Stage a child entry for `parent_cluster` instead of rewriting the
    /// parent's directory immediately. Serialized once on eviction or at
    /// flush; [`resolve_parent`](Self::resolve_parent) reads the batch as
    /// an overlay so staged children stay resolvable.
    fn stage_dir_entry(
        &mut self,
        dev: &mut dyn BlockDevice,
        parent_cluster: u32,
        entry: PendingEntry,
        growth: u32,
    ) -> Result<()> {
        if let Some((victim, entries)) = self.dir_batch.stage(parent_cluster, entry)
            && let Err(err) = self.serialize_one_dir(dev, victim, &entries)
        {
            // Eviction only occurs when staging the first child of a
            // new batch. Undo it before exposing the new name.
            self.dir_batch.take(&parent_cluster);
            self.restore_batch(victim, entries);
            return Err(err);
        }
        let entry = self
            .dir_batch
            .peek(&parent_cluster)
            .unwrap()
            .last()
            .unwrap();
        // Record the leaf name (ASCII-lowercased) in the per-parent index
        // so the duplicate check is O(1) instead of scanning the growing
        // batch, and its 8.3 name (the last slot of the run) so later
        // siblings can pick a short name that does not collide with it.
        self.pending_names
            .entry(parent_cluster)
            .or_default()
            .insert(entry.name.to_ascii_lowercase());
        if let Some(slot) = entry.bytes.len().checked_sub(dir::ENTRY_SIZE) {
            let mut short = [0u8; 11];
            short.copy_from_slice(&entry.bytes[slot..slot + 11]);
            self.pending_shorts
                .entry(parent_cluster)
                .or_default()
                .insert(short);
        }
        let cb = self.cluster_bytes() as usize;
        let ix = self.dir_index.get_mut(&parent_cluster).unwrap();
        ix.insert_staged(entry);
        ix.capacity += growth as usize * cb;
        self.dir_reserved += growth;
        Ok(())
    }

    /// Restore a batch removed by eviction or drain. Its name indexes
    /// and directory reservations are already in place.
    fn restore_batch(&mut self, parent: u32, entries: Vec<PendingEntry>) {
        for entry in entries {
            let victim = self.dir_batch.stage(parent, entry);
            debug_assert!(victim.is_none());
        }
    }

    /// Append a directory's whole pending batch to its cluster chain in
    /// one pass (one chain read, one growth check, one write run) instead
    /// of once per child.
    fn serialize_one_dir(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_cluster: u32,
        entries: &[PendingEntry],
    ) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut combined = Vec::new();
        for e in entries {
            combined.extend_from_slice(&e.bytes);
        }
        self.append_dir_entries(dev, dir_cluster, &combined)
    }

    /// Serialize every pending directory batch (at flush, or before a
    /// read path that consumes on-disk directory blocks).
    pub(super) fn flush_dir_batches(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        let mut batches = self.dir_batch.drain_all().into_iter();
        while let Some((parent, entries)) = batches.next() {
            if let Err(err) = self.serialize_one_dir(dev, parent, &entries) {
                self.restore_batch(parent, entries);
                for (dir, batch) in batches {
                    self.restore_batch(dir, batch);
                }
                return Err(err);
            }
        }
        Ok(())
    }

    /// Resolve a child of `dir_cluster` by name from the pending batch
    /// (staged but not yet written). Returns `(first_cluster, is_dir)`.
    fn pending_child(&self, dir_cluster: u32, name: &str) -> Option<(u32, bool)> {
        self.dir_batch
            .peek(&dir_cluster)?
            .iter()
            .find(|e| e.name.eq_ignore_ascii_case(name))
            .map(|e| (e.first_cluster, e.is_dir))
    }

    /// The name index of the directory at `dir_cluster`, scanning its
    /// slots once to build it on first use. Children staged in the
    /// directory's pending batch are folded in, so the index answers for
    /// on-disk and staged entries alike.
    pub(super) fn dir_index_of(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_cluster: u32,
    ) -> Result<&DirIndex> {
        if !self.dir_index.contains_key(&dir_cluster) {
            let bytes = self.read_dir_bytes(dev, dir_cluster)?;
            let mut ix = DirIndex {
                used: 0,
                capacity: bytes.len(),
                ..DirIndex::default()
            };
            let mut lfn_run: Vec<dir::LfnFragment> = Vec::new();
            for slot in bytes.as_chunks::<{ dir::ENTRY_SIZE }>().0 {
                if slot[0] == 0 {
                    break;
                }
                ix.used += dir::ENTRY_SIZE;
                match dir::classify_slot(slot) {
                    dir::RawSlot::End => break,
                    dir::RawSlot::Deleted => lfn_run.clear(),
                    dir::RawSlot::Lfn(frag) => lfn_run.push(frag),
                    dir::RawSlot::ShortEntry(entry) => {
                        if entry.attr & dir::ATTR_VOLUME_ID != 0
                            && entry.attr & dir::ATTR_DIRECTORY == 0
                        {
                            lfn_run.clear();
                            continue;
                        }
                        let is_dir = entry.attr & dir::ATTR_DIRECTORY != 0;
                        let first_cluster = if is_dir {
                            self.first_cluster_for_kind(entry.first_cluster)
                        } else {
                            0
                        };
                        let long = dir::assemble_lfn(&lfn_run, &entry.name_83);
                        lfn_run.clear();
                        ix.insert(
                            entry.name_83,
                            &entry.short_name_string(),
                            long.as_deref(),
                            IndexedChild {
                                first_cluster,
                                is_dir,
                                listed: false,
                            },
                        );
                    }
                }
            }
            if let Some(staged) = self.dir_batch.peek(&dir_cluster) {
                for e in staged {
                    ix.insert_staged(e);
                }
            }
            self.dir_index.insert(dir_cluster, ix);
        }
        Ok(&self.dir_index[&dir_cluster])
    }

    /// Forget the name index of `dir_cluster` — its slots changed in a way
    /// the index does not track (an entry was removed).
    pub(super) fn drop_dir_index(&mut self, dir_cluster: u32) {
        self.dir_index.remove(&dir_cluster);
    }

    /// Whether `name` is free to create under `dir_cluster`: `false` if it
    /// already exists, on disk or staged. Answered from the directory's
    /// name index, which [`push_dir_entry`](Self::push_dir_entry) then
    /// consults for the 8.3 names already in use.
    fn scan_dir_for_create(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_cluster: u32,
        name: &str,
    ) -> Result<bool> {
        // O(1) check against the per-parent name index — covers both
        // currently-pending entries and any already serialised in this
        // session (`pending_names` only shrinks on `remove`).
        if let Some(set) = self.pending_names.get(&dir_cluster)
            && set.contains(&name.to_ascii_lowercase())
        {
            return Ok(false);
        }
        Ok(self.dir_index_of(dev, dir_cluster)?.get(name).is_none())
    }

    /// Pick the 8.3 name for `name`: the name itself when it already is a
    /// valid upper-case 8.3 name, otherwise a generated `FTxxxxxx` name
    /// that is unique among `taken` (the directory's existing short
    /// names). The sequence starts at the entry's first cluster — unique
    /// volume-wide — or, for an entry with no cluster (an empty file), at
    /// a hash of the long name, and probes upward until it is free.
    #[cfg(test)]
    pub(super) fn unique_short_name(
        &self,
        name: &str,
        first_cluster: u32,
        taken: &BTreeSet<[u8; 11]>,
    ) -> Result<([u8; 11], bool)> {
        self.unique_short_name_by(name, first_cluster, |c| taken.contains(c))
    }

    /// [`unique_short_name`](Self::unique_short_name) against any
    /// membership test.
    fn unique_short_name_by(
        &self,
        name: &str,
        first_cluster: u32,
        is_taken: impl Fn(&[u8; 11]) -> bool,
    ) -> Result<([u8; 11], bool)> {
        let upper = name.to_ascii_uppercase();
        if dir::is_valid_83(&upper) {
            return Ok((dir::pack_83(&upper), upper != name));
        }
        let seed = if first_cluster >= 2 {
            first_cluster
        } else {
            dir::short_name_seed(name)
        };
        // The generated form carries 24 bits of sequence; a full sweep is
        // the hard bound on the probe.
        for k in 0..(1u32 << 24) {
            let candidate = dir::generate_83(name, seed.wrapping_add(k));
            if !is_taken(&candidate) {
                return Ok((candidate, true));
            }
        }
        Err(crate::Error::InvalidArgument(format!(
            "fat32: no free 8.3 name for {name:?} in its directory"
        )))
    }

    /// Remove a file, or an empty directory, at `path`. Returns
    /// [`crate::Error::InvalidArgument`] for a non-empty directory.
    pub fn remove(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<()> {
        // The splice + emptiness check below read on-disk directory
        // blocks; serialize all staged entries first so they are present.
        self.flush_dir_batches(dev)?;
        let (parent_cluster, leaf) = self.resolve_parent(dev, path)?;
        let Some(FoundEntry {
            layout,
            mut bytes,
            run_start,
            entry_pos,
            entry,
        }) = self.find_entry(dev, parent_cluster, &leaf)?
        else {
            return Err(crate::Error::InvalidArgument(format!(
                "fat32: {path:?} not found"
            )));
        };
        // Disallow removing "." / "..".
        let short = entry.short_name_string();
        if short == "." || short == ".." {
            return Err(crate::Error::InvalidArgument(
                "fat32: cannot remove . or ..".into(),
            ));
        }
        if entry.attr & dir::ATTR_DIRECTORY != 0 {
            // Empty-dir check: only "." and ".." entries beyond which all
            // slots are free or end-of-dir.
            if entry.first_cluster < 2 {
                return Err(crate::Error::InvalidImage(
                    "fat32: directory entry has no cluster".into(),
                ));
            }
            let listed = self.list_path_by_cluster(dev, entry.first_cluster)?;
            if !listed.is_empty() {
                return Err(crate::Error::InvalidArgument(format!(
                    "fat32: directory {path:?} is not empty"
                )));
            }
        }
        // Validate the entire chain first, but never release it if the
        // parent write fails. Its entry might still be live.
        let chain = if entry.first_cluster >= 2 {
            self.chain_of(entry.first_cluster)?
        } else {
            Vec::new()
        };
        self.mark_entries_deleted(dev, &layout, &mut bytes, run_start, entry_pos)?;
        for cluster in chain {
            self.fat.set(cluster, table::FREE);
        }
        // The parent lost a name; a removed directory's cluster is free
        // for reuse. Neither index may answer for what is gone.
        self.drop_dir_index(parent_cluster);
        if entry.attr & dir::ATTR_DIRECTORY != 0 {
            self.drop_dir_index(entry.first_cluster);
        }
        // The name is gone from disk; forget it in the session indexes so
        // it can be created again.
        if let Some(set) = self.pending_names.get_mut(&parent_cluster) {
            set.remove(&leaf.to_ascii_lowercase());
        }
        if let Some(set) = self.pending_shorts.get_mut(&parent_cluster) {
            set.remove(&entry.name_83);
        }
        Ok(())
    }

    /// Patch only the requested fields of the 8.3 slot. Re-encoding a
    /// decoded entry would overwrite its creation and access timestamps.
    pub(super) fn set_entry_attrs(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        read_only: Option<bool>,
        mtime: Option<u32>,
    ) -> Result<()> {
        // The lookup below reads on-disk directory blocks; serialize any
        // staged entries first so a just-created file is locatable.
        self.flush_dir_batches(dev)?;
        let (parent_cluster, leaf) = self.resolve_parent(dev, path)?;
        let Some(FoundEntry {
            layout,
            mut bytes,
            entry_pos,
            ..
        }) = self.find_entry(dev, parent_cluster, &leaf)?
        else {
            return Err(crate::Error::InvalidArgument(format!(
                "fat32: {path:?} not found"
            )));
        };
        let slot: &mut [u8; dir::ENTRY_SIZE] = (&mut bytes[entry_pos..entry_pos + dir::ENTRY_SIZE])
            .try_into()
            .unwrap();
        let before = *slot;
        if let Some(read_only) = read_only {
            if read_only {
                slot[11] |= dir::ATTR_READ_ONLY;
            } else {
                slot[11] &= !dir::ATTR_READ_ONLY;
            }
        }
        if let Some(mtime) = mtime {
            let (date, time) = dir::unix_to_dos_datetime(mtime);
            slot[22..24].copy_from_slice(&time.to_le_bytes());
            slot[24..26].copy_from_slice(&date.to_le_bytes());
        }
        if *slot != before {
            layout.write_range(dev, &bytes, entry_pos, entry_pos + dir::ENTRY_SIZE)?;
        }
        Ok(())
    }

    /// Split `path` into (parent_dir_cluster, leaf_name). Errors if the
    /// path is `/` or if the parent doesn't exist.
    pub(super) fn resolve_parent(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<(u32, String)> {
        let parts: Vec<&str> = path
            .split(['/', '\\'])
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        let (last, prefix) = parts.split_last().ok_or_else(|| {
            crate::Error::InvalidArgument("fat32: cannot operate on root \"/\"".into())
        })?;
        let mut cluster = self.boot.root_cluster;
        for part in prefix {
            // On-disk entry, or one still staged in this directory's batch
            // (created this session, not yet serialized).
            let (first_cluster, is_dir) = match self.dir_index_of(dev, cluster)?.get(part) {
                Some(child) => (child.first_cluster, child.is_dir),
                None => self.pending_child(cluster, part).ok_or_else(|| {
                    crate::Error::InvalidArgument(format!(
                        "fat32: parent {part:?} of {path:?} does not exist"
                    ))
                })?,
            };
            if !is_dir {
                return Err(crate::Error::InvalidArgument(format!(
                    "fat32: {part:?} is not a directory"
                )));
            }
            cluster = if first_cluster == 0 {
                self.boot.root_cluster
            } else {
                first_cluster
            };
        }
        Ok((cluster, (*last).to_string()))
    }

    /// List a directory by its starting cluster, returning generic entries.
    /// Wraps [`Fat32::list_cluster`](super::Fat32) so [`remove`] can run an
    /// empty-dir check without going through the path resolver.
    fn list_path_by_cluster(
        &self,
        dev: &mut dyn BlockDevice,
        dir_cluster: u32,
    ) -> Result<Vec<crate::fs::DirEntry>> {
        self.list_cluster(dev, dir_cluster)
    }

    /// Append a "long-name-aware" directory entry run (LFN fragments + 8.3
    /// entry) for `name` into `entries`. A generated 8.3 name must not
    /// collide with one already in use in `dir_cluster` — on disk (its name
    /// index, built by [`scan_dir_for_create`](Self::scan_dir_for_create))
    /// or staged this session.
    #[allow(clippy::too_many_arguments)]
    fn push_dir_entry(
        &self,
        entries: &mut Vec<u8>,
        name: &str,
        attr: u8,
        first_cluster: u32,
        file_size: u32,
        mtime: u32,
        dir_cluster: u32,
    ) -> Result<()> {
        let on_disk = self.dir_index.get(&dir_cluster).map(|ix| &ix.shorts);
        let staged = self.pending_shorts.get(&dir_cluster);
        let (name_83, need_lfn) = self.unique_short_name_by(name, first_cluster, |c| {
            on_disk.is_some_and(|s| s.contains(c)) || staged.is_some_and(|s| s.contains(c))
        })?;
        if need_lfn {
            let csum = dir::lfn_checksum(&name_83);
            for frag in dir::encode_lfn_run(name, csum) {
                entries.extend_from_slice(&frag);
            }
        }
        let entry = dir::DirEntry {
            name_83,
            attr,
            first_cluster,
            file_size,
            mtime,
            nt_flags: 0,
        };
        entries.extend_from_slice(&entry.encode());
        Ok(())
    }
}

/// Longest file name VFAT can store: 255 UTF-16 code units (20 LFN
/// slots of 13 characters, minus the terminator).
pub const MAX_NAME_UNITS: usize = 255;

/// Reject a leaf name the on-disk LFN run cannot represent.
fn validate_leaf_name(leaf: &str) -> Result<()> {
    let units = leaf.encode_utf16().count();
    if units > MAX_NAME_UNITS {
        return Err(crate::Error::InvalidArgument(format!(
            "fat32: name {leaf:?} is {units} UTF-16 units; the limit is {MAX_NAME_UNITS}"
        )));
    }
    Ok(())
}

fn dot_entry(name_83: &[u8; 11], cluster: u32) -> [u8; dir::ENTRY_SIZE] {
    dir::DirEntry {
        name_83: *name_83,
        attr: dir::ATTR_DIRECTORY,
        first_cluster: cluster,
        file_size: 0,
        mtime: 0,
        nt_flags: 0,
    }
    .encode()
}

/// Host file modification time as Unix epoch seconds, or `0` if unavailable
/// (or before the epoch). Portable across platforms via `Metadata::modified`.
#[cfg(feature = "std")]
pub(super) fn host_mtime_secs(md: &std::fs::Metadata) -> u32 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_secs().min(u64::from(u32::MAX)) as u32)
        .unwrap_or(0)
}

// `cluster_offset` and `cluster_bytes` are on the parent impl; export them
// here via re-import so the helpers above can call them through `self`.
#[allow(dead_code)]
const _: u32 = SECTOR; // keep the import used

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;
    use crate::fs::fat::{FatFormatOpts, FatKind};

    #[test]
    fn allocation_counts_each_free_cluster_once_across_wrap() {
        let opts = FatFormatOpts {
            kind: FatKind::Fat12,
            total_sectors: 2880,
            ..Default::default()
        };
        let mut dev = MemoryBackend::new(2880 * 512);
        let mut fs = Fat32::format(&mut dev, &opts).unwrap();
        let last = fs.boot.cluster_count() + 1;
        let eoc = fs.fat.eoc();
        for c in 3..last {
            fs.fat.set(c, eoc);
        }
        fs.next_free = last;

        // Only the last and first data clusters are free. An unsuccessful
        // request must preserve both, including the original search hint.
        assert!(fs.alloc_free_clusters(3).is_err());
        assert_eq!(fs.next_free, last);
        assert_eq!(fs.fat.get(last), table::FREE);
        assert_eq!(fs.fat.get(2), table::FREE);
        assert_eq!(fs.alloc_free_clusters(2).unwrap(), [last, 2]);
        assert_eq!(fs.fat.get(last), 2);
        assert_eq!(fs.fat.get(2), eoc);
    }
}
