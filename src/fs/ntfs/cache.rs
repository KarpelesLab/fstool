//! Write-side caches kept on [`super::Ntfs`].
//!
//! * [`WriterRecordCache`] — fixed-up MFT records the writer has read or
//!   written, plus records whose update was deferred to the next flush
//!   (`set_attrs` while the volume already has unflushed state). It is
//!   write-through for every record write the writer performs, so a hit
//!   always equals what the device holds (or, for a dirty entry, what it
//!   will hold after the next flush).
//! * [`IndexBlockCache`] — fixed-up `$INDEX_ALLOCATION` (INDX) blocks
//!   keyed by device byte offset. Blocks the writer writes are stored
//!   as written; freed or re-zeroed cluster ranges are purged, and the
//!   journalled `open_file_rw` path (which patches INDX blocks behind the
//!   writer's back) clears the cache outright.
//!
//! Both are bounded, so a huge tree costs O(1) memory.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

/// Clean records kept by [`WriterRecordCache`] (1 KiB each, typically).
pub(super) const WRITER_CLEAN_RECORDS: usize = 4096;
/// Deferred (dirty) records held before they are written back early.
pub(super) const WRITER_DIRTY_RECORDS: usize = 4096;
/// Bytes of INDX blocks kept by [`IndexBlockCache`].
const INDEX_CACHE_BYTES: usize = 16 * 1024 * 1024;

/// One cached MFT record.
#[derive(Debug, Clone)]
pub(super) struct CachedRecord {
    /// Fixed-up (logical) record bytes.
    pub bytes: Vec<u8>,
    /// Update sequence number of the copy currently on the device.
    pub usn: u16,
}

/// Bounded cache of MFT records for the writer. See the module docs.
#[derive(Debug, Default)]
pub(super) struct WriterRecordCache {
    recs: HashMap<u64, CachedRecord>,
    /// Keys of records changed in memory but not yet written.
    dirty: BTreeSet<u64>,
    /// Insertion order of clean records; may hold stale keys (removed or
    /// since-dirtied records), which eviction skips.
    fifo: VecDeque<u64>,
}

impl WriterRecordCache {
    pub fn get(&self, rec: u64) -> Option<&CachedRecord> {
        self.recs.get(&rec)
    }

    /// `rec` holds a change not yet written to the device.
    pub fn is_dirty(&self, rec: u64) -> bool {
        self.dirty.contains(&rec)
    }

    pub fn has_dirty(&self) -> bool {
        !self.dirty.is_empty()
    }

    pub fn dirty_len(&self) -> usize {
        self.dirty.len()
    }

    fn clean_len(&self) -> usize {
        self.recs.len() - self.dirty.len()
    }

    /// Record that the device now holds `bytes` (fixed-up) with `usn`.
    /// Replaces any cached copy, dirty or not.
    pub fn put_clean(&mut self, rec: u64, bytes: Vec<u8>, usn: u16) {
        let was_dirty = self.dirty.remove(&rec);
        let is_new = self.recs.insert(rec, CachedRecord { bytes, usn }).is_none();
        if is_new || was_dirty {
            self.fifo.push_back(rec);
        }
        self.evict();
    }

    /// Replace record `rec`'s contents in memory only; the next
    /// [`Self::take_dirty`] hands it out for writing. `usn` is the USN of
    /// the copy currently on the device.
    pub fn put_dirty(&mut self, rec: u64, bytes: Vec<u8>, usn: u16) {
        self.recs.insert(rec, CachedRecord { bytes, usn });
        self.dirty.insert(rec);
    }

    /// Drop record `rec` (clean or dirty) from the cache.
    pub fn forget(&mut self, rec: u64) {
        self.recs.remove(&rec);
        self.dirty.remove(&rec);
    }

    /// Drop every clean record; dirty ones are kept (they are the only
    /// copy of a pending change).
    pub fn clear_clean(&mut self) {
        let dirty = &self.dirty;
        self.recs.retain(|k, _| dirty.contains(k));
        self.fifo.clear();
    }

    /// Hand out every dirty record in record-number order, marking each
    /// clean. The caller writes them; `usn` is still the on-device USN,
    /// so the caller bumps it and reports the new value through
    /// [`Self::set_usn`].
    pub fn take_dirty(&mut self) -> Vec<(u64, CachedRecord)> {
        let keys = std::mem::take(&mut self.dirty);
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            if let Some(r) = self.recs.get(&k) {
                out.push((k, r.clone()));
                self.fifo.push_back(k);
            }
        }
        self.evict();
        out
    }

    /// Update the on-device USN of a (now clean) cached record.
    pub fn set_usn(&mut self, rec: u64, usn: u16) {
        if let Some(r) = self.recs.get_mut(&rec) {
            r.usn = usn;
        }
    }

    fn evict(&mut self) {
        while self.clean_len() > WRITER_CLEAN_RECORDS {
            let Some(k) = self.fifo.pop_front() else {
                break;
            };
            if !self.dirty.contains(&k) {
                self.recs.remove(&k);
            }
        }
        // Stale keys pile up when records are forgotten / re-dirtied;
        // compact once the queue is well past the live clean count.
        if self.fifo.len() > 2 * WRITER_CLEAN_RECORDS + 64 {
            let mut seen = std::collections::HashSet::new();
            let (recs, dirty) = (&self.recs, &self.dirty);
            self.fifo
                .retain(|k| recs.contains_key(k) && !dirty.contains(k) && seen.insert(*k));
        }
    }
}

/// Bounded cache of fixed-up INDX blocks keyed by device byte offset.
#[derive(Debug, Default)]
pub(super) struct IndexBlockCache {
    blocks: BTreeMap<u64, Vec<u8>>,
    bytes: usize,
}

impl IndexBlockCache {
    /// The cached block at `off`, if it has exactly `len` bytes.
    pub fn get(&self, off: u64, len: usize) -> Option<&[u8]> {
        self.blocks
            .get(&off)
            .filter(|b| b.len() == len)
            .map(Vec::as_slice)
    }

    /// Remember that the device holds fixed-up block `bytes` at `off`.
    pub fn insert(&mut self, off: u64, bytes: Vec<u8>) {
        // Whatever overlapped this block is stale now.
        self.purge(off, bytes.len() as u64);
        if bytes.len() > INDEX_CACHE_BYTES {
            return;
        }
        // Crude but bounded: start over when full.
        if self.bytes + bytes.len() > INDEX_CACHE_BYTES {
            self.clear();
        }
        self.bytes += bytes.len();
        self.blocks.insert(off, bytes);
    }

    /// Drop every cached block overlapping `[off, off + len)`.
    pub fn purge(&mut self, off: u64, len: u64) {
        if self.blocks.is_empty() || len == 0 {
            return;
        }
        let end = off.saturating_add(len);
        // A block starting before `off` may still reach into the range;
        // index blocks are at most `MAX_RECORD_SIZE`.
        let lo = off.saturating_sub(u64::from(super::boot::MAX_RECORD_SIZE));
        let doomed: Vec<u64> = self
            .blocks
            .range(lo..end)
            .filter(|(k, v)| k.saturating_add(v.len() as u64) > off)
            .map(|(k, _)| *k)
            .collect();
        for k in doomed {
            if let Some(v) = self.blocks.remove(&k) {
                self.bytes -= v.len();
            }
        }
    }

    pub fn clear(&mut self) {
        self.blocks.clear();
        self.bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_cache_keeps_dirty_and_bounds_clean() {
        let mut c = WriterRecordCache::default();
        c.put_dirty(7, vec![7; 4], 3);
        for r in 100..100 + WRITER_CLEAN_RECORDS as u64 + 50 {
            c.put_clean(r, vec![1; 4], 1);
        }
        assert!(c.get(7).is_some(), "dirty record must never be evicted");
        assert!(c.get(100).is_none(), "oldest clean record evicted");
        assert!(c.get(100 + WRITER_CLEAN_RECORDS as u64 + 49).is_some());
        let d = c.take_dirty();
        assert_eq!(d.len(), 1);
        assert_eq!((d[0].0, d[0].1.usn), (7, 3));
        assert!(!c.has_dirty());
        c.clear_clean();
        assert!(c.get(7).is_none());
    }

    #[test]
    fn index_cache_purges_overlaps() {
        let mut c = IndexBlockCache::default();
        c.insert(4096, vec![1; 4096]);
        c.insert(8192, vec![2; 4096]);
        c.purge(6000, 10);
        assert!(c.get(4096, 4096).is_none());
        assert!(c.get(8192, 4096).is_some());
        assert!(c.get(8192, 1024).is_none(), "length must match");
        c.purge(12288, 4096);
        assert!(c.get(8192, 4096).is_some());
    }
}
