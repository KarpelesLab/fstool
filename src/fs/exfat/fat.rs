//! exFAT File Allocation Table — 32-bit entries.
//!
//! Each entry maps a cluster number to either the next cluster in its
//! chain or to one of three sentinels:
//!
//! ```text
//!     0x00000000   FREE         cluster is unallocated
//!     0xFFFFFFF7   BAD          cluster is marked defective
//!     0xFFFFFFFF   EOC          end-of-chain marker
//!     other        NEXT(value)  follow to cluster `value`
//! ```
//!
//! Entries 0 and 1 are reserved: entry 0 holds 0xFFFFFFF8 | media (commonly
//! 0xFFFFFFF8), entry 1 is the end-of-chain value 0xFFFFFFFF. The "no FAT
//! chain" bit in a StreamExtension entry means a file's clusters are stored
//! contiguously and the FAT entries are not required to be valid — the
//! reader must follow the contiguous run instead of the FAT.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

// The sentinels and the classifier live in `super::layout`, shared with
// the allocator-free driver.
/// Bad-cluster marker.
pub use super::layout::FAT_BAD as BAD;
/// End-of-chain marker.
pub use super::layout::FAT_EOC as EOC;
/// Free cluster.
pub use super::layout::FAT_FREE as FREE;
pub use super::layout::{FatEntry, classify};

/// An in-memory copy of (the part of) the FAT we need to walk chains.
///
/// `entries.len()` may exceed `cluster_count + 2` because the FAT is
/// allocated in whole sectors; only indices `[0, cluster_count + 2)` are
/// meaningful (the rest are typically zero).
#[derive(Debug, Clone)]
pub struct Fat {
    entries: Vec<u32>,
    /// One bit per [`DIRTY_GRANULE`]-byte block of the encoded table, set
    /// when an entry in it changed since [`Fat::mark_clean`]. Lets a flush
    /// rewrite only the sectors an operation touched.
    dirty: Vec<u64>,
    /// Every byte needs writing (a fresh table never written whole).
    all_dirty: bool,
}

/// Granularity of [`Fat`]'s dirty tracking, in bytes of the encoded table.
pub(crate) const DIRTY_GRANULE: usize = 512;

/// Words of dirty bitmap covering `entries` 32-bit entries.
fn dirty_words(entries: usize) -> usize {
    (entries * 4).div_ceil(DIRTY_GRANULE).div_ceil(64)
}

impl Fat {
    /// Decode a byte image of one FAT copy.
    pub fn decode(bytes: &[u8]) -> Self {
        let entries = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| u32::from_le_bytes(c))
            .collect::<Vec<u32>>();
        Self {
            dirty: vec![0; dirty_words(entries.len())],
            entries,
            all_dirty: false,
        }
    }

    /// Build a fresh FAT with `capacity` 32-bit entries. Entry 0 is set to
    /// the media descriptor (0xFFFFFFF8) and entry 1 to EOC, per the spec.
    /// All other entries are FREE.
    pub fn new_blank(capacity: usize) -> Self {
        assert!(capacity >= 2, "FAT must hold at least two reserved entries");
        let mut entries = vec![FREE; capacity];
        entries[0] = 0xFFFF_FFF8;
        entries[1] = EOC;
        Self {
            dirty: vec![0; dirty_words(capacity)],
            entries,
            all_dirty: true,
        }
    }

    /// Record that the table on disk now matches this one.
    pub(crate) fn mark_clean(&mut self) {
        self.all_dirty = false;
        self.dirty.fill(0);
    }

    /// The byte ranges of the encoded table, clipped to `limit` bytes,
    /// that changed since [`Fat::mark_clean`]: sorted, coalesced
    /// `[start, end)` pairs. All of `[0, limit)` for a fresh table.
    pub(crate) fn dirty_byte_ranges(&self, limit: usize) -> Vec<(usize, usize)> {
        if self.all_dirty {
            return if limit > 0 {
                vec![(0, limit)]
            } else {
                Vec::new()
            };
        }
        let mut out: Vec<(usize, usize)> = Vec::new();
        for (wi, &word) in self.dirty.iter().enumerate() {
            let mut w = word;
            while w != 0 {
                let bit = w.trailing_zeros() as usize;
                w &= w - 1;
                let start = (wi * 64 + bit) * DIRTY_GRANULE;
                if start >= limit {
                    return out;
                }
                let end = (start + DIRTY_GRANULE).min(limit);
                match out.last_mut() {
                    Some(last) if last.1 == start => last.1 = end,
                    _ => out.push((start, end)),
                }
            }
        }
        out
    }

    /// Bytes `[start, end)` of the encoded table — what `encode()` holds
    /// there, zero past its end — without encoding the rest.
    pub(crate) fn encode_range(&self, start: usize, end: usize) -> Vec<u8> {
        let start = start.min(end);
        let mut out = vec![0u8; end - start];
        let first = start / 4;
        let last = end.div_ceil(4).min(self.entries.len());
        for (i, e) in self.entries.iter().enumerate().take(last).skip(first) {
            for (k, &b) in e.to_le_bytes().iter().enumerate() {
                let at = i * 4 + k;
                if at >= start && at < end {
                    out[at - start] = b;
                }
            }
        }
        out
    }

    /// Serialise the FAT to a byte vector exactly `entries.len() * 4` bytes long.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.entries.len() * 4);
        for e in &self.entries {
            out.extend_from_slice(&e.to_le_bytes());
        }
        out
    }

    /// Raw 32-bit entry for `cluster`.
    pub fn raw(&self, cluster: u32) -> Option<u32> {
        self.entries.get(cluster as usize).copied()
    }

    /// Set the raw 32-bit value of `cluster`.
    pub fn set_raw(&mut self, cluster: u32, value: u32) {
        if let Some(slot) = self.entries.get_mut(cluster as usize)
            && *slot != value
        {
            *slot = value;
            let g = cluster as usize * 4 / DIRTY_GRANULE;
            if let Some(word) = self.dirty.get_mut(g / 64) {
                *word |= 1 << (g % 64);
            }
        }
    }

    /// Classified entry for `cluster`.
    pub fn get(&self, cluster: u32) -> Option<FatEntry> {
        self.raw(cluster).map(classify)
    }

    /// Number of entries the in-memory FAT holds (including the two
    /// reserved low entries).
    pub fn capacity(&self) -> usize {
        self.entries.len()
    }

    /// Walk the cluster chain starting at `start` and return every cluster
    /// in order. Stops at an EOC marker. Errors on out-of-range, FREE-in-
    /// chain, BAD-in-chain, or a chain that exceeds the volume's cluster
    /// count (loop guard).
    ///
    /// `cluster_count` is the volume's true ClusterCount: valid data
    /// clusters live in `[2, cluster_count + 2)`. The in-memory FAT is
    /// allocated in whole sectors and may hold more entries than that, so
    /// the chain walk must bound itself by `cluster_count` rather than by
    /// `entries.len()` — otherwise a malformed FAT can drive a chain (and
    /// the buffer subsequently allocated from `chain.len()`) far past the
    /// real volume size.
    pub fn chain(&self, start: u32, cluster_count: u32) -> crate::Result<Vec<u32>> {
        let max_cluster = (cluster_count as usize) + 2;
        let bound = max_cluster.min(self.entries.len());
        let mut out = Vec::new();
        let mut cur = start;
        loop {
            if cur < 2 || (cur as usize) >= bound {
                return Err(crate::Error::InvalidImage(format!(
                    "exfat: cluster {cur} out of range while walking a chain"
                )));
            }
            if out.len() > cluster_count as usize {
                return Err(crate::Error::InvalidImage(
                    "exfat: cluster chain loops".into(),
                ));
            }
            out.push(cur);
            match classify(self.entries[cur as usize]) {
                FatEntry::Eoc => return Ok(out),
                FatEntry::Free => {
                    return Err(crate::Error::InvalidImage(
                        "exfat: cluster chain hits a FREE entry".into(),
                    ));
                }
                FatEntry::Bad => {
                    return Err(crate::Error::InvalidImage(
                        "exfat: cluster chain hits a BAD entry".into(),
                    ));
                }
                FatEntry::Next(n) => cur = n,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_known_values() {
        assert_eq!(classify(0), FatEntry::Free);
        assert_eq!(classify(0xFFFF_FFF7), FatEntry::Bad);
        assert_eq!(classify(0xFFFF_FFFF), FatEntry::Eoc);
        assert_eq!(classify(7), FatEntry::Next(7));
    }

    /// Build an in-memory FAT for `entries` 32-bit values.
    fn build(entries: &[u32]) -> Fat {
        let mut bytes = Vec::with_capacity(entries.len() * 4);
        for e in entries {
            bytes.extend_from_slice(&e.to_le_bytes());
        }
        Fat::decode(&bytes)
    }

    #[test]
    fn chain_walks_to_eoc() {
        // [0]=media, [1]=EOC, [2]→3, [3]→5, [4]=FREE, [5]=EOC.
        let fat = build(&[0xFFFF_FFF8, 0xFFFF_FFFF, 3, 5, FREE, EOC]);
        // 6 entries → 4 data clusters (indices 2..=5).
        assert_eq!(fat.chain(2, 4).unwrap(), vec![2, 3, 5]);
    }

    #[test]
    fn chain_rejects_free_break() {
        let fat = build(&[0xFFFF_FFF8, EOC, 3, FREE]);
        assert!(fat.chain(2, 2).is_err());
    }

    #[test]
    fn chain_rejects_bad_in_chain() {
        let fat = build(&[0xFFFF_FFF8, EOC, 3, BAD]);
        assert!(fat.chain(2, 2).is_err());
    }

    #[test]
    fn chain_rejects_out_of_range_start() {
        let fat = build(&[0xFFFF_FFF8, EOC, EOC]);
        // cluster 5 is past capacity.
        assert!(fat.chain(5, 1).is_err());
        // cluster 1 is reserved and not a valid start.
        assert!(fat.chain(1, 1).is_err());
    }
}
