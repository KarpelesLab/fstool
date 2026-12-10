//! The FAT itself — the cluster allocation table.
//!
//! A FAT is an array of entries indexed by cluster number; each entry holds
//! the *next* cluster in that file's chain, an end-of-chain marker, or 0 for
//! a free cluster. The entry *width* is what the three FAT flavours differ
//! in — 12, 16 or 32 bits ([`FatKind`]) — and it is derived from the volume's
//! data-cluster count, not from any on-disk name.
//!
//! FAT32 entries occupy 4 bytes each but only the low 28 bits are
//! meaningful; the top 4 are reserved. FAT16 entries are a plain
//! little-endian `u16`. FAT12 entries are packed 1.5 bytes each — two
//! consecutive entries share three bytes — which is why this module keeps
//! the table as normalised `u32`s in memory and only packs on
//! [`Fat::encode`].
//!
//! Entries 0 and 1 are reserved: entry 0 holds the media byte in its low
//! 8 bits with the rest set, entry 1 is the end-of-chain value and (on
//! FAT16/FAT32) also carries the "volume clean" / "no hard error" status
//! bits.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

/// A free cluster. Same value for every FAT width.
pub const FREE: u32 = 0;

/// Which entry width — and therefore which FAT flavour — a volume uses.
///
/// Defined by the allocation-free core so both halves of this backend
/// speak the same type; re-exported here because that is where the
/// hosted code has always named it.
pub use crate::fs::fat::FatKind;

/// An in-memory FAT, normalised to one `u32` per entry regardless of the
/// on-disk width. `entries.len()` is the table's full entry capacity (as
/// many entries as the on-disk FAT's byte length holds); only indices
/// `0..cluster_count + 2` correspond to real clusters.
#[derive(Debug, Clone)]
pub struct Fat {
    kind: FatKind,
    /// On-disk byte length of one FAT copy. Kept so `encode` reproduces
    /// exactly the region the volume reserves — for FAT12 the entry count
    /// alone doesn't determine it.
    byte_len: usize,
    entries: Vec<u32>,
    /// True when an entry changed since the table was last written (or
    /// since it was built — a fresh table has never been written).
    dirty: bool,
    /// The whole table needs writing (a fresh table that was never on
    /// disk). When false, only the sectors flagged in `dirty_sectors`
    /// differ from what is on disk.
    all_dirty: bool,
    /// One bit per [`DIRTY_GRANULE`]-byte block of the encoded table: set
    /// when an entry stored in that block changed since the last write.
    /// Lets a flush rewrite the few sectors an operation touched instead
    /// of the whole table (32 MiB per copy on a large FAT32 volume).
    dirty_sectors: Vec<u64>,
    /// Cached count of free entries in `[2, limit)`, kept current by
    /// [`Fat::set`] once computed, so FSInfo's free count does not cost a
    /// sweep of the whole table on every flush.
    free_cache: Option<FreeCache>,
}

/// Size of the blocks [`Fat`] tracks dirtiness in: one 512-byte sector.
pub(crate) const DIRTY_GRANULE: usize = 512;

#[derive(Debug, Clone, Copy)]
struct FreeCache {
    limit: u32,
    count: u32,
}

impl Fat {
    /// A fresh FAT occupying `byte_len` on-disk bytes, all clusters free,
    /// with the two reserved entries (0 and 1) initialised for `media`.
    pub fn new(kind: FatKind, byte_len: usize, media: u8) -> Self {
        let capacity = kind.entries_in(byte_len).max(2);
        let mut entries = vec![FREE; capacity];
        entries[0] = (0xFFFF_FF00 | media as u32) & kind.entry_mask();
        entries[1] = kind.eoc();
        Self {
            kind,
            byte_len,
            entries,
            dirty: true,
            all_dirty: true,
            dirty_sectors: vec![0; byte_len.div_ceil(DIRTY_GRANULE).div_ceil(64)],
            free_cache: None,
        }
    }

    /// Whether an entry changed since [`Fat::mark_clean`] (or since a
    /// fresh table was built).
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Record that the table has been written out as it is now.
    pub fn mark_clean(&mut self) {
        self.dirty = false;
        self.all_dirty = false;
        self.dirty_sectors.fill(0);
    }

    /// Flag the granule holding byte `at` of the encoded table as dirty.
    fn mark_byte_dirty(&mut self, at: usize) {
        let g = at / DIRTY_GRANULE;
        if let Some(word) = self.dirty_sectors.get_mut(g / 64) {
            *word |= 1 << (g % 64);
        }
    }

    /// The byte ranges of the encoded table that changed since the last
    /// [`Fat::mark_clean`], as sorted, non-overlapping, coalesced
    /// `[start, end)` pairs. The whole table when it was never written.
    pub(crate) fn dirty_byte_ranges(&self) -> Vec<(usize, usize)> {
        if !self.dirty {
            return Vec::new();
        }
        if self.all_dirty {
            return vec![(0, self.byte_len)];
        }
        let mut out: Vec<(usize, usize)> = Vec::new();
        for (wi, &word) in self.dirty_sectors.iter().enumerate() {
            let mut w = word;
            while w != 0 {
                let bit = w.trailing_zeros() as usize;
                w &= w - 1;
                let start = (wi * 64 + bit) * DIRTY_GRANULE;
                if start >= self.byte_len {
                    break;
                }
                let end = (start + DIRTY_GRANULE).min(self.byte_len);
                match out.last_mut() {
                    Some(last) if last.1 == start => last.1 = end,
                    _ => out.push((start, end)),
                }
            }
        }
        out
    }

    /// Encode the byte range `[start, end)` of the on-disk image of one
    /// FAT copy — the same bytes `encode()[start..end]` would hold,
    /// without materialising the rest of the table.
    pub(crate) fn encode_range(&self, start: usize, end: usize) -> Vec<u8> {
        let end = end.min(self.byte_len);
        let start = start.min(end);
        match self.kind {
            // FAT12 packs entries across byte (and sector) boundaries,
            // and its table is at most a few KiB: slice a full encode.
            FatKind::Fat12 => self.encode()[start..end].to_vec(),
            FatKind::Fat16 | FatKind::Fat32 => {
                let width = if self.kind == FatKind::Fat16 { 2 } else { 4 };
                let mut out = vec![0u8; end - start];
                let first = start / width;
                let last = end.div_ceil(width).min(self.entries.len());
                for (i, e) in self.entries.iter().enumerate().take(last).skip(first) {
                    let bytes = e.to_le_bytes();
                    for (k, &b) in bytes[..width].iter().enumerate() {
                        let at = i * width + k;
                        if at >= start && at < end {
                            out[at - start] = b;
                        }
                    }
                }
                out
            }
        }
    }

    /// Number of free entries among clusters `[2, limit)`. Computed once,
    /// then maintained incrementally by [`Fat::set`].
    pub(crate) fn free_count(&mut self, limit: u32) -> u32 {
        if let Some(c) = self.free_cache
            && c.limit == limit
        {
            return c.count;
        }
        let mask = self.kind.entry_mask();
        let hi = (limit as usize).min(self.entries.len());
        let mut count = 0u32;
        if hi > 2 {
            for &e in &self.entries[2..hi] {
                if e & mask == FREE {
                    count += 1;
                }
            }
        }
        // Clusters past the table read as "bad", never free.
        self.free_cache = Some(FreeCache { limit, count });
        count
    }

    /// The entry width this table was built for.
    pub fn kind(&self) -> FatKind {
        self.kind
    }

    /// Total entry capacity.
    pub fn capacity(&self) -> usize {
        self.entries.len()
    }

    /// The end-of-chain value for this table's width.
    pub fn eoc(&self) -> u32 {
        self.kind.eoc()
    }

    /// Whether `value` marks the end of a cluster chain at this width.
    pub fn is_eoc(&self, value: u32) -> bool {
        self.kind.is_eoc(value)
    }

    /// Read the entry for `cluster`.
    ///
    /// A cluster past the table's capacity reads as the bad-cluster
    /// marker: never free (so the allocator won't hand it out) and never
    /// end-of-chain (so a chain walk reports it instead of stopping
    /// quietly). `BootSector::decode` guarantees the table covers every
    /// real cluster, so this only fires on a corrupt cluster number.
    pub fn get(&self, cluster: u32) -> u32 {
        match self.entries.get(cluster as usize) {
            Some(&e) => e & self.kind.entry_mask(),
            None => self.kind.bad_cluster(),
        }
    }

    /// Set the entry for `cluster`. Only the meaningful bits are stored;
    /// on FAT32 the reserved top 4 bits are kept zero. A cluster past the
    /// table's capacity is ignored rather than panicking.
    pub fn set(&mut self, cluster: u32, value: u32) {
        let mask = self.kind.entry_mask();
        if let Some(slot) = self.entries.get_mut(cluster as usize) {
            let value = value & mask;
            if *slot != value {
                let was_free = *slot & mask == FREE;
                *slot = value;
                self.dirty = true;
                let i = cluster as usize;
                match self.kind {
                    FatKind::Fat12 => {
                        // 1.5 bytes: the entry can straddle two sectors.
                        let at = i * 3 / 2;
                        self.mark_byte_dirty(at);
                        self.mark_byte_dirty(at + 1);
                    }
                    FatKind::Fat16 => self.mark_byte_dirty(i * 2),
                    FatKind::Fat32 => self.mark_byte_dirty(i * 4),
                }
                if let Some(c) = &mut self.free_cache
                    && cluster >= 2
                    && cluster < c.limit
                {
                    let is_free = value == FREE;
                    if was_free && !is_free {
                        c.count -= 1;
                    } else if !was_free && is_free {
                        c.count += 1;
                    }
                }
            }
        }
    }

    /// Encode into the on-disk byte image of one FAT copy.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; self.byte_len];
        match self.kind {
            FatKind::Fat12 => {
                // Two entries share three bytes: [e0 low 8][e1 low 4 | e0
                // high 4][e1 high 8].
                for i in (0..self.entries.len()).step_by(2) {
                    let e0 = self.entries[i] & 0xFFF;
                    let e1 = self.entries.get(i + 1).copied().unwrap_or(0) & 0xFFF;
                    let base = i / 2 * 3;
                    if base < out.len() {
                        out[base] = (e0 & 0xFF) as u8;
                    }
                    if base + 1 < out.len() {
                        out[base + 1] = (((e0 >> 8) & 0x0F) | ((e1 & 0x0F) << 4)) as u8;
                    }
                    if base + 2 < out.len() {
                        out[base + 2] = ((e1 >> 4) & 0xFF) as u8;
                    }
                }
            }
            FatKind::Fat16 => {
                for (i, &e) in self.entries.iter().enumerate() {
                    let at = i * 2;
                    if at + 2 <= out.len() {
                        out[at..at + 2].copy_from_slice(&(e as u16).to_le_bytes());
                    }
                }
            }
            FatKind::Fat32 => {
                for (i, &e) in self.entries.iter().enumerate() {
                    let at = i * 4;
                    if at + 4 <= out.len() {
                        out[at..at + 4].copy_from_slice(&e.to_le_bytes());
                    }
                }
            }
        }
        out
    }

    /// Decode from the on-disk byte image of one FAT copy.
    pub fn decode(kind: FatKind, bytes: &[u8]) -> Self {
        let capacity = kind.entries_in(bytes.len());
        let mut entries = vec![FREE; capacity];
        match kind {
            FatKind::Fat12 => {
                for (i, slot) in entries.iter_mut().enumerate() {
                    let base = i / 2 * 3;
                    *slot = if i.is_multiple_of(2) {
                        u32::from(bytes[base]) | (u32::from(bytes[base + 1] & 0x0F) << 8)
                    } else {
                        u32::from(bytes[base + 1] >> 4) | (u32::from(bytes[base + 2]) << 4)
                    };
                }
            }
            FatKind::Fat16 => {
                for (i, slot) in entries.iter_mut().enumerate() {
                    *slot = u32::from(u16::from_le_bytes(
                        bytes[i * 2..i * 2 + 2].try_into().unwrap(),
                    ));
                }
            }
            FatKind::Fat32 => {
                for (i, slot) in entries.iter_mut().enumerate() {
                    *slot = u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap());
                }
            }
        }
        Self {
            kind,
            byte_len: bytes.len(),
            entries,
            dirty: false,
            all_dirty: false,
            dirty_sectors: vec![0; bytes.len().div_ceil(DIRTY_GRANULE).div_ceil(64)],
            free_cache: None,
        }
    }

    /// Follow the cluster chain starting at `start`, returning every
    /// cluster in order. Stops at an end-of-chain marker; returns an error
    /// on a free/zero entry mid-chain or an obvious loop.
    ///
    /// `cluster_count` is the volume's true data-cluster count: valid
    /// clusters live in `[2, cluster_count + 2)`. The in-memory FAT is
    /// allocated in whole sectors and may hold far more entries than that,
    /// so the walk bounds itself by `cluster_count` rather than by
    /// `entries.len()` — otherwise a malformed FAT can produce a chain
    /// spanning the whole table capacity, and the buffer subsequently
    /// sized from `chain.len()` blows past the real volume size.
    pub fn chain(&self, start: u32, cluster_count: u32) -> crate::Result<Vec<u32>> {
        let max_cluster = (cluster_count as usize) + 2;
        let bound = max_cluster.min(self.entries.len());
        let mut out = Vec::new();
        let mut cur = start;
        while !self.is_eoc(cur) {
            if cur < 2 || cur as usize >= bound {
                return Err(crate::Error::InvalidImage(format!(
                    "fat: cluster {cur} out of range while walking a chain"
                )));
            }
            if out.len() > cluster_count as usize {
                return Err(crate::Error::InvalidImage(
                    "fat: cluster chain loops".into(),
                ));
            }
            out.push(cur);
            cur = self.get(cur);
            if cur == FREE {
                return Err(crate::Error::InvalidImage(
                    "fat: cluster chain hits a free cluster".into(),
                ));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_entries() {
        let fat = Fat::new(FatKind::Fat32, 1024, 0xF8);
        assert_eq!(fat.get(0), 0x0FFF_FFF8);
        assert_eq!(fat.get(1), 0x0FFF_FFFF);
        assert_eq!(fat.get(2), FREE);

        let fat = Fat::new(FatKind::Fat16, 512, 0xF8);
        assert_eq!(fat.get(0), 0xFFF8);
        assert_eq!(fat.get(1), 0xFFFF);

        let fat = Fat::new(FatKind::Fat12, 512, 0xF0);
        assert_eq!(fat.get(0), 0xFF0);
        assert_eq!(fat.get(1), 0xFFF);
    }

    #[test]
    fn set_get_roundtrip_via_bytes() {
        for kind in [FatKind::Fat12, FatKind::Fat16, FatKind::Fat32] {
            let mut fat = Fat::new(kind, 512, 0xF8);
            // A 3-cluster chain: 2 -> 3 -> 4 -> EOC.
            fat.set(2, 3);
            fat.set(3, 4);
            fat.set(4, kind.eoc());
            let decoded = Fat::decode(kind, &fat.encode());
            assert_eq!(decoded.chain(2, 60).unwrap(), vec![2, 3, 4], "{kind:?}");
        }
    }

    /// Every 12-bit value must survive the 1.5-byte packing at both parities
    /// — the nibble-splitting is the one place FAT12 can silently corrupt a
    /// chain.
    #[test]
    fn fat12_packing_covers_every_value_at_both_parities() {
        let mut fat = Fat::new(FatKind::Fat12, 4096 * 3 / 2, 0xF8);
        assert!(fat.capacity() >= 4096);
        for c in 0..4096u32 {
            fat.set(c, c);
        }
        let decoded = Fat::decode(FatKind::Fat12, &fat.encode());
        for c in 0..4096u32 {
            assert_eq!(decoded.get(c), c, "entry {c}");
        }
    }

    /// An on-disk FAT12 whose byte length isn't a multiple of 3 (a whole
    /// number of 512-byte sectors never is) must still round-trip.
    #[test]
    fn fat12_odd_byte_length_roundtrips() {
        // One sector: 512 bytes = 341 whole entries.
        let mut fat = Fat::new(FatKind::Fat12, 512, 0xF8);
        assert_eq!(fat.capacity(), 341);
        fat.set(340, 0xABC);
        let bytes = fat.encode();
        assert_eq!(bytes.len(), 512);
        assert_eq!(Fat::decode(FatKind::Fat12, &bytes).get(340), 0xABC);
    }

    #[test]
    fn eoc_classification_per_width() {
        assert!(FatKind::Fat12.is_eoc(0xFFF));
        assert!(FatKind::Fat12.is_eoc(0xFF8));
        assert!(!FatKind::Fat12.is_eoc(0xFF7)); // bad-cluster marker
        assert!(!FatKind::Fat12.is_eoc(5));
        assert!(FatKind::Fat16.is_eoc(0xFFF8));
        assert!(!FatKind::Fat16.is_eoc(0xFFF7));
        assert!(FatKind::Fat32.is_eoc(0x0FFF_FFF8));
        assert!(!FatKind::Fat32.is_eoc(0x0FFF_FFF7));
    }

    #[test]
    fn kind_from_cluster_count_follows_the_spec_thresholds() {
        assert_eq!(FatKind::from_cluster_count(1), FatKind::Fat12);
        assert_eq!(FatKind::from_cluster_count(4084), FatKind::Fat12);
        assert_eq!(FatKind::from_cluster_count(4085), FatKind::Fat16);
        assert_eq!(FatKind::from_cluster_count(65524), FatKind::Fat16);
        assert_eq!(FatKind::from_cluster_count(65525), FatKind::Fat32);
    }

    #[test]
    fn out_of_range_get_and_set_do_not_panic() {
        // One sector of FAT32 = 128 entries.
        let mut fat = Fat::new(FatKind::Fat32, 512, 0xF8);
        assert_eq!(fat.capacity(), 128);
        fat.set(5000, 7); // ignored
        assert_eq!(fat.get(5000), FatKind::Fat32.bad_cluster());
        assert!(!fat.is_eoc(fat.get(5000)));
        assert_ne!(fat.get(5000), FREE);
        // A chain that points past the table is an error, not a panic.
        fat.set(2, 5000);
        assert!(fat.chain(2, 10_000).is_err());
    }

    #[test]
    fn chain_detects_free_break() {
        let mut fat = Fat::new(FatKind::Fat32, 512, 0xF8);
        fat.set(2, 3); // 3 is still FREE
        assert!(fat.chain(2, 62).is_err());
    }

    /// `encode_range` is a window onto `encode`, for every width and for
    /// windows that cut entries in half.
    #[test]
    fn encode_range_matches_full_encode() {
        for kind in [FatKind::Fat12, FatKind::Fat16, FatKind::Fat32] {
            let mut fat = Fat::new(kind, 4 * 512, 0xF8);
            for c in 2..fat.capacity() as u32 {
                fat.set(c, c.wrapping_mul(2654435761) & kind.entry_mask());
            }
            let full = fat.encode();
            for (s, e) in [(0, 2048), (0, 1), (1, 7), (511, 1025), (1536, 2048), (3, 3)] {
                assert_eq!(fat.encode_range(s, e), &full[s..e], "{kind:?} {s}..{e}");
            }
        }
    }

    /// Only the sectors holding changed entries are reported dirty, merged
    /// into runs; a fresh table is dirty as a whole; a clean one not at all.
    #[test]
    fn dirty_ranges_track_changed_sectors() {
        let mut fat = Fat::new(FatKind::Fat32, 8 * 512, 0xF8);
        assert_eq!(fat.dirty_byte_ranges(), vec![(0, 8 * 512)]);
        fat.mark_clean();
        assert!(fat.dirty_byte_ranges().is_empty());
        fat.set(5, 6); // sector 0
        fat.set(128, 9); // sector 1
        fat.set(700, 1); // sector 5
        fat.set(701, 1);
        assert_eq!(fat.dirty_byte_ranges(), vec![(0, 1024), (2560, 3072)]);
        fat.mark_clean();
        fat.set(5, 6); // unchanged value: still clean
        assert!(fat.dirty_byte_ranges().is_empty());

        // FAT12: an entry straddling a sector boundary dirties both.
        let mut fat = Fat::decode(FatKind::Fat12, &[0u8; 3 * 512]);
        fat.set(341, 0xABC); // bytes 511..513
        assert_eq!(fat.dirty_byte_ranges(), vec![(0, 1024)]);
    }

    /// The cached free count follows every `set` and agrees with a sweep.
    #[test]
    fn free_count_is_maintained_incrementally() {
        let mut fat = Fat::new(FatKind::Fat16, 512, 0xF8);
        let limit = 200;
        let sweep = |fat: &Fat| (2..limit).filter(|&c| fat.get(c) == FREE).count() as u32;
        assert_eq!(fat.free_count(limit), sweep(&fat));
        fat.set(2, 3);
        fat.set(3, fat.eoc());
        fat.set(250, 1); // past the limit: not counted
        assert_eq!(fat.free_count(limit), sweep(&fat));
        fat.set(2, FREE);
        fat.set(3, 7); // used -> used
        assert_eq!(fat.free_count(limit), sweep(&fat));
        assert_eq!(fat.free_count(limit), limit - 2 - 1);
    }
}
