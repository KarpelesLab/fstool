//! Space reclamation for qcow2.
//!
//! - [`reclaim`] reads allocation bitmaps on a closed image. Use
//!   [`Qcow2Backend::reclaim`] when you already have a free-space map.
//! - [`Qcow2Backend::compact`] releases all-zero clusters without consulting
//!   a filesystem.
//! - [`BlockDevice::discard`] acts on whole clusters covered by a hint,
//!   for example after ext4 has committed a deletion. Partial clusters and
//!   unallocated clusters retain their old contents.
//!
//! These operations release private, uncompressed data clusters in the
//! current image. In a v3 overlay a released mapping becomes a zero cluster,
//! keeping the parent's bytes hidden. Compressed mappings are left alone:
//! several can share a single host cluster. Encrypted images, v2 overlays
//! and images with internal snapshots do not support reclamation. Discard
//! ignores these cases and read-only devices.
//!
//! The allocator can reuse the freed clusters even where the host cannot
//! punch holes. With `unix-host`, hole punching also returns space to the
//! host where supported. Neither the guest size nor the host file length
//! changes. Reclamation is incremental. Each changed L2 table is made
//! durable before dropping refcounts, so an interruption may leave leaked
//! clusters for `qemu-img check` to report. This is not secure erasure.
//!
//! As with all qcow2 writes, ensure exclusive access and keep every image
//! that serves as a backing file immutable. Reclaim only a leaf.

use super::Qcow2Backend;
use super::l1l2::{Mapping, OFFSET_MASK, ZERO};
use crate::Result;
use crate::block::BlockDevice;
pub use crate::block::reclaim::{MappedVolume, SkippedVolume};
use std::collections::HashSet;
use std::ops::Range;
use std::path::Path;

/// Options for filesystem-aware reclamation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReclaimOpts {
    /// Count eligible clusters without changing the image.
    pub dry_run: bool,
    /// Zero-based partition to map, or all supported volumes if absent.
    /// Applies to [`reclaim`] when mapping filesystems by path.
    pub partition: Option<usize>,
}

/// Allocated guest data clusters, excluding metadata and backing files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReclaimStats {
    /// Cluster size in bytes.
    pub cluster_size: u64,
    /// Allocated clusters before the operation.
    pub clusters_before: u64,
    /// Clusters unmapped or, on a dry run, that would be unmapped.
    pub clusters_released: u64,
    /// Bytes successfully hole-punched in the host file. Actual disk
    /// usage changes depend on the host filesystem and prior sparseness.
    pub bytes_punched: u64,
}

impl ReclaimStats {
    /// Allocated clusters remaining.
    pub fn clusters_after(&self) -> u64 {
        self.clusters_before - self.clusters_released
    }
}

/// What [`reclaim`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReclaimReport {
    /// Data cluster counts and host hole punching.
    pub stats: ReclaimStats,
    /// Volumes whose free space was used.
    pub volumes: Vec<MappedVolume>,
    /// Unsupported partitions skipped when mapping the entire image.
    pub skipped: Vec<SkippedVolume>,
}

/// Map the free space of a closed qcow2 image and release data clusters
/// consisting entirely of free or zero bytes. A cluster must lie within
/// one mapped volume. No backing file is modified.
///
/// See [`crate::fs::free_space`] for the supported filesystems and
/// consistency checks. Finish all external journal sessions first. When
/// no partition is specified, unsupported partitions are skipped and at
/// least one volume must be mappable. A dry run opens the image read-only.
/// See the [module documentation](self) for restrictions and crash behavior.
///
/// ```no_run
/// use fstool::block::qcow2::{reclaim, ReclaimOpts};
/// # fn main() -> fstool::Result<()> {
/// let mut opts = ReclaimOpts::default();
/// opts.dry_run = true;
/// let report = reclaim("work.qcow2".as_ref(), &opts)?;
/// println!("{} clusters reclaimable", report.stats.clusters_released);
/// # Ok(()) }
/// ```
pub fn reclaim(path: &Path, opts: &ReclaimOpts) -> Result<ReclaimReport> {
    let mut dev = if opts.dry_run {
        Qcow2Backend::open_read_only(path)?
    } else {
        Qcow2Backend::open(path)?
    };
    let (free, volumes, skipped) =
        crate::block::reclaim::map_free_space(path, &mut dev, opts.partition)?;
    let stats = dev.release_clusters(0..dev.total_size(), &free, &volumes, opts.dry_run)?;
    Ok(ReclaimReport {
        stats,
        volumes,
        skipped,
    })
}

impl Qcow2Backend {
    /// Release private, uncompressed clusters that read entirely as zeros.
    /// The virtual disk contents and size are unchanged. See
    /// [`reclaim`] to recover space occupied by deleted files.
    pub fn compact(&mut self) -> Result<ReclaimStats> {
        self.reclaim(&[], &ReclaimOpts::default())
    }

    /// Release private, uncompressed clusters whose visible bytes are
    /// all zero or covered by `free`. The caller guarantees that every
    /// byte in `free` may be discarded. Supply sorted, non-overlapping
    /// byte ranges relative to the start of the whole virtual disk.
    ///
    /// `opts.partition` is for [path-based reclamation](self::reclaim)
    /// only. A dry run works on a read-only handle. See the
    /// [module documentation](self) for format restrictions.
    pub fn reclaim(&mut self, free: &[Range<u64>], opts: &ReclaimOpts) -> Result<ReclaimStats> {
        if opts.partition.is_some() {
            return Err(crate::Error::InvalidArgument(
                "qcow2: use path-based reclaim to select a partition".into(),
            ));
        }
        self.release_clusters(0..self.total_size(), free, &[], opts.dry_run)
    }

    fn supports_reclaim(&self) -> bool {
        !self.encrypted()
            && self.header.nb_snapshots == 0
            && (self.backing.is_none() || self.header.version >= 3)
    }

    pub(super) fn discard_clusters(&mut self, offset: u64, len: u64) -> Result<()> {
        if self.read_only || !self.supports_reclaim() {
            return Ok(());
        }
        let cs = self.cluster_size;
        let Some(start) = offset.checked_next_multiple_of(cs) else {
            return Ok(());
        };
        let end = offset.saturating_add(len).min(self.total_size()) / cs * cs;
        if start < end {
            let range = start..end;
            self.release_clusters(range.clone(), std::slice::from_ref(&range), &[], false)?;
        }
        Ok(())
    }

    fn release_clusters(
        &mut self,
        scan: Range<u64>,
        free: &[Range<u64>],
        volumes: &[MappedVolume],
        dry_run: bool,
    ) -> Result<ReclaimStats> {
        if !self.supports_reclaim() {
            return Err(crate::Error::Unsupported(
                "qcow2: cannot reclaim encrypted images, internal snapshots or v2 overlays".into(),
            ));
        }
        if self.read_only && !dry_run {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "qcow2: cannot reclaim a read-only image",
            )
            .into());
        }
        crate::block::reclaim::check_ranges(free, self.total_size())?;
        let cs = self.cluster_size;
        let mut stats = ReclaimStats {
            cluster_size: cs,
            ..Default::default()
        };
        let mut scratch = Vec::new();
        let mut metadata = HashSet::new();
        let mut release = Vec::new();

        // Scan only populated L2 tables, even on huge sparse disks. Work
        // one table at a time to bound memory and syncs per batch.
        let span = cs * self.l1l2.l2_entries as u64;
        for i in scan.start / span..scan.end.div_ceil(span) {
            let table = self.l1l2.l1[i as usize] & OFFSET_MASK;
            if table == 0 {
                continue;
            }
            let base = i * span;
            let first = scan.start.saturating_sub(base) / cs;
            let last = (scan.end - base).min(span).div_ceil(cs);
            release.clear();
            for index in first..last {
                let start = base + index * cs;
                let end = start.saturating_add(cs).min(scan.end);
                let mapping = self.l1l2.map(&mut self.file, start)?;
                let phys = match mapping {
                    Mapping::Unallocated | Mapping::Zero { host_offset: 0 } => continue,
                    Mapping::Compressed { .. } => {
                        stats.clusters_before += 1;
                        continue;
                    }
                    Mapping::Normal(off) | Mapping::Zero { host_offset: off } => off,
                };
                stats.clusters_before += 1;
                if !volumes.is_empty()
                    && !volumes
                        .iter()
                        .any(|v| start >= v.offset && end - v.offset <= v.volume_size)
                {
                    continue;
                }
                if matches!(mapping, Mapping::Normal(_))
                    && !self.zero_or_free(start..end, phys, free, &mut scratch)?
                {
                    continue;
                }
                release.push((index as usize, phys));
            }
            if release.is_empty() {
                continue;
            }

            // Only private, aligned data allocations can be punched. Never
            // let a bad L2 pointer turn a metadata cluster into a hole.
            if metadata.is_empty() {
                metadata = self.metadata_offsets()?;
            }
            if self.refcount.count(&mut self.file, table)? != 1 {
                return Err(crate::Error::InvalidImage(
                    "qcow2: expected an unshared L2 table".into(),
                ));
            }
            release.sort_unstable_by_key(|&(_, phys)| phys);
            let mut prev = None;
            for &(_, phys) in &release {
                if !phys.is_multiple_of(cs)
                    || prev == Some(phys)
                    || metadata.contains(&phys)
                    || self.refcount.count(&mut self.file, phys)? != 1
                {
                    return Err(crate::Error::InvalidImage(
                        "qcow2: expected an unshared data cluster".into(),
                    ));
                }
                prev = Some(phys);
            }
            if !dry_run {
                if stats.clusters_released == 0 {
                    // Persist any prior guest updates and allocations first.
                    self.sync()?;
                }
                stats.bytes_punched += self.release_mappings(table, &release)?;
            }
            stats.clusters_released += release.len() as u64;
        }
        Ok(stats)
    }

    /// Offsets of metadata clusters for a standalone image or external
    /// snapshot. No L1 or refcount tables move during a reclaim.
    pub(super) fn metadata_offsets(&self) -> Result<HashSet<u64>> {
        let cs = self.cluster_size;
        let l1 = (self.l1l2.l1.len() as u64 * 8).div_ceil(cs);
        let reftable = u64::from(self.refcount.table_clusters);
        let tables = self.l1l2.l1.iter().map(|entry| entry & OFFSET_MASK);
        let offsets = std::iter::once(0)
            .chain((0..l1).map(|i| self.l1l2.l1_table_offset + i * cs))
            .chain((0..reftable).map(|i| self.refcount.table_offset + i * cs))
            .chain(self.refcount.table.iter().copied().filter(|&off| off != 0))
            .chain(tables.filter(|&off| off != 0));
        let mut reserved = HashSet::new();
        for off in offsets {
            if off >= self.file_len || !off.is_multiple_of(cs) || !reserved.insert(off) {
                return Err(crate::Error::InvalidImage(
                    "qcow2: invalid or overlapping metadata clusters".into(),
                ));
            }
        }
        Ok(reserved)
    }

    /// A whole-cluster discard needs no read. Otherwise check only the
    /// bytes outside free space, using one reusable buffer for all reads.
    fn zero_or_free(
        &mut self,
        guest: Range<u64>,
        phys: u64,
        free: &[Range<u64>],
        scratch: &mut Vec<u8>,
    ) -> Result<bool> {
        let start = guest.start;
        let holes = &free[free.partition_point(|r| r.end <= start)..];
        if holes
            .first()
            .is_some_and(|r| r.start <= start && r.end >= guest.end)
        {
            return Ok(true);
        }
        scratch.resize((guest.end - start) as usize, 0);
        self.read_cluster_bytes(phys, start, 0, scratch)?;
        let zeros = |a: u64, b: u64| {
            scratch[(a - start) as usize..(b - start) as usize]
                .iter()
                .all(|&b| b == 0)
        };
        let mut at = start;
        for hole in holes.iter().take_while(|r| r.start < guest.end) {
            if hole.start > at && !zeros(at, hole.start) {
                return Ok(false);
            }
            at = hole.end.min(guest.end);
        }
        Ok(zeros(at, guest.end))
    }

    /// Commit a batch sorted by host offset, then punch contiguous runs.
    fn release_mappings(&mut self, table: u64, entries: &[(usize, u64)]) -> Result<u64> {
        let cs = self.cluster_size;
        let replacement = if self.backing.is_some() { ZERO } else { 0 };
        for &(index, _) in entries {
            self.l1l2.set_l2_entry(table, index, replacement)?;
        }
        self.l1l2.flush(&mut self.file)?;
        self.file.sync_data()?;

        // No durable mapping can refer to the storage we now free.
        for &(_, phys) in entries {
            self.refcount.release_range(&mut self.file, phys, cs)?;
        }
        self.refcount.flush(&mut self.file)?;
        self.file.sync_data()?;

        let mut punched = 0;
        for run in entries.chunk_by(|a, b| a.1 + cs == b.1) {
            let len = run.len() as u64 * cs;
            if crate::block::file::punch_hole(&self.file, run[0].1, len).is_ok() {
                punched += len;
            }
        }
        Ok(punched)
    }
}
