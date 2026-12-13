//! Relocate one FAT file. No list of source clusters is needed: follow
//! the validated chain again for the copy, then once more for release.

use super::{Error, FatKind, Metadata, SectorDriver, Volume};
use crate::fs::placement::LayoutVisitor;
use crate::fs::{
    FileExtent, FreeSpaceStats, LayoutSummary, Placement, StraightenOpts, StraightenReport,
    StraightenStatus,
};

impl<D: SectorDriver, const S: usize> Volume<D, S> {
    /// Create a zeroed file in one contiguous run. Fail if the path already exists.
    pub fn create_contiguous(&mut self, path: &str, size: u64) -> Result<(), Error<D::Error>> {
        self.create_contiguous_in(path, size, Default::default())
    }
    /// Place one file in consecutive clusters. Flush and retire any open
    /// handles to the file first, including handles cached by the caller.
    /// See [`Self::straighten_with`] for dry runs and recovery behavior.
    pub fn straighten(&mut self, path: &str) -> Result<StraightenReport, Error<D::Error>> {
        self.straighten_with(path, &StraightenOpts::default())
    }

    /// Check the complete file chain and find a separate free run long
    /// enough to hold it. The reported byte offsets exclude the partition
    /// start. One sector of scratch suffices regardless of file length.
    ///
    /// A dry run reserves nothing. Flush prior writes before a dry run.
    /// A move persists the new data and both FAT copies before switching
    /// the directory entry, then frees the original chain. A power loss
    /// can leave an orphan chain. After an I/O error remount and check
    /// the filesystem before making more changes. As with other FAT
    /// edits, this assumes exclusive access and no cross-linked files.
    pub fn straighten_with(
        &mut self,
        path: &str,
        opts: &StraightenOpts,
    ) -> Result<StraightenReport, Error<D::Error>> {
        self.straighten_in(path, Placement::default(), opts)
    }

    /// Require a run satisfying volume-relative alignment and range constraints.
    /// A contiguous file is moved if its current allocation does not fit.
    pub fn straighten_in(
        &mut self,
        path: &str,
        placement: Placement,
        opts: &StraightenOpts,
    ) -> Result<StraightenReport, Error<D::Error>> {
        if !placement.is_valid() {
            return Err(Error::Unsupported("invalid placement constraints"));
        }
        if opts.dry_run && self.cache_dirty {
            // A lookup can evict the cached sector and write it back.
            return Err(Error::Unsupported("flush the volume before a dry run"));
        }
        let file = self.metadata(path)?;
        let layout = self.walk_layout(file, &mut |_| {})?;
        let geom = self.geom;
        let offset = |c| u64::from(geom.cluster_first_sector(c)) * u64::from(geom.bytes_per_sector);
        let first = file.first_cluster;
        let clusters = file.len.div_ceil(layout.cluster_size);
        let mut report =
            StraightenReport::from_layout(layout, (clusters != 0).then(|| offset(first)));
        if clusters == 0 || report.fits(placement) {
            return Ok(report);
        }
        let directory = file
            .loc
            .sector
            .checked_sub(geom.first_data_sector)
            .map(|n| 2 + n / geom.sectors_per_cluster);
        let (start, free) = self.find_placement(clusters, placement, directory, opts.dry_run)?;
        let Some(start) = start else {
            report.status = StraightenStatus::NoSpace;
            return Ok(report);
        };
        report.offset = Some(offset(start));
        if opts.dry_run {
            report.status = StraightenStatus::WouldMove;
            return Ok(report);
        }

        // Copy while the destination is still free. A failed data copy
        // leaves both the file and all allocation metadata untouched.
        self.copy_to_run(file, start, clusters)?;
        if geom.kind == FatKind::Fat32 {
            self.free_count = Some(free);
        }
        self.reserve_run(start, clusters)?;
        self.flush()?;

        // Preserve every other byte, including FAT12/16's reserved high
        // word, NT case flags, timestamps and the archive attribute.
        let pos = usize::from(file.loc.offset);
        let slot = &mut self.sector_mut(file.loc.sector)?[pos..pos + 32];
        if geom.kind == FatKind::Fat32 {
            slot[20..22].copy_from_slice(&((start >> 16) as u16).to_le_bytes());
        }
        slot[26..28].copy_from_slice(&(start as u16).to_le_bytes());
        self.flush()?;

        // After the switch is durable it is safe to reuse the old chain.
        self.free_chain(first)?;
        self.flush()?;
        report.status = StraightenStatus::Moved;
        Ok(report)
    }

    /// Visit the file's consecutive runs in logical order with no heap allocation.
    /// Discard any visited runs on failure. Flush outstanding writes first.
    pub fn visit_extents(
        &mut self,
        path: &str,
        emit: &mut dyn FnMut(FileExtent),
    ) -> Result<LayoutSummary, Error<D::Error>> {
        if self.cache_dirty {
            return Err(Error::Unsupported("flush before inspecting file layout"));
        }
        let file = self.metadata(path)?;
        self.walk_layout(file, emit)
    }

    fn walk_layout(
        &mut self,
        file: Metadata,
        emit: &mut dyn FnMut(FileExtent),
    ) -> Result<LayoutSummary, Error<D::Error>> {
        if file.is_dir() {
            return Err(Error::IsADirectory);
        }
        let geom = self.geom;
        let cs = geom.cluster_bytes();
        let clusters = file.len.div_ceil(cs);
        let mut walker = LayoutVisitor::new(u64::from(file.len), u64::from(file.len), cs, emit);
        if clusters == 0 {
            if file.first_cluster != 0 {
                return Err(Error::CorruptChain);
            }
            return Ok(walker.finish());
        }

        let offset = |c| u64::from(geom.cluster_first_sector(c)) * u64::from(geom.bytes_per_sector);
        let first = file.first_cluster;
        let directory = file
            .loc
            .sector
            .checked_sub(geom.first_data_sector)
            .map(|n| 2 + n / geom.sectors_per_cluster);
        let valid = |n| {
            geom.is_data_cluster(n)
                && n < geom.kind.bad_cluster() - 7
                && n != geom.root_cluster
                && Some(n) != directory
        };
        if clusters > geom.cluster_count || !valid(first) {
            return Err(Error::CorruptChain);
        }
        // Exactly the expected number of clusters must lead to EOC.
        // This also bounds the walk of a cyclic chain without a bitmap.
        walker.cluster(offset(first));
        let mut cur = first;
        for _ in 1..clusters {
            let next = self
                .next_cluster(cur)?
                .filter(|&n| valid(n))
                .ok_or(Error::CorruptChain)?;
            walker.cluster(offset(next));
            cur = next;
        }
        if self.next_cluster(cur)?.is_some() {
            return Err(Error::CorruptChain);
        }
        Ok(walker.finish())
    }

    fn find_placement(
        &mut self,
        clusters: u32,
        placement: Placement,
        directory: Option<u32>,
        preview: bool,
    ) -> Result<(Option<u32>, u32), Error<D::Error>> {
        let geom = self.geom;
        let bytes = u64::from(clusters) * u64::from(geom.cluster_bytes());
        // FSInfo can be stale. Count available clusters for a FAT32 move.
        let mut start = None;
        let mut run = 0;
        let mut free = 0;
        for n in 2..=geom.cluster_count + 1 {
            if self.fat_entry(n)? == 0 {
                free += 1;
                if n < geom.kind.bad_cluster() - 7 && n != geom.root_cluster && Some(n) != directory
                {
                    let offset =
                        u64::from(geom.cluster_first_sector(n)) * u64::from(geom.bytes_per_sector);
                    if run > 0 || placement.accepts(offset, bytes) {
                        run += 1;
                    }
                    if run == clusters && start.is_none() {
                        start = Some(n + 1 - clusters);
                        if preview || geom.kind != FatKind::Fat32 {
                            break;
                        }
                    }
                    continue;
                }
            }
            run = 0;
        }
        Ok((start, free))
    }

    /// Count free runs and report the largest one, in volume-relative bytes.
    pub fn free_space_stats(&mut self) -> Result<FreeSpaceStats, Error<D::Error>> {
        if self.cache_dirty {
            return Err(Error::Unsupported("flush before inspecting space"));
        }
        let geom = self.geom;
        let mut stats = FreeSpaceStats::default();
        let mut offset = 0;
        let mut bytes = 0;
        for n in 2..=geom.cluster_count + 1 {
            if n < geom.kind.bad_cluster() - 7 && n != geom.root_cluster && self.fat_entry(n)? == 0
            {
                if bytes == 0 {
                    offset =
                        u64::from(geom.cluster_first_sector(n)) * u64::from(geom.bytes_per_sector);
                }
                bytes += u64::from(geom.cluster_bytes());
            } else {
                stats.record(offset, bytes);
                bytes = 0;
            }
        }
        stats.record(offset, bytes);
        Ok(stats)
    }

    fn copy_to_run(
        &mut self,
        file: Metadata,
        start: u32,
        count: u32,
    ) -> Result<(), Error<D::Error>> {
        let geom = self.geom;
        let mut scratch = [0; S];
        let sector = &mut scratch[..self.bps()];
        let mut remaining = file.len;
        let mut source = file.first_cluster;
        for i in 0..count {
            let src = geom.cluster_first_sector(source);
            let dst = geom.cluster_first_sector(start + i);
            for j in 0..geom.sectors_per_cluster {
                let used = remaining.min(geom.bytes_per_sector);
                if used != 0 {
                    self.read_sectors_direct(src + j, sector)?;
                }
                sector[used as usize..].fill(0);
                self.write_sectors_direct(dst + j, sector)?;
                remaining -= used;
            }
            if i + 1 < count {
                source = self.next_cluster(source)?.ok_or(Error::CorruptChain)?;
            }
        }
        Ok(())
    }

    fn reserve_run(&mut self, start: u32, count: u32) -> Result<(), Error<D::Error>> {
        let end = start + count;
        for n in start..end {
            let next = if n + 1 < end {
                n + 1
            } else {
                self.geom.kind.eoc()
            };
            self.set_fat_entry(n, next)?;
            if let Some(free) = &mut self.free_count {
                *free = free.saturating_sub(1);
            }
            self.fsinfo_dirty = true;
        }
        self.next_free = if self.geom.is_data_cluster(end) {
            end
        } else {
            2
        };
        Ok(())
    }
}

mod allocate;
