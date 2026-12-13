//! Relocate one FAT file. No list of source clusters is needed: follow
//! the validated chain again for the copy, then once more for release.

use super::{Error, FatKind, Metadata, SectorDriver, Volume};
use crate::fs::{StraightenOpts, StraightenReport, StraightenStatus};

impl<D: SectorDriver, const S: usize> Volume<D, S> {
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
        if opts.dry_run && self.cache_dirty {
            // A lookup can evict the cached sector and write it back.
            return Err(Error::Unsupported("flush the volume before a dry run"));
        }
        let file = self.metadata(path)?;
        if file.is_dir() {
            return Err(Error::IsADirectory);
        }
        let geom = self.geom;
        let cs = geom.cluster_bytes();
        let clusters = file.len.div_ceil(cs);
        let mut report = StraightenReport {
            status: StraightenStatus::Empty,
            file_size: u64::from(file.len),
            valid_data_length: u64::from(file.len),
            cluster_size: cs,
            clusters,
            fragments: 0,
            original_offset: None,
            offset: None,
        };
        if clusters == 0 {
            if file.first_cluster != 0 {
                return Err(Error::CorruptChain);
            }
            return Ok(report);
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
        report.original_offset = Some(offset(first));
        report.fragments = 1;
        let mut cur = first;
        for _ in 1..clusters {
            let next = self
                .next_cluster(cur)?
                .filter(|&n| valid(n))
                .ok_or(Error::CorruptChain)?;
            if next != cur + 1 {
                report.fragments += 1;
            }
            cur = next;
        }
        if self.next_cluster(cur)?.is_some() {
            return Err(Error::CorruptChain);
        }
        if report.fragments == 1 {
            report.status = StraightenStatus::AlreadyContiguous;
            report.offset = report.original_offset;
            return Ok(report);
        }

        // A FAT32 FSInfo count is only a hint. Count free entries during
        // this scan so both durable layouts have accurate counters.
        let mut start = None;
        let mut run = 0;
        let mut free = 0;
        for n in 2..=geom.cluster_count + 1 {
            if self.fat_entry(n)? == 0 {
                free += 1;
                if valid(n) {
                    run += 1;
                    if run == clusters && start.is_none() {
                        start = Some(n + 1 - clusters);
                        if opts.dry_run || geom.kind != FatKind::Fat32 {
                            break;
                        }
                    }
                    continue;
                }
            }
            run = 0;
        }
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
