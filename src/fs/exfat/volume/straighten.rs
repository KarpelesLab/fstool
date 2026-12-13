//! Single-file relocation with one extra sector of scratch space.

use super::{Error, SectorDriver, Stream, Volume, layout};
use crate::fs::placement::LayoutVisitor;
use crate::fs::{
    FileExtent, FreeSpaceStats, LayoutSummary, Placement, StraightenOpts, StraightenReport,
    StraightenStatus,
};

// The volume's usual single-sector cache holds the FAT during chain walks.
// Keep one bitmap sector alongside it so that inspecting a large file doesn't
// switch between the FAT and bitmap on every cluster.
struct BitmapPage<'a> {
    stream: Stream,
    bytes: &'a mut [u8],
    index: Option<u64>,
}

impl BitmapPage<'_> {
    fn used<D: SectorDriver, const S: usize>(
        &mut self,
        vol: &mut Volume<D, S>,
        cluster: u32,
    ) -> Result<bool, Error<D::Error>> {
        if !vol.geom.is_data_cluster(cluster) {
            return Err(Error::CorruptChain);
        }
        let bit = u64::from(cluster - 2);
        let page = bit / 8 / self.bytes.len() as u64;
        if self.index != Some(page) {
            let (lba, _) = vol.stream_pos(&self.stream, bit / 8)?;
            self.bytes.copy_from_slice(vol.sector(lba)?);
            self.index = Some(page);
        }
        let at = (bit / 8 % self.bytes.len() as u64) as usize;
        Ok(self.bytes[at] & (1 << (bit % 8)) != 0)
    }
}

impl<D: SectorDriver, const S: usize> Volume<D, S> {
    /// Create a zeroed file in one contiguous run. Fail if the path already exists.
    pub fn create_contiguous(&mut self, path: &str, size: u64) -> Result<(), Error<D::Error>> {
        self.create_contiguous_in(path, size, Default::default())
    }
    /// Move a fragmented regular file into a single contiguous allocation.
    ///
    /// Flush and close all file handles to this path first. Reopen them after
    /// relocation, as their cached clusters are no longer valid.
    pub fn straighten(&mut self, path: &str) -> Result<StraightenReport, Error<D::Error>> {
        self.straighten_with(path, &StraightenOpts::default())
    }

    /// Inspect or straighten one file. Offsets are relative to the volume,
    /// excluding the partition start. A move requires a separate free run
    /// large enough for the whole file. Dry runs never reserve the run.
    /// Flush earlier changes before a dry run. As with any write, give
    /// this driver exclusive access and check for cross-linked files if
    /// corruption is suspected. TexFAT's dual tables are unsupported.
    ///
    /// This uses one extra sector of scratch regardless of file size. On
    /// success the stream uses exFAT's contiguous `NoFatChain` representation.
    /// Its data and reservation are flushed before publishing the new entry
    /// set, and the original chain is released only after that set is durable.
    /// exFAT has no journal. A failed write or power loss can leave allocated
    /// but unreferenced clusters or a torn entry set. Check the volume before
    /// using it again in that case.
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
        if self.geom.number_of_fats != 1 {
            return Err(Error::Unsupported("straightening TexFAT files"));
        }
        if opts.dry_run && self.cache_dirty {
            return Err(Error::Unsupported("flush the volume before a dry run"));
        }
        let found = self.find(path)?.ok_or(Error::IsADirectory)?;
        let mut scratch = [0; S];
        let layout = self.walk_layout(&found, &mut |_| {}, &mut scratch)?;
        let set = found.set;
        let geom = self.geom;
        let clusters = set.data_length.div_ceil(u64::from(layout.cluster_size)) as u32;
        let offset =
            |c| (geom.cluster_first_sector(c) - geom.part_start) * u64::from(geom.bytes_per_sector);
        let mut report = StraightenReport::from_layout(
            layout,
            (clusters != 0).then(|| offset(set.first_cluster)),
        );
        if clusters == 0 || report.fits(placement) {
            return Ok(report);
        }
        let dest = self.find_placement(
            clusters,
            placement,
            Some(found.parent.first_cluster()),
            &mut scratch,
        )?;
        let sector = &mut scratch[..self.bps()];
        let Some(first) = dest else {
            report.status = StraightenStatus::NoSpace;
            return Ok(report);
        };
        report.offset = Some(offset(first));
        if opts.dry_run {
            report.status = StraightenStatus::WouldMove;
            return Ok(report);
        }

        // No allocation can race this exclusive borrow. Copy into unused
        // space before setting bits so a data I/O failure leaks no clusters.
        self.copy_to_run(set.stream(), first, clusters, set.valid_data_length, sector)?;
        self.mark_run(first, u64::from(clusters), true)?;
        self.flush()?;
        self.update_set(
            &found.parent.stream,
            &set,
            first,
            set.data_length,
            set.valid_data_length,
            set.flags | layout::SECFLAG_NO_FAT_CHAIN,
            false,
        )?;
        self.flush()?;
        self.free_stream(&set.stream())?;
        self.flush()?;
        report.status = StraightenStatus::Moved;
        Ok(report)
    }

    /// Visit consecutive runs in file order. Discard partial results on failure.
    /// Only the first valid_bytes of each run may be read directly.
    pub fn visit_extents(
        &mut self,
        path: &str,
        emit: &mut dyn FnMut(FileExtent),
    ) -> Result<LayoutSummary, Error<D::Error>> {
        if self.cache_dirty {
            return Err(Error::Unsupported("flush before inspecting file layout"));
        }
        let found = self.find(path)?.ok_or(Error::IsADirectory)?;
        self.walk_layout(&found, emit, &mut [0; S])
    }

    fn walk_layout(
        &mut self,
        found: &super::dir::Found,
        emit: &mut dyn FnMut(FileExtent),
        scratch: &mut [u8; S],
    ) -> Result<LayoutSummary, Error<D::Error>> {
        let set = found.set;
        if set.is_dir() {
            return Err(Error::IsADirectory);
        }
        if set.valid_data_length > set.data_length || set.data_length > self.total_bytes() {
            return Err(Error::CorruptEntry);
        }
        let cluster_size = self.cluster_bytes();
        let clusters = set.data_length.div_ceil(u64::from(cluster_size)) as u32;
        let mut walker =
            LayoutVisitor::new(set.data_length, set.valid_data_length, cluster_size, emit);
        if clusters == 0 {
            if set.first_cluster != 0 {
                return Err(Error::CorruptEntry);
            }
            return Ok(walker.finish());
        }
        if set.flags & layout::SECFLAG_ALLOC_POSSIBLE == 0 {
            return Err(Error::CorruptEntry);
        }

        let sector = &mut scratch[..self.bps()];
        let mut bitmap = BitmapPage {
            stream: self.bitmap()?,
            bytes: sector,
            index: None,
        };
        let mut cluster = set.first_cluster;
        let contiguous = set.stream().contiguous;
        let geom = self.geom;
        let upcase = self.upcase;
        let bm_first = bitmap.stream.first_cluster;
        let metadata = |c| {
            c == geom.root_cluster
                || c == found.parent.first_cluster()
                || c == bm_first
                || upcase.is_some_and(|up| c == up.first_cluster)
        };
        for i in 0..clusters {
            if metadata(cluster) || !bitmap.used(self, cluster)? {
                return Err(Error::CorruptChain);
            }
            walker.cluster(
                (geom.cluster_first_sector(cluster) - geom.part_start)
                    * u64::from(geom.bytes_per_sector),
            );
            if contiguous {
                // NoFatChain allocations have no meaningful FAT entries.
                cluster += 1;
                continue;
            }
            // Require EOC at precisely the declared length. This also
            // rejects cycles without a visited set or a second traversal.
            match self.next_cluster(cluster)? {
                Some(next) if i + 1 < clusters => {
                    cluster = next;
                }
                None if i + 1 == clusters => {}
                _ => return Err(Error::CorruptChain),
            }
        }
        Ok(walker.finish())
    }

    fn scan_free(
        &mut self,
        parent: Option<u32>,
        scratch: &mut [u8; S],
        mut visit: impl FnMut(u32, u64, bool) -> bool,
    ) -> Result<(), Error<D::Error>> {
        let geom = self.geom;
        let mut bitmap = BitmapPage {
            stream: self.bitmap()?,
            bytes: &mut scratch[..self.bps()],
            index: None,
        };
        for c in 2..geom.cluster_count + 2 {
            let free = !bitmap.used(self, c)?
                && c != geom.root_cluster
                && Some(c) != parent
                && c != bitmap.stream.first_cluster
                && !self.upcase.is_some_and(|up| c == up.first_cluster)
                && self.fat_entry(c)? == layout::FAT_FREE;
            let offset =
                (geom.cluster_first_sector(c) - geom.part_start) * u64::from(geom.bytes_per_sector);
            if !visit(c, offset, free) {
                break;
            }
        }
        Ok(())
    }

    fn find_placement(
        &mut self,
        clusters: u32,
        placement: Placement,
        parent: Option<u32>,
        scratch: &mut [u8; S],
    ) -> Result<Option<u32>, Error<D::Error>> {
        let size = u64::from(clusters) * u64::from(self.cluster_bytes());
        let mut dest = None;
        let mut run = 0;
        self.scan_free(parent, scratch, |c, offset, free| {
            if !free {
                run = 0;
            } else if run > 0 || placement.accepts(offset, size) {
                run += 1;
                if run == clusters {
                    dest = Some(c + 1 - run);
                    return false;
                }
            }
            true
        })?;
        Ok(dest)
    }

    /// Count usable runs and report the largest one in volume-relative bytes.
    pub fn free_space_stats(&mut self) -> Result<FreeSpaceStats, Error<D::Error>> {
        if self.cache_dirty {
            return Err(Error::Unsupported("flush before inspecting space"));
        }
        let mut stats = FreeSpaceStats::default();
        let mut start = 0;
        let mut bytes = 0;
        let unit = u64::from(self.cluster_bytes());
        self.scan_free(None, &mut [0; S], |_, offset, free| {
            if free {
                if bytes == 0 {
                    start = offset;
                }
                bytes += unit;
            } else {
                stats.record(start, bytes);
                bytes = 0;
            }
            true
        })?;
        stats.record(start, bytes);
        Ok(stats)
    }

    fn copy_to_run(
        &mut self,
        source: Stream,
        first: u32,
        clusters: u32,
        mut valid: u64,
        sector: &mut [u8],
    ) -> Result<(), Error<D::Error>> {
        let mut src = source.first_cluster;
        let mut dst = self.geom.cluster_first_sector(first);
        for i in 0..clusters {
            let start = self.geom.cluster_first_sector(src);
            for j in 0..self.geom.sectors_per_cluster {
                let take = valid.min(sector.len() as u64) as usize;
                if take != 0 {
                    self.read_sectors_direct(start + u64::from(j), sector)?;
                    valid -= take as u64;
                }
                // Neither uninitialised data past ValidDataLength nor tail
                // slack may expose the previous occupant's bytes.
                sector[take..].fill(0);
                self.write_sectors_direct(dst, sector)?;
                dst += 1;
            }
            if i + 1 < clusters {
                src = if source.contiguous {
                    src + 1
                } else {
                    self.next_cluster(src)?.ok_or(Error::CorruptChain)?
                };
            }
        }
        Ok(())
    }
}

mod allocate;
