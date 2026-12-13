//! Single-file relocation with one extra sector of scratch space.

use super::{Error, SectorDriver, Stream, Volume, layout};
use crate::fs::{StraightenOpts, StraightenReport, StraightenStatus};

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
        if self.geom.number_of_fats != 1 {
            return Err(Error::Unsupported("straightening TexFAT files"));
        }
        if opts.dry_run && self.cache_dirty {
            return Err(Error::Unsupported("flush the volume before a dry run"));
        }
        let found = self.find(path)?.ok_or(Error::IsADirectory)?;
        let set = found.set;
        if set.is_dir() {
            return Err(Error::IsADirectory);
        }
        if set.valid_data_length > set.data_length || set.data_length > self.total_bytes() {
            return Err(Error::CorruptEntry);
        }
        let cluster_size = self.cluster_bytes();
        let clusters = set.data_length.div_ceil(u64::from(cluster_size)) as u32;
        let mut report = StraightenReport {
            file_size: set.data_length,
            valid_data_length: set.valid_data_length,
            cluster_size,
            clusters,
            fragments: 0,
            original_offset: None,
            offset: None,
            status: StraightenStatus::Empty,
        };
        if clusters == 0 {
            if set.first_cluster != 0 {
                return Err(Error::CorruptEntry);
            }
            return Ok(report);
        }
        if set.flags & layout::SECFLAG_ALLOC_POSSIBLE == 0 {
            return Err(Error::CorruptEntry);
        }

        let mut scratch = [0u8; S];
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
        report.fragments = 1;
        for i in 0..clusters {
            if metadata(cluster) || !bitmap.used(self, cluster)? {
                return Err(Error::CorruptChain);
            }
            if contiguous {
                // NoFatChain allocations have no meaningful FAT entries.
                cluster += 1;
                continue;
            }
            // Require EOC at precisely the declared length. This also
            // rejects cycles without a visited set or a second traversal.
            match self.next_cluster(cluster)? {
                Some(next) if i + 1 < clusters => {
                    if next != cluster + 1 {
                        report.fragments += 1;
                    }
                    cluster = next;
                }
                None if i + 1 == clusters => {}
                _ => return Err(Error::CorruptChain),
            }
        }
        let offset =
            |c| (geom.cluster_first_sector(c) - geom.part_start) * u64::from(geom.bytes_per_sector);
        report.original_offset = Some(offset(set.first_cluster));
        if report.fragments == 1 {
            report.status = StraightenStatus::AlreadyContiguous;
            report.offset = report.original_offset;
            return Ok(report);
        }

        // A free FAT entry alone cannot distinguish unallocated space from
        // NoFatChain data. Follow the ordinary allocator's conservative rule
        // and require both tables to agree that the run is unused.
        let mut run = 0;
        let mut dest = None;
        for c in 2..self.geom.cluster_count + 2 {
            if bitmap.used(self, c)? || metadata(c) || self.fat_entry(c)? != layout::FAT_FREE {
                run = 0;
                continue;
            }
            run += 1;
            if run == clusters {
                dest = Some(c + 1 - run);
                break;
            }
        }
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
        self.copy_to_run(
            set.first_cluster,
            first,
            clusters,
            set.valid_data_length,
            sector,
        )?;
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
        self.free_chain(set.first_cluster)?;
        self.flush()?;
        report.status = StraightenStatus::Moved;
        Ok(report)
    }

    fn copy_to_run(
        &mut self,
        mut src: u32,
        first: u32,
        clusters: u32,
        mut valid: u64,
        sector: &mut [u8],
    ) -> Result<(), Error<D::Error>> {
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
                src = self.next_cluster(src)?.ok_or(Error::CorruptChain)?;
            }
        }
        Ok(())
    }
}
