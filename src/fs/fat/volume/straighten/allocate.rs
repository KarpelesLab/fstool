//! Create a zeroed run or grow an existing file without a heap.

use super::super::{Attributes, File};
use super::{Error, FatKind, Placement, SectorDriver, Volume};

impl<D: SectorDriver, const S: usize> Volume<D, S> {
    /// Create a new file of exactly `size` bytes in one free run.
    ///
    /// Placement constraints apply to whole clusters, relative to the
    /// volume start. All allocated bytes, including padding after EOF,
    /// are zeroed before the directory entry is created. An empty file
    /// requires no data clusters. An existing path is never overwritten.
    ///
    /// Flush outstanding writes before calling. A failed final device
    /// flush leaves publication uncertain. Remount and check the volume
    /// after an I/O error.
    pub fn create_contiguous_in(
        &mut self,
        path: &str,
        size: u64,
        placement: Placement,
    ) -> Result<(), Error<D::Error>> {
        if !placement.is_valid() {
            return Err(Error::Unsupported("invalid placement constraints"));
        }
        let len = u32::try_from(size).map_err(|_| Error::FileTooLarge)?;
        let (parent, leaf) = self.vacant_name(path)?;
        if len == 0 {
            self.add_entry(&parent, leaf, Attributes::ARCHIVE, 0, 0)?;
            return self.flush();
        }
        let count = len.div_ceil(self.cluster_bytes());
        let (start, free) = self.find_placement(count, placement, None, false)?;
        let start = start.ok_or(Error::NoSpace)?;

        // A data failure here needs no cleanup. The entire run is free,
        // and no other file can allocate anything during this operation.
        let zeros = [0; S];
        let first = self.geom.cluster_first_sector(start);
        for i in 0..count * self.geom.sectors_per_cluster {
            self.write_sectors_direct(first + i, &zeros[..self.bps()])?;
        }
        if self.kind() == FatKind::Fat32 {
            self.free_count = Some(free);
        }
        let original_free = self.free_count;
        if let Err(err) = self.reserve_run(start, count) {
            // Even a partly written FAT12 entry belongs to this run.
            for n in start..start + count {
                self.set_fat_entry(n, 0)?;
            }
            self.free_count = original_free;
            self.flush()?;
            return Err(err);
        }

        // Persist the data and allocation first. Only release the run if
        // we know there is no short directory entry referring to it.
        if let Err(err) = self
            .flush()
            .and_then(|()| self.add_entry(&parent, leaf, Attributes::ARCHIVE, start, len))
        {
            self.free_chain(start)?;
            self.flush()?;
            return Err(err);
        }
        self.flush()
    }

    /// Grow an existing file to at least `size` bytes, preserving its
    /// contents and zeroing the extension. The new clusters need not be
    /// contiguous. Larger files are unchanged. Flush and retire open
    /// handles before calling, and reopen the file afterwards.
    pub fn preallocate(&mut self, path: &str, size: u64) -> Result<(), Error<D::Error>> {
        let len = u32::try_from(size).map_err(|_| Error::FileTooLarge)?;
        let old = self.metadata(path)?;
        if old.is_dir() {
            return Err(Error::IsADirectory);
        }
        if old.len >= len {
            return Ok(());
        }
        // Validate the old chain before any zero fill or allocation.
        self.walk_layout(old, &mut |_| {})?;
        let mut file = File::new(old.first_cluster, old.len, old.loc);
        file.set_len(self, len)?;
        if let Err(err) = self
            .flush()
            .and_then(|()| self.update_entry(old.loc, file.first_cluster(), len))
        {
            file.set_len(self, old.len)?;
            self.flush()?;
            return Err(err);
        }
        self.flush()
    }
}
