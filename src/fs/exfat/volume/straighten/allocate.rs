//! Creation with placement constraints and growth of existing files.

use super::super::{Error, File, SectorDriver, Volume, entry, layout};
use crate::fs::Placement;

impl<D: SectorDriver, const S: usize> Volume<D, S> {
    /// Create a new, physically zeroed file in one contiguous allocation.
    /// Both the file and its final cluster's padding must fit `placement`,
    /// in bytes relative to this volume. A zero-length file has no run.
    ///
    /// Existing names are never replaced. Returns [`Error::NoSpace`] if
    /// no run fits or the parent directory cannot grow. No allocator is
    /// needed. TexFAT's two allocation tables are unsupported.
    pub fn create_contiguous_in(
        &mut self,
        path: &str,
        size: u64,
        placement: Placement,
    ) -> Result<(), Error<D::Error>> {
        if !placement.is_valid() {
            return Err(Error::Unsupported("invalid placement constraints"));
        }
        if self.geom.number_of_fats != 1 {
            return Err(Error::Unsupported("contiguous creation on TexFAT"));
        }
        if size == 0 {
            self.create_file(path)?;
            return self.flush();
        }
        self.require_bitmap()?;
        let (parent, name) = self.parent_of(path)?;
        self.check_name(name)?;
        if self.find_in_dir(&parent.stream, name)?.is_some() {
            return Err(Error::AlreadyExists);
        }
        let count = size.div_ceil(u64::from(self.cluster_bytes()));
        if count > u64::from(self.geom.cluster_count) {
            return Err(Error::NoSpace);
        }
        let mut scratch = [0; S];
        let first = self
            .find_placement(
                count as u32,
                placement,
                Some(parent.first_cluster()),
                &mut scratch,
            )?
            .ok_or(Error::NoSpace)?;
        let set = entry::SetBuilder::new(
            name,
            layout::ATTR_ARCHIVE,
            layout::SECFLAG_ALLOC_POSSIBLE | layout::SECFLAG_NO_FAT_CHAIN,
            first,
            size,
            size,
            entry::stamp_of(self.now),
            self.name_hash(name)?,
        )?;

        // As in relocation, initialize the entire free run before claiming
        // it. Reuse the bitmap page as zero-filled sector scratch.
        let sector = &mut scratch[..self.bps()];
        sector.fill(0);
        let start = self.geom.cluster_first_sector(first);
        for i in 0..count * u64::from(self.geom.sectors_per_cluster) {
            self.write_sectors_direct(start + i, sector)?;
        }
        let publish = (|| {
            self.mark_run(first, count, true)?;
            self.flush()?;
            self.insert_set(&parent, &set)
        })();
        if let Err(e) = publish {
            self.mark_run(first, count, false)?;
            self.flush()?;
            return Err(e);
        }
        self.flush()
    }

    /// Grow an existing regular file to at least `size` bytes. Files that
    /// are already large enough are unchanged. The initialized prefix is
    /// preserved and the remainder is physically zeroed before publication.
    /// New clusters need not be contiguous. Close existing handles first.
    pub fn preallocate(&mut self, path: &str, size: u64) -> Result<(), Error<D::Error>> {
        if self.geom.number_of_fats != 1 {
            return Err(Error::Unsupported("preallocation on TexFAT"));
        }
        let found = self.find(path)?.ok_or(Error::IsADirectory)?;
        if found.set.is_dir() {
            return Err(Error::IsADirectory);
        }
        if found.set.data_length >= size {
            return Ok(());
        }
        self.walk_layout(&found, &mut |_| {}, &mut [0; S])?;
        File::from_found(&found).grow_initialized(self, size)
    }
}
