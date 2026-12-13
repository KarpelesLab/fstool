//! Relocate a fragmented file to a single contiguous allocation.
//!
//! A successful move changes the file's physical placement. Do not retain
//! open file handles, mappings or cached sector addresses across this call.
//! Offsets are relative to byte zero of the mounted volume. For a partition,
//! add the partition's byte offset to address the underlying logical disk.

/// Options for a single file relocation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StraightenOpts {
    /// Locate a free run and report the proposed move without writing.
    /// The run is not reserved. A subsequent move searches again.
    pub dry_run: bool,
}

/// Outcome of a straightening request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "json",
    derive(serde::Serialize),
    serde(rename_all = "snake_case")
)]
#[non_exhaustive]
pub enum StraightenStatus {
    /// The file has no data.
    Empty,
    /// All the file's clusters were already adjacent and in order.
    AlreadyContiguous,
    /// A dry run found a suitable free region.
    WouldMove,
    /// The file now occupies a single extent at the reported offset.
    Moved,
    /// No single free run was large enough. The file is unchanged.
    NoSpace,
}

/// The original layout of a file and the result of a relocation request.
///
/// Check [`status`](Self::status) before using [`offset`](Self::offset).
/// A dry run can report a proposed offset even though the file remains
/// fragmented. Use [`contiguous_range`](Self::contiguous_range) for the
/// actual byte range of the file after the operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
#[non_exhaustive]
#[must_use = "check the status before using a file as contiguous"]
pub struct StraightenReport {
    /// Whether the file changed, was already contiguous, or could not be moved.
    pub status: StraightenStatus,
    /// Logical length in bytes, excluding cluster padding.
    pub file_size: u64,
    /// Initialized prefix according to the filesystem. exFAT can have a
    /// shorter valid length. Its remaining bytes must read as zero even
    /// when storage still holds unrelated contents.
    pub valid_data_length: u64,
    /// Allocation unit in bytes.
    pub cluster_size: u32,
    /// Number of allocated clusters in the file.
    pub clusters: u32,
    /// Number of contiguous runs before the request.
    pub fragments: u32,
    /// Volume-relative byte offset of the first original cluster, if any.
    pub original_offset: Option<u64>,
    /// Volume-relative start of the contiguous run (proposed on dry runs).
    /// Absent for an empty file or if no suitable space was found.
    pub offset: Option<u64>,
}

impl StraightenReport {
    #[cfg(feature = "fat")]
    pub(crate) fn from_layout(layout: super::LayoutSummary, original_offset: Option<u64>) -> Self {
        Self {
            status: StraightenStatus::Empty,
            file_size: layout.file_size,
            valid_data_length: layout.valid_data_length,
            cluster_size: layout.cluster_size,
            fragments: layout.fragments,
            clusters: layout.file_size.div_ceil(u64::from(layout.cluster_size)) as u32,
            original_offset,
            offset: None,
        }
    }
    #[cfg(feature = "fat")]
    pub(crate) fn fits(&mut self, placement: super::Placement) -> bool {
        if self.fragments == 1
            && self.original_offset.is_some_and(|offset| {
                placement.accepts(
                    offset,
                    u64::from(self.clusters) * u64::from(self.cluster_size),
                )
            })
        {
            self.status = StraightenStatus::AlreadyContiguous;
            self.offset = self.original_offset;
            return true;
        }
        false
    }

    /// Actual contiguous logical file data, excluding tail padding. Returns
    /// `None` for an empty file, a proposed move, or a failed space search.
    /// Also returns `None` if an already-contiguous exFAT file has an
    /// uninitialized tail, because reading the underlying sectors would
    /// expose stale bytes. A move physically zeroes the tail. For a
    /// shorter valid prefix see [`Self::valid_data_range`].
    /// Recheck after modifying or replacing the file.
    pub fn contiguous_range(&self) -> Option<core::ops::Range<u64>> {
        if self.status == StraightenStatus::AlreadyContiguous
            && self.valid_data_length < self.file_size
        {
            return None;
        }
        self.range(self.file_size)
    }

    /// Safe raw byte range of the initialized prefix when contiguous.
    /// Synthesize zeros for any remaining logical bytes up to `file_size`.
    /// No range is returned for a fragmented or empty file.
    pub fn valid_data_range(&self) -> Option<core::ops::Range<u64>> {
        self.range(self.valid_data_length)
    }

    fn range(&self, len: u64) -> Option<core::ops::Range<u64>> {
        match self.status {
            StraightenStatus::AlreadyContiguous | StraightenStatus::Moved => {
                let start = self.offset?;
                Some(start..start.checked_add(len)?)
            }
            _ => None,
        }
    }
}

#[cfg(all(feature = "alloc", feature = "fat"))]
pub(crate) use hosted::Sectors;

// The hosted and allocator-free APIs share the same on-disk implementation.
// Use the filesystem's sector size, which can differ from the device's I/O unit.
#[cfg(all(feature = "alloc", feature = "fat"))]
mod hosted {
    use crate::block::BlockDevice;
    use crate::device::SectorDriver;

    pub(crate) struct Sectors<'a> {
        dev: &'a mut dyn BlockDevice,
        size: u32,
        dirty: bool,
    }

    impl<'a> Sectors<'a> {
        pub(crate) fn new(dev: &'a mut dyn BlockDevice, sector_size: u32) -> Self {
            Self {
                dev,
                size: sector_size,
                dirty: false,
            }
        }
    }

    impl SectorDriver for Sectors<'_> {
        type Error = crate::Error;

        fn sector_size(&self) -> u32 {
            self.size
        }
        fn sector_count(&self) -> u64 {
            self.dev
                .total_size()
                .checked_div(u64::from(self.size))
                .unwrap_or(0)
        }
        fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> crate::Result<()> {
            self.dev.read_at(lba * u64::from(self.size), buf)
        }
        fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> crate::Result<()> {
            self.dirty = true;
            self.dev.write_at(lba * u64::from(self.size), buf)
        }
        fn flush(&mut self) -> crate::Result<()> {
            // Volume also flushes on drop, including read-only inspections.
            if self.dirty {
                self.dev.sync()?;
                self.dirty = false;
            }
            Ok(())
        }
    }
}
