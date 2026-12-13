//! Layout and placement in the filesystem's byte address space.
//!
//! On a partition, offsets exclude the partition start. Use the backing
//! device's logical address space, even if it is an image container.

/// Constraints on a contiguous allocation, in volume-relative bytes.
/// The default accepts every start cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placement {
    /// Start at a multiple of this many bytes. Must be a power of two.
    pub alignment: u64,
    /// Earliest permitted start.
    pub min_offset: u64,
    /// Exclusive limit, including the final cluster's padding.
    pub end: Option<u64>,
}

impl Default for Placement {
    fn default() -> Self {
        Self {
            alignment: 1,
            min_offset: 0,
            end: None,
        }
    }
}

impl Placement {
    /// Check the constraint itself. Even valid constraints can be
    /// unsatisfiable on a volume with an unaligned data area.
    pub fn is_valid(self) -> bool {
        self.alignment.is_power_of_two() && self.end.is_none_or(|end| end >= self.min_offset)
    }

    /// Whether a run of `bytes` (including cluster padding) fits here.
    pub fn accepts(self, offset: u64, bytes: u64) -> bool {
        self.is_valid()
            && offset >= self.min_offset
            && offset.is_multiple_of(self.alignment)
            && offset
                .checked_add(bytes)
                .is_some_and(|end| end <= self.end.unwrap_or(u64::MAX))
    }
}

/// A consecutive run in file order. Excludes slack beyond the end of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct FileExtent {
    /// Byte offset within the file.
    pub file_offset: u64,
    /// Byte offset within the volume.
    pub offset: u64,
    /// Logical bytes in this run.
    pub length: u64,
    /// Bytes that can be read directly. Supply zeros for the rest on exFAT.
    pub valid_bytes: u64,
}

/// Summary returned after a successful traversal of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct LayoutSummary {
    /// Logical bytes in the file.
    pub file_size: u64,
    /// Bytes initialized according to the filesystem.
    pub valid_data_length: u64,
    /// Allocation unit in bytes.
    pub cluster_size: u32,
    /// Total consecutive runs.
    pub fragments: u32,
}

/// File contents mapped to runs in logical file order.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct FileLayout {
    /// Basic size and fragmentation information.
    #[cfg_attr(feature = "json", serde(flatten))]
    pub summary: LayoutSummary,
    /// Consecutive runs, sorted by file offset.
    pub extents: alloc::vec::Vec<FileExtent>,
}

/// Distribution of available contiguous space.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct FreeSpaceStats {
    /// Total available bytes.
    pub free_bytes: u64,
    /// Count of distinct free runs.
    pub runs: u64,
    /// Size of the largest free run.
    pub largest_bytes: u64,
    /// Start of the first largest run, relative to the volume.
    pub largest_offset: Option<u64>,
    /// Run counts by size in bytes: under 4 KiB, 4–64 KiB, 64 KiB–1 MiB,
    /// 1–16 MiB, 16–256 MiB and at least 256 MiB. Upper limits excluded.
    pub histogram: [u64; 6],
}

impl FreeSpaceStats {
    /// Percentage of free space outside the largest run, rounded down.
    pub fn fragmentation_percent(&self) -> u8 {
        if self.free_bytes == 0 {
            return 0;
        }
        ((self.free_bytes.saturating_sub(self.largest_bytes) as u128 * 100)
            / u128::from(self.free_bytes)) as u8
    }

    #[cfg(any(feature = "alloc", feature = "fat"))]
    pub(crate) fn record(&mut self, start: u64, len: u64) {
        if len == 0 {
            return;
        }
        self.free_bytes += len;
        self.runs += 1;
        if len > self.largest_bytes {
            self.largest_bytes = len;
            self.largest_offset = Some(start);
        }
        let bin = [1 << 12, 1 << 16, 1 << 20, 1 << 24, 1 << 28].partition_point(|&cut| len >= cut);
        self.histogram[bin] += 1;
    }
}

#[cfg(feature = "fat")]
pub(crate) struct LayoutVisitor<'a> {
    emit: &'a mut dyn FnMut(FileExtent),
    summary: LayoutSummary,
    pos: u64,
    start: u64,
    bytes: u64,
}

#[cfg(feature = "fat")]
impl<'a> LayoutVisitor<'a> {
    pub fn new(
        file_size: u64,
        valid_data_length: u64,
        cluster_size: u32,
        emit: &'a mut dyn FnMut(FileExtent),
    ) -> Self {
        Self {
            emit,
            summary: LayoutSummary {
                file_size,
                valid_data_length,
                cluster_size,
                fragments: 0,
            },
            pos: 0,
            start: 0,
            bytes: 0,
        }
    }

    pub fn cluster(&mut self, offset: u64) {
        if self.bytes != 0 && self.start + self.bytes != offset {
            self.flush();
        }
        if self.bytes == 0 {
            self.start = offset;
        }
        self.bytes += u64::from(self.summary.cluster_size);
    }

    fn flush(&mut self) {
        if self.bytes == 0 {
            return;
        }
        let length = self.bytes.min(self.summary.file_size - self.pos);
        (self.emit)(FileExtent {
            file_offset: self.pos,
            offset: self.start,
            length,
            valid_bytes: length.min(self.summary.valid_data_length.saturating_sub(self.pos)),
        });
        self.summary.fragments += 1;
        self.pos += length;
        self.bytes = 0;
    }

    pub fn finish(mut self) -> LayoutSummary {
        self.flush();
        self.summary
    }
}

#[cfg(feature = "std")]
impl crate::inspect::AnyFs {
    /// Map a file to volume-relative extents. Flush pending edits before inspecting.
    pub fn file_layout(
        &mut self,
        dev: &mut dyn crate::block::BlockDevice,
        path: &crate::path::Path,
    ) -> crate::Result<crate::fs::FileLayout> {
        self.as_filesystem_mut().file_layout(dev, path)
    }

    /// Measure usable free runs and fragmentation. Flush outstanding edits first.
    pub fn free_space_stats(
        &mut self,
        dev: &mut dyn crate::block::BlockDevice,
    ) -> crate::Result<crate::fs::FreeSpaceStats> {
        self.as_filesystem_mut().free_space_stats(dev)
    }

    /// Relocate a file to a run within the given volume-relative bounds. Close handles first.
    pub fn straighten_in(
        &mut self,
        dev: &mut dyn crate::block::BlockDevice,
        path: &crate::path::Path,
        placement: crate::fs::Placement,
        opts: &crate::fs::StraightenOpts,
    ) -> crate::Result<crate::fs::StraightenReport> {
        self.as_filesystem_mut()
            .straighten_in(dev, path, placement, opts)
    }

    /// Create a zeroed file in one run within volume-relative bounds. Never replace an existing file.
    pub fn create_contiguous_in(
        &mut self,
        dev: &mut dyn crate::block::BlockDevice,
        path: &crate::path::Path,
        size: u64,
        placement: crate::fs::Placement,
    ) -> crate::Result<()> {
        self.as_filesystem_mut()
            .create_contiguous_in(dev, path, size, placement)
    }

    /// Create a zeroed file in one contiguous run. Fail if the path already exists.
    pub fn create_contiguous(
        &mut self,
        dev: &mut dyn crate::block::BlockDevice,
        path: &crate::path::Path,
        size: u64,
    ) -> crate::Result<()> {
        self.as_filesystem_mut().create_contiguous(dev, path, size)
    }

    /// Extend an existing file to at least this size. The new bytes read as zero and may be fragmented. Close handles first.
    pub fn preallocate(
        &mut self,
        dev: &mut dyn crate::block::BlockDevice,
        path: &crate::path::Path,
        size: u64,
    ) -> crate::Result<()> {
        self.as_filesystem_mut().preallocate(dev, path, size)
    }
}
#[cfg(feature = "std")]
impl crate::inspect::Target {
    /// Map a file to volume-relative extents. Flush pending edits before inspecting.
    pub fn file_layout(
        &self,
        path: impl AsRef<std::path::Path>,
    ) -> crate::Result<crate::fs::FileLayout> {
        let run = |dev: &mut dyn crate::block::BlockDevice| {
            crate::inspect::AnyFs::open(dev)?.file_layout(dev, path.as_ref())
        };
        crate::inspect::with_target_device_read_only(self, run)
    }

    /// Measure usable free runs and fragmentation. Flush outstanding edits first.
    pub fn free_space_stats(&self) -> crate::Result<crate::fs::FreeSpaceStats> {
        let run = |dev: &mut dyn crate::block::BlockDevice| {
            crate::inspect::AnyFs::open(dev)?.free_space_stats(dev)
        };
        crate::inspect::with_target_device_read_only(self, run)
    }

    /// Relocate a file to a run within the given volume-relative bounds. Close handles first.
    pub fn straighten_in(
        &self,
        path: impl AsRef<std::path::Path>,
        placement: crate::fs::Placement,
        opts: &crate::fs::StraightenOpts,
    ) -> crate::Result<crate::fs::StraightenReport> {
        let run = |dev: &mut dyn crate::block::BlockDevice| {
            crate::inspect::AnyFs::open(dev)?.straighten_in(dev, path.as_ref(), placement, opts)
        };
        if opts.dry_run {
            crate::inspect::with_target_device_read_only(self, run)
        } else {
            crate::inspect::reject_compressed_for_mutation(self)?;
            crate::inspect::with_target_device(self, run)
        }
    }

    /// Create a zeroed file in one run within volume-relative bounds. Never replace an existing file.
    pub fn create_contiguous_in(
        &self,
        path: impl AsRef<std::path::Path>,
        size: u64,
        placement: crate::fs::Placement,
    ) -> crate::Result<()> {
        let run = |dev: &mut dyn crate::block::BlockDevice| {
            crate::inspect::AnyFs::open(dev)?.create_contiguous_in(
                dev,
                path.as_ref(),
                size,
                placement,
            )
        };
        crate::inspect::reject_compressed_for_mutation(self)?;
        crate::inspect::with_target_device(self, run)
    }

    /// Create a zeroed file in one contiguous run. Fail if the path already exists.
    pub fn create_contiguous(
        &self,
        path: impl AsRef<std::path::Path>,
        size: u64,
    ) -> crate::Result<()> {
        let run = |dev: &mut dyn crate::block::BlockDevice| {
            crate::inspect::AnyFs::open(dev)?.create_contiguous(dev, path.as_ref(), size)
        };
        crate::inspect::reject_compressed_for_mutation(self)?;
        crate::inspect::with_target_device(self, run)
    }

    /// Extend an existing file to at least this size. The new bytes read as zero and may be fragmented. Close handles first.
    pub fn preallocate(&self, path: impl AsRef<std::path::Path>, size: u64) -> crate::Result<()> {
        let run = |dev: &mut dyn crate::block::BlockDevice| {
            crate::inspect::AnyFs::open(dev)?.preallocate(dev, path.as_ref(), size)
        };
        crate::inspect::reject_compressed_for_mutation(self)?;
        crate::inspect::with_target_device(self, run)
    }
}
