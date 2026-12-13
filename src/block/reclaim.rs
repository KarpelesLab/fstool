//! Filesystem free ranges shared by sparse and qcow2 image reclamation.

use std::ops::Range;
use std::path::Path;

use super::BlockDevice;
use crate::Result;

/// One volume whose free space was mapped.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MappedVolume {
    /// Partition index (0-based), `None` for an unpartitioned image.
    pub partition: Option<usize>,
    /// Byte offset of the volume in the image.
    pub offset: u64,
    /// Bytes covered by the filesystem, excluding partition slack.
    pub volume_size: u64,
    /// Filesystem, as [`crate::fs::free_space::FreeSpace::fs`] names it.
    pub fs: &'static str,
    /// Free bytes the filesystem reports.
    pub free_bytes: u64,
}

/// A partition that was left alone, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SkippedVolume {
    /// Partition index (0-based).
    pub partition: usize,
    /// Why its free space was not mapped (an unsupported filesystem, or
    /// none at all).
    pub reason: String,
}

type Mapped = (Vec<Range<u64>>, Vec<MappedVolume>, Vec<SkippedVolume>);

/// Free byte ranges of `dev`, in its own coordinates, across the volumes
/// selected by `partition`. Require at least one supported volume.
pub(super) fn map_free_space(
    path: &Path,
    dev: &mut dyn BlockDevice,
    partition: Option<usize>,
) -> Result<Mapped> {
    use crate::fs::free_space::free_space;
    let Some(table) = crate::inspect::detect_partition_table(dev)? else {
        if let Some(i) = partition {
            return Err(crate::Error::InvalidArgument(format!(
                "no partition table, so no partition {}",
                i.saturating_add(1)
            )));
        }
        let fs = free_space(dev)?;
        let vol = MappedVolume {
            partition: None,
            offset: 0,
            volume_size: fs.volume_size,
            fs: fs.fs,
            free_bytes: fs.free_bytes(),
        };
        return Ok((fs.ranges, vec![vol], Vec::new()));
    };
    let parts = table.partitions();
    check_disjoint(parts, u64::from(dev.block_size()))?;
    let wanted: Vec<usize> = match partition {
        Some(i) if i >= parts.len() => {
            return Err(crate::Error::InvalidArgument(format!(
                "partition {} out of range (have {})",
                i.saturating_add(1),
                parts.len()
            )));
        }
        Some(i) => vec![i],
        None => (0..parts.len()).collect(),
    };
    let mut free = Vec::new();
    let mut volumes = Vec::new();
    let mut skipped = Vec::new();
    for i in wanted {
        let mut slice = crate::part::slice_partition(table.as_table(), dev, i)?;
        let off = slice.parent_offset();
        let len = slice.total_size();
        match free_space(&mut slice) {
            Ok(fs) => {
                volumes.push(MappedVolume {
                    partition: Some(i),
                    offset: off,
                    volume_size: fs.volume_size,
                    fs: fs.fs,
                    free_bytes: fs.free_bytes(),
                });
                free.extend(
                    fs.ranges
                        .iter()
                        .filter(|r| r.end <= len)
                        .map(|r| r.start + off..r.end + off),
                );
            }
            // A partition with nothing mappable on it is skipped when
            // sweeping the whole table, but an explicit request must work.
            Err(crate::Error::Unsupported(why)) if partition.is_none() => {
                skipped.push(SkippedVolume {
                    partition: i,
                    reason: why,
                });
            }
            Err(e) => return Err(e),
        }
    }
    if volumes.is_empty() {
        let why: Vec<String> = skipped
            .iter()
            .map(|s| format!("partition {}: {}", s.partition + 1, s.reason))
            .collect();
        return Err(crate::Error::Unsupported(format!(
            "{}: no volume whose free space can be mapped ({})",
            path.display(),
            why.join("; ")
        )));
    }
    free.sort_unstable_by_key(|r| r.start);
    Ok((free, volumes, skipped))
}

/// Refuse a table whose partitions overlap: one volume's free space could
/// be another's data.
pub(super) fn check_disjoint(parts: &[crate::part::Partition], bs: u64) -> Result<()> {
    let mut spans: Vec<(u64, u64)> = parts
        .iter()
        .map(|p| {
            let s = p.start_lba.saturating_mul(bs);
            (s, s.saturating_add(p.size_lba.saturating_mul(bs)))
        })
        .collect();
    spans.sort_unstable();
    if spans.windows(2).any(|w| w[1].0 < w[0].1) {
        return Err(crate::Error::InvalidImage(
            "partition table has overlapping partitions — refusing to reclaim".into(),
        ));
    }
    Ok(())
}

/// Check that `free` is sorted and non-overlapping.
pub(super) fn check_ranges(free: &[Range<u64>], size: u64) -> Result<()> {
    let mut prev = 0u64;
    for r in free {
        if r.start < prev || r.start > r.end || r.end > size {
            return Err(crate::Error::InvalidArgument(
                "free ranges must be sorted, non-overlapping and inside the image".into(),
            ));
        }
        prev = r.end;
    }
    Ok(())
}
