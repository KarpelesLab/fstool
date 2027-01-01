//! Storage statistics shared by read-only inspection and open Image handles.

use crate::block::BlockDevice;
use crate::inspect::{self, AnyFs, Target};
use crate::{Error, Result};
use std::path::{Path, PathBuf, absolute};

/// Capacity and storage use of an image or selected volume. All sizes
/// are bytes. Missing measurements mean unavailable, not zero.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
#[non_exhaustive]
pub struct ImageStats {
    /// Outer container or compression codec, for example `raw`, `udif` or `gzip`.
    pub container: &'static str,
    /// Whether the opened container encrypts guest data.
    pub encrypted: bool,
    /// Zero-based partition, or `None` for the whole image.
    pub partition: Option<usize>,
    /// Detected filesystem, or `None` for a whole partitioned disk.
    pub filesystem: Option<&'static str>,
    /// Selected device capacity after decryption and partition selection.
    pub virtual_bytes: u64,
    /// Host storage allocated to this image file, including its metadata
    /// and all partitions, excluding backing files and external journals.
    /// Available on Unix hosts that report allocated blocks.
    pub allocated_bytes: Option<u64>,
    /// Free bytes reported by the selected filesystem.
    pub free_bytes: Option<u64>,
    /// Growth ceiling for this session, or the layout and container
    /// ceiling on a read-only inspection. A session cap is never persisted.
    pub growth_limit: Option<u64>,
    /// Guest bytes in private qcow2 clusters eligible for reclamation,
    /// measured by a dry run. Actual host space returned can differ.
    /// Only available for a supported, settled, read-only image.
    pub reclaimable_bytes: Option<u64>,
    /// Immediate parent through oldest ancestor, excluding this image.
    pub backing_chain: Vec<PathBuf>,
}

impl ImageStats {
    pub(crate) fn base(
        path: &Path,
        container: &'static str,
        encrypted: bool,
        partition: Option<usize>,
        virtual_bytes: u64,
        scan_reclaimable: bool,
    ) -> Result<Self> {
        #[cfg(unix)]
        let allocated_bytes = {
            use std::os::unix::fs::MetadataExt;
            let meta = path.metadata()?;
            (meta.is_file() && container != "split").then(|| meta.blocks().saturating_mul(512))
        };
        #[cfg(not(unix))]
        let allocated_bytes = None;
        #[cfg(feature = "qcow2")]
        let backing_chain = if container == "qcow2" {
            crate::block::Qcow2Backend::backing_chain(path)?
        } else {
            Vec::new()
        };
        #[cfg(not(feature = "qcow2"))]
        let backing_chain = Vec::new();
        let reclaimable_bytes = if container == "qcow2" && !encrypted && scan_reclaimable {
            reclaimable(path, partition)?
        } else {
            None
        };
        Ok(Self {
            container,
            encrypted,
            partition,
            filesystem: None,
            virtual_bytes,
            allocated_bytes,
            free_bytes: None,
            growth_limit: None,
            reclaimable_bytes,
            backing_chain,
        })
    }

    #[cfg(feature = "ext")]
    pub(crate) fn layout_limit(
        &self,
        limit: Option<u64>,
        ext: &crate::fs::ext::Ext,
    ) -> Option<u64> {
        if self.partition.is_some() || self.encrypted {
            return None;
        }
        Some(ext.layout_growth_limit()?.min(limit?))
    }
}

fn reclaimable(_path: &Path, _partition: Option<usize>) -> Result<Option<u64>> {
    #[cfg(feature = "qcow2")]
    {
        use crate::block::qcow2::{ReclaimOpts, reclaim};
        let opts = ReclaimOpts {
            partition: _partition,
            dry_run: true,
        };
        match reclaim(_path, &opts) {
            Ok(report) => {
                return Ok(Some(
                    report.stats.clusters_released * report.stats.cluster_size,
                ));
            }
            // A volume may be readable without a trusted free-space map.
            Err(Error::Unsupported(_) | Error::InvalidImage(_)) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// Inspect a filesystem, partition or whole disk through the read-only
/// container stack. `Target::parse("disk.img:1")` selects the first
/// partition. The partition index in the result is zero-based.
///
/// On qcow2 this scans allocated clusters to estimate reclaimable bytes.
/// Use [`stats_fast`] to skip that scan. Compressed inputs are expanded
/// in memory. Attached journals are never modified.
///
/// ```no_run
/// use fstool::inspect::{Target, stats};
/// let report = stats(&Target::parse("disk.vhdx:1"))?;
/// println!("{} bytes", report.virtual_bytes);
/// # Ok::<(), fstool::Error>(())
/// ```
pub fn stats(target: &Target) -> Result<ImageStats> {
    inspect_stats(target, true)
}

/// Like [`stats`], skipping the qcow2 reclamation dry run. The report
/// still includes virtual size, host allocation, parents and filesystem
/// free space. Its `reclaimable_bytes` field is always `None`.
pub fn stats_fast(target: &Target) -> Result<ImageStats> {
    inspect_stats(target, false)
}

fn inspect_stats(target: &Target, scan_reclaimable: bool) -> Result<ImageStats> {
    let path = absolute(&target.path)?;
    let mut image = crate::block::open_maybe_compressed(&path, target.password.as_deref(), true)?;
    let disk = image.dev.as_mut();
    let table = inspect::detect_partition_table(disk)?;
    let mut slice;
    let dev: &mut dyn BlockDevice = if let Some(index) = target.partition {
        let table = table
            .as_ref()
            .ok_or_else(|| Error::InvalidArgument("image: no partition table found".into()))?;
        slice = crate::part::slice_partition(table.as_table(), disk, index)?;
        &mut slice
    } else {
        disk
    };
    let mut result = ImageStats::base(
        &path,
        image.container,
        image.encrypted,
        target.partition,
        dev.total_size(),
        scan_reclaimable,
    )?;
    if target.partition.is_none() && table.is_some() {
        return Ok(result);
    }
    let read_fs = |dev: &mut dyn BlockDevice, _replayed: bool| -> Result<ImageStats> {
        let mut fs = AnyFs::open_with_password(dev, target.password.as_deref())?;
        result.filesystem = Some(fs.kind_string());
        let st = fs.statfs(dev)?;
        result.free_bytes = (st.blocks > 0).then(|| st.free_bytes());
        result.growth_limit = fs.growth_limit();
        #[cfg(feature = "ext")]
        #[allow(irrefutable_let_patterns)]
        if let AnyFs::Ext(ext) = &fs {
            if ext.needs_recovery() {
                return Err(Error::InvalidImage(
                    "image: recovery required before inspection".into(),
                ));
            }
            result.growth_limit = result.layout_limit(image.growth_limit, ext);
        }
        Ok(result)
    };
    if image.encrypted {
        read_fs(dev, false)
    } else {
        inspect::with_recovered_view(dev, &inspect::ext_journal_path(target), read_fs)
    }
}
