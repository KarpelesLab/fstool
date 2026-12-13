//! Shared reporting for Image handles and the CLI.

use super::*;
use crate::inspect::{self, AnyFs, Target};

/// Capacity and storage use of an image or selected volume. All sizes
/// are bytes. Missing measurements mean unavailable, not zero.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
#[non_exhaustive]
pub struct ImageStats {
    /// Outer container (`raw`, `luks` or `qcow2`).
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
    fn base(path: &Path, source: Source, virtual_bytes: u64, read_only: bool) -> Result<Self> {
        #[cfg(unix)]
        let allocated_bytes = {
            use std::os::unix::fs::MetadataExt;
            Some(path.metadata()?.blocks().saturating_mul(512))
        };
        #[cfg(not(unix))]
        let allocated_bytes = None;
        Ok(Self {
            container: if source.kind == ImageKind::Raw && source.encrypted {
                "luks"
            } else {
                source.kind.name()
            },
            encrypted: source.encrypted,
            partition: source.partition,
            filesystem: None,
            virtual_bytes,
            allocated_bytes,
            free_bytes: None,
            growth_limit: None,
            reclaimable_bytes: reclaimable(path, source, read_only)?,
            backing_chain: source.backing_chain(path)?,
        })
    }

    #[cfg(feature = "ext")]
    fn layout_limit(&self, source: Source, ext: &Ext) -> Option<u64> {
        if self.partition.is_some() || self.encrypted {
            return None;
        }
        ext.layout_growth_limit().map(|n| n.min(source.limit))
    }
}

fn reclaimable(_path: &Path, _source: Source, _read_only: bool) -> Result<Option<u64>> {
    #[cfg(feature = "qcow2")]
    if _read_only && _source.kind == ImageKind::Qcow2 && !_source.encrypted {
        use crate::block::qcow2::{ReclaimOpts, reclaim};
        let opts = ReclaimOpts {
            partition: _source.partition,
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

/// Inspect a raw, LUKS or qcow2 image without modifying it. This also
/// supports non-ext filesystems and whole partitioned disks. Like the
/// CLI, [`Target::parse`] accepts `disk.img:1` for the first partition.
/// The partition index in the result is zero-based.
///
/// On qcow2 this scans allocated clusters for the reclaimable byte count.
/// No changes are made to attached journals.
pub fn stats(target: &Target) -> Result<ImageStats> {
    let path = absolute(&target.path)?;
    let Disk { source, mut dev } =
        Disk::open(&path, target.partition, target.password.as_deref(), true)?;
    let mut result = ImageStats::base(&path, source, dev.total_size(), true)?;
    if target.partition.is_none() && inspect::detect_partition_table(&mut dev)?.is_some() {
        return Ok(result);
    }
    let read_fs = |dev: &mut dyn BlockDevice, _replayed: bool| -> Result<ImageStats> {
        let mut fs = AnyFs::open(dev)?;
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
            result.growth_limit = result.layout_limit(source, ext);
        }
        Ok(result)
    };
    if source.encrypted {
        read_fs(&mut dev, false)
    } else {
        inspect::with_recovered_view(&mut dev, &source.journal(&path), read_fs)
    }
}

impl Image {
    /// Inspect this open volume without flushing or closing it. Read-only
    /// qcow2 handles scan allocated clusters for the reclamation estimate.
    pub fn stats(&mut self) -> Result<ImageStats> {
        let mut result =
            ImageStats::base(&self.path, self.source, self.virtual_size(), self.read_only)?;
        result.filesystem = Some(self.filesystem());
        result.free_bytes = Some(self.statfs()?.free_bytes());
        result.growth_limit = self.growth_limit();
        #[cfg(feature = "ext")]
        if self.read_only
            && let Some(ext) = self.volume.ext()
        {
            result.growth_limit = result.layout_limit(self.source, ext);
        }
        Ok(result)
    }

    /// List resolved backing paths from immediate parent to oldest base.
    /// Raw images and standalone containers return an empty vector.
    pub fn backing_chain(&self) -> Result<Vec<PathBuf>> {
        self.source.backing_chain(&self.path)
    }

    /// Run the bounded native ext, FAT or exFAT verifier on the last committed filesystem
    /// metadata. Call [`Self::flush`] first to include pending edits.
    /// This method does not write or repair the volume.
    pub fn verify_with(
        &mut self,
        opts: &crate::fs::verify::VerifyOpts,
    ) -> Result<crate::fs::verify::VerifyReport> {
        match &self.volume {
            #[cfg(feature = "ext")]
            Volume::Ext(_) => crate::fs::ext::verify::verify(&mut self.dev, opts),
            #[cfg(feature = "fat")]
            Volume::Fat(_) => crate::fs::fat::verify::verify(&mut self.dev, opts),
            #[cfg(feature = "exfat")]
            Volume::Exfat(_) => crate::fs::exfat::verify::verify(&mut self.dev, opts),
        }
    }

    /// Check the last committed filesystem metadata with the default limits.
    /// Returns an error on any defect or incomplete check. For detailed
    /// findings use [`Self::verify_with`].
    /// This does not validate qcow2 reference counts.
    pub fn verify(&mut self) -> Result<()> {
        let report = self.verify_with(&Default::default())?;
        if let Some(error) = report.errors().next() {
            return Err(Error::InvalidImage(error.to_string()));
        }
        if !report.is_clean() {
            return Err(Error::InvalidImage(format!(
                "image: verification incomplete ({:?})",
                report.truncated
            )));
        }
        Ok(())
    }
}
