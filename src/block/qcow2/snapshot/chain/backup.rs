//! Incremental backups use immutable external snapshots as checkpoints.
//! The L2 mappings in later layers are already a persistent change log.

use super::{Chain, Destination, ParentDigest, Qcow2Backend, candidates, rebuild};
use crate::block::imageops;
use crate::{Error, Result};
use std::ops::Range;
use std::path::Path;

/// Logical changes since an immutable backing image. A consumer updating
/// a copy of the checkpoint must first resize it to `virtual_bytes`
/// (zero-fill any growth), then copy each range from the leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
#[non_exhaustive]
pub struct ChangeSet {
    /// Checkpoint size in bytes.
    pub previous_bytes: u64,
    /// Leaf size in bytes. Even an empty set of ranges can carry a resize.
    pub virtual_bytes: u64,
    /// Sum of range lengths, including bytes rewritten with identical data.
    pub changed_bytes: u64,
    /// Sorted, disjoint guest byte ranges with exclusive ends. Includes
    /// zero overrides, compressed data and regions masked by a shorter layer.
    pub ranges: Vec<Range<u64>>,
}

impl Chain {
    fn checkpoint(&self, since: &Path) -> Result<usize> {
        self.layers
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, layer)| imageops::same_file(&layer.info.path, since))
            .map(|(i, _)| i)
            .ok_or_else(|| {
                Error::InvalidArgument(format!(
                    "snapshot: {} is not a backing ancestor of {}",
                    since.display(),
                    self.layers[0].info.path.display()
                ))
            })
    }

    fn changes(&self, checkpoint: usize) -> ChangeSet {
        let virtual_bytes = self.device.total_size();
        let cs = self.layers[0].info.cluster_size.unwrap_or(65536);
        let ranges = candidates(&self.layers, &self.layers[checkpoint..], virtual_bytes, cs);
        ChangeSet {
            previous_bytes: self.layers[checkpoint].info.virtual_size,
            virtual_bytes,
            changed_bytes: ranges.iter().map(|r| r.end - r.start).sum(),
            ranges,
        }
    }
}

impl Qcow2Backend {
    /// Collect cluster-aligned changes since a named backing ancestor.
    /// Verified qcow2 mappings supply the change history. An allocated
    /// cluster is reported even if its data matches the checkpoint.
    /// Keep both the leaf and its ancestors immutable while using this list.
    pub fn changed_ranges(src: impl AsRef<Path>, since: impl AsRef<Path>) -> Result<ChangeSet> {
        let chain = Chain::open(src.as_ref())?;
        Ok(chain.changes(chain.checkpoint(since.as_ref())?))
    }

    /// Publish an incremental backup as a new standard qcow2 overlay on
    /// `since`. Only changed ranges need data comparisons. Clusters that
    /// match the checkpoint are inherited. Intermediate overlays are no
    /// longer needed by the result. Keep the checkpoint and its ancestors
    /// unchanged and available. Use [`Self::backup_with_digest`] to detect
    /// changes to the checkpoint.
    ///
    /// ```no_run
    /// use fstool::block::Qcow2Backend;
    /// # fn main() -> fstool::Result<()> {
    /// let changes = Qcow2Backend::backup("today.qcow2", "sunday.raw", "delta.qcow2")?;
    /// println!("{} changed bytes", changes.changed_bytes);
    /// Qcow2Backend::restore("delta.qcow2", "restored.raw")?;
    /// # Ok(()) }
    /// ```
    pub fn backup(
        src: impl AsRef<Path>,
        since: impl AsRef<Path>,
        output: impl AsRef<Path>,
    ) -> Result<ChangeSet> {
        Self::backup_impl(
            src.as_ref(),
            since.as_ref(),
            output.as_ref(),
            Destination::Qcow2,
        )
    }

    /// Like [`Self::backup`], but store a SHA-256 digest of the entire logical
    /// checkpoint in the delta's qcow2 header. Requires `qcow2-crypto`.
    /// [`Self::restore`] verifies the recorded hash. For an untrusted delta
    /// provide a separately obtained hash via [`ParentDigest::Expected`].
    pub fn backup_with_digest(
        src: impl AsRef<Path>,
        since: impl AsRef<Path>,
        output: impl AsRef<Path>,
    ) -> Result<ChangeSet> {
        Self::backup_impl(
            src.as_ref(),
            since.as_ref(),
            output.as_ref(),
            Destination::DigestBackup,
        )
    }

    fn backup_impl(
        src: &Path,
        since: &Path,
        output: &Path,
        destination: Destination,
    ) -> Result<ChangeSet> {
        let mut chain = Chain::open(src)?;
        let index = chain.checkpoint(since)?;
        let changes = chain.changes(index);
        rebuild(
            &mut *chain.device,
            &chain.layers,
            &chain.layers[index..],
            output,
            destination,
        )?;
        Ok(changes)
    }

    /// Restore a differential overlay and its backing chain into a new,
    /// independent image. Validates chain metadata and checks for pending
    /// recovery before publication. Select qcow2 by extension, otherwise raw.
    pub fn restore(delta: impl AsRef<Path>, output: impl AsRef<Path>) -> Result<()> {
        Self::restore_with_digest(delta, output, ParentDigest::IfPresent)
    }

    /// Restore an incremental backup after checking the logical parent
    /// against the selected digest policy. Checking a trusted parent does
    /// not authenticate the delta itself.
    pub fn restore_with_digest(
        delta: impl AsRef<Path>,
        output: impl AsRef<Path>,
        policy: ParentDigest<'_>,
    ) -> Result<()> {
        let mut chain = Chain::open_checked(delta.as_ref(), policy)?;
        if chain.layers.len() < 2 {
            return Err(Error::InvalidArgument(
                "snapshot: restore needs an incremental overlay and its checkpoint".into(),
            ));
        }
        let out = output.as_ref();
        rebuild(
            &mut *chain.device,
            &chain.layers,
            &[],
            out,
            Destination::standalone(out),
        )
    }
}
