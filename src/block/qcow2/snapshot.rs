//! Offline external snapshots. Keep all filesystem checks on the
//! read-only logical device, before opening the destination.

mod chain;
pub(super) use chain::verified_chain;
pub use chain::{ChangeSet, LayerInfo};

use std::path::{Path, PathBuf};

use super::Qcow2Backend;
use crate::block::{BlockDevice, imageops::ImageKind};
use crate::{Error, Result};

/// Only armed after exclusive creation, until all metadata is synced.
pub(super) struct Pending<'a>(pub Option<&'a Path>);

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if let Some(path) = self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Qcow2Backend {
    /// List all files a qcow2 image depends on, from its immediate parent
    /// to its oldest base. A standalone image returns an empty list.
    ///
    /// This reads only headers. Paths are resolved against each referring
    /// image, so the returned paths can be opened directly. Keep the listed
    /// files with the image when archiving or moving it. This cannot find
    /// *children* of an image, which are never recorded in their parent.
    pub fn backing_chain(image: impl AsRef<Path>) -> Result<Vec<PathBuf>> {
        let mut current = image.as_ref().to_owned();
        let mut chain = Vec::new();
        loop {
            if chain.len() > super::MAX_BACKING_DEPTH {
                return Err(Error::InvalidImage(
                    "qcow2: backing chain too deep or cyclic".into(),
                ));
            }
            let (header, head) = Self::read_header(&mut std::fs::File::open(&current)?)?;
            let Some(name) = Self::backing_name(&header, &head)? else {
                break;
            };
            current = Self::resolve_backing_path(&current, &name);
            chain.push(current.clone());
            if !Self::backing_is_qcow2(&current, Self::declared_backing_format(&header))? {
                break;
            }
        }
        Ok(chain)
    }

    /// Create an external snapshot of a closed raw or qcow2 image.
    ///
    /// The snapshot point is `base`. The returned **writable** qcow2 v3
    /// overlay at `output` inherits its exact virtual size and contents.
    /// It uses 64 KiB clusters and can grow independently. Both arguments
    /// are ordinary host paths. The header records the backing format and
    /// a path relative to the overlay where possible.
    ///
    /// Finish all writes and unmount first. This opens the parent read-only
    /// and refuses ext volumes with an external journal reference or pending
    /// recovery, including in detected partitions. The caller must keep
    /// the entire backing chain unchanged and available for as long as any
    /// child depends on it. The child holds shared locks on its backing
    /// chain while open. Closing it releases those locks.
    ///
    /// An existing output (including a link to the source) is refused.
    /// Publication creates a hard link to a complete temporary sibling,
    /// so the host filesystem must support hard links.
    /// To roll back, create another child of the desired point. To make
    /// an independent copy, use [`crate::block::imageops::convert_image`].
    ///
    /// ```no_run
    /// use fstool::block::{BlockDevice, Qcow2Backend};
    /// # fn main() -> fstool::Result<()> {
    /// let mut child = Qcow2Backend::create_snapshot("base.ext4", "work.qcow2")?;
    /// assert!(child.can_grow());
    /// // Open the inherited filesystem on child and write to it.
    /// child.sync()?;
    /// # Ok(()) }
    /// ```
    pub fn create_snapshot(base: impl AsRef<Path>, output: impl AsRef<Path>) -> Result<Self> {
        let base = base.as_ref();
        let output = output.as_ref();
        if !base.metadata()?.is_file() {
            return Err(Error::InvalidArgument(
                "snapshot: the base must be a regular image file".into(),
            ));
        }
        // Hold the parent stable between probing its format and opening
        // the child, which then keeps its own backing handles locked.
        let _parent = crate::block::LockedFile::open(base, true)?;
        let kind = ImageKind::detect(base)?;
        if !matches!(kind, ImageKind::Raw | ImageKind::Qcow2)
            || (kind == ImageKind::Raw && crate::compression::detect_path(base)?.is_some())
        {
            return Err(Error::Unsupported(
                "snapshot: expected a raw or unencrypted qcow2 base".into(),
            ));
        }
        #[cfg(feature = "diskcopy")]
        if kind == ImageKind::Raw && crate::block::diskcopy::probe(base)? {
            return Err(Error::Unsupported(
                "snapshot: convert DiskCopy to raw first".into(),
            ));
        }
        let name = backing_path(base, output)?;
        crate::block::imageops::write_new(output, |tmp| {
            Self::create_full(
                tmp,
                0,
                65536,
                Some((&name, Some(kind.name()))),
                None,
                super::Creation::Snapshot(base),
            )
        })
    }
}

/// Resolve the directories first so `..` works through symlinks. Retain
/// the base filename, as a relative backing chain is resolved from the
/// path used to open the image.
fn backing_path(base: &Path, output: &Path) -> Result<PathBuf> {
    fn directory(path: &Path) -> Result<PathBuf> {
        let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
        Ok(dir.unwrap_or(Path::new(".")).canonicalize()?)
    }
    let base = directory(base)?.join(
        base.file_name()
            .ok_or_else(|| Error::InvalidArgument("snapshot: missing base filename".into()))?,
    );
    for (up, ancestor) in directory(output)?.ancestors().enumerate() {
        if let Ok(suffix) = base.strip_prefix(ancestor) {
            let mut path = PathBuf::new();
            for _ in 0..up {
                path.push("..");
            }
            // A colon in the first component can look like a protocol to QEMU.
            if up == 0
                && suffix
                    .iter()
                    .next()
                    .is_some_and(|s| s.to_string_lossy().contains(':'))
            {
                path.push(".");
            }
            path.push(suffix);
            return Ok(path);
        }
    }
    // Different drive letters on Windows.
    Ok(base)
}

pub(super) fn check_source(dev: &mut dyn BlockDevice, path: &Path) -> Result<()> {
    if dev.total_size() == 0 {
        return Err(Error::InvalidArgument("snapshot: empty base image".into()));
    }
    let check = |dev: &mut dyn BlockDevice, partition: Option<usize>| {
        let state = crate::inspect::ext_journal_state(dev)?;
        if state.external || state.needs_recovery {
            let suffix = partition.map_or_else(String::new, |n| format!(":{n}"));
            return Err(Error::InvalidArgument(format!(
                "snapshot: ext journal still attached or recovery pending. Close all writers \
                 and run `fstool settle {}{suffix}` before snapshotting",
                path.display()
            )));
        }
        Ok(())
    };
    check(dev, None)?;
    if let Some(table) = crate::inspect::detect_partition_table(dev)? {
        for index in 0..table.partitions().len() {
            let mut part = crate::part::slice_partition(table.as_table(), dev, index)?;
            check(&mut part, Some(index + 1))?;
        }
    }
    Ok(())
}
