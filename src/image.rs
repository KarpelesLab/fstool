//! File-backed ext images. This API owns the filesystem, block device and
//! write session together. It works with a single filesystem at offset zero.
//! For partitioned disks use [`crate::inspect`] and [`crate::part`].
//!
//! ```
//! use fstool::{Image, Result};
//! # fn main() -> Result<()> {
//! # let dir = tempfile::tempdir()?;
//! # let path = dir.path().join("root.ext4");
//! let mut image = Image::builder().ext4().autogrow(true).max_size(64 << 20).create(&path)?;
//! image.mkdir("/etc")?;
//! image.write("/etc/hostname", b"guest\n")?;
//! image.close()?;
//!
//! let mut image = Image::open_read_only(&path)?;
//! assert_eq!(image.read("/etc/hostname")?, b"guest\n");
//! # Ok(()) }
//! ```
//!
//! With the `qcow2` feature, add `.qcow2()` before `.create(...)` to
//! use a sparse container and call `image.snapshot(child_path)?` to
//! continue writing in a new overlay. A raw image can also be a parent.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf, absolute};

#[cfg(feature = "qcow2")]
use crate::block::Qcow2Backend;
use crate::block::{BlockDevice, FileBackend, imageops::ImageKind, is_qcow2_path};
use crate::fs::ext::{Ext, FormatOpts, FsKind, constants::feature, extjournal};
use crate::fs::{
    DirEntry, FileAttrs, FileHandle, FileMeta, FileReadHandle, Filesystem, OpenFlags, StatFs,
};
use crate::{Error, Result};

/// Options for [`Image::builder`]. Creation defaults to an auto-growing
/// ext4 filesystem. Opening detects the filesystem and container unless
/// the caller requests a specific kind.
#[derive(Default, Debug, Clone, Copy)]
#[must_use]
pub struct ImageBuilder {
    ext4: bool,
    container: Option<ImageKind>,
    autogrow: Option<bool>,
    max_size: Option<u64>,
}

impl ImageBuilder {
    /// Create ext4 (the default) or require ext4 when opening.
    pub fn ext4(mut self) -> Self {
        self.ext4 = true;
        self
    }

    /// Use a plain file, regardless of extension. On open, require raw.
    pub fn raw(mut self) -> Self {
        self.container = Some(ImageKind::Raw);
        self
    }

    /// Create qcow2 v3 with 64 KiB clusters or require qcow2 on open.
    #[cfg(feature = "qcow2")]
    pub fn qcow2(mut self) -> Self {
        self.container = Some(ImageKind::Qcow2);
        self
    }

    /// Enable or disable automatic growth. A new fixed-size volume needs
    /// [`Self::max_size`] for its size (at least 8 MiB, including the
    /// internal journal). On open this overrides automatic detection
    /// for this handle. Enabling it requires a compatible layout.
    pub fn autogrow(mut self, enabled: bool) -> Self {
        self.autogrow = Some(enabled);
        self
    }

    /// Cap virtual capacity including filesystem metadata in bytes,
    /// rounded down to whole filesystem blocks. This does not limit host
    /// disk usage, container overhead or the temporary journal.
    ///
    /// A snapshot inherits the limit, but it is **not stored on disk**.
    /// Reapply it on each writable reopen with [`Self::open`]. An image
    /// already larger than the requested limit is refused.
    pub fn max_size(mut self, bytes: u64) -> Self {
        self.max_size = Some(bytes);
        self
    }

    /// Create a new ext4 image. Existing files are refused. By default
    /// `.qcow2`, `.qcow` and `.q2` select qcow2 and other paths select raw.
    /// The filesystem uses 4 KiB blocks and a fresh UUID. The initial
    /// autogrow layout needs slightly more than 1 MiB for its metadata.
    pub fn create(self, path: impl AsRef<Path>) -> Result<Image> {
        let path = absolute(path)?;
        let kind = self.container.unwrap_or_else(|| {
            if is_qcow2_path(&path) {
                ImageKind::Qcow2
            } else {
                ImageKind::Raw
            }
        });
        let mut opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 4096,
            uuid: crate::guid::new_v4().into_bytes(),
            sparse_super: true,
            prezeroed: true,
            autogrow: self.autogrow.unwrap_or(true),
            ..Default::default()
        };
        let bs = u64::from(opts.block_size);
        let initial_size = if opts.autogrow {
            check_journal_path(&path)?;
            bs
        } else {
            let blocks = self.max_size.unwrap_or_default() / bs;
            if !(2048..=u64::from(u32::MAX)).contains(&blocks) {
                return Err(Error::InvalidArgument(
                    "image: fixed ext4 needs max_size between 8 MiB and 2^32 - 1 blocks".into(),
                ));
            }
            opts.blocks_count = blocks as u32;
            opts.inodes_count = opts.blocks_count / 4;
            blocks * bs
        };

        // Reserve the name exclusively before any formatter can truncate it.
        let file = File::create_new(&path)?;
        let format = || -> Result<Image> {
            let lock = ImageLock::acquire(file, false)?;
            let mut dev: Box<dyn BlockDevice> = match kind {
                ImageKind::Raw => {
                    lock.file.set_len(initial_size)?;
                    Box::new(FileBackend::open(&path)?)
                }
                #[cfg(feature = "qcow2")]
                ImageKind::Qcow2 => Box::new(Qcow2Backend::create(&path, initial_size, 65536)?),
                _ => return Err(Error::Unsupported("image: enable the qcow2 feature".into())),
            };
            let mut ext = Ext::format_with(&mut dev, &opts)?;
            ext.flush(&mut dev)?;
            dev.sync()?;
            self.start(path.clone(), dev, ext, vec![lock], false)
        };
        let result = format();
        if result.is_err() {
            let _ = std::fs::remove_file(&path);
        }
        result
    }

    /// Open an existing raw or qcow2 image for editing. The container is
    /// detected by content. See [`Image::open`] for recovery behavior.
    pub fn open(self, path: impl AsRef<Path>) -> Result<Image> {
        self.open_inner(absolute(path)?, false)
    }

    fn open_inner(self, path: PathBuf, read_only: bool) -> Result<Image> {
        if !path.metadata()?.is_file() {
            return Err(Error::InvalidArgument(
                "image: expected a regular file".into(),
            ));
        }
        let file = File::options().read(true).write(!read_only).open(&path)?;
        let lock = ImageLock::acquire(file, read_only)?;
        let kind = ImageKind::detect(&path)?;
        if self.container.is_some_and(|expected| expected != kind) {
            return Err(Error::InvalidArgument(format!(
                "image: unexpected container {}",
                kind.name()
            )));
        }
        #[allow(unused_mut)]
        let mut locks = vec![lock];
        #[cfg(all(unix, feature = "qcow2"))]
        if kind == ImageKind::Qcow2 {
            for parent in Qcow2Backend::backing_chain(&path)? {
                let parent = File::open(parent)?;
                locks.push(ImageLock::acquire(parent, true)?);
            }
        }
        let mut dev: Box<dyn BlockDevice> = match kind {
            ImageKind::Raw if read_only => Box::new(FileBackend::open_read_only(&path)?),
            ImageKind::Raw => Box::new(FileBackend::open(&path)?),
            #[cfg(feature = "qcow2")]
            ImageKind::Qcow2 if read_only => Box::new(Qcow2Backend::open_read_only(&path)?),
            #[cfg(feature = "qcow2")]
            ImageKind::Qcow2 => Box::new(Qcow2Backend::open(&path)?),
            _ => return Err(Error::Unsupported("image: expected raw or qcow2".into())),
        };
        let ext = Ext::open(&mut dev)?;
        self.start(path, dev, ext, locks, read_only)
    }

    fn start(
        self,
        path: PathBuf,
        mut dev: Box<dyn BlockDevice>,
        mut ext: Ext,
        locks: Vec<ImageLock>,
        read_only: bool,
    ) -> Result<Image> {
        if self.ext4 && ext.kind != FsKind::Ext4 {
            return Err(Error::InvalidArgument("image: expected ext4".into()));
        }
        if read_only {
            if ext.needs_recovery() {
                return Err(Error::InvalidImage(
                    "image: recovery pending, reopen for writing or run fstool settle".into(),
                ));
            }
        } else {
            ext.check_writable()?;
            if let Some(enabled) = self.autogrow {
                ext.set_autogrow(&mut dev, enabled)?;
            }
            if let Some(max) = self.max_size {
                if max < dev.total_size() {
                    return Err(Error::InvalidArgument(format!(
                        "image: max_size {max} is below the image's {} virtual bytes",
                        dev.total_size()
                    )));
                }
                ext.limit_autogrow(max);
            }
            let journaled = ext.sb.feature_compat & feature::COMPAT_HAS_JOURNAL != 0;
            if !journaled && ext.needs_recovery() {
                return Err(Error::InvalidImage(
                    "image: recovery required but no journal is recorded".into(),
                ));
            }
            if ext.external_journal_uuid().is_some() || (ext.kind == FsKind::Ext4 && !journaled) {
                extjournal::begin_session(
                    &mut ext,
                    &mut dev,
                    &extjournal::journal_path_for(&path),
                )?;
            } else {
                ext.replay_pending_journal(&mut dev)?;
            }
        }
        Ok(Image {
            path,
            ext,
            dev,
            read_only,
            #[cfg(feature = "qcow2")]
            options: self,
            _locks: locks,
        })
    }
}

// A new child gets its parent's UUID. Never let a journal file left by
// another branch at the destination be mistaken for a stale one.
fn check_journal_path(path: &Path) -> Result<()> {
    let journal = extjournal::journal_path_for(path);
    match journal.symlink_metadata() {
        Ok(_) => Err(Error::InvalidArgument(format!(
            "image: journal path {} already exists",
            journal.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

// Keep the lock until the filesystem and backend have both been dropped.
struct ImageLock {
    file: File,
}

impl ImageLock {
    fn acquire(file: File, _shared: bool) -> Result<Self> {
        // Windows byte-range locks would also block the backend's independent
        // file descriptor. Unix flock locks coordinate cooperating Image users.
        #[cfg(unix)]
        if _shared {
            file.try_lock_shared().map_err(std::io::Error::from)?;
        } else {
            file.try_lock().map_err(std::io::Error::from)?;
        }
        Ok(Self { file })
    }
}

#[cfg(unix)]
impl Drop for ImageLock {
    fn drop(&mut self) {
        // A concurrent fork can keep a copy of the open file description
        // until exec. Explicitly release the lock so an immediate reopen
        // (including the parent of a new snapshot) cannot race that exec.
        let _ = self.file.unlock();
    }
}

/// An open whole-file ext2/3/4 volume, optionally inside qcow2.
///
/// In-image paths are absolute UTF-8 paths such as `/etc/hostname`. Symlinks
/// are not followed. Finish edits with [`Self::close`] to report any errors.
/// Drop attempts to close on a normal return, skipping it on panic.
///
/// Keep the path stable and exclude other writers, including mounts and
/// CLI tools. On Unix, handles take nonblocking advisory file locks, shared
/// for readers and qcow2 backing files, exclusive for the writer. Other
/// platforms rely on the caller for exclusion. Backing files must remain
/// unchanged and available even after a child closes.
pub struct Image {
    path: PathBuf,
    ext: Ext,
    dev: Box<dyn BlockDevice>,
    read_only: bool,
    #[cfg(feature = "qcow2")]
    options: ImageBuilder,
    _locks: Vec<ImageLock>,
}

impl Image {
    /// Options for creating or reopening a filesystem image.
    pub fn builder() -> ImageBuilder {
        ImageBuilder::default()
    }

    /// Open for editing with automatic growth detection. Recover any
    /// interrupted journal first. An ext4 filesystem without an internal
    /// journal uses a sparse `<image>.journal` file while open. Keep it
    /// beside the image after an interruption until recovery succeeds.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::builder().open(path)
    }

    /// Open without writing to the image or its journal. Pending recovery
    /// is refused. Open writable and close first, or run `fstool settle`.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self> {
        Self::builder().open_inner(absolute(path)?, true)
    }

    /// The absolute host path of this image.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether edits are disabled on this handle.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// The current virtual size in bytes, including filesystem metadata.
    pub fn virtual_size(&self) -> u64 {
        self.dev.total_size()
    }

    /// The effective growth ceiling in bytes, or `None` for a fixed-size
    /// volume or a read-only handle.
    pub fn growth_limit(&self) -> Option<u64> {
        self.ext.growth_limit()
    }

    /// Current filesystem capacity and available blocks.
    pub fn statfs(&mut self) -> Result<StatFs> {
        self.ext.statfs(&mut self.dev)
    }

    /// File attributes for a guest path.
    pub fn metadata(&mut self, path: &str) -> Result<FileAttrs> {
        self.ext.getattr(&mut self.dev, Path::new(path))
    }

    /// Directory entries at `path`.
    pub fn list(&mut self, path: &str) -> Result<Vec<DirEntry>> {
        self.ext.list(&mut self.dev, Path::new(path))
    }

    /// Open a seekable reader borrowing this image.
    pub fn open_file(&mut self, path: &str) -> Result<Box<dyn FileReadHandle + '_>> {
        self.ext.open_file_ro(&mut self.dev, Path::new(path))
    }

    /// Read a regular file into memory. Use [`Self::open_file`] for large files.
    pub fn read(&mut self, path: &str) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.open_file(path)?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    fn check_edit(&self, path: &str) -> Result<()> {
        if self.read_only {
            return Err(Error::Unsupported("image: opened read-only".into()));
        }
        if !path.starts_with('/')
            || path.trim_end_matches('/').is_empty()
            || path.contains('\0')
            || path
                .split('/')
                .any(|s| s == "." || s == ".." || s.len() > 255)
        {
            return Err(Error::InvalidArgument(format!(
                "image: invalid guest path {path:?}"
            )));
        }
        Ok(())
    }

    /// Open a seekable read/write stream. Newly created files get mode
    /// `0644`. Call [`Write::flush`] to report errors finalizing the file's
    /// metadata and [`Self::flush`] after releasing the stream for durability.
    pub fn open_file_rw(
        &mut self,
        path: &str,
        flags: OpenFlags,
    ) -> Result<Box<dyn FileHandle + '_>> {
        self.check_edit(path)?;
        self.ext.open_file_rw(
            &mut self.dev,
            Path::new(path),
            flags,
            Some(FileMeta::with_mode(0o644)),
        )
    }

    /// Create or truncate a regular file and write its contents. This is
    /// an in-place edit. An error may leave the file partially written.
    pub fn write(&mut self, path: &str, bytes: impl AsRef<[u8]>) -> Result<()> {
        let mut file = self.open_file_rw(
            path,
            OpenFlags {
                create: true,
                truncate: true,
                ..Default::default()
            },
        )?;
        file.write_all(bytes.as_ref())?;
        file.flush()?;
        Ok(())
    }

    /// Create one directory with mode `0755`. Its parent must already exist.
    pub fn mkdir(&mut self, path: &str) -> Result<()> {
        self.check_edit(path)?;
        let (parent, name) = crate::fs::split_parent_name(path.trim_end_matches('/'));
        let ino = self.ext.path_to_inode(&mut self.dev, parent)?;
        if self
            .ext
            .lookup_dir_entry(&mut self.dev, ino, name.as_bytes())?
            .is_some()
        {
            return Err(Error::InvalidArgument(format!(
                "image: {path:?} already exists"
            )));
        }
        self.ext
            .create_dir(&mut self.dev, Path::new(path), FileMeta::with_mode(0o755))
    }

    /// Unlink a file, symlink or empty directory.
    pub fn remove(&mut self, path: &str) -> Result<()> {
        self.check_edit(path)?;
        self.ext.remove(&mut self.dev, Path::new(path))
    }

    /// Commit staged metadata and sync the device. An external journal
    /// stays attached until [`Self::close`]. A read-only flush does nothing.
    pub fn flush(&mut self) -> Result<()> {
        if !self.read_only {
            self.ext.flush(&mut self.dev)?;
            self.dev.sync()?;
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        // Never retry a failed close from Drop. In particular, keep a
        // journal needed to recover from a failed checkpoint.
        if std::mem::replace(&mut self.read_only, true) {
            return Ok(());
        }
        if self.ext.has_external_journal() {
            extjournal::end_session(
                &mut self.ext,
                &mut self.dev,
                &extjournal::journal_path_for(&self.path),
            )?;
        } else {
            self.ext.flush(&mut self.dev)?;
        }
        self.dev.sync()
    }

    /// Flush, detach and remove any session journal, sync and close.
    pub fn close(mut self) -> Result<()> {
        self.finish()
    }

    /// Settle this image and return a writable qcow2 child at a fresh path.
    /// The parent handle is consumed, including on error. All further edits
    /// through the returned handle affect the child. Never modify, rename
    /// or delete any parent while a child depends on it. To branch again,
    /// open the desired parent with [`Self::open_read_only`].
    #[cfg(feature = "qcow2")]
    pub fn snapshot(mut self, output: impl AsRef<Path>) -> Result<Self> {
        let output = absolute(output)?;
        check_journal_path(&output)?;
        self.finish()?;
        let options = self.options.qcow2();
        let child = Qcow2Backend::create_snapshot(&self.path, &output)?;
        drop(child);
        drop(self);
        options.open(output)
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        if !std::thread::panicking()
            && let Err(e) = self.finish()
        {
            crate::fstool_log!(warn, "image: failed to close {}: {e}", self.path.display());
        }
    }
}

#[cfg(test)]
#[test]
fn replay_before_editing_but_never_on_read_only_open() -> Result<()> {
    use extjournal::crash_pair::Linked;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("interrupted.raw");
    let journal = extjournal::journal_path_for(&path);
    Image::builder().create(&path)?.close()?;
    {
        let mut dev = FileBackend::open(&path)?;
        let mut ext = Ext::open(&mut dev)?;
        let crashed = Arc::new(AtomicBool::new(false));
        let jdev = extjournal::create_journal_file(&journal, 4096, 4096)?;
        let follower = Linked::follower(jdev, crashed.clone());
        ext.attach_external_journal(&mut dev, Box::new(follower))?;
        ext.create_file_streaming(
            &mut dev,
            Path::new("/data"),
            &mut &b"saved"[..],
            5,
            FileMeta::with_mode(0o644),
        )?;
        // Stop both devices after the superblock marks recovery necessary,
        // with the committed transaction still waiting in the journal.
        ext.flush(&mut Linked::leader(dev, 1, crashed.clone()))?;
        assert!(crashed.load(Ordering::SeqCst));
    }
    let before = std::fs::read(&path)?;
    assert!(Image::open_read_only(&path).is_err());
    assert_eq!(std::fs::read(&path)?, before);
    assert!(journal.exists());
    let mut recovered = Image::open(&path)?;
    assert_eq!(recovered.read("/data")?, b"saved");
    recovered.close()?;
    assert!(!journal.exists());
    assert_eq!(Image::open_read_only(&path)?.read("/data")?, b"saved");
    Ok(())
}

#[cfg(all(test, unix))]
#[test]
fn close_releases_lock_even_with_an_inherited_descriptor() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vol.raw");
    let image = Image::builder().create(&path)?;
    // Simulate a concurrent fork before the child's close-on-exec.
    let inherited = image._locks[0].file.try_clone()?;
    image.close()?;
    Image::open_read_only(&path)?.close()?;
    drop(inherited);
    Ok(())
}
