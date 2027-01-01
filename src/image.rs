//! File-backed ext, FAT and exFAT images. This API owns the filesystem, block device and
//! write session together. Open a partition with [`ImageBuilder::partition`]
//! or unlock an encrypted raw or qcow2 image with [`ImageBuilder::password`].
//!
//! ```
//! use fstool::{Image, Result};
//! # fn main() -> Result<()> {
//! # let dir = tempfile::tempdir()?;
//! # let path = dir.path().join("root.ext4");
//! # #[cfg(feature = "ext")]
//! let options = Image::builder().ext4().autogrow(true);
//! # #[cfg(not(feature = "ext"))]
//! # let options = Image::builder().fat32();
//! let mut image = options.max_size(64 << 20).create(&path)?;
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

mod device;
mod stats;
mod volume;

use volume::{Format, Volume};

pub use crate::inspect::{ImageStats, stats, stats_fast};
use device::{Disk, Source};
use std::io::{Read, Write};
use std::path::{Path, PathBuf, absolute};

#[cfg(feature = "qcow2")]
use crate::block::Qcow2Backend;
use crate::block::{BlockDevice, FileBackend, imageops::ImageKind, is_qcow2_path};
#[cfg(feature = "ext")]
use crate::fs::ext::{Ext, FormatOpts, FsKind, constants::feature, extjournal};
use crate::fs::{
    DirEntry, FileAttrs, FileHandle, FileMeta, FileReadHandle, Filesystem, OpenFlags, StatFs,
    StraightenOpts, StraightenReport,
};
use crate::{Error, Result};

/// Options for [`Image::builder`]. Creation defaults to an auto-growing
/// ext4 filesystem, or fixed-size ext4 with an internal journal when
/// encrypted. Builds without `ext` require an explicit filesystem on
/// creation. Opening detects the filesystem and container unless the
/// caller requests a specific kind.
#[derive(Default, Debug, Clone, Copy)]
#[must_use]
pub struct ImageBuilder {
    partition: Option<usize>,
    format: Option<Format>,
    container: Option<ImageKind>,
    autogrow: Option<bool>,
    max_size: Option<u64>,
}

impl ImageBuilder {
    fn with_credentials<'a>(self) -> ImageBuilderWithCredentials<'a> {
        ImageBuilderWithCredentials {
            options: self,
            password: None,
            #[cfg(feature = "luks")]
            luks_options: None,
        }
    }

    /// Open a **zero-based** partition, e.g. index 0 for CLI target
    /// `disk.img:1`. Reads and writes stay inside this partition. The
    /// partition table and its boundaries never change. Creation of a
    /// new disk with a partition table goes through [`crate::spec`].
    pub fn partition(mut self, index: usize) -> Self {
        self.partition = Some(index);
        self
    }

    /// Unlock an existing container or encrypt a new one. The passphrase
    /// is borrowed until open/create and is never retained by [`Image`].
    /// An existing plaintext volume ignores a supplied password.
    ///
    /// Creation uses LUKS2 on raw (feature `luks`) or embedded LUKS1 on
    /// qcow2 (`qcow2-crypto`). Set [`Self::max_size`] for the plaintext
    /// capacity. Encrypted ext4 creation uses an internal journal so no plaintext
    /// metadata is written to a sibling file. Encrypted autogrow and
    /// snapshots are unsupported.
    pub fn password(self, password: &str) -> ImageBuilderWithCredentials<'_> {
        self.with_credentials().password(password)
    }

    /// Customize encryption at creation. Requires [`Self::password`].
    /// qcow2 requires LUKS1 with PBKDF2. The defaults match the CLI.
    #[cfg(feature = "luks")]
    pub fn luks_options(
        self,
        options: &crate::block::luks::FormatOpts,
    ) -> ImageBuilderWithCredentials<'_> {
        self.with_credentials().luks_options(options)
    }

    /// Create ext4 (the default) or require ext4 when opening.
    #[cfg(feature = "ext")]
    pub fn ext4(mut self) -> Self {
        self.format = Some(Format::Ext4);
        self
    }

    /// Create fixed-size FAT32 with [`Self::max_size`] or require FAT32
    /// when opening. An unqualified open also accepts FAT12 and FAT16.
    #[cfg(feature = "fat")]
    pub fn fat32(mut self) -> Self {
        self.format = Some(Format::Fat32);
        self
    }

    /// Create fixed-size exFAT with [`Self::max_size`] or require exFAT
    /// when opening.
    #[cfg(feature = "exfat")]
    pub fn exfat(mut self) -> Self {
        self.format = Some(Format::Exfat);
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

    /// Enable or disable automatic growth on ext. A new fixed-size ext4 volume needs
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

    /// Create a new image. Existing files are refused. By default
    /// `.qcow2`, `.qcow` and `.q2` select qcow2. Use
    /// [`crate::block::imageops::convert_image`] for `.vmdk` and `.vhdx`.
    /// Other paths select raw.
    /// ext4 uses 4 KiB blocks and a fresh UUID. The initial autogrow
    /// layout needs slightly more than 1 MiB for its metadata. FAT32 and
    /// exFAT use 512-byte sectors and require [`Self::max_size`].
    pub fn create(self, path: impl AsRef<Path>) -> Result<Image> {
        self.with_credentials().create(path)
    }

    /// Open an existing raw or qcow2 image for editing. The container is
    /// detected by content. See [`Image::open`] for recovery behavior.
    pub fn open(self, path: impl AsRef<Path>) -> Result<Image> {
        self.with_credentials().open(path)
    }

    /// Open a selected partition or encrypted volume without modifying it.
    /// See [`Image::open_read_only`] for journal handling.
    pub fn open_read_only(self, path: impl AsRef<Path>) -> Result<Image> {
        self.with_credentials().open_read_only(path)
    }

    #[cfg(feature = "ext")]
    fn start_ext(
        &self,
        path: &Path,
        source: Source,
        dev: &mut dyn BlockDevice,
        ext: &mut Ext,
        read_only: bool,
    ) -> Result<()> {
        if read_only {
            if ext.needs_recovery() {
                return Err(Error::InvalidImage(
                    "image: recovery pending, reopen for writing or run fstool settle".into(),
                ));
            }
        } else {
            ext.check_writable()?;
            if let Some(enabled) = self.autogrow {
                ext.set_autogrow(dev, enabled)?;
            }
            if let Some(max) = self.max_size {
                ext.limit_autogrow(max);
            }
            let journaled = ext.sb.feature_compat & feature::COMPAT_HAS_JOURNAL != 0;
            if !journaled && ext.needs_recovery() {
                return Err(Error::InvalidImage(
                    "image: recovery required but no journal is recorded".into(),
                ));
            }
            if ext.external_journal_uuid().is_some() || (ext.kind == FsKind::Ext4 && !journaled) {
                if source.encrypted {
                    return Err(Error::Unsupported("image: editing this encrypted volume would require a plaintext external journal".into()));
                }
                extjournal::begin_session(ext, dev, &source.journal(path))?;
            } else {
                ext.replay_pending_journal(dev)?;
            }
        }
        Ok(())
    }

    fn start(self, path: PathBuf, disk: Disk, volume: Volume, read_only: bool) -> Result<Image> {
        if let Some(expected) = self.format
            && volume.name() != expected.name()
        {
            return Err(Error::InvalidArgument(format!(
                "image: expected {}, found {}",
                expected.name(),
                volume.name()
            )));
        }
        if self.autogrow == Some(true) && volume.is_fat_family() {
            return Err(Error::Unsupported(
                "image: FAT and exFAT are fixed-size".into(),
            ));
        }
        if !read_only
            && let Some(max) = self.max_size
            && max < disk.dev.total_size()
        {
            return Err(Error::InvalidArgument(format!(
                "image: max_size {max} is below the image's {} virtual bytes",
                disk.dev.total_size()
            )));
        }
        #[cfg(feature = "ext")]
        let (mut disk, mut volume) = (disk, volume);
        #[cfg(feature = "ext")]
        if let Some(ext) = volume.ext() {
            self.start_ext(&path, disk.source, disk.dev.as_mut(), ext, read_only)?;
        }
        let Disk { dev, source } = disk;
        Ok(Image {
            path,
            volume,
            dev,
            read_only,
            source,
            #[cfg(feature = "qcow2")]
            options: self,
        })
    }
}

/// An [`ImageBuilder`] with borrowed encryption settings.
///
/// Returned by [`ImageBuilder::password`] or by setting LUKS options.
/// All other builder methods remain available in either order. Opening
/// an image never retains these references.
#[derive(Clone, Copy)]
#[must_use]
pub struct ImageBuilderWithCredentials<'a> {
    options: ImageBuilder,
    password: Option<&'a str>,
    #[cfg(feature = "luks")]
    luks_options: Option<&'a crate::block::luks::FormatOpts>,
}

impl std::fmt::Debug for ImageBuilderWithCredentials<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImageBuilderWithCredentials")
            .field("options", &self.options)
            .field("has_password", &self.password.is_some())
            .finish_non_exhaustive()
    }
}

impl<'a> ImageBuilderWithCredentials<'a> {
    /// Set or replace the passphrase. See [`ImageBuilder::password`].
    pub fn password(mut self, password: &'a str) -> Self {
        self.password = Some(password);
        self
    }

    /// Customize encryption at creation. See [`ImageBuilder::luks_options`].
    #[cfg(feature = "luks")]
    pub fn luks_options(mut self, options: &'a crate::block::luks::FormatOpts) -> Self {
        self.luks_options = Some(options);
        self
    }

    /// See [`ImageBuilder::partition`].
    pub fn partition(mut self, index: usize) -> Self {
        self.options = self.options.partition(index);
        self
    }

    /// See [`ImageBuilder::ext4`].
    #[cfg(feature = "ext")]
    pub fn ext4(mut self) -> Self {
        self.options = self.options.ext4();
        self
    }

    /// See [`ImageBuilder::fat32`].
    #[cfg(feature = "fat")]
    pub fn fat32(mut self) -> Self {
        self.options = self.options.fat32();
        self
    }

    /// See [`ImageBuilder::exfat`].
    #[cfg(feature = "exfat")]
    pub fn exfat(mut self) -> Self {
        self.options = self.options.exfat();
        self
    }

    /// See [`ImageBuilder::raw`].
    pub fn raw(mut self) -> Self {
        self.options = self.options.raw();
        self
    }

    /// See [`ImageBuilder::qcow2`].
    #[cfg(feature = "qcow2")]
    pub fn qcow2(mut self) -> Self {
        self.options = self.options.qcow2();
        self
    }

    /// See [`ImageBuilder::autogrow`].
    pub fn autogrow(mut self, enabled: bool) -> Self {
        self.options = self.options.autogrow(enabled);
        self
    }

    /// See [`ImageBuilder::max_size`].
    pub fn max_size(mut self, bytes: u64) -> Self {
        self.options = self.options.max_size(bytes);
        self
    }

    /// Create a new image. See [`ImageBuilder::create`].
    pub fn create(self, path: impl AsRef<Path>) -> Result<Image> {
        if self.options.partition.is_some() {
            return Err(Error::InvalidArgument(
                "image: partition selection requires an existing disk".into(),
            ));
        }
        #[cfg(feature = "luks")]
        if self.luks_options.is_some() && self.password.is_none() {
            return Err(Error::InvalidArgument(
                "image: luks_options requires password".into(),
            ));
        }
        if self.password.is_some() && self.options.autogrow == Some(true) {
            return Err(Error::Unsupported(
                "image: encrypted images require a fixed-size filesystem".into(),
            ));
        }
        let path = absolute(path)?;
        if self.options.container.is_none()
            && matches!(
                ImageKind::from_extension(&path),
                ImageKind::Vmdk | ImageKind::Vhdx
            )
        {
            return Err(Error::Unsupported(
                "image: create a VMDK or VHDX with imageops::convert_image".into(),
            ));
        }
        let kind = self.options.container.unwrap_or_else(|| {
            if is_qcow2_path(&path) {
                ImageKind::Qcow2
            } else {
                ImageKind::Raw
            }
        });
        match self.options.format {
            #[cfg(feature = "ext")]
            Some(Format::Ext4) | None => self.create_ext(path, kind),
            #[cfg(not(feature = "ext"))]
            None => Err(Error::InvalidArgument(
                "image: choose a filesystem explicitly or enable ext for the default".into(),
            )),
            #[cfg(feature = "fat")]
            Some(format) => self.create_fat(path, kind, format),
        }
    }

    #[cfg(feature = "ext")]
    fn create_ext(self, path: PathBuf, kind: ImageKind) -> Result<Image> {
        let mut opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 4096,
            uuid: crate::guid::new_v4().into_bytes(),
            sparse_super: true,
            prezeroed: self.password.is_none() || kind == ImageKind::Qcow2,
            autogrow: self.options.autogrow.unwrap_or(self.password.is_none()),
            ..Default::default()
        };
        let bs = u64::from(opts.block_size);
        let initial_size = if opts.autogrow {
            check_journal_path(&extjournal::journal_path_for(&path))?;
            bs
        } else {
            let blocks = self.options.max_size.unwrap_or_default() / bs;
            if !(2048..=u64::from(u32::MAX)).contains(&blocks) {
                return Err(Error::InvalidArgument(
                    "image: fixed ext4 needs max_size between 8 MiB and 2^32 - 1 blocks".into(),
                ));
            }
            opts.blocks_count = blocks as u32;
            opts.inodes_count = opts.blocks_count / 4;
            blocks * bs
        };

        // Keep the exclusive handle across publication. Readers can only
        // see the final name after the entire filesystem is durable.
        let (disk, ext) = crate::block::imageops::write_new(&path, |tmp| {
            let mut disk = self.create_device(kind, tmp, initial_size)?;
            let mut ext = Ext::format_with(&mut disk.dev, &opts)?;
            if self
                .options
                .max_size
                .is_some_and(|max| max < disk.dev.total_size())
            {
                return Err(Error::InvalidArgument(
                    "image: max_size is too small for the filesystem metadata".into(),
                ));
            }
            ext.flush(&mut disk.dev)?;
            disk.dev.sync()?;
            Ok((disk, ext))
        })?;
        self.options
            .start(path, disk, Volume::Ext(Box::new(ext)), false)
    }

    /// Open an existing image for editing. See [`ImageBuilder::open`].
    pub fn open(self, path: impl AsRef<Path>) -> Result<Image> {
        self.open_inner(absolute(path)?, false)
    }

    /// Open an existing image read-only. See [`ImageBuilder::open_read_only`].
    pub fn open_read_only(self, path: impl AsRef<Path>) -> Result<Image> {
        self.open_inner(absolute(path)?, true)
    }

    fn open_inner(self, path: PathBuf, read_only: bool) -> Result<Image> {
        let mut disk = Disk::open(&path, self.options.partition, self.password, read_only)?;
        if self
            .options
            .container
            .is_some_and(|expected| expected != disk.source.kind)
        {
            return Err(Error::InvalidArgument(format!(
                "image: unexpected container {}",
                disk.source.kind.name()
            )));
        }
        let volume = Volume::open(&mut disk.dev)?;
        self.options.start(path, disk, volume, read_only)
    }
}

// A new child gets its parent's UUID. Never let a journal file left by
// another branch at the destination be mistaken for a stale one.
#[cfg(feature = "ext")]
fn check_journal_path(journal: &Path) -> Result<()> {
    match journal.symlink_metadata() {
        Ok(_) => Err(Error::InvalidArgument(format!(
            "image: journal path {} already exists",
            journal.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Operations available on an open [`Image`]. These flags describe the
/// selected volume and this session. Space and path checks still apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImageCapabilities {
    /// The handle permits writes.
    pub writable: bool,
    /// Automatic filesystem growth is active.
    pub autogrow: bool,
    /// The image can be a parent of a qcow2 overlay.
    pub snapshot: bool,
    /// A native read-only filesystem verifier is available.
    pub verify: bool,
    /// The filesystem supports file straightening. A read-only handle
    /// permits only dry runs.
    pub straighten: bool,
}

/// An open ext2/3/4, FAT12/16/32 or exFAT filesystem on a whole image
/// or one partition.
///
/// In-image paths are absolute UTF-8 paths such as `/etc/hostname`. Symlinks
/// are not followed. Finish edits with [`Self::close`] to report any errors.
/// Drop attempts to close on a normal return, skipping it on panic.
///
/// Keep the path stable and exclude other writers, including mounts and
/// CLI tools. On Unix and Windows, handles take nonblocking advisory file locks, shared
/// for readers and qcow2 backing files, exclusive for the writer. Other
/// platforms rely on the caller for exclusion. Backing files must remain
/// unchanged and available even after a child closes.
pub struct Image {
    path: PathBuf,
    volume: Volume,
    dev: Box<dyn BlockDevice>,
    read_only: bool,
    #[cfg(feature = "qcow2")]
    options: ImageBuilder,
    source: Source,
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
        Self::builder().open_read_only(path)
    }

    /// The absolute host path of this image.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether edits are disabled on this handle.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Filesystem name, e.g. `ext4`, `fat32` or `exfat`.
    pub fn filesystem(&self) -> &'static str {
        self.volume.name()
    }

    /// Query this handle without scanning the device.
    pub fn capabilities(&self) -> ImageCapabilities {
        ImageCapabilities {
            writable: !self.read_only,
            autogrow: self.growth_limit().is_some(),
            snapshot: cfg!(feature = "qcow2") && !self.source.encrypted,
            verify: true,
            straighten: self.volume.is_fat_family(),
        }
    }

    /// The current virtual size in bytes, including filesystem metadata.
    pub fn virtual_size(&self) -> u64 {
        self.dev.total_size()
    }

    /// The effective growth ceiling in bytes, or `None` for a fixed-size
    /// volume or a read-only handle.
    pub fn growth_limit(&self) -> Option<u64> {
        #[allow(unreachable_patterns)]
        match &self.volume {
            #[cfg(feature = "ext")]
            Volume::Ext(ext) if !self.read_only => ext.growth_limit(),
            _ => None,
        }
    }

    /// Current filesystem capacity and available blocks.
    pub fn statfs(&mut self) -> Result<StatFs> {
        self.volume.fs().statfs(&mut self.dev)
    }

    /// File attributes for a guest path.
    pub fn metadata(&mut self, path: &str) -> Result<FileAttrs> {
        self.volume.fs().getattr(&mut self.dev, Path::new(path))
    }

    /// Directory entries at `path`.
    pub fn list(&mut self, path: &str) -> Result<Vec<DirEntry>> {
        self.volume.fs().list(&mut self.dev, Path::new(path))
    }

    /// Open a seekable reader borrowing this image.
    pub fn open_file(&mut self, path: &str) -> Result<Box<dyn FileReadHandle + '_>> {
        self.volume
            .fs()
            .open_file_ro(&mut self.dev, Path::new(path))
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

    /// Open a seekable read/write stream. Newly created ext files get mode
    /// `0644`. Call [`Write::flush`] to report errors finalizing the file's
    /// metadata and [`Self::flush`] after releasing the stream for durability.
    pub fn open_file_rw(
        &mut self,
        path: &str,
        flags: OpenFlags,
    ) -> Result<Box<dyn FileHandle + '_>> {
        self.check_edit(path)?;
        self.volume.fs().open_file_rw(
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

    /// Create one directory (mode `0755` on ext). Its parent must already exist.
    pub fn mkdir(&mut self, path: &str) -> Result<()> {
        self.check_edit(path)?;
        #[cfg(feature = "ext")]
        if let Some(ext) = self.volume.ext() {
            let (parent, name) = crate::fs::split_parent_name(path.trim_end_matches('/'));
            let ino = ext.path_to_inode(&mut self.dev, parent)?;
            if ext
                .lookup_dir_entry(&mut self.dev, ino, name.as_bytes())?
                .is_some()
            {
                return Err(Error::InvalidArgument(format!(
                    "image: {path:?} already exists"
                )));
            }
        }
        self.volume
            .fs()
            .create_dir(&mut self.dev, Path::new(path), FileMeta::with_mode(0o755))
    }

    /// Unlink a file, symlink or empty directory.
    pub fn remove(&mut self, path: &str) -> Result<()> {
        self.check_edit(path)?;
        self.volume.fs().remove(&mut self.dev, Path::new(path))
    }

    /// Move a fragmented FAT or exFAT file into a contiguous free run.
    /// Inspect [`StraightenReport::contiguous_range`] for the volume-relative
    /// byte range. A lack of contiguous space is a report status.
    pub fn straighten(&mut self, path: &str) -> Result<StraightenReport> {
        self.straighten_with(path, &Default::default())
    }

    /// Inspect or straighten a file. Dry runs also work on read-only
    /// handles. Flush pending changes before a dry run. The proposed
    /// location is not reserved. After a failed relocation, check the
    /// filesystem before making further changes.
    pub fn straighten_with(
        &mut self,
        path: &str,
        opts: &StraightenOpts,
    ) -> Result<StraightenReport> {
        if !opts.dry_run {
            self.check_edit(path)?;
        }
        self.volume
            .fs()
            .straighten_with(&mut self.dev, Path::new(path), opts)
    }

    /// Map a file to volume-relative extents. Flush pending edits before inspecting.
    pub fn file_layout(&mut self, path: &str) -> crate::Result<crate::fs::FileLayout> {
        self.volume.fs().file_layout(&mut self.dev, Path::new(path))
    }

    /// Measure usable free runs and fragmentation. Flush outstanding edits first.
    pub fn free_space_stats(&mut self) -> crate::Result<crate::fs::FreeSpaceStats> {
        self.volume.fs().free_space_stats(&mut self.dev)
    }

    /// Relocate a file to a run within the given volume-relative bounds. Close handles first.
    pub fn straighten_in(
        &mut self,
        path: &str,
        placement: crate::fs::Placement,
        opts: &crate::fs::StraightenOpts,
    ) -> crate::Result<crate::fs::StraightenReport> {
        if !opts.dry_run {
            self.check_edit(path)?;
        }
        self.volume
            .fs()
            .straighten_in(&mut self.dev, Path::new(path), placement, opts)
    }

    /// Create a zeroed file in one run within volume-relative bounds. Never replace an existing file.
    pub fn create_contiguous_in(
        &mut self,
        path: &str,
        size: u64,
        placement: crate::fs::Placement,
    ) -> crate::Result<()> {
        self.check_edit(path)?;
        self.volume
            .fs()
            .create_contiguous_in(&mut self.dev, Path::new(path), size, placement)
    }

    /// Create a zeroed file in one contiguous run. Fail if the path already exists.
    pub fn create_contiguous(&mut self, path: &str, size: u64) -> crate::Result<()> {
        self.check_edit(path)?;
        self.volume
            .fs()
            .create_contiguous(&mut self.dev, Path::new(path), size)
    }

    /// Extend an existing file to at least this size. The new bytes read as zero and may be fragmented. Close handles first.
    pub fn preallocate(&mut self, path: &str, size: u64) -> crate::Result<()> {
        self.check_edit(path)?;
        self.volume
            .fs()
            .preallocate(&mut self.dev, Path::new(path), size)
    }

    /// Commit staged metadata and sync the device. An external journal
    /// stays attached until [`Self::close`]. A read-only flush does nothing.
    pub fn flush(&mut self) -> Result<()> {
        if !self.read_only {
            self.volume.fs().flush(&mut self.dev)?;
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
        #[cfg(feature = "ext")]
        if let Some(ext) = self.volume.ext()
            && ext.has_external_journal()
        {
            extjournal::end_session(ext, &mut self.dev, &self.source.journal(&self.path))?;
            return self.dev.sync();
        }
        self.volume.fs().flush(&mut self.dev)?;
        self.dev.sync()
    }

    /// Flush, detach and remove any session journal, sync and close.
    pub fn close(mut self) -> Result<()> {
        self.finish()
    }

    /// Settle this image and return a writable qcow2 child at a fresh path.
    /// Snapshots branch the entire disk and reopen the selected partition.
    /// Encrypted sources cannot serve as backing files.
    /// The parent handle is consumed, including on error. All further edits
    /// through the returned handle affect the child. Never modify, rename
    /// or delete any parent while a child depends on it. To branch again,
    /// open the desired parent with [`Self::open_read_only`].
    #[cfg(feature = "qcow2")]
    pub fn snapshot(mut self, output: impl AsRef<Path>) -> Result<Self> {
        let output = absolute(output)?;
        if self.source.encrypted {
            return Err(Error::Unsupported(
                "image: encrypted snapshots are unsupported".into(),
            ));
        }
        #[cfg(feature = "ext")]
        if self.volume.ext().is_some() {
            check_journal_path(&self.source.journal(&output))?;
        }
        self.finish()?;
        let options = self.options.qcow2();
        let path = self.path.clone();
        drop(self);
        drop(Qcow2Backend::create_snapshot(path, &output)?);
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

#[cfg(all(test, feature = "ext"))]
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
