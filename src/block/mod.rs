//! Block-device abstraction — the bottom layer of the hosted fstool stack.
//!
//! A [`BlockDevice`] is a seekable byte-addressable store. Every higher layer
//! (partition table, filesystem) reads and writes through this trait, which
//! makes it trivial to substitute an on-disk file with an in-memory buffer in
//! tests or with a sub-range view when carving partitions.
//!
//! Underneath it is [`crate::device`], whose [`SectorDriver`] and
//! [`FlashDriver`] are what a *driver* implements — they allocate nothing, so
//! the allocator-free filesystems are written against them, and they are
//! re-exported here. Implement [`SectorIo`] when you want a byte-addressed
//! device for the hosted filesystems; implement [`SectorDriver`] or
//! [`FlashDriver`] when you want `fs::fat`, `fs::exfat` or `fs::littlefs`
//! with no heap.
//!
//! ## Invariants
//!
//! - `total_size()` is the logical capacity in bytes; reads and writes outside
//!   `[0, total_size())` MUST be rejected (the trait returns a short read /
//!   short write at the boundary via the standard `Read`/`Write` contract, and
//!   fstool's explicit positional helpers return [`crate::Error::OutOfBounds`]).
//! - Implementations are free to back themselves with sparse storage. Bytes
//!   that have never been written MUST read as zero.
//! - `block_size()` reports the *logical* sector size — usually 512 — and is
//!   purely advisory; it does not constrain the alignment of reads or writes.
//!
//! ## Streaming guarantee
//!
//! File-backed backends MUST NOT pull the full device into memory; that is
//! what lets fstool handle multi-gigabyte images. [`MemoryBackend`] is the
//! deliberate exception — a first-class in-RAM backend used wherever there is
//! no host filesystem (most importantly the WebAssembly build, where an
//! uploaded file is inspected and converted entirely in memory; see
//! [`crate::memconv`]). Its footprint is bounded by the caller's input size,
//! so use it where that is acceptable and a file backend elsewhere.

use crate::io::{Read, Seek, SeekFrom, Write};
use alloc::boxed::Box;

use crate::Result;

#[cfg(feature = "std")]
pub mod android;
#[cfg(feature = "std")]
pub mod crash_inject;
#[cfg(feature = "diskcopy")]
pub mod diskcopy;
#[cfg(feature = "dmg")]
pub mod dmg;
#[cfg(feature = "std")]
pub mod file;
#[cfg(feature = "std")]
pub mod imageops;
#[cfg(feature = "std")]
mod limited;
#[cfg(feature = "std")]
mod locked_file;
#[cfg(feature = "luks")]
pub mod luks;
pub mod memory;
#[cfg(feature = "qcow2")]
pub mod qcow2;
#[cfg(any(feature = "qcow2", feature = "sparse-image"))]
pub mod reclaim;
pub mod sector;
pub mod sliced;
#[cfg(feature = "sparse-image")]
pub mod sparse;
#[cfg(feature = "std")]
pub mod split;
#[cfg(feature = "vhdx")]
pub mod vhdx;
#[cfg(feature = "std")]
mod virtual_disk;
#[cfg(feature = "vmdk")]
pub mod vmdk;

#[cfg(feature = "std")]
pub use android::AndroidSparse;
#[cfg(feature = "std")]
pub use crash_inject::{CrashInject, FailAfter};
#[cfg(feature = "diskcopy")]
pub use diskcopy::DiskCopy42Backend;
#[cfg(feature = "dmg")]
pub use dmg::DmgBackend;
#[cfg(feature = "std")]
pub use file::FileBackend;
#[cfg(feature = "std")]
pub use locked_file::LockedFile;
#[cfg(feature = "luks")]
pub use luks::LuksBackend;
pub use memory::{BorrowedBackend, MemoryBackend};
#[cfg(feature = "qcow2")]
pub use qcow2::Qcow2Backend;
pub use sector::{SectorDevice, SectorIo};
pub use sliced::SlicedBackend;
#[cfg(feature = "sparse-image")]
pub use sparse::{ShrinkPolicy, SparseBundleBackend, SparseImageBackend};
#[cfg(feature = "std")]
pub use split::SplitBackend;
#[cfg(feature = "vhdx")]
pub use vhdx::VhdxBackend;
#[cfg(feature = "vmdk")]
pub use vmdk::VmdkBackend;

// The traits a *driver* implements live one layer down, in `crate::device`,
// because the allocator-free filesystems are written against them and this
// module needs a heap. They are re-exported here so that both halves of the
// storage layer are visible in one place: implement [`SectorIo`] to get a
// byte-addressed [`BlockDevice`] for the hosted filesystems, or
// [`SectorDriver`] / [`FlashDriver`] to drive `fs::fat`, `fs::exfat` and
// `fs::littlefs` with no allocator at all.
pub use crate::device::{FlashDriver, SectorDriver};

/// The host-side entry points: opening and creating images by path.
/// Everything here needs a filesystem to open files on, so the whole
/// module is `std`-only; the items are re-exported below under their
/// old names.
#[cfg(feature = "std")]
mod host {
    use super::*;
    use std::path::{Path, PathBuf};

    /// Open `path` as a [`BlockDevice`], picking the backend automatically.
    ///
    /// Detection order:
    ///
    /// - a `.sparsebundle` directory, or `sprs` magic at offset 0 →
    ///   [`SparseBundleBackend`] / [`SparseImageBackend`]
    /// - Android sparse magic at offset 0 → [`AndroidSparse`] (read-only)
    /// - qcow2 magic `"QFI\xfb"` at offset 0   → [`Qcow2Backend`]
    /// - UDIF `koly` trailer at `file_size-512` → [`DmgBackend`]
    /// - LUKS magic at offset 0                 → [`luks::LuksBackend`]
    /// - standalone VMDK / VHDX disks → read-only logical disks
    /// - everything else (regular file, block device, raw image) →
    ///   [`FileBackend`]
    ///
    /// Encrypted content — a LUKS volume, or a qcow2 with `crypt_method` set
    /// — is *refused* here rather than handed back as ciphertext, which a
    /// filesystem probe would then misreport as an unknown format. Use
    /// [`open_image_with_password`] to actually open it.
    ///
    /// This does **not** handle compressed inputs like `.tar.gz`. Use
    /// [`open_image_maybe_compressed`] when the path might carry a codec.
    pub fn open_image(path: &Path) -> crate::Result<Box<dyn BlockDevice>> {
        open_image_with_password(path, None)
    }

    /// [`open_image`], with a passphrase for encrypted containers.
    ///
    /// The passphrase is used for whichever encrypted form `path` turns out
    /// to be: a LUKS1/LUKS2 volume, or a qcow2 image encrypted with either
    /// `crypt_method`. It is ignored for anything unencrypted, so a caller
    /// that always has one on hand can pass it unconditionally.
    pub fn open_image_with_password(
        path: &Path,
        password: Option<&str>,
    ) -> crate::Result<Box<dyn BlockDevice>> {
        Ok(open_host_image(path, password, false)?.dev)
    }

    /// A regular file may have an arbitrary suffix after an explicit
    /// conversion. Refuse unsupported containers by content, and reserve
    /// the bundle suffix for directories only.
    #[cfg(any(
        not(feature = "sparse-image"),
        not(feature = "qcow2"),
        not(feature = "dmg")
    ))]
    fn reject_unavailable_container(path: &Path) -> crate::Result<()> {
        use std::io::Read;
        let metadata = path.metadata()?;
        #[cfg(not(feature = "sparse-image"))]
        if metadata.is_dir() && (is_sparse_image_path(path) || path.join("Info.plist").exists()) {
            return Err(crate::Error::Unsupported(
                "Apple sparse images need the `sparse-image` feature".into(),
            ));
        }
        if metadata.is_file() && metadata.len() >= 4 {
            let mut head = [0; 8];
            let mut file = std::fs::File::open(path)?;
            file.read_exact(&mut head[..metadata.len().min(8) as usize])?;
            #[cfg(not(feature = "sparse-image"))]
            if head.starts_with(b"sprs") {
                return Err(crate::Error::Unsupported(
                    "Apple sparse images need the `sparse-image` feature".into(),
                ));
            }
            #[cfg(not(feature = "qcow2"))]
            if head.starts_with(b"QFI\xfb") {
                return Err(crate::Error::Unsupported(
                    "qcow2 images need the `qcow2` feature".into(),
                ));
            }
            #[cfg(not(feature = "dmg"))]
            {
                let mut trailer = [0; 4];
                if metadata.len() >= 512 {
                    super::file::pread_exact(&file, &mut trailer, metadata.len() - 512)?;
                }
                if &trailer == b"koly" || &head == b"encrcdsa" {
                    return Err(crate::Error::Unsupported(
                        "Apple disk images need the `dmg` feature".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Preserve information known at dispatch time for storage statistics.
    /// Both public open modes use this path, so reporting needs no second
    /// probe or separate list of supported formats.
    pub(crate) struct OpenedImage {
        pub dev: Box<dyn BlockDevice>,
        pub container: &'static str,
        pub encrypted: bool,
        #[cfg(feature = "ext")]
        pub growth_limit: Option<u64>,
    }

    impl OpenedImage {
        pub(super) fn plain(container: &'static str, dev: impl BlockDevice + 'static) -> Self {
            Self {
                dev: Box::new(dev),
                container,
                encrypted: false,
                #[cfg(feature = "ext")]
                growth_limit: None,
            }
        }
    }

    fn open_host_image(
        path: &Path,
        password: Option<&str>,
        read_only: bool,
    ) -> crate::Result<OpenedImage> {
        #[cfg(feature = "sparse-image")]
        if let Some(image) = super::sparse::open_auto(path, read_only)? {
            return Ok(image);
        }
        #[cfg(any(
            not(feature = "sparse-image"),
            not(feature = "qcow2"),
            not(feature = "dmg")
        ))]
        reject_unavailable_container(path)?;
        if let Some(set) = SplitBackend::open_volume_set(path, read_only)? {
            return Ok(OpenedImage::plain("split", set));
        }
        if android::probe(path)? {
            return Ok(OpenedImage::plain(
                "android-sparse",
                AndroidSparse::open(path)?,
            ));
        }
        #[cfg(feature = "qcow2")]
        if Qcow2Backend::probe(path)? {
            let disk = match (read_only, password) {
                #[cfg(feature = "qcow2-crypto")]
                (true, Some(p)) => Qcow2Backend::open_encrypted_read_only(path, p)?,
                #[cfg(feature = "qcow2-crypto")]
                (false, Some(p)) => Qcow2Backend::open_encrypted(path, p)?,
                (true, _) => Qcow2Backend::open_read_only(path)?,
                (false, _) => Qcow2Backend::open(path)?,
            };
            return Ok(OpenedImage {
                container: "qcow2",
                encrypted: disk.header().crypt_method != 0,
                #[cfg(feature = "ext")]
                growth_limit: Some(disk.format_limit()),
                dev: Box::new(disk),
            });
        }
        #[cfg(feature = "dmg")]
        if dmg::probe(path)? {
            return Ok(OpenedImage::plain("udif", DmgBackend::open(path)?));
        }
        let open_file = || {
            if read_only {
                FileBackend::open_read_only(path)
            } else {
                FileBackend::open(path)
            }
        };
        #[cfg(feature = "diskcopy")]
        if diskcopy::probe(path)? {
            let disk = DiskCopy42Backend::new(Box::new(open_file()?))?;
            return Ok(OpenedImage::plain("diskcopy42", disk));
        }
        if let Some(image) = virtual_disk::open(path)? {
            return Ok(image);
        }
        #[cfg_attr(not(feature = "ext"), allow(unused_mut))]
        let mut image = open_maybe_luks(open_file()?, path, password, read_only, "raw")?;
        #[cfg(feature = "ext")]
        if !image.encrypted {
            image.growth_limit = Some(u64::MAX);
        }
        Ok(image)
    }

    fn open_maybe_luks(
        mut dev: impl BlockDevice + 'static,
        path: &Path,
        password: Option<&str>,
        read_only: bool,
        container: &'static str,
    ) -> crate::Result<OpenedImage> {
        #[cfg(feature = "luks")]
        if let Some(version) = luks::probe(&mut dev) {
            let p = password.ok_or_else(|| {
                crate::Error::InvalidArgument(format!(
                    "{}: this is a {version} volume — open it with a passphrase",
                    path.display()
                ))
            })?;
            let disk = if read_only {
                LuksBackend::open_read_only(dev, p)?
            } else {
                LuksBackend::open(dev, p)?
            };
            let mut image = OpenedImage::plain(
                if container == "raw" {
                    "luks"
                } else {
                    container
                },
                disk,
            );
            image.encrypted = true;
            return Ok(image);
        }
        #[cfg(not(feature = "luks"))]
        let _ = (&mut dev, path, password, read_only);
        Ok(OpenedImage::plain(container, dev))
    }

    pub(crate) fn open_maybe_compressed(
        path: &Path,
        password: Option<&str>,
        read_only: bool,
    ) -> crate::Result<OpenedImage> {
        match crate::compression::detect_path(path)? {
            Some(algo) => {
                let bytes = crate::compression::decompress_to_memory(path, algo)?;
                // The decompressed copy is private and is never written back.
                open_maybe_luks(
                    MemoryBackend::from_bytes(bytes),
                    path,
                    password,
                    false,
                    algo.name(),
                )
            }
            None => open_host_image(path, password, read_only),
        }
    }

    /// Like [`open_image`], but transparently decompresses `.gz` / `.zst` /
    /// `.xz` / etc. into an in-memory [`MemoryBackend`] before returning it,
    /// giving random access to a compressed *image* without a host temp file
    /// (so it works in wasm too). The whole image is held in RAM — for a
    /// compressed *archive* (tar/…) prefer the streaming readers instead.
    ///
    /// For uncompressed paths the behaviour matches [`open_image`] exactly.
    pub fn open_image_maybe_compressed(path: &Path) -> crate::Result<Box<dyn BlockDevice>> {
        open_image_maybe_compressed_with_password(path, None)
    }

    /// [`open_image_maybe_compressed`], with a passphrase for encrypted
    /// containers. A compressed *encrypted* image is decompressed into RAM
    /// first and then unlocked from there.
    pub fn open_image_maybe_compressed_with_password(
        path: &Path,
        password: Option<&str>,
    ) -> crate::Result<Box<dyn BlockDevice>> {
        Ok(open_maybe_compressed(path, password, false)?.dev)
    }

    /// Read-only counterpart of [`open_image`]. Picks the same backend
    /// (qcow2 / dmg / raw) but opens the underlying file `O_RDONLY` so
    /// writes through any layer fail with `PermissionDenied`. Use for
    /// strictly read-only callers (`fstool shell --ro`, etc.).
    pub fn open_image_read_only(path: &Path) -> crate::Result<Box<dyn BlockDevice>> {
        open_image_read_only_with_password(path, None)
    }

    /// [`open_image_read_only`], with a passphrase for encrypted containers.
    pub fn open_image_read_only_with_password(
        path: &Path,
        password: Option<&str>,
    ) -> crate::Result<Box<dyn BlockDevice>> {
        Ok(open_host_image(path, password, true)?.dev)
    }

    /// Read-only counterpart of [`open_image_maybe_compressed`]. For a
    /// compressed source the decompressed bytes live in a throwaway
    /// [`MemoryBackend`], so any mutation lands on that copy and is discarded —
    /// same effect the read-only wrapper gave before. Uncompressed sources go
    /// through [`open_image_read_only`], which opens the file `O_RDONLY`.
    pub fn open_image_maybe_compressed_read_only(
        path: &Path,
    ) -> crate::Result<Box<dyn BlockDevice>> {
        open_image_maybe_compressed_read_only_with_password(path, None)
    }

    /// [`open_image_maybe_compressed_read_only`], with a passphrase for
    /// encrypted containers.
    pub fn open_image_maybe_compressed_read_only_with_password(
        path: &Path,
        password: Option<&str>,
    ) -> crate::Result<Box<dyn BlockDevice>> {
        Ok(open_maybe_compressed(path, password, true)?.dev)
    }

    /// Options for [`create_image`].
    #[derive(Debug, Clone)]
    #[non_exhaustive]
    pub struct CreateOpts {
        /// Maximum virtual bytes, including filesystem metadata, for this
        /// handle. Supply the limit again on reopen. This does not bound
        /// container metadata or the size of a journal file.
        pub max_size: Option<u64>,
        /// qcow2 cluster size in bytes (power of two, 512 B to 2 MiB). Default 64 KiB,
        /// matching qemu-img. Ignored when creating a raw image.
        pub cluster_size: u32,
        /// Encrypt the new image, protecting it with this passphrase.
        ///
        /// A qcow2 destination gets `crypt_method = 2` — a LUKS header
        /// embedded in the image. Anything else becomes a LUKS container with
        /// the requested capacity as its payload, so the file on disk is a
        /// little larger than `virtual_size`.
        pub encrypt: Option<EncryptOpts>,
        /// Make the new qcow2 an overlay over this image: `(path, format)`,
        /// where `path` is recorded in the header (relative paths resolve
        /// against the new image's directory) and `format` is the backing
        /// file's format name (`"qcow2"`, `"raw"`, …) or `None` to have it
        /// probed. Only a qcow2 destination accepts a backing file.
        pub backing: Option<(PathBuf, Option<String>)>,
        /// Band size in bytes for a `.sparseimage` / `.sparsebundle`
        /// destination (a multiple of 512). `0` — the default — picks
        /// hdiutil's: 1 MiB for a sparseimage, 8 MiB for a sparsebundle.
        /// Ignored for other destinations.
        pub sparse_band_size: u64,
    }

    /// How [`create_image`] should encrypt a new image.
    #[derive(Debug, Clone)]
    pub struct EncryptOpts {
        /// Passphrase protecting the new volume's keyslot.
        pub password: String,
        /// Cipher, key length, KDF cost and the rest. Note that a qcow2
        /// destination requires `version: Version::V1` — that is the header
        /// qemu embeds and reads.
        #[cfg(feature = "luks")]
        pub luks: luks::FormatOpts,
    }

    impl Default for CreateOpts {
        fn default() -> Self {
            Self {
                max_size: None,
                cluster_size: 65_536,
                encrypt: None,
                backing: None,
                sparse_band_size: 0,
            }
        }
    }

    impl CreateOpts {
        /// Whether a freshly created image at `path` is guaranteed to read
        /// as zeros. An overlay reads from its parent, block devices retain
        /// their contents, and raw LUKS decrypts sparse holes as ciphertext.
        /// Unmapped clusters in encrypted qcow2 still read as logical zeros.
        pub fn is_prezeroed(&self, path: &Path) -> bool {
            self.backing.is_none()
                && (self.encrypt.is_none() || is_qcow2_path(path))
                && !super::file::is_block_device(path)
        }

        /// Defaults with an explicit cluster size.
        pub fn with_cluster_size(cluster_size: u32) -> Self {
            Self {
                cluster_size,
                ..Self::default()
            }
        }
    }

    /// Create a new image at `path` of capacity `virtual_size` bytes. The
    /// backend is chosen by the path's extension: `.qcow2` (or `.qcow` /
    /// `.q2`) → [`Qcow2Backend`], `.sparseimage` / `.sparsebundle` → the
    /// Apple sparse backends (feature `sparse-image`). Use
    /// [`imageops::convert_image`] for `.vmdk` and `.vhdx`. Remaining
    /// paths use [`FileBackend`] (sparse raw file or block device).
    ///
    /// With [`CreateOpts::encrypt`] set, the returned device is the
    /// *plaintext* view: writes to it land encrypted, and offset 0 is the
    /// first usable byte. With [`CreateOpts::backing`] set on a qcow2
    /// destination, the new image reads through to that base for anything it
    /// does not hold.
    pub fn create_image(
        path: &Path,
        virtual_size: u64,
        opts: &CreateOpts,
    ) -> crate::Result<Box<dyn BlockDevice>> {
        create_image_as(
            path,
            virtual_size,
            opts,
            imageops::ImageKind::from_extension(path),
        )
    }

    /// Create the requested random-access backend regardless of the
    /// temporary or final file name used to store it.
    pub(super) fn create_image_as(
        path: &Path,
        virtual_size: u64,
        opts: &CreateOpts,
        kind: imageops::ImageKind,
    ) -> crate::Result<Box<dyn BlockDevice>> {
        let Some(limit) = opts.max_size else {
            return create_unlimited(path, virtual_size, opts, kind);
        };
        let check = |bytes: u64| {
            if bytes > limit {
                return Err(crate::Error::InvalidArgument(format!(
                    "image size {bytes} exceeds the growth limit of {limit} bytes"
                )));
            }
            Ok(())
        };
        check(virtual_size)?;
        let dev = create_unlimited(path, virtual_size, opts, kind)?;
        // A block device or an overlay which inherits its parent can be
        // larger than the requested initial size.
        check(dev.total_size())?;
        Ok(Box::new(super::limited::Limited { dev, limit }))
    }

    fn create_unlimited(
        path: &Path,
        virtual_size: u64,
        opts: &CreateOpts,
        kind: imageops::ImageKind,
    ) -> crate::Result<Box<dyn BlockDevice>> {
        if matches!(kind, imageops::ImageKind::Vmdk | imageops::ImageKind::Vhdx) {
            return Err(crate::Error::Unsupported(
                "create a VMDK or VHDX with imageops::convert_image".into(),
            ));
        }
        if matches!(
            kind,
            imageops::ImageKind::SparseImage | imageops::ImageKind::SparseBundle
        ) {
            return create_sparse(
                path,
                virtual_size,
                opts,
                kind == imageops::ImageKind::SparseBundle,
            );
        }
        #[cfg(not(feature = "qcow2"))]
        if kind == imageops::ImageKind::Qcow2 {
            return Err(crate::Error::Unsupported(
                "qcow2 images need the `qcow2` feature".into(),
            ));
        }
        #[cfg(feature = "qcow2")]
        if kind == imageops::ImageKind::Qcow2 {
            let cluster_size = if opts.cluster_size == 0 {
                65_536
            } else {
                opts.cluster_size
            };
            let backing = opts
                .backing
                .as_ref()
                .map(|(p, f)| (p.as_path(), f.as_deref()));
            #[cfg(feature = "qcow2-crypto")]
            if let Some(enc) = &opts.encrypt {
                if backing.is_some() {
                    return Err(crate::Error::Unsupported(
                        "qcow2: an encrypted image cannot also have a backing file — \
                         the base's clusters are not encrypted under this image's key"
                            .into(),
                    ));
                }
                return Ok(Box::new(Qcow2Backend::create_encrypted(
                    path,
                    virtual_size,
                    cluster_size,
                    &enc.password,
                    &enc.luks,
                )?));
            }
            if opts.encrypt.is_some() {
                return Err(crate::Error::Unsupported(
                    "qcow2: encryption needs the `qcow2-crypto` feature".into(),
                ));
            }
            return Ok(Box::new(Qcow2Backend::create_with_backing(
                path,
                virtual_size,
                cluster_size,
                backing,
            )?));
        }
        if opts.backing.is_some() {
            return Err(crate::Error::Unsupported(
                "a raw image has no header to record a backing file in — \
                 use a .qcow2 destination"
                    .into(),
            ));
        }
        #[cfg(feature = "luks")]
        if let Some(enc) = &opts.encrypt {
            // The container has to hold the header *and* the requested
            // capacity, so the file is larger than the payload.
            let payload_offset = enc.luks.payload_offset();
            let total = payload_offset.checked_add(virtual_size).ok_or_else(|| {
                crate::Error::InvalidArgument("luks: container size overflows u64".into())
            })?;
            let file = FileBackend::create(path, total)?;
            return Ok(Box::new(luks::format(file, &enc.password, &enc.luks)?));
        }
        if opts.encrypt.is_some() {
            return Err(crate::Error::Unsupported(
                "encryption needs the `luks` feature".into(),
            ));
        }
        Ok(Box::new(FileBackend::create(path, virtual_size)?))
    }

    /// The `.sparseimage` / `.sparsebundle` arm of [`create_image`].
    fn create_sparse(
        path: &Path,
        virtual_size: u64,
        opts: &CreateOpts,
        bundle: bool,
    ) -> crate::Result<Box<dyn BlockDevice>> {
        if opts.encrypt.is_some() || opts.backing.is_some() {
            return Err(crate::Error::Unsupported(
                "Apple sparse images: encryption and backing files are not supported".into(),
            ));
        }
        #[cfg(feature = "sparse-image")]
        {
            let band = match opts.sparse_band_size {
                0 if bundle => super::sparse::DEFAULT_BUNDLE_BAND_SIZE,
                0 => super::sparse::DEFAULT_IMAGE_BAND_SIZE,
                n => n,
            };
            Ok(if bundle {
                Box::new(SparseBundleBackend::create(path, virtual_size, band)?)
            } else {
                Box::new(SparseImageBackend::create(path, virtual_size, band)?)
            })
        }
        #[cfg(not(feature = "sparse-image"))]
        {
            let _ = (path, virtual_size, bundle);
            Err(crate::Error::Unsupported(
                "Apple sparse images need the `sparse-image` feature".into(),
            ))
        }
    }

    /// True when `path`'s extension marks it as an Apple sparse image
    /// (`.sparseimage` or `.sparsebundle`), whether or not the
    /// `sparse-image` feature is compiled in. A sparsebundle is a
    /// directory, so callers that would treat the output as a plain file
    /// (truncating it, say) check this first.
    pub fn is_sparse_image_path(path: &Path) -> bool {
        let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
            return false;
        };
        ext.eq_ignore_ascii_case("sparseimage") || ext.eq_ignore_ascii_case("sparsebundle")
    }

    /// True when `path`'s extension marks it as a qcow2 image (`.qcow2` /
    /// `.qcow` / `.q2`). Used by the create/finalize paths to decide the backend.
    pub fn is_qcow2_path(path: &Path) -> bool {
        let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
            return false;
        };
        matches!(ext.to_ascii_lowercase().as_str(), "qcow2" | "qcow" | "q2")
    }
}

#[cfg(feature = "std")]
pub(crate) use host::open_maybe_compressed;
#[cfg(feature = "std")]
pub use host::{
    CreateOpts, EncryptOpts, create_image, is_qcow2_path, is_sparse_image_path, open_image,
    open_image_maybe_compressed, open_image_maybe_compressed_read_only,
    open_image_maybe_compressed_read_only_with_password, open_image_maybe_compressed_with_password,
    open_image_read_only, open_image_read_only_with_password, open_image_with_password,
};

/// A seekable byte-addressable store of fixed capacity.
///
/// Implementors compose `Read + Write + Seek` so the standard library's
/// streaming APIs work directly. The extra trait methods expose information
/// that higher layers need (advisory sector size, total capacity, sparse-zero
/// hint, durability flush).
pub trait BlockDevice: Read + Write + Seek + Send {
    /// Advisory logical sector size, in bytes. Usually 512. Higher layers may
    /// use this for alignment hints; it does not constrain valid I/O offsets.
    fn block_size(&self) -> u32;

    /// Total capacity of the device in bytes.
    fn total_size(&self) -> u64;

    /// Next byte range which may contain nonzero data at or after `offset`.
    /// Every byte from `offset` up to the start of the returned range reads
    /// as zero. `None` means all remaining bytes read as zero, including when
    /// `offset` has reached or passed the end. A returned range must be
    /// nonempty and end at or before [`Self::total_size`]. A backend may
    /// report zeros as data. The default treats the whole device as dense.
    ///
    /// This describes logical contents. An overlay must include inherited
    /// data, and a sparse file may report allocated zero-filled extents.
    ///
    /// ```
    /// use fstool::block::{BlockDevice, MemoryBackend};
    /// let mut disk = MemoryBackend::new(4096);
    /// let mut pos = 0;
    /// while let Some(data) = disk.next_data_range(pos)? {
    ///     assert!(data.start >= pos && data.end > data.start);
    ///     pos = data.end;
    /// }
    /// # Ok::<(), fstool::Error>(())
    /// ```
    fn next_data_range(&mut self, offset: u64) -> Result<Option<core::ops::Range<u64>>> {
        let size = self.total_size();
        Ok((offset < size).then_some(offset..size))
    }

    /// Hint that the range `[offset, offset+len)` should read as zero. The
    /// default implementation actually writes zero bytes; backends with sparse
    /// support (file with `set_len`, memory) may override to do nothing when
    /// the underlying storage is already zero-initialised.
    fn zero_range(&mut self, offset: u64, len: u64) -> Result<()> {
        let size = self.total_size();
        if offset.checked_add(len).is_none_or(|end| end > size) {
            return Err(crate::Error::OutOfBounds { offset, len, size });
        }
        if len == 0 {
            return Ok(());
        }
        self.seek(SeekFrom::Start(offset))?;
        let zero = [0u8; 4096];
        let mut remaining = len;
        while remaining > 0 {
            let n = remaining.min(zero.len() as u64) as usize;
            self.write_all(&zero[..n])?;
            remaining -= n as u64;
        }
        Ok(())
    }

    /// Hint that nothing needs the bytes of `[offset, offset+len)` any
    /// more — a filesystem freed the blocks there — so the device may
    /// give their storage back. Afterwards the range reads as zeros or
    /// as its old contents, whichever the device chose: a caller must
    /// not rely on either.
    ///
    /// Default: a no-op. An image file punches a hole where its host
    /// filesystem can (see [`FileBackend`]); devices without a cheap way
    /// to release storage keep the default rather than write zeros.
    fn discard(&mut self, offset: u64, len: u64) -> Result<()> {
        let _ = (offset, len);
        Ok(())
    }

    /// Persist outstanding writes. For [`FileBackend`] this is `fsync`; for
    /// [`MemoryBackend`] it is a no-op.
    fn sync(&mut self) -> Result<()>;

    /// For a device concatenated from several volumes (a split archive
    /// opened as a set), the start offset of each volume in this device,
    /// in order, with the first `0`. A format whose on-disk offsets are
    /// relative to a volume (zip's "disk number start") translates them
    /// through this. `None` — the default — means a single volume.
    fn segments(&self) -> Option<&[u64]> {
        None
    }

    /// Whether [`grow_to`](Self::grow_to) can make this device larger.
    /// `false` — the default — for fixed-capacity devices.
    fn can_grow(&self) -> bool {
        false
    }

    /// The largest size [`grow_to`](Self::grow_to) can reach, when the
    /// device knows one (a qcow2 image bounded by the largest L1 table
    /// its format allows, say).
    /// `None` — the default — means no limit of its own beyond the
    /// host's free space, or a device that cannot grow at all.
    fn max_size(&self) -> Option<u64> {
        None
    }

    /// Make the device at least `new_size` bytes long. The added range
    /// reads as zeros. A `new_size` at or below the current size is a
    /// no-op; the device never shrinks here.
    ///
    /// Default: [`crate::Error::Unsupported`] when asked to grow, for
    /// devices whose capacity is fixed.
    fn grow_to(&mut self, new_size: u64) -> Result<()> {
        if new_size <= self.total_size() {
            return Ok(());
        }
        Err(crate::Error::Unsupported(
            "this block device cannot grow".into(),
        ))
    }

    /// Positional read — fills `buf` from `offset` without moving the
    /// implicit stream cursor across calls (the cursor IS seeked, but callers
    /// should not rely on its position after this method returns).
    ///
    /// Returns [`crate::Error::OutOfBounds`] if `offset + buf.len()` exceeds
    /// [`total_size`](Self::total_size). Implementations that can do a true
    /// `pread` (positional read without modifying the cursor) are encouraged
    /// to override this.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let size = self.total_size();
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(crate::Error::OutOfBounds {
                offset,
                len: buf.len() as u64,
                size,
            })?;
        if end > size {
            return Err(crate::Error::OutOfBounds {
                offset,
                len: buf.len() as u64,
                size,
            });
        }
        self.seek(SeekFrom::Start(offset))?;
        self.read_exact(buf)?;
        Ok(())
    }

    /// Positional write — writes `buf` at `offset`. Mirrors
    /// [`read_at`](Self::read_at)'s semantics.
    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        let size = self.total_size();
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(crate::Error::OutOfBounds {
                offset,
                len: buf.len() as u64,
                size,
            })?;
        if end > size {
            return Err(crate::Error::OutOfBounds {
                offset,
                len: buf.len() as u64,
                size,
            });
        }
        self.seek(SeekFrom::Start(offset))?;
        self.write_all(buf)?;
        Ok(())
    }
}

/// Forward every method to the boxed device.
///
/// `Read`/`Write`/`Seek` already forward through `Box` via the standard
/// library's blanket impls, but `BlockDevice` is ours, so it needs this
/// one. It is what lets a wrapper that takes ownership of its parent —
/// [`luks::LuksBackend`], a qcow2 backing chain — be built over the
/// `Box<dyn BlockDevice>` that [`open_image`] hands back.
impl<B: BlockDevice + ?Sized> BlockDevice for Box<B> {
    fn block_size(&self) -> u32 {
        (**self).block_size()
    }

    fn total_size(&self) -> u64 {
        (**self).total_size()
    }

    fn next_data_range(&mut self, offset: u64) -> Result<Option<core::ops::Range<u64>>> {
        (**self).next_data_range(offset)
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> Result<()> {
        (**self).zero_range(offset, len)
    }

    fn discard(&mut self, offset: u64, len: u64) -> Result<()> {
        (**self).discard(offset, len)
    }

    fn sync(&mut self) -> Result<()> {
        (**self).sync()
    }

    fn segments(&self) -> Option<&[u64]> {
        (**self).segments()
    }

    fn can_grow(&self) -> bool {
        (**self).can_grow()
    }

    fn max_size(&self) -> Option<u64> {
        (**self).max_size()
    }

    fn grow_to(&mut self, new_size: u64) -> Result<()> {
        (**self).grow_to(new_size)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        (**self).read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        (**self).write_at(offset, buf)
    }
}

/// Test helpers shared by the backends' unit tests.
#[cfg(test)]
// Which helpers are used depends on the backends compiled in.
#[allow(dead_code)]
pub(crate) mod test_util {
    use super::BlockDevice;
    use crate::Result;
    use crate::io::{self, Read, Seek, SeekFrom, Write};

    /// Wraps a device and counts the I/O that reaches it, so a test can
    /// put an upper bound on what a layer above costs.
    #[derive(Debug)]
    pub(crate) struct Counting<B> {
        pub(crate) inner: B,
        /// Read calls (positional and streaming).
        pub(crate) reads: usize,
        pub(crate) read_bytes: u64,
        /// Write calls (positional and streaming).
        pub(crate) writes: usize,
        pub(crate) written_bytes: u64,
    }

    impl<B> Counting<B> {
        pub(crate) fn new(inner: B) -> Self {
            Self {
                inner,
                reads: 0,
                read_bytes: 0,
                writes: 0,
                written_bytes: 0,
            }
        }

        pub(crate) fn reset(&mut self) {
            self.reads = 0;
            self.read_bytes = 0;
            self.writes = 0;
            self.written_bytes = 0;
        }
    }

    impl<B: BlockDevice> Read for Counting<B> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.reads += 1;
            self.read_bytes += n as u64;
            Ok(n)
        }
    }

    impl<B: BlockDevice> Write for Counting<B> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let n = self.inner.write(buf)?;
            self.writes += 1;
            self.written_bytes += n as u64;
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    impl<B: BlockDevice> Seek for Counting<B> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    impl<B: BlockDevice> BlockDevice for Counting<B> {
        fn block_size(&self) -> u32 {
            self.inner.block_size()
        }
        fn total_size(&self) -> u64 {
            self.inner.total_size()
        }
        fn zero_range(&mut self, offset: u64, len: u64) -> Result<()> {
            self.writes += 1;
            self.written_bytes += len;
            self.inner.zero_range(offset, len)
        }
        fn sync(&mut self) -> Result<()> {
            self.inner.sync()
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
            self.reads += 1;
            self.read_bytes += buf.len() as u64;
            self.inner.read_at(offset, buf)
        }
        fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
            self.writes += 1;
            self.written_bytes += buf.len() as u64;
            self.inner.write_at(offset, buf)
        }
    }
}
