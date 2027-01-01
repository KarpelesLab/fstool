//! qcow2 — QEMU's copy-on-write disk format, as a [`BlockDevice`].
//!
//! Supports reading and writing v2 and v3 images, including compressed
//! clusters, backing files, and (behind the `qcow2-crypto` feature)
//! encrypted images. Images with internal snapshots support read-only
//! access to the active disk and individual saved disks. See
//! [`Qcow2Backend::internal_snapshots`] and [`Qcow2Backend::open_internal_snapshot`].
//! External data files and extended L2 entries are unsupported.
//!
//! ## Layout
//!
//! A qcow2 file is a sequence of fixed-size clusters (typically 64 KiB).
//! The first cluster carries the header. From there, three sets of
//! metadata clusters live alongside data clusters:
//!
//! - **Refcount table** (one or more clusters, pointed at by
//!   `refcount_table_offset`): array of u64 entries pointing to refcount
//!   *blocks*.
//! - **Refcount blocks**: array of u16 refcounts, one per data/metadata
//!   cluster. Used to find free clusters when allocating.
//! - **L1 table** (`l1_table_offset`): array of u64 entries pointing to
//!   **L2 tables**, which in turn point to data clusters.
//!
//! `total_size()` returns the virtual size from the header; storage is
//! allocate-on-write, so a freshly-created 100 GiB image is only a few
//! clusters on disk until you write to it.
//!
//! ## Backing files
//!
//! An image may name a *backing file*: a second image supplying every
//! cluster this one has not allocated. That is how `qemu-img create -b`
//! makes a thin overlay over a golden base — the overlay starts empty and
//! grows only with what is written to it.
//!
//! Reads consult the backing chain for unallocated clusters; a cluster
//! carrying the ZERO flag reads as zeros and stops the search. Writes
//! copy the whole cluster up from the backing file before applying the
//! new bytes, because a qcow2 cluster is all-or-nothing: once allocated,
//! it shadows the backing file completely. The backing image is always
//! opened read-only, and [`MAX_BACKING_DEPTH`] bounds how far a chain
//! (or a cycle) can be followed.
//!
//! ## External snapshots and filesystem growth
//!
//! [`Qcow2Backend::create_snapshot`] preserves a closed raw or qcow2
//! image as the parent and returns a new writable child. Keep all
//! parents immutable. [`Qcow2Backend::backing_chain`] lists them in order.
//! Branch again from any parent to roll back, or flatten a closed branch
//! to a separate image with [`crate::block::imageops::convert_image`].
//!
//! The child inherits the parent's virtual size. [`BlockDevice::grow_to`]
//! extends the child with zeros. For custom overlays shorter than their
//! backing file, growth is disabled to keep hidden parent bytes hidden.
//! With the `ext` feature, format the initial image with
//! `FormatOpts::autogrow = true` and use `Ext::open` on every child.
//! End any external journal session and sync before branching again.
//!
//! ## Concurrency
//!
//! [`LockedFile`] protects writable images with exclusive locks and
//! backing images with shared locks. Multiple children can share a
//! parent. Keep backing files immutable even when no child is open.

pub mod compress;
#[cfg(feature = "qcow2-crypto")]
pub mod crypto;
mod digest;
pub mod header;
mod internal;
pub mod l1l2;
pub mod reclaim;
pub mod refcount;
mod resize;
mod snapshot;

pub use digest::ParentDigest;
pub use internal::InternalSnapshot;
pub use reclaim::{ReclaimOpts, ReclaimReport, ReclaimStats, reclaim};
pub use snapshot::{ChangeSet, LayerInfo};

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use header::Header;
use l1l2::{COPIED, L1L2, Mapping, ZERO};
use refcount::Refcount;

use super::{BlockDevice, LockedFile};
use crate::Result;

/// How many images deep a backing chain may go before we refuse.
///
/// Bounds both a legitimately silly chain and a malicious cycle (an image
/// naming itself, or two naming each other), which would otherwise recurse
/// until the stack ran out.
pub const MAX_BACKING_DEPTH: usize = 32;

enum Creation<'a> {
    Truncate,
    New,
    Snapshot(&'a Path),
    DigestBackup,
}

/// A [`BlockDevice`] backed by a qcow2 image.
pub struct Qcow2Backend {
    file: LockedFile,
    header: Header,
    cluster_size: u64,
    l1l2: L1L2,
    refcount: Refcount,
    /// Current backing-file size in bytes; grows when allocate-on-write
    /// extends the file past the previous EOF.
    file_len: u64,
    /// Virtual cursor for the `Read`/`Write`/`Seek` impls.
    cursor: u64,
    /// Single-entry cache of the most recently decompressed cluster, keyed by
    /// its virtual cluster-start offset, so sequential sub-cluster reads of a
    /// compressed cluster don't re-inflate it.
    decomp_cache: Option<(u64, Vec<u8>)>,
    /// True when the backing `File` was opened `O_RDONLY` by
    /// [`Self::open_read_only`]. Writes return `PermissionDenied`
    /// early so callers get a clean refusal rather than a deep
    /// syscall-level error.
    read_only: bool,
    /// The opened backing image, when the header names one. Always
    /// read-only; unallocated clusters read through to it.
    backing: Option<Box<dyn BlockDevice>>,
    /// The backing filename exactly as the header spells it (which may be
    /// relative to this image's directory).
    backing_file: Option<String>,
    /// The backing file's format, from the `BACKING_FORMAT` header
    /// extension. `None` means the header didn't say and we probed.
    backing_format: Option<String>,
    /// The keyed cipher, for an encrypted image. Cluster data is
    /// encrypted; metadata never is.
    #[cfg(feature = "qcow2-crypto")]
    crypt: Option<crypto::Qcow2Crypt>,
    /// Host reads of plain cluster data, for tests that bound them.
    #[cfg(test)]
    data_reads: usize,
}

impl std::fmt::Debug for Qcow2Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Qcow2Backend")
            .field("version", &self.header.version)
            .field("cluster_size", &self.cluster_size)
            .field("virtual_size", &self.header.size)
            .field("l1_size", &self.header.l1_size)
            .field("backing_file", &self.backing_file)
            .finish()
    }
}

impl Qcow2Backend {
    /// Open an existing qcow2 file read+write. Errors with `Unsupported`
    /// if the image uses features fstool doesn't implement.
    ///
    /// A backing file named in the header is resolved relative to this
    /// image's directory and opened read-only.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        Self::open_inner(path.as_ref(), false, 0, None, None)
    }

    /// Open an encrypted qcow2 image with `password`.
    ///
    /// Works for both `crypt_method` values: the legacy AES scheme
    /// (`1`), where the password *is* the key, and LUKS (`2`), where it
    /// unlocks a keyslot in the header embedded in the image. Opening an
    /// unencrypted image this way is fine — the password is ignored.
    #[cfg(feature = "qcow2-crypto")]
    pub fn open_encrypted<P: AsRef<Path>>(path: P, password: &str) -> Result<Self> {
        Self::open_inner(path.as_ref(), false, 0, Some(password), None)
    }

    /// [`open_encrypted`](Self::open_encrypted), read-only.
    #[cfg(feature = "qcow2-crypto")]
    pub fn open_encrypted_read_only<P: AsRef<Path>>(path: P, password: &str) -> Result<Self> {
        Self::open_inner(path.as_ref(), true, 0, Some(password), None)
    }

    /// Open an existing qcow2 file read-only. The backing `File` is
    /// opened `O_RDONLY` — any write that slips past the BlockDevice
    /// API would fail at the syscall. The qcow2 read paths
    /// (L1/L2/refcount load, cluster reads) work unchanged.
    pub fn open_read_only<P: AsRef<Path>>(path: P) -> Result<Self> {
        Self::open_inner(path.as_ref(), true, 0, None, None)
    }

    fn open_inner(
        path: &Path,
        read_only: bool,
        depth: usize,
        password: Option<&str>,
        output: Option<&Path>,
    ) -> Result<Self> {
        let mut file = LockedFile::open(path, read_only)?;
        let (header, head) = Self::read_header(&mut file)?;
        let cluster_size = header.cluster_size();

        // Internal snapshots share clusters with the active layer; every
        // shared cluster has refcount > 1 and must be copied before it is
        // written (qemu's COW-on-`!COPIED`). The write path here rewrites
        // clusters in place, which would silently corrupt the snapshots —
        // so such an image is only opened read-only.
        if !read_only && header.nb_snapshots != 0 {
            return Err(crate::Error::Unsupported(format!(
                "qcow2: image has {} internal snapshot(s); writing to it would modify \
                 clusters the snapshots share — open it read-only",
                header.nb_snapshots
            )));
        }

        let backing_file = Self::backing_name(&header, &head)?;
        let backing_format = Self::declared_backing_format(&header).map(str::to_owned);
        let backing = match &backing_file {
            Some(name) => Some(Self::open_backing(
                path,
                name,
                backing_format.as_deref(),
                depth,
                output,
            )?),
            None => None,
        };

        let crypt = Self::key_cipher(&mut file, &header, password)?;
        if crypt.is_some() && header.compression_type != 0 {
            return Err(crate::Error::Unsupported(
                "qcow2: compression and encryption together are not supported \
                 (qemu refuses to produce that combination either)"
                    .into(),
            ));
        }

        let l1l2 = L1L2::load(&mut file, &header)?;
        let refcount = Refcount::load(&mut file, &header)?;
        let file_len = file.metadata()?.len();
        Ok(Self {
            file,
            header,
            cluster_size,
            l1l2,
            refcount,
            file_len,
            cursor: 0,
            decomp_cache: None,
            read_only,
            backing,
            backing_file,
            backing_format,
            #[cfg(feature = "qcow2-crypto")]
            crypt,
            #[cfg(test)]
            data_reads: 0,
        })
    }

    /// Set up the cipher for an encrypted image, or confirm there is
    /// nothing to set up.
    ///
    /// Refusing an encrypted image with no password here — rather than
    /// handing back a device whose reads are ciphertext — is the point:
    /// a caller that forgot the password gets a clear error, not garbage
    /// that a filesystem probe would then misreport.
    #[cfg(feature = "qcow2-crypto")]
    fn key_cipher(
        file: &mut File,
        header: &Header,
        password: Option<&str>,
    ) -> Result<Option<crypto::Qcow2Crypt>> {
        if header.crypt_method == header::crypt::NONE {
            return Ok(None);
        }
        let Some(password) = password else {
            return Err(crate::Error::InvalidArgument(format!(
                "qcow2: image is encrypted (crypt_method {}) — open it with a password",
                header.crypt_method
            )));
        };
        match header.crypt_method {
            header::crypt::AES => Ok(Some(crypto::Qcow2Crypt::open_aes(password)?)),
            header::crypt::LUKS => {
                let extent = crypto::crypto_header_extent(header)?.ok_or_else(|| {
                    crate::Error::InvalidImage(
                        "qcow2: crypt_method says LUKS but no crypto-header extension \
                         says where the header is"
                            .into(),
                    )
                })?;
                Ok(Some(crypto::Qcow2Crypt::open_luks(file, extent, password)?))
            }
            other => Err(crate::Error::Unsupported(format!(
                "qcow2: unknown crypt_method {other}"
            ))),
        }
    }

    /// Without the `qcow2-crypto` feature an encrypted image is simply
    /// refused, rather than opened as if it were plaintext.
    #[cfg(not(feature = "qcow2-crypto"))]
    fn key_cipher(
        _file: &mut File,
        header: &Header,
        _password: Option<&str>,
    ) -> Result<Option<()>> {
        if header.crypt_method != header::crypt::NONE {
            return Err(crate::Error::Unsupported(format!(
                "qcow2: image is encrypted (crypt_method {}) — rebuild fstool with \
                 the `qcow2-crypto` feature to open it",
                header.crypt_method
            )));
        }
        Ok(None)
    }

    /// Read and decode the header, together with the bytes of the first
    /// cluster it lives in.
    ///
    /// Two passes: the first 512 bytes are enough to learn `cluster_bits`
    /// (and reach the `compression_type` byte at offset 104), and the
    /// header extensions plus the backing filename that follow can run to
    /// the end of that first cluster — so the second pass re-decodes over
    /// the whole cluster.
    fn read_header(file: &mut File) -> Result<(Header, Vec<u8>)> {
        let mut probe = [0u8; 512];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut probe)?;
        let first = Header::decode(&probe)?;
        let cluster_size = first.cluster_size() as usize;
        if cluster_size <= probe.len() {
            return Ok((first, probe.to_vec()));
        }
        let mut head = vec![0u8; cluster_size];
        file.seek(SeekFrom::Start(0))?;
        // A qcow2 file is always at least one cluster, but a truncated one
        // is not — fall back to the 512-byte view rather than failing, so
        // the more specific validation errors still get a chance to fire.
        match file.read_exact(&mut head) {
            Ok(()) => Ok((Header::decode(&head)?, head)),
            Err(_) => Ok((first, probe.to_vec())),
        }
    }

    fn declared_backing_format(header: &Header) -> Option<&str> {
        header
            .extensions
            .iter()
            .find(|e| e.kind == header::ext_type::BACKING_FORMAT)
            .and_then(|e| e.as_str())
            .map(|s| s.trim_end_matches('\0'))
    }

    /// Pull the backing filename out of the header cluster.
    fn backing_name(header: &Header, head: &[u8]) -> Result<Option<String>> {
        if header.backing_file_offset == 0 || header.backing_file_size == 0 {
            return Ok(None);
        }
        let start = header.backing_file_offset as usize;
        let len = header.backing_file_size as usize;
        // The spec caps the name at 1023 bytes and places it inside the
        // first cluster, so anything outside that is a malformed header.
        if len > 1023 || start.saturating_add(len) > head.len() {
            return Err(crate::Error::InvalidImage(format!(
                "qcow2: backing filename (offset {start}, {len} bytes) \
                 does not fit in the header cluster"
            )));
        }
        let name = std::str::from_utf8(&head[start..start + len]).map_err(|e| {
            crate::Error::InvalidImage(format!("qcow2: backing filename is not UTF-8: {e}"))
        })?;
        let name = name.trim_end_matches('\0');
        if name.is_empty() {
            return Ok(None);
        }
        Ok(Some(name.to_owned()))
    }

    /// Resolve `name` against `image`'s directory, the way qemu does:
    /// an absolute path is taken as-is, a relative one is relative to the
    /// *referring image*, not the process's working directory.
    pub fn resolve_backing_path(image: &Path, name: &str) -> std::path::PathBuf {
        let candidate = Path::new(name);
        if candidate.is_absolute() {
            return candidate.to_path_buf();
        }
        match image.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir.join(candidate),
            _ => candidate.to_path_buf(),
        }
    }

    /// Open the backing image read-only, honouring the declared format.
    fn open_backing(
        image: &Path,
        name: &str,
        format: Option<&str>,
        depth: usize,
        output: Option<&Path>,
    ) -> Result<Box<dyn BlockDevice>> {
        // Count raw parents too. Their opens do not recurse into open_inner.
        if depth >= MAX_BACKING_DEPTH {
            return Err(crate::Error::InvalidImage(format!(
                "qcow2: backing chain deeper than {MAX_BACKING_DEPTH} images (possible loop)"
            )));
        }
        let path = Self::resolve_backing_path(image, name);
        if !path.exists() {
            return Err(crate::Error::InvalidImage(format!(
                "qcow2: backing file `{name}` not found (looked at {})",
                path.display()
            )));
        }
        // During overlay creation walk every link with the same format
        // and relative-path rules used for reads, before truncating output.
        if output.is_some_and(|out| super::imageops::same_file(out, &path)) {
            return Err(crate::Error::InvalidArgument(format!(
                "qcow2: output aliases backing file {}",
                path.display()
            )));
        }
        // No password is threaded down the chain. An encrypted backing
        // file needs its own secret and is refused.
        if Self::backing_is_qcow2(&path, format)? {
            Ok(Box::new(Self::open_inner(
                &path,
                true,
                depth + 1,
                None,
                output,
            )?))
        } else if format == Some("raw") {
            Ok(Box::new(super::FileBackend::open_read_only(&path)?))
        } else {
            super::open_image_read_only(&path)
        }
    }

    /// A declared raw base may itself start with qcow2 magic. Use the
    /// same rule for opening the chain and for listing its dependencies.
    pub(crate) fn backing_is_qcow2(path: &Path, format: Option<&str>) -> Result<bool> {
        match format {
            Some("qcow2") => Ok(true),
            Some("raw") => Ok(false),
            Some(other) => Err(crate::Error::Unsupported(format!(
                "qcow2: backing file `{name}` declares format `{other}`, \
                 which fstool does not open as a backing image",
                name = path.display()
            ))),
            None => Self::probe(path),
        }
    }

    /// The backing filename as the header spells it, if any.
    pub fn backing_file(&self) -> Option<&str> {
        self.backing_file.as_deref()
    }

    /// The backing file's declared format, if the header said.
    pub fn backing_format(&self) -> Option<&str> {
        self.backing_format.as_deref()
    }

    /// An unmapped byte at or beyond this offset always reads as zero.
    fn backing_size(&self) -> u64 {
        self.backing.as_ref().map_or(0, |base| base.total_size())
    }

    /// Format a fresh qcow2 v3 image at `path`. The file is created
    /// (truncating any existing one) and seeded with the header, an
    /// empty refcount table + refcount block, and an L1 table. All
    /// data clusters are allocate-on-write. `cluster_size` must be a
    /// power of two from 512 B to 2 MiB.
    pub fn create<P: AsRef<Path>>(path: P, virtual_size: u64, cluster_size: u32) -> Result<Self> {
        Self::create_full(
            path.as_ref(),
            virtual_size,
            cluster_size,
            None,
            None,
            Creation::Truncate,
        )
    }

    /// Like [`Self::create`], with exclusive creation. Refuse existing paths.
    pub fn create_new(
        path: impl AsRef<Path>,
        virtual_size: u64,
        cluster_size: u32,
    ) -> Result<Self> {
        Self::create_full(
            path.as_ref(),
            virtual_size,
            cluster_size,
            None,
            None,
            Creation::New,
        )
    }

    /// Format a fresh qcow2 v3 image that reads through to `backing`.
    ///
    /// `backing` is `(path, format)`: the path recorded in the header —
    /// relative paths are resolved against the new image's directory when
    /// it is later opened, so passing a relative one makes the pair
    /// movable together — and the format name to record in the
    /// `BACKING_FORMAT` extension (`"qcow2"`, `"raw"`, …). Pass `None` for
    /// the format to have it probed from the backing file itself, which is
    /// what `qemu-img create -b` without `-F` does; naming it explicitly
    /// is better, and is why `qemu-img` warns when you don't.
    ///
    /// `virtual_size` of 0 means "same as the backing file", matching
    /// `qemu-img create -b`'s default. Cluster sizes follow [`Self::create`].
    /// This low-level constructor truncates `path` unless it names a file
    /// in the backing chain, in which case creation fails.
    /// Use [`Self::create_snapshot`] to branch an existing image
    /// with journal checks and protection against overwriting a file.
    pub fn create_with_backing<P: AsRef<Path>>(
        path: P,
        virtual_size: u64,
        cluster_size: u32,
        backing: Option<(&Path, Option<&str>)>,
    ) -> Result<Self> {
        Self::create_full(
            path.as_ref(),
            virtual_size,
            cluster_size,
            backing,
            None,
            Creation::Truncate,
        )
    }

    /// Format a fresh **encrypted** qcow2 v3 image (`crypt_method = 2`).
    ///
    /// Cluster sizes follow [`Self::create`].
    /// A LUKS1 header protecting a fresh random master key with
    /// `password` is embedded in the image and pointed at by the
    /// crypto-header extension, and every cluster written from here on is
    /// encrypted. `opts` tunes the LUKS side — cipher, key length, KDF
    /// cost; its `version` must be `V1`, which is what qemu embeds.
    ///
    /// The legacy AES scheme (`crypt_method = 1`) is deliberately not
    /// offered: its key is the passphrase itself. Existing images can be
    /// opened with [`open_encrypted`](Self::open_encrypted); new ones
    /// should not be made.
    #[cfg(feature = "qcow2-crypto")]
    pub fn create_encrypted<P: AsRef<Path>>(
        path: P,
        virtual_size: u64,
        cluster_size: u32,
        password: &str,
        opts: &crate::block::luks::FormatOpts,
    ) -> Result<Self> {
        Self::create_full(
            path.as_ref(),
            virtual_size,
            cluster_size,
            None,
            Some((password, opts)),
            Creation::Truncate,
        )
    }

    /// Like [`Self::create_encrypted`], with exclusive creation. Refuse existing paths.
    #[cfg(feature = "qcow2-crypto")]
    pub fn create_encrypted_new(
        path: impl AsRef<Path>,
        virtual_size: u64,
        cluster_size: u32,
        password: &str,
        opts: &crate::block::luks::FormatOpts,
    ) -> Result<Self> {
        Self::create_full(
            path.as_ref(),
            virtual_size,
            cluster_size,
            None,
            Some((password, opts)),
            Creation::New,
        )
    }

    #[allow(clippy::type_complexity)]
    fn create_full(
        path: &Path,
        virtual_size: u64,
        cluster_size: u32,
        backing: Option<(&Path, Option<&str>)>,
        #[cfg(feature = "qcow2-crypto")] encrypt: Option<(&str, &crate::block::luks::FormatOpts)>,
        #[cfg(not(feature = "qcow2-crypto"))] encrypt: Option<()>,
        creation: Creation<'_>,
    ) -> Result<Self> {
        let cluster_bits = header::cluster_bits_for_size(cluster_size)?;
        let cs = cluster_size as u64;
        // Resolve the backing file first: it settles the virtual size when
        // the caller left that to us, and a broken reference should fail
        // before we truncate anything.
        let mut backing_info = match backing {
            Some((name, format)) => {
                let name_str = name.to_str().ok_or_else(|| {
                    crate::Error::InvalidArgument(format!(
                        "qcow2: backing path {} is not valid UTF-8",
                        name.display()
                    ))
                })?;
                if name_str.len() > 1023 {
                    return Err(crate::Error::InvalidArgument(
                        "qcow2: backing filename exceeds the format's 1023-byte limit".into(),
                    ));
                }
                let mut dev = Self::open_backing(path, name_str, format, 0, Some(path))?;
                if let Creation::Snapshot(base) = creation {
                    snapshot::check_source(dev.as_mut(), base)?;
                }
                Some((name_str.to_owned(), format.map(str::to_owned), dev))
            }
            None => None,
        };
        let virtual_size = match (virtual_size, &backing_info) {
            (0, Some((_, _, dev))) => dev.total_size(),
            (n, _) => n,
        };

        // Compute L1 size: one L2 cluster covers (cs/8) clusters, which
        // covers (cs/8) * cs virtual bytes. l1 entries needed:
        let l2_coverage = (cs / 8) * cs;
        let l1_needed = virtual_size.div_ceil(l2_coverage);
        // L1 size must be a power of two? No — but it does need to fit
        // in some number of clusters. Round up `l1_size` to a multiple
        // of (cs / 8) so the L1 table is a whole number of clusters.
        // qemu caps the table at `QCOW_MAX_L1_SIZE`, which is also what
        // keeps the entry count inside the header's u32.
        let l1_per_cluster = cs / 8;
        let l1_clusters = l1_needed.div_ceil(l1_per_cluster);
        let l1_size = l1_clusters
            .checked_mul(l1_per_cluster)
            .filter(|&n| n * 8 <= header::MAX_L1_BYTES)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| {
                crate::Error::InvalidArgument(format!(
                    "qcow2: a {virtual_size}-byte disk at cluster_size {cluster_size} needs \
                     {l1_needed} L1 entries, past the format's {} maximum — use a larger \
                     cluster size",
                    header::MAX_L1_BYTES / 8
                ))
            })?;

        // Layout (in clusters):
        //   0:                header
        //   1:                refcount table (1 cluster)
        //   2:                refcount block 0
        //   3..3+l1_clusters: L1 table
        let refcount_table_cluster = 1u64;
        let refcount_block_cluster = 2u64;
        let l1_first_cluster = 3u64;
        let next_free_cluster = l1_first_cluster + l1_clusters;

        // An encrypted image reserves whole clusters for its embedded
        // LUKS header, right after the L1 table — the same place qemu
        // puts it.
        #[cfg(feature = "qcow2-crypto")]
        let built_crypto = match encrypt {
            Some((password, opts)) => Some(crypto::create_luks_header(password, opts)?),
            None => None,
        };
        #[cfg(not(feature = "qcow2-crypto"))]
        let _built_crypto: Option<()> = encrypt;

        #[cfg(feature = "qcow2-crypto")]
        let crypto_clusters = built_crypto
            .as_ref()
            .map(|c| (c.bytes.len() as u64).div_ceil(cs))
            .unwrap_or(0);
        #[cfg(not(feature = "qcow2-crypto"))]
        let crypto_clusters = 0u64;
        let crypto_first_cluster = next_free_cluster;
        let next_free_cluster = next_free_cluster + crypto_clusters;
        let file_len = next_free_cluster * cs;

        // The clusters we just laid out must all have refcount=1.
        let initial: Vec<u64> = {
            let mut v = Vec::new();
            v.push(0); // header
            v.push(refcount_table_cluster);
            v.push(refcount_block_cluster);
            for i in 0..l1_clusters {
                v.push(l1_first_cluster + i);
            }
            for i in 0..crypto_clusters {
                v.push(crypto_first_cluster + i);
            }
            v
        };

        // Lay out the header cluster: fixed header, then the extension
        // chain, then the backing filename right after it (where every
        // qcow2 writer puts it).
        let mut extensions: Vec<header::Extension> = Vec::new();
        #[cfg(feature = "qcow2-crypto")]
        if let Some(built) = &built_crypto {
            extensions.push(header::Extension {
                kind: header::ext_type::CRYPTO_HEADER,
                data: crypto::crypto_header_ext_data(crypto::CryptoHeaderExtent {
                    offset: crypto_first_cluster * cs,
                    length: built.bytes.len() as u64,
                }),
            });
        }
        if let Some((_, Some(fmt), _)) = &backing_info {
            extensions.push(header::Extension {
                kind: header::ext_type::BACKING_FORMAT,
                data: fmt.as_bytes().to_vec(),
            });
        }
        if let Creation::DigestBackup = creation {
            let (_, _, parent) = backing_info.as_mut().ok_or_else(|| {
                crate::Error::InvalidArgument("qcow2: digest requires a backing file".into())
            })?;
            extensions.push(header::Extension {
                kind: digest::PARENT_SHA256,
                data: digest::compute(parent.as_mut())?.to_vec(),
            });
        }
        let ext_bytes = header::encode_extensions(&extensions);
        let name_offset = header::V3_HEADER_LEN + ext_bytes.len();
        let (backing_file_offset, backing_file_size) = match &backing_info {
            Some((name, _, _)) => {
                if name_offset + name.len() > cs as usize {
                    return Err(crate::Error::InvalidArgument(
                        "qcow2: header, extensions and backing filename do not fit \
                         in one cluster — use a larger cluster size"
                            .into(),
                    ));
                }
                (name_offset as u64, name.len() as u32)
            }
            None => (0, 0),
        };

        // Build the header.
        let header = Header {
            version: header::VERSION_V3,
            backing_file_offset,
            backing_file_size,
            cluster_bits,
            size: virtual_size,
            crypt_method: if crypto_clusters > 0 {
                header::crypt::LUKS
            } else {
                header::crypt::NONE
            },
            l1_size,
            l1_table_offset: l1_first_cluster * cs,
            refcount_table_offset: refcount_table_cluster * cs,
            refcount_table_clusters: 1,
            nb_snapshots: 0,
            snapshots_offset: 0,
            incompatible_features: 0,
            compatible_features: 0,
            autoclear_features: 0,
            refcount_order: 4,
            header_length: header::V3_HEADER_LEN as u32,
            compression_type: 0,
            extensions,
        };

        // Create the image file at exactly `file_len` bytes,
        // zero-filled by `set_len` (sparse).
        let mut pending = snapshot::Pending(None);
        let mut file = match creation {
            Creation::Truncate | Creation::Snapshot(_) | Creation::DigestBackup => {
                LockedFile::create(path)?
            }
            Creation::New => {
                let file = LockedFile::create_new(path)?;
                pending.0 = Some(path);
                file
            }
        };
        file.set_len(file_len)?;

        // Write the header at byte 0, padded to the cluster.
        file.seek(SeekFrom::Start(0))?;
        let mut cluster0 = vec![0u8; cs as usize];
        cluster0[..header::V3_HEADER_LEN].copy_from_slice(&header.encode_v3());
        cluster0[header::V3_HEADER_LEN..name_offset].copy_from_slice(&ext_bytes);
        if let Some((name, _, _)) = &backing_info {
            cluster0[name_offset..name_offset + name.len()].copy_from_slice(name.as_bytes());
        }
        file.write_all(&cluster0)?;

        // L1 table starts all-zero — set_len already zero-filled it.
        let mut l1l2 = L1L2 {
            cluster_size: cs,
            cluster_bits,
            l2_entries: (cs / 8) as usize,
            l1: vec![0u64; l1_size as usize],
            l1_table_offset: l1_first_cluster * cs,
            l1_dirty: true,
            l2_cache: std::collections::HashMap::new(),
            l2_cache_cap: 32,
            zero_flag: true,
        };

        // Refcount table + initial refcount block live in memory; flush
        // them so the on-disk view matches.
        let mut refcount = Refcount::new_fresh(
            cs,
            refcount_table_cluster * cs,
            refcount_block_cluster * cs,
            &initial,
        )?;
        refcount.flush(&mut file)?;
        l1l2.flush(&mut file)?;

        #[cfg(feature = "qcow2-crypto")]
        let crypt = match &built_crypto {
            Some(built) => {
                file.seek(SeekFrom::Start(crypto_first_cluster * cs))?;
                file.write_all(&built.bytes)?;
                Some(crypto::Qcow2Crypt::from_luks_master_key(
                    built.cipher_spec.clone(),
                    &built.master_key,
                )?)
            }
            None => None,
        };
        file.sync_data()?;
        pending.0 = None;

        let (backing_file, backing_format, backing) = match backing_info {
            Some((name, fmt, dev)) => (Some(name), fmt, Some(dev)),
            None => (None, None, None),
        };
        Ok(Self {
            file,
            header,
            cluster_size: cs,
            l1l2,
            refcount,
            file_len,
            cursor: 0,
            decomp_cache: None,
            read_only: false,
            backing,
            backing_file,
            backing_format,
            #[cfg(feature = "qcow2-crypto")]
            crypt,
            #[cfg(test)]
            data_reads: 0,
        })
    }

    /// Read-only convenience: open and confirm this is a qcow2 image.
    pub fn probe<P: AsRef<Path>>(path: P) -> Result<bool> {
        let mut file = File::open(path.as_ref())?;
        let mut magic = [0u8; 4];
        if file.read_exact(&mut magic).is_err() {
            return Ok(false);
        }
        Ok(magic == header::MAGIC)
    }

    /// The decoded header — exposed for diagnostics.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The largest virtual size this image's cluster size allows: what an
    /// L1 table of qemu's maximum (`QCOW_MAX_L1_SIZE`) maps, capped at
    /// qemu's limit for any disk (`BDRV_MAX_LENGTH`, `i64::MAX` rounded
    /// down to a GiB) so qemu still opens the result.
    pub(crate) fn format_limit(&self) -> u64 {
        let cs = self.cluster_size;
        let by_l1 = (header::MAX_L1_BYTES / 8)
            .saturating_mul(cs / 8)
            .saturating_mul(cs);
        let bdrv_max = (i64::MAX as u64) & !((1u64 << 30) - 1);
        by_l1.min(bdrv_max)
    }

    /// Move the L1 table to a new one of `new_l1_size` entries at the end
    /// of the image — what qemu's `qcow2_grow_l1_table` does.
    ///
    /// Crash-safe in the same order: the new table (and any refcount
    /// blocks or table it needed) is written and synced before the header
    /// names it, and the old table is freed only after. A crash in between
    /// leaks the clusters of whichever table the header does not name —
    /// `qemu-img check -r leaks` material, never a dangling mapping.
    fn grow_l1_table(&mut self, new_l1_size: u32) -> Result<()> {
        let cs = self.cluster_size;
        // The new table is a copy of the in-memory one, so every L2 it
        // points at has to be on disk before the header can switch to it.
        self.l1l2.flush(&mut self.file)?;
        self.refcount.flush(&mut self.file)?;

        let table_bytes = u64::from(new_l1_size) * 8;
        let clusters = table_bytes.div_ceil(cs);
        let (first, moved) =
            self.refcount
                .alloc_contiguous(&mut self.file, &mut self.file_len, clusters)?;
        self.file.set_len(self.file_len)?;
        let new_offset = first * cs;
        let mut raw = vec![0u8; (clusters * cs) as usize];
        for (slot, &e) in raw.as_chunks_mut::<8>().0.iter_mut().zip(&self.l1l2.l1) {
            *slot = e.to_be_bytes();
        }
        crate::block::file::pwrite_all(&self.file, &raw, new_offset)?;
        self.refcount.flush(&mut self.file)?;
        self.file.sync_data()?;

        // A refcount table that had to move for the new blocks is switched
        // first, `refcount_table_offset` and `refcount_table_clusters` in
        // one write (header offsets 48 and 56), as qemu does.
        if let Some(old) = moved {
            self.commit_refcount_move(old)?;
        }

        // Then `l1_size` and `l1_table_offset`, adjacent at offsets 36 and
        // 40, in one write.
        let mut fields = [0u8; 12];
        fields[..4].copy_from_slice(&new_l1_size.to_be_bytes());
        fields[4..].copy_from_slice(&new_offset.to_be_bytes());
        crate::block::file::pwrite_all(&self.file, &fields, 36)?;
        self.file.sync_data()?;

        let old_offset = self.l1l2.l1_table_offset;
        let old_size = self.header.l1_size;
        self.header.l1_size = new_l1_size;
        self.header.l1_table_offset = new_offset;
        self.l1l2.l1.resize(new_l1_size as usize, 0);
        self.l1l2.l1_table_offset = new_offset;
        if old_size != 0 && old_offset != 0 {
            self.refcount
                .release_range(&mut self.file, old_offset, u64::from(old_size) * 8)?;
        }
        self.refcount.flush(&mut self.file)?;
        Ok(())
    }

    // Requires the new table and its blocks to have been flushed and synced.
    fn commit_refcount_move(&mut self, old: refcount::TableMove) -> Result<()> {
        let cs = self.cluster_size;
        let mut fields = [0u8; 12];
        fields[..8].copy_from_slice(&self.refcount.table_offset.to_be_bytes());
        fields[8..].copy_from_slice(&self.refcount.table_clusters.to_be_bytes());
        crate::block::file::pwrite_all(&self.file, &fields, 48)?;
        self.file.sync_data()?;
        self.header.refcount_table_offset = self.refcount.table_offset;
        self.header.refcount_table_clusters = self.refcount.table_clusters;
        self.refcount.release_range(
            &mut self.file,
            old.old_offset,
            u64::from(old.old_clusters) * cs,
        )?;
        Ok(())
    }

    /// Check before changing even a cached L2 entry on a read-only image.
    fn check_write_range(&self, offset: u64, len: u64) -> Result<u64> {
        if self.read_only {
            return Err(crate::Error::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Qcow2Backend opened read-only — write refused",
            )));
        }
        let size = self.header.size;
        offset
            .checked_add(len)
            .filter(|&end| end <= size)
            .ok_or(crate::Error::OutOfBounds { offset, len, size })
    }

    /// Write `buf` to virtual offset `offset`, allocating physical
    /// clusters and L2 tables on demand.
    fn write_virtual(&mut self, mut offset: u64, mut buf: &[u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        self.check_write_range(offset, buf.len() as u64)?;
        let cs = self.cluster_size;
        while !buf.is_empty() {
            let in_cluster = offset & (cs - 1);
            let take = ((cs - in_cluster) as usize).min(buf.len());
            let (chunk, rest) = buf.split_at(take);
            let cluster_start = offset - in_cluster;
            let mapping = self.l1l2.map(&mut self.file, cluster_start)?;
            // Sparse fast path: writing zeros to a cluster that has no
            // physical mapping is a no-op — an unallocated qcow2 cluster
            // already reads back as zero, so allocating one just to fill
            // it with zeros bloats the file on disk for no semantic gain.
            // This is what made an 8 GiB ext2 repacked into qcow2 take
            // 8 GiB on disk: `Ext::format_with` calls `dev.zero_range`
            // across the whole image before formatting.
            //
            // Below the backing file's end the shortcut would silently
            // fail to erase what the backing file holds.
            let reads_as_zero = match mapping {
                Mapping::Unallocated => offset >= self.backing_size(),
                Mapping::Zero { .. } => true,
                _ => false,
            };
            if reads_as_zero && chunk.iter().all(|&b| b == 0) {
                offset += take as u64;
                buf = rest;
                continue;
            }
            match mapping {
                Mapping::Normal(phys) => {
                    self.write_cluster_bytes(phys, cluster_start, in_cluster, chunk)?;
                }
                Mapping::Compressed {
                    host_offset,
                    byte_len,
                } => {
                    let phys = self.cow_compressed_cluster(cluster_start, host_offset, byte_len)?;
                    self.write_cluster_bytes(phys, cluster_start, in_cluster, chunk)?;
                }
                Mapping::Unallocated | Mapping::Zero { .. } => {
                    self.write_sparse_cluster(mapping, cluster_start, in_cluster, chunk)?;
                }
            }
            offset += take as u64;
            buf = rest;
        }
        Ok(())
    }

    /// Materialise an unallocated or ZERO-flagged cluster. Preserve every
    /// guest byte outside the write before publishing the new L2 entry.
    fn write_sparse_cluster(
        &mut self,
        mapping: Mapping,
        cluster_start: u64,
        in_cluster: u64,
        data: &[u8],
    ) -> Result<()> {
        let cs = self.cluster_size;
        let partial = data.len() as u64 != cs;
        // Only unallocated clusters inherit backing bytes. A ZERO flag
        // shadows the parent, including when a host cluster is preallocated.
        let mut inherited = None;
        if partial
            && mapping == Mapping::Unallocated
            && let Some(backing) = self.backing.as_mut()
        {
            let avail = backing.total_size().saturating_sub(cluster_start).min(cs);
            if avail != 0 {
                let mut cluster = vec![0; cs as usize];
                backing.read_at(cluster_start, &mut cluster[..avail as usize])?;
                inherited = Some(cluster);
            }
        }

        let l2_off = self.ensure_l2_table(cluster_start)?;
        let (_, l2_idx, _) = self.l1l2.split_addr(cluster_start);
        let old_len = self.file_len;
        let (phys, allocated) = match mapping {
            Mapping::Zero { host_offset } if host_offset != 0 => (host_offset, false),
            _ => {
                let index = self
                    .refcount
                    .alloc_cluster(&mut self.file, &mut self.file_len)?;
                (index * cs, true)
            }
        };
        let result = (|| {
            if phys + cs > old_len {
                self.file_len = self.file_len.max(phys + cs);
                self.file.set_len(self.file_len)?;
            }

            // Newly extended plaintext storage is already zero. Reused
            // clusters can contain old data or a relocated L1 table, and
            // encrypted zeros must be written through the cipher even at EOF.
            if partial && (inherited.is_some() || phys < old_len || self.encrypted()) {
                let mut cluster = inherited.unwrap_or_else(|| vec![0; cs as usize]);
                let start = in_cluster as usize;
                cluster[start..start + data.len()].copy_from_slice(data);
                self.write_cluster_bytes(phys, cluster_start, 0, &cluster)?;
            } else {
                self.write_cluster_bytes(phys, cluster_start, in_cluster, data)?;
            }
            self.l1l2.set_l2_entry(l2_off, l2_idx, phys | COPIED)
        })();
        if result.is_err() && allocated {
            // The failed write never published the mapping. A preallocated
            // ZERO cluster, by contrast, still belongs to its original entry.
            self.refcount.release_range(&mut self.file, phys, cs)?;
        }
        result
    }

    /// Mark the cluster at virtual `cluster_start` as reading all-zero.
    ///
    /// On v3 this sets the ZERO flag on the L2 entry, which needs an L2
    /// table but no data cluster — the cheap way to shadow a backing file
    /// with zeros. On v2, which has no such flag, there is no choice but
    /// to allocate a cluster and write real zeros into it.
    fn mark_zero_cluster(&mut self, cluster_start: u64) -> Result<()> {
        if self.header.version < 3 {
            return self.write_virtual(cluster_start, &vec![0; self.cluster_size as usize]);
        }
        let l2_off = self.ensure_l2_table(cluster_start)?;
        let (_, l2_idx, _) = self.l1l2.split_addr(cluster_start);
        // Keep any cluster already allocated behind the flag — qemu does
        // the same, so a preallocated image stays preallocated.
        let existing = self.l1l2.l2_cache[&l2_off].entries[l2_idx] & l1l2::OFFSET_MASK;
        let value = if existing != 0 {
            existing | COPIED | ZERO
        } else {
            ZERO
        };
        self.l1l2.set_l2_entry(l2_off, l2_idx, value)?;
        Ok(())
    }

    /// Make sure the L2 table covering `vaddr` exists and is in cache,
    /// returning its physical offset. Allocates the L2 cluster if needed
    /// but never a data cluster.
    fn ensure_l2_table(&mut self, vaddr: u64) -> Result<u64> {
        let (l1_idx, _, _) = self.l1l2.split_addr(vaddr);
        if l1_idx >= self.l1l2.l1.len() {
            return Err(crate::Error::OutOfBounds {
                offset: vaddr,
                len: self.cluster_size,
                size: self.header.size,
            });
        }
        let l2_off = self.l1l2.l1[l1_idx] & l1l2::OFFSET_MASK;
        if l2_off != 0 {
            let _ = self.l1l2.lookup(&mut self.file, vaddr)?;
            return Ok(l2_off);
        }
        let cluster_idx = self
            .refcount
            .alloc_cluster(&mut self.file, &mut self.file_len)?;
        let new_end = (cluster_idx + 1) * self.cluster_size;
        if new_end > self.file_len {
            self.file_len = new_end;
        }
        self.file.set_len(self.file_len)?;
        let new_l2_off = cluster_idx * self.cluster_size;
        self.l1l2.insert_empty_l2(new_l2_off);
        self.l1l2.set_l1(l1_idx, new_l2_off | COPIED);
        Ok(new_l2_off)
    }

    /// Copy a compressed cluster out to a freshly allocated *plain* cluster:
    /// decompress it, write the bytes verbatim, repoint the L2 entry, and
    /// release the old compressed cluster's host-range refcounts. Returns the
    /// new plain cluster's physical byte offset, ready for the caller to write
    /// the actual (partial) update into.
    fn cow_compressed_cluster(
        &mut self,
        cluster_start: u64,
        host_offset: u64,
        byte_len: u64,
    ) -> Result<u64> {
        self.fill_decomp_cache(cluster_start, host_offset, byte_len)?;
        let content = self.decomp_cache.as_ref().unwrap().1.clone();

        let data_cluster = self
            .refcount
            .alloc_cluster(&mut self.file, &mut self.file_len)?;
        let new_off = data_cluster * self.cluster_size;
        let new_end = new_off + self.cluster_size;
        if new_end > self.file_len {
            self.file_len = new_end;
        }
        self.file.set_len(self.file_len)?;
        self.write_cluster_bytes(new_off, cluster_start, 0, &content)?;

        // Repoint the L2 entry at the new plain cluster.
        let (l1_idx, l2_idx, _) = self.l1l2.split_addr(cluster_start);
        let l2_off = self.l1l2.l1[l1_idx] & l1l2::OFFSET_MASK;
        self.l1l2.set_l2_entry(l2_off, l2_idx, new_off | COPIED)?;

        // Drop the old compressed cluster's references (it may have shared
        // host clusters with neighbours, which keep a positive refcount).
        self.refcount
            .release_range(&mut self.file, host_offset, byte_len)?;
        // The cluster is now plain; invalidate the decompressed-bytes cache so
        // the subsequent in-place write isn't shadowed by stale data.
        self.decomp_cache = None;
        Ok(new_off)
    }

    /// True when cluster data is encrypted.
    fn encrypted(&self) -> bool {
        #[cfg(feature = "qcow2-crypto")]
        {
            self.crypt.is_some()
        }
        #[cfg(not(feature = "qcow2-crypto"))]
        {
            false
        }
    }

    /// Ensure `decomp_cache` holds the decompressed bytes of the compressed
    /// cluster at virtual `cluster_start`. Reads `byte_len` compressed bytes
    /// from `host_offset`, decodes them with the image's codec, and pads the
    /// result out to a full cluster.
    fn fill_decomp_cache(
        &mut self,
        cluster_start: u64,
        host_offset: u64,
        byte_len: u64,
    ) -> Result<()> {
        if self.decomp_cache.as_ref().map(|(k, _)| *k) == Some(cluster_start) {
            return Ok(());
        }
        // qemu refuses to combine the two, so no real image has both; an
        // image claiming it would need a decrypt-then-inflate order we
        // have no way to confirm, and guessing would hand back garbage.
        #[cfg(feature = "qcow2-crypto")]
        if self.crypt.is_some() {
            return Err(crate::Error::Unsupported(
                "qcow2: this image has a compressed cluster and is encrypted; \
                 the two are not supported together"
                    .into(),
            ));
        }
        let mut comp = vec![0u8; byte_len as usize];
        self.file.seek(SeekFrom::Start(host_offset))?;
        self.file.read_exact(&mut comp)?;
        let cs = self.cluster_size as usize;
        let mut plain = compress::decompress_cluster(self.header.compression_type, &comp, cs)?;
        plain.resize(cs, 0); // qcow2 compresses full clusters; pad short output
        self.decomp_cache = Some((cluster_start, plain));
        Ok(())
    }

    /// Read `out.len()` bytes from `in_cluster` within the plain cluster
    /// at physical `phys`, decrypting if the image is encrypted.
    ///
    /// Encryption works in 512-byte units, so a request that starts or
    /// ends mid-unit is widened to unit bounds and the surplus discarded.
    /// The widening always stays inside the cluster: a cluster is a whole
    /// number of 512-byte units, and `in_cluster + out.len()` never
    /// exceeds it.
    fn read_cluster_bytes(
        &mut self,
        phys: u64,
        cluster_start: u64,
        in_cluster: u64,
        out: &mut [u8],
    ) -> Result<()> {
        // Only the encrypted path needs to know where the cluster sits in
        // the guest — the IV generator does.
        #[cfg(not(feature = "qcow2-crypto"))]
        let _ = cluster_start;
        #[cfg(feature = "qcow2-crypto")]
        if let Some(crypt) = &self.crypt {
            let ss = crypt.sector_size() as u64;
            let lo = in_cluster / ss * ss;
            let hi = (in_cluster + out.len() as u64).div_ceil(ss) * ss;
            let mut scratch = vec![0u8; (hi - lo) as usize];
            self.file.seek(SeekFrom::Start(phys + lo))?;
            self.file.read_exact(&mut scratch)?;
            // LUKS keys the IV off where the cluster physically sits;
            // the legacy AES scheme off where it sits in the guest.
            let iv_base = if crypt.uses_host_offset() {
                phys
            } else {
                cluster_start
            };
            crypt.decrypt(iv_base + lo, &mut scratch)?;
            let from = (in_cluster - lo) as usize;
            out.copy_from_slice(&scratch[from..from + out.len()]);
            return Ok(());
        }
        crate::block::file::pread_exact(&self.file, out, phys + in_cluster)?;
        Ok(())
    }

    /// Write `data` at `in_cluster` within the plain cluster at physical
    /// `phys`, encrypting if the image is encrypted.
    ///
    /// A write that does not fill whole 512-byte units reads the covering
    /// units back and decrypts them first, so the bytes it does not touch
    /// survive re-encryption.
    fn write_cluster_bytes(
        &mut self,
        phys: u64,
        cluster_start: u64,
        in_cluster: u64,
        data: &[u8],
    ) -> Result<()> {
        #[cfg(not(feature = "qcow2-crypto"))]
        let _ = cluster_start;
        #[cfg(feature = "qcow2-crypto")]
        if let Some(crypt) = &self.crypt {
            let ss = crypt.sector_size() as u64;
            let lo = in_cluster / ss * ss;
            let hi = (in_cluster + data.len() as u64).div_ceil(ss) * ss;
            let iv_base = if crypt.uses_host_offset() {
                phys
            } else {
                cluster_start
            };
            let mut scratch = vec![0u8; (hi - lo) as usize];
            if lo != in_cluster || hi != in_cluster + data.len() as u64 {
                self.file.seek(SeekFrom::Start(phys + lo))?;
                self.file.read_exact(&mut scratch)?;
                crypt.decrypt(iv_base + lo, &mut scratch)?;
            }
            let from = (in_cluster - lo) as usize;
            scratch[from..from + data.len()].copy_from_slice(data);
            crypt.encrypt(iv_base + lo, &mut scratch)?;
            self.file.seek(SeekFrom::Start(phys + lo))?;
            self.file.write_all(&scratch)?;
            return Ok(());
        }
        crate::block::file::pwrite_all(&self.file, data, phys + in_cluster)?;
        Ok(())
    }

    /// Read `buf.len()` bytes starting at virtual offset `offset`. Walks
    /// the L1/L2 mapping cluster-by-cluster; unallocated clusters read
    /// through to the backing file, or return zeros when there is none.
    fn read_virtual(&mut self, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(crate::Error::OutOfBounds {
                offset,
                len: buf.len() as u64,
                size: self.header.size,
            })?;
        if end > self.header.size {
            return Err(crate::Error::OutOfBounds {
                offset,
                len: buf.len() as u64,
                size: self.header.size,
            });
        }
        let cs = self.cluster_size;
        while !buf.is_empty() {
            let in_cluster = offset & (cs - 1);
            let take = ((cs - in_cluster) as usize).min(buf.len());
            let cluster_start = offset - in_cluster;
            let mapping = self.l1l2.map(&mut self.file, cluster_start)?;
            if let Mapping::Normal(phys) = mapping
                && !self.encrypted()
            {
                // Plain clusters laid out back to back on the host (the
                // usual result of sequential allocation) are read with one
                // positional read rather than one per cluster.
                let mut run = take;
                let mut next_virt = cluster_start + cs;
                let mut next_phys = phys + cs;
                while run < buf.len() {
                    match self.l1l2.map(&mut self.file, next_virt)? {
                        Mapping::Normal(p) if p == next_phys => {}
                        _ => break,
                    }
                    run += (cs as usize).min(buf.len() - run);
                    next_virt += cs;
                    next_phys += cs;
                }
                let (head, tail) = buf.split_at_mut(run);
                crate::block::file::pread_exact(&self.file, head, phys + in_cluster)?;
                #[cfg(test)]
                {
                    self.data_reads += 1;
                }
                offset += run as u64;
                buf = tail;
                continue;
            }
            let (chunk, rest) = buf.split_at_mut(take);
            match mapping {
                Mapping::Normal(phys) => {
                    self.read_cluster_bytes(phys, cluster_start, in_cluster, chunk)?;
                }
                // The ZERO flag says "genuinely zero here", which is
                // exactly what distinguishes it from Unallocated: it does
                // not fall through to the backing file.
                Mapping::Zero { .. } => {
                    chunk.fill(0);
                }
                Mapping::Unallocated => match self.backing.as_mut() {
                    Some(backing) => {
                        let at = cluster_start + in_cluster;
                        let backing_size = backing.total_size();
                        // The overlay may be larger than its base; past the
                        // base's end there is nothing to read, so zeros.
                        let avail = backing_size.saturating_sub(at).min(take as u64) as usize;
                        if avail != 0 {
                            backing.read_at(at, &mut chunk[..avail])?;
                        }
                        chunk[avail..].fill(0);
                    }
                    None => chunk.fill(0),
                },
                Mapping::Compressed {
                    host_offset,
                    byte_len,
                } => {
                    self.fill_decomp_cache(cluster_start, host_offset, byte_len)?;
                    let cluster = &self.decomp_cache.as_ref().unwrap().1;
                    let from = in_cluster as usize;
                    chunk.copy_from_slice(&cluster[from..from + take]);
                }
            }
            offset += take as u64;
            buf = rest;
        }
        Ok(())
    }
}

impl Read for Qcow2Backend {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.header.size.saturating_sub(self.cursor);
        let n = (buf.len() as u64).min(remaining) as usize;
        if n == 0 {
            return Ok(0);
        }
        self.read_virtual(self.cursor, &mut buf[..n])
            .map_err(io::Error::other)?;
        self.cursor += n as u64;
        Ok(n)
    }
}

impl Write for Qcow2Backend {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let remaining = self.header.size.saturating_sub(self.cursor);
        let n = (buf.len() as u64).min(remaining) as usize;
        if n == 0 {
            return Ok(0);
        }
        self.write_virtual(self.cursor, &buf[..n])
            .map_err(io::Error::other)?;
        self.cursor += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        // The L1/L2 and refcount caches *are* buffered data as far as a
        // `Write` user is concerned: until they land, the clusters just
        // written are unreachable from the on-disk tables.
        self.sync().map_err(io::Error::other)
    }
}

impl Drop for Qcow2Backend {
    /// Best-effort metadata write-back for a backend dropped without
    /// [`sync`](BlockDevice::sync): data clusters are written straight
    /// through, but the L1/L2 and refcount updates that make them
    /// reachable live in caches until flushed. Errors are ignored —
    /// there is nobody to report them to — and a caller that wants to
    /// know should call `sync` and check.
    fn drop(&mut self) {
        if self.read_only {
            return;
        }
        // Both flushes only write what is still dirty, so a backend that
        // was synced is a no-op here. No `sync_data`: the OS will write
        // the pages out, and blocking a drop on fsync is a surprise.
        let _ = self.l1l2.flush(&mut self.file);
        let _ = self.refcount.flush(&mut self.file);
    }
}

impl Seek for Qcow2Backend {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let size = self.header.size;
        let new = match pos {
            SeekFrom::Start(n) => n,
            SeekFrom::End(n) => size
                .checked_add_signed(n)
                .ok_or_else(|| io::Error::other("qcow2: seek past i64 bounds"))?,
            SeekFrom::Current(n) => self
                .cursor
                .checked_add_signed(n)
                .ok_or_else(|| io::Error::other("qcow2: seek past i64 bounds"))?,
        };
        self.cursor = new;
        Ok(self.cursor)
    }
}

impl BlockDevice for Qcow2Backend {
    fn block_size(&self) -> u32 {
        512
    }

    fn next_data_range(&mut self, mut offset: u64) -> Result<Option<std::ops::Range<u64>>> {
        let size = self.header.size;
        // An absent overlay mapping can still read data from an ancestor.
        // Walk standalone disks only. Overlays retain normal read-through.
        if self.backing.is_some() {
            return Ok((offset < size).then_some(offset..size));
        }
        let cs = self.cluster_size;
        let table_span = cs * self.l1l2.l2_entries as u64;
        while offset < size {
            let (index, _, _) = self.l1l2.split_addr(offset);
            if self
                .l1l2
                .l1
                .get(index)
                .is_none_or(|v| v & l1l2::OFFSET_MASK == 0)
            {
                // Jump over an entire absent L2 table without probing clusters.
                offset = (offset | (table_span - 1)).saturating_add(1);
                continue;
            }
            let mut start = None;
            let table_end = (offset | (table_span - 1)).saturating_add(1).min(size);
            while offset < table_end {
                match self.l1l2.map(&mut self.file, offset)? {
                    Mapping::Zero { .. } | Mapping::Unallocated => {
                        if let Some(begin) = start {
                            return Ok(Some(begin..offset));
                        }
                    }
                    Mapping::Normal(_) | Mapping::Compressed { .. } => {
                        start.get_or_insert(offset);
                    }
                }
                offset = (offset | (cs - 1)).saturating_add(1).min(table_end);
            }
            if let Some(begin) = start {
                return Ok(Some(begin..table_end));
            }
        }
        Ok(None)
    }

    fn total_size(&self) -> u64 {
        self.header.size
    }

    fn sync(&mut self) -> Result<()> {
        if self.read_only {
            // No writes happened; nothing to flush. Calling
            // l1l2.flush / refcount.flush on a RO-opened file would
            // try to write back potentially clean caches and fail at
            // the syscall — skip them entirely.
            return Ok(());
        }
        self.l1l2.flush(&mut self.file)?;
        self.refcount.flush(&mut self.file)?;
        self.file.sync_data()?;
        Ok(())
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.read_virtual(offset, buf)
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        self.write_virtual(offset, buf)
    }

    /// Only grow an overlay that already covers its entire backing image.
    /// A shorter overlay could expose hidden backing bytes in the new
    /// range, violating the zero-fill guarantee of `grow_to`.
    fn can_grow(&self) -> bool {
        !self.read_only && self.header.size >= self.backing_size()
    }

    /// The format's limit, for a growable image: the most a maximal L1
    /// table maps at this cluster size, or qemu's own cap on any disk,
    /// whichever is smaller.
    fn max_size(&self) -> Option<u64> {
        self.can_grow().then(|| self.format_limit())
    }

    /// Grow the virtual size. When the L1 table cannot map the new size it
    /// is moved to a larger one first, as `qemu-img resize` does.
    fn grow_to(&mut self, new_size: u64) -> Result<()> {
        let old = self.header.size;
        if new_size <= old {
            return Ok(());
        }
        if !self.can_grow() {
            return Err(crate::Error::Unsupported(
                "qcow2: growth requires a writable image at least as large as its backing file"
                    .into(),
            ));
        }
        let cs = self.cluster_size;
        let limit = self.format_limit();
        if new_size > limit {
            return Err(crate::Error::Unsupported(format!(
                "qcow2: {new_size} bytes is past the {limit} bytes a qcow2 image can \
                 reach at cluster size {cs}"
            )));
        }
        self.check_growth_tail(new_size)?;
        let needed = new_size.div_ceil((cs / 8) * cs);
        if needed > self.l1l2.l1.len() as u64 {
            // Whole clusters, as `create` sizes it: the rounding is free
            // headroom for the next growth. The limit check above keeps it
            // within the format's maximum, a whole number of clusters.
            let per_cluster = cs / 8;
            let entries = needed.div_ceil(per_cluster) * per_cluster;
            let entries = u32::try_from(entries.min(header::MAX_L1_BYTES / 8))
                .expect("the L1 maximum fits the header's u32");
            self.grow_l1_table(entries)?;
        }
        // A cluster straddling the old end may hold bytes past it (another
        // tool's shrink, or a stale cluster); the contract is that the
        // added range reads as zeros, so clear that tail first.
        self.header.size = new_size;
        let tail = old & (cs - 1);
        if tail != 0 {
            let len = (cs - tail).min(new_size - old);
            if let Err(e) = self.zero_range(old, len) {
                self.header.size = old;
                return Err(e);
            }
        }
        // Only the size field changes; offset 24 per the header layout.
        let write = self
            .file
            .seek(SeekFrom::Start(24))
            .and_then(|_| self.file.write_all(&new_size.to_be_bytes()));
        if let Err(e) = write {
            self.header.size = old;
            return Err(e.into());
        }
        Ok(())
    }

    fn discard(&mut self, offset: u64, len: u64) -> Result<()> {
        self.discard_clusters(offset, len)
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        let end = self.check_write_range(offset, len)?;
        // Sparse-aware: an unallocated qcow2 cluster already reads as
        // zero, so a zero_range over unallocated clusters is a no-op.
        // Only clusters that already carry a physical mapping need to
        // be overwritten with zeros (discard is a separate hint). This
        // keeps an 8 GiB virtual image at a few megabytes on disk when
        // the FS formatter prefaces format with a full-device zero.
        //
        // Over a backing file that shortcut is wrong: an unallocated
        // cluster reads *through*, so it has to be shadowed. A whole
        // cluster takes the v3 ZERO flag, which costs an L2 entry and no
        // data cluster; a partial one has to be copied up from the base
        // and zeroed in place, because the flag covers a whole cluster or
        // nothing.
        let cs = self.cluster_size;
        let zero = [0u8; 4096];
        let mut cur = offset;
        while cur < end {
            let in_cluster = cur & (cs - 1);
            let take = (cs - in_cluster).min(end - cur);
            let cluster_start = cur - in_cluster;
            let mapping = self.l1l2.map(&mut self.file, cluster_start)?;
            let phys = match mapping {
                // Already reads as zeros — the flag says so.
                Mapping::Zero { .. } => None,
                // Includes the partial cluster at the old end on growth.
                Mapping::Unallocated if cur >= self.backing_size() => None,
                // Over a backing file it has to be shadowed.
                Mapping::Unallocated if in_cluster == 0 && take == cs => {
                    self.mark_zero_cluster(cluster_start)?;
                    None
                }
                Mapping::Unallocated => {
                    self.write_sparse_cluster(
                        mapping,
                        cluster_start,
                        in_cluster,
                        &vec![0; take as usize],
                    )?;
                    None
                }
                Mapping::Normal(phys) => Some(phys),
                // A compressed cluster carries real data; copy it out to a
                // plain cluster so we can zero the requested sub-range in place.
                Mapping::Compressed {
                    host_offset,
                    byte_len,
                } => Some(self.cow_compressed_cluster(cluster_start, host_offset, byte_len)?),
            };
            if let Some(phys) = phys {
                let mut written = 0u64;
                while written < take {
                    let n = (take - written).min(zero.len() as u64) as usize;
                    self.write_cluster_bytes(
                        phys,
                        cluster_start,
                        in_cluster + written,
                        &zero[..n],
                    )?;
                    written += n as u64;
                }
            }
            cur += take;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Write a hand-rolled minimal qcow2 v3 image with 64 KiB clusters:
    /// header, an all-zero refcount table and block, and an all-zero L1
    /// table of `l1_size` entries (everything unallocated). The header
    /// carries `nb_snapshots` verbatim so tests can poke the snapshot
    /// guard.
    fn write_minimal_image(path: &Path, virtual_size: u64, l1_size: u32, nb_snapshots: u32) {
        use std::io::Write;

        let cluster_size = 65536u64;
        let h = Header {
            version: header::VERSION_V3,
            backing_file_offset: 0,
            backing_file_size: 0,
            cluster_bits: 16,
            size: virtual_size,
            crypt_method: 0,
            l1_size,
            l1_table_offset: 3 * cluster_size,
            refcount_table_offset: cluster_size,
            refcount_table_clusters: 1,
            nb_snapshots,
            snapshots_offset: 0,
            incompatible_features: 0,
            compatible_features: 0,
            autoclear_features: 0,
            refcount_order: 4,
            header_length: header::V3_HEADER_LEN as u32,
            compression_type: 0,
            extensions: Vec::new(),
        };
        let mut f = std::fs::File::create(path).unwrap();
        // Cluster 0: header padded to a cluster.
        let mut c0 = vec![0u8; cluster_size as usize];
        c0[..header::V3_HEADER_LEN].copy_from_slice(&h.encode_v3());
        f.write_all(&c0).unwrap();
        // Cluster 1: refcount table, all-zero (we don't read it on the
        // pure read path).
        f.write_all(&vec![0u8; cluster_size as usize]).unwrap();
        // Cluster 2: refcount block, all-zero.
        f.write_all(&vec![0u8; cluster_size as usize]).unwrap();
        // Cluster 3: L1 table, every entry == 0 (unallocated).
        f.write_all(&vec![0u8; cluster_size as usize]).unwrap();
        f.sync_all().unwrap();
    }

    /// Smoke test using a hand-rolled minimal qcow2 image: header, an
    /// empty L1 entry, and a small refcount table. The reader should
    /// return zeros for every offset (everything unallocated).
    #[test]
    fn read_returns_zeros_on_fresh_image() {
        use tempfile::NamedTempFile;

        let tmp = NamedTempFile::new().unwrap();
        let cluster_size = 65536u64;
        let virtual_size = 64u64 * 1024 * 1024;
        // virtual_size / cluster_size = 1024 clusters; one L2 cluster
        // (8192 entries) covers 8192 clusters, so l1_size = 1.
        write_minimal_image(tmp.path(), virtual_size, 1, 0);

        let mut back = Qcow2Backend::open(tmp.path()).unwrap();
        assert_eq!(back.total_size(), virtual_size);
        assert_eq!(back.header.cluster_size(), cluster_size);

        // Reading from anywhere returns zeros.
        let mut buf = [0xffu8; 4096];
        back.read_at(0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));

        let mut buf2 = [0xffu8; 8192];
        back.read_at(virtual_size - 8192, &mut buf2).unwrap();
        assert!(buf2.iter().all(|&b| b == 0));

        // OOB rejection.
        let mut tail = [0u8; 16];
        let err = back.read_at(virtual_size, &mut tail).unwrap_err();
        assert!(matches!(err, crate::Error::OutOfBounds { .. }));

        // Read trait works via cursor.
        back.seek(SeekFrom::Start(0)).unwrap();
        let mut chunk = [0u8; 1024];
        let n = back.read(&mut chunk).unwrap();
        assert_eq!(n, 1024);
        assert!(chunk.iter().all(|&b| b == 0));
    }

    /// An L1 table that stops short of the virtual size used to be
    /// accepted, and the first non-zero write past its coverage indexed
    /// `l1[l1_idx]` out of bounds. qemu refuses the image; so do we.
    #[test]
    fn refuses_an_l1_table_that_does_not_cover_the_disk() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        // 1 GiB needs two L2 tables at 64 KiB clusters; give it one.
        write_minimal_image(tmp.path(), 1024 * 1024 * 1024, 1, 0);
        let err = Qcow2Backend::open(tmp.path()).unwrap_err();
        assert!(matches!(err, crate::Error::InvalidImage(_)), "{err}");
        let err = Qcow2Backend::open_read_only(tmp.path()).unwrap_err();
        assert!(matches!(err, crate::Error::InvalidImage(_)), "{err}");

        // Two entries is exactly enough, and a write into the second
        // half lands.
        write_minimal_image(tmp.path(), 1024 * 1024 * 1024, 2, 0);
        let mut back = Qcow2Backend::open(tmp.path()).unwrap();
        back.write_at(600 * 1024 * 1024, b"hello").unwrap();
        let mut got = [0u8; 5];
        back.read_at(600 * 1024 * 1024, &mut got).unwrap();
        assert_eq!(&got, b"hello");
    }

    #[test]
    fn create_rejects_unsupported_cluster_sizes_before_truncating() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), b"original").unwrap();
        let mut source = crate::block::MemoryBackend::new(4096);
        for size in [0, 256, 513, 4 << 20] {
            assert!(matches!(
                Qcow2Backend::create(tmp.path(), 1 << 20, size),
                Err(crate::Error::InvalidArgument(_))
            ));
            assert!(matches!(
                compress::write_compressed_image(
                    &mut source,
                    tmp.path(),
                    size,
                    compress::CTYPE_ZLIB,
                    6
                ),
                Err(crate::Error::InvalidArgument(_))
            ));
            assert_eq!(std::fs::read(tmp.path()).unwrap(), b"original");
        }
        for size in [512, 2 << 20] {
            Qcow2Backend::create(tmp.path(), 1 << 20, size).unwrap();
            let q = Qcow2Backend::open_read_only(tmp.path()).unwrap();
            assert_eq!(q.cluster_size, u64::from(size));
        }
    }

    #[test]
    fn zero_range_refuses_to_shadow_backing_data_in_a_read_only_overlay() {
        let dir = tempfile::tempdir().unwrap();
        let overlay = dir.path().join("child.qcow2");
        std::fs::write(dir.path().join("base.raw"), [0x5a; 8192]).unwrap();
        let mut q = Qcow2Backend::create_with_backing(
            &overlay,
            0,
            4096,
            Some((Path::new("base.raw"), Some("raw"))),
        )
        .unwrap();
        // Ensure the L2 table exists, so setting ZERO can happen in cache.
        q.write_at(0, b"child").unwrap();
        q.sync().unwrap();
        drop(q);
        let mut q = Qcow2Backend::open_read_only(&overlay).unwrap();
        assert!(matches!(q.zero_range(4096, 4096), Err(crate::Error::Io(e))
            if e.kind() == io::ErrorKind::PermissionDenied));
        let mut buf = [0; 4096];
        q.read_at(4096, &mut buf).unwrap();
        assert_eq!(buf, [0x5a; 4096]);
    }

    #[test]
    fn create_with_backing_preserves_the_entire_chain() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("root.raw");
        let child = dir.path().join("sub/child.qcow2");
        std::fs::create_dir(child.parent().unwrap()).unwrap();
        let mut raw = [0x5a; 4096];
        // An explicit raw format takes precedence over the magic bytes.
        raw[..4].copy_from_slice(&header::MAGIC);
        std::fs::write(&base, raw).unwrap();
        let overlay = |output: &Path, name: &str, format| {
            Qcow2Backend::create_with_backing(output, 0, 4096, Some((Path::new(name), format)))
        };
        std::fs::write(&child, b"replace this").unwrap();
        overlay(&child, "../root.raw", Some("raw")).unwrap();
        let child_bytes = std::fs::read(&child).unwrap();

        let rejected = |output: &Path, name: &str, format| {
            assert!(matches!(
                overlay(output, name, format),
                Err(crate::Error::InvalidArgument(_))
            ));
            assert_eq!(std::fs::read(&base).unwrap(), raw);
            assert_eq!(std::fs::read(&child).unwrap(), child_bytes);
        };
        rejected(&base, "root.raw", Some("raw"));
        rejected(&child, "./child.qcow2", Some("qcow2"));
        rejected(&base, "sub/child.qcow2", None);
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::fs::hard_link(&base, &link).unwrap();
            rejected(&link, "sub/child.qcow2", Some("qcow2"));
            let symlink = dir.path().join("symlink");
            std::os::unix::fs::symlink(&child, &symlink).unwrap();
            rejected(&symlink, "sub/child.qcow2", None);
        }
    }

    /// `create` sizes the L1 table with checked arithmetic: a disk too
    /// large for the format's L1 maximum at the chosen cluster size is
    /// an error, not a truncated `as u32`.
    #[test]
    fn create_refuses_a_disk_past_the_l1_maximum() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        // 512-byte clusters: one L2 table covers 64 × 512 B = 32 KiB, so a
        // 1 TiB disk needs 2^25 entries — past the 2^22 maximum.
        let err = Qcow2Backend::create(tmp.path(), 1 << 40, 512).unwrap_err();
        assert!(matches!(err, crate::Error::InvalidArgument(_)), "{err}");
        // 256 MiB at 512-byte clusters is 8192 entries: fine.
        Qcow2Backend::create(tmp.path(), 1 << 28, 512).unwrap();
    }

    /// An image with internal snapshots opens read-only but not for
    /// writing: the write path rewrites clusters in place, and a cluster
    /// a snapshot shares would be changed under it.
    #[test]
    fn refuses_to_write_an_image_with_internal_snapshots() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        write_minimal_image(tmp.path(), 64 * 1024 * 1024, 1, 1);
        let err = Qcow2Backend::open(tmp.path()).unwrap_err();
        assert!(matches!(err, crate::Error::Unsupported(_)), "{err}");

        let mut back = Qcow2Backend::open_read_only(tmp.path()).unwrap();
        let mut buf = [0xffu8; 512];
        back.read_at(0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));
        assert!(back.write_at(0, b"x").is_err());
    }

    /// Dropping a backend without `sync` must not lose the L1/L2 and
    /// refcount updates that make freshly written clusters reachable;
    /// `Write::flush` must persist them too.
    #[test]
    fn metadata_survives_drop_and_flush_without_sync() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        {
            let mut back = Qcow2Backend::create(tmp.path(), 64 * 1024 * 1024, 65536).unwrap();
            back.write_at(1024 * 1024, b"dropped without sync").unwrap();
            // No sync(): Drop has to write the tables back.
        }
        {
            let mut back = Qcow2Backend::open(tmp.path()).unwrap();
            let mut got = [0u8; 20];
            back.read_at(1024 * 1024, &mut got).unwrap();
            assert_eq!(&got, b"dropped without sync");

            back.write_at(8 * 1024 * 1024, b"flushed").unwrap();
            std::io::Write::flush(&mut back).unwrap();
            // Inspect the bytes persisted before Drop, while the writer
            // still holds the original file's exclusive lock.
            let copy = tempfile::NamedTempFile::new().unwrap();
            std::fs::copy(tmp.path(), copy.path()).unwrap();
            let mut peek = Qcow2Backend::open_read_only(copy.path()).unwrap();
            let mut got = [0u8; 7];
            peek.read_at(8 * 1024 * 1024, &mut got).unwrap();
            assert_eq!(&got, b"flushed");
        }
    }

    /// Host-contiguous plain clusters are read in one go; a gap in the
    /// physical layout splits the read, and the bytes stay right.
    #[test]
    fn contiguous_clusters_are_read_with_one_host_read() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let cs = 4096u64;
        let mut back = Qcow2Backend::create(tmp.path(), 4 * 1024 * 1024, cs as u32).unwrap();
        let data: Vec<u8> = (0..256 * 1024u32).map(|i| (i % 241) as u8 | 1).collect();
        back.write_at(0, &data).unwrap();
        // Allocated in order, so the 64 data clusters sit back to back.
        back.data_reads = 0;
        let mut got = vec![0u8; data.len()];
        back.read_at(0, &mut got).unwrap();
        assert_eq!(got, data);
        assert_eq!(back.data_reads, 1);

        // Unaligned, starting and ending mid-cluster: still one read.
        back.data_reads = 0;
        let mut mid = vec![0u8; 100_000];
        back.read_at(1000, &mut mid).unwrap();
        assert_eq!(mid, data[1000..101_000]);
        assert_eq!(back.data_reads, 1);

        // Cluster 100 is allocated next on the host, right after cluster
        // 63, but it is not virtually adjacent: two reads, with the
        // unallocated clusters between them reading as zeros.
        back.write_at(100 * cs, &[0xee; 10]).unwrap();
        back.data_reads = 0;
        let mut span = vec![0xffu8; 101 * cs as usize];
        back.read_at(0, &mut span).unwrap();
        assert_eq!(&span[..data.len()], &data[..]);
        let at = 100 * cs as usize;
        assert!(span[data.len()..at].iter().all(|&b| b == 0));
        assert_eq!(&span[at..at + 10], &[0xee; 10]);
        assert!(span[at + 10..].iter().all(|&b| b == 0));
        assert_eq!(back.data_reads, 2);
    }

    #[test]
    fn grow_to_within_the_l1_table() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let old = 3 * 65536 + 4096;
        let mut q = Qcow2Backend::create(tmp.path(), old, 65536).unwrap();
        assert!(q.can_grow());
        q.write_at(old - 4, b"tail").unwrap();
        q.grow_to(64 << 20).unwrap();
        assert_eq!(q.total_size(), 64 << 20);
        let mut buf = vec![0xffu8; 65536];
        q.read_at(old - 4, &mut buf).unwrap();
        assert_eq!(&buf[..4], b"tail");
        assert!(buf[4..].iter().all(|&b| b == 0));
        q.write_at((64 << 20) - 3, b"end").unwrap();
        q.sync().unwrap();
        drop(q);
        let mut q = Qcow2Backend::open(tmp.path()).unwrap();
        assert_eq!(q.total_size(), 64 << 20);
        let mut end = [0u8; 3];
        q.read_at((64 << 20) - 3, &mut end).unwrap();
        assert_eq!(&end, b"end");
        drop(q);
        let ro = Qcow2Backend::open_read_only(tmp.path()).unwrap();
        assert!(!ro.can_grow());
    }

    #[test]
    fn grow_overlay_past_raw_eof() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base.raw");
        let path = dir.path().join("child.qcow2");
        // EOF inside a cluster. Growing across it should need no copy,
        // but a later partial write must preserve the inherited prefix.
        let old = 4608;
        let data = vec![0x44; old];
        std::fs::write(&base, &data).unwrap();
        let mut q = Qcow2Backend::create_with_backing(
            &path,
            0,
            4096,
            Some((Path::new("base.raw"), Some("raw"))),
        )
        .unwrap();
        assert!(q.can_grow());
        assert!(q.max_size().is_some());
        let initial = q.file_len;
        q.grow_to(16384).unwrap();
        q.zero_range(old as u64, 8192).unwrap();
        q.write_at(8192, &[0; 4096]).unwrap();
        assert_eq!(q.file_len, initial);
        let mut buf = vec![0xff; 16384];
        q.read_at(0, &mut buf).unwrap();
        assert_eq!(&buf[..old], &data);
        assert!(buf[old..].iter().all(|&b| b == 0));
        q.write_at(5000, b"after").unwrap();
        q.sync().unwrap();
        drop(q);
        let mut q = Qcow2Backend::open(&path).unwrap();
        q.grow_to(32768).unwrap();
        let mut expected = data.clone();
        expected.resize(32768, 0);
        expected[5000..5005].copy_from_slice(b"after");
        buf.resize(32768, 0xff);
        q.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, expected);
        assert_eq!(std::fs::read(base).unwrap(), data);
    }

    #[test]
    fn short_overlay_cannot_grow_into_hidden_backing_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("child.qcow2");
        std::fs::write(dir.path().join("base"), [0x55; 16384]).unwrap();
        let mut q = Qcow2Backend::create_with_backing(
            &path,
            4096,
            4096,
            Some((Path::new("base"), Some("raw"))),
        )
        .unwrap();
        assert!(!q.can_grow());
        assert_eq!(q.max_size(), None);
        assert!(matches!(
            q.grow_to(32768),
            Err(crate::Error::Unsupported(_))
        ));
        assert_eq!(q.total_size(), 4096);
    }

    /// A small `qemu-img check` over the raw file: every cluster the
    /// header, refcount structures, L1 and L2 tables reference has
    /// refcount exactly 1, and every other cluster of the file 0. Plain
    /// (uncompressed) images only, which is what these tests make.
    fn assert_refcounts_consistent(path: &Path) {
        let raw = std::fs::read(path).unwrap();
        let cluster_bits = u32::from_be_bytes(raw[20..24].try_into().unwrap());
        let cs = 1u64 << cluster_bits;
        let h = Header::decode(&raw[..cs as usize]).unwrap();
        let be64 = |o: u64| u64::from_be_bytes(raw[o as usize..o as usize + 8].try_into().unwrap());
        let clusters = (raw.len() as u64).div_ceil(cs);
        let mut want = vec![0u16; clusters as usize];
        let mut mark = |off: u64, bytes: u64| {
            for c in off / cs..(off + bytes).div_ceil(cs) {
                *want
                    .get_mut(c as usize)
                    .unwrap_or_else(|| panic!("cluster {c} is referenced but past EOF")) += 1;
            }
        };
        mark(0, cs);
        let rt = h.refcount_table_offset;
        let rt_bytes = u64::from(h.refcount_table_clusters) * cs;
        mark(rt, rt_bytes);
        for i in 0..rt_bytes / 8 {
            let block = be64(rt + 8 * i);
            if block != 0 {
                mark(block, cs);
            }
        }
        mark(h.l1_table_offset, u64::from(h.l1_size) * 8);
        for i in 0..u64::from(h.l1_size) {
            let l2 = be64(h.l1_table_offset + 8 * i) & l1l2::OFFSET_MASK;
            if l2 == 0 {
                continue;
            }
            mark(l2, cs);
            for j in 0..cs / 8 {
                let e = be64(l2 + 8 * j);
                assert_eq!(
                    e & l1l2::COMPRESSED,
                    0,
                    "compressed cluster in a test image"
                );
                let data = e & l1l2::OFFSET_MASK;
                if data != 0 {
                    mark(data, cs);
                }
            }
        }
        let per_block = cs / 2;
        for (c, &w) in want.iter().enumerate() {
            let c = c as u64;
            let block = be64(rt + 8 * (c / per_block));
            let got = if block == 0 {
                0
            } else {
                let at = (block + 2 * (c % per_block)) as usize;
                u16::from_be_bytes([raw[at], raw[at + 1]])
            };
            assert_eq!(got, w, "refcount of cluster {c}");
        }
    }

    /// Past what its L1 table maps, the image moves the table to a larger
    /// one; data written before and after survives a reopen, and the
    /// refcounts stay exact (the old table's clusters are freed).
    #[test]
    fn grow_to_moves_the_l1_table() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        // 512-byte clusters: an L1 entry maps 32 KiB, a one-cluster L1
        // table (64 entries) 2 MiB.
        let mut q = Qcow2Backend::create(tmp.path(), 1 << 20, 512).unwrap();
        assert_eq!(q.header.l1_size, 64);
        let old_l1 = q.header.l1_table_offset;
        let pattern: Vec<u8> = (0..100 * 1024).map(|i| (i % 251) as u8).collect();
        q.write_at(64 * 1024, &pattern).unwrap();
        q.write_at((1 << 20) - 3, b"end").unwrap();
        // 63 MiB needs 2016 entries; whole clusters make that 2048.
        q.grow_to(63 << 20).unwrap();
        assert_eq!(q.total_size(), 63 << 20);
        assert_eq!(q.header.l1_size, 2048);
        assert_ne!(q.header.l1_table_offset, old_l1);
        q.write_at((63 << 20) - 5, b"after").unwrap();
        q.sync().unwrap();
        drop(q);
        assert_refcounts_consistent(tmp.path());

        let mut q = Qcow2Backend::open(tmp.path()).unwrap();
        assert_eq!(q.total_size(), 63 << 20);
        assert_eq!(q.header.l1_size, 2048);
        let mut back = vec![0u8; pattern.len()];
        q.read_at(64 * 1024, &mut back).unwrap();
        assert_eq!(back, pattern);
        let mut buf = vec![0xffu8; 8192];
        q.read_at((1 << 20) - 3, &mut buf).unwrap();
        assert_eq!(&buf[..3], b"end");
        assert!(buf[3..].iter().all(|&b| b == 0));
        let mut last = [0u8; 5];
        q.read_at((63 << 20) - 5, &mut last).unwrap();
        assert_eq!(&last, b"after");
        // Growing again within the rounded-up table needs no move.
        let l1 = q.header.l1_table_offset;
        q.grow_to(64 << 20).unwrap();
        assert_eq!(q.header.l1_table_offset, l1);
        q.sync().unwrap();
        drop(q);
        assert_refcounts_consistent(tmp.path());
    }

    #[test]
    fn partial_write_reusing_a_relocated_l1_cluster_keeps_unwritten_bytes_zero() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let mut q = Qcow2Backend::create(tmp.path(), 1 << 20, 512).unwrap();
        q.write_at(0, b"start").unwrap();
        q.sync().unwrap();
        let old_l1 = q.header.l1_table_offset;
        q.grow_to(3 << 20).unwrap();
        assert_ne!(q.header.l1_table_offset, old_l1);
        // Fail the data write at the host file. The old L1 bytes must
        // stay invisible, and a retry must be able to reuse the cluster.
        let read_only =
            LockedFile::open(tempfile::NamedTempFile::new().unwrap().path(), true).unwrap();
        let writable = std::mem::replace(&mut q.file, read_only);
        assert!(q.write_at(512 + 128, b"payload").is_err());
        q.file = writable;
        assert_eq!(q.l1l2.map(&mut q.file, 512).unwrap(), Mapping::Unallocated);
        q.sync().unwrap();
        assert_refcounts_consistent(tmp.path());
        q.write_at(512 + 128, b"payload").unwrap();
        assert_eq!(
            q.l1l2.map(&mut q.file, 512).unwrap(),
            Mapping::Normal(old_l1)
        );
        q.sync().unwrap();
        drop(q);
        assert_refcounts_consistent(tmp.path());

        let mut q = Qcow2Backend::open_read_only(tmp.path()).unwrap();
        let mut data = [0xff; 512];
        q.read_at(512, &mut data).unwrap();
        let mut expected = [0; 512];
        expected[128..135].copy_from_slice(b"payload");
        assert_eq!(data, expected);
    }

    #[cfg(feature = "qcow2-crypto")]
    #[test]
    fn encrypted_partial_writes_preserve_zero_bytes_in_fresh_and_zero_clusters() {
        use crate::block::luks::{FormatOpts, Version};

        let tmp = tempfile::NamedTempFile::new().unwrap();
        let mut opts = FormatOpts::fast_for_tests();
        opts.version = Version::V1;
        let cs = 65536;
        let mut q = Qcow2Backend::create_encrypted(tmp.path(), 1 << 20, cs, "pw", &opts).unwrap();
        let cs = u64::from(cs);
        q.write_at(123, b"payload").unwrap();
        q.write_at(cs, &[0xaa; 1024]).unwrap();
        q.mark_zero_cluster(cs).unwrap();
        q.write_at(cs + 123, b"payload").unwrap();
        q.sync().unwrap();
        drop(q);

        let mut q = Qcow2Backend::open_encrypted_read_only(tmp.path(), "pw").unwrap();
        let mut buf = vec![0xff; cs as usize];
        let mut expected = vec![0; cs as usize];
        expected[123..130].copy_from_slice(b"payload");
        for offset in [0, cs] {
            q.read_at(offset, &mut buf).unwrap();
            assert!(buf == expected, "unexpected bytes in cluster at {offset}");
        }
    }

    /// A new L1 table needing more refcount blocks than a one-cluster
    /// refcount table can point at moves the refcount table too.
    #[test]
    fn grow_to_moves_the_refcount_table() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        // 512-byte clusters: the one-cluster refcount table points at 64
        // blocks of 256 clusters, 8 MiB of file. A 32 GiB disk needs an
        // 8 MiB L1 table, so its blocks cannot all fit.
        let mut q = Qcow2Backend::create(tmp.path(), 1 << 20, 512).unwrap();
        let old_rt = q.header.refcount_table_offset;
        q.write_at(0, b"start").unwrap();
        q.grow_to(32 << 30).unwrap();
        assert_eq!(q.total_size(), 32 << 30);
        assert_eq!(q.header.l1_size, 1 << 20);
        assert_ne!(q.header.refcount_table_offset, old_rt);
        assert!(q.header.refcount_table_clusters > 1);
        q.write_at((32 << 30) - 4, b"last").unwrap();
        q.sync().unwrap();
        drop(q);
        assert_refcounts_consistent(tmp.path());

        let mut q = Qcow2Backend::open(tmp.path()).unwrap();
        assert_eq!(q.total_size(), 32 << 30);
        let mut b = [0u8; 5];
        q.read_at(0, &mut b).unwrap();
        assert_eq!(&b, b"start");
        let mut b = [0u8; 4];
        q.read_at((32 << 30) - 4, &mut b).unwrap();
        assert_eq!(&b, b"last");
        // Later allocations go through the moved table.
        q.write_at(16 << 30, b"middle").unwrap();
        q.sync().unwrap();
        drop(q);
        assert_refcounts_consistent(tmp.path());
    }

    #[test]
    fn grow_to_refuses_past_the_format_limit() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let mut q = Qcow2Backend::create(tmp.path(), 1 << 20, 512).unwrap();
        // 4 Mi L1 entries (qemu's 32 MiB maximum) of 32 KiB each.
        let limit = 128u64 << 30;
        assert_eq!(q.max_size(), Some(limit));
        assert!(matches!(
            q.grow_to(limit + 1),
            Err(crate::Error::Unsupported(_))
        ));
        assert_eq!(q.total_size(), 1 << 20);
        drop(q);
        let ro = Qcow2Backend::open_read_only(tmp.path()).unwrap();
        assert_eq!(ro.max_size(), None);

        // At the default 64 KiB clusters the L1 maximum maps 2 PiB.
        let big = tempfile::NamedTempFile::new().unwrap();
        let q = Qcow2Backend::create(big.path(), 1 << 20, 65536).unwrap();
        assert_eq!(q.max_size(), Some(1 << 51));
    }
}
