//! TOML image-specification schema and the `build` driver.
//!
//! A spec describes *what to put in an image* declaratively. Two shapes:
//!
//! 1. **Bare filesystem** — a top-level `[filesystem]` table. The whole
//!    image contains one filesystem or archive with no partition table.
//!
//!    ```toml
//!    [filesystem]
//!    type = "ext4"
//!    source = "./rootfs"
//!    block_size = 1024
//!    rootdevs = "minimal"
//!    ```
//!
//! 2. **Partitioned disk image** — an `[image]` table plus `[[partitions]]`
//!    entries. Partitions are laid out 1 MiB-aligned in declaration order;
//!    exactly one may use `size = "remaining"` (and it must be last). Each
//!    partition optionally carries a nested `[partitions.filesystem]` table
//!    which formats a filesystem within that partition.
//!
//! Sizes accept a human suffix: `512`, `4KiB`, `256MiB`, `1GiB`, `2GB`
//! (decimal `KB/MB/GB` and binary `KiB/MiB/GiB`; bare numbers are bytes).

#[cfg(feature = "spec")]
use std::path::{Path, PathBuf};

#[cfg(feature = "spec")]
use serde::Deserialize;

use crate::Result;
#[cfg(all(feature = "spec", feature = "ext"))]
use crate::block::BlockDevice;
#[cfg(all(feature = "spec", feature = "ext"))]
use crate::fs::ext::Ext;
#[cfg(all(feature = "spec", feature = "ext"))]
use crate::fs::ext::FsKind;
#[cfg(all(feature = "spec", feature = "ext"))]
use crate::fs::rootdevs::RootDevs;

/// Top-level parsed spec. Exactly one of `filesystem` / `image` must be set.
#[cfg(feature = "spec")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    /// Bare-filesystem mode: the entire image is this one filesystem.
    pub filesystem: Option<FilesystemSpec>,
    /// Partitioned-disk mode header. Requires `partitions` to be non-empty.
    pub image: Option<ImageSpec>,
    /// Partition entries (only meaningful alongside `image`).
    #[serde(default)]
    pub partitions: Vec<PartitionSpec>,
}

/// Disk-level options for a partitioned image.
#[cfg(feature = "spec")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageSpec {
    /// Total disk size, e.g. `"1GiB"`.
    pub size: String,
    /// `"gpt"` or `"mbr"`.
    pub partition_table: String,
}

/// One partition in a [`Spec::partitions`] list.
///
/// The optional filesystem goes in a nested `[partitions.filesystem]`
/// table (not flattened) so the partition's own `type` key doesn't collide
/// with the filesystem's `type` key:
///
/// ```toml
/// [[partitions]]
/// name = "root"
/// type = "linux"
/// size = "remaining"
///
/// [partitions.filesystem]
/// type = "ext4"
/// source = "./rootfs"
/// ```
#[cfg(feature = "spec")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionSpec {
    pub name: Option<String>,
    /// Partition type: `"esp"`, `"linux"`, `"linux-swap"`, `"bios-boot"`,
    /// `"fat"`, `"exfat"`, `"apfs"`, or a raw `"0x83"` / GPT UUID string.
    #[serde(rename = "type")]
    pub kind: String,
    /// Partition size, e.g. `"256MiB"` or `"remaining"`.
    pub size: String,
    /// Filesystem to create inside this partition (optional — a partition
    /// can be left raw).
    pub filesystem: Option<FilesystemSpec>,
}

/// Filesystem configuration. Used both as the top-level `[filesystem]`
/// table (bare-FS mode) and as the nested `[partitions.filesystem]` table.
///
/// Marked `#[non_exhaustive]` because the legacy flat tunables (`block_size`,
/// `volume_label`, `mtime`, …) are progressively being replaced by the
/// free-form [`Self::options`] table — new FS-specific knobs land there
/// without needing a new flat field, but the door is kept open for either
/// route. External crates should construct `FilesystemSpec` only through
/// `tomlproc::serde::from_str` (or one of the [`Spec`] parse helpers), not via a
/// struct literal.
#[cfg(feature = "spec")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct FilesystemSpec {
    /// Filesystem type, for example `"ext4"`, `"exfat"` or `"apfs"`.
    #[serde(rename = "type")]
    pub fs_type: String,
    /// Host directory, tar archive or image to populate from.
    /// Omit for a freshly formatted filesystem.
    pub source: Option<PathBuf>,
    /// Block size in bytes for formats such as ext (default 1024) and APFS (default 4096).
    pub block_size: Option<u32>,
    /// Journal size in blocks (ext3/ext4 only). Default 1024.
    pub journal_blocks: Option<u32>,
    /// `"none"`, `"minimal"`, or `"standard"` — pre-populate `/dev`. (ext only.)
    pub rootdevs: Option<String>,
    /// Volume label (≤ 16 bytes for ext, ≤ 11 bytes for FAT32).
    pub volume_label: Option<String>,
    /// Modification timestamp baked into every inode (seconds since epoch).
    /// Default 0 for reproducible output. (ext only.)
    pub mtime: Option<u32>,
    /// When true, regular files are written sparsely — all-zero blocks
    /// become holes instead of consuming data blocks. Default false. (ext only.)
    pub sparse: Option<bool>,
    /// Explicit filesystem size, e.g. `"64MiB"`. Required for bare FAT
    /// volumes when there is no source to size from.
    /// Ignored when the FS sits in a partition (the partition size wins).
    pub size: Option<String>,
    /// FAT or exFAT volume ID / serial number.
    pub volume_id: Option<u32>,
    /// Filesystem-specific options, as a free-form TOML table. Keyed by
    /// the same names accepted by the CLI's `-O key=val` flag and by
    /// each backend's `FormatOpts::apply_options`. Values must be
    /// scalars (string / int / bool / float). The legacy flat fields
    /// above are still honoured and pre-loaded into the same bag —
    /// `options` lets you reach knobs that don't have a dedicated flat
    /// field (e.g. squashfs `compression`, ntfs `bytes_per_sector`,
    /// hfs+ `journaled`).
    pub options: Option<tomlproc::Table>,
}

#[cfg(feature = "spec")]
impl Spec {
    /// Parse a spec from TOML text.
    pub fn parse(toml_text: &str) -> Result<Self> {
        let spec: Spec = tomlproc::serde::from_str(toml_text)
            .map_err(|e| crate::Error::InvalidArgument(format!("spec: invalid TOML: {e}")))?;
        spec.validate()?;
        Ok(spec)
    }

    /// Parse a spec from a file on disk.
    pub fn parse_file(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Self::parse(&text)
    }

    fn validate(&self) -> Result<()> {
        match (&self.filesystem, &self.image) {
            (Some(_), Some(_)) => Err(crate::Error::InvalidArgument(
                "spec: cannot set both [filesystem] and [image] — pick bare-FS or partitioned"
                    .into(),
            )),
            (None, None) => Err(crate::Error::InvalidArgument(
                "spec: must set either [filesystem] (bare FS) or [image] + [[partitions]]".into(),
            )),
            (Some(_), None) => {
                if !self.partitions.is_empty() {
                    return Err(crate::Error::InvalidArgument(
                        "spec: [[partitions]] is meaningless without [image]".into(),
                    ));
                }
                Ok(())
            }
            (None, Some(_)) => {
                if self.partitions.is_empty() {
                    return Err(crate::Error::InvalidArgument(
                        "spec: [image] requires at least one [[partitions]] entry".into(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Build the image described by `spec` into the file at `output`.
#[cfg(feature = "spec")]
pub fn build(spec: &Spec, output: &Path) -> Result<()> {
    build_with_options(spec, output, &crate::block::CreateOpts::default())
}

/// Build a bare or partitioned image with explicit container options.
/// Encryption keys and backing paths can be supplied at runtime without
/// storing them in the TOML spec. See [`crate::block::create_image`].
#[cfg(feature = "spec")]
pub fn build_with_options(
    spec: &Spec,
    output: &Path,
    options: &crate::block::CreateOpts,
) -> Result<()> {
    build_with_compression(spec, output, options, None).map(|_| ())
}

/// Build an image with optional qcow2 compression, publishing the
/// completed file only after formatting, population and compression all
/// succeed. See [`crate::block::imageops::write_image`] for codec choices,
/// replacement semantics and the block device and directory exceptions.
#[cfg(feature = "spec")]
pub fn build_with_compression(
    spec: &Spec,
    output: &Path,
    options: &crate::block::CreateOpts,
    compression: Option<(u8, u8)>,
) -> Result<Option<crate::block::imageops::CompressionReport>> {
    spec.validate()?;
    let bare = spec.filesystem.iter();
    let nested = spec.partitions.iter().filter_map(|p| p.filesystem.as_ref());
    for src in bare.chain(nested).filter_map(|fs| fs.source.as_deref()) {
        source_from_spec(src)?.check_destination(output)?;
    }
    crate::block::imageops::write_image_with_volumes(
        output,
        options,
        compression,
        |path, volumes| {
            crate::repack::require_complete(|| {
                let target = BuildTarget {
                    path,
                    options,
                    volumes,
                };
                match (&spec.filesystem, &spec.image) {
                    (Some(fs), None) => build_bare_fs(fs, target),
                    (None, Some(image)) => build_partitioned(image, &spec.partitions, target),
                    _ => unreachable!("Spec::validate ensures filesystem xor image"),
                }
            })
        },
    )
}

#[cfg(feature = "spec")]
struct BuildTarget<'a> {
    path: &'a Path,
    options: &'a crate::block::CreateOpts,
    #[allow(dead_code)] // only used when at least one factory is enabled
    volumes: &'a mut crate::block::imageops::VolumeLayout,
}

#[cfg(feature = "spec")]
impl BuildTarget<'_> {
    fn create(&self, bytes: u64) -> Result<Box<dyn crate::block::BlockDevice>> {
        crate::block::create_image(self.path, bytes, self.options)
    }
}

#[cfg(feature = "spec")]
fn build_bare_fs(fs: &FilesystemSpec, output: BuildTarget<'_>) -> Result<()> {
    // With no filesystem compiled in, every arm below is gone and only the
    // error path remains, which never touches the output path.
    #[cfg(not(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "apfs",
        feature = "hfs-plus",
        feature = "hfs",
        feature = "affs",
        feature = "littlefs",
        feature = "ntfs",
        feature = "f2fs",
        feature = "cramfs",
        feature = "squashfs",
        feature = "xfs",
        feature = "iso9660",
        feature = "udf",
        feature = "grf",
        feature = "archive"
    )))]
    let _ = output;
    match fs.fs_type.to_ascii_lowercase().as_str() {
        #[cfg(feature = "ext")]
        "ext2" | "ext3" | "ext4" => build_bare_ext(fs, output),
        #[cfg(feature = "fat")]
        "fat12" | "fat16" | "fat32" | "vfat" => build_bare_fat(fs, output),
        #[cfg(feature = "exfat")]
        "exfat" => {
            build_bare_via_trait::<crate::fs::exfat::Exfat>(fs, output, exfat_format_opts(fs, 0)?)
        }
        #[cfg(feature = "apfs")]
        "apfs" => build_bare_via_trait::<crate::fs::apfs::Apfs>(fs, output, apfs_format_opts(fs)?),
        #[cfg(feature = "hfs-plus")]
        "hfsplus" | "hfs+" => build_bare_via_trait::<crate::fs::hfs_plus::HfsPlus>(
            fs,
            output,
            hfs_plus_format_opts(fs)?,
        ),
        #[cfg(feature = "hfs")]
        "hfs" => build_bare_via_trait::<crate::fs::hfs::Hfs>(fs, output, hfs_format_opts(fs)?),
        #[cfg(feature = "affs")]
        "affs" | "ffs" | "ofs" => {
            build_bare_via_trait::<crate::fs::affs::Affs>(fs, output, affs_format_opts(fs)?)
        }
        #[cfg(feature = "littlefs")]
        "littlefs" | "lfs" => build_bare_via_trait::<crate::fs::littlefs::LittleFs>(
            fs,
            output,
            littlefs_format_opts(fs)?,
        ),
        #[cfg(feature = "ntfs")]
        "ntfs" => build_bare_via_trait::<crate::fs::ntfs::Ntfs>(fs, output, ntfs_format_opts(fs)?),
        #[cfg(feature = "f2fs")]
        "f2fs" => build_bare_via_trait::<crate::fs::f2fs::F2fs>(fs, output, f2fs_format_opts(fs)?),
        #[cfg(feature = "squashfs")]
        "squashfs" => build_bare_via_trait::<crate::fs::squashfs::Squashfs>(
            fs,
            output,
            squashfs_format_opts(fs)?,
        ),
        #[cfg(feature = "cramfs")]
        "cramfs" => {
            build_bare_via_trait::<crate::fs::cramfs::Cramfs>(fs, output, cramfs_format_opts(fs)?)
        }
        #[cfg(feature = "xfs")]
        "xfs" => build_bare_via_trait::<crate::fs::xfs::Xfs>(fs, output, xfs_format_opts(fs)?),
        #[cfg(feature = "iso9660")]
        "iso" | "iso9660" => build_bare_via_trait::<crate::fs::iso9660::Iso9660>(
            fs,
            output,
            iso9660_format_opts(fs)?,
        ),
        #[cfg(feature = "udf")]
        "udf" => build_bare_via_trait::<crate::fs::udf::Udf>(fs, output, udf_format_opts(fs)?),
        #[cfg(feature = "grf")]
        "grf" => build_bare_via_trait::<crate::fs::grf::Grf>(fs, output, grf_format_opts(fs)?),
        #[cfg(feature = "archive")]
        "zip" => {
            let opts = zip_format_opts(fs)?;
            if opts.split.is_some()
                && (output.options.encrypt.is_some()
                    || output.options.backing.is_some()
                    || crate::block::file::is_block_device(output.path)
                    || !output
                        .path
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("zip")))
            {
                return Err(crate::Error::InvalidArgument(
                    "zip: split volumes require a plain .zip file destination".into(),
                ));
            }
            build_bare_via_trait::<crate::fs::archive::zip::ZipFs>(fs, output, opts)
        }
        #[cfg(feature = "sevenz-write")]
        "7z" | "sevenz" => {
            build_bare_via_trait::<crate::fs::archive::sevenz_write::SevenZWriterFs>(
                fs,
                output,
                sevenz_format_opts(fs)?,
            )
        }
        #[cfg(feature = "archive")]
        "cpio" => build_bare_via_trait::<crate::fs::archive::cpio::CpioFs>(
            fs,
            output,
            cpio_format_opts(fs)?,
        ),
        #[cfg(feature = "archive")]
        "ar" => {
            build_bare_via_trait::<crate::fs::archive::ar::ArFs>(fs, output, ar_format_opts(fs)?)
        }
        other => Err(unknown_fs_type(other)),
    }
}

/// `(type strings, feature)` for every filesystem the spec engine knows
/// but this build left out — each row is present only when its feature is
/// off, so with a full build the table is empty.
#[cfg(feature = "spec")]
const COMPILED_OUT_FS: &[(&[&str], &str)] = &[
    #[cfg(not(feature = "ext"))]
    (&["ext2", "ext3", "ext4"], "ext"),
    #[cfg(not(feature = "fat"))]
    (&["fat12", "fat16", "fat32", "vfat"], "fat"),
    #[cfg(not(feature = "exfat"))]
    (&["exfat"], "exfat"),
    #[cfg(not(feature = "apfs"))]
    (&["apfs"], "apfs"),
    #[cfg(not(feature = "hfs-plus"))]
    (&["hfsplus", "hfs+"], "hfs-plus"),
    #[cfg(not(feature = "hfs"))]
    (&["hfs"], "hfs"),
    #[cfg(not(feature = "affs"))]
    (&["affs", "ffs", "ofs"], "affs"),
    #[cfg(not(feature = "littlefs"))]
    (&["littlefs", "lfs"], "littlefs"),
    #[cfg(not(feature = "ntfs"))]
    (&["ntfs"], "ntfs"),
    #[cfg(not(feature = "f2fs"))]
    (&["f2fs"], "f2fs"),
    #[cfg(not(feature = "squashfs"))]
    (&["squashfs"], "squashfs"),
    #[cfg(not(feature = "cramfs"))]
    (&["cramfs"], "cramfs"),
    #[cfg(not(feature = "xfs"))]
    (&["xfs"], "xfs"),
    #[cfg(not(feature = "iso9660"))]
    (&["iso", "iso9660"], "iso9660"),
    #[cfg(not(feature = "udf"))]
    (&["udf"], "udf"),
    #[cfg(not(feature = "grf"))]
    (&["grf"], "grf"),
    #[cfg(not(feature = "archive"))]
    (&["zip", "cpio", "ar"], "archive"),
    #[cfg(not(feature = "sevenz-write"))]
    (&["7z", "sevenz"], "sevenz-write"),
];

/// The error for a `type = "..."` string no build arm matched: a clean
/// `Unsupported` naming the missing Cargo feature when the type is one
/// this build was compiled without, otherwise the unknown-type error.
#[cfg(feature = "spec")]
fn unknown_fs_type(lower: &str) -> crate::Error {
    match COMPILED_OUT_FS
        .iter()
        .find(|(names, _)| names.contains(&lower))
    {
        Some((_, feature)) => crate::Error::Unsupported(format!(
            "spec: filesystem type {lower:?} needs the `{feature}` feature, but this build of \
             fstool was compiled without it"
        )),
        None => crate::Error::InvalidArgument(format!("spec: unknown filesystem type {lower:?}")),
    }
}

#[cfg(all(feature = "spec", feature = "archive"))]
fn zip_format_opts(fs: &FilesystemSpec) -> Result<crate::fs::archive::zip::ZipFormatOpts> {
    let mut bag = options_bag_for(fs)?;
    // `volume_label` is meaningless for archives; drop it so check_empty
    // doesn't reject a spec that set it generically.
    let _ = bag.take_str("volume_label");
    let mut opts = crate::fs::archive::zip::ZipFormatOpts::default();
    opts.apply_options(&mut bag)?;
    bag.check_empty("zip")?;
    Ok(opts)
}

#[cfg(all(feature = "spec", feature = "sevenz-write"))]
fn sevenz_format_opts(
    fs: &FilesystemSpec,
) -> Result<crate::fs::archive::sevenz_write::SevenZWriteOpts> {
    let mut bag = options_bag_for(fs)?;
    let _ = bag.take_str("volume_label");
    let mut opts = crate::fs::archive::sevenz_write::SevenZWriteOpts::default();
    opts.apply_options(&mut bag)?;
    bag.check_empty("7z")?;
    Ok(opts)
}

#[cfg(all(feature = "spec", feature = "archive"))]
fn cpio_format_opts(fs: &FilesystemSpec) -> Result<crate::fs::archive::cpio::CpioFormatOpts> {
    let mut bag = options_bag_for(fs)?;
    let _ = bag.take_str("volume_label");
    let mut opts = crate::fs::archive::cpio::CpioFormatOpts;
    opts.apply_options(&mut bag)?;
    bag.check_empty("cpio")?;
    Ok(opts)
}

#[cfg(all(feature = "spec", feature = "archive"))]
fn ar_format_opts(fs: &FilesystemSpec) -> Result<crate::fs::archive::ar::ArFormatOpts> {
    let mut bag = options_bag_for(fs)?;
    let _ = bag.take_str("volume_label");
    let mut opts = crate::fs::archive::ar::ArFormatOpts;
    opts.apply_options(&mut bag)?;
    bag.check_empty("ar")?;
    Ok(opts)
}

/// Build a fresh [`OptionMap`] from the FS spec for use by a backend's
/// `FormatOpts::apply_options`. Pre-loads `volume_label` from the flat
/// legacy field (other flat fields are FS-specific and live on the
/// respective helpers), then merges the optional `[filesystem.options]`
/// table on top. Caller is responsible for `check_empty` after taking
/// the keys it recognises.
#[cfg(all(
    feature = "spec",
    any(
        feature = "fat",
        feature = "exfat",
        feature = "apfs",
        feature = "hfs-plus",
        feature = "affs",
        feature = "littlefs",
        feature = "ntfs",
        feature = "f2fs",
        feature = "cramfs",
        feature = "squashfs",
        feature = "xfs",
        feature = "iso9660",
        feature = "udf",
        feature = "grf",
        feature = "archive"
    )
))]
fn options_bag_for(fs: &FilesystemSpec) -> Result<crate::format_opts::OptionMap> {
    let mut bag = crate::format_opts::OptionMap::new();
    if let Some(label) = &fs.volume_label {
        bag.insert("volume_label", label);
    }
    if let Some(table) = &fs.options {
        bag.merge_toml(table)?;
    }
    Ok(bag)
}

#[cfg(all(feature = "spec", feature = "grf"))]
fn grf_format_opts(fs: &FilesystemSpec) -> Result<crate::fs::grf::FormatOpts> {
    let mut bag = options_bag_for(fs)?;
    let mut opts = crate::fs::grf::FormatOpts::default();
    opts.apply_options(&mut bag)?;
    bag.check_empty("grf")?;
    Ok(opts)
}

#[cfg(all(feature = "spec", feature = "iso9660"))]
fn iso9660_format_opts(fs: &FilesystemSpec) -> Result<crate::fs::iso9660::FormatOpts> {
    let mut bag = options_bag_for(fs)?;
    let mut opts = crate::fs::iso9660::FormatOpts {
        volume_id: "FSTOOL".into(),
        application_id: "fstool".into(),
        ..crate::fs::iso9660::FormatOpts::default()
    };
    opts.apply_options(&mut bag)?;
    bag.check_empty("iso9660")?;
    Ok(opts)
}

#[cfg(all(feature = "spec", feature = "udf"))]
fn udf_format_opts(fs: &FilesystemSpec) -> Result<crate::fs::udf::FormatOpts> {
    let mut bag = options_bag_for(fs)?;
    let mut opts = crate::fs::udf::FormatOpts {
        volume_id: "FSTOOL".into(),
        application_id: "fstool".into(),
        ..crate::fs::udf::FormatOpts::default()
    };
    opts.apply_options(&mut bag)?;
    bag.check_empty("udf")?;
    Ok(opts)
}

/// Generic "create the backing file, format `F`, populate from
/// `source`, flush" pipeline. Used for every writable FS whose
/// destination size doesn't have to be derived from the source tree
/// (we accept an explicit `size` in TOML, defaulting to 256 MiB).
#[cfg(all(
    feature = "spec",
    any(
        feature = "exfat",
        feature = "apfs",
        feature = "hfs-plus",
        feature = "hfs",
        feature = "affs",
        feature = "littlefs",
        feature = "ntfs",
        feature = "f2fs",
        feature = "cramfs",
        feature = "squashfs",
        feature = "xfs",
        feature = "iso9660",
        feature = "udf",
        feature = "grf",
        feature = "archive"
    )
))]
fn build_bare_via_trait<F: crate::fs::FilesystemFactory>(
    fs: &FilesystemSpec,
    output: BuildTarget<'_>,
    opts: F::FormatOpts,
) -> Result<()> {
    let source = fs.source.as_deref().map(source_from_spec).transpose()?;
    let minimum = if fs.fs_type.eq_ignore_ascii_case("exfat") {
        16 << 20
    } else {
        256 << 20
    };
    let bytes = match (fs.size.as_deref(), &source) {
        (Some(s), _) => parse_size(s)?,
        (None, Some(src)) => match F::size_plan(&opts) {
            Some(mut plan) => crate::analyze::plan_size(src, plan.as_mut())?.max(minimum),
            None => minimum,
        },
        (None, None) => minimum,
    };
    let mut dev = output.create(bytes)?;
    let mut fs_obj = F::format(dev.as_mut(), &opts)?;
    if let Some(src) = &source {
        crate::repack::populate_fs_from_source(dev.as_mut(), &mut fs_obj, src)?;
    }
    fs_obj.flush(dev.as_mut())?;
    dev.sync()?;
    // Archive writers (zip/cpio/ar) report their exact length; truncate
    // the over-provisioned sparse file down to it. Filesystem images
    // return `None` and keep their provisioned size.
    *output.volumes = F::volume_layout(&fs_obj);
    let archive_len = crate::fs::Filesystem::image_len(&fs_obj);
    drop(fs_obj);
    drop(dev);
    if let Some(len) = archive_len {
        truncate_archive_file(output, len)?;
    }
    Ok(())
}

/// Shrink an over-provisioned archive output file to its true length.
/// Only a plain file can be truncated to the logical archive length.
#[cfg(all(
    feature = "spec",
    any(
        feature = "exfat",
        feature = "apfs",
        feature = "hfs-plus",
        feature = "hfs",
        feature = "affs",
        feature = "littlefs",
        feature = "ntfs",
        feature = "f2fs",
        feature = "cramfs",
        feature = "squashfs",
        feature = "xfs",
        feature = "iso9660",
        feature = "udf",
        feature = "grf",
        feature = "archive"
    )
))]
fn truncate_archive_file(output: BuildTarget<'_>, len: u64) -> Result<()> {
    if output.options.encrypt.is_some()
        || crate::block::file::is_block_device(output.path)
        || crate::block::is_qcow2_path(output.path)
        || crate::block::is_sparse_image_path(output.path)
    {
        return Ok(());
    }
    let f = std::fs::OpenOptions::new().write(true).open(output.path)?;
    f.set_len(len)?;
    Ok(())
}

/// In-partition variant of [`build_bare_via_trait`]: takes an already
/// pre-sliced `dev` (just one partition's view) and formats `F` into
/// it, optionally populating from `source`.
#[cfg(all(
    feature = "spec",
    any(
        feature = "exfat",
        feature = "apfs",
        feature = "hfs-plus",
        feature = "hfs",
        feature = "affs",
        feature = "littlefs",
        feature = "ntfs",
        feature = "f2fs",
        feature = "cramfs",
        feature = "squashfs",
        feature = "xfs"
    )
))]
fn format_in_partition_via_trait<F: crate::fs::FilesystemFactory>(
    dev: &mut dyn crate::block::BlockDevice,
    fs: &FilesystemSpec,
    opts: F::FormatOpts,
) -> Result<()> {
    let mut fs_obj = F::format(dev, &opts)?;
    if let Some(src) = &fs.source {
        let source = source_from_spec(src)?;
        crate::repack::populate_fs_from_source(dev, &mut fs_obj, &source)?;
    }
    fs_obj.flush(dev)?;
    Ok(())
}

#[cfg(all(feature = "spec", feature = "hfs"))]
fn hfs_format_opts(fs: &FilesystemSpec) -> Result<crate::fs::hfs::HfsFormatOpts> {
    // Classic HFS has no `[filesystem.options]` knobs yet; the volume name and
    // allocation-block size come from the flat fields.
    if fs.options.as_ref().is_some_and(|t| !t.is_empty()) {
        return Err(crate::Error::InvalidArgument(
            "hfs: no [filesystem.options] keys are supported".into(),
        ));
    }
    Ok(crate::fs::hfs::HfsFormatOpts {
        volume_name: fs
            .volume_label
            .clone()
            .unwrap_or_else(|| "Untitled".to_string()),
        block_size: fs.block_size,
    })
}

#[cfg(all(feature = "spec", feature = "affs"))]
fn affs_format_opts(fs: &FilesystemSpec) -> Result<crate::fs::affs::AffsFormatOpts> {
    let mut bag = options_bag_for(fs)?;
    let mut opts = crate::fs::affs::AffsFormatOpts::default();
    if let Some(label) = bag.take_str("volume_label") {
        opts.volume_name = label;
    }
    // The type string itself can select the variant (`type = "ofs"`).
    match fs.fs_type.to_ascii_lowercase().as_str() {
        "ofs" => opts.ffs = false,
        "ffs" => opts.ffs = true,
        _ => {}
    }
    // `[filesystem.options]` overrides: `fstype = "ffs"|"ofs"`, `intl = bool`.
    if let Some(t) = bag.take_str("fstype") {
        match t.to_ascii_lowercase().as_str() {
            "ffs" => opts.ffs = true,
            "ofs" => opts.ffs = false,
            other => {
                return Err(crate::Error::InvalidArgument(format!(
                    "affs: unknown fstype {other:?} (use ffs|ofs)"
                )));
            }
        }
    }
    if let Some(b) = bag.take_bool("intl")? {
        opts.intl = b;
    }
    bag.check_empty("affs")?;
    Ok(opts)
}

/// `[filesystem.options]` for littlefs: `block_size`, `block_count`,
/// `prog_size`, `version` (`2.0` / `2.1`), `name_max`, `inline_max`.
#[cfg(all(feature = "spec", feature = "littlefs"))]
fn littlefs_format_opts(fs: &FilesystemSpec) -> Result<crate::fs::littlefs::LittleFsFormatOpts> {
    let mut bag = options_bag_for(fs)?;
    let mut opts = crate::fs::littlefs::LittleFsFormatOpts::default();
    // The generic `block_size` key doubles as littlefs's erase-block size.
    if let Some(bs) = fs.block_size {
        opts.block_size = bs;
    }
    if let Some(bs) = bag.take_u32("block_size")? {
        opts.block_size = bs;
    }
    if let Some(bc) = bag.take_u32("block_count")? {
        opts.block_count = Some(bc);
    }
    if let Some(p) = bag.take_u32("prog_size")? {
        opts.prog_size = p;
    }
    if let Some(v) = bag.take_str("version") {
        opts.disk_version = parse_littlefs_version(&v)?;
    }
    if let Some(n) = bag.take_u32("name_max")? {
        opts.name_max = n;
    }
    if let Some(n) = bag.take_u32("inline_max")? {
        opts.inline_max = Some(n);
    }
    bag.check_empty("littlefs")?;
    Ok(opts)
}

/// Parse a littlefs on-disk version: `2.0` / `2.1` (or the raw `0x00020001`).
#[cfg(feature = "littlefs")]
pub(crate) fn parse_littlefs_version(v: &str) -> Result<u32> {
    match v.trim() {
        "2.0" | "20000" | "0x00020000" => Ok(crate::fs::littlefs::DISK_VERSION_2_0),
        "2.1" | "20001" | "0x00020001" => Ok(crate::fs::littlefs::DISK_VERSION_2_1),
        other => Err(crate::Error::InvalidArgument(format!(
            "littlefs: unknown disk version {other:?} (use 2.0 or 2.1)"
        ))),
    }
}

#[cfg(all(feature = "spec", feature = "exfat"))]
fn exfat_format_opts(
    fs: &FilesystemSpec,
    partition_start: u64,
) -> Result<crate::fs::exfat::FormatOpts> {
    let mut bag = options_bag_for(fs)?;
    let mut opts = crate::fs::exfat::FormatOpts {
        partition_start,
        ..Default::default()
    };
    if let Some(id) = fs.volume_id {
        opts.volume_serial_number = id;
    }
    opts.apply_options(&mut bag)?;
    bag.check_empty("exfat")?;
    Ok(opts)
}

#[cfg(all(feature = "spec", feature = "apfs"))]
fn apfs_format_opts(fs: &FilesystemSpec) -> Result<crate::fs::apfs::ApfsFormatOpts> {
    let mut bag = options_bag_for(fs)?;
    let mut opts = crate::fs::apfs::ApfsFormatOpts::default();
    if let Some(bs) = fs.block_size {
        opts.block_size = bs;
    }
    opts.apply_options(&mut bag)?;
    bag.check_empty("apfs")?;
    Ok(opts)
}

#[cfg(all(feature = "spec", feature = "hfs-plus"))]
fn hfs_plus_format_opts(fs: &FilesystemSpec) -> Result<crate::fs::hfs_plus::FormatOpts> {
    let mut bag = options_bag_for(fs)?;
    let mut opts = crate::fs::hfs_plus::FormatOpts {
        volume_name: "Untitled".to_string(),
        ..crate::fs::hfs_plus::FormatOpts::default()
    };
    opts.apply_options(&mut bag)?;
    bag.check_empty("hfs+")?;
    Ok(opts)
}

#[cfg(all(feature = "spec", feature = "ntfs"))]
fn ntfs_format_opts(fs: &FilesystemSpec) -> Result<crate::fs::ntfs::format::FormatOpts> {
    let mut bag = options_bag_for(fs)?;
    let mut opts = crate::fs::ntfs::format::FormatOpts::default();
    opts.apply_options(&mut bag)?;
    bag.check_empty("ntfs")?;
    Ok(opts)
}

#[cfg(all(feature = "spec", feature = "f2fs"))]
fn f2fs_format_opts(fs: &FilesystemSpec) -> Result<crate::fs::f2fs::FormatOpts> {
    let mut bag = options_bag_for(fs)?;
    let mut opts = crate::fs::f2fs::FormatOpts::default();
    opts.apply_options(&mut bag)?;
    bag.check_empty("f2fs")?;
    Ok(opts)
}

#[cfg(all(feature = "spec", feature = "squashfs"))]
fn squashfs_format_opts(fs: &FilesystemSpec) -> Result<crate::fs::squashfs::FormatOpts> {
    let mut bag = options_bag_for(fs)?;
    let mut opts = crate::fs::squashfs::FormatOpts {
        block_size: fs
            .block_size
            .unwrap_or(crate::fs::squashfs::DEFAULT_BLOCK_SIZE),
        ..crate::fs::squashfs::FormatOpts::default()
    };
    opts.apply_options(&mut bag)?;
    bag.check_empty("squashfs")?;
    Ok(opts)
}

#[cfg(all(feature = "spec", feature = "cramfs"))]
fn cramfs_format_opts(fs: &FilesystemSpec) -> Result<crate::fs::cramfs::FormatOpts> {
    let mut bag = options_bag_for(fs)?;
    let mut opts = crate::fs::cramfs::FormatOpts::default();
    if let Some(bs) = fs.block_size {
        opts.block_size = bs;
    }
    opts.apply_options(&mut bag)?;
    bag.check_empty("cramfs")?;
    Ok(opts)
}

#[cfg(all(feature = "spec", feature = "xfs"))]
fn xfs_format_opts(fs: &FilesystemSpec) -> Result<crate::fs::xfs::format::FormatOpts> {
    let mut bag = options_bag_for(fs)?;
    let mut opts = crate::fs::xfs::format::FormatOpts::default();
    opts.apply_options(&mut bag)?;
    bag.check_empty("xfs")?;
    Ok(opts)
}

#[cfg(all(feature = "spec", feature = "ext"))]
fn build_bare_ext(fs: &FilesystemSpec, output: BuildTarget<'_>) -> Result<()> {
    let kind = parse_fs_kind(&fs.fs_type)?;
    let block_size = ext_block_size(fs)?;
    let mut opts = ext_format_opts(fs, kind, block_size, None)?;
    opts.prezeroed = output.options.is_prezeroed(output.path);
    let size = if opts.autogrow {
        // A volume that grows on demand ignores the planned size: the
        // image starts as small as the formatter's layout (it grows the
        // fresh file to that itself) and grows as the source is copied
        // in. An explicit `size` is room to start with.
        match fs.size.as_deref() {
            Some(s) => parse_size(s)?,
            None if output.options.backing.is_some() => 0, // inherit the parent capacity
            None if output.options.encrypt.is_some()
                && !crate::block::is_qcow2_path(output.path) =>
            {
                return Err(crate::Error::InvalidArgument(
                    "spec: raw LUKS autogrow requires a filesystem size".into(),
                ));
            }
            None => opts.block_size as u64,
        }
    } else {
        opts.blocks_count as u64 * opts.block_size as u64
    };
    let mut dev = output.create(size)?;
    format_ext_into(dev.as_mut(), fs, &opts)?;
    dev.sync()?;
    Ok(())
}

#[cfg(all(feature = "spec", feature = "fat"))]
fn build_bare_fat(fs: &FilesystemSpec, output: BuildTarget<'_>) -> Result<()> {
    let lower = fs.fs_type.to_ascii_lowercase();
    // Sizing precedence: explicit `size` → use as-is. Otherwise size
    // from the source (directory / tar archive / image walk). Each FAT
    // flavour has a minimum volume size the sizing helper already floors
    // at — ~33 MiB for FAT32.
    let bytes = match (fs.size.as_deref(), &fs.source) {
        (Some(s), _) => parse_size(s)?,
        (None, Some(src)) => {
            let source = source_from_spec(src)?;
            crate::repack::fat_min_bytes_for_source(&source, &lower)?
        }
        (None, None) => {
            return Err(crate::Error::InvalidArgument(format!(
                "spec: {lower} needs either `size` or `source` (no streaming auto-size)"
            )));
        }
    };
    let total_sectors: u32 = (bytes / SECTOR).try_into().map_err(|_| {
        crate::Error::InvalidArgument(format!(
            "spec: {lower} image size doesn't fit in a u32 sector count"
        ))
    })?;
    let label = fat32_volume_label(fs.volume_label.as_deref());
    let volume_id = fs.volume_id.unwrap_or(0);
    let mut dev = output.create(bytes)?;
    format_fat_into(dev.as_mut(), fs, total_sectors, volume_id, label)?;
    dev.sync()?;
    Ok(())
}

#[cfg(all(feature = "spec", feature = "fat"))]
fn format_fat_into(
    dev: &mut dyn crate::block::BlockDevice,
    fs: &FilesystemSpec,
    total_sectors: u32,
    volume_id: u32,
    label: [u8; 11],
) -> Result<()> {
    use crate::fs::fat::Fat32;
    let mut bag = options_bag_for(fs)?;
    // The `type` line picks the flavour; `-O fat_type=` in `options` can
    // still override it, and `-O root_entries=` sizes a FAT12/16 root.
    let mut opts = crate::fs::fat::FatFormatOpts {
        kind: crate::fs::fat::parse_fat_kind(&fs.fs_type)?,
        total_sectors,
        volume_id,
        volume_label: label,
        ..Default::default()
    };
    // `volume_label` is pre-loaded into the bag from the flat field and has
    // already been applied above; drop it so `check_empty` stays quiet.
    let _ = bag.take_str("volume_label");
    opts.apply_options(&mut bag)?;
    // `total_sectors` is owned by the caller (device / partition size).
    opts.total_sectors = total_sectors;
    bag.check_empty(&fs.fs_type.to_ascii_lowercase())?;
    let mut fat = Fat32::format(dev, &opts)?;
    if let Some(src) = &fs.source {
        let source = source_from_spec(src)?;
        crate::repack::populate_fat32_from_source(dev, &mut fat, &source)?;
    }
    fat.flush(dev)?;
    Ok(())
}

/// Convert a `FilesystemSpec.source` value into a [`crate::repack::Source`].
/// The path is interpreted the same way [`crate::repack::Source::detect`]
/// interprets a CLI argument: a directory becomes `HostDir`, a tar
/// archive (by extension) becomes `TarArchive`, and any other string
/// — including the `disk.img:N` partition selector — falls through
/// to `Image`.
#[cfg(feature = "spec")]
fn source_from_spec(src: &Path) -> Result<crate::repack::Source> {
    let s = src.to_str().ok_or_else(|| {
        crate::Error::InvalidArgument(format!("spec: source path {src:?} is not valid UTF-8"))
    })?;
    crate::repack::Source::detect(s)
}

/// Space-pad and truncate `label` to exactly 11 bytes for FAT32. ASCII only;
/// non-ASCII bytes are replaced with `_` (FAT32 short labels are OEM-encoded;
/// we don't try to translate code pages).
#[cfg(all(feature = "spec", feature = "fat"))]
fn fat32_volume_label(label: Option<&str>) -> [u8; 11] {
    let mut out = [b' '; 11];
    let Some(s) = label else {
        return *b"NO NAME    ";
    };
    let upper = s.to_ascii_uppercase();
    let bytes = upper.as_bytes();
    for (i, &b) in bytes.iter().take(11).enumerate() {
        out[i] = if b.is_ascii() && b >= 0x20 && b != 0x7F {
            b
        } else {
            b'_'
        };
    }
    out
}

/// Build the [`crate::fs::ext::FormatOpts`] for a [`FilesystemSpec`].
/// `blocks_count_override` forces a specific block count (used to make a
/// partition's filesystem fill the partition exactly); `None` auto-sizes
/// from the source tree.
#[cfg(all(feature = "spec", feature = "ext"))]
fn ext_format_opts(
    fs: &FilesystemSpec,
    kind: FsKind,
    block_size: u32,
    blocks_count_override: Option<u32>,
) -> Result<crate::fs::ext::FormatOpts> {
    let rootdevs = parse_rootdevs(fs.rootdevs.as_deref())?;
    let mtime = fs.mtime.unwrap_or(0);

    let mut plan = match &fs.source {
        Some(src) => {
            let source = source_from_spec(src)?;
            crate::repack::ext_build_plan_for_source(&source, block_size, kind)?
        }
        None => crate::fs::ext::BuildPlan::new(block_size, kind),
    };
    if let Some(j) = fs.journal_blocks {
        plan.journal_blocks = j;
    }
    for _ in 0..rootdevs_entry_count(rootdevs) {
        plan.add_device();
    }
    if rootdevs != RootDevs::None {
        plan.add_dir(); // the /dev directory itself
    }

    let mut opts = plan.to_format_opts();
    opts.mtime = mtime;
    opts.sparse = fs.sparse.unwrap_or(false);
    if let Some(label) = &fs.volume_label {
        let bytes = label.as_bytes();
        let n = bytes.len().min(16);
        opts.volume_label[..n].copy_from_slice(&bytes[..n]);
    }
    // `[filesystem.options]`: every knob `FormatOpts::apply_options`
    // knows (autogrow, external_journal, inode_size, …), applied after
    // the flat fields so the table wins. `block_size` was already
    // settled by `ext_block_size`, a flat `volume_label` above.
    if let Some(table) = &fs.options {
        let mut bag = crate::format_opts::OptionMap::new();
        bag.merge_toml(table)?;
        let _ = bag.take_u32("block_size")?;
        if fs.volume_label.is_some() {
            let _ = bag.take_str("volume_label");
        }
        // The plan turns flex_bg on for a large ext4 tree, which an
        // autogrow volume cannot have; an explicit `log_groups_per_flex`
        // still reaches the formatter. (`u8::MAX` is out of range, so
        // it only ever means "not given".)
        let planned_flex = std::mem::replace(&mut opts.log_groups_per_flex, u8::MAX);
        opts.apply_options(&mut bag)?;
        bag.check_empty(&fs.fs_type.to_ascii_lowercase())?;
        if opts.log_groups_per_flex == u8::MAX {
            opts.log_groups_per_flex = if opts.autogrow { 0 } else { planned_flex };
        }
    }
    // A volume that grows on demand starts minimal wherever it is put
    // (and grows inside a partition up to the partition's end), so
    // neither the planned nor a partition-filling size applies.
    if let Some(bc) = blocks_count_override.filter(|_| !opts.autogrow) {
        if bc < opts.blocks_count {
            return Err(crate::Error::InvalidArgument(format!(
                "spec: partition holds {bc} blocks but its contents need at least {}",
                opts.blocks_count
            )));
        }
        opts.blocks_count = bc;
        // The auto-sized inode count was computed for the source tree only.
        // When filling a (potentially much larger) partition, scale up to
        // mke2fs's default density of one inode per 16 KiB so the partition
        // isn't inode-starved.
        let by_density = (bc as u64 * block_size as u64 / 16_384) as u32;
        opts.inodes_count = opts.inodes_count.max(by_density);
    }
    Ok(opts)
}

/// The ext block size of `fs`: `[filesystem.options] block_size`, else
/// the flat `block_size` field, else 1024.
#[cfg(all(feature = "spec", feature = "ext"))]
fn ext_block_size(fs: &FilesystemSpec) -> Result<u32> {
    if let Some(table) = &fs.options {
        let mut bag = crate::format_opts::OptionMap::new();
        bag.merge_toml(table)?;
        if let Some(bs) = bag.take_u32("block_size")? {
            return Ok(bs);
        }
    }
    Ok(fs.block_size.unwrap_or(1024))
}

/// Format + populate an ext filesystem into `dev` from `fs`.
#[cfg(all(feature = "spec", feature = "ext"))]
fn format_ext_into(
    dev: &mut dyn BlockDevice,
    fs: &FilesystemSpec,
    opts: &crate::fs::ext::FormatOpts,
) -> Result<()> {
    let rootdevs = parse_rootdevs(fs.rootdevs.as_deref())?;
    let mut ext = Ext::format_with(dev, opts)?;
    if let Some(src) = &fs.source {
        let source = source_from_spec(src)?;
        crate::repack::populate_ext_from_source(dev, &mut ext, &source)?;
    }
    if rootdevs != RootDevs::None {
        ext.populate_rootdevs(dev, rootdevs, 0, 0, opts.mtime)?;
    }
    ext.flush(dev)?;
    Ok(())
}

/// Logical sector size for partition-table geometry. Both MBR and our v1
/// GPT writer assume 512-byte sectors.
#[cfg(feature = "spec")]
const SECTOR: u64 = 512;
/// Partition-start alignment: 1 MiB, the modern convention.
#[cfg(feature = "spec")]
const ALIGN_LBA: u64 = 2048;

#[cfg(feature = "spec")]
fn build_partitioned(
    image: &ImageSpec,
    partitions: &[PartitionSpec],
    output: BuildTarget<'_>,
) -> Result<()> {
    #[cfg(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "apfs",
        feature = "hfs-plus",
        feature = "hfs",
        feature = "affs",
        feature = "littlefs",
        feature = "ntfs",
        feature = "f2fs",
        feature = "cramfs",
        feature = "squashfs",
        feature = "xfs"
    ))]
    use crate::part::slice_partition;
    use crate::part::{Gpt, Mbr, Partition, PartitionTable};

    let total_bytes = parse_size(&image.size)?;
    let total_lba = total_bytes / SECTOR;
    let table = image.partition_table.to_ascii_lowercase();

    // Reserve space for the partition table's own metadata.
    //   GPT: LBA 0 protective MBR + 1..33 primary + last 33 backup.
    //   MBR: just LBA 0.
    let (first_free, last_usable) = match table.as_str() {
        "gpt" => (ALIGN_LBA, total_lba.saturating_sub(34)),
        "mbr" => (ALIGN_LBA, total_lba.saturating_sub(1)),
        other => {
            return Err(crate::Error::InvalidArgument(format!(
                "spec: unknown partition_table {other:?} (want gpt or mbr)"
            )));
        }
    };
    if table == "mbr" && partitions.len() > 4 {
        return Err(crate::Error::InvalidArgument(
            "spec: MBR supports at most 4 partitions".into(),
        ));
    }

    // Lay out partitions sequentially. Exactly one may use size
    // "remaining", and it must be the last entry.
    let remaining_idx = partitions
        .iter()
        .position(|p| p.size.eq_ignore_ascii_case("remaining"));
    if let Some(idx) = remaining_idx
        && idx != partitions.len() - 1
    {
        return Err(crate::Error::InvalidArgument(
            "spec: size = \"remaining\" is only allowed on the last partition".into(),
        ));
    }

    let mut placed: Vec<Partition> = Vec::with_capacity(partitions.len());
    let mut cursor = first_free;
    for p in partitions {
        let start = cursor.div_ceil(ALIGN_LBA) * ALIGN_LBA;
        let size_lba = if p.size.eq_ignore_ascii_case("remaining") {
            if last_usable < start {
                return Err(crate::Error::InvalidArgument(
                    "spec: no space left for the \"remaining\" partition".into(),
                ));
            }
            last_usable + 1 - start
        } else {
            let bytes = parse_size(&p.size)?;
            bytes / SECTOR
        };
        if size_lba == 0 {
            return Err(crate::Error::InvalidArgument(format!(
                "spec: partition {:?} has zero size",
                p.name.as_deref().unwrap_or("?")
            )));
        }
        if start + size_lba - 1 > last_usable {
            return Err(crate::Error::InvalidArgument(format!(
                "spec: partition {:?} (LBA {}..{}) overflows the {}-LBA disk",
                p.name.as_deref().unwrap_or("?"),
                start,
                start + size_lba - 1,
                total_lba
            )));
        }
        let kind = parse_partition_kind(&p.kind)?;
        if kind == crate::part::PartitionKind::Empty && p.filesystem.is_some() {
            return Err(crate::Error::InvalidArgument(
                "spec: an empty partition slot cannot contain a filesystem".into(),
            ));
        }
        let mut part = Partition::new(start, size_lba, kind);
        part.name = p.name.clone();
        placed.push(part);
        cursor = start + size_lba;
    }

    // Validate the table before touching the output. Keep the same slots
    // and GUIDs when slicing the partitions for their formatters.
    let table_obj: Box<dyn PartitionTable> = match table.as_str() {
        "gpt" => Box::new(Gpt::build(placed)?),
        "mbr" => Box::new(Mbr::new(placed)?),
        _ => unreachable!(),
    };
    let mut dev = output.create(total_bytes)?;
    table_obj.write(dev.as_mut())?;

    // Format + populate each partition that carries a filesystem.
    #[cfg(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "apfs",
        feature = "hfs-plus",
        feature = "hfs",
        feature = "affs",
        feature = "littlefs",
        feature = "ntfs",
        feature = "f2fs",
        feature = "cramfs",
        feature = "squashfs",
        feature = "xfs"
    ))]
    for (i, p) in partitions.iter().enumerate() {
        let Some(fs) = &p.filesystem else {
            continue;
        };
        #[cfg(any(feature = "ext", feature = "fat"))]
        let part_bytes = table_obj.partitions()[i].size_lba * SECTOR;
        let mut slice = slice_partition(table_obj.as_ref(), dev.as_mut(), i)?;
        match fs.fs_type.to_ascii_lowercase().as_str() {
            #[cfg(feature = "ext")]
            "ext2" | "ext3" | "ext4" => {
                let kind = parse_fs_kind(&fs.fs_type)?;
                let block_size = ext_block_size(fs)?;
                // Fill the partition: blocks_count = partition_bytes / fs_block_size,
                // rounded DOWN to a multiple of 8 (the byte-aligned-group invariant).
                let blocks =
                    u32::try_from((part_bytes / block_size as u64) / 8 * 8).map_err(|_| {
                        crate::Error::InvalidArgument(format!(
                            "partition of {part_bytes} bytes exceeds the ext block count at \
                             block_size {block_size}"
                        ))
                    })?;
                let mut opts = ext_format_opts(fs, kind, block_size, Some(blocks))?;
                opts.prezeroed = output.options.is_prezeroed(output.path);
                format_ext_into(&mut slice, fs, &opts)?;
            }
            #[cfg(feature = "fat")]
            "fat12" | "fat16" | "fat32" | "vfat" => {
                let total_sectors: u32 = (part_bytes / SECTOR).try_into().map_err(|_| {
                    crate::Error::InvalidArgument(
                        "spec: FAT partition size doesn't fit in a u32 sector count".into(),
                    )
                })?;
                let label = fat32_volume_label(fs.volume_label.as_deref());
                let volume_id = fs.volume_id.unwrap_or(0);
                format_fat_into(&mut slice, fs, total_sectors, volume_id, label)?;
            }
            #[cfg(feature = "exfat")]
            "exfat" => {
                let start = table_obj.partitions()[i].start_lba * SECTOR;
                format_in_partition_via_trait::<crate::fs::exfat::Exfat>(
                    &mut slice,
                    fs,
                    exfat_format_opts(fs, start)?,
                )?;
            }
            #[cfg(feature = "apfs")]
            "apfs" => {
                format_in_partition_via_trait::<crate::fs::apfs::Apfs>(
                    &mut slice,
                    fs,
                    apfs_format_opts(fs)?,
                )?;
            }
            #[cfg(feature = "hfs-plus")]
            "hfsplus" | "hfs+" => {
                format_in_partition_via_trait::<crate::fs::hfs_plus::HfsPlus>(
                    &mut slice,
                    fs,
                    hfs_plus_format_opts(fs)?,
                )?;
            }
            #[cfg(feature = "hfs")]
            "hfs" => {
                format_in_partition_via_trait::<crate::fs::hfs::Hfs>(
                    &mut slice,
                    fs,
                    hfs_format_opts(fs)?,
                )?;
            }
            #[cfg(feature = "affs")]
            "affs" | "ffs" | "ofs" => {
                format_in_partition_via_trait::<crate::fs::affs::Affs>(
                    &mut slice,
                    fs,
                    affs_format_opts(fs)?,
                )?;
            }
            #[cfg(feature = "littlefs")]
            "littlefs" | "lfs" => {
                format_in_partition_via_trait::<crate::fs::littlefs::LittleFs>(
                    &mut slice,
                    fs,
                    littlefs_format_opts(fs)?,
                )?;
            }
            #[cfg(feature = "ntfs")]
            "ntfs" => {
                format_in_partition_via_trait::<crate::fs::ntfs::Ntfs>(
                    &mut slice,
                    fs,
                    ntfs_format_opts(fs)?,
                )?;
            }
            #[cfg(feature = "f2fs")]
            "f2fs" => {
                format_in_partition_via_trait::<crate::fs::f2fs::F2fs>(
                    &mut slice,
                    fs,
                    f2fs_format_opts(fs)?,
                )?;
            }
            #[cfg(feature = "squashfs")]
            "squashfs" => {
                format_in_partition_via_trait::<crate::fs::squashfs::Squashfs>(
                    &mut slice,
                    fs,
                    squashfs_format_opts(fs)?,
                )?;
            }
            #[cfg(feature = "cramfs")]
            "cramfs" => {
                format_in_partition_via_trait::<crate::fs::cramfs::Cramfs>(
                    &mut slice,
                    fs,
                    cramfs_format_opts(fs)?,
                )?;
            }
            #[cfg(feature = "xfs")]
            "xfs" => {
                format_in_partition_via_trait::<crate::fs::xfs::Xfs>(
                    &mut slice,
                    fs,
                    xfs_format_opts(fs)?,
                )?;
            }
            other => return Err(unknown_fs_type(other)),
        }
    }
    // No partition-capable filesystem compiled in: a partition asking
    // for one gets the same Unsupported error the bare-FS path gives.
    #[cfg(not(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "apfs",
        feature = "hfs-plus",
        feature = "hfs",
        feature = "affs",
        feature = "littlefs",
        feature = "ntfs",
        feature = "f2fs",
        feature = "cramfs",
        feature = "squashfs",
        feature = "xfs"
    )))]
    for p in partitions {
        if let Some(fs) = &p.filesystem {
            return Err(unknown_fs_type(&fs.fs_type.to_ascii_lowercase()));
        }
    }

    dev.sync()?;
    Ok(())
}

/// Map a partition-type string to a [`crate::part::PartitionKind`].
///
/// Accepts the semantic names (`"esp"`, `"linux"`, `"fat32"`, `"msdata"`,
/// …), a raw MBR byte (`"0x83"`), or a GPT type UUID. `pub` so the
/// in-memory authoring surface ([`crate::memedit`]) takes exactly the same
/// spellings as a TOML spec.
pub fn parse_partition_kind(s: &str) -> Result<crate::part::PartitionKind> {
    use crate::part::PartitionKind;
    let lower = s.to_ascii_lowercase();
    Ok(match lower.as_str() {
        "esp" | "efi" | "efi-system" => PartitionKind::EfiSystem,
        "linux" | "linux-filesystem" => PartitionKind::LinuxFilesystem,
        "linux-swap" | "swap" => PartitionKind::LinuxSwap,
        "bios-boot" | "bios" => PartitionKind::BiosBoot,
        "fat" | "fat12" | "fat16" | "fat32" => PartitionKind::Fat32,
        "exfat" | "msdata" | "microsoft-basic-data" | "basic-data" => {
            PartitionKind::MicrosoftBasicData
        }
        "apfs" | "apple-apfs" => PartitionKind::Gpt(uuid::Uuid::from_u128(
            0x7C3457EF_0000_11AA_AA11_00306543ECAC,
        )),
        "empty" => PartitionKind::Empty,
        other => {
            // Accept a raw MBR byte ("0x83") or a GPT type UUID.
            if let Some(hex) = other.strip_prefix("0x") {
                let b = u8::from_str_radix(hex, 16).map_err(|_| {
                    crate::Error::InvalidArgument(format!("spec: bad MBR type byte {other:?}"))
                })?;
                PartitionKind::from_mbr_byte(b)
            } else if let Ok(uuid) = uuid::Uuid::parse_str(other) {
                PartitionKind::from_gpt_uuid(uuid)
            } else {
                return Err(crate::Error::InvalidArgument(format!(
                    "spec: unknown partition type {s:?}"
                )));
            }
        }
    })
}

#[cfg(all(feature = "spec", feature = "ext"))]
fn parse_fs_kind(s: &str) -> Result<FsKind> {
    match s.to_ascii_lowercase().as_str() {
        "ext2" => Ok(FsKind::Ext2),
        "ext3" => Ok(FsKind::Ext3),
        "ext4" => Ok(FsKind::Ext4),
        other => Err(crate::Error::InvalidArgument(format!(
            "spec: parse_fs_kind only handles ext2/3/4 (got {other:?})"
        ))),
    }
}

#[cfg(all(feature = "spec", feature = "ext"))]
fn parse_rootdevs(s: Option<&str>) -> Result<RootDevs> {
    match s.map(|x| x.to_ascii_lowercase()) {
        None => Ok(RootDevs::None),
        Some(x) => match x.as_str() {
            "none" => Ok(RootDevs::None),
            "minimal" => Ok(RootDevs::Minimal),
            "standard" => Ok(RootDevs::Standard),
            other => Err(crate::Error::InvalidArgument(format!(
                "spec: unknown rootdevs value {other:?} (want none/minimal/standard)"
            ))),
        },
    }
}

#[cfg(all(feature = "spec", feature = "ext"))]
fn rootdevs_entry_count(kind: RootDevs) -> usize {
    crate::fs::rootdevs::device_table(kind).len()
}

pub use crate::format_opts::parse_size;

#[cfg(all(test, feature = "spec"))]
mod tests {
    use super::*;

    #[test]
    fn size_parsing() {
        assert_eq!(parse_size("0").unwrap(), 0);
        assert_eq!(parse_size("512").unwrap(), 512);
        assert_eq!(parse_size("1KiB").unwrap(), 1024);
        assert_eq!(parse_size("4 KiB").unwrap(), 4096);
        assert_eq!(parse_size("256MiB").unwrap(), 256 * 1024 * 1024);
        assert_eq!(parse_size("1GiB").unwrap(), 1 << 30);
        assert_eq!(parse_size("2GB").unwrap(), 2_000_000_000);
        assert_eq!(parse_size("1m").unwrap(), 1 << 20);
        assert!(parse_size("12parsecs").is_err());
        assert!(parse_size("").is_err());
    }

    #[test]
    fn bare_fs_spec_parses() {
        let toml = r#"
            [filesystem]
            type = "ext4"
            source = "./rootfs"
            block_size = 4096
            rootdevs = "minimal"
        "#;
        let spec = Spec::parse(toml).unwrap();
        let fs = spec.filesystem.unwrap();
        assert_eq!(fs.fs_type, "ext4");
        assert_eq!(fs.block_size, Some(4096));
        assert_eq!(fs.rootdevs.as_deref(), Some("minimal"));
        assert!(spec.image.is_none());
    }

    #[test]
    fn rejects_both_filesystem_and_image() {
        let toml = r#"
            [filesystem]
            type = "ext2"

            [image]
            size = "1GiB"
            partition_table = "gpt"
        "#;
        assert!(Spec::parse(toml).is_err());
    }

    #[test]
    fn rejects_empty_spec() {
        assert!(Spec::parse("").is_err());
    }

    #[test]
    fn image_requires_partitions() {
        let toml = r#"
            [image]
            size = "1GiB"
            partition_table = "gpt"
        "#;
        assert!(Spec::parse(toml).is_err());
    }

    #[test]
    fn partitioned_spec_with_nested_filesystem_parses() {
        let toml = r#"
            [image]
            size = "64MiB"
            partition_table = "gpt"

            [[partitions]]
            name = "EFI"
            type = "esp"
            size = "16MiB"

            [[partitions]]
            name = "root"
            type = "linux"
            size = "remaining"

            [partitions.filesystem]
            type = "ext4"
            source = "./rootfs"
            block_size = 4096
        "#;
        let spec = Spec::parse(toml).unwrap();
        assert_eq!(spec.partitions.len(), 2);
        assert_eq!(spec.partitions[0].kind, "esp");
        assert!(spec.partitions[0].filesystem.is_none());
        let root_fs = spec.partitions[1].filesystem.as_ref().unwrap();
        assert_eq!(root_fs.fs_type, "ext4");
        assert_eq!(root_fs.block_size, Some(4096));
    }

    #[cfg(feature = "squashfs")]
    #[test]
    fn options_table_parses_and_flows_into_format_opts() {
        // `[filesystem.options]` is a free-form scalar table; the
        // backend's `apply_options` consumes the keys it knows. Here
        // we feed squashfs `compression` + `block_size` and verify
        // both land on the resulting FormatOpts.
        let toml = r#"
            [filesystem]
            type = "squashfs"
            source = "./rootfs"

            [filesystem.options]
            compression = "gzip"
            block_size = 65536
        "#;
        let spec = Spec::parse(toml).unwrap();
        let fs = spec.filesystem.as_ref().unwrap();
        let opts = squashfs_format_opts(fs).unwrap();
        assert_eq!(opts.block_size, 65536);
        assert!(matches!(
            opts.compression,
            crate::fs::squashfs::Compression::Gzip
        ));
    }

    #[cfg(feature = "hfs-plus")]
    #[test]
    fn options_table_rejects_unknown_keys() {
        // hfs+'s `apply_options` doesn't know `widgetsize`, so the
        // overall spec parse-and-format step should fail with a clear
        // error citing the unrecognised key.
        let toml = r#"
            [filesystem]
            type = "hfs+"

            [filesystem.options]
            widgetsize = 42
        "#;
        let spec = Spec::parse(toml).unwrap();
        let fs = spec.filesystem.as_ref().unwrap();
        let err = hfs_plus_format_opts(fs).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("hfs+"), "msg: {msg}");
        assert!(msg.contains("widgetsize"), "msg: {msg}");
    }

    #[test]
    fn remaining_must_be_last_partition() {
        let toml = r#"
            [image]
            size = "64MiB"
            partition_table = "gpt"

            [[partitions]]
            name = "a"
            type = "linux"
            size = "remaining"

            [[partitions]]
            name = "b"
            type = "linux"
            size = "16MiB"
        "#;
        let spec = Spec::parse(toml).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("unused.img");
        let err = build(&spec, &path).unwrap_err();
        assert!(
            matches!(&err, crate::Error::InvalidArgument(msg) if msg.contains("last partition")),
            "{err}"
        );
        assert!(!path.exists());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn partition_kind_strings() {
        use crate::part::PartitionKind;
        assert_eq!(
            parse_partition_kind("esp").unwrap(),
            PartitionKind::EfiSystem
        );
        assert_eq!(
            parse_partition_kind("linux").unwrap(),
            PartitionKind::LinuxFilesystem
        );
        assert_eq!(
            parse_partition_kind("0x83").unwrap(),
            PartitionKind::LinuxFilesystem
        );
        assert!(parse_partition_kind("nonsense").is_err());
    }

    /// End-to-end test of `source = "*.tar"` inside a bare-FS spec.
    /// The tar file is built in-memory, the spec is parsed, and the
    /// built image is re-opened to verify the tar's contents landed
    /// inside the ext4 root. Exercises `repack::Source::detect →
    /// TarArchive → populate_ext_from_source` in the spec path.
    #[cfg(all(feature = "ext", feature = "tar"))]
    #[test]
    fn build_bare_ext4_from_tar_source() {
        // Stage a tar archive in a tempfile.
        let tmp_dir = std::env::temp_dir();
        let pid = std::process::id();
        let tar_path = tmp_dir.join(format!("fstool-spec-src-{pid}.tar"));
        let _ = std::fs::remove_file(&tar_path);
        write_minimal_tar(&tar_path);

        let img = tmp_dir.join(format!("fstool-spec-tar-{pid}.img"));
        let _ = std::fs::remove_file(&img);
        let toml = format!(
            r#"
                [filesystem]
                type = "ext4"
                source = {src:?}
                block_size = 4096
            "#,
            src = tar_path.to_string_lossy(),
        );
        let spec = Spec::parse(&toml).unwrap();
        build(&spec, &img).unwrap();

        // Re-open the image and confirm the tar entries are present
        // under root.
        let mut dev = crate::block::FileBackend::open(&img).unwrap();
        let ext = crate::fs::ext::Ext::open(&mut dev).unwrap();
        let entries = ext.list_inode(&mut dev, 2).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(
            names.contains(&"hello.txt"),
            "expected hello.txt in root, got {names:?}"
        );
        drop(ext);
        drop(dev);
        let _ = std::fs::remove_file(&tar_path);
        let _ = std::fs::remove_file(&img);
    }

    /// `[filesystem.options]` reaches ext's `apply_options`: an autogrow
    /// build starts minimal and grows with its source tree instead of
    /// taking the planned size, and the result reopens as autogrow.
    #[cfg(feature = "ext")]
    #[test]
    fn build_bare_ext4_autogrow_from_options_table() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir(&src).unwrap();
        // ~3 MiB of incompressible-ish data across several files.
        for i in 0..6u32 {
            let body: Vec<u8> = (0..512 * 1024u32)
                .map(|j| (j.wrapping_mul(2_654_435_761).wrapping_add(i) >> 13) as u8)
                .collect();
            std::fs::write(src.join(format!("f{i}.bin")), body).unwrap();
        }
        let img = dir.path().join("grow.ext4");
        let toml = format!(
            r#"
                [filesystem]
                type = "ext4"
                source = {src:?}

                [filesystem.options]
                autogrow = true
                block_size = 4096
            "#,
            src = src.to_string_lossy(),
        );
        let spec = Spec::parse(&toml).unwrap();
        build(&spec, &img).unwrap();

        let len = std::fs::metadata(&img).unwrap().len();
        assert!(len >= 3 << 20, "image too small to hold its data: {len}");
        assert!(len < 16 << 20, "image did not start minimal: {len}");
        let mut dev = crate::block::FileBackend::open(&img).unwrap();
        let ext = crate::fs::ext::Ext::open(&mut dev).unwrap();
        assert!(ext.is_autogrow());
        assert_eq!(ext.sb.block_size(), 4096);
        let names: Vec<String> = ext
            .list_inode(&mut dev, 2)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(names.iter().any(|n| n == "f5.bin"), "{names:?}");
    }

    /// Unknown ext keys in `[filesystem.options]` are rejected rather
    /// than silently ignored.
    #[cfg(feature = "ext")]
    #[test]
    fn ext_options_table_rejects_unknown_keys() {
        let toml = r#"
            [filesystem]
            type = "ext4"

            [filesystem.options]
            widgetsize = 42
        "#;
        let spec = Spec::parse(toml).unwrap();
        let fs = spec.filesystem.as_ref().unwrap();
        let err = ext_format_opts(fs, FsKind::Ext4, 1024, None).unwrap_err();
        assert!(err.to_string().contains("widgetsize"), "{err}");
    }

    /// Same idea, but the source is an *existing ext4 image* instead
    /// of a tar archive. Goes through `repack::Source::detect →
    /// Image → AnyFs walker → copy_into_ext`.
    #[cfg(feature = "ext")]
    #[test]
    fn build_bare_ext4_from_existing_image_source() {
        let tmp_dir = std::env::temp_dir();
        let pid = std::process::id();
        let donor = tmp_dir.join(format!("fstool-spec-donor-{pid}.img"));
        let dst = tmp_dir.join(format!("fstool-spec-img-{pid}.img"));
        let _ = std::fs::remove_file(&donor);
        let _ = std::fs::remove_file(&dst);

        // Build the donor with `fstool` itself: a 4 MiB ext4 image
        // with one file at /greeting.txt.
        {
            let host_src = tmp_dir.join(format!("fstool-spec-donor-src-{pid}"));
            let _ = std::fs::remove_dir_all(&host_src);
            std::fs::create_dir_all(&host_src).unwrap();
            std::fs::write(host_src.join("greeting.txt"), b"hi from donor\n").unwrap();
            let mut plan = crate::fs::ext::BuildPlan::new(4096, crate::fs::ext::FsKind::Ext4);
            plan.scan_host_path(&host_src).unwrap();
            let opts = plan.to_format_opts();
            let sz = opts.blocks_count as u64 * opts.block_size as u64;
            let mut d = crate::block::FileBackend::create(&donor, sz).unwrap();
            let mut e = crate::fs::ext::Ext::format_with(&mut d, &opts).unwrap();
            e.populate_from_host_dir(&mut d, 2, &host_src).unwrap();
            e.flush(&mut d).unwrap();
            d.sync().unwrap();
            let _ = std::fs::remove_dir_all(&host_src);
        }

        let toml = format!(
            r#"
                [filesystem]
                type = "ext4"
                source = {src:?}
                block_size = 4096
            "#,
            src = donor.to_string_lossy(),
        );
        let spec = Spec::parse(&toml).unwrap();
        build(&spec, &dst).unwrap();

        let mut dev = crate::block::FileBackend::open(&dst).unwrap();
        let ext = crate::fs::ext::Ext::open(&mut dev).unwrap();
        let entries = ext.list_inode(&mut dev, 2).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(
            names.contains(&"greeting.txt"),
            "expected greeting.txt in root, got {names:?}"
        );
        drop(ext);
        drop(dev);
        let _ = std::fs::remove_file(&donor);
        let _ = std::fs::remove_file(&dst);
    }

    /// Build a minimal ustar archive at `path` with one regular file
    /// `hello.txt` containing `"hi\n"`. Hand-rolled so the test
    /// doesn't depend on host `tar`.
    #[cfg(all(feature = "ext", feature = "tar"))]
    fn write_minimal_tar(path: &std::path::Path) {
        use std::io::Write;
        // 512-byte ustar header + one 512-byte body block + two
        // 512-byte zero terminators.
        let mut hdr = [0u8; 512];
        let name = b"hello.txt";
        hdr[..name.len()].copy_from_slice(name);
        // mode = 0644 (NUL-terminated octal in 8 bytes)
        hdr[100..107].copy_from_slice(b"0000644");
        // uid / gid
        hdr[108..115].copy_from_slice(b"0000000");
        hdr[116..123].copy_from_slice(b"0000000");
        // size = 3 (octal "0000003")
        hdr[124..135].copy_from_slice(b"00000000003");
        // mtime = 0
        hdr[136..147].copy_from_slice(b"00000000000");
        // typeflag = '0' (regular)
        hdr[156] = b'0';
        // magic + version
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        // checksum: spaces first, then octal sum.
        for b in &mut hdr[148..156] {
            *b = b' ';
        }
        let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
        let cksum = format!("{sum:06o}\0 ");
        hdr[148..148 + cksum.len()].copy_from_slice(cksum.as_bytes());

        let body = b"hi\n";
        let mut body_block = [0u8; 512];
        body_block[..body.len()].copy_from_slice(body);

        let mut f = std::fs::File::create(path).unwrap();
        f.write_all(&hdr).unwrap();
        f.write_all(&body_block).unwrap();
        f.write_all(&[0u8; 1024]).unwrap();
    }
}
