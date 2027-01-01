//! Source handling shared by image, directory, tar and layered repacks.
//! Keep mounted sources and resolved layers alive across the sizing and
//! writing passes. Only a streaming archive needs to be opened twice.

use std::path::Path;

use fstool::analyze::Analysis;
use fstool::block::{BlockDevice, CreateOpts, imageops::VolumeLayout};
use fstool::format_opts::OptionMap;
use fstool::inspect::AnyFs;
use fstool::merge::MergeModel;
use fstool::repack::{RepackSink, Source};
use fstool::{Error, Result};

pub(super) enum Input<'a> {
    Single(&'a Source),
    Layers(&'a MergeModel, &'a [Source]),
    Image(&'a mut AnyFs, &'a mut dyn BlockDevice),
}

impl Input<'_> {
    fn default_type(&self) -> &'static str {
        match self {
            Self::Image(fs, _) if fs.kind_string() != "tar" => fs.kind_string(),
            _ => "ext4",
        }
    }

    fn capacity(&self) -> u64 {
        match self {
            // Archives do not reserve free space. Their encoded length
            // can include padding and is rarely sector-aligned.
            #[cfg(feature = "archive")]
            Self::Image(AnyFs::Archive(..), _) => 0,
            Self::Image(fs, _)
                if matches!(fs.kind_string(), "tar" | "grf" | "squashfs" | "cramfs") =>
            {
                0
            }
            Self::Image(_, dev) => dev.total_size(),
            _ => 0,
        }
    }

    fn walk(&mut self, sink: &mut dyn RepackSink) -> Result<()> {
        match self {
            Self::Image(fs, dev) => fstool::repack::walk_anyfs(fs, *dev, sink),
            Self::Single(src) => fstool::repack::walk_source_into_sink(src, sink),
            Self::Layers(model, layers) => model.walk_into_sink(layers, sink),
        }
    }

    fn analyze(&mut self, block_size: u32) -> Result<Analysis> {
        let analysis = match self {
            Self::Image(fs, dev) => fstool::analyze::analyze_fs(fs, *dev, block_size)?,
            Self::Single(src) => fstool::analyze::analyze_source(src, block_size)?,
            Self::Layers(model, _) => model.analysis(block_size),
        };
        fstool::repack::set_total(
            analysis.files + analysis.dirs + analysis.symlinks + analysis.devices,
            analysis.total_file_bytes,
        );
        Ok(analysis)
    }

    fn plan(&mut self, plan: &mut dyn fstool::fs::FsSizePlan) -> Result<u64> {
        fstool::analyze::plan_size_with(plan, |sink| self.walk(sink))
    }
}

pub(super) struct RepackArgs<'a> {
    pub srcs: &'a [Source],
    pub dst: &'a Path,
    pub size_arg: Option<&'a str>,
    pub shrink: bool,
    pub fs_type_override: Option<&'a str>,
    #[cfg_attr(not(feature = "ext"), allow(dead_code))]
    pub block_size: u32,
    pub options: &'a [String],
    pub force: bool,
    pub create_opts: &'a CreateOpts,
}

pub(super) fn repack_cmd(args: RepackArgs<'_>, volumes: &mut VolumeLayout) -> Result<()> {
    let is_device = fstool::block::file::is_block_device(args.dst);
    super::require_force_for_device(args.dst, is_device, args.force)?;
    let mut bag = OptionMap::new();
    for option in args.options {
        bag.merge_cli(option)?;
    }
    let requested = args
        .fs_type_override
        .map(str::to_ascii_lowercase)
        .or_else(|| super::repack_output_type(args.dst));
    if let Some(name) = &requested {
        super::require_fs_feature("repack", name)?;
    }

    let write = |input: Input<'_>| {
        let kind = requested.as_deref().unwrap_or_else(|| input.default_type());
        if requested.is_none() {
            super::require_fs_feature("repack", kind)?;
        }
        let output = Output {
            output: args.dst,
            size: args.size_arg,
            create_opts: args.create_opts,
            is_device,
            volumes,
            // A repack password unlocks the source only.
            password: None,
            shrink: Some(args.shrink),
        };
        match kind {
            #[cfg(feature = "tar")]
            "tar" => output.tar(input, bag),
            #[cfg(feature = "ext")]
            "ext2" | "ext3" | "ext4" => {
                let block_size = bag.take_u32("block_size")?.unwrap_or(args.block_size);
                output.ext(input, kind, block_size, bag)
            }
            #[cfg(feature = "fat")]
            "fat12" | "fat16" | "fat32" | "vfat" => output.fat(input, kind, bag),
            _ => output.factory(kind, Some(input), bag),
        }
    };

    match args.srcs {
        [] => Err(Error::InvalidArgument(
            "repack: at least one source is required".into(),
        )),
        [Source::Image(target)] => fstool::inspect::with_repack_source(target, |dev, replayed| {
            if replayed {
                super::note_recovered_view(target);
            }
            let mut fs = AnyFs::open_with_password(dev, target.password.as_deref())?;
            write(Input::Image(&mut fs, dev))
        }),
        [src @ Source::TarArchive { .. }] => write(Input::Single(src)),
        [Source::Layered(layers)] => write(Input::Layers(&MergeModel::build(layers)?, layers)),
        // A single directory also uses the merged model. Its literal
        // whiteout names survive unless the caller supplied a stack.
        layers => write(Input::Layers(&MergeModel::build(layers)?, layers)),
    }
}

/// Both CLI commands use one catalogue for filesystem-specific options,
/// device sizing, writer selection, final truncation and split volumes.
pub(super) struct Output<'a> {
    pub output: &'a Path,
    pub size: Option<&'a str>,
    pub create_opts: &'a CreateOpts,
    pub is_device: bool,
    pub volumes: &'a mut VolumeLayout,
    #[cfg_attr(not(feature = "archive"), allow(dead_code))]
    pub password: Option<&'a str>,
    /// None for create, Some(--shrink) for repack.
    pub shrink: Option<bool>,
}

impl Output<'_> {
    #[cfg(feature = "tar")]
    fn tar(self, mut input: Input<'_>, bag: OptionMap) -> Result<()> {
        let dst = self.output;
        let create_opts = self.create_opts;
        if self.size.is_some() {
            return Err(Error::InvalidArgument(
                "repack: --size cannot be used for streaming tar output".into(),
            ));
        }
        if create_opts.max_size.is_some() {
            return Err(Error::InvalidArgument(
                "repack: --max-size limits image capacity and cannot be used for streaming tar output".into(),
            ));
        }
        if create_opts.encrypt.is_some()
            || create_opts.backing.is_some()
            || fstool::block::is_qcow2_path(dst)
            || fstool::block::is_sparse_image_path(dst)
        {
            return Err(Error::Unsupported(
                "repack: streaming tar output cannot use --encrypt, --backing or an image container".into(),
            ));
        }
        if !bag.is_empty() {
            return Err(Error::InvalidArgument(
                "repack: streaming tar output does not accept -O options".into(),
            ));
        }
        let file = std::fs::File::create(dst)?;
        let buffered: Box<dyn std::io::Write> =
            Box::new(std::io::BufWriter::with_capacity(64 * 1024, file));
        let inner = match super::tar_output_codec(dst) {
            Some(algo) => fstool::compression::make_writer(algo, buffered)?,
            None => buffered,
        };
        let mut sink = fstool::repack::TarStreamSink::new(inner);
        input.walk(&mut sink)?;
        sink.finish()?;
        eprintln!(
            "repacked to tar ({} bytes before compression)",
            sink.bytes_written()
        );
        Ok(())
    }

    #[cfg(feature = "ext")]
    fn ext(self, mut input: Input<'_>, kind: &str, block_size: u32, bag: OptionMap) -> Result<()> {
        use fstool::fs::ext::{Ext, FsKind};
        if super::repack_growing_ext(
            kind,
            block_size,
            &bag,
            self.output,
            self.size,
            self.create_opts,
            |sink| input.walk(sink),
        )? {
            return Ok(());
        }
        let fs_kind = match kind {
            "ext2" => FsKind::Ext2,
            "ext3" => FsKind::Ext3,
            _ => FsKind::Ext4,
        };
        let mut opts = input.analyze(block_size)?.ext_format_opts(fs_kind);
        opts.sparse = true;
        let mut opts = super::ext_format_opts_with(kind, opts, bag)?;
        opts.prezeroed = self.create_opts.is_prezeroed(self.output);
        let minimum = u64::from(opts.blocks_count) * u64::from(opts.block_size);
        let bytes = self.capacity(&input, minimum)?;
        if bytes > minimum {
            let max = u32::try_from(bytes / u64::from(opts.block_size)).unwrap_or(u32::MAX);
            opts.blocks_count = (max / 8) * 8;
            let by_density =
                (u64::from(opts.blocks_count) * u64::from(opts.block_size) / 16_384) as u32;
            opts.inodes_count = opts.inodes_count.max(by_density);
        }
        let mut dev = self.create_device(kind, bytes)?;
        let mut fs = Ext::format_with(dev.as_mut(), &opts)?;
        input.walk(&mut fstool::repack::FsSink::new_ext(&mut fs, dev.as_mut()))?;
        fs.flush(dev.as_mut())?;
        dev.sync()?;
        eprintln!("repacked to {kind} ({bytes} bytes)");
        Ok(())
    }

    #[cfg(feature = "fat")]
    fn fat(self, mut input: Input<'_>, kind: &str, mut bag: OptionMap) -> Result<()> {
        use fstool::fs::fat::{Fat32, FatFormatOpts, FatKind, FatSizePlan, parse_fat_kind};
        let mut opts = FatFormatOpts::default();
        opts.kind = parse_fat_kind(kind)?;
        opts.volume_label = super::fat32_label_bytes(
            &bag.take_str("volume_label")
                .unwrap_or_else(|| "REPACKED".into()),
        );
        opts.apply_options(&mut bag)?;
        bag.check_empty(kind)?;
        let minimum = if (self.size.is_none() && !self.is_device)
            || (opts.kind != FatKind::Fat32 && opts.root_entries.is_none())
        {
            let mut plan = FatSizePlan::for_options(&opts);
            let bytes = input.plan(&mut plan)?;
            opts.root_entries = plan.root_entries();
            bytes
        } else {
            0
        };
        let bytes = self.capacity(&input, minimum)?;
        opts.total_sectors = (bytes / 512).try_into().map_err(|_| {
            Error::InvalidArgument("repack: FAT size doesn't fit in a u32 sector count".into())
        })?;
        let kind = opts.kind.as_str();
        let mut dev = self.create_device(kind, bytes)?;
        let mut fs = Fat32::format(dev.as_mut(), &opts)?;
        input.walk(&mut fstool::repack::FsSink::new(&mut fs, dev.as_mut()).lossy())?;
        fs.flush(dev.as_mut())?;
        dev.sync()?;
        eprintln!("repacked to {kind} ({bytes} bytes)");
        Ok(())
    }

    #[cfg(any(feature = "ext", feature = "fat"))]
    fn capacity(&self, input: &Input<'_>, minimum: u64) -> Result<u64> {
        if self.is_device {
            return Ok(fstool::block::FileBackend::open(self.output)?.total_size());
        }
        match self.size {
            Some(s) => fstool::spec::parse_size(s),
            None if self.shrink == Some(false) => Ok(minimum.max(input.capacity())),
            None => Ok(minimum),
        }
    }

    fn create_device(&self, label: &str, bytes: u64) -> Result<Box<dyn BlockDevice>> {
        fstool::repack::phase(&format!(
            "formatting {label} destination ({}) …",
            super::human_size(bytes)
        ));
        fstool::block::create_image(self.output, bytes, self.create_opts)
    }

    pub(super) fn factory(
        self,
        fs_type: &str,
        source: Option<Input<'_>>,
        opts: OptionMap,
    ) -> Result<()> {
        let repack = self.shrink.is_some();
        let _ = (&source, &opts);
        #[cfg(any(feature = "archive", feature = "udf"))]
        let is_device = self.is_device;
        #[cfg(feature = "archive")]
        let (password, create_opts, output) = (self.password, self.create_opts, self.output);
        match fs_type {
            #[cfg(feature = "exfat")]
            "exfat" => self.via_factory::<fstool::fs::exfat::Exfat>(
                "exfat",
                source,
                opts,
                |o, m| o.apply_options(m),
                16 << 20,
            ),
            #[cfg(feature = "hfs-plus")]
            "hfs+" | "hfsplus" => self.via_factory::<fstool::fs::hfs_plus::HfsPlus>(
                "hfs+",
                source,
                opts,
                |o, m| o.apply_options(m),
                1 << 20,
            ),
            #[cfg(feature = "hfs")]
            "hfs" => self.via_factory::<fstool::fs::hfs::Hfs>(
                "hfs",
                source,
                opts,
                |o: &mut fstool::fs::hfs::HfsFormatOpts, m| {
                    if let Some(s) = m.take_str("volume_label") {
                        o.volume_name = s;
                    }
                    if let Some(b) = m.take_u32("block_size")? {
                        o.block_size = Some(b);
                    }
                    Ok(())
                },
                1 << 20,
            ),
            #[cfg(feature = "affs")]
            "affs" | "ffs" | "ofs" => self.via_factory::<fstool::fs::affs::Affs>(
                "affs",
                source,
                opts,
                |o: &mut fstool::fs::affs::AffsFormatOpts, m| {
                    match fs_type {
                        "ofs" => o.ffs = false,
                        "ffs" => o.ffs = true,
                        _ => {}
                    }
                    if let Some(s) = m.take_str("volume_label") {
                        o.volume_name = s;
                    }
                    if let Some(t) = m.take_str("fstype") {
                        match t.to_ascii_lowercase().as_str() {
                            "ffs" => o.ffs = true,
                            "ofs" => o.ffs = false,
                            other => {
                                return Err(fstool::Error::InvalidArgument(format!(
                                    "affs: unknown fstype {other:?} (use ffs|ofs)"
                                )));
                            }
                        }
                    }
                    if let Some(b) = m.take_bool("intl")? {
                        o.intl = b;
                    }
                    Ok(())
                },
                1 << 20,
            ),
            #[cfg(feature = "littlefs")]
            "littlefs" | "lfs" => self.via_factory::<fstool::fs::littlefs::LittleFs>(
                "littlefs",
                source,
                opts,
                |o: &mut fstool::fs::littlefs::LittleFsFormatOpts, m| {
                    if let Some(b) = m.take_u32("block_size")? {
                        o.block_size = b;
                    }
                    if let Some(b) = m.take_u32("block_count")? {
                        o.block_count = Some(b);
                    }
                    if let Some(p) = m.take_u32("prog_size")? {
                        o.prog_size = p;
                    }
                    if let Some(v) = m.take_str("version") {
                        o.disk_version = match v.trim() {
                            "2.0" => fstool::fs::littlefs::DISK_VERSION_2_0,
                            "2.1" => fstool::fs::littlefs::DISK_VERSION_2_1,
                            other => {
                                return Err(fstool::Error::InvalidArgument(format!(
                                    "littlefs: unknown disk version {other:?} (use 2.0 or 2.1)"
                                )));
                            }
                        };
                    }
                    if let Some(n) = m.take_u32("name_max")? {
                        o.name_max = n;
                    }
                    if let Some(n) = m.take_u32("inline_max")? {
                        o.inline_max = Some(n);
                    }
                    Ok(())
                },
                1 << 20,
            ),
            #[cfg(feature = "ntfs")]
            "ntfs" => self.via_factory::<fstool::fs::ntfs::Ntfs>(
                "ntfs",
                source,
                opts,
                |o, m| o.apply_options(m),
                4 << 20,
            ),
            #[cfg(feature = "f2fs")]
            "f2fs" => self.via_factory::<fstool::fs::f2fs::F2fs>(
                "f2fs",
                source,
                opts,
                |o, m| o.apply_options(m),
                // The plan reserves all seven required main segments.
                16 << 20,
            ),
            #[cfg(feature = "squashfs")]
            "squashfs" => self.via_factory::<fstool::fs::squashfs::Squashfs>(
                "squashfs",
                source,
                opts,
                |o, m| o.apply_options(m),
                1 << 20,
            ),
            #[cfg(feature = "cramfs")]
            "cramfs" => self.via_factory::<fstool::fs::cramfs::Cramfs>(
                "cramfs",
                source,
                opts,
                |o, m| o.apply_options(m),
                1 << 20,
            ),
            #[cfg(feature = "xfs")]
            "xfs" => self.via_factory::<fstool::fs::xfs::Xfs>(
                "xfs",
                source,
                opts,
                |o, m| o.apply_options(m),
                16 << 20,
            ),
            #[cfg(feature = "iso9660")]
            "iso" | "iso9660" => self.via_factory::<fstool::fs::iso9660::Iso9660>(
                "iso9660",
                source,
                opts,
                |o, m| {
                    if repack {
                        o.volume_id = "FSTOOL".into();
                        o.application_id = "fstool".into();
                    }
                    o.apply_options(m)
                },
                1 << 20,
            ),
            #[cfg(feature = "udf")]
            "udf" => self.via_factory::<fstool::fs::udf::Udf>(
                "udf",
                source,
                opts,
                |o, m| {
                    if repack {
                        o.volume_id = "FSTOOL".into();
                        o.application_id = "fstool".into();
                    }
                    // A block device is formatted across its whole capacity.
                    o.fill_device = is_device;
                    o.apply_options(m)
                },
                1 << 20,
            ),
            #[cfg(feature = "grf")]
            "grf" => self.via_factory::<fstool::fs::grf::Grf>(
                "grf",
                source,
                opts,
                |o, m| o.apply_options(m),
                1 << 20,
            ),
            #[cfg(feature = "apfs")]
            "apfs" => self.via_factory::<fstool::fs::apfs::Apfs>(
                "apfs",
                source,
                opts,
                |o, m| o.apply_options(m),
                1 << 20,
            ),
            #[cfg(feature = "archive")]
            "zip" => self.via_factory::<fstool::fs::archive::zip::ZipFs>(
                "zip",
                source,
                opts,
                |o, m| {
                    o.password = password.map(str::to_owned);
                    o.apply_options(m)?;
                    if o.split.is_some()
                        && (is_device
                            || create_opts.encrypt.is_some()
                            || create_opts.backing.is_some()
                            || !output
                                .extension()
                                .is_some_and(|ext| ext.eq_ignore_ascii_case("zip")))
                    {
                        return Err(fstool::Error::InvalidArgument(
                            "zip: split volumes require a plain .zip file destination".into(),
                        ));
                    }
                    Ok(())
                },
                1 << 20,
            ),
            #[cfg(feature = "sevenz-write")]
            "7z" | "sevenz" => self
                .via_factory::<fstool::fs::archive::sevenz_write::SevenZWriterFs>(
                    "7z",
                    source,
                    opts,
                    |o, m| {
                        // `-O password=` in the option bag wins over `--password`.
                        o.password = password.map(str::to_owned);
                        o.apply_options(m)
                    },
                    1 << 20,
                ),
            #[cfg(feature = "archive")]
            "cpio" => self.via_factory::<fstool::fs::archive::cpio::CpioFs>(
                "cpio",
                source,
                opts,
                |o, m| o.apply_options(m),
                1 << 20,
            ),
            #[cfg(feature = "archive")]
            "ar" => self.via_factory::<fstool::fs::archive::ar::ArFs>(
                "ar",
                source,
                opts,
                |o, m| o.apply_options(m),
                1 << 20,
            ),

            other => Err(Error::InvalidArgument(if repack {
                format!("repack: unknown --fs-type {other:?}")
            } else {
                format!("create: unknown --type {other:?}")
            })),
        }
    }

    // A build with only tar, ext or FAT uses the dedicated paths above.
    #[cfg_attr(not(feature = "filesystems"), allow(dead_code))]
    fn via_factory<F: fstool::fs::FilesystemFactory>(
        self,
        label: &str,
        mut source: Option<Input<'_>>,
        mut bag: OptionMap,
        apply: impl FnOnce(&mut F::FormatOpts, &mut OptionMap) -> Result<()>,
        floor: u64,
    ) -> Result<()>
    where
        F::FormatOpts: Default,
    {
        let mut opts = F::FormatOpts::default();
        apply(&mut opts, &mut bag)?;
        bag.check_empty(label)?;
        let bytes = if self.is_device {
            fstool::block::FileBackend::open(self.output)?.total_size()
        } else if let Some(size) = self.size {
            fstool::spec::parse_size(size)?
        } else if let Some(input) = &mut source {
            // Filesystems with a size plan count exact directory slots,
            // allocation units and any format-specific metadata.
            let min = if let Some(mut plan) = F::size_plan(&opts) {
                let exact = input.plan(plan.as_mut())?;
                if self.shrink == Some(true) {
                    exact
                } else {
                    exact.max(floor)
                }
            } else {
                // Compressed and streaming formats only know their final
                // length after the last file. Truncate after flushing.
                input
                    .analyze(1024)?
                    .total_file_bytes
                    .saturating_mul(2)
                    .saturating_add(64 << 20)
                    .max(floor)
            };
            // Preserve a mounted filesystem's capacity unless shrinking.
            // Archive writers report their own final length.
            if self.shrink == Some(false)
                && !matches!(
                    label,
                    "iso9660"
                        | "udf"
                        | "squashfs"
                        | "cramfs"
                        | "grf"
                        | "zip"
                        | "7z"
                        | "cpio"
                        | "ar"
                )
            {
                let capacity = input.capacity();
                // exFAT requires complete logical sectors up to 4096 B.
                // Only round the inherited capacity, never an explicit size.
                if label == "exfat" && capacity > min {
                    capacity.checked_next_multiple_of(4096).ok_or_else(|| {
                        Error::InvalidArgument("exfat: inherited capacity overflow".into())
                    })?
                } else {
                    min.max(capacity)
                }
            } else {
                min
            }
        } else {
            // Even an empty filesystem needs its metadata and reserved
            // space. F2FS, for example, needs more than its 16 MiB floor.
            F::size_plan(&opts).map_or(floor, |plan| plan.total_size().max(floor))
        };

        let mut dev = self.create_device(label, bytes)?;
        let mut fs = F::format(dev.as_mut(), &opts)?;
        if let Some(mut input) = source {
            let mut sink = fstool::repack::FsSink::new(&mut fs, dev.as_mut());
            // Preserve the original policy for targets with limited
            // metadata support. Unsupported entries emit a warning.
            if self.shrink.is_none()
                || matches!(
                    label,
                    "exfat" | "hfs" | "affs" | "littlefs" | "zip" | "7z" | "ar"
                )
            {
                sink = sink.lossy();
            }
            input.walk(&mut sink)?;
        }
        fs.flush(dev.as_mut())?;
        dev.sync()?;
        let archive_len = fs.image_len();
        *self.volumes = F::volume_layout(&fs);
        drop(fs);
        drop(dev);
        let final_len = match archive_len {
            Some(len) if !self.is_device => {
                truncate_output_file(self.output, len, self.create_opts)?;
                len
            }
            _ => bytes,
        };
        let action = if self.shrink.is_some() {
            "repacked"
        } else {
            "formatted"
        };
        if let Some(vols) = self.volumes
            && vols.len() > 1
        {
            eprintln!(
                "{action} {final_len} bytes ({label}, {} volumes)",
                vols.len()
            );
        } else {
            eprintln!(
                "{action} {final_len} bytes ({label}{})",
                if self.is_device { ", block device" } else { "" }
            );
        }
        Ok(())
    }
}

/// Truncate an over-provisioned archive output file to its true length.
/// Only plain files can be truncated to a logical byte count.
fn truncate_output_file(
    output: &std::path::Path,
    len: u64,
    opts: &fstool::block::CreateOpts,
) -> fstool::Result<()> {
    use fstool::block::file::is_block_device;
    if opts.encrypt.is_some()
        || is_block_device(output)
        || fstool::block::is_qcow2_path(output)
        || fstool::block::is_sparse_image_path(output)
    {
        return Ok(());
    }
    let f = fstool::block::LockedFile::open(output, false)?;
    f.set_len(len)?;
    Ok(())
}
