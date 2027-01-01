//! Streaming container conversion.

use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use super::{COPY_CHUNK, open_source, same_file, write_beside};
use crate::Result;
use crate::block::BlockDevice;

/// A container kind, for a conversion target (and as reported for a
/// source).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ImageKind {
    // Append new variants at the end to preserve public numeric discriminants.
    /// Bare sectors in a file.
    Raw,
    /// Apple UDIF (`.dmg`); the format is [`ConvertOptions::udif`]'s.
    Udif,
    /// Apple `.sparseimage`.
    SparseImage,
    /// Apple `.sparsebundle` (a directory).
    SparseBundle,
    /// qcow2.
    Qcow2,
    /// Any other source container fstool reads (LUKS, DiskCopy, split
    /// archives, …). Not a valid target.
    Other,
    /// Android sparse image. An explicit target uses 4096-byte blocks.
    AndroidSparse,
    /// Standalone VMware hosted sparse disk.
    Vmdk,
    /// Standalone Microsoft VHDX.
    Vhdx,
}

impl ImageKind {
    /// The target kind a destination's extension names: `.dmg` → UDIF,
    /// `.sparseimage`, `.sparsebundle`, `.vmdk`, `.vhdx`, `.qcow2` / `.qcow` / `.q2`, and
    /// anything else raw.
    pub fn from_extension(path: &Path) -> Self {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("vmdk") => Self::Vmdk,
            Some("vhdx") => Self::Vhdx,
            Some("dmg") => Self::Udif,
            Some("sparseimage") => Self::SparseImage,
            Some("sparsebundle") => Self::SparseBundle,
            Some("qcow2" | "qcow" | "q2") => Self::Qcow2,
            _ => Self::Raw,
        }
    }

    /// The kind of an existing image, by content.
    pub fn detect(path: &Path) -> Result<Self> {
        if let Some(kind) = crate::block::virtual_disk::detect(path)? {
            return Ok(kind);
        }
        if crate::block::android::probe(path)? {
            return Ok(Self::AndroidSparse);
        }
        #[cfg(feature = "sparse-image")]
        {
            if crate::block::SparseBundleBackend::probe(path)? {
                return Ok(Self::SparseBundle);
            }
            if crate::block::SparseImageBackend::probe(path)? {
                return Ok(Self::SparseImage);
            }
        }
        if super::is_udif(path)? {
            return Ok(Self::Udif);
        }
        #[cfg(feature = "dmg")]
        if crate::block::dmg::probe_encrypted(path)? {
            return Ok(Self::Other);
        }
        #[cfg(feature = "qcow2")]
        if crate::block::Qcow2Backend::probe(path)? {
            return Ok(Self::Qcow2);
        }
        Ok(if path.is_file() {
            // Raw, or a container fstool unwraps (LUKS, DiskCopy, …).
            let mut dev = crate::block::FileBackend::open_read_only(path)?;
            let mut head = [0u8; 6];
            let n = dev.total_size().min(6) as usize;
            dev.read_at(0, &mut head[..n])?;
            if &head == b"LUKS\xba\xbe" {
                Self::Other
            } else {
                Self::Raw
            }
        } else {
            Self::Other
        })
    }

    /// A short name (`"raw"`, `"udif"`, …).
    pub fn name(self) -> &'static str {
        match self {
            Self::Vmdk => "vmdk",
            Self::Vhdx => "vhdx",
            Self::AndroidSparse => "android-sparse",
            Self::Raw => "raw",
            Self::Udif => "udif",
            Self::SparseImage => "sparseimage",
            Self::SparseBundle => "sparsebundle",
            Self::Qcow2 => "qcow2",
            Self::Other => "other",
        }
    }
}

impl std::str::FromStr for ImageKind {
    type Err = crate::Error;
    fn from_str(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "raw" => Ok(Self::Raw),
            "qcow2" | "qcow" => Ok(Self::Qcow2),
            "sparseimage" => Ok(Self::SparseImage),
            "sparsebundle" => Ok(Self::SparseBundle),
            "udif" | "dmg" => Ok(Self::Udif),
            "vmdk" => Ok(Self::Vmdk),
            "vhdx" => Ok(Self::Vhdx),
            "android-sparse" => Ok(Self::AndroidSparse),
            _ => Err(crate::Error::InvalidArgument(format!(
                "unknown conversion target {value:?}"
            ))),
        }
    }
}

/// What a conversion does with the source's UDIF resources other than
/// the ones the writer regenerates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum ResourcePolicy {
    /// Carry them into a UDIF target. A target that cannot hold them (raw,
    /// sparse, qcow2, UDRW) is refused when there are any, rather than
    /// losing them silently.
    #[default]
    Keep,
    /// Drop them.
    Drop,
}

/// Resource types a re-encoding never carries over: `blkx` is rebuilt,
/// and `cSum` holds checksums of the old encoding. (`plst` is kept.)
#[cfg(feature = "dmg")]
const REGENERATED: [&str; 2] = [crate::block::dmg::BLKX_RESOURCE, "cSum"];

/// Options for [`convert_image`]. Construct with `Default` and assign.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ConvertOptions {
    /// Target kind; `None` takes it from the destination's extension
    /// ([`ImageKind::from_extension`]).
    pub target: Option<ImageKind>,
    /// Logical output capacity in bytes. Defaults to the source size.
    /// A larger value appends zeros without changing any partitions or
    /// filesystems. A smaller value is rejected.
    pub size: Option<u64>,
    /// Maximum logical capacity, checked before creating any output.
    pub max_size: Option<u64>,
    /// Cluster size in bytes for qcow2 output. Zero selects 64 KiB.
    pub cluster_size: u32,
    /// Compress qcow2 output while reading the source. The pair is
    /// (codec, level), where 0 selects deflate and 1 selects zstd.
    /// Deflate levels range from 1 through 9. Zstd uses the codec default.
    pub qcow2_compression: Option<(u8, u8)>,
    /// UDIF writer options for a UDIF target. Default: the writer's
    /// defaults (UDZO, CRC-32) with [`UdifLayout::Auto`].
    ///
    /// [`UdifLayout::Auto`]: crate::block::dmg::UdifLayout::Auto
    #[cfg(feature = "dmg-write")]
    pub udif: crate::block::dmg::UdifWriteOptions,
    /// For a UDIF source and UDIF target: reproduce the source's `blkx`
    /// map (names, IDs, block descriptors, free-space regions) instead of
    /// `udif.layout`. Default true.
    pub preserve_layout: bool,
    /// The source's other UDIF resources. Default [`ResourcePolicy::Keep`].
    pub resources: ResourcePolicy,
    /// Band size for a sparse target; 0 = hdiutil's default.
    pub sparse_band_size: u64,
    /// Passphrase for an encrypted source (LUKS, encrypted qcow2,
    /// `encrcdsa` `.dmg`). Encrypted sources are refused without one.
    pub password: Option<String>,
    /// What may be dropped from a UDIF source (its code signature, a
    /// legacy resource fork). Default: refuse.
    #[cfg(feature = "dmg")]
    pub policy: crate::block::dmg::UdifRewritePolicy,
}

impl Default for ConvertOptions {
    fn default() -> Self {
        Self {
            target: None,
            size: None,
            max_size: None,
            cluster_size: 0,
            qcow2_compression: None,
            #[cfg(feature = "dmg-write")]
            udif: crate::block::dmg::UdifWriteOptions {
                layout: crate::block::dmg::UdifLayout::Auto,
                ..Default::default()
            },
            preserve_layout: true,
            resources: ResourcePolicy::Keep,
            sparse_band_size: 0,
            password: None,
            #[cfg(feature = "dmg")]
            policy: Default::default(),
        }
    }
}

/// What [`convert_image`] did.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ConvertReport {
    /// The source's kind.
    pub source: ImageKind,
    /// The target's kind.
    pub target: ImageKind,
    /// Logical bytes written, including any zero extension.
    pub bytes: u64,
    /// Source resource types dropped (regenerated ones, or all of them
    /// under [`ResourcePolicy::Drop`]).
    pub dropped_resources: Vec<String>,
    /// The UDIF writer's summary, for a UDIF target.
    #[cfg(feature = "dmg-write")]
    pub udif: Option<crate::block::dmg::UdifSummary>,
}

/// Refuse to convert an image onto itself or a qcow2 backing file.
/// Shared by [`convert_image`], spec builds and the CLI.
/// Use a fresh destination, as an unrelated image could depend on an
/// existing destination and qcow2 records no links to children.
pub fn check_conversion_paths(src: &Path, dst: &Path) -> Result<()> {
    if !dst.try_exists()? {
        return Ok(());
    }
    if same_file(src, dst) {
        return Err(crate::Error::InvalidArgument(
            "source and destination are the same file".into(),
        ));
    }
    #[cfg(feature = "qcow2")]
    if src.is_file() && crate::block::Qcow2Backend::probe(src)? {
        for ancestor in crate::block::Qcow2Backend::backing_chain(src)? {
            if same_file(&ancestor, dst) {
                return Err(crate::Error::InvalidArgument(format!(
                    "{} is a backing file of {}. Choose a fresh destination",
                    dst.display(),
                    src.display()
                )));
            }
        }
    }
    Ok(())
}

/// Convert the image at `src` into a new image at `dst`, streaming its
/// logical sectors through [`BlockDevice`] — no filesystem is read or
/// rebuilt, so this works the same for partitioned disks, bare volumes
/// and unknown contents.
///
/// For a qcow2 overlay, conversion flattens the whole backing chain
/// into an independent image. Close all writers and settle any external
/// ext journal first. The journal lives outside the logical sectors.
/// Choose a fresh destination outside the backing chain.
///
/// Any readable source (raw, UDIF of any readable format — segmented
/// too —, sparse, qcow2, LUKS / encrypted `.dmg` with
/// [`ConvertOptions::password`]) converts to any writable target (raw,
/// UDIF in any writable format, `.sparseimage`, `.sparsebundle`, qcow2,
/// VMDK monolithicSparse, dynamic VHDX, Android sparse). Select
/// [`ImageKind::AndroidSparse`] explicitly, or use [`crate::block::android::pack`]
/// for a custom block size.
/// Every logical sector is reproduced; all-zero runs stay holes in sparse
/// targets. From a partitioned UDIF to UDIF the `blkx` map is preserved
/// (see [`ConvertOptions::preserve_layout`]); other resources follow
/// [`ConvertOptions::resources`]. A code-signed source follows
/// [`ConvertOptions::policy`] — the output is never signed.
///
/// The output is built in a hidden sibling of `dst` and renamed over it
/// only once complete: on failure `dst`, if it existed, is untouched.
pub fn convert_image(src: &Path, dst: &Path, opts: &ConvertOptions) -> Result<ConvertReport> {
    convert_image_with_progress(src, dst, opts, |_, _| true)
}

/// Like [`convert_image`], calling `progress(done, total)` at the start
/// and as logical sectors are consumed, including skipped holes. Return
/// false to stop with [`crate::Error::Cancelled`] and discard the staged
/// output. The final call is before publication, so wait for a successful
/// result before using the output.
///
/// ```no_run
/// use fstool::block::imageops::convert_image_with_progress;
/// let report = convert_image_with_progress("disk.raw".as_ref(),
///     "disk.qcow2".as_ref(), &Default::default(), |done, total| {
///         eprintln!("{done}/{total}");
///         true
///     })?;
/// # Ok::<(), fstool::Error>(())
/// ```
pub fn convert_image_with_progress(
    src: &Path,
    dst: &Path,
    opts: &ConvertOptions,
    mut progress: impl FnMut(u64, u64) -> bool,
) -> Result<ConvertReport> {
    check_conversion_paths(src, dst)?;
    if crate::block::file::is_block_device(dst) {
        return Err(crate::Error::InvalidArgument(
            "convert: the destination must be an image file, not a block device".into(),
        ));
    }
    let target = opts
        .target
        .unwrap_or_else(|| ImageKind::from_extension(dst));
    if opts.qcow2_compression.is_some() && target != ImageKind::Qcow2 {
        return Err(crate::Error::InvalidArgument(
            "convert: qcow2 compression requires a qcow2 destination".into(),
        ));
    }
    let source = ImageKind::detect(src)?;
    #[cfg_attr(not(feature = "dmg"), allow(unused_mut))]
    let mut dropped: Vec<String> = Vec::new();

    // The source's UDIF metadata: layout and resources to carry.
    #[cfg(feature = "dmg")]
    let src_info = if source == ImageKind::Udif {
        let info = crate::block::dmg::inspect_udif(src)?;
        opts.policy.check(&info, "converting")?;
        Some(info)
    } else {
        None
    };
    #[cfg(feature = "dmg")]
    let carried: Vec<crate::block::dmg::UdifResource> = match &src_info {
        Some(info) => {
            let mut keep = Vec::new();
            for r in &info.resources.entries {
                let regenerated = REGENERATED.contains(&r.kind.as_str());
                if regenerated || opts.resources == ResourcePolicy::Drop {
                    if !regenerated && !dropped.contains(&r.kind) {
                        dropped.push(r.kind.clone());
                    }
                    continue;
                }
                keep.push(r.clone());
            }
            keep
        }
        None => Vec::new(),
    };
    #[cfg(feature = "dmg")]
    {
        // A target with nowhere to put them must not lose them silently.
        // (`plst` is hdiutil's constant boilerplate, not content.)
        let can_hold = target == ImageKind::Udif && {
            #[cfg(feature = "dmg-write")]
            {
                opts.udif.format != crate::block::dmg::UdifFormat::Udrw
            }
            #[cfg(not(feature = "dmg-write"))]
            {
                false
            }
        };
        let content: Vec<&str> = carried
            .iter()
            .filter(|r| r.kind != "plst")
            .map(|r| r.kind.as_str())
            .collect();
        if !can_hold && !content.is_empty() {
            return Err(crate::Error::InvalidArgument(format!(
                "convert: the source carries UDIF resources ({}) that a {} target cannot hold; \
                 set ResourcePolicy::Drop (CLI: --drop-resources) to discard them",
                content.join(", "),
                target.name()
            )));
        }
    }

    let mut dev = open_source(src, opts.password.as_deref())?;
    let original = dev.total_size();
    let total = opts.size.unwrap_or(original);
    if total < original {
        return Err(crate::Error::InvalidArgument(format!(
            "convert: requested size {total} is smaller than source's {original} bytes, use repack --shrink instead"
        )));
    }
    if let Some(max) = opts.max_size
        && total > max
    {
        return Err(crate::Error::InvalidArgument(format!(
            "convert: logical size {total} exceeds the growth limit of {max} bytes"
        )));
    }

    if total > original {
        dev = Box::new(ExtendedSource {
            source: dev,
            original,
            total,
            pos: 0,
        });
    }

    #[allow(unused_mut)]
    let mut report = ConvertReport {
        source,
        target,
        bytes: total,
        dropped_resources: dropped,
        #[cfg(feature = "dmg-write")]
        udif: None,
    };

    let mut tick = |done| {
        if progress(done, total) {
            Ok(())
        } else {
            Err(crate::Error::Cancelled {
                operation: "convert",
            })
        }
    };
    tick(0)?;
    match target {
        ImageKind::Udif => {
            #[cfg(feature = "dmg-write")]
            {
                use crate::block::dmg::{UdifFormat, write_udif_observed};
                let mut wo = opts.udif.clone();
                #[cfg(feature = "dmg")]
                if let Some(info) = &src_info {
                    if opts.preserve_layout {
                        wo.layout = super::resize::layout_of(
                            info,
                            (total > original).then_some(total / 512),
                        )?;
                        if let crate::block::dmg::UdifLayout::WholeDevice = wo.layout
                            && let Some(b) = info.blkx.first()
                            && !b.name.is_empty()
                        {
                            wo.partition_name = b.name.clone();
                        }
                    }
                    if wo.format != UdifFormat::Udrw {
                        let mut res = wo.resources.clone();
                        for r in &carried {
                            if res.get(&r.kind, r.id).is_none() {
                                res.entries.push(r.clone());
                            }
                        }
                        wo.resources = res;
                    }
                }
                wo.validate()?;
                let summary = write_beside(dst, target, |tmp| {
                    let f = std::fs::File::create(tmp)?;
                    let (f, summary) = write_udif_observed(dev.as_mut(), f, &wo, &mut tick)?;
                    f.sync_all()?;
                    Ok(summary)
                })?;
                report.udif = Some(summary);
            }
            #[cfg(not(feature = "dmg-write"))]
            return Err(crate::Error::Unsupported(
                "convert: writing UDIF needs the `dmg-write` feature".into(),
            ));
        }
        ImageKind::Raw | ImageKind::SparseImage | ImageKind::SparseBundle | ImageKind::Qcow2 => {
            let co = crate::block::CreateOpts {
                sparse_band_size: opts.sparse_band_size,
                max_size: opts.max_size,
                cluster_size: opts.cluster_size,
                ..Default::default()
            };
            write_beside(dst, target, |tmp| {
                #[cfg(feature = "qcow2")]
                if let Some((codec, level)) = opts.qcow2_compression {
                    let cs = if opts.cluster_size == 0 {
                        65536
                    } else {
                        opts.cluster_size
                    };
                    crate::block::qcow2::compress::write_reserved(
                        dev.as_mut(),
                        tmp,
                        cs,
                        codec,
                        level,
                        &mut tick,
                    )?;
                    return Ok(());
                }
                let mut out = crate::block::host::create_image_as(tmp, total, &co, target)?;
                copy_device(dev.as_mut(), out.as_mut(), total, true, |done, _| {
                    done == 0 || tick(done).is_ok()
                })?;
                out.sync()?;
                Ok(())
            })?;
        }
        ImageKind::Vmdk => {
            #[cfg(feature = "vmdk")]
            super::write_regular(dst, |tmp| {
                crate::block::vmdk::write(dev.as_mut(), tmp, dst, &mut tick)
            })?;
            #[cfg(not(feature = "vmdk"))]
            return Err(crate::Error::Unsupported(
                "convert: writing VMDK needs the `vmdk` feature".into(),
            ));
        }
        ImageKind::Vhdx => {
            #[cfg(feature = "vhdx")]
            super::write_regular(dst, |tmp| {
                crate::block::vhdx::write(dev.as_mut(), tmp, &mut tick)
            })?;
            #[cfg(not(feature = "vhdx"))]
            return Err(crate::Error::Unsupported(
                "convert: writing VHDX needs the `vhdx` feature".into(),
            ));
        }
        ImageKind::AndroidSparse => {
            super::write_regular(dst, |tmp| {
                crate::block::android::write(dev.as_mut(), tmp, 4096, &mut tick)
            })?;
        }
        ImageKind::Other => {
            return Err(crate::Error::InvalidArgument(
                "convert: ImageKind::Other is not a conversion target".into(),
            ));
        }
    }
    Ok(report)
}

/// Read-only logical source with a zero tail. All writers, including
/// compressed and streaming ones, see the requested capacity from the
/// outset. Never allocate or read the extension just to provide zeros.
struct ExtendedSource {
    source: Box<dyn BlockDevice>,
    original: u64,
    total: u64,
    pos: u64,
}

impl Read for ExtendedSource {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let len = (self.total - self.pos).min(bytes.len() as u64) as usize;
        let n = self.original.saturating_sub(self.pos).min(len as u64) as usize;
        if n > 0 {
            self.source
                .read_at(self.pos, &mut bytes[..n])
                .map_err(io::Error::other)?;
        }
        bytes[n..len].fill(0);
        self.pos += len as u64;
        Ok(len)
    }
}

impl Seek for ExtendedSource {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let pos = match from {
            SeekFrom::Start(pos) => i128::from(pos),
            SeekFrom::Current(n) => i128::from(self.pos) + i128::from(n),
            SeekFrom::End(n) => i128::from(self.total) + i128::from(n),
        };
        if !(0..=i128::from(self.total)).contains(&pos) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.pos = pos as u64;
        Ok(self.pos)
    }
}

impl Write for ExtendedSource {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::PermissionDenied.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl BlockDevice for ExtendedSource {
    fn total_size(&self) -> u64 {
        self.total
    }

    fn block_size(&self) -> u32 {
        self.source.block_size()
    }

    fn next_data_range(&mut self, offset: u64) -> Result<Option<std::ops::Range<u64>>> {
        if offset >= self.original {
            return Ok(None);
        }
        self.source.next_data_range(offset)
    }

    fn sync(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Copy all source sectors and zero-extend to `size` bytes on an already
/// open device. The destination must have room for `size` bytes. Bytes
/// beyond that point are left alone. Only set `prezeroed` when the entire
/// destination range already reads as zeros. In particular, an overlay
/// may inherit nonzero sectors from its backing image.
///
/// The callback receives (bytes processed, size), including holes and
/// zero-extension. Return false to stop with [`crate::Error::Cancelled`].
/// This low-level operation leaves a partial copy on error. The caller
/// owns the device and must sync it. For file publication use
/// [`convert_image`] or [`super::write_image`].
///
/// ```
/// use fstool::block::{BlockDevice, MemoryBackend, imageops::copy_device};
/// let mut source = MemoryBackend::from_bytes(vec![1, 2, 3]);
/// let mut output = MemoryBackend::from_bytes(vec![42; 6]);
/// copy_device(&mut source, &mut output, 5, false, |_, _| true)?;
/// assert_eq!(output.as_slice(), &[1, 2, 3, 0, 0, 42]);
/// # Ok::<(), fstool::Error>(())
/// ```
pub fn copy_device(
    src: &mut dyn BlockDevice,
    dst: &mut dyn BlockDevice,
    size: u64,
    prezeroed: bool,
    mut progress: impl FnMut(u64, u64) -> bool,
) -> Result<()> {
    let total = src.total_size();
    if size < total || size > dst.total_size() {
        return Err(crate::Error::InvalidArgument(format!(
            "convert: {total} bytes of input cannot be copied to {size} bytes on a {}-byte device",
            dst.total_size()
        )));
    }
    let mut tick = |n| {
        if progress(n, size) {
            Ok(())
        } else {
            Err(crate::Error::Cancelled {
                operation: "convert",
            })
        }
    };
    tick(0)?;
    let mut buf = vec![0u8; COPY_CHUNK];
    let mut off = 0;
    while off < size {
        let range = if off < total {
            src.next_data_range(off)?
        } else {
            None
        };
        if let Some(r) = &range
            && (r.start < off || r.is_empty() || r.end > total)
        {
            return Err(crate::Error::InvalidImage(
                "convert: invalid source data range".into(),
            ));
        }
        // Gaps read as zeros. On existing media and overlays overwrite
        // those bytes explicitly. Bound each call for cancellation.
        let start = range.as_ref().map_or(size, |r| r.start);
        if off < start && prezeroed {
            off = start;
            tick(off)?;
        }
        while off < start {
            let n = (start - off).min(COPY_CHUNK as u64);
            dst.zero_range(off, n)?;
            off += n;
            tick(off)?;
        }
        let Some(range) = range else { break };
        while off < range.end {
            let n = (range.end - off).min(buf.len() as u64) as usize;
            let chunk = &mut buf[..n];
            src.read_at(off, chunk)?;
            if prezeroed {
                write_nonzero(chunk, |pos, data| dst.write_at(off + pos as u64, data))?;
            } else if chunk.chunks(ZERO_GRAIN).all(is_zero) {
                dst.zero_range(off, n as u64)?;
            } else {
                dst.write_at(off, chunk)?;
            }
            off += n as u64;
            tick(off)?;
        }
    }
    Ok(())
}

const ZERO_GRAIN: usize = 4096;

fn is_zero(bytes: &[u8]) -> bool {
    static ZERO: [u8; ZERO_GRAIN] = [0; ZERO_GRAIN];
    bytes == &ZERO[..bytes.len()]
}

/// Write each contiguous run of nonzero grains once. The destination
/// must be fresh and zero-filled, including any short trailing grain.
pub(crate) fn write_nonzero(
    chunk: &[u8],
    mut write: impl FnMut(usize, &[u8]) -> Result<()>,
) -> Result<()> {
    let mut start = None;
    for (i, grain) in chunk.chunks(ZERO_GRAIN).enumerate() {
        let pos = i * ZERO_GRAIN;
        if !is_zero(grain) {
            start.get_or_insert(pos);
        } else if let Some(from) = start.take() {
            write(from, &chunk[from..pos])?;
        }
    }
    if let Some(from) = start {
        write(from, &chunk[from..])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;
    use crate::block::test_util::Counting;

    /// Zero grains inside a chunk are not written; adjacent non-zero
    /// grains go out as one write; the copy is exact.
    #[test]
    fn copy_skips_zero_grains_and_coalesces_data() {
        let total = COPY_CHUNK as u64 * 2 + 5000;
        let mut src = MemoryBackend::new(total);
        // Two grains of data, a zero gap, a partial grain straddling the
        // chunk boundary, and a short non-zero tail.
        src.write_at(0, &[1u8; 2 * ZERO_GRAIN]).unwrap();
        src.write_at(10 * ZERO_GRAIN as u64 + 7, &[2u8; 3]).unwrap();
        src.write_at(COPY_CHUNK as u64 - 1, &[3u8; 2]).unwrap();
        src.write_at(total - 1, &[4u8]).unwrap();
        let mut dst = Counting::new(MemoryBackend::new(total));
        copy_device(&mut src, &mut dst, total, true, |_, _| true).unwrap();
        assert_eq!(dst.inner.as_slice(), src.as_slice());
        // Runs: [0, 2 grains), grain 10, last grain of chunk 0, first
        // grain of chunk 1, last (partial) grain of the device.
        assert_eq!(dst.writes, 5);
        assert_eq!(
            dst.written_bytes,
            (2 + 1 + 1 + 1) as u64 * ZERO_GRAIN as u64 + (5000 % ZERO_GRAIN) as u64
        );
    }

    #[test]
    fn target_overrides_extension_and_round_trips() {
        let work = tempfile::tempdir().unwrap();
        let src = work.path().join("source.raw");
        let mut bytes = vec![0u8; 2 << 20];
        bytes[128..513].fill(17);
        bytes[1 << 20] = 7;
        std::fs::write(&src, &bytes).unwrap();
        for (kind, name) in [
            (ImageKind::Raw, "override.qcow2"),
            (ImageKind::Raw, "override.sparsebundle"),
            #[cfg(feature = "qcow2")]
            (ImageKind::Qcow2, "override.bin"),
            #[cfg(feature = "sparse-image")]
            (ImageKind::SparseImage, "sparse.out"),
            #[cfg(feature = "sparse-image")]
            (ImageKind::SparseBundle, "bundle.out"),
            #[cfg(feature = "dmg-write")]
            (ImageKind::Udif, "dmg.sparsebundle"),
        ] {
            let dst = work.path().join(name);
            let mut opts = ConvertOptions {
                target: Some(kind),
                max_size: Some(bytes.len() as u64),
                ..Default::default()
            };
            for _ in 0..2 {
                let report = convert_image(&src, &dst, &opts).unwrap();
                assert_eq!(report.target, kind);
                assert_eq!(ImageKind::detect(&dst).unwrap(), kind);
                let mut dev = open_source(&dst, None).unwrap();
                let mut copy = vec![0; bytes.len()];
                dev.read_at(0, &mut copy).unwrap();
                assert!(copy == bytes, "{kind:?}");
            }
            opts.max_size = Some(1024);
            let err = convert_image(&src, &dst, &opts).unwrap_err();
            assert!(err.to_string().contains("limit"), "{err}");
            assert_eq!(ImageKind::detect(&dst).unwrap(), kind);
        }
    }
}
