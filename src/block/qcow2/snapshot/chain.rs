//! Inspect external layers and rebuild a chain into a fresh output.

mod backup;
pub use backup::ChangeSet;

use std::collections::HashMap;
use std::ops::Range;
use std::path::{Path, PathBuf};

use super::{backing_path, check_source};
use crate::block::imageops::{self, ImageKind};
use crate::block::qcow2::l1l2::{COMPRESSED, COPIED, Mapping, OFFSET_MASK, ZERO};
use crate::block::qcow2::{Creation, MAX_BACKING_DEPTH, ParentDigest, Qcow2Backend, digest};
use crate::block::{BlockDevice, FileBackend, LockedFile, is_qcow2_path};
use crate::{Error, Result};

/// A member of a backing chain, starting at the requested image.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
#[non_exhaustive]
pub struct LayerInfo {
    /// Host path, resolving relative backing names against the referring image.
    pub path: PathBuf,
    /// `"qcow2"` or `"raw"`. A declared backing format takes precedence over probing.
    pub format: &'static str,
    /// Guest-visible size of this layer in bytes.
    pub virtual_size: u64,
    /// Cluster size in bytes, absent on raw images.
    pub cluster_size: Option<u64>,
    /// Backing filename exactly as stored in this layer, if any.
    pub backing_file: Option<String>,
    /// SHA-256 of the logical checkpoint, if recorded by the writer.
    /// Inspection reads the expected value without verifying its contents.
    pub parent_sha256: Option<String>,
}

struct Layer {
    info: LayerInfo,
    // Ranges that can shadow the parent, including explicit ZERO entries.
    mapped: Vec<Range<u64>>,
}

struct Chain {
    // Owns shared locks on every layer for the entire operation.
    device: Box<dyn BlockDevice>,
    layers: Vec<Layer>,
}

impl Qcow2Backend {
    /// Inspect a raw or qcow2 image and its parents, leaf first. Reads
    /// headers only. Missing files and cycles are errors. Use
    /// [`Self::verify_chain`] for allocation and journal checks.
    pub fn inspect_chain(image: impl AsRef<Path>) -> Result<Vec<LayerInfo>> {
        Ok(inspect(image.as_ref())?.0)
    }

    /// Check every layer of a closed, unencrypted external chain.
    /// Validates metadata placement, active mappings, compressed data and
    /// refcounts, and refuses pending ext recovery or attached journals.
    /// Any recorded parent SHA-256 digest is checked. Use
    /// [`Self::verify_chain_with_digest`] to require one or provide your own.
    pub fn verify_chain(image: impl AsRef<Path>) -> Result<()> {
        super::verified_chain(image.as_ref()).map(|_| ())
    }

    /// Verify the entire chain and enforce a digest policy on the leaf's
    /// immediate parent. Digest checks read the parent's entire logical disk.
    pub fn verify_chain_with_digest(
        image: impl AsRef<Path>,
        policy: ParentDigest<'_>,
    ) -> Result<()> {
        Chain::open_checked(image.as_ref(), policy).map(|_| ())
    }

    /// Build a fresh qcow2 overlay of `new_base` with the same guest bytes
    /// and virtual size as `src`. Both inputs remain unchanged. The new
    /// parent must remain available and immutable for the life of the output.
    /// All chain operations refuse existing outputs and require a host
    /// filesystem supporting hard links for atomic publication.
    pub fn rebase(
        src: impl AsRef<Path>,
        new_base: impl AsRef<Path>,
        output: impl AsRef<Path>,
    ) -> Result<()> {
        let mut src = Chain::open(src.as_ref())?;
        let base = Chain::open(new_base.as_ref())?;
        rebuild(
            &mut *src.device,
            &src.layers,
            &base.layers,
            output.as_ref(),
            Destination::Qcow2,
        )
    }

    /// Fold the active layer and its immediate parent into a fresh qcow2
    /// file. The grandparent, when present, becomes the new backing file.
    /// If there is no grandparent the result is standalone. Neither input
    /// is modified, so other branches continue to see their original data.
    pub fn merge(src: impl AsRef<Path>, output: impl AsRef<Path>) -> Result<()> {
        let mut src = Chain::open(src.as_ref())?;
        if src.layers.len() < 2 {
            return Err(Error::InvalidArgument(
                "qcow2: merge requires a parent".into(),
            ));
        }
        rebuild(
            &mut *src.device,
            &src.layers,
            &src.layers[2..],
            output.as_ref(),
            Destination::Qcow2,
        )
    }

    /// Flatten the visible guest data to a fresh, independent file.
    /// `.qcow2`, `.qcow` and `.q2` select qcow2. Other paths select raw.
    /// Existing outputs are refused, including links to an ancestor.
    pub fn export(src: impl AsRef<Path>, output: impl AsRef<Path>) -> Result<()> {
        let mut src = Chain::open(src.as_ref())?;
        let out = output.as_ref();
        rebuild(
            &mut *src.device,
            &src.layers,
            &[],
            out,
            Destination::standalone(out),
        )
    }
}

fn inspect(image: &Path) -> Result<(Vec<LayerInfo>, Vec<LockedFile>)> {
    let mut current = image.to_owned();
    let mut format = None;
    let mut result: Vec<LayerInfo> = Vec::new();
    let mut locks = Vec::new();
    loop {
        if result.len() > MAX_BACKING_DEPTH
            || result
                .iter()
                .any(|l| imageops::same_file(&l.path, &current))
        {
            return Err(Error::InvalidImage(format!(
                "qcow2: backing chain too deep or cyclic at {}",
                current.display()
            )));
        }
        let mut file = LockedFile::open(&current, true).map_err(|e| {
            Error::Io(std::io::Error::new(
                e.kind(),
                format!("{}: {e}", current.display()),
            ))
        })?;
        if !file.metadata()?.is_file() {
            return Err(Error::InvalidArgument(format!(
                "{} is not a regular file",
                current.display()
            )));
        }
        let qcow2 = match format.as_deref() {
            Some(fmt) => Qcow2Backend::backing_is_qcow2(&current, Some(fmt))?,
            None => match ImageKind::detect(&current)? {
                ImageKind::Qcow2 => true,
                ImageKind::Raw if crate::compression::detect_path(&current)?.is_none() => {
                    #[cfg(feature = "diskcopy")]
                    if crate::block::diskcopy::probe(&current)? {
                        return Err(Error::Unsupported(
                            "qcow2: convert DiskCopy to raw first".into(),
                        ));
                    }
                    false
                }
                _ => {
                    return Err(Error::Unsupported(
                        "qcow2: expected raw or qcow2 image".into(),
                    ));
                }
            },
        };
        let info = if qcow2 {
            let (header, head) = Qcow2Backend::read_header(&mut file)?;
            let name = Qcow2Backend::backing_name(&header, &head)?;
            if (name.is_none()
                && (header.backing_file_offset != 0 || header.backing_file_size != 0))
                || (name.is_some() && header.backing_file_offset < u64::from(header.header_length))
            {
                return Err(Error::InvalidImage("qcow2: incomplete backing name".into()));
            }
            format = Qcow2Backend::declared_backing_format(&header).map(str::to_owned);
            LayerInfo {
                path: current.clone(),
                format: "qcow2",
                virtual_size: header.size,
                cluster_size: Some(header.cluster_size()),
                backing_file: name,
                parent_sha256: digest::expected(&header)?,
            }
        } else {
            LayerInfo {
                path: current.clone(),
                format: "raw",
                virtual_size: file.metadata()?.len(),
                cluster_size: None,
                backing_file: None,
                parent_sha256: None,
            }
        };
        let next = info
            .backing_file
            .as_deref()
            .map(|name| Qcow2Backend::resolve_backing_path(&current, name));
        locks.push(file);
        result.push(info);
        let Some(next) = next else { break };
        current = next;
    }
    Ok((result, locks))
}

impl Chain {
    fn open(src: &Path) -> Result<Self> {
        Self::open_checked(src, ParentDigest::IfPresent)
    }

    fn open_checked(src: &Path, policy: ParentDigest<'_>) -> Result<Self> {
        let (infos, _locks) = inspect(src)?;
        let stored = infos[0].parent_sha256.as_deref();
        let expected = match policy {
            ParentDigest::Required if stored.is_none() => {
                return Err(Error::InvalidImage(
                    "qcow2: parent SHA-256 is missing".into(),
                ));
            }
            ParentDigest::Expected(hash) => {
                if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(Error::InvalidArgument(
                        "qcow2: expected 64 hexadecimal SHA-256 digits".into(),
                    ));
                }
                if infos.len() < 2 || stored.is_some_and(|s| !s.eq_ignore_ascii_case(hash)) {
                    return Err(Error::InvalidImage(
                        "qcow2: missing checkpoint or conflicting parent SHA-256".into(),
                    ));
                }
                Some(hash)
            }
            _ => None,
        };
        let mut device = None;
        let mut layers: Vec<Layer> = Vec::new();
        for info in infos {
            let (mut dev, mapped): (Box<dyn BlockDevice>, _) = if info.format == "qcow2" {
                let mut q = Qcow2Backend::open_read_only(&info.path)?;
                let ranges = q.verify_mappings()?;
                (Box::new(q), ranges)
            } else {
                let ranges = std::iter::once(0..info.virtual_size).collect();
                (Box::new(FileBackend::open_read_only(&info.path)?), ranges)
            };
            if let Some(child) = layers.last() {
                let embedded = child.info.parent_sha256.as_deref();
                let wanted = if layers.len() == 1 {
                    expected.or(embedded)
                } else {
                    embedded
                };
                if let Some(hash) = wanted {
                    let actual = imageops::to_hex(&digest::compute(&mut *dev)?);
                    if !hash.eq_ignore_ascii_case(&actual) {
                        return Err(Error::InvalidImage(format!(
                            "qcow2: parent SHA-256 mismatch for {}",
                            info.path.display()
                        )));
                    }
                }
            }
            check_source(&mut *dev, &info.path)?;
            device.get_or_insert(dev);
            layers.push(Layer { info, mapped });
        }
        Ok(Self {
            device: device.expect("inspect always yields a leaf"),
            layers,
        })
    }
}

pub(in crate::block::qcow2) fn verified_chain(
    src: &Path,
) -> Result<(Box<dyn BlockDevice>, Vec<LayerInfo>)> {
    let Chain { device, layers } = Chain::open(src)?;
    Ok((device, layers.into_iter().map(|l| l.info).collect()))
}

impl Qcow2Backend {
    /// Validate every referenced cluster and collect the guest ranges
    /// this layer can override. Skip absent L2 tables, even on huge disks.
    pub(in crate::block::qcow2) fn verify_mappings(&mut self) -> Result<Vec<Range<u64>>> {
        if self.header.nb_snapshots != 0 {
            return Err(Error::Unsupported(
                "qcow2: verification requires external snapshots only".into(),
            ));
        }
        let cs = self.cluster_size;
        let metadata = self.metadata_offsets()?;
        let mut refs: HashMap<u64, u16> = metadata.iter().map(|&off| (off, 1)).collect();
        let mut ranges: Vec<Range<u64>> = Vec::new();
        for i in 0..self.l1l2.l1.len() {
            let entry = self.l1l2.l1[i];
            if entry & !(OFFSET_MASK | COPIED) != 0 {
                return Err(Error::InvalidImage(format!(
                    "qcow2: reserved bits in L1 entry {i}"
                )));
            }
            let table = entry & OFFSET_MASK;
            if table == 0 {
                continue;
            }
            for j in 0..self.l1l2.l2_entries {
                let guest = ((i as u64) * (cs / 8) + j as u64) * cs;
                let mapping = self.l1l2.map(&mut self.file, guest)?;
                let entry = self.l1l2.l2_cache[&table].entries[j];
                let flags = OFFSET_MASK | COPIED | if self.l1l2.zero_flag { ZERO } else { 0 };
                if (entry & COMPRESSED == 0 && entry & !flags != 0)
                    || (entry & COMPRESSED != 0 && entry & COPIED != 0)
                {
                    return Err(Error::InvalidImage(format!(
                        "qcow2: reserved bits in L2 entry at guest offset {guest:#x}"
                    )));
                }
                if mapping == Mapping::Unallocated {
                    continue;
                }
                if guest < self.header.size {
                    let end = (guest + cs).min(self.header.size);
                    if let Some(prev) = ranges.last_mut()
                        && prev.end == guest
                    {
                        prev.end = end;
                    } else {
                        ranges.push(guest..end);
                    }
                }
                let (offset, len) = match mapping {
                    Mapping::Zero { host_offset: 0 } => continue,
                    Mapping::Normal(phys) | Mapping::Zero { host_offset: phys } => {
                        if !phys.is_multiple_of(cs) {
                            return Err(Error::InvalidImage(format!(
                                "qcow2: unaligned data offset {phys:#x}"
                            )));
                        }
                        (phys, cs)
                    }
                    Mapping::Compressed {
                        host_offset,
                        byte_len,
                    } => {
                        self.fill_decomp_cache(guest, host_offset, byte_len)?;
                        (host_offset, byte_len)
                    }
                    Mapping::Unallocated => unreachable!(),
                };
                if offset + len > self.file_len {
                    return Err(Error::InvalidImage(format!(
                        "qcow2: data at {offset:#x} extends past EOF"
                    )));
                }
                for cluster in offset / cs..=(offset + len - 1) / cs {
                    let host = cluster * cs;
                    if metadata.contains(&host) {
                        return Err(Error::InvalidImage(format!(
                            "qcow2: data overlaps metadata at {host:#x}"
                        )));
                    }
                    let count = refs.entry(host).or_default();
                    *count = count
                        .checked_add(1)
                        .ok_or_else(|| Error::InvalidImage("qcow2: refcount overflow".into()))?;
                }
            }
        }
        // Compare in both directions to catch leaked and missing allocations.
        let per_block = self.refcount.entries_per_block();
        for i in 0..self.refcount.table.len() {
            let block = self.refcount.table[i];
            if block == 0 {
                continue;
            }
            let counts = self.refcount.load_block(&mut self.file, block)?;
            for (j, &got) in counts.entries.iter().enumerate().filter(|(_, n)| **n != 0) {
                let offset = (i as u64 * per_block + j as u64)
                    .checked_mul(cs)
                    .ok_or_else(|| Error::InvalidImage("qcow2: refcount offset overflow".into()))?;
                if refs.remove(&offset) != Some(got) {
                    return Err(Error::InvalidImage(format!(
                        "qcow2: incorrect refcount at {offset:#x}"
                    )));
                }
            }
        }
        if let Some(offset) = refs.keys().next() {
            return Err(Error::InvalidImage(format!(
                "qcow2: missing refcount at {offset:#x}"
            )));
        }
        Ok(ranges)
    }
}

// Compare only ranges that can differ. Shared ancestors cancel all the
// way to the root, unless an intermediate layer clipped a parent's tail.
fn candidates(source: &[Layer], base: &[Layer], size: u64, cs: u64) -> Vec<Range<u64>> {
    let shared = source
        .iter()
        .rev()
        .zip(base.iter().rev())
        .take_while(|(a, b)| {
            imageops::same_file(&a.info.path, &b.info.path) && a.info.format == b.info.format
        })
        .count();
    // A shorter intermediate layer can hide inherited data only up to
    // the common ancestor's size. Newly exposed holes already read zero.
    let shared_end = source
        .get(source.len() - shared)
        .map_or(0, |layer| size.min(layer.info.virtual_size));
    let source = &source[..source.len() - shared];
    let base = &base[..base.len() - shared];
    let mut ranges: Vec<_> = source
        .iter()
        .chain(base)
        .flat_map(|l| l.mapped.iter().cloned())
        .collect();
    if shared != 0 {
        let cutoff = |layers: &[Layer]| {
            layers
                .iter()
                .fold(shared_end, |n, l| n.min(l.info.virtual_size))
        };
        let a = cutoff(source);
        let b = cutoff(base);
        if a != b {
            ranges.push(a.min(b)..a.max(b));
        }
    }
    ranges.sort_unstable_by_key(|r| r.start);
    let mut merged: Vec<Range<u64>> = Vec::new();
    for range in ranges {
        if range.start >= size {
            break;
        }
        let start = range.start / cs * cs;
        let end = (range.end.min(size) - 1) / cs * cs + cs;
        if let Some(prev) = merged.last_mut()
            && prev.end >= start
        {
            prev.end = prev.end.max(end.min(size));
        } else {
            merged.push(start..end.min(size));
        }
    }
    merged
}

enum Destination {
    Raw,
    Qcow2,
    DigestBackup,
}

impl Destination {
    fn standalone(path: &Path) -> Self {
        if is_qcow2_path(path) {
            Self::Qcow2
        } else {
            Self::Raw
        }
    }
}

fn rebuild(
    source: &mut dyn BlockDevice,
    layers: &[Layer],
    base: &[Layer],
    output: &Path,
    destination: Destination,
) -> Result<()> {
    let size = source.total_size();
    let cs = layers[0].info.cluster_size.unwrap_or(65536);
    let ranges = candidates(layers, base, size, cs);
    imageops::write_new(output, |tmp| {
        let mut out: Box<dyn BlockDevice> = if matches!(destination, Destination::Raw) {
            Box::new(FileBackend::create(tmp, size)?)
        } else if let Some(parent) = base.first() {
            let name = backing_path(&parent.info.path, output)?;
            let mode = match destination {
                Destination::DigestBackup => Creation::DigestBackup,
                _ => Creation::Truncate,
            };
            Box::new(Qcow2Backend::create_full(
                tmp,
                size,
                cs as u32,
                Some((&name, Some(parent.info.format))),
                None,
                mode,
            )?)
        } else {
            Box::new(Qcow2Backend::create(tmp, size, cs as u32)?)
        };
        let mut data = vec![0; cs as usize];
        let mut prior = vec![0; cs as usize];
        for range in ranges {
            let mut at = range.start;
            while at < range.end {
                let len = (range.end - at).min(cs) as usize;
                let data = &mut data[..len];
                source.read_at(at, data)?;
                if !base.is_empty() {
                    out.read_at(at, &mut prior[..len])?;
                }
                if data != &prior[..len] {
                    if data.iter().all(|&b| b == 0) {
                        out.zero_range(at, len as u64)?;
                    } else {
                        out.write_at(at, data)?;
                    }
                }
                at += len as u64;
            }
        }
        out.sync()
    })
}
