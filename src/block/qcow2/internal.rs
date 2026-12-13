//! Offline qcow2 internal snapshots. The inactive L1 table is an alternate
//! read-only guest address space, including when there are shared L2 tables.
//! See <https://www.qemu.org/docs/master/interop/qcow2.html#snapshots>.

use super::{
    BlockDevice, Header, L1L2, LockedFile, Qcow2Backend, header, l1l2::OFFSET_MASK, snapshot,
};
use crate::block::{FileBackend, imageops, is_qcow2_path};
use crate::{Error, Result};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

mod create;

/// Disk and timing metadata of a qcow2 internal snapshot. Offsets refer
/// to the container. Saved VM state is never part of the guest disk.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
#[non_exhaustive]
pub struct InternalSnapshot {
    /// Snapshot ID as stored by QEMU.
    pub id: String,
    /// Snapshot name. QEMU may allow more than one with the same name.
    pub name: String,
    /// Size of this saved disk in bytes, possibly different from today's size.
    pub virtual_size: u64,
    /// Time of creation, in seconds since the Unix epoch.
    pub date_sec: u32,
    /// Nanoseconds within the second of creation.
    pub date_nsec: u32,
    /// Virtual machine clock at creation, in nanoseconds.
    pub vm_clock_nsec: u64,
    /// Saved machine state in bytes. Zero for disk-only snapshots.
    pub vm_state_size: u64,
    /// Saved instruction count if instruction counting was active.
    pub icount: Option<u64>,
    /// Physical byte offset of the saved L1 table.
    pub l1_table_offset: u64,
    /// Number of entries in the saved L1 table.
    pub l1_size: u32,
}

impl Qcow2Backend {
    /// Read snapshot metadata without opening backing files or decrypting data.
    pub fn internal_snapshots(image: impl AsRef<Path>) -> Result<Vec<InternalSnapshot>> {
        let mut file = LockedFile::open(image, true)?;
        let (header, _) = Self::read_header(&mut file)?;
        parse(&mut file, &header)
    }

    /// Open the disk saved under a unique name or ID, including its backing
    /// chain. The returned device allows only reads. Use [`Self::open_read_only`]
    /// for the active disk. Requires an unencrypted image.
    pub fn open_internal_snapshot(image: impl AsRef<Path>, selector: &str) -> Result<Self> {
        let mut disk = Self::open_read_only(image)?;
        let mut found = parse(&mut disk.file, &disk.header)?
            .into_iter()
            .filter(|s| s.id == selector || s.name == selector);
        let saved = found.next().ok_or_else(|| {
            Error::InvalidArgument(format!("qcow2: no internal snapshot matching {selector:?}"))
        })?;
        if selector.is_empty() || found.next().is_some() {
            return Err(Error::InvalidArgument(format!(
                "qcow2: supply a unique, nonempty internal snapshot ID or name ({selector:?})"
            )));
        }
        disk.header.size = saved.virtual_size;
        disk.header.l1_table_offset = saved.l1_table_offset;
        disk.header.l1_size = saved.l1_size;
        disk.l1l2 = L1L2::load(&mut disk.file, &disk.header)?;
        Ok(disk)
    }

    /// Export one saved disk, without machine state, to a **new** standalone
    /// qcow2 (`.qcow2`, `.qcow` or `.q2`) or raw (other suffixes) image.
    pub fn export_internal_snapshot(
        image: impl AsRef<Path>,
        selector: &str,
        output: impl AsRef<Path>,
    ) -> Result<()> {
        let mut disk = Self::open_internal_snapshot(image.as_ref(), selector)?;
        snapshot::check_source(&mut disk, image.as_ref())?;
        let output = output.as_ref();
        let size = disk.total_size();
        let cs = disk.cluster_size;
        imageops::write_new(output, |tmp| {
            let mut dest: Box<dyn BlockDevice> = if is_qcow2_path(output) {
                Box::new(Self::create(tmp, size, cs as u32)?)
            } else {
                Box::new(FileBackend::create(tmp, size)?)
            };
            let mut data = vec![0; cs as usize];
            let mut at = 0;
            let span = cs * disk.header.l2_entries_per_cluster();
            while at < size {
                // Skip entire absent L2 tables beyond the backing image.
                if at >= disk.backing_size()
                    && disk.l1l2.l1[(at / span) as usize] & OFFSET_MASK == 0
                {
                    at = (at / span + 1) * span;
                    continue;
                }
                let n = (size - at).min(cs) as usize;
                disk.read_at(at, &mut data[..n])?;
                if data[..n].iter().any(|&v| v != 0) {
                    dest.write_at(at, &data[..n])?;
                }
                at += n as u64;
            }
            dest.sync()
        })
    }
}

fn invalid() -> Error {
    Error::InvalidImage("qcow2: malformed or oversized internal snapshot table".into())
}

fn parse(file: &mut File, header: &Header) -> Result<Vec<InternalSnapshot>> {
    // Bound both the number of allocations and their aggregate size. Skip
    // unknown future extra fields rather than allocating based on their size.
    const MAX_SNAPSHOTS: u32 = 65536;
    const MAX_TABLE_BYTES: u64 = 128 << 20;
    if header.nb_snapshots == 0 {
        return Ok(Vec::new());
    }
    let cs = header.cluster_size();
    let first = header.snapshots_offset;
    let len = file.metadata()?.len();
    if header.nb_snapshots > MAX_SNAPSHOTS
        || first < cs
        || !first.is_multiple_of(cs)
        || first
            .checked_add(u64::from(header.nb_snapshots) * 40)
            .is_none_or(|end| end > len)
    {
        return Err(invalid());
    }
    let limit = len.min(first.saturating_add(MAX_TABLE_BYTES));
    let mut result = Vec::new();
    let mut at = first;
    for _ in 0..header.nb_snapshots {
        let mut raw = [0; 40];
        file.seek(SeekFrom::Start(at))?;
        file.read_exact(&mut raw)?;
        let l1_table_offset = u64::from_be_bytes(raw[..8].try_into().unwrap());
        let l1_size = u32::from_be_bytes(raw[8..12].try_into().unwrap());
        let id_len = u16::from_be_bytes(raw[12..14].try_into().unwrap());
        let name_len = u16::from_be_bytes(raw[14..16].try_into().unwrap());
        let date_sec = u32::from_be_bytes(raw[16..20].try_into().unwrap());
        let date_nsec = u32::from_be_bytes(raw[20..24].try_into().unwrap());
        let vm_clock_nsec = u64::from_be_bytes(raw[24..32].try_into().unwrap());
        let state = u32::from_be_bytes(raw[32..36].try_into().unwrap());
        let extra = u32::from_be_bytes(raw[36..40].try_into().unwrap());
        let names = at.checked_add(40 + u64::from(extra)).ok_or_else(invalid)?;
        let end = names
            .checked_add(u64::from(id_len) + u64::from(name_len))
            .ok_or_else(invalid)?;
        if end > limit || (header.version >= 3 && extra < 16) || date_nsec >= 1_000_000_000 {
            return Err(invalid());
        }

        let mut data = [0u8; 24];
        file.read_exact(&mut data[..extra.min(24) as usize])?;
        let vm_state_size = if extra >= 8 {
            u64::from_be_bytes(data[..8].try_into().unwrap())
        } else {
            u64::from(state)
        };
        let virtual_size = if extra >= 16 {
            u64::from_be_bytes(data[8..16].try_into().unwrap())
        } else {
            header.size
        };
        let icount = (extra >= 24)
            .then(|| u64::from_be_bytes(data[16..24].try_into().unwrap()))
            .filter(|&i| i != u64::MAX);
        let l1_bytes = u64::from(l1_size) * 8;
        if l1_bytes > header::MAX_L1_BYTES
            || u64::from(l1_size) < virtual_size.div_ceil(cs * header.l2_entries_per_cluster())
            || (l1_size != 0 && l1_table_offset < cs)
            || !l1_table_offset.is_multiple_of(cs)
            || l1_table_offset
                .checked_add(l1_bytes)
                .is_none_or(|end| end > len)
        {
            return Err(invalid());
        }
        file.seek(SeekFrom::Start(names))?;
        let mut read_text = |n: u16| -> Result<String> {
            let mut text = vec![0; usize::from(n)];
            file.read_exact(&mut text)?;
            String::from_utf8(text)
                .map_err(|_| Error::Unsupported("qcow2: non-UTF-8 snapshot name or ID".into()))
        };
        result.push(InternalSnapshot {
            id: read_text(id_len)?,
            name: read_text(name_len)?,
            virtual_size,
            date_sec,
            date_nsec,
            vm_clock_nsec,
            vm_state_size,
            icount,
            l1_table_offset,
            l1_size,
        });
        at = end.checked_next_multiple_of(8).ok_or_else(invalid)?;
    }
    Ok(result)
}
