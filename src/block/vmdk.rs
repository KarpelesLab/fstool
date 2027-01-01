//! Single-file, uncompressed VMware hosted sparse images.
//!
//! Reading never follows paths from disk descriptors. Split extents,
//! parent chains, compressed streams and legacy COWD images are refused.
//! [`crate::block::imageops::convert_image`] can write a new standalone
//! monolithicSparse image with 64 KiB grains and redundant grain tables.

use super::{
    BlockDevice, LockedFile,
    file::{pread_exact, pwrite_all},
    virtual_disk::{Mapping, Reader},
};
use crate::{Error, Result};
use std::fs::File;
use std::path::Path;

const SECTOR: u64 = 512;
const GRAIN_SECTORS: u64 = 128;
const ENTRIES: u64 = 512;
const DESCRIPTOR_SECTORS: u64 = 20;
const REDUNDANT: u32 = 2;
const ZERO_GRAIN: u32 = 4;

/// Read-only logical disk from a monolithicSparse VMDK file.
pub type VmdkBackend = Reader<Grains>;

#[doc(hidden)]
pub struct Grains {
    directory: u64,
    directory_end: u64,
    entries: u64,
    grain: u64,
    data_start: u64,
    size: u64,
    file_len: u64,
    zero_grain: bool,
    cached: Option<u64>,
    table: Vec<u8>,
}

fn invalid() -> Error {
    Error::InvalidImage("VMDK: invalid hosted sparse geometry or out-of-bounds mapping".into())
}

fn le32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn le64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

impl VmdkBackend {
    /// Identify a VMDK header by content. Opening also validates the
    /// supported variant and its metadata.
    pub fn probe(path: impl AsRef<Path>) -> Result<bool> {
        Ok(super::virtual_disk::detect(path.as_ref())? == Some(super::imageops::ImageKind::Vmdk))
    }

    /// Read a single uncompressed `monolithicSparse` extent. Holds a
    /// shared lock for the lifetime of the disk.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self> {
        let file = LockedFile::open(path, true)?;
        let file_len = file.metadata()?.len();
        let mut h = [0; 512];
        pread_exact(&file, &mut h, 0)?;
        let flags = le32(&h, 8);
        if &h[..4] != b"KDMV"
            || !(1..=3).contains(&le32(&h, 4))
            || flags & !7 != 0
            || h[77..79] != [0, 0]
        {
            return Err(Error::Unsupported(
                "VMDK: expected a single uncompressed hosted sparse extent".into(),
            ));
        }
        if h[72] != 0 {
            return Err(Error::Unsupported(
                "VMDK: image was not closed cleanly".into(),
            ));
        }
        let sectors = le64(&h, 12);
        let grain = le64(&h, 20);
        let descriptor = le64(&h, 28);
        let descr_sectors = le64(&h, 36);
        let entries = u64::from(le32(&h, 44));
        let directory = le64(&h, 56);
        let data_start = le64(&h, 64);
        if sectors == 0
            || sectors > 1 << 32
            || !(8..=65536).contains(&grain)
            || !grain.is_power_of_two()
            || !(1..=65536).contains(&entries)
            || !entries.is_power_of_two()
            || data_start > file_len / SECTOR
            || descriptor == 0
            || !(1..=2048).contains(&descr_sectors)
            || descriptor
                .checked_add(descr_sectors)
                .is_none_or(|end| end > data_start)
        {
            return Err(invalid());
        }
        let dir_sectors = (sectors.div_ceil(entries * grain) * 4).div_ceil(SECTOR);
        let valid_directory = |start: u64| {
            start >= descriptor + descr_sectors
                && start
                    .checked_add(dir_sectors)
                    .is_some_and(|end| end <= data_start)
        };
        if !valid_directory(directory) || (flags & REDUNDANT != 0 && !valid_directory(le64(&h, 48)))
        {
            return Err(invalid());
        }
        let mut text = vec![0; (descr_sectors * SECTOR) as usize];
        pread_exact(&file, &mut text, descriptor * SECTOR)?;
        check_descriptor(&text, sectors)?;
        Ok(Reader {
            file,
            cursor: 0,
            size: sectors * SECTOR,
            sector_size: 512,
            block_bytes: grain * SECTOR,
            mapping: Grains {
                directory: directory * SECTOR,
                directory_end: (directory + dir_sectors) * SECTOR,
                entries,
                grain: grain * SECTOR,
                data_start: data_start * SECTOR,
                size: sectors * SECTOR,
                file_len,
                zero_grain: flags & ZERO_GRAIN != 0,
                cached: None,
                table: vec![0; entries as usize * 4],
            },
        })
    }
}

fn check_descriptor(raw: &[u8], sectors: u64) -> Result<()> {
    let text =
        std::str::from_utf8(raw.split(|&b| b == 0).next().unwrap()).map_err(|_| invalid())?;
    let mut parent = false;
    let mut monolithic = false;
    let mut extent = false;
    let unsupported = || {
        Error::Unsupported(
            "VMDK: only standalone monolithicSparse descriptors are supported".into(),
        )
    };
    for line in text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let mut words = line.split_ascii_whitespace();
        if matches!(words.next(), Some("RW" | "RDONLY" | "NOACCESS")) {
            if extent
                || words.next().and_then(|s| s.parse::<u64>().ok()) != Some(sectors)
                || words.next() != Some("SPARSE")
            {
                return Err(unsupported());
            }
            extent = true;
        } else if let Some((key, value)) = line.split_once('=') {
            let value = value.trim().trim_matches('"');
            match key.trim() {
                "parentCID" if !parent && value.eq_ignore_ascii_case("ffffffff") => parent = true,
                "createType" if !monolithic && value == "monolithicSparse" => monolithic = true,
                "parentCID" | "parentFileNameHint" | "createType" => return Err(unsupported()),
                _ => {}
            }
        }
    }
    if !parent || !monolithic || !extent {
        return Err(unsupported());
    }
    Ok(())
}

impl Mapping for Grains {
    fn offset(&mut self, file: &File, block: u64) -> Result<Option<u64>> {
        let index = block / self.entries;
        if self.cached != Some(index) {
            let mut g = [0; 4];
            pread_exact(file, &mut g, self.directory + index * 4)?;
            let start = u64::from(u32::from_le_bytes(g)) * SECTOR;
            if start == 0 {
                return Ok(None);
            }
            if start < self.directory_end || start + self.table.len() as u64 > self.data_start {
                return Err(invalid());
            }
            self.cached = None;
            pread_exact(file, &mut self.table, start)?;
            self.cached = Some(index);
        }
        let sector = le32(&self.table, (block % self.entries) as usize * 4);
        if sector == 0 || (sector == 1 && self.zero_grain) {
            return Ok(None);
        }
        let start = u64::from(sector) * SECTOR;
        if start < self.data_start
            || start + self.grain.min(self.size - block * self.grain) > self.file_len
        {
            return Err(invalid());
        }
        Ok(Some(start))
    }
}

pub(super) fn write(
    src: &mut dyn BlockDevice,
    path: &Path,
    output: &Path,
    mut progress: impl FnMut(u64) -> Result<()>,
) -> Result<()> {
    let size = src.total_size();
    if size == 0 || !size.is_multiple_of(SECTOR) || size > 1 << 41 {
        return Err(Error::InvalidArgument(
            "VMDK: expected a nonempty multiple of 512 bytes up to 2 TiB".into(),
        ));
    }
    let name = output
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.chars().any(|c| c.is_control() || matches!(c, '"' | '\\')))
        .ok_or_else(|| {
            Error::InvalidArgument(
                "VMDK: output needs a UTF-8 name without control characters, quotes or backslashes"
                    .into(),
            )
        })?;
    let sectors = size / SECTOR;
    let tables = sectors.div_ceil(GRAIN_SECTORS * ENTRIES);
    let dir_size = (tables * 4).div_ceil(SECTOR);
    let table_size = ENTRIES * 4 / SECTOR;
    let redundant = 1 + DESCRIPTOR_SECTORS;
    let directory = redundant + dir_size + table_size * tables;
    let overhead = (directory + dir_size + table_size * tables).next_multiple_of(GRAIN_SECTORS);
    let mut h = [0u8; 512];
    h[..4].copy_from_slice(b"KDMV");
    h[4..8].copy_from_slice(&1u32.to_le_bytes());
    h[8..12].copy_from_slice(&(1 | REDUNDANT).to_le_bytes());
    h[12..20].copy_from_slice(&sectors.to_le_bytes());
    h[20..28].copy_from_slice(&GRAIN_SECTORS.to_le_bytes());
    h[28..36].copy_from_slice(&1u64.to_le_bytes());
    h[36..44].copy_from_slice(&DESCRIPTOR_SECTORS.to_le_bytes());
    h[44..48].copy_from_slice(&(ENTRIES as u32).to_le_bytes());
    h[48..56].copy_from_slice(&redundant.to_le_bytes());
    h[56..64].copy_from_slice(&directory.to_le_bytes());
    h[64..72].copy_from_slice(&overhead.to_le_bytes());
    h[73..77].copy_from_slice(b"\n \r\n");
    let mut cid = [0; 4];
    crate::guid::fill_random(&mut cid);
    let cid = u32::from_le_bytes(cid).min(u32::MAX - 1);
    let cylinders = (sectors / (16 * 63)).max(1);
    let text = format!(
        "# Disk DescriptorFile\nversion=1\nCID={cid:08x}\nparentCID=ffffffff\ncreateType=\"monolithicSparse\"\n\nRW {sectors} SPARSE \"{name}\"\n\nddb.virtualHWVersion = \"4\"\nddb.geometry.cylinders = \"{cylinders}\"\nddb.geometry.heads = \"16\"\nddb.geometry.sectors = \"63\"\nddb.adapterType = \"ide\"\n"
    );
    if text.len() >= (DESCRIPTOR_SECTORS * SECTOR) as usize {
        return Err(invalid());
    }
    let file = LockedFile::create(path)?;
    file.set_len(overhead * SECTOR)?;
    pwrite_all(&file, &h, 0)?;
    pwrite_all(&file, text.as_bytes(), SECTOR)?;
    for dir in [redundant, directory] {
        let mut gd = vec![0; tables as usize * 4];
        for (index, entry) in gd.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            *entry = ((dir + dir_size + index as u64 * table_size) as u32).to_le_bytes();
        }
        pwrite_all(&file, &gd, dir * SECTOR)?;
    }
    let mut buf = vec![0; (GRAIN_SECTORS * SECTOR) as usize];
    let mut guest = 0;
    let mut next = overhead;
    for i in 0..tables {
        let mut table = [0u8; ENTRIES as usize * 4];
        for gte in table.as_chunks_mut::<4>().0 {
            if guest == size {
                break;
            }
            let n = (size - guest).min(buf.len() as u64) as usize;
            src.read_at(guest, &mut buf[..n])?;
            if buf[..n].iter().any(|&b| b != 0) {
                *gte = u32::try_from(next)
                    .map_err(|_| {
                        Error::Unsupported("VMDK: host extent exceeds 32-bit grain offsets".into())
                    })?
                    .to_le_bytes();
                buf[n..].fill(0);
                pwrite_all(&file, &buf, next * SECTOR)?;
                next += GRAIN_SECTORS;
            }
            guest += n as u64;
            progress(guest)?;
        }
        for dir in [redundant, directory] {
            pwrite_all(&file, &table, (dir + dir_size + i * table_size) * SECTOR)?;
        }
    }
    file.sync_all()?;
    Ok(())
}
