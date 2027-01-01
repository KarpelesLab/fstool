//! Hyper-V VHDX disks. Reads standalone fixed and dynamic images with a
//! clean log. The conversion writer creates dynamic standalone images.
//! See [MS-VHDX](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-vhdx/89270f3c-94c9-4363-a678-92b1ca7990a0).

use super::{
    BlockDevice, LockedFile,
    file::{pread_exact, pwrite_all},
    virtual_disk::{Mapping, Reader},
};
use crate::{Error, Result, crc::crc32c};
use std::fs::File;
use std::ops::Range;
use std::path::Path;
use uuid::Uuid;

const MIB: u64 = 1 << 20;
const PAGE: u64 = 65536;
const MAX_SIZE: u64 = 64 << 40;
const BAT: u128 = 0x2dc27766_f623_4200_9d64_115e9bfd4a08;
const METADATA: u128 = 0x8b7ca206_4790_4b9a_b8fe_575f050f886e;
const PARAMETERS: u128 = 0xcaa16737_fa36_4d43_b3b6_33f0aa44e76b;
const DISK_SIZE: u128 = 0x2fa54224_cd1b_4876_b211_5dbed83bf4b8;
const DISK_ID: u128 = 0xbeca12ab_b2e6_4523_93ef_c309e000c746;
const LOGICAL_SECTOR: u128 = 0x8141bf1d_a96f_4709_ba47_f233a8faab5f;
const PHYSICAL_SECTOR: u128 = 0xcda348c7_445d_4471_9cc9_e9885251c556;
const PARENT_LOCATOR: u128 = 0xa8d35f2d_b30b_454d_abf7_d3d84834ab0c;

/// Read-only logical disk from a fixed or dynamic VHDX image.
pub type VhdxBackend = Reader<Payloads>;

#[doc(hidden)]
pub struct Payloads {
    bat: u64,
    block: u64,
    ratio: u64,
    file_len: u64,
    reserved: Vec<Range<u64>>,
}

fn invalid() -> Error {
    Error::InvalidImage("VHDX: invalid header, metadata, region or block mapping".into())
}

fn le16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(buf[off..off + 2].try_into().unwrap())
}
fn le32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}
fn le64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}
fn guid(buf: &[u8]) -> u128 {
    Uuid::from_bytes_le(buf[..16].try_into().unwrap()).as_u128()
}

fn checked_page(file: &File, idx: u64, magic: &[u8; 4], len: usize) -> Result<Option<Vec<u8>>> {
    let mut buf = vec![0; len];
    pread_exact(file, &mut buf, idx * PAGE)?;
    let expected = le32(&buf, 4);
    buf[4..8].fill(0);
    Ok((&buf[..4] == magic && crc32c(&buf) == expected).then_some(buf))
}

fn region(offset: u64, len: u64, file_len: u64, used: &mut Vec<Range<u64>>) -> Result<Range<u64>> {
    let end = offset.checked_add(len).ok_or_else(invalid)?;
    if offset < MIB
        || !offset.is_multiple_of(MIB)
        || len == 0
        || !len.is_multiple_of(MIB)
        || end > file_len
        || used.iter().any(|r| r.start < end && offset < r.end)
    {
        return Err(invalid());
    }
    used.push(offset..end);
    Ok(offset..end)
}

impl VhdxBackend {
    /// Identify a VHDX header by content. Opening also validates the
    /// supported variant and its metadata.
    pub fn probe(path: impl AsRef<Path>) -> Result<bool> {
        Ok(super::virtual_disk::detect(path.as_ref())? == Some(super::imageops::ImageKind::Vhdx))
    }

    /// Open a standalone VHDX read-only. Validates header and region table
    /// checksums, chooses the newest valid header, and refuses log replay.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self> {
        let file = LockedFile::open(path, true)?;
        let file_len = file.metadata()?.len();
        let mut id = [0; 8];
        pread_exact(&file, &mut id, 0)?;
        if &id != b"vhdxfile" {
            return Err(invalid());
        }
        let a = checked_page(&file, 1, b"head", 4096)?;
        let b = checked_page(&file, 2, b"head", 4096)?;
        let h = match (a, b) {
            (Some(a), Some(b)) => match le64(&a, 8).cmp(&le64(&b, 8)) {
                std::cmp::Ordering::Greater => a,
                std::cmp::Ordering::Less => b,
                std::cmp::Ordering::Equal if a == b => a,
                _ => return Err(invalid()),
            },
            (Some(h), None) | (None, Some(h)) => h,
            _ => return Err(invalid()),
        };
        if le16(&h, 66) != 1 || le16(&h, 64) != 0 || h[48..64] != [0; 16] {
            return Err(Error::Unsupported(
                "VHDX: unsupported version or log replay required".into(),
            ));
        }
        let mut used = Vec::new();
        region(le64(&h, 72), u64::from(le32(&h, 68)), file_len, &mut used)?;
        let a = checked_page(&file, 3, b"regi", PAGE as usize)?;
        let b = checked_page(&file, 4, b"regi", PAGE as usize)?;
        if a.is_some() && b.is_some() && a != b {
            return Err(invalid());
        }
        let table = a.or(b).ok_or_else(invalid)?;
        let count = le32(&table, 8) as usize;
        if count > 2047 {
            return Err(invalid());
        }
        let mut bat = None;
        let mut metadata = None;
        for row in table[16..].as_chunks::<32>().0.iter().take(count) {
            let r = region(le64(row, 16), u64::from(le32(row, 24)), file_len, &mut used)?;
            match guid(row) {
                BAT if bat.is_none() => bat = Some(r),
                METADATA if metadata.is_none() => metadata = Some(r),
                BAT | METADATA => return Err(invalid()),
                _ if le32(row, 28) & 1 != 0 => {
                    return Err(Error::Unsupported("VHDX: unknown required region".into()));
                }
                _ => {}
            }
        }
        let bat = bat.ok_or_else(invalid)?;
        let metadata = metadata.ok_or_else(invalid)?;
        let (size, sector_size, block) = geometry(&file, metadata)?;
        // Each 1 MiB bitmap describes 2^23 sectors. Standalone disks
        // reserve a bitmap slot between chunks but not after the last.
        let ratio = (1 << 23) * u64::from(sector_size) / block;
        let count = size.div_ceil(block);
        if (count + (count - 1) / ratio) * 8 > bat.end - bat.start {
            return Err(invalid());
        }
        Ok(Reader {
            file,
            size,
            sector_size,
            block_bytes: block,
            cursor: 0,
            mapping: Payloads {
                bat: bat.start,
                block,
                ratio,
                file_len,
                reserved: used,
            },
        })
    }
}

fn geometry(file: &File, metadata: Range<u64>) -> Result<(u64, u32, u64)> {
    let mut head = vec![0; PAGE as usize];
    pread_exact(file, &mut head, metadata.start)?;
    let count = usize::from(le16(&head, 10));
    if &head[..8] != b"metadata" || count > 2047 {
        return Err(invalid());
    }
    let mut block = None;
    let mut size = None;
    let mut sector = None;
    let mut physical = None;
    let mut id = false;
    let mut spans: Vec<Range<u64>> = Vec::new();
    for row in head[32..].as_chunks::<32>().0.iter().take(count) {
        let offset = u64::from(le32(row, 16));
        let len = u64::from(le32(row, 20));
        let end = offset + len;
        if offset < PAGE
            || end > metadata.end - metadata.start
            || spans.iter().any(|r| r.start < end && offset < r.end)
        {
            return Err(invalid());
        }
        spans.push(offset..end);
        let mut data = [0; 16];
        pread_exact(
            file,
            &mut data[..len.min(16) as usize],
            metadata.start + offset,
        )?;
        match guid(row) {
            PARAMETERS if block.is_none() && len == 8 => {
                if le32(&data, 4) & !1 != 0 {
                    return Err(Error::Unsupported(
                        "VHDX: differencing disks or unknown file flags".into(),
                    ));
                }
                block = Some(u64::from(le32(&data, 0)));
            }
            DISK_SIZE if size.is_none() && len == 8 => size = Some(le64(&data, 0)),
            LOGICAL_SECTOR if sector.is_none() && len == 4 => sector = Some(le32(&data, 0)),
            PHYSICAL_SECTOR if physical.is_none() && len == 4 => physical = Some(le32(&data, 0)),
            DISK_ID if !id && len == 16 => id = true,
            PARAMETERS | DISK_SIZE | LOGICAL_SECTOR | PHYSICAL_SECTOR | DISK_ID => {
                return Err(invalid());
            }
            PARENT_LOCATOR => return Err(Error::Unsupported("VHDX: differencing disk".into())),
            _ if le32(row, 24) & 4 != 0 => {
                return Err(Error::Unsupported("VHDX: unknown required metadata".into()));
            }
            _ => {}
        }
    }
    let block = block.ok_or_else(invalid)?;
    let size = size.ok_or_else(invalid)?;
    let sector = sector.ok_or_else(invalid)?;
    if !id
        || !matches!(sector, 512 | 4096)
        || !matches!(physical, Some(512 | 4096))
        || !block.is_power_of_two()
        || !(MIB..=256 * MIB).contains(&block)
        || !(1..=MAX_SIZE).contains(&size)
        || !size.is_multiple_of(u64::from(sector))
    {
        return Err(invalid());
    }
    Ok((size, sector, block))
}

impl Mapping for Payloads {
    fn offset(&mut self, file: &File, block: u64) -> Result<Option<u64>> {
        let index = block + block / self.ratio;
        let mut buf = [0; 8];
        pread_exact(file, &mut buf, self.bat + index * 8)?;
        let entry = u64::from_le_bytes(buf);
        if entry & 0xffff8 != 0 {
            return Err(invalid());
        }
        match entry & 7 {
            // Not present, undefined, zero and unmapped all read as zeros
            // on a standalone VHDX. Never expose discarded host bytes.
            0..=3 => Ok(None),
            6 => {
                let start = entry & !(MIB - 1);
                let end = start.checked_add(self.block).ok_or_else(invalid)?;
                if start < MIB
                    || end > self.file_len
                    || self.reserved.iter().any(|r| r.start < end && start < r.end)
                {
                    return Err(invalid());
                }
                Ok(Some(start))
            }
            _ => Err(invalid()),
        }
    }
}

fn checksum(page: &mut [u8]) {
    page[4..8].fill(0);
    let sum = crc32c(page);
    page[4..8].copy_from_slice(&sum.to_le_bytes());
}

pub(super) fn write(
    src: &mut dyn BlockDevice,
    path: &Path,
    mut progress: impl FnMut(u64) -> Result<()>,
) -> Result<()> {
    let size = src.total_size();
    if !(1..=MAX_SIZE).contains(&size) || !size.is_multiple_of(512) {
        return Err(Error::InvalidArgument(
            "VHDX: expected a nonempty multiple of 512 bytes up to 64 TiB".into(),
        ));
    }
    let sector: u32 = if src.block_size() == 4096 && size.is_multiple_of(4096) {
        4096
    } else {
        512
    };
    let block = 2 * MIB;
    let count = size.div_ceil(block);
    let ratio = (1 << 23) * u64::from(sector) / block;
    let bat_bytes = ((count + (count - 1) / ratio) * 8).next_multiple_of(MIB);
    let metadata = 2 * MIB + bat_bytes;
    let mut next = metadata + MIB;
    let file = LockedFile::create(path)?;
    file.set_len(next)?;
    pwrite_all(&file, b"vhdxfilef\0s\0t\0o\0o\0l\0", 0)?;
    let mut h = [0u8; 4096];
    h[..4].copy_from_slice(b"head");
    h[16..32].copy_from_slice(&crate::guid::new_v4().to_bytes_le());
    h[32..48].copy_from_slice(&crate::guid::new_v4().to_bytes_le());
    h[66..68].copy_from_slice(&1u16.to_le_bytes());
    h[68..72].copy_from_slice(&(MIB as u32).to_le_bytes());
    h[72..80].copy_from_slice(&MIB.to_le_bytes());
    for sequence in [1u64, 2] {
        h[8..16].copy_from_slice(&sequence.to_le_bytes());
        checksum(&mut h);
        pwrite_all(&file, &h, sequence * PAGE)?;
    }

    let mut page = vec![0; PAGE as usize];
    page[..4].copy_from_slice(b"regi");
    page[8..12].copy_from_slice(&2u32.to_le_bytes());
    for (row, (id, offset, length)) in page[16..]
        .as_chunks_mut::<32>()
        .0
        .iter_mut()
        .zip([(BAT, 2 * MIB, bat_bytes), (METADATA, metadata, MIB)])
    {
        row[..16].copy_from_slice(&Uuid::from_u128(id).to_bytes_le());
        row[16..24].copy_from_slice(&offset.to_le_bytes());
        row[24..28].copy_from_slice(&(length as u32).to_le_bytes());
        row[28..32].copy_from_slice(&1u32.to_le_bytes());
    }
    checksum(&mut page);
    pwrite_all(&file, &page, 3 * PAGE)?;
    pwrite_all(&file, &page, 4 * PAGE)?;
    page.fill(0);
    page[..8].copy_from_slice(b"metadata");
    page[10..12].copy_from_slice(&5u16.to_le_bytes());
    let mut data_offset = PAGE as u32;
    for (row, (id, flags, data)) in page[32..].as_chunks_mut::<32>().0.iter_mut().zip([
        (PARAMETERS, 4u32, block.to_le_bytes().to_vec()),
        (DISK_SIZE, 6, size.to_le_bytes().to_vec()),
        (DISK_ID, 6, crate::guid::new_v4().to_bytes_le().to_vec()),
        (LOGICAL_SECTOR, 6, sector.to_le_bytes().to_vec()),
        (PHYSICAL_SECTOR, 6, sector.to_le_bytes().to_vec()),
    ]) {
        let len = data.len() as u32;
        row[..16].copy_from_slice(&Uuid::from_u128(id).to_bytes_le());
        row[16..20].copy_from_slice(&data_offset.to_le_bytes());
        row[20..24].copy_from_slice(&len.to_le_bytes());
        row[24..28].copy_from_slice(&flags.to_le_bytes());
        pwrite_all(&file, &data, metadata + u64::from(data_offset))?;
        data_offset += len;
    }
    pwrite_all(&file, &page, metadata)?;

    let mut data = vec![0; block as usize];
    for i in 0..count {
        let n = (size - i * block).min(block) as usize;
        src.read_at(i * block, &mut data[..n])?;
        let entry = if data[..n].iter().all(|&b| b == 0) {
            2u64 // explicit zero
        } else {
            let off = next;
            next += block;
            file.set_len(next)?;
            pwrite_all(&file, &data[..n], off)?;
            off | 6 // fully present
        };
        pwrite_all(&file, &entry.to_le_bytes(), 2 * MIB + (i + i / ratio) * 8)?;
        progress(i * block + n as u64)?;
    }
    file.sync_all()?;
    Ok(())
}
