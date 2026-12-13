//! Btrfs logical chunk mapping and bounded key-range walks.

use super::{invalid, le16, le32, le64, unsupported};
use crate::Result;
use crate::block::BlockDevice;
use std::collections::{BTreeMap, BTreeSet};

const HEADER: usize = 101;
const ITEM: usize = 25;
const KEY_PTR: usize = 33;
const CHUNK_ITEM: u8 = 228;
const SYSTEM_ARRAY: usize = 811;
const DATA: u64 = 1;
const SYSTEM: u64 = 2;
const METADATA: u64 = 4;
const DUP: u64 = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Key(pub u64, pub u8, pub u64);

impl Key {
    pub fn decode(b: &[u8]) -> Self {
        Self(le64(b, 0), b[8], le64(b, 9))
    }
}

#[derive(Clone, Copy)]
pub(super) struct Root {
    pub owner: u64,
    pub addr: u64,
    pub level: u8,
    pub generation: u64,
}

struct Chunk {
    len: u64,
    physical: u64,
    kind: u64,
}

pub(super) struct Trees {
    pub sector: u32,
    pub node: u32,
    total: u64,
    device: u64,
    fsid: [u8; 16],
    chunks: BTreeMap<u64, Chunk>,
}

impl Trees {
    pub fn open(dev: &mut dyn BlockDevice, sb: &[u8; 4096]) -> Result<Self> {
        let mut trees = Self {
            sector: le32(sb, 144),
            node: le32(sb, 148),
            total: le64(sb, 112),
            device: le64(sb, 201),
            fsid: sb[32..48].try_into().unwrap(),
            chunks: BTreeMap::new(),
        };
        if !trees.sector.is_power_of_two()
            || !trees.node.is_power_of_two()
            || trees.sector < 4096
            || trees.node < trees.sector
            || trees.node > 65536
            || trees.total > dev.total_size()
            || trees.total < 65536 + 4096
        {
            return Err(invalid("invalid sector, node or device size"));
        }
        // The superblock's system chunks are sufficient to read the
        // chunk tree. Replace this map with its complete mappings.
        let n = le32(sb, 160) as usize;
        if n == 0 || n > 2048 {
            return Err(invalid("invalid system chunk array size"));
        }
        let mut bytes = &sb[SYSTEM_ARRAY..SYSTEM_ARRAY + n];
        while !bytes.is_empty() {
            if bytes.len() < 17 + 48 {
                return Err(invalid("truncated system chunk"));
            }
            let key = Key::decode(bytes);
            let len = 48 + usize::from(le16(bytes, 17 + 44)) * 32;
            if key.0 != 256 || key.1 != CHUNK_ITEM || bytes.len() < 17 + len {
                return Err(invalid("invalid system chunk"));
            }
            let chunk = trees.chunk(&bytes[17..17 + len])?;
            if chunk.kind & SYSTEM == 0 {
                return Err(invalid("non-system chunk in bootstrap map"));
            }
            insert(&mut trees.chunks, key.2, chunk)?;
            bytes = &bytes[17 + len..];
        }
        let root = Root {
            owner: 3,
            addr: le64(sb, 88),
            level: sb[199],
            generation: le64(sb, 164),
        };
        let mut chunks = BTreeMap::new();
        trees.items(dev, root, 256, CHUNK_ITEM, |off, item| {
            if chunks.len() >= 1 << 20 {
                return Err(unsupported("more than a million chunks"));
            }
            insert(&mut chunks, off, trees.chunk(item)?)
        })?;
        trees.chunks = chunks;
        Ok(trees)
    }

    fn chunk(&self, b: &[u8]) -> Result<Chunk> {
        if b.len() < 48 {
            return Err(invalid("short chunk item"));
        }
        let kind = le64(b, 24);
        let len = le64(b, 0);
        let n = usize::from(le16(b, 44));
        if kind & !(DATA | SYSTEM | METADATA | DUP) != 0 {
            return Err(unsupported("striped or RAID chunk profile"));
        }
        if kind & 7 == 0
            || len == 0
            || n != if kind & DUP == 0 { 1 } else { 2 }
            || b.len() != 48 + n * 32
        {
            return Err(invalid("invalid chunk length or stripe count"));
        }
        for stripe in b[48..].as_chunks::<32>().0 {
            let physical = le64(stripe, 8);
            if le64(stripe, 0) != self.device
                || physical > self.total
                || len > self.total - physical
            {
                return Err(invalid("stripe outside this device"));
            }
        }
        Ok(Chunk {
            len,
            kind,
            physical: le64(b, 56),
        })
    }

    fn map(&self, addr: u64, len: u64, role: u64) -> Result<u64> {
        let (&start, chunk) = self
            .chunks
            .range(..=addr)
            .next_back()
            .ok_or_else(|| invalid("unmapped logical address"))?;
        let within = addr - start;
        if chunk.kind & role == 0 || within >= chunk.len || len > chunk.len - within {
            return Err(invalid("extent outside matching logical chunk"));
        }
        Ok(chunk.physical + within)
    }

    pub fn data(&self, addr: u64, len: u64) -> Result<u64> {
        self.map(addr, len, DATA)
    }

    pub fn item(&self, dev: &mut dyn BlockDevice, root: Root, key: Key) -> Result<Vec<u8>> {
        let mut found = None;
        self.walk(dev, root, (key, key), &mut BTreeSet::new(), &mut |_, b| {
            found = Some(b.to_vec());
            Ok(())
        })?;
        found.ok_or_else(|| invalid("missing tree item"))
    }

    pub fn items(
        &self,
        dev: &mut dyn BlockDevice,
        root: Root,
        id: u64,
        kind: u8,
        mut visit: impl FnMut(u64, &[u8]) -> Result<()>,
    ) -> Result<()> {
        self.walk(
            dev,
            root,
            (Key(id, kind, 0), Key(id, kind, u64::MAX)),
            &mut BTreeSet::new(),
            &mut visit,
        )
    }

    fn walk(
        &self,
        dev: &mut dyn BlockDevice,
        root: Root,
        range: (Key, Key),
        seen: &mut BTreeSet<u64>,
        visit: &mut impl FnMut(u64, &[u8]) -> Result<()>,
    ) -> Result<()> {
        if root.level > 7
            || !root.addr.is_multiple_of(u64::from(self.sector))
            || !seen.insert(root.addr)
        {
            return Err(invalid("invalid tree level, alignment or repeated block"));
        }
        if seen.len() > 65536 {
            return Err(unsupported("more than 65536 tree blocks in one lookup"));
        }
        let role = if root.owner == 3 { SYSTEM } else { METADATA };
        let physical = self.map(root.addr, u64::from(self.node), role)?;
        let mut buf = vec![0; self.node as usize];
        dev.read_at(physical, &mut buf)?;
        if crate::crc::crc32c(&buf[32..]) != le32(&buf, 0)
            || buf[32..48] != self.fsid
            || le64(&buf, 48) != root.addr
            || le64(&buf, 80) != root.generation
            || le64(&buf, 88) != root.owner
            || buf[100] != root.level
        {
            return Err(invalid(
                "tree block checksum, owner, generation or address mismatch",
            ));
        }
        let width = if root.level == 0 { ITEM } else { KEY_PTR };
        let count = le32(&buf, 96) as usize;
        if count == 0 || count > (buf.len() - HEADER) / width {
            return Err(invalid("invalid tree item count"));
        }
        let table_end = HEADER + count * width;
        let mut previous = None;
        let mut data_end = buf.len();
        for i in 0..count {
            let off = HEADER + i * width;
            let item = &buf[off..off + width];
            let key = Key::decode(item);
            if previous.is_some_and(|last| last >= key) {
                return Err(invalid("unordered tree keys"));
            }
            previous = Some(key);
            if root.level == 0 {
                // Offsets in leaf items are relative to the end of the
                // header. Payloads are packed in decreasing offset order.
                let start = HEADER
                    .checked_add(le32(item, 17) as usize)
                    .ok_or_else(|| invalid("leaf offset overflow"))?;
                let len = le32(item, 21) as usize;
                if start < table_end || start > data_end || len > data_end - start {
                    return Err(invalid("overlapping or out-of-range leaf data"));
                }
                data_end = start;
                if key >= range.0 && key <= range.1 {
                    visit(key.2, &buf[start..start + len])?;
                }
            } else if key <= range.1
                && (i + 1 == count || Key::decode(&buf[off + width..]) > range.0)
            {
                let child = Root {
                    owner: root.owner,
                    addr: le64(item, 17),
                    level: root.level - 1,
                    generation: le64(item, 25),
                };
                self.walk(dev, child, range, seen, visit)?;
            }
        }
        Ok(())
    }
}

fn insert(map: &mut BTreeMap<u64, Chunk>, start: u64, chunk: Chunk) -> Result<()> {
    let end = start
        .checked_add(chunk.len)
        .ok_or_else(|| invalid("chunk address overflow"))?;
    if map
        .range(..end)
        .next_back()
        .is_some_and(|(&s, c)| s + c.len > start)
    {
        return Err(invalid("overlapping logical chunks"));
    }
    map.insert(start, chunk);
    Ok(())
}
