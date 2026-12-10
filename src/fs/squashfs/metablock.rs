//! SquashFS metablock reader.
//!
//! Metablocks are the unit of metadata storage in SquashFS: each is at most
//! 8 KiB uncompressed and is prefixed on disk by a 2-byte little-endian
//! header. The header's lower 15 bits hold the on-disk length, and the high
//! bit (`0x8000`) is set when the payload is stored uncompressed.
//!
//! This implementation only handles uncompressed metablocks. When a
//! compressed block is encountered we return [`crate::Error::Unsupported`]
//! naming the algorithm, so callers can surface a clear message.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::Result;
use crate::block::BlockDevice;
use crate::fs::squashfs::Compression;

/// Maximum uncompressed size of a metablock.
pub const METABLOCK_SIZE: usize = 8192;

/// High bit of the metablock header signalling "stored uncompressed".
pub const METABLOCK_UNCOMPRESSED: u16 = 0x8000;

/// A single decoded metablock along with the on-disk size of the block
/// (header + payload) so callers can compute the next block's location.
#[derive(Debug)]
pub struct Metablock {
    /// Uncompressed payload bytes.
    pub data: Vec<u8>,
    /// Total bytes consumed on disk, including the 2-byte header.
    pub on_disk_size: u32,
}

/// Read a single metablock at `disk_offset` on `dev`. The block-list bit
/// encoding is *not* the same as a metablock header — see `data_block_size`.
pub fn read_metablock(
    dev: &mut dyn BlockDevice,
    disk_offset: u64,
    compression: Compression,
) -> Result<Metablock> {
    let mut header = [0u8; 2];
    dev.read_at(disk_offset, &mut header)?;
    let raw = u16::from_le_bytes(header);
    let uncompressed = raw & METABLOCK_UNCOMPRESSED != 0;
    let on_disk_len = (raw & 0x7FFF) as usize;
    if on_disk_len == 0 || on_disk_len > METABLOCK_SIZE {
        return Err(crate::Error::InvalidImage(format!(
            "squashfs: metablock at {disk_offset} has invalid on-disk size {on_disk_len}"
        )));
    }
    let data = if uncompressed {
        let mut payload = vec![0u8; on_disk_len];
        dev.read_at(disk_offset + 2, &mut payload)?;
        payload
    } else {
        let algo = compression_to_algo(compression).ok_or_else(|| {
            crate::Error::InvalidImage(format!(
                "squashfs: unknown compressor id {}",
                compression_label(compression)
            ))
        })?;
        // The compressed bytes are only needed while decoding: stage them
        // on the stack, and decode straight into the block's own
        // (cache-owned) buffer, capped at one metablock — a larger
        // payload is an error.
        let mut payload = [0u8; METABLOCK_SIZE];
        let payload = &mut payload[..on_disk_len];
        dev.read_at(disk_offset + 2, payload)?;
        let mut data = vec![0u8; METABLOCK_SIZE];
        let n = crate::compression::decompress_into(algo, payload, &mut data)?;
        data.truncate(n);
        data
    };
    Ok(Metablock {
        data,
        on_disk_size: (on_disk_len + 2) as u32,
    })
}

pub(crate) fn compression_to_algo(c: Compression) -> Option<crate::compression::Algo> {
    use crate::compression::Algo;
    Some(match c {
        // SquashFS compressor id 1 is named "gzip" in the spec but
        // uses zlib framing (no gzip header / trailer). Map it to
        // `Algo::Zlib` so we don't pull in the gzip wrapper.
        Compression::Gzip => Algo::Zlib,
        Compression::Lzma => Algo::Lzma,
        Compression::Lzo => Algo::Lzo,
        Compression::Xz => Algo::Xz,
        Compression::Lz4 => Algo::Lz4,
        Compression::Zstd => Algo::Zstd,
        Compression::Unknown(_) => return None,
    })
}

/// Number of decoded metablocks [`MetaCache`] keeps by default. Each is at
/// most 8 KiB, so the cache tops out around 512 KiB per open image.
pub const DEFAULT_META_CACHE_BLOCKS: usize = 64;

/// A bounded, thread-safe cache of decoded metablocks keyed by their
/// absolute on-disk offset, shared by every reader of one image.
///
/// Inode, directory, xattr K/V and fragment-table reads go through it, so
/// a directory listing followed by one inode lookup, xattr read or file
/// open per entry (READDIRPLUS) decompresses each metablock once rather
/// than once per entry. Eviction is least-recently-used.
///
/// Decompression happens outside the lock, so concurrent readers of
/// different blocks never wait on each other's codec work; two readers
/// missing on the same block at once may both decode it (the second insert
/// is a harmless overwrite).
#[derive(Debug)]
pub struct MetaCache {
    inner: Mutex<CacheInner>,
    capacity: usize,
    hits: AtomicU64,
    misses: AtomicU64,
}

#[derive(Debug, Default)]
struct CacheInner {
    /// disk offset -> (block, last-use tick)
    map: HashMap<u64, (Arc<Metablock>, u64)>,
    tick: u64,
}

impl MetaCache {
    /// A cache holding at most `capacity` metablocks. `0` disables caching.
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(CacheInner::default()),
            capacity,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// The decoded metablock whose header sits at absolute `disk_offset`:
    /// from the cache when present, else read from `dev` and remembered.
    pub fn get(
        &self,
        dev: &mut dyn BlockDevice,
        disk_offset: u64,
        compression: Compression,
    ) -> Result<Arc<Metablock>> {
        if self.capacity == 0 {
            return Ok(Arc::new(read_metablock(dev, disk_offset, compression)?));
        }
        {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.tick += 1;
            let tick = inner.tick;
            if let Some((mb, last)) = inner.map.get_mut(&disk_offset) {
                *last = tick;
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(Arc::clone(mb));
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        let mb = Arc::new(read_metablock(dev, disk_offset, compression)?);
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.map.len() >= self.capacity && !inner.map.contains_key(&disk_offset) {
            // Linear scan for the least-recently-used entry: the cache is
            // small, and this only runs on a miss that already paid for a
            // device read and (usually) a decompression.
            if let Some(victim) = inner
                .map
                .iter()
                .min_by_key(|(_, (_, last))| *last)
                .map(|(k, _)| *k)
            {
                inner.map.remove(&victim);
            }
        }
        inner.tick += 1;
        let tick = inner.tick;
        inner.map.insert(disk_offset, (Arc::clone(&mb), tick));
        Ok(mb)
    }

    /// Drop every cached block (the image was rewritten).
    pub fn clear(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.map.clear();
    }

    /// Lookups answered from the cache so far.
    #[cfg(test)]
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    /// Lookups that had to read the device so far.
    #[cfg(test)]
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    /// Blocks currently held.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .map
            .len()
    }
}

/// A logical cursor into a stream of metablocks, anchored at a table-start
/// disk offset. Used to read inodes (anchored at `inode_table_start`) and
/// directory contents (anchored at `directory_table_start`). The reader
/// caches one decoded metablock at a time so successive reads at nearby
/// offsets within the same block don't re-fetch from disk.
pub struct MetadataReader {
    /// Disk offset of the first metablock in this table.
    base: u64,
    /// Compression algorithm advertised by the superblock — only used to
    /// produce a precise error string when a compressed block is hit.
    compression: Compression,
    /// Cached metablock and the byte offset of its header relative to `base`.
    cached: Option<CachedBlock>,
    /// Image-wide cache consulted before the device, when present.
    shared: Option<Arc<MetaCache>>,
}

struct CachedBlock {
    /// Offset (relative to `base`) of the metablock header on disk.
    disk_rel: u64,
    /// Decoded payload plus the on-disk size of header + payload, so we
    /// know where the next block header begins.
    block: Arc<Metablock>,
}

impl MetadataReader {
    pub fn new(base: u64, compression: Compression) -> Self {
        Self {
            base,
            compression,
            cached: None,
            shared: None,
        }
    }

    /// Like [`MetadataReader::new`], but looks blocks up in (and adds them
    /// to) the image-wide `cache` before going to the device.
    pub fn with_cache(base: u64, compression: Compression, cache: Arc<MetaCache>) -> Self {
        Self {
            base,
            compression,
            cached: None,
            shared: Some(cache),
        }
    }

    /// Ensure the metablock starting at `disk_rel` (a relative offset into
    /// the metablock stream, *not* an uncompressed offset) is cached.
    fn ensure(&mut self, dev: &mut dyn BlockDevice, disk_rel: u64) -> Result<()> {
        if let Some(c) = &self.cached
            && c.disk_rel == disk_rel
        {
            return Ok(());
        }
        let disk_offset = self.base.checked_add(disk_rel).ok_or_else(|| {
            crate::Error::InvalidImage("squashfs: metablock offset overflowed u64".into())
        })?;
        let block = match &self.shared {
            Some(cache) => cache.get(dev, disk_offset, self.compression)?,
            None => Arc::new(read_metablock(dev, disk_offset, self.compression)?),
        };
        self.cached = Some(CachedBlock { disk_rel, block });
        Ok(())
    }

    /// Read `n` bytes starting at an uncompressed `(block_disk_rel, offset)`
    /// reference. Returns the bytes plus the new `(block_disk_rel, offset)`
    /// cursor pointing just past the last byte read, with the metablock
    /// boundary already crossed if `offset` would have ended up past 8 KiB.
    pub fn read(
        &mut self,
        dev: &mut dyn BlockDevice,
        mut block_disk_rel: u64,
        mut offset: usize,
        n: usize,
    ) -> Result<(Vec<u8>, u64, usize)> {
        // `n` can come from an untrusted on-disk length (e.g. an xattr
        // value size). The bytes are pulled out of metablocks that live on
        // the device, so a legitimate read can never exceed the device's
        // total size. Bound the up-front reservation against that so a bogus
        // `n` (up to 4 GiB) can't force a huge allocation; the loop still
        // grows `out` as real bytes arrive and errors on a short read.
        let reserve = (n as u64).min(dev.total_size()) as usize;
        let mut out = Vec::with_capacity(reserve);
        while out.len() < n {
            self.ensure(dev, block_disk_rel)?;
            let cached = &self.cached.as_ref().expect("cached after ensure").block;
            if offset > cached.data.len() {
                return Err(crate::Error::InvalidImage(format!(
                    "squashfs: metablock offset {offset} past uncompressed length {}",
                    cached.data.len()
                )));
            }
            let want = n - out.len();
            let avail = cached.data.len() - offset;
            let take = want.min(avail);
            out.extend_from_slice(&cached.data[offset..offset + take]);
            offset += take;
            if out.len() < n {
                // Hopped past end of this metablock — advance to next.
                block_disk_rel = block_disk_rel
                    .checked_add(cached.on_disk_size as u64)
                    .ok_or_else(|| {
                        crate::Error::InvalidImage(
                            "squashfs: metablock chain overflowed u64".into(),
                        )
                    })?;
                offset = 0;
            }
        }
        // Normalise: if we ended exactly at the boundary, advance to the
        // next block so callers see (next, 0) — this matches how SquashFS
        // inode references encode positions.
        if let Some(cached) = self.cached.as_ref().map(|c| &c.block)
            && offset == cached.data.len()
        {
            block_disk_rel = block_disk_rel
                .checked_add(cached.on_disk_size as u64)
                .ok_or_else(|| {
                    crate::Error::InvalidImage("squashfs: metablock chain overflowed u64".into())
                })?;
            offset = 0;
        }
        Ok((out, block_disk_rel, offset))
    }
}

fn compression_label(c: Compression) -> &'static str {
    match c {
        Compression::Gzip => "gzip",
        Compression::Lzma => "lzma",
        Compression::Lzo => "lzo",
        Compression::Xz => "xz",
        Compression::Lz4 => "lz4",
        Compression::Zstd => "zstd",
        Compression::Unknown(_) => "unknown",
    }
}

/// Build a metablock prefix (2-byte header + payload) for the given payload,
/// marking it as uncompressed. Used by the writer and by hand-crafted test
/// fixtures elsewhere in this module.
pub fn encode_uncompressed(payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= METABLOCK_SIZE);
    let mut out = Vec::with_capacity(payload.len() + 2);
    let header = (payload.len() as u16) | METABLOCK_UNCOMPRESSED;
    out.extend_from_slice(&header.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Encode `payload` as a metablock: try to compress with `compression`
/// (when the algorithm is known); fall back to uncompressed when
/// compression is `Unknown(_)`, when the codec is disabled at build time,
/// or when the compressed form would not be smaller than the input.
pub fn encode_metablock(payload: &[u8], compression: Compression) -> Result<Vec<u8>> {
    encode_metablock_with(payload, compression, &mut Vec::new())
}

/// [`encode_metablock`] with a caller-kept codec output buffer, so a
/// writer encoding table after table of metablocks reuses one allocation
/// for the compressor's output. Same bytes as [`encode_metablock`].
pub(crate) fn encode_metablock_with(
    payload: &[u8],
    compression: Compression,
    scratch: &mut Vec<u8>,
) -> Result<Vec<u8>> {
    assert!(payload.len() <= METABLOCK_SIZE);
    let algo = compression_to_algo(compression);
    if let Some(a) = algo
        && a.enabled()
        && crate::compression::compress_into(a, payload, scratch).is_ok()
        && !scratch.is_empty()
        && scratch.len() < payload.len()
        && scratch.len() <= 0x7FFF
    {
        let mut out = Vec::with_capacity(scratch.len() + 2);
        let header = scratch.len() as u16;
        out.extend_from_slice(&header.to_le_bytes());
        out.extend_from_slice(scratch);
        return Ok(out);
    }
    Ok(encode_uncompressed(payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;

    #[test]
    fn reads_uncompressed_metablock() {
        let payload: Vec<u8> = (0u8..10).collect();
        let encoded = encode_uncompressed(&payload);
        let mut dev = MemoryBackend::new(64);
        dev.write_at(0, &encoded).unwrap();
        let mb = read_metablock(&mut dev, 0, Compression::Gzip).unwrap();
        assert_eq!(mb.data, payload);
        assert_eq!(mb.on_disk_size as usize, encoded.len());
    }

    #[test]
    fn compressed_metablock_returns_unsupported() {
        let mut dev = MemoryBackend::new(64);
        // 4-byte "compressed" payload, no uncompressed bit set.
        dev.write_at(0, &4u16.to_le_bytes()).unwrap();
        dev.write_at(2, &[0xAA, 0xBB, 0xCC, 0xDD]).unwrap();
        let err = read_metablock(&mut dev, 0, Compression::Zstd).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("zstd"), "expected zstd in message: {msg}");
    }

    #[test]
    fn metadata_reader_crosses_block_boundary() {
        // Build two consecutive uncompressed metablocks: first has [0..5),
        // second has [5..10).
        let mut image = Vec::new();
        image.extend_from_slice(&encode_uncompressed(&[0, 1, 2, 3, 4]));
        image.extend_from_slice(&encode_uncompressed(&[5, 6, 7, 8, 9]));
        let mut dev = MemoryBackend::new(image.len() as u64 + 16);
        dev.write_at(0, &image).unwrap();
        let mut mr = MetadataReader::new(0, Compression::Gzip);
        let (bytes, next_block, next_off) = mr.read(&mut dev, 0, 3, 5).unwrap();
        assert_eq!(bytes, vec![3, 4, 5, 6, 7]);
        // Should now sit inside the second block at offset 3.
        assert_eq!(next_off, 3);
        assert_eq!(next_block, 7); // first block was 2+5 = 7 bytes on disk
    }

    #[test]
    fn meta_cache_is_bounded_lru() {
        let mut image = Vec::new();
        let mut offs = Vec::new();
        for i in 0u8..3 {
            offs.push(image.len() as u64);
            image.extend_from_slice(&encode_uncompressed(&[i; 4]));
        }
        let mut dev = MemoryBackend::new(image.len() as u64 + 16);
        dev.write_at(0, &image).unwrap();
        let c = MetaCache::new(2);
        let get = |dev: &mut MemoryBackend, i: usize| {
            c.get(dev, offs[i], Compression::Gzip).unwrap().data[0]
        };
        assert_eq!(get(&mut dev, 0), 0); // miss
        assert_eq!(get(&mut dev, 1), 1); // miss
        assert_eq!(get(&mut dev, 0), 0); // hit; 1 is now least recent
        assert_eq!(get(&mut dev, 2), 2); // miss, evicts 1
        assert_eq!((c.hits(), c.misses(), c.len()), (1, 3, 2));
        assert_eq!(get(&mut dev, 0), 0); // still cached
        assert_eq!(get(&mut dev, 1), 1); // was evicted
        assert_eq!((c.hits(), c.misses(), c.len()), (2, 4, 2));

        // A reader backed by the cache sees the cached blocks.
        let shared = Arc::new(c);
        let mut mr = MetadataReader::with_cache(0, Compression::Gzip, Arc::clone(&shared));
        let (bytes, _, _) = mr.read(&mut dev, offs[1], 0, 4).unwrap();
        assert_eq!(bytes, vec![1; 4]);
        assert_eq!(shared.hits(), 3);
        shared.clear();
        assert_eq!(shared.len(), 0);
    }

    #[test]
    fn metadata_reader_advances_at_exact_boundary() {
        let mut image = Vec::new();
        image.extend_from_slice(&encode_uncompressed(&[0, 1, 2, 3, 4]));
        image.extend_from_slice(&encode_uncompressed(&[5, 6, 7, 8, 9]));
        let mut dev = MemoryBackend::new(image.len() as u64 + 16);
        dev.write_at(0, &image).unwrap();
        let mut mr = MetadataReader::new(0, Compression::Gzip);
        let (bytes, next_block, next_off) = mr.read(&mut dev, 0, 0, 5).unwrap();
        assert_eq!(bytes, vec![0, 1, 2, 3, 4]);
        // After consuming all of block 0, we should jump to block 1, offset 0.
        assert_eq!(next_off, 0);
        assert_eq!(next_block, 7);
    }
}
