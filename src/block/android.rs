//! Android sparse images (v1). Use [`AndroidSparse::open`] for random access,
//! [`pack`] or [`unpack`] for file conversion, and [`encode`] for a stream.
//! Each skip chunk reads as zeros. A sparse file describes a complete disk.

use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::LazyLock;

use super::{BlockDevice, LockedFile, imageops};
use crate::crc::{crc32, crc32_append};
use crate::{Error, Result};

const MAGIC: u32 = 0xed26ff3a;
const FILE_HEADER: u16 = 28;
const CHUNK_HEADER: u16 = 12;
const RAW: u16 = 0xcac1;
const FILL: u16 = 0xcac2;
const SKIP: u16 = 0xcac3;
const CRC: u16 = 0xcac4;
const MAX_CHUNKS: u32 = 1 << 20;

/// Identify an Android sparse file by magic. Full validation happens on open.
pub fn probe(path: &Path) -> Result<bool> {
    if !path.metadata()?.is_file() {
        return Ok(false);
    }
    let mut magic = [0; 4];
    match File::open(path)?.read_exact(&mut magic) {
        Ok(()) => Ok(u32::from_le_bytes(magic) == MAGIC),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("Android sparse: {reason}"))
}

#[derive(Clone, Copy)]
enum Data {
    Raw(u64),
    Fill([u8; 4]),
}

struct Run {
    start: u64,
    end: u64,
    data: Data,
}

impl Run {
    fn read(&self, file: &mut File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let within = offset - self.start;
        match self.data {
            Data::Raw(pos) => {
                file.seek(SeekFrom::Start(pos + within))?;
                file.read_exact(buf)?;
            }
            Data::Fill([0, 0, 0, 0]) => buf.fill(0),
            Data::Fill(mut word) => {
                word.rotate_left((within % 4) as usize);
                let (words, tail) = buf.as_chunks_mut::<4>();
                words.fill(word);
                tail.copy_from_slice(&word[..tail.len()]);
            }
        }
        Ok(())
    }
}

/// A validated, read-only view of the expanded bytes of an Android sparse image.
/// The backing file stays locked for shared reading until this object is dropped.
pub struct AndroidSparse {
    file: LockedFile,
    runs: Vec<Run>,
    len: u64,
    pos: u64,
    sparse_block_size: u32,
}

impl AndroidSparse {
    /// Check all headers, chunk lengths, block counts, and supplied CRCs.
    /// Up to 1,048,576 chunks are supported. RAW bytes stay on disk.
    pub fn open(path: &Path) -> Result<Self> {
        let mut file = LockedFile::open(path, true)?;
        let size = file.metadata()?.len();
        let mut header = [0; FILE_HEADER as usize];
        if size < u64::from(FILE_HEADER) {
            return Err(invalid("truncated file header"));
        }
        file.read_exact(&mut header)?;
        if u32::from_le_bytes(header[..4].try_into().unwrap()) != MAGIC {
            return Err(invalid("bad magic"));
        }
        if u16::from_le_bytes(header[4..6].try_into().unwrap()) != 1 {
            return Err(Error::Unsupported(
                "Android sparse: expected major version 1".into(),
            ));
        }
        let file_header = u16::from_le_bytes(header[8..10].try_into().unwrap());
        let chunk_header = u16::from_le_bytes(header[10..12].try_into().unwrap());
        let block_size = u32::from_le_bytes(header[12..16].try_into().unwrap());
        let blocks = u32::from_le_bytes(header[16..20].try_into().unwrap());
        let chunks = u32::from_le_bytes(header[20..24].try_into().unwrap());
        let checksum = u32::from_le_bytes(header[24..28].try_into().unwrap());
        if file_header < FILE_HEADER || chunk_header < CHUNK_HEADER {
            return Err(invalid("header too short"));
        }
        if block_size == 0 || !block_size.is_multiple_of(4) {
            return Err(invalid("invalid block size"));
        }
        if chunks > MAX_CHUNKS {
            return Err(Error::Unsupported("Android sparse: too many chunks".into()));
        }
        let mut pos = u64::from(file_header);
        if pos + u64::from(chunks) * u64::from(chunk_header) > size {
            return Err(invalid("truncated chunk table"));
        }
        let len = u64::from(blocks) * u64::from(block_size);
        let mut start = 0u64;
        let mut runs = Vec::new();
        let mut verifier = Verifier::default();
        for _ in 0..chunks {
            file.seek(SeekFrom::Start(pos))?;
            let mut h = [0; CHUNK_HEADER as usize];
            file.read_exact(&mut h)?;
            let kind = u16::from_le_bytes(h[..2].try_into().unwrap());
            let count = u32::from_le_bytes(h[4..8].try_into().unwrap());
            let total = u32::from_le_bytes(h[8..12].try_into().unwrap());
            let data = pos + u64::from(chunk_header);
            // Even MAX_CHUNKS chunks of size u32::MAX fit in u64.
            pos += u64::from(total);
            let bytes = u64::from(count) * u64::from(block_size);
            if pos < data || pos > size || bytes > len - start {
                return Err(invalid("chunk outside image"));
            }
            let payload = pos - data;
            let run = match (kind, count, payload) {
                (RAW, 1.., n) if n == bytes => Data::Raw(data),
                (SKIP, 1.., 0) => Data::Fill([0; 4]),
                (FILL, 1.., 4) | (CRC, 0, 4) => {
                    let mut word = [0; 4];
                    file.seek(SeekFrom::Start(data))?;
                    file.read_exact(&mut word)?;
                    if kind == CRC {
                        verifier.check(&mut file, &runs, u32::from_le_bytes(word))?;
                        continue;
                    }
                    Data::Fill(word)
                }
                (RAW | FILL | SKIP | CRC, ..) => return Err(invalid("invalid chunk length")),
                _ => return Err(invalid("unknown chunk type")),
            };
            runs.push(Run {
                start,
                end: start + bytes,
                data: run,
            });
            start += bytes;
        }
        if start != len || pos != size {
            return Err(invalid("wrong block count or trailing bytes"));
        }
        if checksum != 0 {
            verifier.check(&mut file, &runs, checksum)?;
        }
        Ok(Self {
            file,
            runs,
            len,
            pos: 0,
            sparse_block_size: block_size,
        })
    }

    /// Encoding granularity in bytes. Independent of the logical disk sector size.
    pub fn sparse_block_size(&self) -> u32 {
        self.sparse_block_size
    }
}

#[derive(Default)]
struct Verifier {
    checked: usize,
    crc: u32,
    buf: Vec<u8>,
}

impl Verifier {
    // Only read RAW payloads covered by a checksum, at most once per open.
    fn check(&mut self, file: &mut File, runs: &[Run], expected: u32) -> Result<()> {
        for run in &runs[self.checked..] {
            let mut left = run.end - run.start;
            match run.data {
                Data::Fill(word) => self.crc = crc_repeat(self.crc, word, left / 4),
                Data::Raw(pos) => {
                    file.seek(SeekFrom::Start(pos))?;
                    self.buf.resize(imageops::COPY_CHUNK, 0);
                    while left > 0 {
                        let n = left.min(self.buf.len() as u64) as usize;
                        file.read_exact(&mut self.buf[..n])?;
                        self.crc = crc32_append(self.crc, &self.buf[..n]);
                        left -= n as u64;
                    }
                }
            }
        }
        self.checked = runs.len();
        if self.crc != expected {
            return Err(invalid("CRC32 mismatch"));
        }
        Ok(())
    }
}

// Appending a word to a finalized CRC is an affine transform
// T(crc) = shift(crc) XOR crc32(word). Square it for each bit of the
// repetition count so a tiny skip/fill chunk never needs a linear expansion.
fn crc_repeat(mut crc: u32, word: [u8; 4], mut count: u64) -> u32 {
    type Matrix = [u32; 32];
    fn apply(matrix: &Matrix, mut bits: u32) -> u32 {
        let mut out = 0;
        while bits != 0 {
            out ^= matrix[bits.trailing_zeros() as usize];
            bits &= bits - 1;
        }
        out
    }
    static POWERS: LazyLock<[Matrix; 64]> = LazyLock::new(|| {
        let mut shifts = [[0; 32]; 64];
        let base = crc32(&[0; 4]);
        shifts[0] = std::array::from_fn(|bit| crc32_append(1 << bit, &[0; 4]) ^ base);
        for i in 1..64 {
            let prev = &shifts[i - 1];
            shifts[i] = prev.map(|bits| apply(prev, bits));
        }
        shifts
    });
    let mut constant = crc32(&word);
    for shift in POWERS.iter() {
        if count & 1 != 0 {
            crc = apply(shift, crc) ^ constant;
        }
        count >>= 1;
        if count == 0 {
            break;
        }
        constant ^= apply(shift, constant);
    }
    crc
}

impl Read for AndroidSparse {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.len {
            return Ok(0);
        }
        let run = &self.runs[self.runs.partition_point(|r| r.end <= self.pos)];
        let n = (run.end - self.pos).min(buf.len() as u64) as usize;
        run.read(&mut self.file, self.pos, &mut buf[..n])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for AndroidSparse {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let pos = match from {
            SeekFrom::Start(v) => Some(v),
            SeekFrom::Current(delta) => self.pos.checked_add_signed(delta),
            SeekFrom::End(delta) => self.len.checked_add_signed(delta),
        };
        self.pos = pos.ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.pos)
    }
}

fn read_only() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Android sparse images are read-only",
    )
}

impl Write for AndroidSparse {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(read_only())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl BlockDevice for AndroidSparse {
    fn total_size(&self) -> u64 {
        self.len
    }
    fn block_size(&self) -> u32 {
        512
    }
    fn zero_range(&mut self, _offset: u64, _len: u64) -> Result<()> {
        Err(read_only().into())
    }
    fn discard(&mut self, _offset: u64, _len: u64) -> Result<()> {
        Err(read_only().into())
    }
    fn grow_to(&mut self, _new_size: u64) -> Result<()> {
        Err(read_only().into())
    }
    fn sync(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Write a v1 sparse stream to any writer. Returns the expanded size in bytes.
/// Reads the source twice, so it must stay stable. On error discard the stream.
/// The block size must divide the source size and be a multiple of four bytes
/// between 4 and 1 MiB inclusive.
pub fn encode(src: &mut dyn BlockDevice, dst: &mut impl Write, block_size: u32) -> Result<u64> {
    let size = src.total_size();
    if block_size == 0
        || !block_size.is_multiple_of(4)
        || block_size > imageops::COPY_CHUNK as u32
        || !size.is_multiple_of(u64::from(block_size))
    {
        return Err(Error::InvalidArgument(
            "Android sparse: block size must be a multiple of 4 in 4..=1048576 and divide the source size".into()
        ));
    }
    let blocks = u32::try_from(size / u64::from(block_size))
        .map_err(|_| Error::InvalidArgument("Android sparse: more than u32::MAX blocks".into()))?;
    let (chunks, crc) = write_chunks(src, &mut io::sink(), size, block_size as usize)?;
    dst.write_all(&MAGIC.to_le_bytes())?;
    dst.write_all(&1u16.to_le_bytes())?;
    dst.write_all(&0u16.to_le_bytes())?;
    dst.write_all(&FILE_HEADER.to_le_bytes())?;
    dst.write_all(&CHUNK_HEADER.to_le_bytes())?;
    dst.write_all(&block_size.to_le_bytes())?;
    dst.write_all(&blocks.to_le_bytes())?;
    dst.write_all(&(chunks + 1).to_le_bytes())?;
    dst.write_all(&crc.to_le_bytes())?;
    if (chunks, crc) != write_chunks(src, dst, size, block_size as usize)?
        || src.total_size() != size
    {
        return Err(invalid("source changed while encoding"));
    }
    write_chunk(dst, CRC, 0, &crc.to_le_bytes())?;
    Ok(size)
}

fn write_chunk(dst: &mut impl Write, kind: u16, blocks: u32, data: &[u8]) -> io::Result<()> {
    dst.write_all(&kind.to_le_bytes())?;
    dst.write_all(&0u16.to_le_bytes())?;
    dst.write_all(&blocks.to_le_bytes())?;
    let total = data.len() as u32 + u32::from(CHUNK_HEADER);
    dst.write_all(&total.to_le_bytes())?;
    dst.write_all(data)
}

// Limit raw chunks to one window. No allocation depends on the image size.
fn write_chunks(
    src: &mut dyn BlockDevice,
    dst: &mut impl Write,
    size: u64,
    bs: usize,
) -> Result<(u32, u32)> {
    let mut buf = vec![0; imageops::COPY_CHUNK / bs * bs];
    let mut pos = 0;
    let mut chunks = 0;
    let mut crc = 0;
    while pos < size {
        let n = (size - pos).min(buf.len() as u64) as usize;
        src.read_at(pos, &mut buf[..n])?;
        crc = crc32_append(crc, &buf[..n]);
        let mut blocks = buf[..n]
            .chunks_exact(bs)
            .map(|block| {
                let words = block.as_chunks::<4>().0;
                words[1..]
                    .iter()
                    .all(|v| *v == words[0])
                    .then_some(words[0])
            })
            .peekable();
        let mut start = 0;
        while let Some(word) = blocks.next() {
            let mut end = start + bs;
            while blocks.next_if_eq(&word).is_some() {
                end += bs;
            }
            chunks += 1;
            if chunks >= MAX_CHUNKS {
                return Err(Error::Unsupported("Android sparse: too many chunks".into()));
            }
            let count = ((end - start) / bs) as u32;
            match word {
                None => write_chunk(dst, RAW, count, &buf[start..end])?,
                Some([0, 0, 0, 0]) => write_chunk(dst, SKIP, count, &[])?,
                Some(word) => write_chunk(dst, FILL, count, &word)?,
            }
            start = end;
        }
        pos += n as u64;
    }
    Ok((chunks, crc))
}

/// Encode the logical disk at `src` as a new Android sparse file.
/// A pre-existing destination is refused. Returns the expanded byte count.
pub fn pack(src: &Path, dst: &Path, block_size: u32) -> Result<u64> {
    let mut source = imageops::open_source(src, None)?;
    imageops::write_new(dst, |tmp| write(source.as_mut(), tmp, block_size))
}

pub(super) fn write(src: &mut dyn BlockDevice, tmp: &Path, block_size: u32) -> Result<u64> {
    let mut out = BufWriter::new(File::options().write(true).open(tmp)?);
    let size = encode(src, &mut out, block_size)?;
    out.flush()?;
    Ok(size)
}

/// Validate and expand an Android sparse file into a new raw image.
/// Leaves zero runs as holes. Returns the expanded byte count.
pub fn unpack(src: &Path, dst: &Path) -> Result<u64> {
    let mut image = AndroidSparse::open(src)?;
    imageops::write_new(dst, |tmp| {
        let mut out = File::options().write(true).open(tmp)?;
        out.set_len(image.len)?;
        let mut buf = vec![0; imageops::COPY_CHUNK];
        for run in &image.runs {
            if matches!(run.data, Data::Fill([0, 0, 0, 0])) {
                continue;
            }
            out.seek(SeekFrom::Start(run.start))?;
            let mut pos = run.start;
            while pos < run.end {
                let n = (run.end - pos).min(buf.len() as u64) as usize;
                run.read(&mut image.file, pos, &mut buf[..n])?;
                out.write_all(&buf[..n])?;
                pos += n as u64;
            }
        }
        Ok(image.len)
    })
}
