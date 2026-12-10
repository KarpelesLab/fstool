//! Streaming CAB folder decompression via `compcol`.
//!
//! A CAB folder is one logical stream split across CFDATA blocks; a file is
//! a byte slice of that decompressed stream. To keep memory bounded even for
//! folders that decompress to many gigabytes, this exposes the folder as a
//! lazy [`Read`] — the caller skips to the file's offset and `take`s its
//! length — rather than materialising the whole folder.
//!
//! Method support:
//! - **None** — the CFDATA payloads concatenated, read through a window
//!   spanning several blocks.
//! - **LZX** — the payloads framed with compcol's 5-byte header (window bits
//!   + total length) and run through `compcol::lzx` via `compcol::io`.
//! - **Quantum** — payloads through `compcol::quantum` with the folder's
//!   window size.
//! - **MSZIP** — each CFDATA block is its own `CK` + raw-DEFLATE stream;
//!   decoded block-by-block with `reset_keep_window` between blocks so the
//!   32 KiB cross-block history carries over (compcol 0.4.3).

use std::io::{self, Read};

use compcol::{Algorithm, Decoder, Status};

use super::scan::{CabMethod, CfData, Folder};
use crate::block::BlockDevice;
use crate::{Error, Result};

/// Build a lazy reader over `folder`'s decompressed byte stream. Memory is
/// bounded to the codec's working set (≤ ~a block + window), never the whole
/// folder.
pub fn decode_folder_reader<'a>(
    dev: &'a mut dyn BlockDevice,
    folder: &Folder,
) -> Result<Box<dyn Read + 'a>> {
    let blocks = folder.blocks.clone();
    match folder.method {
        CabMethod::None => Ok(Box::new(PayloadReader::new(dev, blocks))),

        CabMethod::MsZip => Ok(Box::new(MsZipReader {
            payloads: PayloadReader::new(dev, blocks),
            dec: compcol::deflate::Decoder::new(),
            started: false,
            out: Vec::new(),
            pos: 0,
            scratch: Vec::new(),
        })),

        CabMethod::Lzx { window_bits } => {
            let total = u32::try_from(folder.total_uncomp)
                .map_err(|_| Error::Unsupported("cab: LZX folder larger than 4 GiB".into()))?;
            // compcol's standalone LZX framing prepended to the bitstream.
            let mut header = Vec::with_capacity(5);
            header.push(window_bits as u8);
            header.extend_from_slice(&total.to_le_bytes());
            let framed = io::Cursor::new(header).chain(PayloadReader::new(dev, blocks));
            Ok(Box::new(compcol::io::DecoderReader::new(
                framed,
                compcol::lzx::Lzx::decoder(),
            )))
        }

        CabMethod::Quantum { window_bits } => {
            let dec = compcol::quantum::Decoder::with_window_bits(window_bits)
                .map_err(|e| Error::InvalidImage(format!("cab: bad Quantum window: {e}")))?;
            Ok(Box::new(compcol::io::DecoderReader::new(
                PayloadReader::new(dev, blocks),
                dec,
            )))
        }

        CabMethod::Unsupported(id) => Err(Error::Unsupported(format!(
            "cab: compression method {id} not supported"
        ))),
    }
}

/// Read and discard exactly `n` bytes from `r` (used to skip a file's
/// folder-relative offset without buffering the prefix).
pub fn skip_exact(r: &mut dyn Read, mut n: u64) -> Result<()> {
    let mut scratch = [0u8; 64 * 1024];
    while n > 0 {
        let want = n.min(scratch.len() as u64) as usize;
        let got = r.read(&mut scratch[..want]).map_err(crate::Error::from)?;
        if got == 0 {
            return Err(Error::InvalidImage(
                "cab: folder stream ended before the file offset".into(),
            ));
        }
        n -= got as u64;
    }
    Ok(())
}

/// Bytes the folder readers fetch from the device per read: CFDATA blocks
/// are at most ~38 KiB and sit back to back, so a window this size serves
/// several of them per device read instead of one read per block.
const PAYLOAD_WINDOW: u64 = 256 * 1024;

/// `Read` over a folder's CFDATA payloads concatenated. Blocks are served
/// out of a read window covering several consecutive blocks (never past
/// the folder's last block or the device end), so a folder of N blocks
/// costs about `N * block / PAYLOAD_WINDOW` device reads, not N.
struct PayloadReader<'a> {
    dev: &'a mut dyn BlockDevice,
    blocks: Vec<CfData>,
    idx: usize,
    /// End of the furthest-reaching block: the window never reads past it.
    span_end: u64,
    /// Device size, so a window near the end doesn't over-read.
    total: u64,
    /// Read window: `win[..]` holds the device bytes at `win_base..`.
    win: Vec<u8>,
    win_base: u64,
    /// The current block's unconsumed payload, as the range `pos..end`
    /// of `win`.
    pos: usize,
    end: usize,
}

impl<'a> PayloadReader<'a> {
    fn new(dev: &'a mut dyn BlockDevice, blocks: Vec<CfData>) -> Self {
        let span_end = blocks
            .iter()
            .map(|b| b.offset.saturating_add(b.comp_len as u64))
            .max()
            .unwrap_or(0);
        let total = dev.total_size();
        Self {
            dev,
            blocks,
            idx: 0,
            span_end,
            total,
            win: Vec::new(),
            win_base: 0,
            pos: 0,
            end: 0,
        }
    }

    /// Advance to the next block, making its payload `win[pos..end]`.
    /// `false` once every block has been served.
    fn next_block(&mut self) -> io::Result<bool> {
        let Some(&b) = self.blocks.get(self.idx) else {
            return Ok(false);
        };
        self.idx += 1;
        let need = b.comp_len as u64;
        let win_end = self.win_base + self.win.len() as u64;
        if b.offset < self.win_base || b.offset.saturating_add(need) > win_end {
            // Refill: the block plus as many following ones as fit in the
            // window, bounded by the folder's span and the device end. A
            // block running past the device still fails like a direct read.
            let ahead = PAYLOAD_WINDOW
                .min(self.span_end.saturating_sub(b.offset))
                .min(self.total.saturating_sub(b.offset));
            let want = ahead.max(need) as usize;
            self.win.clear();
            self.win.resize(want, 0);
            if let Err(e) = self.dev.read_at(b.offset, &mut self.win) {
                self.win.clear();
                return Err(io::Error::other(e));
            }
            self.win_base = b.offset;
        }
        self.pos = (b.offset - self.win_base) as usize;
        self.end = self.pos + need as usize;
        Ok(true)
    }

    /// The current block's (unconsumed) payload.
    fn current(&self) -> &[u8] {
        &self.win[self.pos..self.end]
    }
}

impl Read for PayloadReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.end {
            if !self.next_block()? {
                return Ok(0);
            }
        }
        let n = (self.end - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.win[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Streaming MSZIP decoder: one deflate `Decoder` reused across CFDATA
/// blocks via `reset_keep_window`, so block N+1's back-references resolve
/// against block N's last 32 KiB. Holds at most one decoded block in memory.
struct MsZipReader<'a> {
    payloads: PayloadReader<'a>,
    dec: compcol::deflate::Decoder,
    started: bool,
    out: Vec<u8>,
    pos: usize,
    /// Decode scratch, reused across blocks.
    scratch: Vec<u8>,
}

impl Read for MsZipReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.out.len() {
            if !self.payloads.next_block()? {
                return Ok(0);
            }
            let payload = self.payloads.current();
            if payload.len() < 2 || &payload[0..2] != b"CK" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "cab: MSZIP block missing 'CK' signature",
                ));
            }
            if self.started {
                self.dec.reset_keep_window();
            }
            self.started = true;
            self.out.clear();
            self.pos = 0;
            if self.scratch.is_empty() {
                self.scratch = vec![0u8; 64 * 1024];
            }
            decode_deflate_block(
                &mut self.dec,
                &payload[2..],
                &mut self.out,
                &mut self.scratch,
            )?;
        }
        let n = (self.out.len() - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Decode one complete raw-DEFLATE stream into `out` (one MSZIP block).
fn decode_deflate_block(
    dec: &mut compcol::deflate::Decoder,
    input: &[u8],
    out: &mut Vec<u8>,
    scratch: &mut [u8],
) -> io::Result<()> {
    let mut consumed = 0usize;
    let err = |e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("cab: MSZIP decode: {e}"),
        )
    };
    loop {
        let (p, status) = dec.decode(&input[consumed..], scratch).map_err(err)?;
        out.extend_from_slice(&scratch[..p.written]);
        consumed += p.consumed;
        match status {
            Status::StreamEnd => return Ok(()),
            Status::OutputFull => continue,
            Status::InputEmpty => break,
        }
    }
    loop {
        let (p, status) = dec.finish(scratch).map_err(err)?;
        out.extend_from_slice(&scratch[..p.written]);
        if matches!(status, Status::StreamEnd) || p.written == 0 {
            break;
        }
    }
    Ok(())
}
