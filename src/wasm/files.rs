//! File-backed operations run in a dedicated browser worker. Only the
//! manifest and bounded slices cross the Wasm boundary. Offsets are JS
//! numbers, never wasm32 pointers or lengths.

use std::io::{self, Read, Seek, SeekFrom, Write};
use wasm_bindgen::prelude::*;

use super::{size_arg, to_js};
use crate::block::BlockDevice;
use crate::inspect::{self, AnyFs};
use crate::memconv::{StreamOptions, write_streaming};
use crate::repack::{self, RepackMeta, RepackSink};
use crate::{Error, Result};

#[wasm_bindgen]
extern "C" {
    #[derive(Clone)]
    pub type BrowserIo;

    #[wasm_bindgen(method, catch, js_name = readAt)]
    fn read_at_js(
        io: &BrowserIo,
        index: i32,
        offset: f64,
        buf: &mut [u8],
    ) -> std::result::Result<(), JsValue>;
    #[wasm_bindgen(method, catch, js_name = writeAt)]
    fn write_at_js(io: &BrowserIo, offset: f64, buf: &[u8]) -> std::result::Result<(), JsValue>;
    #[wasm_bindgen(method, catch, js_name = resize)]
    fn resize_js(io: &BrowserIo, size: f64) -> std::result::Result<(), JsValue>;
}

const OUTPUT: i32 = -1;
const MAX_OFFSET: u64 = (1 << 53) - 1;
const CHUNK: usize = 1024 * 1024;

struct Device {
    io: BrowserIo,
    index: i32,
    pos: u64,
    size: u64,
}

fn io_error(err: JsValue) -> io::Error {
    io::Error::other(err.as_string().unwrap_or_else(|| format!("{err:?}")))
}

fn checked_offset(n: i128) -> io::Result<u64> {
    if !(0..=MAX_OFFSET as i128).contains(&n) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid file offset",
        ));
    }
    Ok(n as u64)
}

impl Device {
    fn new(io: &BrowserIo, index: i32, size: u64) -> Self {
        Self {
            io: io.clone(),
            index,
            pos: 0,
            size,
        }
    }
}

impl Read for Device {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = (buf.len().min(CHUNK) as u64).min(self.size.saturating_sub(self.pos)) as usize;
        if n != 0 {
            self.io
                .read_at_js(self.index, self.pos as f64, &mut buf[..n])
                .map_err(io_error)?;
            self.pos += n as u64;
        }
        Ok(n)
    }
}

impl Write for Device {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.index != OUTPUT {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "read-only source",
            ));
        }
        let n = buf.len().min(CHUNK);
        let end = checked_offset(self.pos as i128 + n as i128)?;
        self.io
            .write_at_js(self.pos as f64, &buf[..n])
            .map_err(io_error)?;
        self.pos = end;
        self.size = self.size.max(end);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        // The worker flushes and closes the output handle before download.
        Ok(())
    }
}

impl Seek for Device {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.pos = checked_offset(match pos {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(n) => self.size as i128 + n as i128,
            SeekFrom::Current(n) => self.pos as i128 + n as i128,
        })?;
        Ok(self.pos)
    }
}

impl BlockDevice for Device {
    fn block_size(&self) -> u32 {
        512
    }
    fn total_size(&self) -> u64 {
        self.size
    }
    fn sync(&mut self) -> Result<()> {
        Ok(())
    }
    fn can_grow(&self) -> bool {
        self.index == OUTPUT
    }
    fn grow_to(&mut self, size: u64) -> Result<()> {
        if size > self.size {
            if !self.can_grow() {
                return Err(Error::Unsupported("read-only source".into()));
            }
            checked_offset(size as i128)?;
            self.io.resize_js(size as f64).map_err(io_error)?;
            self.size = size;
        }
        Ok(())
    }
    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        self.seek(SeekFrom::Start(offset))?;
        self.write_all(buf)?;
        Ok(())
    }
}

/// Inspect the partition table without indexing or expanding an archive.
#[wasm_bindgen(js_name = filePartitions)]
pub fn file_partitions(io: &BrowserIo, size: f64) -> std::result::Result<String, JsValue> {
    let mut dev = Device::new(io, 0, size_arg(size)?);
    let Some(table) = inspect::detect_partition_table(&mut dev).map_err(to_js)? else {
        return Ok("[]".into());
    };
    let parts: Vec<_> = table
        .partitions()
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let kind = crate::part::slice_partition(table.as_table(), &mut dev, i)
                .ok()
                .and_then(|mut slice| inspect::detect_fs(&mut slice).ok())
                .map(|kind| format!("{kind:?}"));
            serde_json::json!({
                "index": i + 1, "name": p.name, "fs": kind,
                "size": p.size_lba.saturating_mul(512),
            })
        })
        .collect();
    serde_json::to_string(&parts).map_err(to_js)
}

#[derive(serde::Deserialize)]
struct Entry {
    path: String,
    // A directory has no size. A zero-byte file has size 0.
    size: Option<u64>,
    #[serde(default)]
    mtime: u32,
}

fn walk_files(io: &BrowserIo, entries: Vec<Entry>, sink: &mut dyn RepackSink) -> Result<()> {
    for (index, entry) in entries.into_iter().enumerate() {
        let meta = RepackMeta {
            mode: if entry.size.is_some() { 0o644 } else { 0o755 },
            mtime: entry.mtime,
            ..Default::default()
        };
        if let Some(len) = entry.size {
            checked_offset(len as i128)?;
            let mut file = Device::new(io, index as i32, len);
            sink.put_file(&entry.path, &mut file, len, meta, &[])?;
        } else {
            sink.put_dir(&entry.path, meta, &[])?;
        }
    }
    Ok(())
}

fn walk_image(dev: &mut dyn BlockDevice, sink: &mut dyn RepackSink) -> Result<()> {
    #[cfg(feature = "tar")]
    {
        use crate::compression;
        use crate::fs::tar::{header::Header, stream::TarArchiveStream};
        let mut first = [0; 512];
        let n = dev.total_size().min(512) as usize;
        dev.read_at(0, &mut first[..n])?;
        dev.rewind()?;
        if let Some(codec) = compression::detect_magic(&first[..n]) {
            // Sequential tar needs no scratch copy of the expanded input.
            // A compressed raw disk can also begin with two zero sectors:
            // never mistake that for an empty archive.
            let mut decoded = compression::make_reader(codec, dev)?;
            decoded.read_exact(&mut first)?;
            if !Header::checksum_ok(&first) {
                return Err(Error::Unsupported(
                    "Repack supports compressed tar archives. Decompress other images first."
                        .into(),
                ));
            }
            let stream = first.as_slice().chain(&mut decoded);
            repack::walk_stream(&mut TarArchiveStream::new(stream), sink)?;
            // Consume padding and validate the codec trailer.
            io::copy(&mut decoded, &mut io::sink())?;
            return Ok(());
        }
        if n == 512 && Header::checksum_ok(&first) {
            return repack::walk_stream(&mut TarArchiveStream::new(dev), sink);
        }
    }
    let mut fs = AnyFs::open(dev)?;
    inspect::require_settled_ext(&mut fs, dev, false)?;
    repack::walk_anyfs(&mut fs, dev, sink)
}

/// Build from a list of files or repack an existing archive / disk
/// partition. The JS worker retains the File objects and owns the output.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Job {
    target: String,
    #[serde(default)]
    volume_id: String,
    #[serde(default)]
    store_zip: bool,
    entries: Option<Vec<Entry>>,
    source_size: Option<u64>,
    partition: Option<usize>,
}

#[wasm_bindgen(js_name = packFiles)]
pub fn pack_files(io: &BrowserIo, job: &str) -> std::result::Result<f64, JsValue> {
    let job: Job = serde_json::from_str(job).map_err(to_js)?;
    let opts = StreamOptions {
        volume_id: job.volume_id,
        store_zip: job.store_zip,
    };
    let mut out = Device::new(io, OUTPUT, 0);
    let size = repack::require_complete(|| {
        write_streaming(&job.target, &mut out, &opts, |sink| {
            if let Some(entries) = job.entries {
                return walk_files(io, entries, sink);
            }
            let size = job
                .source_size
                .ok_or_else(|| Error::InvalidArgument("missing input".into()))?;
            checked_offset(size as i128)?;
            let mut src = Device::new(io, 0, size);
            if let Some(table) = inspect::detect_partition_table(&mut src)? {
                let index = job
                    .partition
                    .and_then(|n| n.checked_sub(1))
                    .ok_or_else(|| Error::InvalidArgument("choose a source partition".into()))?;
                let mut part = crate::part::slice_partition(table.as_table(), &mut src, index)?;
                return walk_image(&mut part, sink);
            }
            walk_image(&mut src, sink)
        })
    })
    .map_err(to_js)?;
    Ok(size as f64)
}
