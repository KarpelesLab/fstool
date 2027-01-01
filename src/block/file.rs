//! On-disk [`BlockDevice`] backed by a regular file *or* a real block
//! device (e.g. `/dev/sdb`, `/dev/nvme0n1`).
//!
//! For regular files: newly created backends call `set_len` so the file
//! appears at the right capacity without touching any data blocks — on
//! filesystems that support sparse files (every modern Linux filesystem)
//! the unwritten regions cost zero on-disk bytes until written.
//!
//! For block devices: `set_len` is skipped (you can't truncate a block
//! device), the capacity is queried via the kernel ioctl
//! (`BLKGETSIZE64` on Linux, `DKIOCGETBLOCKCOUNT`×`DKIOCGETBLOCKSIZE` on
//! macOS), and the file is opened with `O_EXCL` so the kernel refuses
//! the open if any of the device's partitions is mounted.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use super::{BlockDevice, LockedFile};
use crate::Result;

/// True when `path` refers to a block device. False everywhere on Windows
/// (block-device paths there look like `\\.\PhysicalDriveN` and need a
/// completely different code path that v1 doesn't ship).
pub fn is_block_device(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let Ok(meta) = std::fs::metadata(path) else {
            return false;
        };
        let ft = meta.file_type();
        if ft.is_block_device() {
            return true;
        }
        // macOS exposes every disk twice: `/dev/diskN` (buffered, a block
        // device) and `/dev/rdiskN` (raw, a *character* device). Both take
        // the same DKIOC* size ioctls; without this a raw node reads as a
        // 0-byte regular file.
        #[cfg(target_os = "macos")]
        if ft.is_char_device()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("rdisk"))
        {
            return true;
        }
        false
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Total byte size of an opened block device. Errors on platforms without
/// an ioctl implementation (anything other than Linux/macOS), and in a
/// build without the `unix-host` feature, which is what the ioctls need.
#[cfg(all(unix, feature = "unix-host"))]
fn block_device_size(file: &File) -> io::Result<u64> {
    use std::os::fd::AsFd;
    let fd = oscall::BorrowedHandle::from(file.as_fd());
    #[cfg(target_os = "linux")]
    {
        // `BLKGETSIZE64`: kernel writes the device size in bytes into a u64
        // out-parameter. The constant is the same across Linux archs
        // (0x80081272) — the macro uses sizeof(size_t) = 8 by convention
        // here, regardless of the running arch's actual size_t width.
        const BLKGETSIZE64: core::ffi::c_ulong = 0x8008_1272;
        let mut size: u64 = 0;
        // SAFETY: the request writes a `u64` through the pointer.
        unsafe { oscall::io::unix::ioctl(fd, BLKGETSIZE64, (&raw mut size).cast()) }?;
        Ok(size)
    }
    #[cfg(target_os = "macos")]
    {
        // macOS doesn't expose a single "byte size" ioctl — we multiply
        // block count by block size. Constants from <sys/disk.h>.
        const DKIOCGETBLOCKCOUNT: core::ffi::c_ulong = 0x4008_6419;
        const DKIOCGETBLOCKSIZE: core::ffi::c_ulong = 0x4004_6418;
        let mut count: u64 = 0;
        let mut bs: u32 = 0;
        // SAFETY: the requests write a `u64` and a `u32` respectively.
        unsafe { oscall::io::unix::ioctl(fd, DKIOCGETBLOCKCOUNT, (&raw mut count).cast()) }?;
        unsafe { oscall::io::unix::ioctl(fd, DKIOCGETBLOCKSIZE, (&raw mut bs).cast()) }?;
        Ok(count.saturating_mul(bs as u64))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = fd;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "fstool: block-device size query not implemented on this Unix",
        ))
    }
}

#[cfg(not(all(unix, feature = "unix-host")))]
fn block_device_size(_file: &File) -> io::Result<u64> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "fstool: block devices are only supported on Unix in v1",
    ))
}

/// Default advisory sector size for new file-backed images.
pub const DEFAULT_SECTOR: u32 = 512;

/// A [`BlockDevice`] backed by `std::fs::File`. Opened read+write by
/// [`Self::create`] / [`Self::open`]; opened read-only (and refusing
/// writes early at the API surface) by [`Self::open_read_only`].
/// On Unix and Windows regular files take [`LockedFile`] advisory locks for the
/// handle's lifetime, shared for readers and exclusive for writers.
#[derive(Debug)]
pub struct FileBackend {
    file: LockedFile,
    size: u64,
    block_size: u32,
    /// True when the underlying file was opened `O_RDONLY`. Writes
    /// would fail at the syscall level anyway, but we surface the
    /// refusal at the BlockDevice API so callers get a clean
    /// `PermissionDenied` instead of a syscall-level errno.
    read_only: bool,
    /// The `Read` / `Write` / `Seek` cursor. Kept here rather than in the
    /// kernel so every transfer is one positional syscall (`pread` /
    /// `pwrite`) with no `lseek` beside it.
    pos: u64,
    /// Every byte at or past this offset is known to read as zero: a
    /// regular file [`FileBackend::create`] just truncated starts at 0 and
    /// the mark rises with each write. [`BlockDevice::zero_range`] skips
    /// what lies above it, so zeroing a fresh image (as a filesystem
    /// format does) neither costs I/O nor fills in the file's holes.
    /// `u64::MAX` — nothing known — for opened files and block devices.
    zero_from: u64,
    /// True for a regular file (as opposed to a block device). Only a
    /// regular file can be lengthened with `set_len` or have holes
    /// punched in it.
    regular: bool,
    /// Cleared the first time punching a hole fails (a host filesystem
    /// without hole punching), so later `zero_range` calls go straight to
    /// writing zeros instead of retrying a call bound to fail.
    punch_holes: bool,
}

impl FileBackend {
    /// Create a fresh image file of exactly `size` bytes, sparsely allocated.
    /// Truncates any existing file at the path.
    ///
    /// If the path resolves to a block device (`/dev/sdX`, etc.), the
    /// `size` argument is treated as a *minimum* — the actual capacity is
    /// read from the kernel and used as-is, the file is opened without
    /// truncating, and `O_EXCL` makes the open fail if any partition is
    /// mounted. The device must be at least `size` bytes.
    pub fn create<P: AsRef<Path>>(path: P, size: u64) -> Result<Self> {
        Self::create_with_block_size(path, size, DEFAULT_SECTOR)
    }

    /// Exclusively create a new regular file. Refuse existing paths.
    pub fn create_new(path: impl AsRef<Path>, size: u64) -> Result<Self> {
        let path = path.as_ref();
        let file = LockedFile::create_new(path)?;
        Self::fresh(file, size, DEFAULT_SECTOR).inspect_err(|_| {
            let _ = std::fs::remove_file(path);
        })
    }

    /// Create with an explicit advisory sector size.
    pub fn create_with_block_size<P: AsRef<Path>>(
        path: P,
        size: u64,
        block_size: u32,
    ) -> Result<Self> {
        assert!(
            block_size.is_power_of_two(),
            "block_size must be a power of two"
        );
        let p = path.as_ref();
        if p.exists() && is_block_device(p) {
            let file = LockedFile::acquire(open_existing_for_write(p, true)?, false)?;
            let actual = block_device_size(&file).map_err(crate::Error::from)?;
            if actual < size {
                return Err(crate::Error::InvalidArgument(format!(
                    "fstool: block device {} is {} bytes, need at least {}",
                    p.display(),
                    actual,
                    size
                )));
            }
            return Ok(Self {
                file,
                size: actual,
                block_size,
                read_only: false,
                pos: 0,
                zero_from: u64::MAX,
                regular: false,
                punch_holes: false,
            });
        }
        Self::fresh(LockedFile::create(p)?, size, block_size)
    }

    fn fresh(file: LockedFile, size: u64, block_size: u32) -> Result<Self> {
        file.set_len(size)?;
        Ok(Self {
            file,
            size,
            block_size,
            read_only: false,
            pos: 0,
            // Truncated to nothing and then extended: all of it is hole.
            zero_from: 0,
            regular: true,
            punch_holes: true,
        })
    }

    /// Open an existing image file or block device. For regular files the
    /// capacity is the file's current length; for block devices it's the
    /// device's real size queried from the kernel.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        Self::open_with_block_size(path, DEFAULT_SECTOR)
    }

    /// Open with an explicit advisory sector size.
    pub fn open_with_block_size<P: AsRef<Path>>(path: P, block_size: u32) -> Result<Self> {
        assert!(
            block_size.is_power_of_two(),
            "block_size must be a power of two"
        );
        let p = path.as_ref();
        let is_block = is_block_device(p);
        let file = LockedFile::acquire(open_existing_for_write(p, is_block)?, false)?;
        let size = if is_block {
            block_device_size(&file).map_err(crate::Error::from)?
        } else {
            file.metadata()?.len()
        };
        Ok(Self {
            file,
            size,
            block_size,
            read_only: false,
            pos: 0,
            zero_from: u64::MAX,
            regular: !is_block,
            punch_holes: !is_block,
        })
    }

    /// Open an existing image file (or block device) read-only. The
    /// underlying `File` is opened `O_RDONLY` — any write that slips
    /// past the BlockDevice API would fail at the syscall. Use this
    /// when the caller is doing strictly read-only work (`fstool
    /// shell --ro`, the read-side of `fstool ls` / `cat`, …) and
    /// wants belt-and-braces protection against accidental writes.
    pub fn open_read_only<P: AsRef<Path>>(path: P) -> Result<Self> {
        Self::open_read_only_with_block_size(path, DEFAULT_SECTOR)
    }

    /// Read-only open with an explicit advisory sector size.
    pub fn open_read_only_with_block_size<P: AsRef<Path>>(
        path: P,
        block_size: u32,
    ) -> Result<Self> {
        assert!(
            block_size.is_power_of_two(),
            "block_size must be a power of two"
        );
        let p = path.as_ref();
        let is_block = is_block_device(p);
        let file = LockedFile::open(p, true)?;
        let size = if is_block {
            block_device_size(&file).map_err(crate::Error::from)?
        } else {
            file.metadata()?.len()
        };
        Ok(Self {
            file,
            size,
            block_size,
            read_only: true,
            pos: 0,
            zero_from: u64::MAX,
            regular: !is_block,
            punch_holes: false,
        })
    }

    /// Resize a regular file under the same exclusive lock used for the
    /// tail scan. Consume the handle so no cached geometry survives.
    pub(crate) fn finish_resize(self, new_size: u64) -> Result<()> {
        if !self.can_grow() {
            return Err(crate::Error::Unsupported(
                "resize: expected a writable regular file".into(),
            ));
        }
        self.file.set_len(new_size)?;
        self.file.sync_all()?;
        Ok(())
    }

    /// Whether this backend was opened read-only.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }
}

/// Open an existing path read+write, optionally with `O_EXCL` (used for
/// block devices so the kernel refuses an open while any partition is
/// mounted). `O_EXCL` on a regular file would prevent re-opening, so it's
/// only set for block devices.
fn open_existing_for_write(path: &Path, exclusive: bool) -> io::Result<File> {
    // Linux: oscall's exclusive open — `O_EXCL` without `O_CREAT`, which
    // fails with `EBUSY` while the device is mounted or otherwise held.
    #[cfg(all(target_os = "linux", feature = "unix-host"))]
    if exclusive {
        use oscall::fs::linux::OpenOptionsExt as _;
        let opts = oscall::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .exclusive(true);
        let handle = oscall::fs::open(path, &opts)?;
        return Ok(File::from(std::os::fd::OwnedFd::from(handle)));
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    // macOS has no exclusive open in oscall; pass `O_EXCL` (0x0800 in
    // <sys/fcntl.h>) as before.
    #[cfg(all(target_os = "macos", feature = "unix-host"))]
    if exclusive {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0800);
    }
    let _ = exclusive;
    opts.open(path)
}

/// One positional read at `offset`; the file's own cursor is not used.
fn pread(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::read_at(file, buf, offset)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::FileExt::seek_read(file, buf, offset)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut f = file;
        f.seek(SeekFrom::Start(offset))?;
        f.read(buf)
    }
}

/// One positional write at `offset`; the file's own cursor is not used.
fn pwrite(file: &File, buf: &[u8], offset: u64) -> io::Result<usize> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::write_at(file, buf, offset)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::FileExt::seek_write(file, buf, offset)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut f = file;
        f.seek(SeekFrom::Start(offset))?;
        f.write(buf)
    }
}

/// Positional `read_exact`: fills `buf` from `offset` without using or
/// moving the file cursor (on Windows the cursor does move).
pub(crate) fn pread_exact(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match pread(file, buf, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            Ok(n) => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Positional `write_all`; see `pread_exact`.
pub(crate) fn pwrite_all(file: &File, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match pwrite(file, buf, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(n) => {
                buf = &buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Release the storage behind `[offset, offset + len)` of a regular file,
/// keeping its length: the range reads back as zeros. oscall's
/// `punch_hole`: `fallocate(PUNCH_HOLE | KEEP_SIZE)` on Linux,
/// `F_PUNCHHOLE` on macOS, `FSCTL_SET_ZERO_DATA` on Windows (which leaves
/// the file marked sparse). A host filesystem that cannot punch holes
/// fails with `Unsupported`, and the caller falls back to writing zeros.
#[cfg(all(any(unix, windows), feature = "unix-host"))]
pub(crate) fn punch_hole(file: &File, offset: u64, len: u64) -> io::Result<()> {
    #[cfg(unix)]
    let handle = {
        use std::os::fd::AsFd;
        oscall::BorrowedHandle::from(file.as_fd())
    };
    #[cfg(windows)]
    let handle = {
        use std::os::windows::io::AsHandle;
        oscall::BorrowedHandle::from(file.as_handle())
    };
    oscall::fs::punch_hole(handle, offset, len)?;
    Ok(())
}

#[cfg(not(all(any(unix, windows), feature = "unix-host")))]
pub(crate) fn punch_hole(_file: &File, _offset: u64, _len: u64) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "fstool: hole punching needs the `unix-host` feature",
    ))
}

/// Bytes [`FileBackend::zero_range`] writes per syscall.
const ZERO_CHUNK: usize = 64 * 1024;

impl FileBackend {
    fn refuse_read_only(&self) -> io::Result<()> {
        if self.read_only {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "FileBackend opened read-only — write refused",
            ));
        }
        Ok(())
    }

    /// Bounds-check `[offset, offset + len)` against the capacity.
    fn check(&self, offset: u64, len: u64) -> Result<u64> {
        let size = self.size;
        match offset.checked_add(len) {
            Some(end) if end <= size => Ok(end),
            _ => Err(crate::Error::OutOfBounds { offset, len, size }),
        }
    }

    /// Record that `[.., end)` may now hold data.
    fn note_written(&mut self, end: u64) {
        if end > self.zero_from {
            self.zero_from = end;
        }
    }
}

impl Read for FileBackend {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = pread(&self.file, buf, self.pos)?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Write for FileBackend {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.refuse_read_only()?;
        let remaining = self.size.saturating_sub(self.pos);
        if remaining == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "write past end of FileBackend",
            ));
        }
        let n = remaining.min(buf.len() as u64) as usize;
        let n = pwrite(&self.file, &buf[..n], self.pos)?;
        self.pos += n as u64;
        self.note_written(self.pos);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.read_only {
            // No writes happened — flush is a no-op.
            return Ok(());
        }
        self.file.flush()
    }
}

impl Seek for FileBackend {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(d) => self.size.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        let new = new.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid seek to a negative or overflowing position",
            )
        })?;
        self.pos = new;
        Ok(new)
    }
}

/// For regular files only. This can move the host file descriptor's
/// cursor. Callers must use positional I/O or seek explicitly afterwards.
pub(crate) fn file_data_range(
    file: &File,
    offset: u64,
    size: u64,
) -> io::Result<Option<std::ops::Range<u64>>> {
    if offset >= size {
        return Ok(None);
    }
    #[cfg(all(feature = "unix-host", any(target_os = "linux", target_os = "macos")))]
    {
        use oscall::io::unix::{seek_data, seek_hole};
        use std::os::fd::AsFd;
        let handle = oscall::BorrowedHandle::from(file.as_fd());
        match seek_data(handle, offset) {
            Ok(Some(start)) if (offset..size).contains(&start) => {
                if let Ok(Some(end)) = seek_hole(handle, start)
                    && end > start
                {
                    return Ok(Some(start..end.min(size)));
                }
            }
            // SEEK_DATA signals both a hole to EOF and offset past EOF.
            // A truncated input must still fail, even if it lost just zeros.
            Ok(None) if file.metadata()?.len() == size => return Ok(None),
            _ => {}
        }
    }
    #[cfg(not(all(feature = "unix-host", any(target_os = "linux", target_os = "macos"))))]
    let _ = file;
    // Filesystems that lack extent seeking are still readable.
    Ok(Some(offset..size))
}

impl BlockDevice for FileBackend {
    fn block_size(&self) -> u32 {
        self.block_size
    }

    fn total_size(&self) -> u64 {
        self.size
    }

    fn next_data_range(&mut self, offset: u64) -> Result<Option<std::ops::Range<u64>>> {
        if self.regular {
            return Ok(file_data_range(&self.file, offset, self.size)?);
        }
        Ok((offset < self.size).then_some(offset..self.size))
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> Result<()> {
        let end = self.check(offset, len)?;
        if len == 0 {
            return Ok(());
        }
        self.refuse_read_only()?;
        // What lies at or past `zero_from` already reads as zero (and is
        // most likely a hole): leave it alone.
        let stop = end.min(self.zero_from.max(offset));
        if stop == offset {
            self.pos = end;
            return Ok(());
        }
        // Below the mark, a hole both zeroes the range and gives its
        // storage back to the host, which is what a filesystem freeing
        // blocks wants. Where that is not possible, zero writes read back
        // the same.
        if self.punch_holes {
            match punch_hole(&self.file, offset, stop - offset) {
                Ok(()) => {
                    self.pos = end;
                    return Ok(());
                }
                Err(_) => self.punch_holes = false,
            }
        }
        let zero = vec![0u8; (stop - offset).min(ZERO_CHUNK as u64) as usize];
        let mut at = offset;
        while at < stop {
            let n = (stop - at).min(ZERO_CHUNK as u64) as usize;
            pwrite_all(&self.file, &zero[..n], at)?;
            at += n as u64;
        }
        self.pos = end;
        Ok(())
    }

    fn discard(&mut self, offset: u64, len: u64) -> Result<()> {
        if self.read_only || !self.punch_holes {
            return Ok(());
        }
        let Ok(stop) = self.check(offset, len) else {
            return Ok(());
        };
        // Above the high-water mark nothing was ever written: already a
        // hole.
        let stop = stop.min(self.zero_from);
        if offset >= stop {
            return Ok(());
        }
        // A hint, not a promise: where the host cannot punch holes the
        // freed bytes simply stay, and later discards skip the attempt.
        if punch_hole(&self.file, offset, stop - offset).is_err() {
            self.punch_holes = false;
        }
        Ok(())
    }

    fn sync(&mut self) -> Result<()> {
        self.file.sync_data()?;
        Ok(())
    }

    // `max_size` keeps its `None` default: the host filesystem's largest
    // file is not something it reports portably, and its free space is
    // what binds first in practice.
    fn can_grow(&self) -> bool {
        self.regular && !self.read_only
    }

    fn grow_to(&mut self, new_size: u64) -> Result<()> {
        let old = self.size;
        if new_size <= old {
            return Ok(());
        }
        if !self.can_grow() {
            return Err(crate::Error::Unsupported(if self.read_only {
                "FileBackend opened read-only cannot grow".into()
            } else {
                "a block device cannot grow".into()
            }));
        }
        // `set_len` leaves the added range a hole: no storage is taken
        // until something is written there.
        self.file.set_len(new_size)?;
        self.size = new_size;
        // The new tail reads as zero, so the mark may drop to the old end
        // (it never rises: what lay past it before still reads as zero).
        self.zero_from = self.zero_from.min(old);
        Ok(())
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let end = self.check(offset, buf.len() as u64)?;
        pread_exact(&self.file, buf, offset)?;
        self.pos = end;
        Ok(())
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        let end = self.check(offset, buf.len() as u64)?;
        self.refuse_read_only()?;
        pwrite_all(&self.file, buf, offset)?;
        self.pos = end;
        self.note_written(end);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    fn temp_path() -> NamedTempFile {
        NamedTempFile::new().expect("tempfile")
    }

    #[test]
    fn create_sets_length() {
        let tmp = temp_path();
        let dev = FileBackend::create(tmp.path(), 1024).unwrap();
        assert_eq!(dev.total_size(), 1024);
        assert_eq!(std::fs::metadata(tmp.path()).unwrap().len(), 1024);
    }

    #[test]
    fn create_reads_back_as_zero() {
        let tmp = temp_path();
        let mut dev = FileBackend::create(tmp.path(), 4096).unwrap();
        let mut buf = [0xffu8; 64];
        dev.read_at(0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));
    }

    #[test]
    fn write_then_read_roundtrip() {
        let tmp = temp_path();
        let mut dev = FileBackend::create(tmp.path(), 8192).unwrap();
        let payload: Vec<u8> = (0..512u16).map(|i| (i & 0xff) as u8).collect();
        dev.write_at(1024, &payload).unwrap();
        let mut got = vec![0u8; 512];
        dev.read_at(1024, &mut got).unwrap();
        assert_eq!(payload, got);
    }

    #[test]
    fn write_at_past_end_rejected() {
        let tmp = temp_path();
        let mut dev = FileBackend::create(tmp.path(), 128).unwrap();
        let err = dev.write_at(100, &[0u8; 64]).unwrap_err();
        assert!(matches!(err, crate::Error::OutOfBounds { .. }));
    }

    #[test]
    fn reopen_preserves_size_and_content() {
        let tmp = temp_path();
        {
            let mut dev = FileBackend::create(tmp.path(), 4096).unwrap();
            dev.write_at(2000, b"hello, fstool").unwrap();
            dev.sync().unwrap();
        }
        let mut dev = FileBackend::open(tmp.path()).unwrap();
        assert_eq!(dev.total_size(), 4096);
        let mut buf = [0u8; 13];
        dev.read_at(2000, &mut buf).unwrap();
        assert_eq!(&buf, b"hello, fstool");
    }

    #[test]
    fn zero_range_skips_the_untouched_tail_of_a_fresh_file() {
        let tmp = temp_path();
        let mut dev = FileBackend::create(tmp.path(), 1 << 20).unwrap();
        assert_eq!(dev.zero_from, 0);
        dev.write_at(4096, &[0xaa; 100]).unwrap();
        assert_eq!(dev.zero_from, 4196);
        // Zeroing everything must still clear what was written…
        dev.zero_range(0, 1 << 20).unwrap();
        let mut buf = vec![0xffu8; 1 << 20];
        dev.read_at(0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));
        // …without writing past the mark (it did not move).
        assert_eq!(dev.zero_from, 4196);
        dev.zero_range(8192, 4096).unwrap();
        assert_eq!(dev.zero_from, 4196);
        // Streaming writes move the mark too.
        dev.seek(SeekFrom::Start(10_000)).unwrap();
        dev.write_all(b"xyz").unwrap();
        assert_eq!(dev.zero_from, 10_003);
        dev.zero_range(9_000, 2_000).unwrap();
        let mut got = [0xffu8; 3];
        dev.read_at(10_000, &mut got).unwrap();
        assert_eq!(got, [0, 0, 0]);
    }

    #[test]
    fn opened_file_trusts_nothing_to_be_zero() {
        let tmp = temp_path();
        std::fs::write(tmp.path(), [0x55u8; 8192]).unwrap();
        let mut dev = FileBackend::open(tmp.path()).unwrap();
        assert_eq!(dev.zero_from, u64::MAX);
        dev.zero_range(1000, 5000).unwrap();
        let mut buf = [0u8; 8192];
        dev.read_at(0, &mut buf).unwrap();
        assert!(buf[..1000].iter().all(|&b| b == 0x55));
        assert!(buf[1000..6000].iter().all(|&b| b == 0));
        assert!(buf[6000..].iter().all(|&b| b == 0x55));
    }

    #[test]
    fn cursor_follows_positional_and_streaming_io() {
        let tmp = temp_path();
        let mut dev = FileBackend::create(tmp.path(), 4096).unwrap();
        dev.write_at(100, b"abcdef").unwrap();
        // The trait's positional calls leave the cursor at their end.
        assert_eq!(dev.stream_position().unwrap(), 106);
        dev.seek(SeekFrom::Start(102)).unwrap();
        let mut two = [0u8; 2];
        dev.read_exact(&mut two).unwrap();
        assert_eq!(&two, b"cd");
        assert_eq!(dev.seek(SeekFrom::Current(-4)).unwrap(), 100);
        assert_eq!(dev.seek(SeekFrom::End(-96)).unwrap(), 4000);
        assert!(dev.seek(SeekFrom::Current(-5000)).is_err());
        // A streaming write is capped at the capacity.
        dev.seek(SeekFrom::Start(4094)).unwrap();
        assert_eq!(dev.write(b"wxyz").unwrap(), 2);
        assert!(dev.write(b"z").is_err());
        // Reads short at the end of the file.
        dev.seek(SeekFrom::Start(4090)).unwrap();
        let mut tail = [0u8; 16];
        assert_eq!(dev.read(&mut tail).unwrap(), 6);
        assert_eq!(&tail[4..6], b"wx");
    }

    #[test]
    fn read_only_refuses_writes_and_zeroing() {
        let tmp = temp_path();
        std::fs::write(tmp.path(), [1u8; 1024]).unwrap();
        let mut dev = FileBackend::open_read_only(tmp.path()).unwrap();
        assert!(dev.write_at(0, b"x").is_err());
        assert!(dev.zero_range(0, 10).is_err());
        let mut b = [0u8; 4];
        dev.read_at(1020, &mut b).unwrap();
        assert_eq!(b, [1; 4]);
    }

    #[test]
    fn grow_to_extends_sparsely_and_reads_zero() {
        let tmp = temp_path();
        let mut dev = FileBackend::create(tmp.path(), 4096).unwrap();
        assert!(dev.can_grow());
        dev.write_at(4000, b"tail").unwrap();
        // Writes past the end stay rejected: growth is explicit only.
        assert!(dev.write_at(4096, b"x").is_err());
        dev.grow_to(1 << 20).unwrap();
        assert_eq!(dev.total_size(), 1 << 20);
        assert_eq!(std::fs::metadata(tmp.path()).unwrap().len(), 1 << 20);
        let mut buf = vec![0xffu8; (1 << 20) - 4000];
        dev.read_at(4000, &mut buf).unwrap();
        assert_eq!(&buf[..4], b"tail");
        assert!(buf[4..].iter().all(|&b| b == 0));
        dev.write_at((1 << 20) - 3, b"end").unwrap();
        // Never shrinks.
        dev.grow_to(10).unwrap();
        assert_eq!(dev.total_size(), 1 << 20);
        assert!(dev.write_at(1 << 20, b"x").is_err());
    }

    #[test]
    fn grow_to_lowers_the_zero_mark_of_an_opened_file() {
        let tmp = temp_path();
        std::fs::write(tmp.path(), [0x55u8; 1024]).unwrap();
        let mut dev = FileBackend::open(tmp.path()).unwrap();
        assert!(dev.can_grow());
        assert_eq!(dev.zero_from, u64::MAX);
        dev.grow_to(8192).unwrap();
        assert_eq!(dev.zero_from, 1024);
        let mut buf = [0xffu8; 8192];
        dev.read_at(0, &mut buf).unwrap();
        assert!(buf[..1024].iter().all(|&b| b == 0x55));
        assert!(buf[1024..].iter().all(|&b| b == 0));
    }

    #[test]
    fn read_only_cannot_grow() {
        let tmp = temp_path();
        std::fs::write(tmp.path(), [1u8; 1024]).unwrap();
        let mut dev = FileBackend::open_read_only(tmp.path()).unwrap();
        assert!(!dev.can_grow());
        dev.grow_to(512).unwrap();
        assert!(matches!(
            dev.grow_to(2048),
            Err(crate::Error::Unsupported(_))
        ));
        assert_eq!(std::fs::metadata(tmp.path()).unwrap().len(), 1024);
    }

    #[test]
    fn zero_range_on_written_data_reads_back_zero() {
        // Exercises the hole-punching path where the host supports it and
        // the zero-write fallback elsewhere; either must read back zeros.
        let tmp = temp_path();
        let mut dev = FileBackend::create(tmp.path(), 1 << 20).unwrap();
        dev.write_at(0, &vec![0xaa; 1 << 20]).unwrap();
        dev.zero_range(4096, 65536).unwrap();
        dev.zero_range(100_001, 3).unwrap();
        let mut buf = vec![0u8; 1 << 20];
        dev.read_at(0, &mut buf).unwrap();
        assert!(buf[..4096].iter().all(|&b| b == 0xaa));
        assert!(buf[4096..69632].iter().all(|&b| b == 0));
        assert!(buf[69632..100_001].iter().all(|&b| b == 0xaa));
        assert!(buf[100_001..100_004].iter().all(|&b| b == 0));
        assert!(buf[100_004..].iter().all(|&b| b == 0xaa));
        assert_eq!(dev.total_size(), 1 << 20);
        assert_eq!(std::fs::metadata(tmp.path()).unwrap().len(), 1 << 20);
    }

    #[cfg(all(target_os = "linux", feature = "unix-host"))]
    #[test]
    fn zero_range_releases_storage_on_linux() {
        use std::os::unix::fs::MetadataExt;
        let tmp = temp_path();
        let mut dev = FileBackend::create(tmp.path(), 4 << 20).unwrap();
        dev.write_at(0, &vec![0xaa; 4 << 20]).unwrap();
        dev.sync().unwrap();
        let before = std::fs::metadata(tmp.path()).unwrap().blocks();
        dev.zero_range(0, 4 << 20).unwrap();
        let after = std::fs::metadata(tmp.path()).unwrap().blocks();
        // tmpfs, ext4, xfs and btrfs all punch holes; a host filesystem
        // that cannot just keeps the zero writes.
        if dev.punch_holes {
            assert!(
                after < before,
                "{after} blocks after punch, {before} before"
            );
        }
    }

    #[cfg(all(target_os = "linux", feature = "unix-host"))]
    #[test]
    fn discard_releases_storage_on_linux() {
        use std::os::unix::fs::MetadataExt;
        let tmp = temp_path();
        let mut dev = FileBackend::create(tmp.path(), 4 << 20).unwrap();
        dev.write_at(0, &vec![0xaa; 4 << 20]).unwrap();
        dev.sync().unwrap();
        let before = std::fs::metadata(tmp.path()).unwrap().blocks();
        dev.discard(1 << 20, 2 << 20).unwrap();
        let after = std::fs::metadata(tmp.path()).unwrap().blocks();
        if dev.punch_holes {
            assert!(
                after < before,
                "{after} blocks after discard, {before} before"
            );
            let mut buf = vec![0u8; 4 << 20];
            dev.read_at(0, &mut buf).unwrap();
            assert!(buf[..1 << 20].iter().all(|&b| b == 0xaa));
            assert!(buf[3 << 20..].iter().all(|&b| b == 0xaa));
        }
        assert_eq!(std::fs::metadata(tmp.path()).unwrap().len(), 4 << 20);
    }

    #[test]
    fn discard_is_a_no_op_read_only_or_out_of_range() {
        let tmp = temp_path();
        {
            let mut dev = FileBackend::create(tmp.path(), 1 << 20).unwrap();
            dev.write_at(0, &vec![0x77; 1 << 20]).unwrap();
            dev.sync().unwrap();
            // Past the end: ignored, not an error (it is only a hint).
            dev.discard(1 << 20, 4096).unwrap();
        }
        let mut ro = FileBackend::open_read_only(tmp.path()).unwrap();
        ro.discard(0, 1 << 20).unwrap();
        let mut buf = vec![0u8; 1 << 20];
        ro.read_at(0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0x77));
    }

    #[cfg(unix)]
    #[test]
    fn is_block_device_discriminates() {
        use std::path::Path;
        // A tempfile is a regular file, not a block device.
        let tmp = temp_path();
        assert!(!is_block_device(tmp.path()));
        // /dev/null is a CHARACTER device; the predicate must distinguish.
        let null = Path::new("/dev/null");
        if null.exists() {
            assert!(!is_block_device(null));
        }
        // A non-existent path must not panic and must report false.
        assert!(!is_block_device(Path::new(
            "/nonexistent/fstool-blkdev-probe"
        )));
    }
}
