//! Cooperative locking for image files, including qcow2 backing chains.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::{Deref, DerefMut};
use std::path::Path;

/// A file held for shared reading or exclusive writing.
///
/// On Unix and Windows the lock is advisory and nonblocking. A conflicting open
/// returns [`io::ErrorKind::WouldBlock`]. Uncooperative programs can
/// still write or rename the file. Other platforms rely on the caller
/// for exclusion. Keep paths stable for the lifetime of the handles.
///
/// [`super::FileBackend`] and the qcow2 backend acquire these locks
/// automatically. Use this type for direct file I/O outside a backend.
#[derive(Debug)]
pub struct LockedFile(File);

impl LockedFile {
    /// Lock an already-open file. Open without truncation before calling.
    pub fn acquire(file: File, read_only: bool) -> io::Result<Self> {
        #[cfg(any(unix, windows))]
        if file.metadata()?.is_file() {
            #[cfg(unix)]
            let result = if read_only {
                file.try_lock_shared()
            } else {
                file.try_lock()
            };
            #[cfg(windows)]
            let result = windows::lock(&file, read_only);
            match result {
                Ok(()) => {}
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "image is locked by another reader or writer",
                    ));
                }
                Err(std::fs::TryLockError::Error(err)) => return Err(err),
            }
        }
        #[cfg(not(any(unix, windows)))]
        let _ = read_only;
        Ok(Self(file))
    }

    /// Open an existing image without truncation. A reader can share
    /// its lock with any number of other readers.
    pub fn open(path: impl AsRef<Path>, read_only: bool) -> io::Result<Self> {
        let file = File::options().read(true).write(!read_only).open(path)?;
        Self::acquire(file, read_only)
    }

    /// Create an image or truncate an existing one **after** locking it.
    pub fn create(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let file = Self::acquire(file, false)?;
        file.set_len(0)?;
        Ok(file)
    }

    /// Create and exclusively lock a new file. Refuse an existing path.
    pub fn create_new(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::acquire(File::create_new(path)?, false)
    }
}

#[cfg(unix)]
impl Drop for LockedFile {
    fn drop(&mut self) {
        // A concurrent fork can keep the open file description alive
        // until exec, delaying release across an immediate reopen.
        let _ = self.0.unlock();
    }
}

#[cfg(windows)]
mod windows {
    use std::fs::{File, TryLockError};
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::{ERROR_IO_PENDING, ERROR_LOCK_VIOLATION};
    use windows_sys::Win32::Storage::FileSystem::{
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, UnlockFileEx,
    };
    use windows_sys::Win32::System::IO::{
        GetOverlappedResult, OVERLAPPED, OVERLAPPED_0, OVERLAPPED_0_0,
    };
    use windows_sys::Win32::System::Threading::CreateEventW;

    // Windows range locks are mandatory. Reserve one byte near the end
    // of the signed offset space so independent handles can still probe
    // the header or inspect the image data. This does not extend the file.
    fn request() -> OVERLAPPED {
        OVERLAPPED {
            Anonymous: OVERLAPPED_0 {
                Anonymous: OVERLAPPED_0_0 {
                    Offset: u32::MAX - 1,
                    OffsetHigh: i32::MAX as u32,
                },
            },
            ..Default::default()
        }
    }

    pub(super) fn lock(file: &File, read_only: bool) -> Result<(), TryLockError> {
        // A File supplied by the caller may use overlapped I/O. Give the
        // request its own event and suppress completion port notification.
        // SAFETY: Create an unnamed event with default security.
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(TryLockError::Error(io::Error::last_os_error()));
        }
        // SAFETY: CreateEventW handed ownership of a valid handle to us.
        let event = unsafe { OwnedHandle::from_raw_handle(event) };
        let mut op = request();
        op.hEvent = event.as_raw_handle().map_addr(|addr| addr | 1);
        let mut flags = LOCKFILE_FAIL_IMMEDIATELY;
        if !read_only {
            flags |= LOCKFILE_EXCLUSIVE_LOCK;
        }
        let handle = file.as_raw_handle();
        // SAFETY: The file, event and op remain live until the request
        // completes, including when the host reports pending I/O.
        let ok = unsafe { LockFileEx(handle, flags, 0, 1, 0, &raw mut op) };
        if ok != 0 {
            return Ok(());
        }
        let mut err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_IO_PENDING as i32) {
            let mut transferred = 0;
            // SAFETY: Wait on this operation's event before releasing op.
            if unsafe { GetOverlappedResult(handle, &raw const op, &mut transferred, 1) } != 0 {
                return Ok(());
            }
            err = io::Error::last_os_error();
        }
        if err.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
            Err(TryLockError::WouldBlock)
        } else {
            Err(TryLockError::Error(err))
        }
    }

    impl Drop for super::LockedFile {
        fn drop(&mut self) {
            let mut op = request();
            // SAFETY: Release exactly the byte reserved on this open handle.
            unsafe { UnlockFileEx(self.0.as_raw_handle(), 0, 1, 0, &raw mut op) };
        }
    }
}

impl Deref for LockedFile {
    type Target = File;
    fn deref(&self) -> &File {
        &self.0
    }
}

impl DerefMut for LockedFile {
    fn deref_mut(&mut self) -> &mut File {
        &mut self.0
    }
}

impl Read for LockedFile {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        self.0.read(data)
    }
}

impl Write for LockedFile {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Seek for LockedFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.0.seek(pos)
    }
}

#[cfg(all(test, unix))]
#[test]
fn close_releases_lock_even_with_an_inherited_descriptor() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vol.raw");
    let writer = LockedFile::create_new(&path)?;
    // Simulate a concurrent fork before the child's close-on-exec.
    let inherited = writer.try_clone()?;
    drop(writer);
    LockedFile::open(&path, true)?;
    drop(inherited);
    Ok(())
}
