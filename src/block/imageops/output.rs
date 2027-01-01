//! Build a complete image before publishing it at the requested path.
mod volumes;
pub use volumes::{VolumeLayout, write_image_with_volumes};

use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::ImageKind;
use crate::block::{CreateOpts, LockedFile};
use crate::{Error, Result};

/// Host file sizes from the optional qcow2 compression pass in [`write_image`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CompressionReport {
    /// Bytes in the original qcow2 file.
    pub before: u64,
    /// Bytes in the compressed qcow2 file.
    pub written: u64,
}

/// Build and publish one image. For regular files, `build` gets an empty,
/// exclusively created sibling of `dst` in the same directory, preserving
/// the filename suffixes and the resolution of relative backing paths.
/// Open the supplied path with [`crate::block::create_image`] and `opts`,
/// finish and sync the image, then close all handles before returning.
/// Check all inputs against the **final** destination first, for example
/// with [`super::check_conversion_paths`].
///
/// A successful build replaces the destination directory entry. Other
/// hard links still refer to the old file. Existing regular files are
/// locked for writing on Unix. Symlinks to regular files and dangling
/// links are refused. Keep the containing directory stable while writing.
/// Block devices and sparsebundle directories are written directly, so
/// callers must authorize those separately and account for partial writes.
///
/// `compression` is an optional pair of qcow2 codec (0 for zlib or 1 for
/// zstd) and level (1 to 9 for zlib). Both the build and compression must
/// succeed before publication. Only standalone, unencrypted qcow2 files
/// support compression. Returns the sizes when compression was requested.
///
/// ```no_run
/// use fstool::block::{create_image, CreateOpts, imageops::write_image};
/// # fn main() -> fstool::Result<()> {
/// let opts = CreateOpts::default();
/// write_image("out.raw".as_ref(), &opts, None, |tmp| {
///     let mut disk = create_image(tmp, 1 << 20, &opts)?;
///     disk.write_at(0, b"contents")?;
///     disk.sync()
/// })?;
/// # Ok(()) }
/// ```
pub fn write_image(
    dst: &Path,
    opts: &CreateOpts,
    compression: Option<(u8, u8)>,
    build: impl FnOnce(&Path) -> Result<()>,
) -> Result<Option<CompressionReport>> {
    let device = crate::block::file::is_block_device(dst);
    if let Some((codec, _)) = compression {
        if device
            || !crate::block::is_qcow2_path(dst)
            || opts.backing.is_some()
            || opts.encrypt.is_some()
        {
            return Err(Error::InvalidArgument(
                "compression requires a standalone unencrypted qcow2 file".into(),
            ));
        }
        match codec {
            0 if cfg!(all(feature = "qcow2", feature = "gzip")) => (),
            1 if cfg!(all(feature = "qcow2", feature = "zstd")) => (),
            _ => {
                return Err(Error::Unsupported(format!(
                    "qcow2 compression codec {codec} unavailable in this build"
                )));
            }
        }
    }
    if device {
        return build(dst).map(|()| None);
    }
    if ImageKind::from_extension(dst) == ImageKind::SparseBundle {
        if let Some(m) = metadata(dst)?
            && !m.is_dir()
        {
            return Err(Error::InvalidArgument(format!(
                "{} is not a sparsebundle directory",
                dst.display()
            )));
        }
        return build(dst).map(|()| None);
    }
    #[cfg(feature = "qcow2")]
    if let Some((name, format)) = &opts.backing {
        use crate::block::Qcow2Backend;
        // create_image will check its temporary path. Check the name
        // that survives publication as well, including indirect ancestors.
        let base = parent(dst).join(name);
        if super::same_file(&base, dst)
            || (dst.try_exists()?
                && Qcow2Backend::backing_is_qcow2(&base, format.as_deref())?
                && Qcow2Backend::backing_chain(&base)?
                    .iter()
                    .any(|p| super::same_file(p, dst)))
        {
            return Err(Error::InvalidArgument(format!(
                "qcow2: output {} aliases a backing file",
                dst.display()
            )));
        }
    }

    write_regular(dst, |tmp| {
        #[cfg(feature = "qcow2")]
        if let Some((codec, level)) = compression {
            let source = Sibling::new(dst, Some(&tmp.metadata()?))?;
            build(&source.path)?;
            let mut image = crate::block::Qcow2Backend::open_read_only(&source.path)?;
            let before = source.file.metadata()?.len();
            let cs = image.header().cluster_size() as u32;
            let written = crate::block::qcow2::compress::write_reserved(
                &mut image,
                tmp,
                cs,
                codec,
                level,
                |_| Ok(()),
            )?;
            return Ok(Some(CompressionReport { before, written }));
        }
        build(tmp)?;
        Ok(None)
    })
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn metadata(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Verify the directory entry still names the file held open. Never
/// follow a symlink at publication time.
fn check_entry(path: &Path, file: &File) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    #[cfg(unix)]
    let same = {
        use std::os::unix::fs::MetadataExt;
        let held = file.metadata()?;
        (held.dev(), held.ino()) == (m.dev(), m.ino())
    };
    #[cfg(not(unix))]
    let same = {
        let _ = file;
        true
    };
    if !m.is_file() || !same {
        return Err(Error::InvalidArgument(format!(
            "{} changed during image creation",
            path.display()
        )));
    }
    Ok(())
}

/// Keep an open handle to the exclusively reserved file for durability
/// and identity checks. Cleanup covers errors and panicking builders.
struct Sibling {
    path: PathBuf,
    file: File,
}

impl Sibling {
    fn new(dst: &Path, original: Option<&Metadata>) -> Result<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = dst
            .file_name()
            .ok_or_else(|| Error::InvalidArgument(format!("{} has no file name", dst.display())))?;
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            // Never expose a private image with wider permissions during a build.
            if let Some(m) = original {
                opts.mode(m.permissions().mode() & 0o777);
            }
        }
        #[cfg(not(unix))]
        let _ = original;
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let mut tmp = std::ffi::OsString::from(format!(".fstool-{}-{id}.", std::process::id()));
            tmp.push(name);
            let path = dst.with_file_name(tmp);
            match opts.open(&path) {
                Ok(file) => return Ok(Self { path, file }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
}

impl Drop for Sibling {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() && check_entry(&self.path, &self.file).is_ok() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(crate) fn write_regular<T>(dst: &Path, build: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    write_sibling(dst, true, build)
}

/// Build in a reserved, empty temporary file, then publish without
/// replacing any existing file, even one created while building.
pub(crate) fn write_new<T>(dst: &Path, build: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    write_sibling(dst, false, build)
}

fn write_sibling<T>(
    dst: &Path,
    replace: bool,
    build: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    let original = metadata(dst)?;
    let lock = if let Some(m) = &original {
        if !replace {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} already exists", dst.display()),
            )
            .into());
        }
        if !m.is_file() {
            return Err(Error::InvalidArgument(format!(
                "{} is not a regular file (symlinks are refused)",
                dst.display()
            )));
        }
        let file = LockedFile::open(dst, false)?;
        check_entry(dst, &file)?;
        Some(file)
    } else {
        None
    };
    let tmp = Sibling::new(dst, original.as_ref())?;
    let value = build(&tmp.path)?;
    check_entry(&tmp.path, &tmp.file)?;
    tmp.file.sync_all()?;
    if let Some(file) = lock {
        check_entry(dst, &file)?;
        fs::rename(&tmp.path, dst)?;
    } else {
        // A concurrent creator must win over our earlier negative lookup.
        // Linking a complete file creates the destination without replacing it.
        fs::hard_link(&tmp.path, dst)?;
    }
    drop(tmp);
    #[cfg(unix)]
    if let Ok(dir) = File::open(parent(dst)) {
        let _ = dir.sync_all();
    }
    Ok(value)
}
