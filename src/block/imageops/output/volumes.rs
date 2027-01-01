//! Publish the numbered parts of a split ZIP alongside the final image.
//! The final volume goes through write_image's normal replacement path.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use super::{CompressionReport, Sibling, check_entry, metadata, write_image};
use crate::block::split::{zip_disks, zip_prefix};
use crate::block::{CreateOpts, LockedFile};
use crate::{Error, Result};

/// Byte ranges (start inclusive, end exclusive) of the volumes within
/// a completed archive, as returned by the ZIP writer after flush.
pub type VolumeLayout = Option<Vec<(u64, u64)>>;

/// Build an image like [`write_image`], optionally publishing split ZIP
/// volumes. Set the callback's second argument to the writer's volume
/// layout after flushing, truncating and closing the linear archive.
/// Leave it unset for ordinary output. Split archives need a plain
/// `.zip` destination. Check this before writing to a device.
///
/// Every volume is staged first. The final `.zip` is published last.
/// A failed replacement attempts to restore the old numbered parts.
/// Several directory entries cannot be replaced atomically, so avoid
/// concurrent readers and keep backups in case of interruption.
pub fn write_image_with_volumes(
    dst: &Path,
    opts: &CreateOpts,
    compression: Option<(u8, u8)>,
    build: impl FnOnce(&Path, &mut VolumeLayout) -> Result<()>,
) -> Result<Option<CompressionReport>> {
    let mut parts = Parts::default();
    let report = write_image(dst, opts, compression, |tmp| {
        let mut layout = None;
        build(tmp, &mut layout)?;
        let plain_zip = dst
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
            && opts.encrypt.is_none()
            && opts.backing.is_none()
            && tmp != dst;
        if !plain_zip {
            if layout.is_some() {
                return Err(Error::InvalidArgument(
                    "zip: split volumes require a plain .zip file destination".into(),
                ));
            }
            return Ok(());
        }
        parts.prepare(dst, tmp, layout.as_deref())?;
        parts.install()
    })?;
    parts.committed = true;
    Ok(report)
}

#[derive(Default)]
struct Parts {
    items: Vec<Part>,
    committed: bool,
}

struct Part {
    path: PathBuf,
    old: Option<LockedFile>,
    staged: Option<Sibling>,
    saved: Option<PathBuf>,
    published: bool,
}

impl Parts {
    fn prepare(&mut self, dst: &Path, linear: &Path, layout: Option<&[(u64, u64)]>) -> Result<()> {
        let prefix = zip_prefix(dst);
        let name = |i: usize| dst.with_extension(format!("{prefix}{i:02}"));
        let old_count = if dst.try_exists()? && name(1).try_exists()? {
            zip_disks(dst)?.unwrap_or(1).saturating_sub(1) as usize
        } else {
            0
        };
        let new_count = layout.map_or(0, |v| v.len().saturating_sub(1));
        if old_count == 0 && new_count == 0 {
            return Ok(());
        }
        if zip_disks(linear)? != Some((new_count + 1) as u32) {
            return Err(Error::InvalidArgument(
                "zip: archive and volume layout disagree".into(),
            ));
        }
        // Do not glob for stale parts. Only the previous end record can
        // identify parts owned by the old set. Never reuse a stray .zNN.
        for i in 1..=old_count.max(new_count) {
            let path = name(i);
            let old = if i <= old_count {
                if !metadata(&path)?.is_some_and(|m| m.is_file()) {
                    return Err(Error::InvalidArgument(format!(
                        "zip: expected an existing regular volume at {}",
                        path.display()
                    )));
                }
                let mut file = LockedFile::open(&path, false)?;
                check_entry(&path, &file)?;
                if i == 1 {
                    let mut sig = [0; 4];
                    file.read_exact(&mut sig)?;
                    if &sig != b"PK\x07\x08" {
                        return Err(Error::InvalidArgument(format!(
                            "zip: {} lacks a split signature, refusing to replace it",
                            path.display()
                        )));
                    }
                }
                Some(file)
            } else {
                if metadata(&path)?.is_some() {
                    return Err(Error::InvalidArgument(format!(
                        "zip: refusing to overwrite unrelated volume {}",
                        path.display()
                    )));
                }
                None
            };
            self.items.push(Part {
                path,
                old,
                saved: None,
                staged: None,
                published: false,
            });
        }
        if new_count == 0 {
            return Ok(());
        }
        let ranges = layout.unwrap();
        let mut src = File::open(linear)?;
        let len = src.metadata()?.len();
        let mut position = 0;
        for &(start, end) in ranges {
            if start != position || end <= start || end > len {
                return Err(Error::InvalidArgument(
                    "zip: invalid volume boundary".into(),
                ));
            }
            position = end;
        }
        if position != len {
            return Err(Error::InvalidArgument(
                "zip: incomplete volume layout".into(),
            ));
        }
        let mode = metadata(dst)?;
        let mut buf = vec![0; super::super::COPY_CHUNK];
        for (part, &(start, end)) in self.items.iter_mut().zip(&ranges[..new_count]) {
            let previous = part.old.as_ref().map(|f| f.metadata()).transpose()?;
            let mut staged = Sibling::new(&part.path, previous.as_ref().or(mode.as_ref()))?;
            copy_bytes(&mut src, &mut staged.file, end - start, &mut buf)?;
            staged.file.sync_all()?;
            part.staged = Some(staged);
        }
        // Keep the reserved output inode. Copy the last volume forward
        // with independent handles before shortening the linear image.
        let (start, end) = ranges[new_count];
        let mut last = OpenOptions::new().write(true).open(linear)?;
        copy_bytes(&mut src, &mut last, end - start, &mut buf)?;
        last.set_len(end - start)?;
        last.sync_all()?;
        Ok(())
    }

    fn install(&mut self) -> Result<()> {
        for part in &mut self.items {
            if let Some(file) = &part.old {
                check_entry(&part.path, file)?;
                let mut backup = Sibling::new(&part.path, Some(&file.metadata()?))?;
                fs::rename(&part.path, &backup.path)?;
                // The reservation now holds the previous file. Transfer
                // cleanup to the transaction until the final ZIP is in place.
                part.saved = Some(std::mem::take(&mut backup.path));
            }
            if let Some(staged) = &part.staged {
                check_entry(&staged.path, &staged.file)?;
                fs::hard_link(&staged.path, &part.path)?;
                part.published = true;
            }
        }
        Ok(())
    }
}

impl Drop for Parts {
    fn drop(&mut self) {
        for part in self.items.iter().rev() {
            if !self.committed
                && part.published
                && let Some(staged) = &part.staged
                && check_entry(&part.path, &staged.file).is_ok()
            {
                let _ = fs::remove_file(&part.path);
            }
            if let Some(backup) = &part.saved
                && (self.committed || fs::hard_link(backup, &part.path).is_ok())
            {
                let _ = fs::remove_file(backup);
            }
        }
    }
}

fn copy_bytes(src: &mut File, dst: &mut File, mut left: u64, buf: &mut [u8]) -> Result<()> {
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        src.read_exact(&mut buf[..n])?;
        dst.write_all(&buf[..n])?;
        left -= n as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_part_conflict_rolls_back_previous_replacements() {
        let tmp = tempfile::tempdir().unwrap();
        let dst = tmp.path().join("data.zip");
        let first = dst.with_extension("z01");
        let second = dst.with_extension("z02");
        let linear = tmp.path().join("new.zip");
        let mut trailer = [0; 22];
        trailer[..4].copy_from_slice(b"PK\x05\x06");
        trailer[4] = 1;
        fs::write(&dst, trailer).unwrap();
        fs::write(&first, b"PK\x07\x08old").unwrap();
        trailer[4] = 2;
        fs::write(&linear, [b"firstsecond".as_slice(), &trailer].concat()).unwrap();
        {
            let mut parts = Parts::default();
            parts
                .prepare(&dst, &linear, Some(&[(0, 5), (5, 11), (11, 33)]))
                .unwrap();
            fs::write(&second, b"concurrent").unwrap();
            assert!(parts.install().is_err());
            assert_eq!(fs::read(&first).unwrap(), b"first");
        }
        assert_eq!(fs::read(&first).unwrap(), b"PK\x07\x08old");
        assert_eq!(fs::read(&second).unwrap(), b"concurrent");
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 4);
    }
}
