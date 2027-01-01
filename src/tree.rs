//! File trees on disk images. See [Target] for partition and password selection.
//!
//! Extraction and sync copy regular file bytes and directories. They never
//! follow links or recreate devices. Comparison includes symlink targets,
//! ignores permissions and times, and reads regular files in bounded chunks.
//! Keep the host directories private and stable for the operation.
use crate::block::BlockDevice;
use crate::fs::{EntryKind, FileMeta, OpenFlags};
use crate::inspect::{self, AnyFs, Target};
use crate::{Error, Result};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

const CHUNK: usize = 128 * 1024;

/// Progress at a cancellation point. Return false to cancel.
#[derive(Debug, Clone, Copy)]
pub struct Progress<'a> {
    /// Current operation (scan, compare, stage, extract, delete or sync).
    pub operation: &'static str,
    /// Absolute path within the volume. A staged image copy uses "/".
    pub path: &'a str,
    /// Bytes processed in this file so far.
    pub bytes: u64,
}

/// A progress callback returning false requests cancellation.
pub type Observer<'a> = dyn FnMut(Progress<'_>) -> bool + 'a;

fn tick(cb: &mut Observer<'_>, operation: &'static str, path: &str, bytes: u64) -> Result<()> {
    if cb(Progress {
        operation,
        path,
        bytes,
    }) {
        Ok(())
    } else {
        Err(Error::Cancelled { operation })
    }
}

/// Controls how [`sync_with_options`] handles extra files.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct SyncOptions {
    /// Remove destination-only regular files and directories from the staged
    /// image. Refuse links, special files and ambiguous names. Defaults to false.
    pub delete: bool,
}

/// A listing entry, using canonical absolute filesystem paths.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct Entry {
    pub path: String,
    pub kind: EntryKind,
    pub inode: u32,
    /// Size as reported by the directory listing. Some drivers report zero.
    pub size: u64,
}

/// A difference from the source to the destination. Destination-only entries
/// are retained by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "json",
    derive(serde::Serialize),
    serde(rename_all = "snake_case")
)]
pub enum Difference {
    SourceOnly,
    DestinationOnly,
    Content,
    Type,
}

/// One changed path.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct Change {
    pub path: String,
    pub difference: Difference,
    pub source: Option<EntryKind>,
    pub destination: Option<EntryKind>,
}

type Entries = BTreeMap<String, Entry>;

impl Entry {
    fn check_len(&self, bytes: u64) -> Result<()> {
        // A missing size is allowed. Some readers also signal the end of
        // a short cluster chain with EOF, so check a known length explicitly.
        if self.size != 0 && bytes != self.size {
            return Err(Error::InvalidImage(format!(
                "{} lists {} bytes but read {bytes}",
                self.path, self.size
            )));
        }
        Ok(())
    }
}

// Readers can return short chunks at extent boundaries. Only Ok(0) marks
// EOF. In particular an UnexpectedEof *error* from the underlying image
// must stop sync, even if it came from the file we intended to replace.
fn read_chunk(input: &mut dyn Read, buf: &mut [u8]) -> Result<usize> {
    let mut used = 0;
    while used < buf.len() {
        let n = input.read(&mut buf[used..])?;
        if n == 0 {
            break;
        }
        used += n;
    }
    Ok(used)
}

struct View<'a> {
    dev: &'a mut dyn BlockDevice,
    fs: AnyFs,
}

fn read_view<T>(target: &Target, op: impl FnOnce(&mut View<'_>) -> Result<T>) -> Result<T> {
    inspect::with_repack_source(target, |dev, _| {
        let fs = AnyFs::open_with_password(dev, target.password.as_deref())?;
        op(&mut View { dev, fs })
    })
}

impl View<'_> {
    fn collect(&mut self, root: &str, recursive: bool, cb: &mut Observer<'_>) -> Result<Entries> {
        if !root.starts_with('/') || root.split('/').any(|s| matches!(s, "." | "..")) {
            return Err(Error::InvalidArgument(
                "expected an absolute directory path".into(),
            ));
        }
        let mut todo = vec![(root.trim_end_matches('/').to_owned(), 0)];
        let mut entries = Entries::new();
        while let Some((dir, depth)) = todo.pop() {
            if depth > 256 {
                return Err(Error::InvalidImage("directory nesting exceeds 256".into()));
            }
            let name = if dir.is_empty() { "/" } else { &dir };
            tick(cb, "scan", name, 0)?;
            for e in self.fs.list(self.dev, name)? {
                if matches!(e.name.as_str(), "." | "..") {
                    continue;
                }
                if e.name.is_empty() || e.name.contains(['/', '\0']) {
                    return Err(Error::InvalidImage(format!("invalid component in {name}")));
                }
                let path = format!("{dir}/{}", e.name);
                if recursive && e.kind == EntryKind::Dir {
                    todo.push((path.clone(), depth + 1));
                }
                let entry = Entry {
                    path: path.clone(),
                    kind: e.kind,
                    inode: e.inode,
                    size: e.size,
                };
                if entries.insert(path.clone(), entry).is_some() {
                    return Err(Error::InvalidImage(format!("duplicate entry {path}")));
                }
            }
        }
        Ok(entries)
    }

    fn contents_equal(
        &mut self,
        other: &mut View<'_>,
        entry: &Entry,
        destination: &Entry,
        scratch: &mut [u8],
        cb: &mut Observer<'_>,
    ) -> Result<bool> {
        let path = &entry.path;
        match entry.kind {
            EntryKind::Dir => Ok(true),
            EntryKind::Symlink => {
                // A Path comparison normalizes separators and ".". Converting
                // to UTF-8 would also conflate distinct raw Unix targets.
                let path = Path::new(path);
                let left = self.fs.as_filesystem_mut().read_symlink(self.dev, path)?;
                let right = other.fs.as_filesystem_mut().read_symlink(other.dev, path)?;
                Ok(left.as_os_str() == right.as_os_str())
            }
            EntryKind::Regular => {
                let mut left = self.fs.open_body_reader(self.dev, path)?;
                let mut right = other.fs.open_body_reader(other.dev, path)?;
                let (a, b) = scratch.split_at_mut(CHUNK);
                let mut n = 0;
                loop {
                    tick(cb, "compare", path, n)?;
                    let count = read_chunk(&mut left, a)?;
                    let other_count = read_chunk(&mut right, b)?;
                    if count < CHUNK {
                        entry.check_len(n + count as u64)?;
                    }
                    if other_count < CHUNK {
                        destination.check_len(n + other_count as u64)?;
                    }
                    if a[..count] != b[..other_count] {
                        return Ok(false);
                    }
                    if count < CHUNK {
                        return Ok(true);
                    }
                    n += count as u64;
                }
            }
            _ => Err(Error::Unsupported(format!(
                "cannot compare special file {path}"
            ))),
        }
    }

    fn diff(
        &mut self,
        dst: &mut View<'_>,
        cb: &mut Observer<'_>,
        for_sync: bool,
    ) -> Result<Vec<Change>> {
        let left = self.collect("/", true, cb)?;
        let mut right = dst.collect("/", true, cb)?;
        // FAT's own name index folds ASCII only. A Unicode case pair can
        // otherwise become two aliases when the volume is mounted elsewhere.
        #[cfg(feature = "fat")]
        if for_sync && dst.fs.kind() == inspect::FsKind::Fat32 {
            let mut names = BTreeMap::new();
            for path in left.keys().chain(right.keys()) {
                if let Some(alias) = names.insert(path.to_uppercase(), path)
                    && alias != path
                {
                    return Err(Error::InvalidArgument(format!(
                        "FAT name collision between {alias} and {path}"
                    )));
                }
            }
        }
        let mut result = Vec::new();
        let mut scratch = vec![0; 2 * CHUNK];
        for (path, entry) in left {
            let destination = right.remove(&path);
            let difference = match &destination {
                None => Difference::SourceOnly,
                Some(other) if other.kind != entry.kind => Difference::Type,
                Some(other) if self.contents_equal(dst, &entry, other, &mut scratch, cb)? => {
                    continue;
                }
                _ => Difference::Content,
            };
            if for_sync
                && (difference == Difference::Type
                    || !matches!(entry.kind, EntryKind::Regular | EntryKind::Dir)
                    || path.contains('\\'))
            {
                return Err(Error::Unsupported(format!(
                    "cannot sync {path} ({:?})",
                    entry.kind
                )));
            }
            result.push(Change {
                path,
                difference,
                source: Some(entry.kind),
                destination: destination.map(|e| e.kind),
            });
        }
        result.extend(right.into_iter().map(|(path, e)| Change {
            path,
            difference: Difference::DestinationOnly,
            source: None,
            destination: Some(e.kind),
        }));
        result.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(result)
    }

    fn delete_extra(&mut self, changes: &[Change], cb: &mut Observer<'_>) -> Result<()> {
        // Paths are sorted. Every child sorts after its parent, even when
        // unrelated names with the same prefix occur between the two.
        for change in changes.iter().rev().filter(|c| c.source.is_none()) {
            let path = &change.path;
            tick(cb, "delete", path, 0)?;
            if !matches!(
                change.destination,
                Some(EntryKind::Regular | EntryKind::Dir)
            ) || path.contains(['\\', '\u{fffd}'])
            {
                return Err(Error::Unsupported(format!(
                    "cannot delete {path} during sync"
                )));
            }
            let attrs = self
                .fs
                .as_filesystem_mut()
                .getattr(self.dev, Path::new(path))?;
            if Some(attrs.kind) != change.destination
                || (attrs.kind == EntryKind::Regular && attrs.nlink > 1)
            {
                return Err(Error::Unsupported(format!(
                    "refusing to delete changed or hard-linked entry {path}"
                )));
            }
            self.fs.remove(self.dev, path)?;
            self.fs.flush(self.dev)?;
        }
        Ok(())
    }

    fn apply(
        &mut self,
        dst: &mut View<'_>,
        changes: &[Change],
        cb: &mut Observer<'_>,
    ) -> Result<()> {
        let mut buf = vec![0; CHUNK];
        for change in changes {
            let Some(kind) = change.source else { continue };
            let path = &change.path;
            tick(cb, "sync", path, 0)?;
            // Consult the destination's own lookup rules as well as the
            // literal tree listing. This covers directory aliases and files
            // created earlier in this pass, including exFAT upcase mappings.
            let f = dst.fs.as_filesystem_mut();
            if change.destination.is_none() {
                match f.getattr(dst.dev, Path::new(path)) {
                    Ok(_) => {
                        return Err(Error::InvalidArgument(format!(
                            "{path} aliases an existing destination path"
                        )));
                    }
                    Err(Error::InvalidArgument(_)) => (), // no such entry
                    Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e),
                }
            }
            if kind == EntryKind::Dir {
                dst.fs.mkdir(dst.dev, path)?;
                dst.fs.flush(dst.dev)?;
                continue;
            }
            let mut reader = self.fs.open_body_reader(self.dev, path)?;
            // Create missing entries exclusively. In particular a case-insensitive
            // alias must never turn a new file into an implicit overwrite.
            if change.destination.is_none() {
                f.create_file_streaming(
                    dst.dev,
                    Path::new(path),
                    &mut std::io::empty(),
                    0,
                    FileMeta::default(),
                )?;
                f.flush(dst.dev)?;
            } else {
                let attrs = f.getattr(dst.dev, Path::new(path))?;
                if attrs.kind != EntryKind::Regular || attrs.nlink > 1 {
                    return Err(Error::Unsupported(format!(
                        "refusing to overwrite non-regular or hard-linked file {path}"
                    )));
                }
            }
            let mut file = f.open_file_rw(
                dst.dev,
                Path::new(path),
                OpenFlags {
                    truncate: true,
                    ..Default::default()
                },
                None,
            )?;
            transfer(&mut *reader, &mut *file, &mut buf, "sync", path, cb)?;
            file.sync()?;
            drop(file);
            dst.fs.flush(dst.dev)?;
        }
        dst.dev.sync()
    }
}

fn transfer(
    input: &mut dyn Read,
    output: &mut dyn Write,
    buf: &mut [u8],
    operation: &'static str,
    path: &str,
    cb: &mut Observer<'_>,
) -> Result<u64> {
    let mut total = 0;
    loop {
        tick(cb, operation, path, total)?;
        let n = input.read(buf)?;
        if n == 0 {
            return Ok(total);
        }
        output.write_all(&buf[..n])?;
        total += n as u64;
    }
}

/// List image paths in lexical order. The root directory itself is omitted.
pub fn list(target: &Target, root: &str, recursive: bool) -> Result<Vec<Entry>> {
    read_view(target, |view| {
        Ok(view
            .collect(root, recursive, &mut |_| true)?
            .into_values()
            .collect())
    })
}

/// Compare two image trees, including contents of same-size files.
pub fn diff(source: &Target, destination: &Target, cb: &mut Observer<'_>) -> Result<Vec<Change>> {
    read_view(source, |src| {
        read_view(destination, |dst| src.diff(dst, cb, false))
    })
}

// Copy the *container* bytes including unselected partitions and trailers.
// write_regular holds the destination lock and supplies an empty sibling.
// Positional I/O keeps SEEK_DATA / SEEK_HOLE independent of the read cursor.
fn stage(path: &Path, tmp: &Path, cb: &mut Observer<'_>) -> Result<()> {
    use crate::block::{file, imageops};
    let original = fs::File::open(path)?;
    let output = fs::File::options().write(true).open(tmp)?;
    let size = original.metadata()?.len();
    tick(cb, "stage", "/", 0)?;
    output.set_len(size)?;
    let mut buf = vec![0; imageops::COPY_CHUNK];
    let mut off = 0;
    while off < size {
        let Some(range) = file::file_data_range(&original, off, size)? else {
            tick(cb, "stage", "/", size)?;
            break;
        };
        if off < range.start {
            off = range.start;
            tick(cb, "stage", "/", off)?;
        }
        while off < range.end {
            let n = (range.end - off).min(buf.len() as u64) as usize;
            let chunk = &mut buf[..n];
            file::pread_exact(&original, chunk, off)?;
            imageops::write_nonzero(chunk, |pos, bytes| {
                Ok(file::pwrite_all(&output, bytes, off + pos as u64)?)
            })?;
            off += n as u64;
            tick(cb, "stage", "/", off)?;
        }
    }
    if original.metadata()?.len() != size {
        return Err(Error::InvalidImage(
            "destination changed while staging".into(),
        ));
    }
    Ok(())
}

/// Copy missing and changed files to an existing, offline regular image.
/// Stage the whole destination in the same directory and publish only after
/// successful comparison, copying and sync. Destination-only paths remain.
/// Keep paths stable. The destination must not be a live snapshot ancestor.
pub fn sync(source: &Target, destination: &Target, cb: &mut Observer<'_>) -> Result<Vec<Change>> {
    sync_with_options(source, destination, &SyncOptions::default(), cb)
}

/// Apply [`sync`] with an explicit policy for destination-only entries.
/// Preview the paths with [`diff`]. With [`SyncOptions::delete`], a successful
/// sync leaves no differences visible to [`diff`]. An empty source removes
/// every eligible entry on the selected volume. Metadata is outside the comparison.
pub fn sync_with_options(
    source: &Target,
    destination: &Target,
    options: &SyncOptions,
    cb: &mut Observer<'_>,
) -> Result<Vec<Change>> {
    inspect::reject_compressed_for_mutation(destination)?;
    if !fs::symlink_metadata(&destination.path)?.is_file() {
        return Err(Error::Unsupported(
            "sync requires a regular destination image".into(),
        ));
    }
    if inspect::ext_journal_path(destination).try_exists()? {
        return Err(Error::InvalidArgument(
            "settle the destination journal before sync".into(),
        ));
    }
    read_view(source, |src| {
        crate::block::imageops::write_regular(&destination.path, |tmp| {
            stage(&destination.path, tmp, cb)?;
            let staged = Target {
                path: tmp.to_owned(),
                ..destination.clone()
            };
            let changes = inspect::with_target_device(&staged, |dev| {
                let fs = AnyFs::open_writable_target(dev, &staged)?;
                if !fs.supports_mutation() {
                    return Err(Error::Unsupported("sync destination is read-only".into()));
                }
                let mut dst = View { dev, fs };
                #[cfg(feature = "ext")]
                if let AnyFs::Ext(ext) = &mut dst.fs
                    && ext.replay_pending_journal(dst.dev)?
                {
                    ext.flush(dst.dev)?;
                }
                let changes = src.diff(&mut dst, cb, true)?;
                if options.delete {
                    // Free space before allocating replacements. Changes only
                    // affect the staged image until verification succeeds.
                    dst.delete_extra(&changes, cb)?;
                }
                src.apply(&mut dst, &changes, cb)?;
                Ok(changes)
            })?;
            // Reopen the persisted image independently of the writer's
            // caches. Only explicitly retained names and kinds may differ.
            let remaining = read_view(&staged, |dst| src.diff(dst, cb, false))?;
            let retained = changes
                .iter()
                .filter(|change| !options.delete && change.source.is_none());
            if remaining.iter().ne(retained) {
                return Err(Error::InvalidImage("sync verification failed".into()));
            }
            tick(cb, "sync", "/", 0)?;
            if inspect::ext_journal_path(destination).try_exists()? {
                return Err(Error::InvalidArgument(
                    "destination journal appeared during sync".into(),
                ));
            }
            Ok(changes)
        })
    })
}

fn portable(name: &str) -> bool {
    // Reject separators and alternate data stream syntax on every host.
    !name.is_empty()
        && !matches!(name, "." | "..")
        && !name.contains(['\\', '/', ':', '\0'])
        && !name.ends_with(['.', ' '])
        && !matches!(
            name.split('.')
                .next()
                .unwrap_or_default()
                .to_ascii_uppercase()
                .as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        )
}

/// Extract a directory into a new host directory. Reject symlinks, devices,
/// name collisions and nonportable path components. Cancellation or a failed
/// write can leave a partial new directory. Existing paths are never reused.
pub fn extract(
    target: &Target,
    root: &str,
    destination: &Path,
    cb: &mut Observer<'_>,
) -> Result<()> {
    read_view(target, |src| {
        let entries = src.collect(root, true, cb)?;
        let prefix = root.trim_end_matches('/');
        let relative = |path: &str| path[prefix.len() + 1..].to_owned();
        for entry in entries.values() {
            if !matches!(entry.kind, EntryKind::Dir | EntryKind::Regular)
                || !relative(&entry.path).split('/').all(portable)
            {
                return Err(Error::Unsupported(format!("cannot extract {}", entry.path)));
            }
        }
        fs::create_dir(destination)?;
        let mut buf = vec![0; CHUNK];
        for (path, entry) in entries {
            tick(cb, "extract", &path, 0)?;
            let dst = destination.join(relative(&path));
            if entry.kind == EntryKind::Dir {
                fs::create_dir(dst)?;
            } else {
                let mut reader = src.fs.open_body_reader(src.dev, &path)?;
                let mut out = fs::File::create_new(dst)?;
                entry.check_len(transfer(
                    &mut *reader,
                    &mut out,
                    &mut buf,
                    "extract",
                    &path,
                    cb,
                )?)?;
                out.sync_all()?;
            }
        }
        Ok(())
    })
}
