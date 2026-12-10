//! Tar archives as a "filesystem" in fstool's `AnyFs` sense.
//!
//! Tar isn't a real filesystem — it's a sequential archive — but it
//! carries the same per-entry metadata as ext (path, mode, uid/gid,
//! mtime, symlink target, device numbers, xattrs). That makes it a
//! natural intermediate for `fstool repack`: ext → tar → ext mostly
//! preserves the tree (timestamps get rounded to whole seconds; xattrs
//! ride along as `SCHILY.xattr.*` PAX records).
//!
//! ## Scope
//!
//! - Read **ustar** + **PAX** entries with the records fstool cares
//!   about: `path`, `linkpath`, `size`, `mtime`, and `SCHILY.xattr.*`.
//! - Read GNU `L` / `K` long-name + long-link entries (the legacy form
//!   most existing archives use).
//! - Write **ustar** + **PAX** with the same coverage; PAX is emitted
//!   whenever a field doesn't fit the plain ustar (long path, long
//!   linkname, size > 8 GiB, non-ASCII path, xattrs present).
//! - No compression. No sparse files. No global PAX headers. Hard links
//!   are read but mapped to "regular file with same content" on
//!   destination — preserving link semantics across FS types is a
//!   separate problem.
//!
//! ## Sequential read path
//!
//! Tar has no on-disk index — a file is reached by scanning forward from
//! the start. So the [`Tar`] handle holds **no** persistent index: every
//! addressing operation (`list_path`, `open_file_reader`, `getattr`,
//! `read_symlink`, `list_xattrs`) forward-scans the device once
//! (`O(n)`), driven by the single `for_each_entry` primitive.
//! `open` only validates the first block; it never builds a tree.

pub mod header;
pub mod pax;
pub mod stream;

pub use stream::{
    BoundedReader, IndexedEntry, StreamEntry, TarStreamIndex, TarStreamReader, TarStreamWriter,
};

use std::collections::HashMap;
use std::io::Read;

use header::{BLOCK_SIZE, Header};

use crate::Result;
use crate::block::BlockDevice;
use crate::fs::xattr::Xattr;

/// Common write-side surface shared by [`TarWriter`] (BlockDevice-backed)
/// and [`TarStreamWriter`] (Write-backed). Callers that walk a source
/// filesystem and emit tar entries can be parametrised on this trait so
/// the same walker drives both back-ends.
pub trait TarSink {
    fn add_file(
        &mut self,
        path: &str,
        reader: &mut dyn Read,
        size: u64,
        meta: TarEntryMeta,
        xattrs: &[Xattr],
    ) -> Result<()>;
    fn add_dir(&mut self, path: &str, meta: TarEntryMeta, xattrs: &[Xattr]) -> Result<()>;
    fn add_symlink(
        &mut self,
        path: &str,
        target: &str,
        meta: TarEntryMeta,
        xattrs: &[Xattr],
    ) -> Result<()>;
    fn add_device(
        &mut self,
        path: &str,
        kind: crate::fs::DeviceKind,
        major: u32,
        minor: u32,
        meta: TarEntryMeta,
        xattrs: &[Xattr],
    ) -> Result<()>;
}

/// What a single tar entry represents on the destination side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Regular,
    Dir,
    Symlink,
    HardLink,
    CharDev,
    BlockDev,
    Fifo,
}

impl EntryKind {
    fn from_typeflag(t: u8) -> Option<Self> {
        Some(match t {
            header::TYPEFLAG_REG | header::TYPEFLAG_REG_OLD | header::TYPEFLAG_CONT => {
                Self::Regular
            }
            header::TYPEFLAG_DIR => Self::Dir,
            header::TYPEFLAG_SYMLINK => Self::Symlink,
            header::TYPEFLAG_HARDLINK => Self::HardLink,
            header::TYPEFLAG_CHAR => Self::CharDev,
            header::TYPEFLAG_BLOCK => Self::BlockDev,
            header::TYPEFLAG_FIFO => Self::Fifo,
            _ => return None,
        })
    }

    /// Like [`Self::from_typeflag`], but also recognises pre-ustar (V7)
    /// directories, which carry the old regular-file typeflag (`\0`) and a
    /// name ending in `/`.
    fn from_header(h: &header::Header) -> Option<Self> {
        if h.typeflag == header::TYPEFLAG_REG_OLD && h.name.ends_with('/') {
            return Some(Self::Dir);
        }
        Self::from_typeflag(h.typeflag)
    }
}

/// One archived entry, fully resolved (PAX overrides applied).
#[derive(Debug, Clone)]
pub struct Entry {
    pub path: String,
    pub kind: EntryKind,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u64,
    pub size: u64,
    pub link_target: Option<String>,
    pub device_major: u32,
    pub device_minor: u32,
    /// File offset of the data block immediately after the header.
    /// Only meaningful when `kind == Regular`.
    pub data_offset: u64,
    pub xattrs: Vec<Xattr>,
}

/// An opened tar archive.
///
/// Tar is a sequential format with no on-disk index, so this handle
/// holds **no** persistent state — every read operation forward-scans
/// the device via `for_each_entry`. `open` only validates the
/// first block.
pub struct Tar;

/// The last member stored at exactly `dir/child` while listing `dir`:
/// its archive index, kind and size.
type ChildMember = (usize, EntryKind, u64);

impl Tar {
    /// Open a tar archive. Does **not** scan — only light validation:
    /// if the device holds at least one block, block 0 must be either an
    /// all-zero block (an empty archive) or a header with a valid
    /// checksum. Full parse errors surface per read operation.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        let total = dev.total_size();
        if total >= BLOCK_SIZE as u64 {
            let mut block = [0u8; BLOCK_SIZE];
            dev.read_at(0, &mut block)?;
            if !header::is_zero_block(&block) && !Header::checksum_ok(&block) {
                return Err(crate::Error::InvalidImage(
                    "tar: bad header checksum at offset 0".into(),
                ));
            }
        }
        Ok(Self)
    }

    /// Forward-scan `dev` from offset 0, parsing every tar entry (ustar /
    /// PAX / GNU long-name / long-link) until the two-zero-block EOF
    /// marker, invoking `f` once per resolved [`Entry`]. Stops early when
    /// `f` returns [`ControlFlow::Break`]. This is the single scanner
    /// every read path reuses; nothing is retained across calls.
    fn for_each_entry(
        dev: &mut dyn BlockDevice,
        mut f: impl FnMut(Entry) -> std::ops::ControlFlow<()>,
    ) -> Result<()> {
        let total = dev.total_size();
        let mut pos = 0u64;
        let mut block = [0u8; BLOCK_SIZE];
        // Headers of small members sit back to back, so they are pulled
        // through a read-ahead window instead of one device read each.
        let mut win = ScanWindow::new(total);
        // PAX overrides that should be applied to the NEXT plain header.
        let mut pending: PaxOverrides = PaxOverrides::default();
        let mut consecutive_zero = 0u32;

        while pos + BLOCK_SIZE as u64 <= total {
            block.copy_from_slice(win.get(dev, pos, BLOCK_SIZE)?);
            if header::is_zero_block(&block) {
                consecutive_zero += 1;
                pos += BLOCK_SIZE as u64;
                if consecutive_zero >= 2 {
                    break;
                }
                continue;
            }
            consecutive_zero = 0;
            // Cheap sanity check: a real ustar header has the magic.
            // If the checksum is wrong we still bail out — almost
            // always indicates we walked off into garbage.
            if !Header::checksum_ok(&block) {
                return Err(crate::Error::InvalidImage(format!(
                    "tar: bad header checksum at offset {pos}"
                )));
            }
            let h = Header::decode(&block)?;
            let data_off = pos + BLOCK_SIZE as u64;
            // `h.size` is attacker-controlled; pad with a saturating add so a
            // near-u64::MAX size can't wrap to a tiny value and desync the
            // scan. (Such an entry won't fit `total` and is skipped anyway.)
            let size_padded = h.size.saturating_add(511) & !511;
            match h.typeflag {
                header::TYPEFLAG_PAX => {
                    // Read the PAX body.
                    let body = read_meta_body_at(dev, &mut win, data_off, h.size, "PAX header")?;
                    pending.merge(pax::decode_records(&body)?);
                    let Some(next) = next_entry_pos(data_off, size_padded, total) else {
                        break;
                    };
                    pos = next;
                    continue;
                }
                header::TYPEFLAG_PAX_GLOBAL => {
                    // Ignore global headers — we don't propagate them.
                    let Some(next) = next_entry_pos(data_off, size_padded, total) else {
                        break;
                    };
                    pos = next;
                    continue;
                }
                header::TYPEFLAG_GNU_LONGNAME => {
                    let body = read_meta_body_at(dev, &mut win, data_off, h.size, "GNU long name")?;
                    pending.path = Some(trim_nul(body));
                    let Some(next) = next_entry_pos(data_off, size_padded, total) else {
                        break;
                    };
                    pos = next;
                    continue;
                }
                header::TYPEFLAG_GNU_LONGLINK => {
                    let body = read_meta_body_at(dev, &mut win, data_off, h.size, "GNU long link")?;
                    pending.linkpath = Some(trim_nul(body));
                    let Some(next) = next_entry_pos(data_off, size_padded, total) else {
                        break;
                    };
                    pos = next;
                    continue;
                }
                _ => {}
            }
            let Some(kind) = EntryKind::from_header(&h) else {
                // Unknown typeflag — skip the entry but warn.
                eprintln!(
                    "tar: skipping entry {:?} with unknown typeflag {:?}",
                    h.full_name(),
                    h.typeflag as char
                );
                let Some(next) = next_entry_pos(data_off, size_padded, total) else {
                    break;
                };
                pos = next;
                continue;
            };

            let path = pending.path.take().unwrap_or_else(|| h.full_name());
            let link_target = pending.linkpath.take().or_else(|| {
                if matches!(kind, EntryKind::Symlink | EntryKind::HardLink) {
                    Some(h.linkname.clone())
                } else {
                    None
                }
            });
            let size = pending.size.take().unwrap_or(h.size);
            let mtime = pending.mtime.take().unwrap_or(h.mtime);
            let xattrs = std::mem::take(&mut pending.xattrs);
            // Strip trailing `/` from directory paths so paths are
            // consistent.
            let mut path = path;
            if path.ends_with('/') {
                path.pop();
            }
            let path = normalise_path(&path);
            let entry = Entry {
                path,
                kind,
                mode: h.mode,
                uid: h.uid,
                gid: h.gid,
                mtime,
                size,
                link_target,
                device_major: h.devmajor,
                device_minor: h.devminor,
                data_offset: data_off,
                xattrs,
            };

            let body_padded = if matches!(kind, EntryKind::Regular) {
                size.saturating_add(511) & !511
            } else {
                0
            };
            // Yield the entry even when its body is cut short by the end of
            // the archive (a truncated final member is still listable); the
            // scan then stops instead of computing a wrapped position.
            let next = next_entry_pos(data_off, body_padded, total);

            if let std::ops::ControlFlow::Break(()) = f(entry) {
                return Ok(());
            }
            let Some(next) = next else {
                break;
            };
            pos = next;
        }
        Ok(())
    }

    /// Forward-scan for the **last** entry stored under `want` (already
    /// normalised) — later members override earlier ones of the same
    /// path, as when the archive is extracted. Returns its archive index.
    fn find_last_entry(dev: &mut dyn BlockDevice, want: &str) -> Result<Option<(usize, Entry)>> {
        let mut found = None;
        let mut i = 0usize;
        Self::for_each_entry(dev, |e| {
            if e.path == want {
                found = Some((i, e));
            }
            i += 1;
            std::ops::ControlFlow::Continue(())
        })?;
        Ok(found)
    }

    /// Forward-scan for a single entry by (normalised) path, returning it
    /// owned. Stops at the first match.
    fn find_entry(dev: &mut dyn BlockDevice, path: &str) -> Result<Option<Entry>> {
        let want = normalise_path(path);
        let mut found: Option<Entry> = None;
        Self::for_each_entry(dev, |e| {
            if e.path == want {
                found = Some(e);
                std::ops::ControlFlow::Break(())
            } else {
                std::ops::ControlFlow::Continue(())
            }
        })?;
        Ok(found)
    }

    /// All entries, forward-scanned and returned owned. `O(n)`.
    pub fn entries(&self, dev: &mut dyn BlockDevice) -> Result<Vec<Entry>> {
        let mut entries = Vec::new();
        Self::for_each_entry(dev, |e| {
            entries.push(e);
            std::ops::ControlFlow::Continue(())
        })?;
        Ok(entries)
    }

    /// Look up a single entry by path, forward-scanning the device.
    pub fn lookup(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Option<Entry>> {
        Self::find_entry(dev, path)
    }

    pub fn list_path(
        &self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<Vec<crate::fs::DirEntry>> {
        let path = normalise_path(path);
        // One forward scan that keeps only `path`'s direct children — no
        // whole-archive tree. Each child remembers the last member stored
        // at exactly `path/child` (its archive index, kind and size); a
        // child seen only as an intermediate component lists as a dir.
        let mut kids: Vec<(String, Option<ChildMember>)> = Vec::new();
        let mut slot: HashMap<String, usize> = HashMap::new();
        // The root always exists; any other path exists when some member
        // lives under it or it is itself a directory member.
        let mut exists = path == "/";
        let mut i = 0usize;
        Self::for_each_entry(dev, |e| {
            let idx = i;
            i += 1;
            let rest = if path == "/" {
                Some(e.path.trim_start_matches('/'))
            } else {
                e.path
                    .strip_prefix(path.as_str())
                    .and_then(|r| r.strip_prefix('/'))
            };
            if let Some(rest) = rest {
                exists = true;
                let (comp, direct) = match rest.split_once('/') {
                    Some((c, _)) => (c, false),
                    None => (rest, true),
                };
                let k = match slot.get(comp) {
                    Some(&k) => k,
                    None => {
                        slot.insert(comp.to_string(), kids.len());
                        kids.push((comp.to_string(), None));
                        kids.len() - 1
                    }
                };
                if direct {
                    kids[k].1 = Some((idx, e.kind, e.size));
                }
            } else if e.path == path && matches!(e.kind, EntryKind::Dir) {
                exists = true;
            }
            std::ops::ControlFlow::Continue(())
        })?;
        if !exists {
            return Err(crate::Error::InvalidArgument(format!(
                "tar: no such directory {path:?}"
            )));
        }
        Ok(kids
            .into_iter()
            .map(|(name, last)| {
                // Tar can have a file listed without its parent dir.
                // Synthesise the missing parent on the fly: list it as Dir.
                let kind = last
                    .map(|(_, k, _)| match k {
                        EntryKind::Dir => crate::fs::EntryKind::Dir,
                        EntryKind::Regular | EntryKind::HardLink => crate::fs::EntryKind::Regular,
                        EntryKind::Symlink => crate::fs::EntryKind::Symlink,
                        EntryKind::CharDev => crate::fs::EntryKind::Char,
                        EntryKind::BlockDev => crate::fs::EntryKind::Block,
                        EntryKind::Fifo => crate::fs::EntryKind::Fifo,
                    })
                    .unwrap_or(crate::fs::EntryKind::Dir);
                // "inode": fold the entry index for stability across runs.
                let inode = last.map(|(i, _, _)| i).unwrap_or(0) as u32 + 1;
                let size = if matches!(kind, crate::fs::EntryKind::Regular) {
                    last.map(|(_, _, s)| s).unwrap_or(0)
                } else {
                    0
                };
                crate::fs::DirEntry {
                    name,
                    inode,
                    kind,
                    size,
                }
            })
            .collect())
    }

    /// Open a streaming reader over a regular file's archive content.
    pub fn open_file_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<TarFileReader<'a>> {
        // Scan for the entry, then (for a hard link) a second scan for
        // its target — the target precedes the link, but a fresh forward
        // scan is fine and keeps the handle index-free. Both scans end
        // before `dev` is re-borrowed for the reader.
        let e = Self::find_entry(dev, path)?
            .ok_or_else(|| crate::Error::InvalidArgument(format!("tar: no such entry {path:?}")))?;
        // A hard-link entry carries no body of its own — resolve to the
        // target's data range so callers (incl. the repack walker) read
        // the linked content rather than zero bytes.
        let (offset, remaining) = match e.kind {
            EntryKind::Regular => (e.data_offset, e.size),
            EntryKind::HardLink => {
                let tgt = e.link_target.clone().ok_or_else(|| {
                    crate::Error::InvalidArgument(format!("tar: hardlink {path:?} has no target"))
                })?;
                let te = Self::find_entry(dev, &tgt)?.ok_or_else(|| {
                    crate::Error::InvalidArgument(format!(
                        "tar: hardlink {path:?} → {tgt:?} target not found"
                    ))
                })?;
                (te.data_offset, te.size)
            }
            _ => {
                return Err(crate::Error::InvalidArgument(format!(
                    "tar: {path:?} is not a regular file"
                )));
            }
        };
        Ok(TarFileReader::new(dev, offset, remaining))
    }
}

/// Read-only `Filesystem` adapter so `inspect::open(dev)` can return a
/// `Box<dyn Filesystem>` that walks a tar archive. Writes return
/// `Unsupported` — tar archives are sequential and `repack` is the
/// only way to produce a new one.
impl crate::fs::Filesystem for Tar {
    fn create_file(
        &mut self,
        _dev: &mut dyn BlockDevice,
        _path: &std::path::Path,
        _src: crate::fs::FileSource,
        _meta: crate::fs::FileMeta,
    ) -> Result<()> {
        Err(crate::Error::Streaming {
            kind: "tar",
            op: "write",
        })
    }

    fn create_dir(
        &mut self,
        _dev: &mut dyn BlockDevice,
        _path: &std::path::Path,
        _meta: crate::fs::FileMeta,
    ) -> Result<()> {
        Err(crate::Error::Streaming {
            kind: "tar",
            op: "write",
        })
    }

    fn create_symlink(
        &mut self,
        _dev: &mut dyn BlockDevice,
        _path: &std::path::Path,
        _target: &std::path::Path,
        _meta: crate::fs::FileMeta,
    ) -> Result<()> {
        Err(crate::Error::Streaming {
            kind: "tar",
            op: "write",
        })
    }

    fn create_device(
        &mut self,
        _dev: &mut dyn BlockDevice,
        _path: &std::path::Path,
        _kind: crate::fs::DeviceKind,
        _major: u32,
        _minor: u32,
        _meta: crate::fs::FileMeta,
    ) -> Result<()> {
        Err(crate::Error::Streaming {
            kind: "tar",
            op: "write",
        })
    }

    fn remove(&mut self, _dev: &mut dyn BlockDevice, _path: &std::path::Path) -> Result<()> {
        Err(crate::Error::Streaming {
            kind: "tar",
            op: "write",
        })
    }

    fn list(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Vec<crate::fs::DirEntry>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("tar: non-UTF-8 path".into()))?;
        Tar::list_path(self, dev, s)
    }

    fn read_file<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Box<dyn std::io::Read + 'a>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("tar: non-UTF-8 path".into()))?;
        let r = self.open_file_reader(dev, s)?;
        Ok(Box::new(r))
    }

    fn flush(&mut self, _dev: &mut dyn BlockDevice) -> Result<()> {
        Ok(())
    }

    fn access_mode(&self) -> crate::fs::AccessMode {
        // tar has no index — a file is reached by scanning forward.
        crate::fs::AccessMode::Sequential
    }

    fn mutation_capability(&self) -> crate::fs::MutationCapability {
        crate::fs::MutationCapability::Streaming
    }

    fn read_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<std::path::PathBuf> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("tar: non-UTF-8 path".into()))?;
        let entry = Self::find_entry(dev, s)?
            .ok_or_else(|| crate::Error::InvalidArgument(format!("tar: no entry at {s:?}")))?;
        if !matches!(entry.kind, EntryKind::Symlink) {
            return Err(crate::Error::InvalidArgument(format!(
                "tar: {s:?} is not a symlink"
            )));
        }
        entry
            .link_target
            .clone()
            .map(std::path::PathBuf::from)
            .ok_or_else(|| {
                crate::Error::InvalidArgument(format!("tar: symlink {s:?} has no link target"))
            })
    }

    /// Surface the per-entry metadata tar carries (mode/uid/gid/mtime,
    /// device numbers) so a generic walker preserves it. Hard links
    /// report the target's size; synthesised intermediate dirs report
    /// directory defaults.
    fn getattr(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<crate::fs::FileAttrs> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("tar: non-UTF-8 path".into()))?;
        let dir_attrs = |inode: u32| crate::fs::FileAttrs {
            kind: crate::fs::EntryKind::Dir,
            mode: 0o755,
            uid: 0,
            gid: 0,
            size: 0,
            blocks: 0,
            nlink: 2,
            atime: 0,
            mtime: 0,
            ctime: 0,
            rdev: 0,
            inode,
        };
        if s == "/" || s.is_empty() {
            return Ok(dir_attrs(1));
        }
        let p = normalise_path(s);
        // One forward scan: the last member stored at `p`, or — failing
        // that — whether `p` is an intermediate directory of some member.
        let prefix = format!("{p}/");
        let mut found: Option<(usize, Entry)> = None;
        let mut implicit_dir = false;
        let mut idx = 0usize;
        Self::for_each_entry(dev, |e| {
            if e.path == p {
                found = Some((idx, e));
            } else if !implicit_dir && e.path.starts_with(&prefix) {
                implicit_dir = true;
            }
            idx += 1;
            std::ops::ControlFlow::Continue(())
        })?;
        let Some((i, e)) = found else {
            // Intermediate directory present only as a path component.
            if implicit_dir {
                return Ok(dir_attrs(0));
            }
            return Err(crate::Error::InvalidArgument(format!(
                "tar: no entry at {p:?}"
            )));
        };
        let (kind, size) = match e.kind {
            EntryKind::Regular => (crate::fs::EntryKind::Regular, e.size),
            EntryKind::HardLink => {
                let sz = match e.link_target.as_ref() {
                    Some(t) => Self::find_last_entry(dev, &normalise_path(t))?
                        .map(|(_, te)| te.size)
                        .unwrap_or(0),
                    None => 0,
                };
                (crate::fs::EntryKind::Regular, sz)
            }
            EntryKind::Dir => (crate::fs::EntryKind::Dir, 0),
            EntryKind::Symlink => (crate::fs::EntryKind::Symlink, 0),
            EntryKind::CharDev => (crate::fs::EntryKind::Char, 0),
            EntryKind::BlockDev => (crate::fs::EntryKind::Block, 0),
            EntryKind::Fifo => (crate::fs::EntryKind::Fifo, 0),
        };
        let rdev = match e.kind {
            EntryKind::CharDev | EntryKind::BlockDev => {
                crate::fs::devnum::encode_devnum(e.device_major, e.device_minor)
            }
            _ => 0,
        };
        Ok(crate::fs::FileAttrs {
            kind,
            mode: e.mode,
            uid: e.uid,
            gid: e.gid,
            size,
            blocks: size.div_ceil(512),
            nlink: 1,
            atime: e.mtime as u32,
            mtime: e.mtime as u32,
            ctime: e.mtime as u32,
            rdev,
            inode: i as u32 + 1,
        })
    }

    /// Surface the `SCHILY.xattr.*` PAX records tar parsed for `path`.
    fn list_xattrs(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Vec<crate::fs::XattrPair>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("tar: non-UTF-8 path".into()))?;
        Ok(Self::find_entry(dev, s)?
            .map(|e| {
                e.xattrs
                    .iter()
                    .map(|x| crate::fs::XattrPair {
                        name: x.name.clone(),
                        value: x.value.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default())
    }
}

#[derive(Default, Debug)]
struct PaxOverrides {
    path: Option<String>,
    linkpath: Option<String>,
    size: Option<u64>,
    mtime: Option<u64>,
    xattrs: Vec<Xattr>,
}

impl PaxOverrides {
    fn merge(&mut self, records: Vec<pax::Record>) {
        for r in records {
            match r.key.as_str() {
                pax::KEY_PATH => self.path = Some(String::from_utf8_lossy(&r.value).into_owned()),
                pax::KEY_LINKPATH => {
                    self.linkpath = Some(String::from_utf8_lossy(&r.value).into_owned())
                }
                pax::KEY_SIZE => {
                    if let Ok(s) = std::str::from_utf8(&r.value)
                        && let Ok(n) = s.parse::<u64>()
                    {
                        self.size = Some(n);
                    }
                }
                pax::KEY_MTIME => {
                    if let Ok(s) = std::str::from_utf8(&r.value) {
                        // mtime may carry a fractional part (`123.456`);
                        // we only support seconds-precision for now.
                        let secs = s.split('.').next().unwrap_or(s);
                        if let Ok(n) = secs.parse::<u64>() {
                            self.mtime = Some(n);
                        }
                    }
                }
                k => {
                    if let Some(name) = k.strip_prefix(pax::XATTR_PREFIX) {
                        self.xattrs.push(Xattr {
                            name: name.to_string(),
                            value: r.value,
                        });
                    }
                    // Other PAX keys (`charset`, `comment`, …) are
                    // silently ignored.
                }
            }
        }
    }
}

fn trim_nul(mut v: Vec<u8>) -> String {
    while let Some(&b) = v.last() {
        if b == 0 {
            v.pop();
        } else {
            break;
        }
    }
    String::from_utf8_lossy(&v).into_owned()
}

fn read_exact_at(dev: &mut dyn BlockDevice, offset: u64, len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    dev.read_at(offset, &mut buf)?;
    Ok(buf)
}

/// Smallest / largest read the header scanner issues on a window miss.
const SCAN_WINDOW_MIN: usize = 4 * 1024;
const SCAN_WINDOW_MAX: usize = 64 * 1024;

/// Read-ahead window the header scanner reads through.
///
/// Small members sit back to back (header, a block or two of body, next
/// header), so one larger read covers many headers instead of one device
/// read per 512-byte header. The read-ahead adapts: a miss right at the
/// end of the window (the scan walked off it — small members) doubles
/// it; a miss further on (the scan jumped over a large body) halves it,
/// so archives of big files don't pay for bytes they skip.
struct ScanWindow {
    buf: Vec<u8>,
    base: u64,
    len: usize,
    readahead: usize,
    total: u64,
}

impl ScanWindow {
    fn new(total: u64) -> Self {
        Self {
            buf: Vec::new(),
            base: 0,
            len: 0,
            readahead: SCAN_WINDOW_MIN * 4,
            total,
        }
    }

    /// `n` bytes at `pos` (`n` at most [`SCAN_WINDOW_MAX`]). A range past
    /// the end of the device fails exactly like a direct read would.
    fn get(&mut self, dev: &mut dyn BlockDevice, pos: u64, n: usize) -> Result<&[u8]> {
        let end = self.base + self.len as u64;
        if pos >= self.base && pos.saturating_add(n as u64) <= end {
            let off = (pos - self.base) as usize;
            return Ok(&self.buf[off..off + n]);
        }
        self.readahead = if pos == end {
            (self.readahead * 2).min(SCAN_WINDOW_MAX)
        } else {
            (self.readahead / 2).max(SCAN_WINDOW_MIN)
        };
        let avail = self.total.saturating_sub(pos);
        let want = (self.readahead as u64).min(avail).max(n as u64) as usize;
        if self.buf.len() < want {
            self.buf.resize(want, 0);
        }
        // Invalidate first so a failed read leaves no stale window.
        self.len = 0;
        dev.read_at(pos, &mut self.buf[..want])?;
        self.base = pos;
        self.len = want;
        Ok(&self.buf[..n])
    }
}

/// Offset of the header following an entry whose body starts at `data_off`
/// and occupies `body_padded` bytes (already rounded up to a block).
///
/// A GNU base-256 size can be anything up to `u64::MAX`, so the sum can
/// wrap; a wrapped position would either panic or let the scan spin
/// forever. `None` means the entry's body runs past the end of the archive
/// — the scan treats that exactly like a truncated archive and stops.
fn next_entry_pos(data_off: u64, body_padded: u64, total: u64) -> Option<u64> {
    data_off
        .checked_add(body_padded)
        .filter(|&next| next <= total)
}

/// Read a metadata entry body (PAX / GNU long name / long link) at a fixed
/// offset, rejecting an attacker-inflated `size` before allocating. These
/// bodies are bounded by [`header::MAX_META_BODY`]; the common small ones
/// come out of the scanner's read-ahead window.
fn read_meta_body_at(
    dev: &mut dyn BlockDevice,
    win: &mut ScanWindow,
    offset: u64,
    size: u64,
    what: &str,
) -> Result<Vec<u8>> {
    if size > header::MAX_META_BODY as u64 {
        return Err(crate::Error::InvalidImage(format!(
            "tar: {what} body size {size} exceeds {} byte cap",
            header::MAX_META_BODY
        )));
    }
    if size as usize <= SCAN_WINDOW_MAX {
        return Ok(win.get(dev, offset, size as usize)?.to_vec());
    }
    read_exact_at(dev, offset, size as usize)
}

/// Normalise a path to start with `/` and not end with `/` (root is `/`).
///
/// `.` segments are dropped and `..` segments are resolved (or, at the
/// root, discarded) so a malicious member path such as `../../etc/passwd`
/// can't escape the archive root when the index is later consulted.
pub(crate) fn normalise_path(p: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                // Pop the last real segment; at the root there's nothing
                // to pop, so the `..` is simply discarded (can't escape).
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        return "/".into();
    }
    let mut out = String::new();
    for seg in stack {
        out.push('/');
        out.push_str(seg);
    }
    out
}

/// First / largest chunk a [`TarFileReader`] reads from the device.
const BODY_CHUNK_MIN: usize = 64 * 1024;
const BODY_CHUNK_MAX: usize = 1024 * 1024;

/// Streaming reader over one regular-file entry.
///
/// Small reads are served from a read-ahead chunk pulled from the device
/// (never past the entry's end), so a consumer reading 8 KiB at a time
/// (`std::io::copy`) costs one device read per chunk rather than per
/// 8 KiB. The chunk starts at 64 KiB and doubles on each refill up to
/// 1 MiB; reads of 1 MiB or more go straight to the device.
pub struct TarFileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    /// Device offset of the first byte not yet fetched.
    offset: u64,
    /// Bytes of the entry not yet fetched from the device.
    remaining: u64,
    buf: Vec<u8>,
    /// Unconsumed bytes are `buf[head..tail]`.
    head: usize,
    tail: usize,
    chunk: usize,
}

impl<'a> TarFileReader<'a> {
    fn new(dev: &'a mut dyn BlockDevice, offset: u64, len: u64) -> Self {
        Self {
            dev,
            offset,
            remaining: len,
            buf: Vec::new(),
            head: 0,
            tail: 0,
            chunk: BODY_CHUNK_MIN,
        }
    }
}

impl<'a> Read for TarFileReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.head < self.tail {
            let n = buf.len().min(self.tail - self.head);
            buf[..n].copy_from_slice(&self.buf[self.head..self.head + n]);
            self.head += n;
            return Ok(n);
        }
        if self.remaining == 0 {
            return Ok(0);
        }
        if buf.len() >= BODY_CHUNK_MAX {
            let want = (buf.len() as u64).min(self.remaining) as usize;
            self.dev
                .read_at(self.offset, &mut buf[..want])
                .map_err(std::io::Error::other)?;
            self.offset += want as u64;
            self.remaining -= want as u64;
            return Ok(want);
        }
        let want = (self.chunk as u64).min(self.remaining) as usize;
        if self.buf.len() < want {
            self.buf.resize(want, 0);
        }
        self.dev
            .read_at(self.offset, &mut self.buf[..want])
            .map_err(std::io::Error::other)?;
        self.offset += want as u64;
        self.remaining -= want as u64;
        self.chunk = (self.chunk * 2).min(BODY_CHUNK_MAX);
        let n = buf.len().min(want);
        buf[..n].copy_from_slice(&self.buf[..n]);
        self.head = n;
        self.tail = want;
        Ok(n)
    }
}

// -- writer side ---------------------------------------------------------

/// Sequential tar writer. Each `add_*` call emits a PAX header (if any
/// field requires it) plus the standard ustar header plus padded
/// content. Call [`Self::finish`] when done to write the two-zero-block
/// end marker.
pub struct TarWriter<'a> {
    dev: &'a mut dyn BlockDevice,
    /// Bytes written so far. Bounds are left to the device: a
    /// fixed-capacity one rejects an overrun with `OutOfBounds`, a
    /// growable `MemoryBackend` (which starts at 0 bytes) extends.
    cursor: u64,
}

impl<'a> TarWriter<'a> {
    pub fn new(dev: &'a mut dyn BlockDevice) -> Self {
        Self { dev, cursor: 0 }
    }

    pub fn add_file(
        &mut self,
        path: &str,
        reader: &mut dyn Read,
        size: u64,
        meta: TarEntryMeta,
        xattrs: &[Xattr],
    ) -> Result<()> {
        let needs_size_pax = !header::size_fits_ustar(size);
        let mut records = pax::records_for_entry(path, None, needs_size_pax, xattrs);
        if needs_size_pax {
            records.push(pax::Record {
                key: pax::KEY_SIZE.into(),
                value: size.to_string().into_bytes(),
            });
        }
        if !records.is_empty() {
            self.write_pax_header(path, &records)?;
        }
        let h = build_header(
            path,
            header::TYPEFLAG_REG,
            size,
            None,
            (0, 0),
            &meta,
            pax::carries_path(&records),
        )?;
        // Header, content and the trailing pad go out through one staging
        // buffer, so a small file costs a single device write instead of
        // three (header, body, pad). The bytes written are unchanged.
        let mut buf = [0u8; 64 * 1024];
        buf[..BLOCK_SIZE].copy_from_slice(&h.encode()?);
        let mut fill = BLOCK_SIZE;
        let mut remaining = size;
        loop {
            let want = remaining.min((buf.len() - fill) as u64) as usize;
            reader
                .read_exact(&mut buf[fill..fill + want])
                .map_err(crate::Error::from)?;
            fill += want;
            remaining -= want as u64;
            if remaining == 0 {
                // Pad to the next 512-byte boundary. `buf.len()` is a
                // multiple of the block size and every earlier flush was a
                // full buffer, so the padded end still fits.
                let padded = fill.next_multiple_of(BLOCK_SIZE);
                buf[fill..padded].fill(0);
                self.write_at_cursor(&buf[..padded])?;
                return Ok(());
            }
            if fill == buf.len() {
                self.write_at_cursor(&buf)?;
                fill = 0;
            }
        }
    }

    pub fn add_dir(&mut self, path: &str, meta: TarEntryMeta, xattrs: &[Xattr]) -> Result<()> {
        let records = pax::records_for_entry(path, None, false, xattrs);
        if !records.is_empty() {
            self.write_pax_header(path, &records)?;
        }
        let h = build_header(
            path,
            header::TYPEFLAG_DIR,
            0,
            None,
            (0, 0),
            &meta,
            pax::carries_path(&records),
        )?;
        self.write_block(&h.encode()?)?;
        Ok(())
    }

    pub fn add_symlink(
        &mut self,
        path: &str,
        target: &str,
        meta: TarEntryMeta,
        xattrs: &[Xattr],
    ) -> Result<()> {
        let records = pax::records_for_entry(path, Some(target), false, xattrs);
        if !records.is_empty() {
            self.write_pax_header(path, &records)?;
        }
        let h = build_header(
            path,
            header::TYPEFLAG_SYMLINK,
            0,
            Some(target),
            (0, 0),
            &meta,
            pax::carries_path(&records),
        )?;
        self.write_block(&h.encode()?)?;
        Ok(())
    }

    pub fn add_device(
        &mut self,
        path: &str,
        kind: crate::fs::DeviceKind,
        major: u32,
        minor: u32,
        meta: TarEntryMeta,
        xattrs: &[Xattr],
    ) -> Result<()> {
        let records = pax::records_for_entry(path, None, false, xattrs);
        if !records.is_empty() {
            self.write_pax_header(path, &records)?;
        }
        let typeflag = match kind {
            crate::fs::DeviceKind::Char => header::TYPEFLAG_CHAR,
            crate::fs::DeviceKind::Block => header::TYPEFLAG_BLOCK,
            crate::fs::DeviceKind::Fifo => header::TYPEFLAG_FIFO,
            crate::fs::DeviceKind::Socket => {
                // tar doesn't represent sockets; emit a fifo to keep the
                // tree intact and warn.
                eprintln!("tar: socket {path:?} archived as FIFO (tar can't represent sockets)");
                header::TYPEFLAG_FIFO
            }
        };
        let h = build_header(
            path,
            typeflag,
            0,
            None,
            (major, minor),
            &meta,
            pax::carries_path(&records),
        )?;
        self.write_block(&h.encode()?)?;
        Ok(())
    }

    /// Finish the archive: write two zero blocks (EOF marker).
    pub fn finish(&mut self) -> Result<()> {
        self.write_block(&[0u8; BLOCK_SIZE])?;
        self.write_block(&[0u8; BLOCK_SIZE])?;
        self.dev.sync()?;
        Ok(())
    }

    /// Bytes written so far. Used by the CLI to truncate the backing
    /// file to the actual archive length (it may have been pre-sized).
    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    fn write_block(&mut self, block: &[u8; BLOCK_SIZE]) -> Result<()> {
        self.write_at_cursor(block)
    }

    fn write_at_cursor(&mut self, buf: &[u8]) -> Result<()> {
        self.dev.write_at(self.cursor, buf)?;
        self.cursor += buf.len() as u64;
        Ok(())
    }

    fn write_pax_header(&mut self, ref_path: &str, records: &[pax::Record]) -> Result<()> {
        let body = pax::encode_records(records);
        // PAX header is itself a tar entry with typeflag 'x'.
        let meta = TarEntryMeta {
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            uname: String::new(),
            gname: String::new(),
        };
        // Use a stable, ustar-safe name based on the leaf so we don't
        // accidentally trigger another long-name escalation.
        let pax_name = format!(
            "{}/PaxHeaders/{}",
            ".".strip_suffix('/').unwrap_or("."),
            ref_path.rsplit('/').next().unwrap_or("entry")
        );
        let mut h = build_header(
            &pax_name,
            header::TYPEFLAG_PAX,
            body.len() as u64,
            None,
            (0, 0),
            &meta,
            false,
        )?;
        // PAX header carries the size of `body` exactly.
        h.size = body.len() as u64;
        // Header + body + pad in one write.
        let mut out = Vec::with_capacity(BLOCK_SIZE + body.len().next_multiple_of(BLOCK_SIZE));
        out.extend_from_slice(&h.encode()?);
        out.extend_from_slice(&body);
        out.resize(out.len().next_multiple_of(BLOCK_SIZE), 0);
        self.write_at_cursor(&out)?;
        Ok(())
    }
}

/// Per-entry metadata for the writer. Mirrors a tar header's
/// non-content fields; xattrs are passed separately because they emit
/// PAX records.
#[derive(Debug, Clone)]
pub struct TarEntryMeta {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u64,
    pub uname: String,
    pub gname: String,
}

impl Default for TarEntryMeta {
    fn default() -> Self {
        Self {
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            uname: String::new(),
            gname: String::new(),
        }
    }
}

fn build_header(
    full_path: &str,
    typeflag: u8,
    size: u64,
    linkname: Option<&str>,
    dev: (u32, u32),
    meta: &TarEntryMeta,
    long_path_via_pax: bool,
) -> Result<Header> {
    // If the path fits ustar and we're not using PAX for it, fill name
    // (and prefix). Otherwise put a short placeholder in `name` — the
    // PAX `path` record overrides it on the read side.
    let (name, prefix) = if !long_path_via_pax && pax::path_fits_ustar(full_path) {
        split_path_for_ustar(full_path)
    } else {
        // Use the last 100 bytes of the path as the fallback name so
        // tools that ignore PAX still get *something* coherent.
        let leaf = full_path
            .rsplit('/')
            .next()
            .unwrap_or(full_path)
            .chars()
            .take(header::NAME_LEN)
            .collect::<String>();
        (leaf, String::new())
    };
    let (linkname_short, _link_via_pax) = match linkname {
        Some(t) if t.len() <= header::LINKNAME_LEN && t.is_ascii() => (t.to_string(), false),
        Some(t) => (
            t.chars().take(header::LINKNAME_LEN).collect::<String>(),
            true,
        ),
        None => (String::new(), false),
    };
    // A size beyond the 11-octal-digit ustar field travels in the PAX
    // `size` record every add_file path emits for it; the ustar field then
    // holds 0 (readers apply the PAX override) instead of failing to encode.
    let ustar_size = if header::size_fits_ustar(size) {
        size
    } else {
        0
    };
    Ok(Header {
        name,
        mode: meta.mode & 0o7777,
        uid: meta.uid,
        gid: meta.gid,
        size: ustar_size,
        mtime: meta.mtime,
        typeflag,
        linkname: linkname_short,
        uname: meta.uname.clone(),
        gname: meta.gname.clone(),
        devmajor: dev.0,
        devminor: dev.1,
        prefix,
    })
}

/// Split a path that's known to fit ustar into `(name, prefix)`.
/// Caller has already checked [`pax::path_fits_ustar`].
fn split_path_for_ustar(path: &str) -> (String, String) {
    if path.len() <= header::NAME_LEN {
        return (path.to_string(), String::new());
    }
    // Find the LATEST `/` such that the suffix fits in 100 bytes and
    // the prefix fits in 155.
    let bytes = path.as_bytes();
    for i in (0..bytes.len()).rev() {
        if bytes[i] == b'/' && i <= header::PREFIX_LEN && bytes.len() - i - 1 <= header::NAME_LEN {
            return (path[i + 1..].to_string(), path[..i].to_string());
        }
    }
    // Shouldn't reach here if path_fits_ustar was true.
    (path.to_string(), String::new())
}

// ── TarSink trait impls so the same walker drives both back-ends ───

impl<'a> TarSink for TarWriter<'a> {
    fn add_file(
        &mut self,
        path: &str,
        reader: &mut dyn Read,
        size: u64,
        meta: TarEntryMeta,
        xattrs: &[Xattr],
    ) -> Result<()> {
        TarWriter::add_file(self, path, reader, size, meta, xattrs)
    }
    fn add_dir(&mut self, path: &str, meta: TarEntryMeta, xattrs: &[Xattr]) -> Result<()> {
        TarWriter::add_dir(self, path, meta, xattrs)
    }
    fn add_symlink(
        &mut self,
        path: &str,
        target: &str,
        meta: TarEntryMeta,
        xattrs: &[Xattr],
    ) -> Result<()> {
        TarWriter::add_symlink(self, path, target, meta, xattrs)
    }
    fn add_device(
        &mut self,
        path: &str,
        kind: crate::fs::DeviceKind,
        major: u32,
        minor: u32,
        meta: TarEntryMeta,
        xattrs: &[Xattr],
    ) -> Result<()> {
        TarWriter::add_device(self, path, kind, major, minor, meta, xattrs)
    }
}

impl<W: std::io::Write> TarSink for TarStreamWriter<W> {
    fn add_file(
        &mut self,
        path: &str,
        reader: &mut dyn Read,
        size: u64,
        meta: TarEntryMeta,
        xattrs: &[Xattr],
    ) -> Result<()> {
        TarStreamWriter::add_file(self, path, reader, size, meta, xattrs)
    }
    fn add_dir(&mut self, path: &str, meta: TarEntryMeta, xattrs: &[Xattr]) -> Result<()> {
        TarStreamWriter::add_dir(self, path, meta, xattrs)
    }
    fn add_symlink(
        &mut self,
        path: &str,
        target: &str,
        meta: TarEntryMeta,
        xattrs: &[Xattr],
    ) -> Result<()> {
        TarStreamWriter::add_symlink(self, path, target, meta, xattrs)
    }
    fn add_device(
        &mut self,
        path: &str,
        kind: crate::fs::DeviceKind,
        major: u32,
        minor: u32,
        meta: TarEntryMeta,
        xattrs: &[Xattr],
    ) -> Result<()> {
        TarStreamWriter::add_device(self, path, kind, major, minor, meta, xattrs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;
    use std::path::Path;

    #[test]
    fn normalise_path_drops_dotdot_and_dot() {
        // `..` must never let a member path escape the archive root.
        assert_eq!(normalise_path("../../etc/passwd"), "/etc/passwd");
        assert_eq!(normalise_path("a/../b"), "/b");
        assert_eq!(normalise_path("./a/./b/"), "/a/b");
        assert_eq!(normalise_path("/a/b/../../.."), "/");
        assert_eq!(normalise_path(".."), "/");
    }

    fn test_meta() -> TarEntryMeta {
        TarEntryMeta {
            mode: 0o640,
            uid: 1000,
            gid: 1000,
            mtime: 0x6000_0000,
            uname: "user".into(),
            gname: "group".into(),
        }
    }

    /// Recompute the checksum of a hand-patched header block.
    fn fix_checksum(block: &mut [u8; BLOCK_SIZE]) {
        block[148..156].copy_from_slice(b"        ");
        let sum: u32 = block.iter().map(|&b| b as u32).sum();
        block[148..154].copy_from_slice(format!("{sum:06o}").as_bytes());
        block[154] = 0;
        block[155] = b' ';
    }

    /// A GNU base-256 size near `u64::MAX` used to make `data_off + size`
    /// wrap, panicking (debug) or spinning the scan forever (release).
    #[test]
    fn scan_survives_base256_size_overflow() {
        let mut block = build_header(
            "/huge",
            header::TYPEFLAG_REG,
            0,
            None,
            (0, 0),
            &test_meta(),
            false,
        )
        .unwrap()
        .encode()
        .unwrap();
        // size field = base-256 with every payload bit set → u64::MAX.
        block[124] = 0x80;
        for b in &mut block[125..136] {
            *b = 0xFF;
        }
        fix_checksum(&mut block);
        let mut dev = MemoryBackend::new(4 * BLOCK_SIZE as u64);
        dev.write_at(0, &block).unwrap();
        let tar = Tar::open(&mut dev).unwrap();
        // The entry is still reported (like any truncated final member);
        // the scan then stops instead of wrapping around.
        let entries = tar.entries(&mut dev).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].size, u64::MAX);
    }

    /// V7 archives mark directories with the old `\0` typeflag and a
    /// trailing slash on the name.
    #[test]
    fn v7_trailing_slash_entry_is_a_directory() {
        let mut h = build_header(
            "sub/",
            header::TYPEFLAG_REG_OLD,
            0,
            None,
            (0, 0),
            &test_meta(),
            false,
        )
        .unwrap();
        h.name = "sub/".into();
        let block = h.encode().unwrap();
        let mut dev = MemoryBackend::new(4 * BLOCK_SIZE as u64);
        dev.write_at(0, &block).unwrap();
        let tar = Tar::open(&mut dev).unwrap();
        let e = tar.lookup(&mut dev, "/sub").unwrap().unwrap();
        assert_eq!(e.kind, EntryKind::Dir);

        // Streaming reader agrees.
        let mut bytes = block.to_vec();
        bytes.extend_from_slice(&[0u8; 2 * BLOCK_SIZE]);
        let mut r = stream::TarStreamReader::new(&bytes[..]);
        let ent = r.next_entry().unwrap().unwrap();
        assert_eq!(ent.entry.kind, EntryKind::Dir);
    }

    /// Sizes past the 11-octal-digit ustar field go through a PAX `size`
    /// record; the ustar header itself must still encode (with 0 in the
    /// size field) rather than fail. Header-only: no 10 GiB body needed.
    #[test]
    fn header_for_ten_gib_file_encodes_with_pax_size() {
        let size: u64 = 10 << 30;
        assert!(!header::size_fits_ustar(size));
        let h = build_header(
            "/big.bin",
            header::TYPEFLAG_REG,
            size,
            None,
            (0, 0),
            &test_meta(),
            false,
        )
        .unwrap();
        let block = h.encode().unwrap();
        assert!(Header::checksum_ok(&block));
        assert_eq!(Header::decode(&block).unwrap().size, 0);
        // The PAX record carries the real size and reads back as such.
        let recs = vec![pax::Record {
            key: pax::KEY_SIZE.into(),
            value: size.to_string().into_bytes(),
        }];
        let mut over = PaxOverrides::default();
        over.merge(pax::decode_records(&pax::encode_records(&recs)).unwrap());
        assert_eq!(over.size, Some(size));
        // 64 GiB (the old, wrong threshold) behaves the same way.
        let h = build_header(
            "/bigger.bin",
            header::TYPEFLAG_REG,
            64 << 30,
            None,
            (0, 0),
            &test_meta(),
            false,
        )
        .unwrap();
        assert_eq!(Header::decode(&h.encode().unwrap()).unwrap().size, 0);
    }

    /// A growable device starts at 0 bytes and must extend under the
    /// writer rather than fail on the first header.
    #[test]
    fn writes_into_a_growable_device() {
        let mut dev = MemoryBackend::growable();
        let meta = TarEntryMeta {
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            uname: String::new(),
            gname: String::new(),
        };
        let content = vec![0x41u8; 3 * BLOCK_SIZE + 7];
        {
            let mut w = TarWriter::new(&mut dev);
            let mut r: &[u8] = &content;
            w.add_file("/a.bin", &mut r, content.len() as u64, meta, &[])
                .unwrap();
            w.finish().unwrap();
        }
        // Header block + 4 data blocks + the two-block end marker.
        assert_eq!(dev.total_size(), 7 * BLOCK_SIZE as u64);
        let tar = Tar::open(&mut dev).unwrap();
        let mut r = tar.open_file_reader(&mut dev, "/a.bin").unwrap();
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out, content);
    }

    #[test]
    fn round_trip_minimal_archive() {
        // Build a small archive in memory: one file with xattrs, one
        // symlink, one nested file. Read it back and check the entries.
        let mut dev = MemoryBackend::new(64 * 1024);
        {
            let mut w = TarWriter::new(&mut dev);
            let meta = TarEntryMeta {
                mode: 0o640,
                uid: 1000,
                gid: 1000,
                mtime: 0x6000_0000,
                uname: "user".into(),
                gname: "group".into(),
            };
            let content = b"hello tar\n";
            let mut r: &[u8] = content;
            w.add_file(
                "/hello.txt",
                &mut r,
                content.len() as u64,
                meta.clone(),
                &[Xattr::new("user.tag", b"flag".to_vec())],
            )
            .unwrap();
            w.add_dir("/sub", meta.clone(), &[]).unwrap();
            let nested = b"nested\n";
            let mut nr: &[u8] = nested;
            w.add_file(
                "/sub/inside.txt",
                &mut nr,
                nested.len() as u64,
                meta.clone(),
                &[],
            )
            .unwrap();
            w.add_symlink("/link-to-hello", "hello.txt", meta, &[])
                .unwrap();
            w.finish().unwrap();
        }
        let tar = Tar::open(&mut dev).unwrap();
        let hello = tar.lookup(&mut dev, "/hello.txt").unwrap().unwrap();
        assert_eq!(hello.kind, EntryKind::Regular);
        assert_eq!(hello.mode, 0o640);
        assert_eq!(hello.size, 10);
        assert_eq!(hello.xattrs.len(), 1);
        assert_eq!(hello.xattrs[0].name, "user.tag");
        assert_eq!(hello.xattrs[0].value, b"flag");

        let sym = tar.lookup(&mut dev, "/link-to-hello").unwrap().unwrap();
        assert_eq!(sym.kind, EntryKind::Symlink);
        assert_eq!(sym.link_target.as_deref(), Some("hello.txt"));

        let nested = tar.lookup(&mut dev, "/sub/inside.txt").unwrap().unwrap();
        let mut reader = tar.open_file_reader(&mut dev, "/sub/inside.txt").unwrap();
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"nested\n");
        assert_eq!(nested.size, 7);

        let root = tar.list_path(&mut dev, "/").unwrap();
        let names: Vec<&str> = root.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"hello.txt"));
        assert!(names.contains(&"sub"));
        assert!(names.contains(&"link-to-hello"));
    }

    /// An archive of `n` one-block files under `/d`, written through
    /// [`TarWriter`] into a growable device.
    fn many_small_files(n: usize) -> MemoryBackend {
        let mut dev = MemoryBackend::growable();
        {
            let mut w = TarWriter::new(&mut dev);
            for i in 0..n {
                let body = format!("file {i}\n");
                let mut r = body.as_bytes();
                w.add_file(
                    &format!("/d/f{i:04}"),
                    &mut r,
                    body.len() as u64,
                    test_meta(),
                    &[],
                )
                .unwrap();
            }
            w.finish().unwrap();
        }
        dev
    }

    /// The header scan reads through a read-ahead window: listing 400
    /// small members costs a handful of device reads, not one per header.
    #[test]
    fn scan_reads_headers_through_a_window() {
        use crate::block::test_util::Counting;
        let n = 400;
        let mut dev = Counting::new(many_small_files(n));
        let total = dev.total_size();
        // header + one body block per member, plus the end marker.
        assert_eq!(total, (n as u64 * 2 + 2) * BLOCK_SIZE as u64);
        let tar = Tar::open(&mut dev).unwrap();
        dev.reset();
        let list = tar.list_path(&mut dev, "/d").unwrap();
        assert_eq!(list.len(), n);
        assert_eq!(list[7].name, "f0007");
        assert_eq!(list[7].kind, crate::fs::EntryKind::Regular);
        assert_eq!(list[7].size, 7);
        assert_eq!(list[7].inode, 8);
        // ~400 KiB through a window growing to 64 KiB: about ten reads
        // (one per header — 400+ — before).
        assert!(dev.reads <= 16, "list read {} times", dev.reads);
        assert!(dev.read_bytes <= total, "read {} bytes", dev.read_bytes);

        dev.reset();
        let a = crate::fs::Filesystem::getattr(&mut Tar, &mut dev, Path::new("/d/f0399")).unwrap();
        assert_eq!(a.size, 9);
        assert_eq!(a.inode, 400);
        assert!(dev.reads <= 16, "getattr read {} times", dev.reads);

        dev.reset();
        let mut r = tar.open_file_reader(&mut dev, "/d/f0123").unwrap();
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"file 123\n");
    }

    /// A scan over large members shrinks its read-ahead rather than
    /// reading most of every body it skips.
    #[test]
    fn scan_over_large_members_reads_little() {
        use crate::block::test_util::Counting;
        let mut dev = MemoryBackend::growable();
        let body = vec![0x5au8; 1024 * 1024];
        {
            let mut w = TarWriter::new(&mut dev);
            for i in 0..8 {
                let mut r: &[u8] = &body;
                w.add_file(
                    &format!("/big{i}"),
                    &mut r,
                    body.len() as u64,
                    test_meta(),
                    &[],
                )
                .unwrap();
            }
            w.finish().unwrap();
        }
        let mut dev = Counting::new(dev);
        let tar = Tar::open(&mut dev).unwrap();
        dev.reset();
        let list = tar.list_path(&mut dev, "/").unwrap();
        assert_eq!(list.len(), 8);
        assert!(list.iter().all(|e| e.size == body.len() as u64));
        assert!(dev.reads <= 10, "list read {} times", dev.reads);
        // At most one window per header (the first two may be 32 KiB and
        // 16 KiB, the rest shrink to 4 KiB): far below the 8 MiB archive.
        assert!(
            dev.read_bytes <= 128 * 1024,
            "read {} bytes",
            dev.read_bytes
        );
    }

    /// `list` / `getattr` semantics the single-scan implementations must
    /// keep: implicit parents list as dirs, a later member overrides an
    /// earlier one of the same path, hard links report the target's size,
    /// and a regular file is not a directory.
    #[test]
    fn list_and_getattr_semantics() {
        use crate::fs::Filesystem;
        let mut out = Vec::new();
        {
            let mut w = TarStreamWriter::new(&mut out);
            let add = |w: &mut TarStreamWriter<&mut Vec<u8>>, p: &str, b: &[u8]| {
                let mut r = b;
                w.add_file(p, &mut r, b.len() as u64, test_meta(), &[])
                    .unwrap();
            };
            add(&mut w, "a/b/c.txt", b"abc");
            add(&mut w, "x", b"first");
            add(&mut w, "x", b"second!");
            w.add_hardlink("h", "x", test_meta(), &[]).unwrap();
            add(&mut w, "xy", b"1");
            w.finish().unwrap();
        }
        let mut dev = MemoryBackend::from_bytes(out);
        let mut tar = Tar::open(&mut dev).unwrap();
        let root = tar.list_path(&mut dev, "/").unwrap();
        let names: Vec<&str> = root.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a", "x", "h", "xy"]);
        assert_eq!(root[0].kind, crate::fs::EntryKind::Dir);
        assert_eq!(root[0].inode, 1);
        assert_eq!((root[1].size, root[1].inode), (7, 3));
        assert_eq!(root[2].kind, crate::fs::EntryKind::Regular);
        let ab = tar.list_path(&mut dev, "/a").unwrap();
        assert_eq!(ab.len(), 1);
        assert_eq!(
            (ab[0].name.as_str(), ab[0].kind),
            ("b", crate::fs::EntryKind::Dir)
        );
        assert!(tar.list_path(&mut dev, "/x").is_err());
        assert!(tar.list_path(&mut dev, "/nope").is_err());

        let a = tar.getattr(&mut dev, Path::new("/a/b")).unwrap();
        assert_eq!((a.kind, a.inode), (crate::fs::EntryKind::Dir, 0));
        let x = tar.getattr(&mut dev, Path::new("/x")).unwrap();
        assert_eq!((x.size, x.inode), (7, 3));
        let h = tar.getattr(&mut dev, Path::new("/h")).unwrap();
        assert_eq!((h.kind, h.size), (crate::fs::EntryKind::Regular, 7));
        assert!(tar.getattr(&mut dev, Path::new("/a/b/c")).is_err());
    }

    /// The writer stages header + body + pad into one device write per
    /// small member, and the bytes are exactly header, body, zero pad.
    #[test]
    fn writer_coalesces_small_members() {
        use crate::block::test_util::Counting;
        let sizes = [0usize, 1, 511, 512, 513, 65_024, 65_536, 70_000, 200_000];
        let mut dev = Counting::new(MemoryBackend::growable());
        let mut expect = Vec::new();
        {
            let mut w = TarWriter::new(&mut dev);
            for (i, &n) in sizes.iter().enumerate() {
                let body: Vec<u8> = (0..n).map(|b| (b % 251) as u8 + 1).collect();
                let path = format!("/f{i}");
                let h = build_header(
                    &path,
                    header::TYPEFLAG_REG,
                    n as u64,
                    None,
                    (0, 0),
                    &test_meta(),
                    false,
                )
                .unwrap();
                expect.extend_from_slice(&h.encode().unwrap());
                expect.extend_from_slice(&body);
                expect.resize(expect.len().next_multiple_of(BLOCK_SIZE), 0);
                let mut r: &[u8] = &body;
                w.add_file(&path, &mut r, n as u64, test_meta(), &[])
                    .unwrap();
            }
        }
        // Members up to 64 KiB - 512 of body take one write; the three
        // larger ones take two, two and four (64 KiB staging chunks).
        assert_eq!(dev.writes, 6 + 2 + 2 + 4);
        assert_eq!(dev.inner.as_slice(), &expect[..]);

        // The stream writer produces the same bytes.
        let mut out = Vec::new();
        {
            let mut w = TarStreamWriter::new(&mut out);
            for (i, &n) in sizes.iter().enumerate() {
                let body: Vec<u8> = (0..n).map(|b| (b % 251) as u8 + 1).collect();
                let mut r: &[u8] = &body;
                w.add_file(&format!("/f{i}"), &mut r, n as u64, test_meta(), &[])
                    .unwrap();
            }
        }
        assert_eq!(out, expect);
    }

    /// Copying a 4 MiB member out through `io::copy` (8 KiB reads) takes
    /// a handful of device reads, and the bytes are the member's.
    #[test]
    fn body_copy_reads_in_large_chunks() {
        use crate::block::test_util::Counting;
        const N: usize = 4 << 20;
        let body: Vec<u8> = (0..N).map(|i| (i % 251) as u8).collect();
        let mut dev = MemoryBackend::growable();
        {
            let mut w = TarWriter::new(&mut dev);
            let mut r: &[u8] = b"x";
            w.add_file("/small", &mut r, 1, test_meta(), &[]).unwrap();
            let mut r: &[u8] = &body;
            w.add_file("/big", &mut r, N as u64, test_meta(), &[])
                .unwrap();
            w.finish().unwrap();
        }
        let mut dev = Counting::new(dev);
        let tar = Tar::open(&mut dev).unwrap();
        dev.reset();
        let mut out = Vec::new();
        {
            let mut r = tar.open_file_reader(&mut dev, "/big").unwrap();
            std::io::copy(&mut r, &mut out).unwrap();
        }
        assert!(out == body, "body mismatch");
        // Scan (a few windows) + 64K..1M doubling chunks (8 for 4 MiB).
        assert!(dev.reads <= 16, "copy took {} reads", dev.reads);

        // Small reads straddling chunk boundaries give the same bytes.
        let mut r = tar.open_file_reader(&mut dev, "/big").unwrap();
        let mut got = Vec::new();
        let mut piece = [0u8; 777];
        loop {
            let n = r.read(&mut piece).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&piece[..n]);
        }
        assert!(got == body, "small-read mismatch");
    }
}
