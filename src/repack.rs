//! Repack — copy file trees from one source into a freshly-formatted
//! destination filesystem.
//!
//! Three kinds of sources, exposed as [`Source`]:
//!
//! * A **host directory** (`Source::HostDir`) — the original
//!   `fstool create` flow, walks a directory tree.
//! * A **tar archive** on disk (`Source::TarArchive`), with optional
//!   compression codec. Compressed archives go through a two-pass
//!   stream-index → replay flow; plain `.tar` falls through to the
//!   `Image` path (the regular tar reader sits on top of a
//!   [`crate::block::BlockDevice`]).
//! * An **existing image** (`Source::Image`) — a raw or qcow2 file,
//!   optionally with a `:N` partition selector. Walks the source FS
//!   through [`AnyFs`](crate::inspect::AnyFs) and copies entries
//!   straight through without host-filesystem intermediation.
//!
//! The two main entry points — [`populate_ext_from_source`] and
//! [`populate_fat32_from_source`] — take an already-formatted
//! destination filesystem and stream the chosen source's contents
//! into it. Auto-sizing helpers ([`ext_build_plan_for_source`],
//! [`fat32_min_bytes_for_source`]) let callers right-size the
//! destination geometry up-front.
//!
//! Used by both the `fstool repack` CLI command and by the
//! [`spec`](crate::spec) layer when a TOML `source = "..."` value
//! points at a tar / image instead of a directory.

use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::Result;
use crate::block::BlockDevice;
use crate::compression::Algo;
#[cfg(feature = "ext")]
use crate::fs::ext::{Ext, FsKind};
#[cfg(feature = "tar")]
use crate::fs::tar::{TarEntryMeta, TarStreamWriter};
#[cfg(feature = "tar")]
use crate::fs::xattr::Xattr;
use crate::fs::{DeviceKind, FileMeta, Filesystem, XattrPair};

/// Hard ceiling on directory-tree depth when walking a source image.
/// A malicious source can encode a directory entry whose inode loops
/// back at an ancestor; without a bound the depth-first walk descends
/// forever. 4096 is far deeper than any legitimate tree (most cap well
/// below 256) yet aborts a crafted cycle promptly.
const MAX_WALK_DEPTH: usize = 4096;

/// Hard ceiling on the total number of entries visited while walking a
/// source image. Backstops [`MAX_WALK_DEPTH`] for cycles that stay
/// shallow but fan out (and for backends that report inode 0, where the
/// visited-inode set can't help). 64 Mi entries dwarfs any real image
/// but bounds a self-referential one to finite work.
const MAX_WALK_ENTRIES: u64 = 64 * 1024 * 1024;

/// Increment `seen` and fail once it crosses [`MAX_WALK_ENTRIES`]. Shared by
/// the tar/merge walkers (which have no inode identity or depth to bound them)
/// so a decompression-bomb archive of millions of zero-byte headers can't
/// exhaust RAM building its in-memory model. The image walkers above inline
/// the same check alongside their depth/visited guards.
pub(crate) fn check_entry_budget(seen: &mut u64) -> Result<()> {
    *seen += 1;
    if *seen > MAX_WALK_ENTRIES {
        return Err(crate::Error::InvalidImage(format!(
            "tar stream exceeds {MAX_WALK_ENTRIES} entries — refusing to walk a \
             possibly malicious archive"
        )));
    }
    Ok(())
}

/// Progress reporter for a running repack. The CLI installs one with
/// [`enter`] before driving the copy path and tears it down with
/// [`leave`] afterward; the inner copy code calls [`note`] for each
/// entry it processes.
///
/// Output style adapts to the destination:
/// - TTY → refreshing single line (`\r` + ANSI clear-to-end-of-line),
///   throttled to one update per 200 ms.
/// - Otherwise → silent unless explicitly verbose, in which case a
///   fresh line lands every 500 entries.
pub struct Progress {
    files: u64,
    last_emit: Instant,
    last_path: String,
    is_tty: bool,
    verbose: bool,
    started: Instant,
    /// Total entry count for the current phase, when known. Set by
    /// [`set_total`] after the analyze pass; until then or on phases
    /// without a totals signal, falls back to the filename ticker.
    total_files: Option<u64>,
    /// Total file-body bytes for the current phase. Same lifecycle as
    /// `total_files`.
    total_bytes: Option<u64>,
    /// File-body bytes written so far in the current phase. Reset at
    /// every [`phase`] boundary.
    bytes_done: u64,
}

impl Progress {
    /// Construct with style auto-detected from stderr.
    pub fn auto() -> Self {
        let now = Instant::now();
        Self {
            files: 0,
            // Treat the first note as immediately due.
            last_emit: now - Duration::from_secs(1),
            last_path: String::new(),
            is_tty: std::io::stderr().is_terminal(),
            verbose: false,
            started: now,
            total_files: None,
            total_bytes: None,
            bytes_done: 0,
        }
    }

    /// Force on (line-per-tick), useful when stderr is captured to a
    /// log and the user still wants periodic progress.
    pub fn verbose() -> Self {
        let mut p = Self::auto();
        p.verbose = true;
        p
    }

    fn note_inner(&mut self, path: &str) {
        self.files += 1;
        self.last_path.clear();
        self.last_path.push_str(path);
        self.emit_status();
    }

    /// Add `n` bytes to the running body-bytes counter so a phase with
    /// known totals can render a byte-accurate progress bar. Triggers
    /// the same throttled display refresh as [`note_inner`] — useful for
    /// large files whose body is streamed between `note` calls.
    fn note_bytes_inner(&mut self, n: u64) {
        self.bytes_done = self.bytes_done.saturating_add(n);
        self.emit_status();
    }

    /// Render a status line (or progress bar) to stderr, throttled to ≤
    /// 5 Hz so a tight per-file loop doesn't spam.
    fn emit_status(&mut self) {
        let now = Instant::now();
        if now.duration_since(self.last_emit) < Duration::from_millis(200) {
            return;
        }
        self.last_emit = now;
        // On a TTY, sample the terminal width per emit and let
        // `status_line` budget the path-ticker variant against it. Bar
        // mode is already fixed-width and ignores the hint.
        let cols = if self.is_tty { term_cols() } else { None };
        let line = self.status_line(cols);
        if self.is_tty {
            let mut err = std::io::stderr().lock();
            let _ = write!(err, "\r\x1b[Krepack: {line}");
            let _ = err.flush();
        } else if self.verbose && self.files.is_multiple_of(500) {
            eprintln!("repack: {line}");
        }
    }

    /// Build the "progress bar" or "N files | last_path" line for the
    /// current state. With totals (set after analyze) the line reads
    /// `[████░░░░░░░░] 38%  38247/100001 files  39.2/100.0 MiB`; without,
    /// it falls back to the `N files | path` ticker — and when `cols`
    /// is known, the path is truncated on the **left** (with an `…`
    /// marker) so the filename suffix stays visible on narrow terminals.
    fn status_line(&self, cols: Option<usize>) -> String {
        match (self.total_files, self.total_bytes) {
            (Some(tf), Some(tb)) if tf > 0 || tb > 0 => {
                let file_frac = if tf > 0 {
                    (self.files as f64 / tf as f64).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let byte_frac = if tb > 0 {
                    (self.bytes_done as f64 / tb as f64).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                // Weighted blend: bytes dominate when there's real data,
                // file count dominates for tiny/empty files. (Most repack
                // workloads are one or the other, so this is mostly
                // cosmetic.)
                let frac = if tb > 0 { byte_frac } else { file_frac };
                let bar = render_bar(24, frac);
                format!(
                    "{bar} {:3.0}%  {}/{} files  {}/{}",
                    frac * 100.0,
                    self.files,
                    tf,
                    human_bytes(self.bytes_done),
                    human_bytes(tb),
                )
            }
            _ => {
                let prefix = format!("{} files | ", self.files);
                // "repack: " (8) + prefix + path must fit inside `cols`.
                // Reserve 1 column so the cursor doesn't push us into a
                // wrap on tight terminals.
                let path = match cols {
                    Some(c) => {
                        let budget = c.saturating_sub(8 + prefix.chars().count() + 1);
                        truncate_left(&self.last_path, budget)
                    }
                    None => self.last_path.clone(),
                };
                format!("{prefix}{path}")
            }
        }
    }

    /// Emit a coarse phase marker (decompress / scan / format) on its
    /// own line. Unlike per-file [`note`], phases print in **every**
    /// mode — TTY and pipe/log alike — because they're the milestones
    /// that explain the otherwise-silent seconds before files start
    /// streaming (decompressing a big `.tar.gz`, formatting a multi-GB
    /// destination). There are only a handful per run, so they don't
    /// spam a captured log.
    fn phase_inner(&mut self, msg: &str) {
        // Reset the throttle so the first `note` after a phase isn't
        // swallowed by the 200 ms window.
        self.last_emit = Instant::now();
        if self.is_tty {
            let mut err = std::io::stderr().lock();
            // Clear any in-progress refreshing line first, then drop the
            // phase on its own line so it stays above the file counter.
            let _ = writeln!(err, "\r\x1b[Krepack: {msg}");
            let _ = err.flush();
        } else {
            eprintln!("repack: {msg}");
        }
    }

    fn finish_inner(&self) {
        let elapsed = self.started.elapsed();
        if self.is_tty {
            let mut err = std::io::stderr().lock();
            let _ = writeln!(
                err,
                "\r\x1b[Krepack: {} files in {:.1}s",
                self.files,
                elapsed.as_secs_f32()
            );
        } else if self.verbose || self.files > 0 {
            eprintln!(
                "repack: {} files in {:.1}s",
                self.files,
                elapsed.as_secs_f32()
            );
        }
    }
}

/// Sample the terminal's column count from stderr (file descriptor 2)
/// via the `TIOCGWINSZ` ioctl. Returns `None` when stderr isn't a TTY,
/// the ioctl fails, or the width comes back zero (which some terminals
/// report transiently during resizes). Through oscall, so the console
/// window on Windows too; without the `unix-host` feature we just don't
/// truncate.
#[cfg(feature = "unix-host")]
fn term_cols() -> Option<usize> {
    let size = oscall::io::terminal_size(oscall::io::stderr()?).ok()?;
    match size.columns() {
        0 => None,
        cols => Some(usize::from(cols)),
    }
}

#[cfg(not(feature = "unix-host"))]
fn term_cols() -> Option<usize> {
    None
}

/// Truncate `path` on the **left** so the result fits in `budget` cells,
/// preserving the trailing characters (filename and any short tail of
/// its parent path). When trimmed, a leading `…` marks the elision.
/// Counts Unicode scalar values, which is a good-enough proxy for
/// terminal cells for the ASCII path component names we typically deal
/// with. (Wide-CJK paths may overshoot by a column or two.)
fn truncate_left(path: &str, budget: usize) -> String {
    if budget == 0 {
        return String::new();
    }
    // Fast path: already fits.
    if path.chars().count() <= budget {
        return path.to_string();
    }
    // Reserve one cell for the `…` marker.
    let keep = budget.saturating_sub(1);
    // Take the last `keep` chars, byte-safe.
    let (byte_start, _) = path
        .char_indices()
        .rev()
        .nth(keep.saturating_sub(1))
        .unwrap_or((path.len(), '\0'));
    let mut out = String::with_capacity(1 + path.len() - byte_start);
    out.push('…');
    out.push_str(&path[byte_start..]);
    out
}

/// Render a `[████░░░░]` bar of width `cells`. Unicode block characters
/// for the filled portion, light shade for the empty.
fn render_bar(cells: usize, frac: f64) -> String {
    let filled = (cells as f64 * frac).round() as usize;
    let filled = filled.min(cells);
    let mut s = String::with_capacity(cells + 2);
    s.push('[');
    for i in 0..cells {
        s.push(if i < filled { '█' } else { '░' });
    }
    s.push(']');
    s
}

/// Format `n` bytes as e.g. `47.5 MiB` / `1.2 GiB`. Compact and unitless
/// past 4 GiB to keep the progress line short.
fn human_bytes(n: u64) -> String {
    const KIB: f64 = 1024.0;
    let f = n as f64;
    if f < KIB {
        return format!("{n} B");
    }
    let mib = f / KIB / KIB;
    if mib < 1.0 {
        return format!("{:.1} KiB", f / KIB);
    }
    let gib = mib / KIB;
    if gib < 1.0 {
        return format!("{mib:.1} MiB");
    }
    format!("{gib:.2} GiB")
}

thread_local! {
    static ACTIVE_PROGRESS: std::cell::RefCell<Option<Progress>> =
        const { std::cell::RefCell::new(None) };
}

/// Install `p` as the active progress sink for this thread. Inner copy
/// code calls [`note`] without knowing whether progress is wired up;
/// the sink is per-thread so different concurrent repacks don't trample
/// each other.
pub fn enter(p: Progress) {
    ACTIVE_PROGRESS.with(|cell| *cell.borrow_mut() = Some(p));
}

/// Tear down the active progress sink, emitting its final summary.
/// No-op if `enter` wasn't called.
pub fn leave() {
    ACTIVE_PROGRESS.with(|cell| {
        if let Some(p) = cell.borrow().as_ref() {
            p.finish_inner();
        }
        *cell.borrow_mut() = None;
    });
}

/// Record one processed entry at `path`. No-op when no sink is active.
pub fn note(path: &str) {
    ACTIVE_PROGRESS.with(|cell| {
        if let Some(p) = cell.borrow_mut().as_mut() {
            p.note_inner(path);
        }
    });
}

/// Announce a coarse phase boundary (e.g. "decompressing …",
/// "scanning source …", "formatting … destination"). Prints on its own
/// line in both TTY and pipe/log modes and **resets** the running file
/// counter — every emitted phase is the start of a new pass, so the
/// user-visible "repack: N files" reflects the current phase rather
/// than summing across passes (without this a two-pass build double-
/// counts every entry, since both the analyze pass and the copy pass
/// walk the source). No-op when no sink is active.
pub fn phase(msg: &str) {
    ACTIVE_PROGRESS.with(|cell| {
        if let Some(p) = cell.borrow_mut().as_mut() {
            p.files = 0;
            p.last_path.clear();
            p.bytes_done = 0;
            // Totals are per-phase too; callers wanting a progress bar
            // on the next phase call `set_total` after `phase`.
            p.total_files = None;
            p.total_bytes = None;
            p.phase_inner(msg);
        }
    });
}

/// Record `n` bytes of file body written. Used by the streaming walkers
/// to drive the progress bar's byte fraction. No-op when no sink is
/// active.
pub fn note_bytes(n: u64) {
    ACTIVE_PROGRESS.with(|cell| {
        if let Some(p) = cell.borrow_mut().as_mut() {
            p.note_bytes_inner(n);
        }
    });
}

/// Tell the active progress sink the totals for the current phase so it
/// can render a percentage / bar. Call this **after** `phase("…")` (which
/// clears any previous totals) and **before** the copy walk starts. The
/// numbers come from the analyze pass: `files` = directory entries to
/// emit (regular + dir + symlink + device), `bytes` = total regular-file
/// body bytes. No-op when no sink is active.
pub fn set_total(files: u64, bytes: u64) {
    ACTIVE_PROGRESS.with(|cell| {
        if let Some(p) = cell.borrow_mut().as_mut() {
            p.total_files = Some(files);
            p.total_bytes = Some(bytes);
        }
    });
}

thread_local! {
    static UNREADABLE: std::cell::RefCell<std::collections::BTreeSet<String>> =
        const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
}

/// Report that the source entry at `path` could not be read, and what the
/// walk does about it. Warns once per path — a sizing pass and the copy
/// pass walk the same source — and remembers it for [`take_unreadable`].
fn unreadable(path: &str, why: std::fmt::Arguments<'_>, consequence: &str) {
    UNREADABLE.with(|set| {
        if set.borrow_mut().insert(path.to_string()) {
            eprintln!("repack: {path:?} {why}; {consequence}");
        }
    });
}

/// `res`'s value, or `None` once the failure is reported through
/// [`unreadable`]. The source walkers go on past an entry they cannot
/// read — a directory they cannot list, an inode they cannot stat, a
/// symlink they cannot follow — the way an archiver does, rather than
/// abandoning everything else on the volume over one damaged entry.
fn salvage<T>(path: &str, what: &str, consequence: &str, res: Result<T>) -> Option<T> {
    match res {
        Ok(v) => Some(v),
        Err(e) => {
            unreadable(path, format_args!("could not {what}: {e}"), consequence);
            None
        }
    }
}

/// Paths of the source entries the walks since the last call could not
/// read in full — skipped, or for file data zero-filled past the failure —
/// each reported on stderr as it happened. The output is complete apart
/// from these; whether that is a failure is the caller's call.
pub fn take_unreadable() -> Vec<String> {
    UNREADABLE.with(|set| std::mem::take(&mut *set.borrow_mut()).into_iter().collect())
}

/// Run a set of source walks as a single operation. Return the unique
/// paths skipped or zero-filled by those walks, in sorted order. Nested
/// operations and earlier calls to low-level walkers are kept separate.
pub fn collect_unreadable<T>(op: impl FnOnce() -> Result<T>) -> Result<(T, Vec<String>)> {
    struct Restore(std::collections::BTreeSet<String>);

    impl Drop for Restore {
        fn drop(&mut self) {
            UNREADABLE.with(|set| set.replace(std::mem::take(&mut self.0)));
        }
    }

    let _restore = Restore(UNREADABLE.with(|set| set.take()));
    let value = op()?;
    Ok((value, take_unreadable()))
}

/// Like [`collect_unreadable`], but fail the operation if even one entry
/// could not be read in full. Use inside an atomic output callback, before
/// the destination is published.
pub fn require_complete<T>(op: impl FnOnce() -> Result<T>) -> Result<T> {
    let (value, paths) = collect_unreadable(op)?;
    if paths.is_empty() {
        Ok(value)
    } else {
        Err(crate::Error::InvalidImage(format!(
            "{} source entr{} could not be read in full: {paths:?}",
            paths.len(),
            if paths.len() == 1 { "y" } else { "ies" }
        )))
    }
}

/// A file body that always delivers exactly `len` bytes, so one bad block
/// cannot abort the whole repack or leave a sink with a half-written
/// entry: once the source fails, or ends short, the rest reads as zeros
/// and the path is reported through [`unreadable`].
struct SalvageReader<'a> {
    inner: &'a mut dyn Read,
    len: u64,
    remaining: u64,
    failed: bool,
    path: &'a str,
}

impl<'a> SalvageReader<'a> {
    fn new(inner: &'a mut dyn Read, len: u64, path: &'a str) -> Self {
        Self {
            inner,
            len,
            remaining: len,
            failed: false,
            path,
        }
    }
}

impl Read for SalvageReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let want = (buf.len() as u64).min(self.remaining) as usize;
        if want == 0 {
            return Ok(0);
        }
        let buf = &mut buf[..want];
        if !self.failed {
            let at = self.len - self.remaining;
            let why = match self.inner.read(buf) {
                Ok(0) => format!("ends after {at} of {} bytes", self.len),
                Ok(n) => {
                    self.remaining -= n as u64;
                    return Ok(n);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => return Err(e),
                Err(e) => format!("could not be read past byte {at}: {e}"),
            };
            self.failed = true;
            unreadable(self.path, format_args!("{why}"), "zero-filling the rest");
        }
        buf.fill(0);
        self.remaining -= want as u64;
        Ok(want)
    }
}

/// Where to draw a filesystem's contents from when building or
/// populating it. See module docs.
#[derive(Debug, Clone)]
pub enum Source {
    /// A directory on the host filesystem, walked recursively.
    HostDir(PathBuf),
    /// A tar archive on disk, plain or compressed.
    TarArchive { path: PathBuf, codec: Option<Algo> },
    /// An existing image, optionally with a `:N` partition selector.
    Image(crate::inspect::Target),
    /// Multiple sources stacked bottom→top. Upper layers override
    /// files of the same path; tombstones (`.wh.*` files, character
    /// device 0/0) delete paths from lower layers. See
    /// [`crate::merge`] for the fold semantics.
    Layered(Vec<Source>),
}

impl Source {
    /// Auto-detect what kind of source `spec` points at.
    ///
    /// * `a+b+c` (`+`-separated specs) → `Layered`, applied bottom→top.
    /// * An existing directory path → `HostDir`.
    /// * A recognised tar extension (`.tar`, `.tar.gz`, `.tgz`,
    ///   `.tar.xz`, `.txz`, `.tar.zst`, `.tar.lz4`, `.tar.lzma`,
    ///   `.tar.lzo`) → `TarArchive`.
    /// * Anything else, including a `path:N` partition selector
    ///   → `Image`. Parsed by [`crate::inspect::Target::parse`].
    pub fn detect(spec: &str) -> Result<Self> {
        // Layered: `a+b+c` (bottom=a, top=c). The single `+` separator
        // never collides with real paths in practice — `+` is rare in
        // filenames and `path:partition` syntax uses `:` not `+`.
        // A path that actually exists is never a layer list, however
        // many `+` it carries (`libstdc++-dev.tar.gz`).
        if spec.contains('+') && std::fs::metadata(spec).is_err() {
            let parts: Vec<_> = spec
                .split('+')
                .filter(|p| !p.is_empty())
                .map(Self::detect)
                .collect::<Result<_>>()?;
            if parts.len() > 1 {
                return Ok(Self::Layered(parts));
            }
            if let Some(single) = parts.into_iter().next() {
                return Ok(single);
            }
        }
        // Strip the partition suffix (`:N`) only when `N` is purely
        // numeric — otherwise a Windows drive letter (`C:\foo.tar`)
        // gets mistaken for a `path:partition` spec and the rest of
        // the detection logic loses the file extension.
        let bare = match spec.rsplit_once(':') {
            Some((head, tail)) if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) => {
                head
            }
            _ => spec,
        };
        let bare_path = Path::new(bare);
        if bare == spec
            && let Ok(meta) = std::fs::metadata(bare_path)
            && meta.is_dir()
        {
            #[cfg(feature = "sparse-image")]
            if crate::block::SparseBundleBackend::probe(bare_path)? {
                return Ok(Self::Image(crate::inspect::Target::parse(spec)));
            }
            return Ok(Self::HostDir(bare_path.to_path_buf()));
        }
        if let Some(codec) = tar_output_codec(bare_path) {
            return Ok(Self::TarArchive {
                path: bare_path.to_path_buf(),
                codec: Some(codec),
            });
        }
        if has_plain_tar_extension(bare_path) {
            return Ok(Self::TarArchive {
                path: bare_path.to_path_buf(),
                codec: None,
            });
        }
        Ok(Self::Image(crate::inspect::Target::parse(spec)))
    }

    /// Reject an output inside a source tree, or one that would replace
    /// a source file or its backing image. Call before creating the output, even when
    /// the source will only be opened during population.
    pub fn check_destination(&self, output: &Path) -> Result<()> {
        use crate::block::imageops::check_conversion_paths;
        match self {
            Self::HostDir(root) => {
                // A live walk can otherwise include the image being built,
                // even when it is still under a temporary name.
                let parent = output
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                if parent.canonicalize()?.starts_with(root.canonicalize()?)
                    || crate::block::imageops::same_file(root, output)
                {
                    return Err(crate::Error::InvalidArgument(format!(
                        "output {} is inside the source directory {}",
                        output.display(),
                        root.display()
                    )));
                }
                Ok(())
            }
            Self::TarArchive { path, .. } => check_conversion_paths(path, output),
            Self::Image(target) => check_conversion_paths(&target.path, output),
            Self::Layered(layers) => layers.iter().try_for_each(|s| s.check_destination(output)),
        }
    }

    /// Attach a passphrase to every image this source resolves to, so an
    /// encrypted container can be repacked. Non-image sources ignore it.
    pub fn with_password(self, password: Option<&str>) -> Self {
        match self {
            Self::Image(t) => Self::Image(t.with_password(password.map(str::to_owned))),
            Self::Layered(parts) => Self::Layered(
                parts
                    .into_iter()
                    .map(|p| p.with_password(password))
                    .collect(),
            ),
            other => other,
        }
    }
}

fn has_plain_tar_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("tar"))
}

// ======================================================================
// Unified repack: one source walker → one of two sinks. The only branch
// is streaming output (tar / compressed tar) vs a block-device-backed
// filesystem. There is NO per-(source,dest) special-casing — fidelity
// comes uniformly from the source's trait `getattr` / `list_xattrs` /
// `read_symlink` / `rdev`.
// ======================================================================

/// Per-entry metadata carried through [`RepackSink`]. A superset of both
/// [`FileMeta`] and [`TarEntryMeta`].
#[derive(Debug, Clone, Copy, Default)]
pub struct RepackMeta {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u32,
    pub atime: u32,
    pub ctime: u32,
}

impl RepackMeta {
    /// Default metadata for a directory created on demand (e.g. a tar
    /// entry whose parent dir wasn't an explicit archive member):
    /// `0755`, root-owned, zero times.
    fn dir_default() -> Self {
        Self {
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
            atime: 0,
            ctime: 0,
        }
    }

    pub(crate) fn to_file_meta(self) -> FileMeta {
        FileMeta {
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            mtime: self.mtime,
            atime: self.atime,
            ctime: self.ctime,
        }
    }

    #[cfg(feature = "tar")]
    fn to_tar_meta(self) -> TarEntryMeta {
        TarEntryMeta {
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            mtime: u64::from(self.mtime),
            uname: String::new(),
            gname: String::new(),
        }
    }
}

/// The destination side of a repack. A source walk drives exactly one of
/// these; the two implementations are an FS-backed sink ([`FsSink`]) and
/// a streaming-tar sink ([`TarStreamSink`]).
pub trait RepackSink {
    fn put_dir(&mut self, path: &str, meta: RepackMeta, xattrs: &[XattrPair]) -> Result<()>;
    fn put_file(
        &mut self,
        path: &str,
        body: &mut dyn Read,
        len: u64,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()>;
    /// A regular file during a metadata-only image walk. The inode
    /// number can be used to open just the selected bodies on pass two.
    /// The default supplies the empty reader expected by sizing sinks.
    fn describe_file(
        &mut self,
        path: &str,
        _ino: u32,
        len: u64,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()> {
        self.put_file(path, &mut std::io::empty(), len, meta, xattrs)
    }
    fn put_symlink(
        &mut self,
        path: &str,
        target: &str,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()>;
    /// [`Self::put_symlink`] with the target as the bytes the source
    /// stores, which need not be UTF-8. The source walks call this one.
    /// Default: hand [`Self::put_symlink`] the target with U+FFFD for
    /// each sequence that is not UTF-8; a sink that can store any bytes
    /// ([`FsSink`] into an ext filesystem, on Unix) overrides it to keep
    /// them.
    fn put_symlink_raw(
        &mut self,
        path: &str,
        target: &[u8],
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()> {
        self.put_symlink(path, &String::from_utf8_lossy(target), meta, xattrs)
    }
    fn put_device(
        &mut self,
        path: &str,
        kind: DeviceKind,
        major: u32,
        minor: u32,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()>;
    /// Create `path` as a hard link to the already-emitted `target`.
    /// Returns `Ok(false)` when the sink can't represent hard links —
    /// the walker then materialises the body with a fresh [`Self::put_file`].
    fn put_hardlink(
        &mut self,
        path: &str,
        target: &str,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<bool>;
    /// Materialise `path` as an independent copy of the already-written
    /// `target`. Used by the streaming tar walker when `put_hardlink`
    /// returns `false` (the destination can't represent a hard link)
    /// and the source body has already streamed past — so the copy is
    /// sourced from the destination, not the source. Default errors;
    /// only [`FsSink`] implements it.
    fn materialise_copy(
        &mut self,
        _path: &str,
        _target: &str,
        _meta: RepackMeta,
        _xattrs: &[XattrPair],
    ) -> Result<()> {
        Err(crate::Error::Unsupported(
            "repack: sink can't materialise a hard-link copy".into(),
        ))
    }
    /// Re-apply metadata to a directory this sink has already created —
    /// an archive that lists `dir/` after `dir/file` (or after a synthetic
    /// parent) must end up with one directory carrying the explicit
    /// entry's mode / owner / times, not two. Sinks that count or size
    /// entries ignore it; an FS sink updates in place; a tar sink re-emits
    /// (extractors apply the last entry).
    fn update_dir(&mut self, _path: &str, _meta: RepackMeta, _xattrs: &[XattrPair]) -> Result<()> {
        Ok(())
    }
    /// Drop an entry that is about to be re-created under the same path
    /// (a duplicate member in a sequential archive: the last one wins).
    /// Missing entries are not an error. Default: nothing to remove.
    fn remove_existing(&mut self, _path: &str) -> Result<()> {
        Ok(())
    }
    /// Whether this sink reads the `body` handed to [`Self::put_file`].
    /// A sink that only counts or sizes entries returns `false`, and the
    /// image / filesystem / host-directory / merge walkers then skip
    /// opening the source file at all (no path lookup, no open, and no
    /// up-front decompression for backends that inflate on open) and
    /// pass an empty body with the real `len`. Default `true`.
    fn reads_bodies(&self) -> bool {
        true
    }
    /// Finalise the destination (flush / write the archive trailer).
    fn finish(&mut self) -> Result<()>;
}

/// Convert `XattrPair`s (the trait-surface xattr type) to the tar
/// writer's `Xattr` type — a plain field rename.
#[cfg(feature = "tar")]
fn xattrs_to_tar(xattrs: &[XattrPair]) -> Vec<Xattr> {
    xattrs
        .iter()
        .map(|x| Xattr {
            name: x.name.clone(),
            value: x.value.clone(),
        })
        .collect()
}

/// Sink that writes into any block-device-backed [`Filesystem`] through
/// the trait. `lossy` (set for FAT/exFAT) drops symlinks / devices /
/// xattrs the destination can't represent instead of erroring.
pub struct FsSink<'a> {
    dst: SinkDst<'a>,
    dev: &'a mut dyn BlockDevice,
    lossy: bool,
    /// Ext destinations only: the inode of each non-directory entry this
    /// sink created, by the path it was created at, so a hard link to it
    /// links that inode directly instead of resolving the target path
    /// (a scan of its directory per link: O(N²) for N links into a wide
    /// directory). Starts over when it reaches [`LINK_INODES_MAX`]
    /// entries; a target not in it resolves through the trait as before.
    #[cfg(feature = "ext")]
    link_inodes: std::collections::HashMap<String, u32>,
}

/// Cap on [`FsSink`]'s remembered entry inodes (~100 bytes each).
#[cfg(feature = "ext")]
const LINK_INODES_MAX: usize = 256 * 1024;

/// Where an [`FsSink`] writes: any filesystem through the trait, or an
/// ext one it can also address by inode.
enum SinkDst<'a> {
    Dyn(&'a mut dyn Filesystem),
    #[cfg(feature = "ext")]
    Ext(&'a mut Ext),
}

impl SinkDst<'_> {
    fn fs(&mut self) -> &mut dyn Filesystem {
        match self {
            Self::Dyn(fs) => &mut **fs,
            #[cfg(feature = "ext")]
            Self::Ext(ext) => &mut **ext,
        }
    }
}

impl<'a> FsSink<'a> {
    pub fn new(dst: &'a mut dyn Filesystem, dev: &'a mut dyn BlockDevice) -> Self {
        Self::with_dst(SinkDst::Dyn(dst), dev)
    }

    /// A sink into an ext filesystem. Behaves exactly like [`Self::new`],
    /// except that a hard link to an entry this sink created links the
    /// remembered inode directly instead of resolving the target's path
    /// (one directory scan per link).
    #[cfg(feature = "ext")]
    pub fn new_ext(dst: &'a mut Ext, dev: &'a mut dyn BlockDevice) -> Self {
        Self::with_dst(SinkDst::Ext(dst), dev)
    }

    /// A sink into whatever `dst` holds: [`Self::new_ext`] when it is an
    /// ext filesystem, [`Self::new`] otherwise.
    // Only the fallback arm exists without `ext`; only the ext arm can
    // match when it is the one backend compiled in.
    #[allow(clippy::match_single_binding, unreachable_patterns)]
    pub fn for_any(dst: &'a mut crate::inspect::AnyFs, dev: &'a mut dyn BlockDevice) -> Self {
        match dst {
            #[cfg(feature = "ext")]
            crate::inspect::AnyFs::Ext(ext) => Self::new_ext(ext, dev),
            other => Self::new(other.as_filesystem_mut(), dev),
        }
    }

    fn with_dst(dst: SinkDst<'a>, dev: &'a mut dyn BlockDevice) -> Self {
        Self {
            dst,
            dev,
            lossy: false,
            #[cfg(feature = "ext")]
            link_inodes: std::collections::HashMap::new(),
        }
    }

    /// Remember the inode of the entry just created at `path` (ext only:
    /// the driver resolves its last-created entry without any I/O).
    fn note_created(&mut self, path: &str) {
        #[cfg(feature = "ext")]
        if let SinkDst::Ext(ext) = &mut self.dst
            && let Ok(ino) = ext.path_to_inode_cached(self.dev, path)
        {
            remember_inode(&mut self.link_inodes, path, ino);
        }
        #[cfg(not(feature = "ext"))]
        let _ = path;
    }

    /// Link `path` to the remembered inode of `target` when there is
    /// one. `Ok(false)` when not applicable (non-ext destination, target
    /// not remembered, a path `Ext::hardlink` would refuse): the caller goes
    /// through the trait.
    fn link_remembered(&mut self, path: &str, target: &str) -> Result<bool> {
        #[cfg(feature = "ext")]
        if let SinkDst::Ext(ext) = &mut self.dst
            && let Some(&ino) = self.link_inodes.get(target)
            && let Ok((parent, name)) = crate::fs::ext::split_path(Path::new(path))
            && let Some(parent) = parent.to_str()
        {
            // What `Ext::hardlink` does once it has the target's inode.
            ext.check_writable()?;
            let dir = ext.path_to_inode_cached(self.dev, parent)?;
            ext.add_link_to(self.dev, dir, name.as_bytes(), ino)?;
            remember_inode(&mut self.link_inodes, path, ino);
            return Ok(true);
        }
        #[cfg(not(feature = "ext"))]
        let _ = (path, target);
        Ok(false)
    }

    /// Mark the destination as metadata-poor (FAT/exFAT): unrepresentable
    /// entries are dropped with a warning rather than failing the repack.
    pub fn lossy(mut self) -> Self {
        self.lossy = true;
        self
    }

    /// Apply xattrs to a just-created path in one batch, swallowing
    /// `Unsupported` (backends without xattr storage) — and, when
    /// `lossy`, swallowing any error.
    fn apply_xattrs(&mut self, path: &str, xattrs: &[XattrPair]) -> Result<()> {
        if xattrs.is_empty() {
            return Ok(());
        }
        match self.dst.fs().set_xattrs(self.dev, Path::new(path), xattrs) {
            Ok(()) => Ok(()),
            Err(crate::Error::Unsupported(_)) => Ok(()),
            Err(e) if self.lossy => {
                eprintln!("repack: dropping xattrs on {path:?}: {e}");
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Run `op`, tolerating an `Unsupported`/error result on a lossy
    /// (FAT-like) destination by dropping the entry with a warning.
    fn lossy_ok(&self, path: &str, what: &str, r: Result<()>) -> Result<()> {
        match r {
            Ok(()) => Ok(()),
            Err(e) if self.lossy => {
                eprintln!("repack: dropping {what} {path:?} — destination can't represent it: {e}");
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

/// Record `path` → `ino` in an [`FsSink`]'s link-target map, starting
/// over once it is full.
#[cfg(feature = "ext")]
fn remember_inode(map: &mut std::collections::HashMap<String, u32>, path: &str, ino: u32) {
    if map.len() >= LINK_INODES_MAX && !map.contains_key(path) {
        map.clear();
    }
    map.insert(path.to_string(), ino);
}

impl RepackSink for FsSink<'_> {
    fn put_dir(&mut self, path: &str, meta: RepackMeta, xattrs: &[XattrPair]) -> Result<()> {
        // An ext formatter normally creates this directory up front.
        // Merge the incoming directory, including its metadata, only
        // when it actually exists and is a directory.
        if path == "/lost+found"
            && self
                .dst
                .fs()
                .getattr(self.dev, Path::new(path))
                .is_ok_and(|a| a.kind == crate::fs::EntryKind::Dir)
        {
            return self.update_dir(path, meta, xattrs);
        }
        self.dst
            .fs()
            .create_dir(self.dev, Path::new(path), meta.to_file_meta())?;
        self.apply_xattrs(path, xattrs)
    }

    fn update_dir(&mut self, path: &str, meta: RepackMeta, xattrs: &[XattrPair]) -> Result<()> {
        let attrs = crate::fs::SetAttrs {
            mode: Some(meta.mode),
            uid: Some(meta.uid),
            gid: Some(meta.gid),
            atime: Some(meta.atime),
            mtime: Some(meta.mtime),
            ctime: Some(meta.ctime),
        };
        match self.dst.fs().set_attrs(self.dev, Path::new(path), attrs) {
            // A metadata-poor destination keeps whatever it stored at
            // creation; the directory itself is already there.
            Ok(()) | Err(crate::Error::Unsupported(_)) => {}
            Err(e) if self.lossy => {
                eprintln!("repack: dropping metadata update on {path:?}: {e}");
            }
            Err(e) => return Err(e),
        }
        self.apply_xattrs(path, xattrs)
    }

    fn remove_existing(&mut self, path: &str) -> Result<()> {
        // The path stops naming the remembered inode either way.
        #[cfg(feature = "ext")]
        self.link_inodes.remove(path);
        match self.dst.fs().remove(self.dev, Path::new(path)) {
            Ok(()) => Ok(()),
            // Backends report a missing entry as `Io(NotFound)` or an
            // `InvalidArgument("no such entry")`; a lossy sink may also
            // have dropped the earlier member entirely.
            Err(crate::Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(crate::Error::InvalidArgument(_)) => Ok(()),
            Err(_) if self.lossy => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn put_file(
        &mut self,
        path: &str,
        body: &mut dyn Read,
        len: u64,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()> {
        self.dst.fs().create_file_streaming(
            self.dev,
            Path::new(path),
            body,
            len,
            meta.to_file_meta(),
        )?;
        self.note_created(path);
        self.apply_xattrs(path, xattrs)
    }

    fn put_symlink(
        &mut self,
        path: &str,
        target: &str,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()> {
        self.put_symlink_raw(path, target.as_bytes(), meta, xattrs)
    }

    fn put_symlink_raw(
        &mut self,
        path: &str,
        target: &[u8],
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()> {
        // ext stores a target as bytes and takes any; the other backends
        // want UTF-8, and get the target the way they always did.
        let lossy;
        let target: &Path = match &self.dst {
            #[cfg(feature = "ext")]
            SinkDst::Ext(_) => &symlink_target_path(target),
            _ => {
                lossy = String::from_utf8_lossy(target);
                Path::new(&*lossy)
            }
        };
        let r =
            self.dst
                .fs()
                .create_symlink(self.dev, Path::new(path), target, meta.to_file_meta());
        let created = r.is_ok();
        self.lossy_ok(path, "symlink", r)?;
        if created {
            self.note_created(path);
        }
        self.apply_xattrs(path, xattrs)
    }

    fn put_device(
        &mut self,
        path: &str,
        kind: DeviceKind,
        major: u32,
        minor: u32,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()> {
        let r = self.dst.fs().create_device(
            self.dev,
            Path::new(path),
            kind,
            major,
            minor,
            meta.to_file_meta(),
        );
        let created = r.is_ok();
        self.lossy_ok(path, "device node", r)?;
        if created {
            self.note_created(path);
        }
        self.apply_xattrs(path, xattrs)
    }

    fn put_hardlink(
        &mut self,
        path: &str,
        target: &str,
        _meta: RepackMeta,
        _xattrs: &[XattrPair],
    ) -> Result<bool> {
        if self.link_remembered(path, target)? {
            return Ok(true);
        }
        match self
            .dst
            .fs()
            .hardlink(self.dev, Path::new(target), Path::new(path))
        {
            Ok(()) => Ok(true),
            // Destination has no hardlink concept → caller materialises.
            Err(crate::Error::Unsupported(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn materialise_copy(
        &mut self,
        path: &str,
        target: &str,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()> {
        // The streaming walker has no source body to replay, so copy the
        // already-written `target` back out of the destination FS and
        // re-create it at `path`. Buffers the body in memory — only the
        // rare "hard link into a destination that can't link"
        // (FAT/exFAT) path reaches here, where it's a clean fallback.
        let mut buf = Vec::new();
        {
            let mut r = self.dst.fs().read_file(self.dev, Path::new(target))?;
            r.read_to_end(&mut buf).map_err(crate::Error::from)?;
        }
        let len = buf.len() as u64;
        let mut cur = std::io::Cursor::new(buf);
        self.dst.fs().create_file_streaming(
            self.dev,
            Path::new(path),
            &mut cur,
            len,
            meta.to_file_meta(),
        )?;
        self.note_created(path);
        self.apply_xattrs(path, xattrs)
    }

    fn finish(&mut self) -> Result<()> {
        self.dst.fs().flush(self.dev)
    }
}

/// Sink that streams a tar archive (optionally codec-wrapped) to a
/// `Write`. Hard links become link members naming the first path.
#[cfg(feature = "tar")]
pub struct TarStreamSink {
    writer: TarStreamWriter<Box<dyn Write>>,
}

#[cfg(feature = "tar")]
impl TarStreamSink {
    pub fn new(inner: Box<dyn Write>) -> Self {
        Self {
            writer: TarStreamWriter::new(inner),
        }
    }

    /// Plain (uncompressed) bytes written so far — used by the CLI's
    /// completion message.
    pub fn bytes_written(&self) -> u64 {
        self.writer.bytes_written()
    }
}

/// Tar stores relative member names; the walker emits absolute paths.
#[cfg(feature = "tar")]
fn tar_name(path: &str) -> &str {
    path.trim_start_matches('/')
}

#[cfg(feature = "tar")]
impl RepackSink for TarStreamSink {
    fn put_dir(&mut self, path: &str, meta: RepackMeta, xattrs: &[XattrPair]) -> Result<()> {
        self.writer
            .add_dir(tar_name(path), meta.to_tar_meta(), &xattrs_to_tar(xattrs))
    }

    fn update_dir(&mut self, path: &str, meta: RepackMeta, xattrs: &[XattrPair]) -> Result<()> {
        // A later tar member for the same path overrides the earlier one
        // at extraction time, so re-emitting is the update.
        self.put_dir(path, meta, xattrs)
    }

    fn put_file(
        &mut self,
        path: &str,
        body: &mut dyn Read,
        len: u64,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()> {
        self.writer.add_file(
            tar_name(path),
            body,
            len,
            meta.to_tar_meta(),
            &xattrs_to_tar(xattrs),
        )
    }

    fn put_symlink(
        &mut self,
        path: &str,
        target: &str,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()> {
        self.writer.add_symlink(
            tar_name(path),
            target,
            meta.to_tar_meta(),
            &xattrs_to_tar(xattrs),
        )
    }

    fn put_device(
        &mut self,
        path: &str,
        kind: DeviceKind,
        major: u32,
        minor: u32,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()> {
        self.writer.add_device(
            tar_name(path),
            kind,
            major,
            minor,
            meta.to_tar_meta(),
            &xattrs_to_tar(xattrs),
        )
    }

    fn put_hardlink(
        &mut self,
        path: &str,
        target: &str,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<bool> {
        self.writer.add_hardlink(
            tar_name(path),
            tar_name(target),
            meta.to_tar_meta(),
            &xattrs_to_tar(xattrs),
        )?;
        Ok(true)
    }

    fn finish(&mut self) -> Result<()> {
        self.writer.finish()
    }
}

/// Walk `source` and replay every entry into `sink`. This is the single
/// repack copy path: there is no per-(source,dest) branching — `sink`
/// decides whether the output is a streaming tar or a block-device FS.
/// The caller is responsible for `sink.finish()` (or, for an FS sink,
/// flushing the destination) afterwards.
pub fn walk_source_into_sink(source: &Source, sink: &mut dyn RepackSink) -> Result<()> {
    match source {
        Source::HostDir(p) => walk_host_dir(p, sink),
        #[cfg(feature = "tar")]
        Source::TarArchive { path, codec } => {
            // Stream the tar forward, whether compressed or not — a tar
            // is sequential, never seeked, so `Tar::open`'s upfront
            // index build is wasted work (it dominated profiles before
            // this arm was unified).
            let reader = open_tar_stream(path, *codec)?;
            let mut stream = crate::fs::tar::stream::TarArchiveStream::new(reader);
            walk_stream(&mut stream, sink)
        }
        #[cfg(not(feature = "tar"))]
        Source::TarArchive { .. } => Err(tar_feature_missing()),
        Source::Image(target) => walk_image(target, sink),
        Source::Layered(layers) => {
            // Build the merged tree in memory (metadata only) and drive
            // the sink directly — no temp file, RAM bounded by metadata.
            let model = crate::merge::MergeModel::build(layers)?;
            model.walk_into_sink(layers, sink)
        }
    }
}

/// The error a tar-archive source produces in a build without the `tar`
/// feature: `Source::detect` still recognises the extension so the
/// caller gets a clear message instead of a mis-detected image.
#[cfg(not(feature = "tar"))]
fn tar_feature_missing() -> crate::Error {
    crate::Error::Unsupported(
        "tar archive source detected, but this build of fstool was compiled without the \
         `tar` feature"
            .into(),
    )
}

/// Split a Linux-encoded `rdev` into `(major, minor)` — the inverse of
/// the encoding ext (and tar's `getattr`) use.
fn split_rdev(rdev: u32) -> (u32, u32) {
    crate::fs::devnum::decode_devnum(rdev)
}

/// Open `target` as an image and walk its filesystem into `sink`.
fn walk_image(target: &crate::inspect::Target, sink: &mut dyn RepackSink) -> Result<()> {
    // A crashed external-journal session is read through an in-memory
    // replay of its sibling journal file; the source is left as is.
    crate::inspect::with_repack_source(target, |src_dev, replayed| {
        if replayed {
            eprintln!(
                "repack: {}: replayed its external journal {} in memory to read the \
                 recovered state; the image itself still needs recovery",
                target.path.display(),
                crate::inspect::ext_journal_path(target).display()
            );
        }
        let mut src_fs =
            crate::inspect::AnyFs::open_with_password(src_dev, target.password.as_deref())?;
        walk_anyfs(&mut src_fs, src_dev, sink)
    })
}

/// DFS over an opened source filesystem, emitting each entry into `sink`
/// with full metadata (`getattr`), xattrs (`list_xattrs`), symlink
/// targets, and device numbers. Hard links are de-duplicated by
/// `(inode, nlink)`; if the sink can't represent a link it materialises
/// the body.
///
/// Public so the CLI can drive a source it has already opened (e.g. for
/// sizing) without re-opening it.
pub fn walk_anyfs(
    src_fs: &mut crate::inspect::AnyFs,
    src_dev: &mut dyn BlockDevice,
    sink: &mut dyn RepackSink,
) -> Result<()> {
    use crate::fs::EntryKind;
    let mut link_map: std::collections::HashMap<(u32, u32), String> =
        std::collections::HashMap::new();
    // Cycle/over-depth guard for a malicious source: a crafted directory
    // entry whose inode points back at an ancestor would otherwise loop
    // forever, pushing ever-deeper paths. Track visited directory inodes
    // (when the backend reports a meaningful one) and always enforce a
    // hard depth + entry-count ceiling as the backstop for backends that
    // report inode 0.
    let mut visited_dirs: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut entries_seen: u64 = 0;
    let wants_bodies = sink.reads_bodies();
    // (path, depth, inode — 0 when unknown; see `src_list`).
    let mut stack: Vec<(String, usize, u32)> = vec![("/".to_string(), 0, 0)];
    while let Some((dir, depth, dir_ino)) = stack.pop() {
        let Some(entries) = salvage(
            &dir,
            "list",
            "skipping it",
            src_list(src_fs, src_dev, &dir, dir_ino),
        ) else {
            continue;
        };
        for e in entries {
            if e.name == "." || e.name == ".." {
                continue;
            }
            entries_seen += 1;
            if entries_seen > MAX_WALK_ENTRIES {
                return Err(crate::Error::InvalidImage(format!(
                    "source directory tree exceeds {MAX_WALK_ENTRIES} entries — refusing \
                     to walk a possibly cyclic image"
                )));
            }
            let child = join_fs_path(&dir, &e.name);
            note(&child);
            let ino = e.inode;
            let Some(attrs) = salvage(
                &child,
                "stat",
                "skipping it",
                src_getattr(src_fs, src_dev, &child, ino),
            ) else {
                continue;
            };
            let xattrs = salvage(
                &child,
                "read the xattrs of",
                "dropping them",
                src_xattrs(src_fs, src_dev, &child, ino),
            )
            .unwrap_or_default();
            let meta = RepackMeta {
                mode: attrs.mode,
                uid: attrs.uid,
                gid: attrs.gid,
                mtime: attrs.mtime,
                atime: attrs.atime,
                ctime: attrs.ctime,
            };
            match attrs.kind {
                EntryKind::Dir => {
                    // Never re-enter a directory inode we've already
                    // descended into (a cycle), and never descend past the
                    // depth ceiling: such a directory is reported and
                    // skipped rather than looped over.
                    if attrs.inode != 0 && !visited_dirs.insert(attrs.inode) {
                        unreadable(
                            &child,
                            format_args!("re-enters directory inode {} (a cycle)", attrs.inode),
                            "skipping it",
                        );
                        continue;
                    }
                    if depth >= MAX_WALK_DEPTH {
                        unreadable(
                            &child,
                            format_args!("is nested deeper than {MAX_WALK_DEPTH} directories"),
                            "skipping it",
                        );
                        continue;
                    }
                    if dir == "/" && e.name == "lost+found" {
                        // Every ext volume has one and an ext destination
                        // makes its own, so an empty one is left out. One
                        // that holds something — what e2fsck recovered —
                        // is exactly what a salvage wants, and is merged
                        // into the destination's own when it has one.
                        let empty = src_list(src_fs, src_dev, &child, ino)
                            .is_ok_and(|l| l.iter().all(|e| e.name == "." || e.name == ".."));
                        if empty {
                            continue;
                        }
                    }
                    sink.put_dir(&child, meta, &xattrs)?;
                    stack.push((child, depth + 1, ino));
                }
                EntryKind::Regular => {
                    let link_key =
                        (attrs.inode != 0 && attrs.nlink > 1).then_some((attrs.inode, attrs.nlink));
                    if let Some(first) = link_key.and_then(|k| link_map.get(&k))
                        && sink.put_hardlink(&child, first, meta, &xattrs)?
                    {
                        continue;
                    }
                    // else: first of its links, or the sink can't link —
                    // copy the body.
                    if wants_bodies {
                        if !emit_source_body(src_fs, src_dev, &child, ino, attrs.size, |body| {
                            sink.put_file(&child, body, attrs.size, meta, &xattrs)
                        })? {
                            continue;
                        }
                    } else {
                        sink.describe_file(&child, ino, attrs.size, meta, &xattrs)?;
                    }
                    // Only a body that made it out can be linked to.
                    if let Some(k) = link_key {
                        link_map.entry(k).or_insert_with(|| child.clone());
                    }
                    note_bytes(attrs.size);
                }
                EntryKind::Symlink => {
                    let Some(target) = salvage(
                        &child,
                        "read the target of",
                        "skipping it",
                        src_symlink(src_fs, src_dev, &child, ino),
                    ) else {
                        continue;
                    };
                    sink.put_symlink_raw(&child, &target, meta, &xattrs)?;
                }
                EntryKind::Char | EntryKind::Block | EntryKind::Fifo | EntryKind::Socket => {
                    let (major, minor) = split_rdev(attrs.rdev);
                    let kind = match attrs.kind {
                        EntryKind::Char => DeviceKind::Char,
                        EntryKind::Block => DeviceKind::Block,
                        EntryKind::Fifo => DeviceKind::Fifo,
                        EntryKind::Socket => DeviceKind::Socket,
                        _ => unreachable!(),
                    };
                    sink.put_device(&child, kind, major, minor, meta, &xattrs)?;
                }
                EntryKind::Unknown => {
                    eprintln!("repack: skipping unknown entry {child:?}");
                }
            }
        }
    }
    Ok(())
}

// Source access for `walk_anyfs`.
//
// The trait surface is path-addressed, so a walk that stats, lists the
// xattrs of and opens every entry by path re-resolves that path from the
// root three times per entry — and ext resolves each component with a
// linear scan of the parent directory's blocks, which makes a directory
// of N files cost O(N²) block reads. The listing already handed us every
// child's inode number, so an ext source is addressed by inode instead
// (`ino == 0` means "unknown": fall back to the path). Every other backend
// goes through the path API unchanged.

/// The ext backend behind `fs`, when `ino` is a usable inode number.
#[cfg(feature = "ext")]
fn ext_by_inode(fs: &mut crate::inspect::AnyFs, ino: u32) -> Option<&mut Ext> {
    match fs {
        crate::inspect::AnyFs::Ext(ext) if ino != 0 => Some(ext),
        _ => None,
    }
}

/// List `dir` (whose inode is `ino`, or 0 when unknown).
fn src_list(
    fs: &mut crate::inspect::AnyFs,
    dev: &mut dyn BlockDevice,
    dir: &str,
    ino: u32,
) -> Result<Vec<crate::fs::DirEntry>> {
    #[cfg(feature = "ext")]
    if let Some(ext) = ext_by_inode(fs, ino) {
        return ext.list_inode(dev, ino);
    }
    #[cfg(not(feature = "ext"))]
    let _ = ino;
    fs.list(dev, dir)
}

/// `getattr` for `path`, whose inode is `ino` (0 when unknown).
fn src_getattr(
    fs: &mut crate::inspect::AnyFs,
    dev: &mut dyn BlockDevice,
    path: &str,
    ino: u32,
) -> Result<crate::fs::FileAttrs> {
    #[cfg(feature = "ext")]
    if let Some(ext) = ext_by_inode(fs, ino) {
        return ext_attrs(ext, dev, ino);
    }
    #[cfg(not(feature = "ext"))]
    let _ = ino;
    fs.getattr(dev, Path::new(path))
}

/// `list_xattrs` for `path`, whose inode is `ino` (0 when unknown).
///
/// An ext source's attributes are read one by one, so that one of them
/// does not cost the entry the others. A value that cannot be read
/// leaves that attribute out. A name that is not UTF-8, which no
/// [`XattrPair`] can hold, is copied under its lossy name (the one
/// [`Filesystem::list_xattrs`] lists it by) unless another attribute
/// has that name. Either is reported through [`unreadable`].
fn src_xattrs(
    fs: &mut crate::inspect::AnyFs,
    dev: &mut dyn BlockDevice,
    path: &str,
    ino: u32,
) -> Result<Vec<XattrPair>> {
    #[cfg(feature = "ext")]
    if let Some(ext) = ext_by_inode(fs, ino) {
        let raw = ext.read_xattrs_raw(dev, ino)?;
        let mut out: Vec<XattrPair> = Vec::with_capacity(raw.len());
        // The attributes whose names are not UTF-8, once the others have
        // taken theirs.
        let mut renamed = Vec::new();
        let mut notes = Vec::new();
        for x in raw {
            let value = match x.value {
                Ok(value) => value,
                Err(e) => {
                    notes.push(format!("\"{}\" dropped ({e})", x.name.escape_ascii()));
                    continue;
                }
            };
            match String::from_utf8(x.name) {
                Ok(name) => out.push(XattrPair { name, value }),
                Err(e) => renamed.push((e.into_bytes(), value)),
            }
        }
        for (name, value) in renamed {
            let shown = name.escape_ascii();
            let lossy = String::from_utf8_lossy(&name).into_owned();
            if out.iter().any(|x| x.name == lossy) {
                notes.push(format!(
                    "\"{shown}\" dropped (its name is not UTF-8, and {lossy:?} is taken)"
                ));
            } else {
                notes.push(format!(
                    "\"{shown}\" copied as {lossy:?} (its name is not UTF-8)"
                ));
                out.push(XattrPair { name: lossy, value });
            }
        }
        if !notes.is_empty() {
            unreadable(
                path,
                format_args!(
                    "has xattrs that cannot be copied as they are: {}",
                    notes.join(", ")
                ),
                "the others are copied",
            );
        }
        return Ok(out);
    }
    #[cfg(not(feature = "ext"))]
    let _ = ino;
    fs.list_xattrs(dev, Path::new(path))
}

/// A symlink's target for `path`, whose inode is `ino` (0 when unknown),
/// as bytes: an ext target need not be UTF-8, and is copied as stored.
fn src_symlink(
    fs: &mut crate::inspect::AnyFs,
    dev: &mut dyn BlockDevice,
    path: &str,
    ino: u32,
) -> Result<Vec<u8>> {
    #[cfg(feature = "ext")]
    if let Some(ext) = ext_by_inode(fs, ino) {
        return ext.read_symlink_target_raw(dev, ino);
    }
    #[cfg(not(feature = "ext"))]
    let _ = ino;
    fs.read_symlink(dev, path).map(String::into_bytes)
}

/// A symlink target's bytes as the path
/// [`Filesystem::create_symlink`] takes. On Unix a path holds any bytes;
/// elsewhere a target that is not UTF-8 gets U+FFFD for each bad
/// sequence.
#[cfg(feature = "ext")]
fn symlink_target_path(target: &[u8]) -> std::borrow::Cow<'_, Path> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        std::borrow::Cow::Borrowed(Path::new(std::ffi::OsStr::from_bytes(target)))
    }
    #[cfg(not(unix))]
    {
        match String::from_utf8_lossy(target) {
            std::borrow::Cow::Borrowed(s) => std::borrow::Cow::Borrowed(Path::new(s)),
            std::borrow::Cow::Owned(s) => std::borrow::Cow::Owned(s.into()),
        }
    }
}

/// The bytes of a symlink target [`Filesystem::read_symlink`] returned:
/// the reverse of [`symlink_target_path`].
fn symlink_target_bytes(target: &Path) -> std::borrow::Cow<'_, [u8]> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        std::borrow::Cow::Borrowed(target.as_os_str().as_bytes())
    }
    #[cfg(not(unix))]
    {
        match target.to_string_lossy() {
            std::borrow::Cow::Borrowed(s) => std::borrow::Cow::Borrowed(s.as_bytes()),
            std::borrow::Cow::Owned(s) => std::borrow::Cow::Owned(s.into_bytes()),
        }
    }
}

/// A streaming reader over the regular file at `path`, whose inode is
/// `ino` (0 when unknown).
fn src_body<'a>(
    fs: &'a mut crate::inspect::AnyFs,
    dev: &'a mut dyn BlockDevice,
    path: &str,
    ino: u32,
) -> Result<Box<dyn Read + 'a>> {
    // Tested first and borrowed again inside, so the reader's `'a` borrow
    // only exists on the branch that returns it.
    #[cfg(feature = "ext")]
    if ext_by_inode(fs, ino).is_some() {
        let ext = ext_by_inode(fs, ino).expect("checked just above");
        return Ok(Box::new(ext.open_file_reader(dev, ino)?));
    }
    #[cfg(not(feature = "ext"))]
    let _ = ino;
    fs.open_body_reader(dev, path)
}

/// Open and stream one selected source body, with the same short-read
/// handling and per-operation reporting for standalone and layered walks.
pub(crate) fn emit_source_body(
    fs: &mut crate::inspect::AnyFs,
    dev: &mut dyn BlockDevice,
    path: &str,
    ino: u32,
    size: u64,
    emit: impl FnOnce(&mut dyn Read) -> Result<()>,
) -> Result<bool> {
    let Some(mut body) = salvage(path, "open", "skipping it", src_body(fs, dev, path, ino)) else {
        return Ok(false);
    };
    emit(&mut SalvageReader::new(&mut *body, size, path))?;
    Ok(true)
}

/// [`crate::fs::FileAttrs`] for ext inode `ino` — exactly what ext's
/// path-addressed `getattr` reports once it has resolved the path.
#[cfg(feature = "ext")]
fn ext_attrs(ext: &Ext, dev: &mut dyn BlockDevice, ino: u32) -> Result<crate::fs::FileAttrs> {
    use crate::fs::EntryKind;
    use crate::fs::ext::constants as c;
    let inode = ext.read_inode(dev, ino)?;
    let kind = match inode.mode & c::S_IFMT {
        c::S_IFREG => EntryKind::Regular,
        c::S_IFDIR => EntryKind::Dir,
        c::S_IFLNK => EntryKind::Symlink,
        c::S_IFCHR => EntryKind::Char,
        c::S_IFBLK => EntryKind::Block,
        c::S_IFIFO => EntryKind::Fifo,
        c::S_IFSOCK => EntryKind::Socket,
        _ => EntryKind::Unknown,
    };
    // Same derivations as ext's `getattr`: the device number lives in
    // `i_block[0..2]`, and only a regular file's size has a high half.
    let rdev = if matches!(kind, EntryKind::Char | EntryKind::Block) {
        let (major, minor) = crate::fs::ext::inode::device_from_i_block(&inode.block);
        crate::fs::devnum::encode_devnum(major, minor)
    } else {
        0
    };
    let size = if matches!(kind, EntryKind::Regular) {
        inode.file_size()
    } else {
        inode.size as u64
    };
    Ok(crate::fs::FileAttrs {
        kind,
        mode: inode.mode & 0o7777,
        uid: inode.uid,
        gid: inode.gid,
        size,
        blocks: inode.blocks_512 as u64,
        nlink: inode.links_count as u32,
        atime: inode.atime,
        mtime: inode.mtime,
        ctime: inode.ctime,
        rdev,
        inode: ino,
    })
}

/// DFS over any `&mut dyn Filesystem` source, emitting each entry into
/// `sink` — the trait-driven twin of [`walk_anyfs`]. Used to repack an
/// in-memory [`crate::fs::ramfs::Ramfs`] (or any other `Filesystem`) into a
/// fresh image without routing through [`crate::inspect::AnyFs`]. Same
/// cycle/depth guards and `(inode, nlink)` hard-link de-duplication. Does
/// **not** call `sink.finish()` — the caller does.
pub fn walk_filesystem(
    src_fs: &mut dyn Filesystem,
    src_dev: &mut dyn BlockDevice,
    sink: &mut dyn RepackSink,
) -> Result<()> {
    use crate::fs::EntryKind;
    let mut link_map: std::collections::HashMap<(u32, u32), String> =
        std::collections::HashMap::new();
    let mut visited_dirs: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut entries_seen: u64 = 0;
    let wants_bodies = sink.reads_bodies();
    let mut stack: Vec<(String, usize)> = vec![("/".to_string(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let Some(entries) = salvage(
            &dir,
            "list",
            "skipping it",
            src_fs.list(src_dev, Path::new(&dir)),
        ) else {
            continue;
        };
        for e in entries {
            if e.name == "." || e.name == ".." {
                continue;
            }
            entries_seen += 1;
            if entries_seen > MAX_WALK_ENTRIES {
                return Err(crate::Error::InvalidImage(format!(
                    "source directory tree exceeds {MAX_WALK_ENTRIES} entries — refusing \
                     to walk a possibly cyclic image"
                )));
            }
            let child = join_fs_path(&dir, &e.name);
            note(&child);
            let child_path = Path::new(&child);
            let Some(attrs) = salvage(
                &child,
                "stat",
                "skipping it",
                src_fs.getattr(src_dev, child_path),
            ) else {
                continue;
            };
            let xattrs = salvage(
                &child,
                "read the xattrs of",
                "dropping them",
                src_fs.list_xattrs(src_dev, child_path),
            )
            .unwrap_or_default();
            let meta = RepackMeta {
                mode: attrs.mode,
                uid: attrs.uid,
                gid: attrs.gid,
                mtime: attrs.mtime,
                atime: attrs.atime,
                ctime: attrs.ctime,
            };
            match attrs.kind {
                EntryKind::Dir => {
                    if attrs.inode != 0 && !visited_dirs.insert(attrs.inode) {
                        unreadable(
                            &child,
                            format_args!("re-enters directory inode {} (a cycle)", attrs.inode),
                            "skipping it",
                        );
                        continue;
                    }
                    if depth >= MAX_WALK_DEPTH {
                        unreadable(
                            &child,
                            format_args!("is nested deeper than {MAX_WALK_DEPTH} directories"),
                            "skipping it",
                        );
                        continue;
                    }
                    if dir == "/" && e.name == "lost+found" {
                        // Every ext volume has one and an ext destination
                        // makes its own, so an empty one is left out. One
                        // that holds something — what e2fsck recovered —
                        // is exactly what a salvage wants, and is merged
                        // into the destination's own when it has one.
                        let empty = src_fs
                            .list(src_dev, Path::new(&child))
                            .is_ok_and(|l| l.iter().all(|e| e.name == "." || e.name == ".."));
                        if empty {
                            continue;
                        }
                    }
                    sink.put_dir(&child, meta, &xattrs)?;
                    stack.push((child, depth + 1));
                }
                EntryKind::Regular => {
                    let link_key =
                        (attrs.inode != 0 && attrs.nlink > 1).then_some((attrs.inode, attrs.nlink));
                    if let Some(first) = link_key.and_then(|k| link_map.get(&k))
                        && sink.put_hardlink(&child, first, meta, &xattrs)?
                    {
                        continue;
                    }
                    // else: first of its links, or the sink can't link —
                    // copy the body.
                    if wants_bodies {
                        let Some(mut body) = salvage(
                            &child,
                            "open",
                            "skipping it",
                            src_fs.read_file(src_dev, child_path),
                        ) else {
                            continue;
                        };
                        let mut body = SalvageReader::new(&mut *body, attrs.size, &child);
                        sink.put_file(&child, &mut body, attrs.size, meta, &xattrs)?;
                    } else {
                        sink.put_file(&child, &mut std::io::empty(), attrs.size, meta, &xattrs)?;
                    }
                    // Only a body that made it out can be linked to.
                    if let Some(k) = link_key {
                        link_map.entry(k).or_insert_with(|| child.clone());
                    }
                    note_bytes(attrs.size);
                }
                EntryKind::Symlink => {
                    let Some(target) = salvage(
                        &child,
                        "read the target of",
                        "skipping it",
                        src_fs.read_symlink(src_dev, child_path),
                    ) else {
                        continue;
                    };
                    sink.put_symlink_raw(&child, &symlink_target_bytes(&target), meta, &xattrs)?;
                }
                EntryKind::Char | EntryKind::Block | EntryKind::Fifo | EntryKind::Socket => {
                    let (major, minor) = split_rdev(attrs.rdev);
                    let kind = match attrs.kind {
                        EntryKind::Char => DeviceKind::Char,
                        EntryKind::Block => DeviceKind::Block,
                        EntryKind::Fifo => DeviceKind::Fifo,
                        EntryKind::Socket => DeviceKind::Socket,
                        _ => unreachable!(),
                    };
                    sink.put_device(&child, kind, major, minor, meta, &xattrs)?;
                }
                EntryKind::Unknown => {
                    eprintln!("repack: skipping unknown entry {child:?}");
                }
            }
        }
    }
    Ok(())
}

/// Open a (possibly compressed) tar at `path` as a forward-only byte
/// stream — `make_reader` decompresses on the fly, so no tempfile is
/// ever written. Each call re-opens from byte 0; callers that need a
/// sizing pre-pass simply call this twice (the "read twice" the
/// streaming repack trades for not staging to disk).
pub fn open_tar_stream(path: &Path, codec: Option<Algo>) -> Result<Box<dyn Read>> {
    let file = std::io::BufReader::with_capacity(64 * 1024, std::fs::File::open(path)?);
    match codec {
        Some(algo) => crate::compression::make_reader(algo, file),
        None => Ok(Box::new(file)),
    }
}

/// Ensure every ancestor directory of `path` exists in `sink`, creating
/// any that are missing with default `0755` metadata. `created` tracks
/// what's already there (seed it with `"/"`). GNU tar emits parent dirs
/// before their contents, so this normally only fills genuine gaps; a
/// real dir entry that arrives later still lands via `put_dir` with its
/// true metadata (it won't be in `created` yet).
fn ensure_parents(
    path: &str,
    created: &mut std::collections::HashMap<String, bool>,
    sink: &mut dyn RepackSink,
) -> Result<()> {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(());
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    // All ancestors, shallow → deep (exclude the leaf itself).
    let mut cur = String::new();
    for seg in &parts[..parts.len() - 1] {
        cur.push('/');
        cur.push_str(seg);
        match created.insert(cur.clone(), true) {
            Some(true) => {}
            Some(false) => {
                // A file where the archive now wants a directory.
                sink.remove_existing(&cur)?;
                sink.put_dir(&cur, RepackMeta::dir_default(), &[])?;
            }
            None => sink.put_dir(&cur, RepackMeta::dir_default(), &[])?,
        }
    }
    Ok(())
}

/// File-type of an entry yielded by an [`ArchiveStream`] — the kinds a
/// sequential archive (tar / cpio / ar) can carry (a superset of the on-disk
/// [`crate::fs::EntryKind`], adding `HardLink`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    Regular,
    Dir,
    Symlink,
    HardLink,
    Char,
    Block,
    Fifo,
}

/// One entry produced by an [`ArchiveStream`], in a format-agnostic shape.
/// The reader has already resolved the format's quirks (PAX / GNU long
/// names, hard-link target normalisation, …) into these fields; regular-file
/// bodies are pulled separately via [`ArchiveStream::read_body`].
pub struct StreamEntryMeta {
    pub path: String,
    pub kind: StreamKind,
    pub size: u64,
    /// Symlink target (verbatim) or resolved hard-link target.
    pub link_target: Option<String>,
    pub device_major: u32,
    pub device_minor: u32,
    pub meta: RepackMeta,
    pub xattrs: Vec<XattrPair>,
}

/// A forward-only reader over a sequential archive — the generic source
/// [`walk_stream`] consumes. `next_entry` advances to the next entry and
/// returns its metadata; a regular file's body is then pulled with
/// `read_body` until it returns `Ok(0)`, and any unread bytes are skipped by
/// the following `next_entry`. Implemented by tar today
/// ([`crate::fs::tar::stream::TarArchiveStream`]); cpio / ar can implement it
/// too so a compressed `.cpio.gz` streams without a random-access device.
pub trait ArchiveStream {
    fn next_entry(&mut self) -> Result<Option<StreamEntryMeta>>;
    fn read_body(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
}

/// Adapts the current entry's body of an [`ArchiveStream`] to [`Read`].
struct StreamBody<'a>(&'a mut dyn ArchiveStream);

impl Read for StreamBody<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read_body(buf)
    }
}

/// Collapse `.`, empty, and `..` path segments to a canonical absolute path.
/// (`tar -C dir .` emits `./`-prefixed members; dropping `..` is
/// defense-in-depth so a crafted member can't ascend out of its subtree.)
fn collapse_path(p: &str) -> String {
    let mut out = String::new();
    for seg in p
        .split('/')
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
    {
        out.push('/');
        out.push_str(seg);
    }
    if out.is_empty() { "/".to_string() } else { out }
}

/// Stream any sequential archive straight into `sink` — the
/// non-random-access counterpart to [`walk_anyfs`], generic over the archive
/// format via [`ArchiveStream`]. Bodies are streamed (never fully resident);
/// parent directories are created on demand; hard links the destination
/// can't represent fall back to a destination-sourced copy via
/// [`RepackSink::materialise_copy`]. Does **not** call `sink.finish()` — the
/// caller does that after any final bookkeeping (matching `walk_anyfs`).
pub fn walk_stream(stream: &mut dyn ArchiveStream, sink: &mut dyn RepackSink) -> Result<()> {
    // Every path emitted so far, with whether it is a directory. A
    // sequential archive can name a path twice — `dir/` after `dir/file`
    // (find -depth | cpio, bsdtar with explicit arguments), an appended
    // member replacing an earlier one — and a destination that appends
    // dirents blindly would otherwise carry duplicates.
    let mut created: std::collections::HashMap<String, bool> =
        std::collections::HashMap::from([("/".to_string(), true)]);
    let mut entries_seen: u64 = 0;

    while let Some(e) = stream.next_entry()? {
        check_entry_budget(&mut entries_seen)?;
        let path = collapse_path(&e.path);
        if path == "/" {
            // The archive's root entry (rare) — nothing to create.
            continue;
        }
        note(&path);
        ensure_parents(&path, &mut created, sink)?;

        match e.kind {
            StreamKind::Dir => match created.insert(path.clone(), true) {
                Some(true) => sink.update_dir(&path, e.meta, &e.xattrs)?,
                Some(false) => {
                    sink.remove_existing(&path)?;
                    sink.put_dir(&path, e.meta, &e.xattrs)?;
                }
                None => sink.put_dir(&path, e.meta, &e.xattrs)?,
            },
            _ if created.insert(path.clone(), false).is_some() => {
                // Last member wins, as extractors do.
                sink.remove_existing(&path)?;
                emit_stream_entry(stream, sink, &path, &e)?;
            }
            _ => emit_stream_entry(stream, sink, &path, &e)?,
        }
    }
    Ok(())
}

/// Emit one non-directory stream entry into `sink`.
fn emit_stream_entry(
    stream: &mut dyn ArchiveStream,
    sink: &mut dyn RepackSink,
    path: &str,
    e: &StreamEntryMeta,
) -> Result<()> {
    match e.kind {
        StreamKind::Dir => unreachable!("directories are handled by walk_stream"),
        StreamKind::Regular => {
            let mut body = StreamBody(&mut *stream);
            sink.put_file(path, &mut body, e.size, e.meta, &e.xattrs)?;
            note_bytes(e.size);
        }
        StreamKind::Symlink => {
            let target = e.link_target.as_deref().unwrap_or("");
            sink.put_symlink(path, target, e.meta, &e.xattrs)?;
        }
        StreamKind::HardLink => {
            // The reader resolved the target to an archive-absolute path;
            // collapse again as defense-in-depth.
            let raw = e.link_target.as_deref().unwrap_or("");
            let target = collapse_path(raw);
            if !sink.put_hardlink(path, &target, e.meta, &e.xattrs)? {
                sink.materialise_copy(path, &target, e.meta, &e.xattrs)?;
            }
        }
        StreamKind::Char => {
            sink.put_device(
                path,
                DeviceKind::Char,
                e.device_major,
                e.device_minor,
                e.meta,
                &e.xattrs,
            )?;
        }
        StreamKind::Block => {
            sink.put_device(
                path,
                DeviceKind::Block,
                e.device_major,
                e.device_minor,
                e.meta,
                &e.xattrs,
            )?;
        }
        StreamKind::Fifo => {
            sink.put_device(path, DeviceKind::Fifo, 0, 0, e.meta, &e.xattrs)?;
        }
    }
    Ok(())
}

/// Stream a (decompressed) tar `reader` into `sink`.
#[cfg(feature = "tar")]
#[deprecated(
    since = "0.4.20",
    note = "use `walk_stream` with a format-specific `ArchiveStream` \
            (e.g. `tar::stream::TarArchiveStream`)"
)]
pub fn walk_tar_stream(reader: &mut dyn Read, sink: &mut dyn RepackSink) -> Result<()> {
    let mut ts = crate::fs::tar::stream::TarArchiveStream::new(reader);
    walk_stream(&mut ts, sink)
}

/// Recursively walk a host directory tree into `sink`, preserving host
/// metadata (mode/uid/gid/times), symlinks, and — on Unix — device
/// nodes and hard links.
fn walk_host_dir(root: &Path, sink: &mut dyn RepackSink) -> Result<()> {
    // Keyed on (device, inode): inode numbers are only unique within one
    // filesystem, and a source tree can span a bind mount or a separate
    // `/boot`.
    #[cfg(unix)]
    let mut link_map: std::collections::HashMap<(u64, u64), String> =
        std::collections::HashMap::new();
    let wants_bodies = sink.reads_bodies();
    let mut stack: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), "/".to_string())];
    while let Some((dir, fs_dir)) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name_str = name.to_str().ok_or_else(|| {
                crate::Error::InvalidArgument(format!("repack: non-UTF-8 host filename {name:?}"))
            })?;
            let dest = join_fs_path(&fs_dir, name_str);
            note(&dest);
            // `DirEntry::metadata` does not traverse symlinks.
            let meta = entry.metadata()?;
            let ft = meta.file_type();
            let rmeta = host_meta_to_repack(&meta);
            if ft.is_dir() {
                sink.put_dir(&dest, rmeta, &[])?;
                stack.push((entry.path(), dest));
            } else if ft.is_symlink() {
                let target = std::fs::read_link(entry.path())?;
                #[cfg(unix)]
                sink.put_symlink_raw(&dest, target.as_os_str().as_encoded_bytes(), rmeta, &[])?;
                #[cfg(not(unix))]
                sink.put_symlink(&dest, &target.to_string_lossy(), rmeta, &[])?;
            } else if ft.is_file() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if meta.nlink() > 1 {
                        let key = (meta.dev(), meta.ino());
                        if let Some(first) = link_map.get(&key) {
                            if sink.put_hardlink(&dest, first, rmeta, &[])? {
                                continue;
                            }
                        } else {
                            link_map.insert(key, dest.clone());
                        }
                    }
                }
                if wants_bodies {
                    let mut f = std::fs::File::open(entry.path())?;
                    sink.put_file(&dest, &mut f, meta.len(), rmeta, &[])?;
                } else {
                    sink.put_file(&dest, &mut std::io::empty(), meta.len(), rmeta, &[])?;
                }
                note_bytes(meta.len());
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{FileTypeExt, MetadataExt};
                    let (kind, major, minor) = if ft.is_char_device() {
                        let (maj, min) = split_rdev(meta.rdev() as u32);
                        (Some(DeviceKind::Char), maj, min)
                    } else if ft.is_block_device() {
                        let (maj, min) = split_rdev(meta.rdev() as u32);
                        (Some(DeviceKind::Block), maj, min)
                    } else if ft.is_fifo() {
                        (Some(DeviceKind::Fifo), 0, 0)
                    } else if ft.is_socket() {
                        (Some(DeviceKind::Socket), 0, 0)
                    } else {
                        (None, 0, 0)
                    };
                    if let Some(k) = kind {
                        sink.put_device(&dest, k, major, minor, rmeta, &[])?;
                        continue;
                    }
                }
                eprintln!("repack: skipping unsupported host entry {dest:?}");
            }
        }
    }
    Ok(())
}

/// Host `Metadata` → [`RepackMeta`].
fn host_meta_to_repack(meta: &std::fs::Metadata) -> RepackMeta {
    let fm = host_meta_to_fs(meta);
    RepackMeta {
        mode: fm.mode,
        uid: fm.uid,
        gid: fm.gid,
        mtime: fm.mtime,
        atime: fm.atime,
        ctime: fm.ctime,
    }
}

/// Populate `dst` (a freshly formatted ext{2,3,4}) with the contents
/// of `source`. The destination is assumed to already exist.
#[cfg(feature = "ext")]
pub fn populate_ext_from_source(
    dst_dev: &mut dyn crate::block::BlockDevice,
    dst: &mut Ext,
    source: &Source,
) -> Result<()> {
    let mut sink = FsSink::new_ext(dst, dst_dev);
    walk_source_into_sink(source, &mut sink)
}

/// Populate `dst` (a freshly formatted FAT32) with the contents of
/// `source`. The destination is assumed to already exist. FAT can't
/// hold symlinks / device nodes / POSIX metadata, so the sink runs in
/// lossy mode (drop-with-warning).
#[cfg(feature = "fat")]
pub fn populate_fat32_from_source(
    dst_dev: &mut dyn crate::block::BlockDevice,
    dst: &mut crate::fs::fat::Fat32,
    source: &Source,
) -> Result<()> {
    let mut sink = FsSink::new(dst, dst_dev).lossy();
    walk_source_into_sink(source, &mut sink)
}

/// Build a [`BuildPlan`](crate::fs::ext::BuildPlan) sized for the
/// source. Walks the source once and feeds entry counts + byte totals
/// into the plan; the resulting `to_format_opts()` is ready to drive
/// `Ext::format_with`.
#[cfg(feature = "ext")]
pub fn ext_build_plan_for_source(
    source: &Source,
    block_size: u32,
    kind: FsKind,
) -> Result<crate::fs::ext::BuildPlan> {
    let mut plan = crate::fs::ext::BuildPlan::new(block_size, kind);
    match source {
        Source::HostDir(p) => plan.scan_host_path(p)?,
        #[cfg(feature = "tar")]
        Source::TarArchive {
            path,
            codec: Some(algo),
        } => {
            let spec = path.to_string_lossy().into_owned();
            let index = build_tar_stream_index(&spec, *algo)?;
            walk_tar_index_for_plan(&index, &mut plan)?;
        }
        #[cfg(feature = "tar")]
        Source::TarArchive { path, codec: None } => {
            let target = crate::inspect::Target::parse(&path.to_string_lossy());
            crate::inspect::with_target_device_read_only(&target, |src_dev| {
                let mut src_fs =
                    crate::inspect::AnyFs::open_with_password(src_dev, target.password.as_deref())?;
                build_ext_plan_inner(src_dev, &mut src_fs, &mut plan)
            })?;
        }
        #[cfg(not(feature = "tar"))]
        Source::TarArchive { .. } => return Err(tar_feature_missing()),
        Source::Image(target) => {
            crate::inspect::with_repack_source(target, |src_dev, _| {
                let mut src_fs =
                    crate::inspect::AnyFs::open_with_password(src_dev, target.password.as_deref())?;
                build_ext_plan_inner(src_dev, &mut src_fs, &mut plan)
            })?;
        }
        Source::Layered(layers) => {
            // Plan from the in-memory model — no tempfile, RAM bounded
            // by tree metadata. `analysis(block_size).plan` walks the
            // model's nodes once and accumulates counts/byte totals
            // identical to what scanning a flattened tar would produce.
            let model = crate::merge::MergeModel::build(layers)?;
            plan = model.analysis(block_size).plan;
            plan.kind = kind;
        }
    }
    Ok(plan)
}

/// Populate any [`crate::fs::Filesystem`] from `source`, dispatching
/// through the trait for every entry create. Works for HFS+, NTFS,
/// F2FS, SquashFS, XFS — whatever implements the trait — though
/// ext/FAT32 callers should prefer [`populate_ext_from_source`] /
/// [`populate_fat32_from_source`] which preserve xattrs and use the
/// per-FS fast paths.
///
/// Tar-archive and existing-image sources route through an internal
/// helper that opens the source via
/// [`crate::inspect::AnyFs`] and replays entries through trait
/// methods.
pub fn populate_fs_from_source<F: crate::fs::Filesystem>(
    dst_dev: &mut dyn crate::block::BlockDevice,
    dst: &mut F,
    source: &Source,
) -> Result<()> {
    populate_fs_from_source_dyn(dst_dev, dst, source)
}

/// Trait-object form of [`populate_fs_from_source`]. Used by code
/// paths (e.g. [`crate::inspect::AnyFs`] dispatch helpers) that have
/// a `&mut dyn Filesystem` rather than a known concrete type.
pub fn populate_fs_from_source_dyn(
    dst_dev: &mut dyn crate::block::BlockDevice,
    dst: &mut dyn crate::fs::Filesystem,
    source: &Source,
) -> Result<()> {
    // Lossy: a destination that can't represent a symlink / device /
    // xattr drops it with a warning rather than failing the repack
    // (matching the old generic path, which ignored device-create
    // errors). Entries the destination *can* store are still created.
    let mut sink = FsSink::new(dst, dst_dev).lossy();
    walk_source_into_sink(source, &mut sink)
}

/// [`populate_fs_from_source_dyn`] with every entry rebased under `base`
/// (an absolute path inside the destination, no trailing slash, already
/// created by the caller): `add_dir_tree`'s "drop the tree here" for a
/// destination held as a trait object.
pub fn populate_fs_from_source_dyn_at(
    dst_dev: &mut dyn crate::block::BlockDevice,
    dst: &mut dyn crate::fs::Filesystem,
    base: &str,
    source: &Source,
) -> Result<()> {
    let mut fs_sink = FsSink::new(dst, dst_dev).lossy();
    let mut sink = RebasedSink {
        inner: &mut fs_sink,
        base: base.trim_end_matches('/').to_string(),
    };
    walk_source_into_sink(source, &mut sink)
}

/// Populate the filesystem `dst` holds from `source`, rebased under
/// `at_path` (see [`populate_fs_from_source_dyn_at`]; `/` or empty for the
/// root). Lossy like [`populate_fs_from_source_dyn`]; an ext destination
/// gets [`FsSink::for_any`]'s remembered-inode hard links.
pub(crate) fn populate_anyfs_from_source_at(
    dst_dev: &mut dyn crate::block::BlockDevice,
    dst: &mut crate::inspect::AnyFs,
    at_path: &str,
    source: &Source,
) -> Result<()> {
    let base = at_path.trim_end_matches('/');
    let mut fs_sink = FsSink::for_any(dst, dst_dev).lossy();
    if base.is_empty() {
        return walk_source_into_sink(source, &mut fs_sink);
    }
    let mut sink = RebasedSink {
        inner: &mut fs_sink,
        base: base.to_string(),
    };
    walk_source_into_sink(source, &mut sink)
}

/// A sink adapter that prefixes every path (targets of hard links
/// included — they are destination-absolute) with `base`.
struct RebasedSink<'a> {
    inner: &'a mut dyn RepackSink,
    base: String,
}

impl RebasedSink<'_> {
    fn at(&self, path: &str) -> String {
        let rel = path.trim_start_matches('/');
        if rel.is_empty() {
            self.base.clone()
        } else {
            format!("{}/{rel}", self.base)
        }
    }
}

impl RepackSink for RebasedSink<'_> {
    fn put_dir(&mut self, path: &str, meta: RepackMeta, xattrs: &[XattrPair]) -> Result<()> {
        self.inner.put_dir(&self.at(path), meta, xattrs)
    }
    fn put_file(
        &mut self,
        path: &str,
        body: &mut dyn Read,
        len: u64,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()> {
        self.inner.put_file(&self.at(path), body, len, meta, xattrs)
    }
    fn put_symlink(
        &mut self,
        path: &str,
        target: &str,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()> {
        // The target is the link's own text, not a destination path.
        self.inner.put_symlink(&self.at(path), target, meta, xattrs)
    }
    fn put_symlink_raw(
        &mut self,
        path: &str,
        target: &[u8],
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()> {
        self.inner
            .put_symlink_raw(&self.at(path), target, meta, xattrs)
    }
    fn put_device(
        &mut self,
        path: &str,
        kind: DeviceKind,
        major: u32,
        minor: u32,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()> {
        self.inner
            .put_device(&self.at(path), kind, major, minor, meta, xattrs)
    }
    fn put_hardlink(
        &mut self,
        path: &str,
        target: &str,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<bool> {
        self.inner
            .put_hardlink(&self.at(path), &self.at(target), meta, xattrs)
    }
    fn materialise_copy(
        &mut self,
        path: &str,
        target: &str,
        meta: RepackMeta,
        xattrs: &[XattrPair],
    ) -> Result<()> {
        self.inner
            .materialise_copy(&self.at(path), &self.at(target), meta, xattrs)
    }
    fn update_dir(&mut self, path: &str, meta: RepackMeta, xattrs: &[XattrPair]) -> Result<()> {
        self.inner.update_dir(&self.at(path), meta, xattrs)
    }
    fn remove_existing(&mut self, path: &str) -> Result<()> {
        self.inner.remove_existing(&self.at(path))
    }
    fn reads_bodies(&self) -> bool {
        self.inner.reads_bodies()
    }
    fn finish(&mut self) -> Result<()> {
        self.inner.finish()
    }
}

/// Convert host `Metadata` into a public [`crate::fs::FileMeta`], preserving
/// mode / uid / gid / mtime / atime / ctime. Shared with the shell's
/// `put` (`AnyFs::add_file` / `add_dir_tree`) so an interactively-added file
/// keeps its host timestamps and ownership, exactly like a `build`/`create`.
pub(crate) fn host_meta_to_fs(meta: &std::fs::Metadata) -> crate::fs::FileMeta {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    #[cfg(unix)]
    {
        crate::fs::FileMeta {
            mode: (meta.mode() & 0o7777) as u16,
            uid: meta.uid(),
            gid: meta.gid(),
            mtime: meta.mtime() as u32,
            atime: meta.atime() as u32,
            ctime: meta.ctime() as u32,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        crate::fs::FileMeta::default()
    }
}

/// Compute the minimum FAT32 byte capacity needed to fit `source`.
/// Bumps to the FAT32 cluster-count minimum + rounds up to a 512-byte
/// sector boundary. Shorthand for [`fat_min_bytes_for_source`] with
/// `"fat32"`.
#[cfg(feature = "fat")]
pub fn fat32_min_bytes_for_source(source: &Source) -> Result<u64> {
    fat_min_bytes_for_source(source, "fat32")
}

/// Compute the minimum byte capacity of FAT flavour `fs_type` (`"fat12"` /
/// `"fat16"` / `"fat32"`) needed to fit `source`. Bumps to that flavour's
/// cluster-count minimum + rounds up to a 512-byte sector boundary.
#[cfg(feature = "fat")]
pub fn fat_min_bytes_for_source(source: &Source, fs_type: &str) -> Result<u64> {
    let bytes = match source {
        Source::HostDir(p) => sum_host_dir_bytes(p)?,
        #[cfg(feature = "tar")]
        Source::TarArchive {
            path,
            codec: Some(algo),
        } => {
            let spec = path.to_string_lossy().into_owned();
            let index = build_tar_stream_index(&spec, *algo)?;
            let (sz, _, _, _, _, _) = size_from_tar_index(&index, fs_type)?;
            return Ok(sz);
        }
        #[cfg(not(feature = "tar"))]
        Source::TarArchive { .. } => return Err(tar_feature_missing()),
        #[cfg(feature = "tar")]
        Source::TarArchive { path, codec: None } => {
            let target = crate::inspect::Target::parse(&path.to_string_lossy());
            let mut sum = 0u64;
            crate::inspect::with_target_device_read_only(&target, |src_dev| {
                let mut src_fs =
                    crate::inspect::AnyFs::open_with_password(src_dev, target.password.as_deref())?;
                sum = sum_source_file_bytes(src_dev, &mut src_fs)?;
                Ok(())
            })?;
            sum
        }
        Source::Image(target) => {
            let mut sum = 0u64;
            crate::inspect::with_repack_source(target, |src_dev, _| {
                let mut src_fs =
                    crate::inspect::AnyFs::open_with_password(src_dev, target.password.as_deref())?;
                sum = sum_source_file_bytes(src_dev, &mut src_fs)?;
                Ok(())
            })?;
            sum
        }
        Source::Layered(layers) => {
            // Sum from the in-memory model — no tempfile, no body reads.
            let model = crate::merge::MergeModel::build(layers)?;
            // block_size doesn't affect the byte total; pass a sentinel.
            model.analysis(1024).total_file_bytes
        }
    };
    let needed = bytes
        .saturating_mul(2)
        .max(crate::fs::fat::min_volume_bytes(fs_type));
    Ok(needed.div_ceil(512) * 512)
}

#[cfg(feature = "fat")]
fn sum_host_dir_bytes(root: &Path) -> Result<u64> {
    let mut total = 0u64;
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let meta = entry.metadata()?;
            if meta.is_dir() {
                stack.push(entry.path());
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

/// Drive a BuildPlan from any source filesystem through the
/// [`crate::fs::Filesystem`] trait — no per-FS arms. Walks via
/// [`crate::fs::Filesystem::list`], using `DirEntry::size` for files
/// and [`crate::fs::Filesystem::read_symlink`] for each symlink's
/// target length (so the long-symlink branch fires only when needed).
#[cfg(feature = "ext")]
fn build_ext_plan_inner(
    src_dev: &mut dyn crate::block::BlockDevice,
    src_fs: &mut crate::inspect::AnyFs,
    plan: &mut crate::fs::ext::BuildPlan,
) -> Result<()> {
    build_ext_plan_through_trait(src_dev, src_fs, plan)
}

/// Public counterpart of `build_ext_plan_inner` for the binary
/// crate's `build_ext_plan`. Walks the source through the
/// [`crate::fs::Filesystem`] trait, no AnyFs match.
#[cfg(feature = "ext")]
pub fn build_ext_plan_through_trait(
    src_dev: &mut dyn crate::block::BlockDevice,
    src_fs: &mut crate::inspect::AnyFs,
    plan: &mut crate::fs::ext::BuildPlan,
) -> Result<()> {
    src_fs.as_filesystem_dyn(|fs| scan_into_build_plan(src_dev, fs, plan))
}

/// Filesystem-trait-driven recursive scan that fills a BuildPlan.
/// Same shape as the old per-FS walkers; symlink target length is
/// resolved via `Filesystem::read_symlink` (FSes that don't carry
/// symlinks return `Unsupported`, which gets degraded to "assume
/// long symlink — one block").
#[cfg(feature = "ext")]
pub(crate) fn scan_into_build_plan(
    dev: &mut dyn crate::block::BlockDevice,
    fs: &mut dyn crate::fs::Filesystem,
    plan: &mut crate::fs::ext::BuildPlan,
) -> Result<()> {
    use crate::fs::EntryKind;
    // Mirror the cycle/over-depth guard in `walk_anyfs`: this sizing
    // pre-pass walks the same untrusted source and must not loop forever
    // on a crafted directory cycle. Use the listing's inode directly
    // (no getattr here), plus a depth + entry-count ceiling backstop.
    let mut visited_dirs: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut entries_seen: u64 = 0;
    let mut stack: Vec<(std::path::PathBuf, usize)> = vec![(std::path::PathBuf::from("/"), 0)];
    while let Some((dir, depth)) = stack.pop() {
        // Same salvage rules as the copy walk, which reports what it
        // skips: an unlistable directory contributes nothing here either.
        let Ok(entries) = fs.list(dev, &dir) else {
            continue;
        };
        for e in entries {
            if e.name == "." || e.name == ".." {
                continue;
            }
            entries_seen += 1;
            if entries_seen > MAX_WALK_ENTRIES {
                return Err(crate::Error::InvalidImage(format!(
                    "source directory tree exceeds {MAX_WALK_ENTRIES} entries — refusing \
                     to walk a possibly cyclic image"
                )));
            }
            let child = dir.join(&e.name);
            match e.kind {
                EntryKind::Dir => {
                    if (e.inode != 0 && !visited_dirs.insert(e.inode)) || depth >= MAX_WALK_DEPTH {
                        continue;
                    }
                    plan.add_dir();
                    stack.push((child, depth + 1));
                }
                EntryKind::Regular => plan.add_file(e.size),
                EntryKind::Symlink => {
                    let len = fs
                        .read_symlink(dev, &child)
                        .map(|t| t.as_os_str().len())
                        .unwrap_or(usize::MAX);
                    plan.add_symlink(len);
                }
                EntryKind::Char | EntryKind::Block | EntryKind::Fifo | EntryKind::Socket => {
                    plan.add_device()
                }
                EntryKind::Unknown => {}
            }
        }
    }
    Ok(())
}

/// TarStreamIndex variant of [`walk_tar_for_plan`] — adds one entry
/// of each kind to the build plan for every record in the index.
#[cfg(all(feature = "ext", feature = "tar"))]
fn walk_tar_index_for_plan(
    index: &crate::fs::tar::TarStreamIndex,
    plan: &mut crate::fs::ext::BuildPlan,
) -> Result<()> {
    use crate::fs::tar::EntryKind as TarKind;
    let mut entries_seen: u64 = 0;
    for ix in index.entries() {
        check_entry_budget(&mut entries_seen)?;
        match ix.entry.kind {
            TarKind::Regular | TarKind::HardLink => plan.add_file(ix.entry.size),
            TarKind::Dir => plan.add_dir(),
            TarKind::Symlink => plan.add_symlink(
                ix.entry
                    .link_target
                    .as_deref()
                    .map(|s| s.len())
                    .unwrap_or(0),
            ),
            TarKind::CharDev | TarKind::BlockDev | TarKind::Fifo => plan.add_device(),
        }
    }
    Ok(())
}

// ----------------------------------------------------------------------
// Internal helpers (moved verbatim from src/bin/fstool/main.rs)
// ----------------------------------------------------------------------

/// Repack-source error for the four read-only FSes (xfs/exfat/hfs+/apfs)
/// — they're inspectable via ls/cat/info but not yet wired into the
/// FS-to-FS copy walkers.
/// If `path` looks like a compressed tar (`.tar.gz`, `.tar.zst`,
/// `.tar.xz`, `.tgz`, `.txz`, `.tar.lz4`, `.tar.lzma`, `.tar.lzo`),
/// return the codec to use; otherwise `None`. Used by repack to pick a
/// streaming compressor for the output file.
pub(crate) fn tar_output_codec(path: &std::path::Path) -> Option<crate::compression::Algo> {
    let s = path.to_string_lossy().to_ascii_lowercase();
    if s.ends_with(".tgz") {
        return Some(crate::compression::Algo::Gzip);
    }
    if s.ends_with(".txz") {
        return Some(crate::compression::Algo::Xz);
    }
    if !s.contains(".tar.") {
        // Bare `.gz` / `.zst` etc. without a `.tar.` prefix isn't tar.
        return None;
    }
    crate::compression::Algo::from_extension(path)
}

/// Single-pass walk that builds a [`TarStreamIndex`] for a compressed
/// tar source. Bodies are NOT consumed: the underlying reader skips
/// past each body's bytes during `next_entry`, so the only buffered
/// data is the per-entry metadata.
#[cfg(all(feature = "tar", any(feature = "ext", feature = "fat")))]
pub(crate) fn build_tar_stream_index(
    src: &str,
    algo: crate::compression::Algo,
) -> crate::Result<crate::fs::tar::TarStreamIndex> {
    let reader = open_tar_stream_reader(src, Some(algo))?;
    crate::fs::tar::TarStreamIndex::build_from(reader)
}

/// Aggregate the size-relevant counters from a built [`TarStreamIndex`]
/// and return `(size_estimate, files, dirs, symlinks, devices, bytes)`.
/// `target_lower` tunes the size estimate per destination FS.
#[cfg(all(feature = "tar", feature = "fat"))]
pub(crate) fn size_from_tar_index(
    index: &crate::fs::tar::TarStreamIndex,
    target_lower: &str,
) -> crate::Result<(u64, u64, u64, u64, u64, u64)> {
    use crate::fs::tar::EntryKind as TarKind;
    let mut files = 0u64;
    let mut dirs = 0u64;
    let mut symlinks = 0u64;
    let mut devices = 0u64;
    let mut bytes = 0u64;
    let mut entries_seen: u64 = 0;
    for ix in index.entries() {
        check_entry_budget(&mut entries_seen)?;
        match ix.entry.kind {
            TarKind::Regular => {
                files += 1;
                bytes += ix.entry.size;
            }
            TarKind::HardLink => {
                files += 1;
                bytes += ix.entry.size;
            }
            TarKind::Dir => dirs += 1,
            TarKind::Symlink => symlinks += 1,
            TarKind::CharDev | TarKind::BlockDev | TarKind::Fifo => devices += 1,
        }
    }
    let size_estimate = match target_lower {
        "ext2" | "ext3" | "ext4" => {
            // Conservative ext sizing: file bytes + dir/inode overhead.
            // We give 4 KiB per inode + 1 MiB structural pad; min 8 MiB.
            let inodes = files + dirs + symlinks + devices + 16;
            let raw = bytes + inodes * 4096 + 1024 * 1024;
            raw.max(8 * 1024 * 1024).div_ceil(4096) * 4096
        }
        "fat12" | "fat16" | "fat32" | "vfat" => {
            // Each FAT flavour has a floor cluster count; budget 1 KiB per
            // cluster for it. Double the byte total to leave room for
            // cluster fragmentation + FAT tables + dir entries.
            let needed = bytes
                .saturating_mul(2)
                .max(crate::fs::fat::min_volume_bytes(target_lower));
            needed.div_ceil(512) * 512
        }
        _ => bytes + 16 * 1024 * 1024,
    };
    Ok((size_estimate, files, dirs, symlinks, devices, bytes))
}

/// Open a (possibly codec-wrapped) tar archive as a streaming reader.
#[cfg(feature = "tar")]
pub(crate) fn open_tar_stream_reader(
    path: &str,
    algo: Option<crate::compression::Algo>,
) -> crate::Result<crate::fs::tar::TarStreamReader<Box<dyn std::io::Read>>> {
    // Strip a `:N` partition selector only when `N` is purely numeric —
    // a Windows path like `C:\foo\src.tar` must not be split at the
    // drive-letter colon. (Tar sources don't actually carry a partition
    // suffix; this is defensive parity with `Source::detect`.)
    let p = match path.rsplit_once(':') {
        Some((head, tail)) if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) => {
            std::path::Path::new(head)
        }
        _ => std::path::Path::new(path),
    };
    let file = std::fs::File::open(p)?;
    let buffered: Box<dyn std::io::Read> =
        Box::new(std::io::BufReader::with_capacity(64 * 1024, file));
    let inner: Box<dyn std::io::Read> = match algo {
        Some(a) => crate::compression::make_reader(a, buffered)?,
        None => buffered,
    };
    Ok(crate::fs::tar::TarStreamReader::new(inner))
}

/// Open the tar source (optionally codec-wrapped) and build a
/// random-access index over it. Shared entry point for the
/// streaming-tar inspector commands.
#[cfg(feature = "tar")]
pub fn open_tar_stream_index(
    image: &str,
    algo: Option<crate::compression::Algo>,
) -> crate::Result<crate::fs::tar::TarStreamIndex> {
    let reader = open_tar_stream_reader(image, algo)?;
    crate::fs::tar::TarStreamIndex::build_from(reader)
}

// ─── ext → ext (full metadata preservation) ─────────────────────────────

// ─── FAT32 → FAT32 ──────────────────────────────────────────────────────

// ─── ext → FAT32 (drops metadata FAT can't store) ───────────────────────

// ─── FAT32 → ext ────────────────────────────────────────────────────────

// ─── Tar → ext ──────────────────────────────────────────────────────────

// ─── Tar → FAT32 ────────────────────────────────────────────────────────

pub(crate) fn join_fs_path(parent: &str, leaf: &str) -> String {
    if parent.ends_with('/') {
        format!("{parent}{leaf}")
    } else {
        format!("{parent}/{leaf}")
    }
}

// ─── shrink sizing ───────────────────────────────────────────────────────

/// Sum the size of every regular file in the source filesystem — used
/// by FAT32 shrink sizing.
#[cfg(feature = "fat")]
pub(crate) fn sum_source_file_bytes(
    src_dev: &mut dyn crate::block::BlockDevice,
    src_fs: &mut crate::inspect::AnyFs,
) -> crate::Result<u64> {
    src_fs.total_file_bytes(src_dev)
}

#[cfg(test)]
mod progress_tests {
    use super::truncate_left;

    #[test]
    fn truncate_left_fits_returns_full() {
        assert_eq!(truncate_left("short.txt", 10), "short.txt");
        // Exactly the budget: no marker needed.
        assert_eq!(truncate_left("9chars.tx", 9), "9chars.tx");
    }

    #[test]
    fn truncate_left_keeps_trailing_filename() {
        // 20-byte path, budget 10 → "…" + 9 trailing chars.
        let p = "/var/log/path/to/deep/file.log";
        let out = truncate_left(p, 10);
        assert_eq!(out, "…/file.log");
        assert!(out.chars().count() <= 10);
    }

    #[test]
    fn truncate_left_zero_budget_empty() {
        assert_eq!(truncate_left("x", 0), "");
    }

    #[test]
    fn truncate_left_unicode_path() {
        // Multi-byte chars in the path: must split at a char boundary.
        let p = "/données/important/документ.txt";
        let out = truncate_left(p, 15);
        // First char should be the ellipsis, rest the trailing slice.
        assert!(out.starts_with('…'));
        assert!(out.chars().count() <= 15);
        // The filename suffix must survive.
        assert!(out.contains(".txt"));
    }
}

#[cfg(test)]
mod ticker_layout_tests {
    use super::Progress;

    fn make() -> Progress {
        let mut p = Progress::auto();
        p.is_tty = true;
        p.files = 42;
        p.last_path = "/very/deep/nested/dir/some-long-filename.bin".into();
        p
    }

    #[test]
    fn ticker_no_cols_keeps_full_path() {
        let p = make();
        let line = p.status_line(None);
        assert!(line.contains("/very/deep/nested/dir/some-long-filename.bin"));
    }

    #[test]
    fn ticker_narrow_pty_truncates_left() {
        let p = make();
        // 60-col terminal. "repack: " (8) + "42 files | " (11) + path budget = 60-1
        let line = p.status_line(Some(60));
        // Total visible (with "repack: " prefix and minus the 1-col cursor margin) must fit
        assert!(8 + line.chars().count() <= 60);
        // Left side trimmed → starts ".../some-long-filename.bin" suffix preserved.
        assert!(line.contains("filename.bin"));
        // Should contain the ellipsis marker introduced by truncate_left.
        assert!(line.contains('…'));
    }

    #[test]
    fn ticker_tight_pty_still_shows_basename_suffix() {
        let p = make();
        let line = p.status_line(Some(30));
        assert!(8 + line.chars().count() <= 30);
        // Even tight, the trailing characters survive (in particular `.bin`).
        assert!(line.contains(".bin"));
    }
}

#[cfg(test)]
mod salvage_tests {
    #[test]
    fn unreadable_scopes_are_independent_even_after_errors() {
        let _ = take_unreadable();
        super::unreadable("/outer", format_args!("test"), "skipping");
        let (_, paths) = super::collect_unreadable(|| {
            super::unreadable("/nested", format_args!("test"), "skipping");
            super::require_complete(|| Ok(()))?;
            Ok(())
        })
        .unwrap();
        assert_eq!(paths, ["/nested"]);
        let err = super::require_complete(|| {
            super::unreadable("/missing", format_args!("test"), "skipping");
            Ok(())
        })
        .unwrap_err();
        assert!(err.to_string().contains("/missing"));
        assert_eq!(take_unreadable(), ["/outer"]);
    }

    use super::{SalvageReader, take_unreadable};
    use std::io::Read;

    /// A body that fails mid-way still yields exactly its length — the
    /// good prefix, then zeros — and the path is reported once; so does
    /// one that ends short.
    #[test]
    fn salvage_reader_zero_fills_past_a_failure() {
        struct BadBlockAt10(usize);
        impl Read for BadBlockAt10 {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0 >= 10 {
                    return Err(std::io::Error::other("bad block"));
                }
                let n = buf.len().min(10 - self.0);
                buf[..n].fill(0xAB);
                self.0 += n;
                Ok(n)
            }
        }
        let _ = take_unreadable();
        let mut src = BadBlockAt10(0);
        let mut out = Vec::new();
        SalvageReader::new(&mut src, 25, "/f")
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out.len(), 25);
        assert!(out[..10].iter().all(|&b| b == 0xAB));
        assert!(out[10..].iter().all(|&b| b == 0));

        let mut short: &[u8] = b"abc";
        let mut out = Vec::new();
        SalvageReader::new(&mut short, 5, "/s")
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, b"abc\0\0");
        assert_eq!(take_unreadable(), ["/f", "/s"]);
    }
}

#[cfg(all(test, feature = "ext"))]
mod cycle_guard_tests {
    use super::scan_into_build_plan;
    use crate::block::MemoryBackend;
    use crate::fs::ext::{BuildPlan, FsKind};
    use crate::fs::{DirEntry, EntryKind, FileMeta, FileSource, Filesystem};
    use std::io::Read;
    use std::path::Path;

    /// Minimal in-memory `Filesystem` whose directory listing is driven
    /// by a closure `(path) -> entries`. Only `list` is exercised by
    /// `scan_into_build_plan`; every mutating method is unreachable here.
    struct ListFs<F: FnMut(&Path) -> Vec<DirEntry>> {
        list_fn: F,
    }

    impl<F: FnMut(&Path) -> Vec<DirEntry>> Filesystem for ListFs<F> {
        fn list(
            &mut self,
            _dev: &mut dyn crate::block::BlockDevice,
            path: &Path,
        ) -> crate::Result<Vec<DirEntry>> {
            Ok((self.list_fn)(path))
        }

        fn create_file(
            &mut self,
            _: &mut dyn crate::block::BlockDevice,
            _: &Path,
            _: FileSource,
            _: FileMeta,
        ) -> crate::Result<()> {
            unimplemented!()
        }
        fn create_dir(
            &mut self,
            _: &mut dyn crate::block::BlockDevice,
            _: &Path,
            _: FileMeta,
        ) -> crate::Result<()> {
            unimplemented!()
        }
        fn create_symlink(
            &mut self,
            _: &mut dyn crate::block::BlockDevice,
            _: &Path,
            _: &Path,
            _: FileMeta,
        ) -> crate::Result<()> {
            unimplemented!()
        }
        fn create_device(
            &mut self,
            _: &mut dyn crate::block::BlockDevice,
            _: &Path,
            _: crate::fs::DeviceKind,
            _: u32,
            _: u32,
            _: FileMeta,
        ) -> crate::Result<()> {
            unimplemented!()
        }
        fn remove(&mut self, _: &mut dyn crate::block::BlockDevice, _: &Path) -> crate::Result<()> {
            unimplemented!()
        }
        fn read_file<'a>(
            &'a mut self,
            _: &'a mut dyn crate::block::BlockDevice,
            _: &Path,
        ) -> crate::Result<Box<dyn Read + 'a>> {
            unimplemented!()
        }
        fn flush(&mut self, _: &mut dyn crate::block::BlockDevice) -> crate::Result<()> {
            unimplemented!()
        }
    }

    fn dir_entry(name: &str, inode: u32) -> DirEntry {
        DirEntry {
            name: name.to_string(),
            inode,
            kind: EntryKind::Dir,
            size: 0,
        }
    }

    /// A directory whose child re-uses an ancestor's inode (a cycle)
    /// must not be looped over: the scan skips the re-entry and finishes,
    /// like the copy walk, which reports it.
    #[test]
    fn scan_skips_inode_cycle() {
        let mut dev = MemoryBackend::new(1 << 20);
        // Every directory lists a single child "loop" pointing back at
        // the same inode 42 — a self-referential cycle.
        let mut fs = ListFs {
            list_fn: |_path: &Path| vec![dir_entry("loop", 42)],
        };
        let mut plan = BuildPlan::new(4096, FsKind::Ext4);
        scan_into_build_plan(&mut dev, &mut fs, &mut plan).unwrap();
    }

    /// Backends that report inode 0 (no per-path identity) can't be
    /// caught by the visited-set — the depth ceiling must still end an
    /// unbounded descent.
    #[test]
    fn scan_depth_caps_zero_inode_descent() {
        let mut dev = MemoryBackend::new(1 << 20);
        // Each directory has one child dir with inode 0 → infinite depth
        // without the depth cap.
        let mut fs = ListFs {
            list_fn: |_path: &Path| vec![dir_entry("deeper", 0)],
        };
        let mut plan = BuildPlan::new(4096, FsKind::Ext4);
        scan_into_build_plan(&mut dev, &mut fs, &mut plan).unwrap();
    }

    /// A finite, acyclic tree (distinct inodes, bounded depth) must
    /// complete cleanly — the guard must not reject valid sources.
    #[test]
    fn scan_accepts_finite_acyclic_tree() {
        let mut dev = MemoryBackend::new(1 << 20);
        // "/" → dir "a" (inode 2); "/a" → file "f"; everything else empty.
        let mut fs = ListFs {
            list_fn: |path: &Path| {
                if path == Path::new("/") {
                    vec![dir_entry("a", 2)]
                } else if path == Path::new("/a") {
                    vec![DirEntry {
                        name: "f".to_string(),
                        inode: 3,
                        kind: EntryKind::Regular,
                        size: 10,
                    }]
                } else {
                    vec![]
                }
            },
        };
        let mut plan = BuildPlan::new(4096, FsKind::Ext4);
        scan_into_build_plan(&mut dev, &mut fs, &mut plan)
            .expect("finite acyclic tree must scan cleanly");
    }

    /// A sink that never reads bodies must not make the walk open any
    /// file: `ListFs::read_file` panics if it is reached.
    #[test]
    fn walk_filesystem_skips_bodies_for_a_metadata_only_sink() {
        use super::walk_filesystem;
        use super::walk_test_support::RecordingSink;
        let mut dev = MemoryBackend::new(1 << 20);
        let mut fs = ListFs {
            list_fn: |path: &Path| {
                if path == Path::new("/") {
                    vec![DirEntry {
                        name: "f".to_string(),
                        inode: 3,
                        kind: EntryKind::Regular,
                        size: 10,
                    }]
                } else {
                    vec![]
                }
            },
        };
        let mut sink = RecordingSink::new(false);
        walk_filesystem(&mut fs, &mut dev, &mut sink).unwrap();
        assert_eq!(sink.log.len(), 1);
        assert!(sink.log[0].starts_with("file /f 10 "), "{:?}", sink.log);
    }
}

/// Shared fixtures for the walker tests here and in [`crate::merge`].
/// (Which of them a build uses depends on the backends compiled in.)
#[cfg(test)]
#[allow(dead_code)]
pub(crate) mod walk_test_support {
    use super::{RepackMeta, RepackSink};
    use crate::Result;
    use crate::block::{BlockDevice, MemoryBackend};
    use crate::fs::{DeviceKind, XattrPair};
    use std::io::{Read, Seek, SeekFrom, Write};

    /// A [`MemoryBackend`] that counts every read reaching the device.
    pub(crate) struct CountingDev {
        pub(crate) inner: MemoryBackend,
        pub(crate) reads: u64,
    }

    impl CountingDev {
        pub(crate) fn new(inner: MemoryBackend) -> Self {
            Self { inner, reads: 0 }
        }
    }

    impl Read for CountingDev {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reads += 1;
            self.inner.read(buf)
        }
    }

    impl Write for CountingDev {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.inner.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    impl Seek for CountingDev {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    impl BlockDevice for CountingDev {
        fn block_size(&self) -> u32 {
            self.inner.block_size()
        }
        fn total_size(&self) -> u64 {
            self.inner.total_size()
        }
        fn sync(&mut self) -> Result<()> {
            self.inner.sync()
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
            self.reads += 1;
            self.inner.read_at(offset, buf)
        }
        fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
            self.inner.write_at(offset, buf)
        }
    }

    /// A sink that records every call as one line — bodies included when
    /// `bodies` is set (and only then does it ask for them).
    pub(crate) struct RecordingSink {
        pub(crate) bodies: bool,
        pub(crate) log: Vec<String>,
    }

    impl RecordingSink {
        pub(crate) fn new(bodies: bool) -> Self {
            Self {
                bodies,
                log: Vec::new(),
            }
        }
    }

    fn fmt_meta(m: RepackMeta, x: &[XattrPair]) -> String {
        let x: Vec<String> = x
            .iter()
            .map(|p| format!("{}={:?}", p.name, p.value))
            .collect();
        format!(
            "{:o} {}:{} {}/{}/{} [{}]",
            m.mode,
            m.uid,
            m.gid,
            m.mtime,
            m.atime,
            m.ctime,
            x.join(",")
        )
    }

    impl RepackSink for RecordingSink {
        fn put_dir(&mut self, path: &str, meta: RepackMeta, x: &[XattrPair]) -> Result<()> {
            self.log.push(format!("dir {path} {}", fmt_meta(meta, x)));
            Ok(())
        }
        fn put_file(
            &mut self,
            path: &str,
            body: &mut dyn Read,
            len: u64,
            meta: RepackMeta,
            x: &[XattrPair],
        ) -> Result<()> {
            let mut line = format!("file {path} {len} {}", fmt_meta(meta, x));
            if self.bodies {
                let mut b = Vec::new();
                body.read_to_end(&mut b)?;
                line.push_str(&format!(" body={b:?}"));
            }
            self.log.push(line);
            Ok(())
        }
        fn put_symlink(
            &mut self,
            path: &str,
            target: &str,
            meta: RepackMeta,
            x: &[XattrPair],
        ) -> Result<()> {
            self.log
                .push(format!("symlink {path} -> {target} {}", fmt_meta(meta, x)));
            Ok(())
        }
        fn put_device(
            &mut self,
            path: &str,
            kind: DeviceKind,
            major: u32,
            minor: u32,
            meta: RepackMeta,
            x: &[XattrPair],
        ) -> Result<()> {
            self.log.push(format!(
                "dev {path} {kind:?} {major}:{minor} {}",
                fmt_meta(meta, x)
            ));
            Ok(())
        }
        fn put_hardlink(
            &mut self,
            path: &str,
            target: &str,
            meta: RepackMeta,
            x: &[XattrPair],
        ) -> Result<bool> {
            self.log
                .push(format!("link {path} => {target} {}", fmt_meta(meta, x)));
            Ok(true)
        }
        fn reads_bodies(&self) -> bool {
            self.bodies
        }
        fn finish(&mut self) -> Result<()> {
            Ok(())
        }
    }

    /// `log` with the recorded body bytes cut off each `file` line — what
    /// a metadata-only walk of the same source records.
    pub(crate) fn without_bodies(log: &[String]) -> Vec<String> {
        log.iter()
            .map(|l| match l.find(" body=") {
                Some(i) => l[..i].to_string(),
                None => l.clone(),
            })
            .collect()
    }
}

#[cfg(all(test, feature = "ext"))]
mod ext_walk_tests {
    use super::walk_test_support::{CountingDev, RecordingSink, without_bodies};
    use super::{walk_anyfs, walk_filesystem};
    use crate::block::MemoryBackend;
    use crate::fs::ext::{Ext, FormatOpts};
    use crate::fs::{FileMeta, Filesystem, XattrPair};
    use crate::inspect::AnyFs;
    use std::path::Path;

    const FILES: usize = 400;

    /// An ext2 volume with one wide directory (`/d`, `FILES` small
    /// files, one of them carrying an xattr), a nested directory, a
    /// symlink and a hard link — everything the walker branches on.
    fn wide_ext_image() -> MemoryBackend {
        let opts = FormatOpts {
            block_size: 1024,
            blocks_count: 8192,
            inodes_count: 1024,
            ..FormatOpts::default()
        };
        let mut dev = MemoryBackend::new(opts.blocks_count as u64 * opts.block_size as u64);
        let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
        let meta = |mode: u16| FileMeta {
            mode,
            uid: 1000,
            gid: 100,
            mtime: 1_700_000_000,
            atime: 1_700_000_001,
            ctime: 1_700_000_002,
        };
        let d = ext.add_dir_to(&mut dev, 2, b"d", meta(0o750)).unwrap();
        let mut first = 0;
        for i in 0..FILES {
            let body = format!("body of file {i}\n").into_bytes();
            let ino = ext
                .add_file_to_streaming(
                    &mut dev,
                    d,
                    format!("file_{i:04}").as_bytes(),
                    &mut body.as_slice(),
                    body.len() as u64,
                    meta(0o640),
                )
                .unwrap();
            if i == 0 {
                first = ino;
            }
        }
        ext.add_link_to(&mut dev, d, b"zz_link", first).unwrap();
        let sub = ext.add_dir_to(&mut dev, d, b"sub", meta(0o700)).unwrap();
        ext.add_symlink_to(&mut dev, sub, b"sym", b"../file_0001", meta(0o777))
            .unwrap();
        Filesystem::set_xattrs(
            &mut ext,
            &mut dev,
            Path::new("/d/file_0002"),
            &[XattrPair {
                name: "user.k".into(),
                value: b"v".to_vec(),
            }],
        )
        .unwrap();
        ext.flush(&mut dev).unwrap();
        dev
    }

    /// A copy of an ext volume into another carries what ext stores as
    /// bytes. A symlink target that is not UTF-8 arrived with U+FFFD in
    /// it, so the copy pointed elsewhere; and one attribute name that is
    /// not UTF-8 cost the entry every attribute it had. The target is
    /// copied as stored; the attribute, which no `XattrPair` can name,
    /// is copied under its lossy name beside the others, and reported.
    #[cfg(unix)]
    #[test]
    fn ext_to_ext_copy_keeps_non_utf8_symlink_targets_and_other_xattrs() {
        use crate::Result;
        use crate::block::BlockDevice as _;
        use crate::fs::DeviceKind;
        use crate::fs::ext::xattr::Xattr;
        use crate::repack::{FsSink, RepackMeta, RepackSink, take_unreadable};
        use std::io::Read;
        use std::os::unix::ffi::OsStrExt as _;
        let target: &[u8] = b"caf\xe9/\xff\xfe";
        let opts = FormatOpts {
            block_size: 1024,
            blocks_count: 8192,
            inodes_count: 1024,
            ..FormatOpts::default()
        };
        let size = opts.blocks_count as u64 * opts.block_size as u64;
        let meta = FileMeta::with_mode;
        let mut src_dev = MemoryBackend::new(size);
        let mut ext = Ext::format_with(&mut src_dev, &opts).unwrap();
        ext.add_symlink_to(&mut src_dev, 2, b"l", target, meta(0o777))
            .unwrap();
        let f = ext
            .add_file_to_streaming(&mut src_dev, 2, b"f", &mut &b"body"[..], 4, meta(0o644))
            .unwrap();
        let attrs = [
            Xattr::new("user.keep", b"kept".to_vec()),
            Xattr::new("user.zz", b"odd".to_vec()),
        ];
        ext.set_xattrs(&mut src_dev, f, &attrs).unwrap();
        // Make `user.zz` the name `user.z\xff` in the xattr block.
        let acl = ext.read_inode(&mut src_dev, f).unwrap().file_acl as u64;
        let bs = ext.layout.block_size as u64;
        let mut block = vec![0u8; bs as usize];
        src_dev.read_at(acl * bs, &mut block).unwrap();
        let at = block.windows(2).position(|w| w == b"zz").unwrap();
        block[at + 1] = 0xFF;
        src_dev.write_at(acl * bs, &block).unwrap();
        ext.flush(&mut src_dev).unwrap();

        let mut dst_dev = MemoryBackend::new(size);
        let mut dst = Ext::format_with(&mut dst_dev, &opts).unwrap();
        let _ = take_unreadable();
        {
            let mut src = AnyFs::open(&mut src_dev).unwrap();
            let mut sink = FsSink::new_ext(&mut dst, &mut dst_dev);
            walk_anyfs(&mut src, &mut src_dev, &mut sink).unwrap();
            sink.finish().unwrap();
        }
        assert_eq!(take_unreadable(), ["/f"]);

        let mut re = Ext::open(&mut dst_dev).unwrap();
        let l = re.path_to_inode(&mut dst_dev, "/l").unwrap();
        assert_eq!(re.read_symlink_target_raw(&mut dst_dev, l).unwrap(), target);
        let via_trait = re.read_symlink(&mut dst_dev, Path::new("/l")).unwrap();
        assert_eq!(via_trait.as_os_str().as_bytes(), target);
        let mut xs = re.list_xattrs(&mut dst_dev, Path::new("/f")).unwrap();
        xs.sort_by(|a, b| a.name.cmp(&b.name));
        let xs: Vec<(&str, &[u8])> = xs.iter().map(|x| (x.name.as_str(), &x.value[..])).collect();
        assert_eq!(
            xs,
            [("user.keep", &b"kept"[..]), ("user.z\u{FFFD}", b"odd")]
        );

        // The trait-driven walk hands a sink the same target bytes.
        struct Targets(Vec<Vec<u8>>);
        impl RepackSink for Targets {
            fn put_dir(&mut self, _: &str, _: RepackMeta, _: &[XattrPair]) -> Result<()> {
                Ok(())
            }
            fn put_file(
                &mut self,
                _: &str,
                _: &mut dyn Read,
                _: u64,
                _: RepackMeta,
                _: &[XattrPair],
            ) -> Result<()> {
                Ok(())
            }
            fn put_symlink(
                &mut self,
                _: &str,
                _: &str,
                _: RepackMeta,
                _: &[XattrPair],
            ) -> Result<()> {
                panic!("the walk must hand over the target as bytes")
            }
            fn put_symlink_raw(
                &mut self,
                _: &str,
                target: &[u8],
                _: RepackMeta,
                _: &[XattrPair],
            ) -> Result<()> {
                self.0.push(target.to_vec());
                Ok(())
            }
            fn put_device(
                &mut self,
                _: &str,
                _: DeviceKind,
                _: u32,
                _: u32,
                _: RepackMeta,
                _: &[XattrPair],
            ) -> Result<()> {
                Ok(())
            }
            fn put_hardlink(
                &mut self,
                _: &str,
                _: &str,
                _: RepackMeta,
                _: &[XattrPair],
            ) -> Result<bool> {
                Ok(true)
            }
            fn finish(&mut self) -> Result<()> {
                Ok(())
            }
        }
        let mut seen = Targets(Vec::new());
        walk_filesystem(&mut re, &mut dst_dev, &mut seen).unwrap();
        assert_eq!(seen.0, [target]);

        // A sink without `put_symlink_raw` gets the lossy text it always
        // got.
        let mut rec = RecordingSink::new(false);
        walk_filesystem(&mut re, &mut dst_dev, &mut rec).unwrap();
        let want = format!("symlink /l -> {} ", String::from_utf8_lossy(target));
        assert!(
            rec.log.iter().any(|l| l.starts_with(&want)),
            "{:?}",
            rec.log
        );
    }

    /// The image walk addresses an ext source by the inode numbers its
    /// listing returned instead of re-resolving every path from the root
    /// (three times per entry, each a linear scan of the parent
    /// directory): the same entries, metadata, xattrs and bodies come out,
    /// for a fraction of the device reads.
    #[test]
    fn ext_walk_by_inode_matches_path_walk_with_far_fewer_reads() {
        let mem = wide_ext_image();

        // Baseline: the trait-driven walk, path-addressed throughout.
        let mut dev = CountingDev::new(mem.clone());
        let mut ext = Ext::open(&mut dev).unwrap();
        dev.reads = 0;
        let mut by_path = RecordingSink::new(true);
        walk_filesystem(&mut ext, &mut dev, &mut by_path).unwrap();
        let path_reads = dev.reads;

        let mut dev = CountingDev::new(mem);
        let mut fs = AnyFs::open(&mut dev).unwrap();
        assert!(matches!(fs, AnyFs::Ext(_)));
        dev.reads = 0;
        let mut by_inode = RecordingSink::new(true);
        walk_anyfs(&mut fs, &mut dev, &mut by_inode).unwrap();
        let inode_reads = dev.reads;

        assert_eq!(by_inode.log, by_path.log);
        // Sanity: the walk saw the whole tree.
        assert!(by_inode.log.len() > FILES);
        assert!(by_inode.log.iter().any(|l| l.contains("user.k")));
        assert!(
            by_inode
                .log
                .iter()
                .any(|l| l.starts_with("link /d/zz_link"))
        );
        assert!(
            by_inode
                .log
                .iter()
                .any(|l| l.starts_with("symlink /d/sub/sym -> ../file_0001"))
        );
        assert!(
            inode_reads * 3 < path_reads,
            "inode walk read {inode_reads} times, path walk {path_reads}"
        );
    }

    /// Device wrapper whose read-byte counter is shared, so a test can
    /// sample it while a sink holds the device.
    struct SharedReads {
        inner: MemoryBackend,
        read_bytes: std::sync::Arc<std::sync::atomic::AtomicU64>,
    }

    impl std::io::Read for SharedReads {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.read_bytes
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
            Ok(n)
        }
    }

    impl std::io::Write for SharedReads {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.inner.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    impl std::io::Seek for SharedReads {
        fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    impl crate::block::BlockDevice for SharedReads {
        fn block_size(&self) -> u32 {
            self.inner.block_size()
        }
        fn total_size(&self) -> u64 {
            self.inner.total_size()
        }
        fn zero_range(&mut self, offset: u64, len: u64) -> crate::Result<()> {
            self.inner.zero_range(offset, len)
        }
        fn sync(&mut self) -> crate::Result<()> {
            self.inner.sync()
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> crate::Result<()> {
            self.read_bytes
                .fetch_add(buf.len() as u64, std::sync::atomic::Ordering::Relaxed);
            self.inner.read_at(offset, buf)
        }
        fn write_at(&mut self, offset: u64, buf: &[u8]) -> crate::Result<()> {
            self.inner.write_at(offset, buf)
        }
    }

    /// Hard links through an ext [`super::FsSink`] to entries it created
    /// link the remembered inode: no scan of the target's (wide)
    /// directory per link, which made N links O(N × dir size) in reads
    /// once the directory had landed on the device. A path removed via
    /// `remove_existing` is forgotten.
    #[test]
    fn fs_sink_hardlinks_skip_target_lookups() {
        use super::{FsSink, RepackMeta, RepackSink};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};

        let opts = FormatOpts {
            block_size: 1024,
            blocks_count: 16384,
            inodes_count: 8192,
            ..FormatOpts::default()
        };
        let counter = Arc::new(AtomicU64::new(0));
        let mut dev = SharedReads {
            inner: MemoryBackend::new(opts.blocks_count as u64 * opts.block_size as u64),
            read_bytes: counter.clone(),
        };
        let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
        let meta = RepackMeta {
            mode: 0o644,
            uid: 1,
            gid: 2,
            mtime: 1_700_000_000,
            atime: 1_700_000_000,
            ctime: 1_700_000_000,
        };
        let n = 4000usize;
        let link_bytes;
        {
            let mut sink = FsSink::new_ext(&mut ext, &mut dev);
            sink.put_dir(
                "/w",
                RepackMeta {
                    mode: 0o755,
                    ..meta
                },
                &[],
            )
            .unwrap();
            for i in 0..n {
                sink.put_file(&format!("/w/f{i:05}"), &mut std::io::empty(), 0, meta, &[])
                    .unwrap();
            }
            // Land everything on the device: from here a scan of `/w`
            // (~63 blocks) reads it back.
            sink.finish().unwrap();
            let before = counter.load(Ordering::Relaxed);
            for i in 0..n {
                let linked = sink
                    .put_hardlink(&format!("/w/h{i:05}"), &format!("/w/f{i:05}"), meta, &[])
                    .unwrap();
                assert!(linked);
            }
            link_bytes = counter.load(Ordering::Relaxed) - before;

            sink.put_file("/w/gone", &mut std::io::empty(), 0, meta, &[])
                .unwrap();
            sink.remove_existing("/w/gone").unwrap();
            assert!(
                sink.put_hardlink("/w/dangling", "/w/gone", meta, &[])
                    .is_err()
            );
            sink.finish().unwrap();
        }
        // A scan per link averages ~30 blocks here (~120 MiB in all).
        // Allow three cold 1 KiB blocks per link (inode table, bitmaps,
        // block map) — still ~10x under the scans.
        assert!(
            link_bytes <= 3 * 1024 * n as u64,
            "{link_bytes} bytes read making {n} hard links"
        );

        let mut dev = dev.inner;
        let mut re = Ext::open(&mut dev).unwrap();
        let w = re.path_to_inode(&mut dev, "/w").unwrap();
        assert_eq!(re.list_inode(&mut dev, w).unwrap().len(), 2 * n + 2);
        for i in [0, 1, n / 2, n - 1] {
            let f = re
                .getattr(&mut dev, Path::new(&format!("/w/f{i:05}")))
                .unwrap();
            let h = re
                .getattr(&mut dev, Path::new(&format!("/w/h{i:05}")))
                .unwrap();
            assert_eq!(f.inode, h.inode);
            assert_eq!((f.nlink, h.nlink), (2, 2));
        }
    }

    /// Writing entries through [`super::FsSink`] into an ext destination
    /// resolves each entry's parent path — and, for xattrs and directory
    /// metadata, the entry's own path — from the root. Every resolution
    /// that crossed a wide directory used to re-scan it (from the device,
    /// on an existing image), so adding N entries cost O(N × dir size).
    /// The ext driver now caches resolved directories and the entry just
    /// created: thousands of entries cost a near-constant number of
    /// device reads, and land exactly as before.
    #[test]
    fn fs_sink_into_wide_ext_dir_reads_near_linear() {
        use super::{FsSink, RepackMeta, RepackSink};
        use crate::block::test_util::Counting;

        // An existing image with a 2000-entry directory.
        let opts = FormatOpts {
            block_size: 1024,
            blocks_count: 16384,
            inodes_count: 8192,
            ..FormatOpts::default()
        };
        let mut mem = MemoryBackend::new(opts.blocks_count as u64 * opts.block_size as u64);
        let mut ext = Ext::format_with(&mut mem, &opts).unwrap();
        let d = ext
            .add_dir_to(&mut mem, 2, b"d", FileMeta::with_mode(0o755))
            .unwrap();
        for i in 0..2000 {
            ext.add_file_to_streaming(
                &mut mem,
                d,
                format!("existing-{i:05}").as_bytes(),
                &mut std::io::empty(),
                0,
                FileMeta::with_mode(0o644),
            )
            .unwrap();
        }
        ext.flush(&mut mem).unwrap();

        let mut dev = Counting::new(mem);
        let mut ext = Ext::open(&mut dev).unwrap();
        dev.reset();
        let meta = RepackMeta {
            mode: 0o640,
            uid: 7,
            gid: 8,
            mtime: 1_700_000_000,
            atime: 1_700_000_001,
            ctime: 1_700_000_002,
        };
        let x = [XattrPair {
            name: "user.k".into(),
            value: b"v".to_vec(),
        }];
        {
            let mut sink = FsSink::new(&mut ext, &mut dev);
            // A new wide directory under the existing one...
            sink.put_dir("/d/new", meta, &x).unwrap();
            for i in 0..2000 {
                let p = format!("/d/new/f{i:05}");
                sink.put_file(&p, &mut std::io::empty(), 0, meta, &x)
                    .unwrap();
            }
            // ...many small subdirectories of the existing wide one...
            for i in 0..300 {
                let s = format!("/d/s{i:04}");
                sink.put_dir(&s, meta, &[]).unwrap();
                sink.put_symlink(&format!("{s}/l"), "../existing-00001", meta, &x)
                    .unwrap();
            }
            // ...and a late metadata update of a directory made earlier.
            sink.update_dir("/d/new", meta, &[]).unwrap();
        }
        // `/d` alone is ~50 blocks: one scan of it per entry would read
        // well over 100 MiB here. Each create still reads a block or so
        // (inode table, bitmaps) the first time it touches it: ~1.6 MiB.
        assert!(
            dev.read_bytes <= 4 * 1024 * 1024,
            "{} bytes read writing 2600 entries",
            dev.read_bytes
        );
        ext.flush(&mut dev).unwrap();

        let mut dev = dev.inner;
        let mut re = Ext::open(&mut dev).unwrap();
        let new = re.path_to_inode(&mut dev, "/d/new").unwrap();
        assert_eq!(re.list_inode(&mut dev, new).unwrap().len(), 2000 + 2);
        let attrs = re.getattr(&mut dev, Path::new("/d/new/f01999")).unwrap();
        assert_eq!((attrs.mode, attrs.uid, attrs.gid), (0o640, 7, 8));
        let xs = re
            .list_xattrs(&mut dev, Path::new("/d/new/f00000"))
            .unwrap();
        assert!(xs.iter().any(|a| a.name == "user.k" && a.value == b"v"));
        let target = re.read_symlink(&mut dev, Path::new("/d/s0299/l")).unwrap();
        assert_eq!(target, Path::new("../existing-00001"));
        let d = re.path_to_inode(&mut dev, "/d").unwrap();
        assert_eq!(re.list_inode(&mut dev, d).unwrap().len(), 2000 + 301 + 2);
    }

    /// Repacking an image full of hard links into an ext destination held
    /// as an [`AnyFs`] goes through [`super::FsSink::for_any`], which picks
    /// the ext sink: every link lands on its target's inode (same inode,
    /// right link count after reopen), and links to entries the sink made
    /// skip the target's directory scan.
    #[test]
    fn anyfs_ext_repack_keeps_hard_links() {
        use super::{FsSink, RepackMeta, RepackSink};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};

        let opts = FormatOpts {
            block_size: 1024,
            blocks_count: 16384,
            inodes_count: 8192,
            ..FormatOpts::default()
        };
        let size = opts.blocks_count as u64 * opts.block_size as u64;
        let meta = RepackMeta {
            mode: 0o644,
            uid: 1,
            gid: 2,
            mtime: 1_700_000_000,
            atime: 1_700_000_000,
            ctime: 1_700_000_000,
        };
        let n = 1500usize;

        // Source: `/w` holds n small files, each with one hard link.
        let mut src_dev = MemoryBackend::new(size);
        {
            let mut src = Ext::format_with(&mut src_dev, &opts).unwrap();
            let mut sink = FsSink::new_ext(&mut src, &mut src_dev);
            sink.put_dir(
                "/w",
                RepackMeta {
                    mode: 0o755,
                    ..meta
                },
                &[],
            )
            .unwrap();
            for i in 0..n {
                let body = format!("body {i}");
                sink.put_file(
                    &format!("/w/f{i:05}"),
                    &mut body.as_bytes(),
                    body.len() as u64,
                    meta,
                    &[],
                )
                .unwrap();
                assert!(
                    sink.put_hardlink(&format!("/w/h{i:05}"), &format!("/w/f{i:05}"), meta, &[])
                        .unwrap()
                );
            }
            sink.finish().unwrap();
        }
        let mut src_fs = AnyFs::open(&mut src_dev).unwrap();

        // Destination: a fresh ext opened as an `AnyFs`.
        let counter = Arc::new(AtomicU64::new(0));
        let mut dev = SharedReads {
            inner: MemoryBackend::new(size),
            read_bytes: counter.clone(),
        };
        Ext::format_with(&mut dev, &opts)
            .unwrap()
            .flush(&mut dev)
            .unwrap();
        let mut dst_fs = AnyFs::open(&mut dev).unwrap();
        assert!(matches!(dst_fs, AnyFs::Ext(_)));
        let extra_bytes;
        {
            let mut sink = FsSink::for_any(&mut dst_fs, &mut dev).lossy();
            walk_anyfs(&mut src_fs, &mut src_dev, &mut sink).unwrap();
            // With `/w` landed on the device, one more link per file
            // through the same sink reads no directory: `for_any` chose
            // the remembered-inode ext path.
            sink.finish().unwrap();
            let before = counter.load(Ordering::Relaxed);
            for i in 0..n {
                assert!(
                    sink.put_hardlink(&format!("/w/x{i:05}"), &format!("/w/f{i:05}"), meta, &[])
                        .unwrap()
                );
            }
            extra_bytes = counter.load(Ordering::Relaxed) - before;
            sink.finish().unwrap();
        }
        // A scan of `/w` (~70 blocks by the end) per link would read
        // tens of MiB; allow three cold 1 KiB blocks per link.
        assert!(
            extra_bytes <= 3 * 1024 * n as u64,
            "{extra_bytes} bytes read making {n} hard links"
        );
        drop(dst_fs);

        let mut dev = dev.inner;
        let mut re = Ext::open(&mut dev).unwrap();
        let w = re.path_to_inode(&mut dev, "/w").unwrap();
        assert_eq!(re.list_inode(&mut dev, w).unwrap().len(), 3 * n + 2);
        let mut inodes = std::collections::HashSet::new();
        for i in 0..n {
            let f = re
                .getattr(&mut dev, Path::new(&format!("/w/f{i:05}")))
                .unwrap();
            let h = re
                .getattr(&mut dev, Path::new(&format!("/w/h{i:05}")))
                .unwrap();
            let x = re
                .getattr(&mut dev, Path::new(&format!("/w/x{i:05}")))
                .unwrap();
            assert_eq!((f.inode, f.inode), (h.inode, x.inode), "links of f{i:05}");
            assert_eq!((f.nlink, h.nlink, x.nlink), (3, 3, 3));
            assert!(inodes.insert(f.inode), "f{i:05} shares an inode");
        }
        for i in [0, n / 2, n - 1] {
            let mut body = Vec::new();
            std::io::Read::read_to_end(
                &mut re
                    .read_file(&mut dev, Path::new(&format!("/w/h{i:05}")))
                    .unwrap(),
                &mut body,
            )
            .unwrap();
            assert_eq!(body, format!("body {i}").as_bytes());
        }
    }

    /// `AnyFs::add_dir_tree` into an ext image keeps host hard links as
    /// hard links (it populates through [`super::FsSink::for_any`]).
    #[cfg(unix)]
    #[test]
    fn anyfs_ext_add_dir_tree_keeps_hard_links() {
        let host = tempfile::tempdir().unwrap();
        let n = 200usize;
        for i in 0..n {
            let f = host.path().join(format!("f{i:04}"));
            std::fs::write(&f, format!("data {i}")).unwrap();
            std::fs::hard_link(&f, host.path().join(format!("h{i:04}"))).unwrap();
        }
        let opts = FormatOpts {
            block_size: 1024,
            blocks_count: 8192,
            inodes_count: 1024,
            ..FormatOpts::default()
        };
        let mut dev = MemoryBackend::new(opts.blocks_count as u64 * opts.block_size as u64);
        Ext::format_with(&mut dev, &opts)
            .unwrap()
            .flush(&mut dev)
            .unwrap();
        {
            let mut fs = AnyFs::open(&mut dev).unwrap();
            fs.add_dir_tree(&mut dev, "/t", host.path()).unwrap();
            fs.flush(&mut dev).unwrap();
        }
        let mut re = Ext::open(&mut dev).unwrap();
        let t = re.path_to_inode(&mut dev, "/t").unwrap();
        assert_eq!(re.list_inode(&mut dev, t).unwrap().len(), 2 * n + 2);
        for i in 0..n {
            let f = re
                .getattr(&mut dev, Path::new(&format!("/t/f{i:04}")))
                .unwrap();
            let h = re
                .getattr(&mut dev, Path::new(&format!("/t/h{i:04}")))
                .unwrap();
            assert_eq!(f.inode, h.inode, "f{i:04}");
            assert_eq!((f.nlink, h.nlink), (2, 2));
        }
    }

    /// A sink that never reads bodies (sizing / analysis) makes the walk
    /// skip opening each file: same entries and lengths, and at least one
    /// read fewer per file than a body-reading walk.
    #[test]
    fn metadata_only_sink_skips_file_bodies() {
        let mem = wide_ext_image();
        let walk = |bodies: bool| {
            let mut dev = CountingDev::new(mem.clone());
            let mut fs = AnyFs::open(&mut dev).unwrap();
            dev.reads = 0;
            let mut sink = RecordingSink::new(bodies);
            walk_anyfs(&mut fs, &mut dev, &mut sink).unwrap();
            (sink.log, dev.reads)
        };
        let (with_bodies, body_reads) = walk(true);
        let (meta_only, meta_reads) = walk(false);
        assert_eq!(meta_only, without_bodies(&with_bodies));
        assert!(
            meta_reads + FILES as u64 <= body_reads,
            "metadata-only walk read {meta_reads} times, body walk {body_reads}"
        );
    }
}
