//! Layered source merging with whiteout / opaque-dir semantics.
//!
//! Folds `Source::Layered(Vec<Source>)` into an **in-memory metadata-only
//! model** (`MergeModel`) and drives the destination directly from it — no
//! temp file, no buffered file bodies. RAM stays bounded by metadata
//! regardless of how large the layered contents are.
//!
//! Two passes:
//!
//! 1. **Pass 1 — build the model.** Walk every layer forward (tar via
//!    [`crate::fs::tar::TarStreamIndex`] / host dirs via `read_dir`)
//!    recording each surviving entry's kind / mode / uid / gid / mtime /
//!    xattrs / symlink target / device numbers and a `BodyRef` pointing at
//!    where the bytes live (a host path, or a (layer, body_offset, size)
//!    tuple inside a tar). Apply whiteouts (`.wh.<name>` → delete subtree)
//!    and opaque-dir markers (`.wh..wh..opq` → drop lower-layer children
//!    at this dir). Synthesize missing ancestor directories at the end.
//!
//! 2. **Pass 2 — emit through a [`crate::repack::RepackSink`].** First every directory
//!    (sorted, so parents precede children); then, for each layer in order,
//!    read its files **forward, in the order they appear in that source**
//!    — tar layers stream through a `TarStreamReader`, matching the winner
//!    entry by body offset; host-layer files are opened directly (no
//!    ordering constraint). Finally symlinks and device nodes from the
//!    model. Each tar layer is decompressed at most twice in total (once
//!    for the index in pass 1, once for body streaming in pass 2).
//!
//! Two tombstone conventions are supported:
//!
//! - **Tar-OCI** (the canonical container-image convention):
//!     - `.wh.<name>` in directory D → delete `D/<name>` (including subtree).
//!     - `.wh..wh..opq` in directory D → drop everything previously
//!       contributed to `D/*`; this layer's own children of D survive.
//! - **OverlayFS native:** char device with major=0, minor=0 → delete;
//!   `trusted.overlay.opaque=y` or `user.overlay.opaque=y` in tar PAX metadata → opaque.
//!
//! Layering is bottom→top: the first source is the base, later sources
//! override files of the same path and apply tombstones to the running
//! merge. Tombstone entries themselves never reach the destination.
//!
//! Hard links from tar and host-dir layers are preserved: the model
//! records the first occurrence's body and emits subsequent links via
//! `put_hardlink`, falling back to `materialise_copy` on destinations that
//! can't represent links (FAT/exFAT). Image-source layers remain
//! unsupported (use tar or host-dir layers).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::Result;
use crate::block::BlockDevice;
use crate::fs::EntryKind;
use crate::repack::Source;

/// One node in the merged tree.
#[derive(Clone)]
pub(crate) struct Node {
    pub(crate) kind: EntryKind,
    pub(crate) mode: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mtime: i64,
    pub(crate) dev_major: u32,
    pub(crate) dev_minor: u32,
    /// Symlink target (only for `EntryKind::Symlink`).
    pub(crate) target: Option<PathBuf>,
    /// Carried through to the destination sink. Tar xattrs are picked up
    /// here so they survive the merge.
    pub(crate) xattrs: Vec<(String, Vec<u8>)>,
    /// Where the file body lives, if applicable.
    pub(crate) body: BodyRef,
}

/// Locator for a regular file's bytes during pass 2.
#[derive(Clone)]
pub(crate) enum BodyRef {
    /// No body (directories, symlinks, devices).
    None,
    /// Zero-length regular file — emit an empty body.
    Empty,
    /// Host filesystem path; opened directly during pass 2.
    Host(PathBuf),
    /// A tar entry inside `layers[layer]`. Matched in pass 2 by body offset
    /// to disambiguate duplicate paths within a layer (last write wins).
    #[cfg(feature = "tar")]
    Tar {
        layer: usize,
        body_offset: u64,
        size: u64,
    },
    /// Hard link to another file in the merged tree. Emitted in pass 2
    /// after every regular file has been written so the target exists.
    /// Falls back to `materialise_copy` when the destination FS can't
    /// represent links.
    HardLink(PathBuf),
}

/// Running state of the merge. Public surface is small: build, analyse,
/// walk into a sink. Construction is private to this module.
pub struct MergeModel {
    // Until the last layer is applied, every hard link shares the node
    // that held its data at link time, independent of later path changes.
    nodes: BTreeMap<PathBuf, Arc<Node>>,
}

impl MergeModel {
    fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
        }
    }

    /// Build the merged model by folding `layers` bottom→top. No file body
    /// is ever read — only metadata. RAM stays bounded by tree size.
    pub fn build(layers: &[Source]) -> Result<Self> {
        let mut model = Self::new();
        let mut layer_idx = 0usize;
        for layer in layers {
            apply_layer(layer, &mut model, &mut layer_idx)?;
        }
        model.synthesize_parents();
        // Choose one surviving name per file to receive its bytes. Use
        // pointer identity only while the first Arc is retained in nodes.
        let mut names = HashMap::new();
        for (path, node) in &mut model.nodes {
            if Arc::strong_count(node) > 1 {
                match names.entry(Arc::as_ptr(node)) {
                    std::collections::hash_map::Entry::Vacant(e) => {
                        e.insert(path.clone());
                    }
                    std::collections::hash_map::Entry::Occupied(e) => {
                        Arc::make_mut(node).body = BodyRef::HardLink(e.get().clone());
                    }
                }
            }
        }
        Ok(model)
    }

    /// The layers in model order, with any nested [`Source::Layered`]
    /// expanded in place — the same numbering `build` assigns, so the
    /// per-layer tar walk in [`Self::walk_into_sink`] lines up with the
    /// `layer` index stored on each tar body. Only the tar walk needs
    /// it; without that backend no tar layer can reach the model.
    #[cfg(feature = "tar")]
    fn flatten_layers<'a>(layers: &'a [Source], out: &mut Vec<&'a Source>) {
        for layer in layers {
            match layer {
                Source::Layered(nested) => Self::flatten_layers(nested, out),
                other => out.push(other),
            }
        }
    }

    /// Every strict descendant of `path` in the model. `Path` orders
    /// component-wise, so a path's descendants form one contiguous run of
    /// keys right after it (`/a/x` < `/a/y/z` < `/a-b`): a range scan
    /// touches only the subtree, where a whole-map `retain` costs O(model)
    /// per whiteout — O(N·W) for a layer that deletes W paths.
    fn descendants(&self, path: &Path) -> Vec<PathBuf> {
        use std::ops::Bound;
        self.nodes
            .range::<Path, _>((Bound::Excluded(path), Bound::Unbounded))
            .map(|(k, _)| k)
            .take_while(|k| k.starts_with(path))
            .cloned()
            .collect()
    }

    /// Drop `path` and every descendant. Used by tombstone application.
    fn remove_subtree(&mut self, path: &Path) {
        self.make_opaque(path);
        self.nodes.remove(path);
    }

    /// Drop every descendant of `path` but keep `path` itself.
    fn make_opaque(&mut self, path: &Path) {
        for k in self.descendants(path) {
            self.nodes.remove(&k);
        }
    }

    fn insert(&mut self, path: PathBuf, node: Arc<Node>) {
        // The old directory might be implicit (a tar can omit its
        // directory records). Replacing it hides all its children.
        if !matches!(node.kind, EntryKind::Dir) {
            self.make_opaque(&path);
        }
        self.nodes.insert(path, node);
    }

    /// Ensure every entry's ancestor directories exist in the model as
    /// `Dir` nodes; tar layers often omit intermediate directories.
    fn synthesize_parents(&mut self) {
        let keys: Vec<PathBuf> = self.nodes.keys().cloned().collect();
        for k in keys {
            let mut cur = k.parent().map(|p| p.to_path_buf());
            while let Some(p) = cur {
                if p.as_os_str().is_empty() {
                    break;
                }
                let stop = p == Path::new("/");
                // Parents precede their children in this sorted walk.
                // An existing directory already has all its ancestors.
                if self.nodes.get(&p).is_some_and(|n| n.kind == EntryKind::Dir) {
                    break;
                }
                self.nodes.insert(
                    p.clone(),
                    Arc::new(Node {
                        kind: EntryKind::Dir,
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                        mtime: 0,
                        dev_major: 0,
                        dev_minor: 0,
                        target: None,
                        xattrs: Vec::new(),
                        body: BodyRef::None,
                    }),
                );
                if stop {
                    break;
                }
                cur = p.parent().map(|q| q.to_path_buf());
            }
        }
    }

    /// Fill an [`crate::analyze::Analysis`] straight from model metadata —
    /// no body reads, no tar decompression beyond pass-1 index building.
    pub fn analysis(&self, block_size: u32) -> crate::analyze::Analysis {
        use crate::analyze::Analysis;
        #[cfg(feature = "ext")]
        use crate::fs::ext::{BuildPlan, FsKind};
        #[cfg(not(feature = "ext"))]
        let _ = block_size;
        let mut a = Analysis {
            files: 0,
            dirs: 0,
            symlinks: 0,
            devices: 0,
            hardlinks: 0,
            total_file_bytes: 0,
            #[cfg(feature = "ext")]
            plan: BuildPlan::new(block_size, FsKind::Ext4),
        };
        for (path, node) in &self.nodes {
            if path == Path::new("/") {
                continue;
            }
            match node.kind {
                EntryKind::Dir => {
                    a.dirs += 1;
                    #[cfg(feature = "ext")]
                    a.plan.add_dir();
                }
                EntryKind::Regular => {
                    let size = match &node.body {
                        #[cfg(feature = "tar")]
                        BodyRef::Tar { size, .. } => *size,
                        BodyRef::Host(p) => std::fs::metadata(p).map(|m| m.len()).unwrap_or(0),
                        BodyRef::Empty => 0,
                        BodyRef::None => 0,
                        BodyRef::HardLink(_) => 0,
                    };
                    // Hardlinks share the target's inode in any FS that
                    // supports them (ext/xfs/ntfs/squashfs/iso/…), so they
                    // count toward hardlinks rather than fresh files; lossy
                    // sinks materialise them as copies, but the sizing path
                    // doesn't need to charge for that twice.
                    if matches!(node.body, BodyRef::HardLink(_)) {
                        a.hardlinks += 1;
                    } else {
                        a.files += 1;
                        #[cfg(feature = "ext")]
                        a.plan.add_file(size);
                    }
                    a.total_file_bytes = a.total_file_bytes.saturating_add(size);
                }
                EntryKind::Symlink => {
                    a.symlinks += 1;
                    #[cfg(feature = "ext")]
                    {
                        let len = node
                            .target
                            .as_ref()
                            .map(|t| t.to_string_lossy().len())
                            .unwrap_or(0);
                        a.plan.add_symlink(len);
                    }
                }
                EntryKind::Char | EntryKind::Block | EntryKind::Fifo | EntryKind::Socket => {
                    a.devices += 1;
                    #[cfg(feature = "ext")]
                    a.plan.add_device();
                }
                _ => {}
            }
        }
        a
    }

    /// Drive `sink` from the model:
    ///   1. emit every Dir node (ascending — parents first),
    ///   2. for each tar layer, stream it forward and `put_file` the winner
    ///      regular files (matched by `body_offset`),
    ///   3. for each host-backed regular file, open the host path and emit,
    ///   4. emit symlinks and devices.
    pub fn walk_into_sink(
        &self,
        layers: &[Source],
        sink: &mut dyn crate::repack::RepackSink,
    ) -> Result<()> {
        use crate::fs::XattrPair;
        use crate::repack::RepackMeta;

        let to_meta = |n: &Node| RepackMeta {
            mode: (n.mode & 0o7777) as u16,
            uid: n.uid,
            gid: n.gid,
            mtime: n.mtime.max(0) as u32,
            atime: n.mtime.max(0) as u32,
            ctime: n.mtime.max(0) as u32,
        };
        let to_xattrs = |n: &Node| -> Vec<XattrPair> {
            n.xattrs
                .iter()
                .map(|(k, v)| XattrPair {
                    name: k.clone(),
                    value: v.clone(),
                })
                .collect()
        };
        let path_str = |p: &Path| -> Result<String> {
            p.to_str()
                .map(|s| s.to_string())
                .ok_or_else(|| crate::Error::InvalidArgument("merge: non-UTF-8 path".into()))
        };

        // (1) Directories first, in ascending path order so parents
        //     precede children. The model's BTreeMap iteration is already
        //     sorted; just filter to dirs.
        for (path, node) in &self.nodes {
            if matches!(node.kind, EntryKind::Dir) && path != Path::new("/") {
                let p = path_str(path)?;
                sink.put_dir(&p, to_meta(node), &to_xattrs(node))?;
                crate::repack::note(&p);
            }
        }

        // (2) Per-layer forward tar walk for regular-file bodies. (Without
        //     the `tar` backend no tar layer can have reached the model —
        //     `apply_layer` refuses them — so there is nothing to stream.)
        #[cfg(not(feature = "tar"))]
        let _ = layers;
        let wants_bodies = sink.reads_bodies();
        #[cfg(feature = "tar")]
        {
            // The output name can differ from the archive member's name
            // after a whiteout or replacement. Body offsets stay stable.
            let mut winners = BTreeMap::<usize, Vec<TarWinner<'_>>>::new();
            for (path, node) in &self.nodes {
                if let BodyRef::Tar {
                    layer,
                    body_offset,
                    size,
                } = node.body
                {
                    winners.entry(layer).or_default().push(TarWinner {
                        offset: body_offset,
                        size,
                        path: path_str(path)?,
                        node,
                    });
                }
            }
            let mut flat = Vec::new();
            Self::flatten_layers(layers, &mut flat);
            for (idx, mut files) in winners {
                files.sort_unstable_by_key(|f| f.offset);
                if wants_bodies {
                    let Some(Source::TarArchive { path, codec }) = flat.get(idx) else {
                        return Err(crate::Error::InvalidArgument(
                            "merge: missing tar layer".into(),
                        ));
                    };
                    stream_tar_layer_winners(&files, path, *codec, sink, to_meta, &to_xattrs)?;
                } else {
                    for file in files {
                        sink.put_file(
                            &file.path,
                            &mut std::io::empty(),
                            file.size,
                            to_meta(file.node),
                            &to_xattrs(file.node),
                        )?;
                        crate::repack::note(&file.path);
                        crate::repack::note_bytes(file.size);
                    }
                }
            }
        }

        // (3) Host-backed regular files (random access).
        for (path, node) in &self.nodes {
            if !matches!(node.kind, EntryKind::Regular) {
                continue;
            }
            let p_str = path_str(path)?;
            match &node.body {
                BodyRef::Host(host) => {
                    let len = if wants_bodies {
                        // `fstat` on the open handle: no second path walk.
                        let mut f = std::fs::File::open(host)?;
                        let len = f.metadata()?.len();
                        sink.put_file(&p_str, &mut f, len, to_meta(node), &to_xattrs(node))?;
                        len
                    } else {
                        let len = std::fs::metadata(host)?.len();
                        let mut empty = std::io::empty();
                        sink.put_file(&p_str, &mut empty, len, to_meta(node), &to_xattrs(node))?;
                        len
                    };
                    crate::repack::note(&p_str);
                    crate::repack::note_bytes(len);
                }
                BodyRef::Empty => {
                    let mut empty: &[u8] = &[];
                    sink.put_file(&p_str, &mut empty, 0, to_meta(node), &to_xattrs(node))?;
                    crate::repack::note(&p_str);
                }
                #[cfg(feature = "tar")]
                BodyRef::Tar { .. } => {
                    // Tar winners emitted in (2).
                }
                BodyRef::HardLink(_) | BodyRef::None => {
                    // Hardlinks deferred to (3.5) so their target exists;
                    // BodyRef::None on a Regular shouldn't happen but is a
                    // safe no-op.
                }
            }
        }

        // (3.5) Hard links — every regular-file body has been written by
        // now, so the target exists on the destination. `put_hardlink`
        // returns false on destinations that can't represent links
        // (FAT/exFAT); fall back to materialise_copy from the destination.
        for (path, node) in &self.nodes {
            let target = match &node.body {
                BodyRef::HardLink(t) => t,
                _ => continue,
            };
            let resolved_str = path_str(target)?;
            let p_str = path_str(path)?;
            let linked =
                sink.put_hardlink(&p_str, &resolved_str, to_meta(node), &to_xattrs(node))?;
            if !linked {
                // Destination FS has no hardlink concept — copy the body
                // back out of it under the new path. Re-read from the dest
                // is the only option here since the source body was
                // already streamed past.
                sink.materialise_copy(&p_str, &resolved_str, to_meta(node), &to_xattrs(node))?;
            }
        }

        // (4) Symlinks and device nodes.
        for (path, node) in &self.nodes {
            let p_str = path_str(path)?;
            match node.kind {
                EntryKind::Symlink => {
                    let t = node
                        .target
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    sink.put_symlink(&p_str, &t, to_meta(node), &to_xattrs(node))?;
                    crate::repack::note(&p_str);
                }
                EntryKind::Char => {
                    sink.put_device(
                        &p_str,
                        crate::fs::DeviceKind::Char,
                        node.dev_major,
                        node.dev_minor,
                        to_meta(node),
                        &to_xattrs(node),
                    )?;
                }
                EntryKind::Block => {
                    sink.put_device(
                        &p_str,
                        crate::fs::DeviceKind::Block,
                        node.dev_major,
                        node.dev_minor,
                        to_meta(node),
                        &to_xattrs(node),
                    )?;
                }
                EntryKind::Fifo => {
                    sink.put_device(
                        &p_str,
                        crate::fs::DeviceKind::Fifo,
                        0,
                        0,
                        to_meta(node),
                        &to_xattrs(node),
                    )?;
                }
                EntryKind::Socket => {
                    sink.put_device(
                        &p_str,
                        crate::fs::DeviceKind::Socket,
                        0,
                        0,
                        to_meta(node),
                        &to_xattrs(node),
                    )?;
                }
                _ => {}
            }
            if matches!(
                node.kind,
                EntryKind::Symlink
                    | EntryKind::Char
                    | EntryKind::Block
                    | EntryKind::Fifo
                    | EntryKind::Socket
            ) {
                // Symlink already noted above; this covers the device kinds.
                if !matches!(node.kind, EntryKind::Symlink) {
                    crate::repack::note(&p_str);
                }
            }
        }

        Ok(())
    }
}

/// Whiteouts modify only the lower tree. Add the current layer after
/// reading all of its entries, regardless of archive or read_dir order.
struct Layer<'a> {
    lower: &'a mut MergeModel,
    added: MergeModel,
}

impl Layer<'_> {
    fn lookup(&self, path: &Path) -> Option<&Arc<Node>> {
        self.added
            .nodes
            .get(path)
            .or_else(|| self.lower.nodes.get(path))
    }

    fn insert(&mut self, path: PathBuf, mut node: Node) {
        if node.kind == EntryKind::Dir {
            let mut opaque = false;
            node.xattrs.retain(|(name, value)| {
                if matches!(
                    name.as_str(),
                    "trusted.overlay.opaque" | "user.overlay.opaque"
                ) && value == b"y"
                {
                    opaque = true;
                    false
                } else {
                    true
                }
            });
            if opaque {
                self.lower.make_opaque(&path);
            }
        }
        // Bind immediately when possible. A later entry, even within the
        // same archive, can replace the target without changing this link.
        let shared = match &node.body {
            BodyRef::HardLink(target) => self
                .lookup(target)
                .filter(|n| n.kind == EntryKind::Regular && !matches!(n.body, BodyRef::HardLink(_)))
                .cloned(),
            _ => None,
        };
        self.added
            .insert(path, shared.unwrap_or_else(|| Arc::new(node)));
    }

    fn finish(mut self) -> Result<()> {
        // Forward references can only name entries in this layer or a
        // lower one. Collapse a whole chain in one pass, rejecting cycles.
        let pending: Vec<_> = self
            .added
            .nodes
            .iter()
            .filter(|(_, n)| matches!(n.body, BodyRef::HardLink(_)))
            .map(|(p, _)| p.clone())
            .collect();
        for path in pending {
            let mut seen = HashSet::new();
            let mut cur = &path;
            let source = loop {
                let node = self
                    .lookup(cur)
                    .filter(|n| n.kind == EntryKind::Regular)
                    .ok_or_else(|| {
                        crate::Error::InvalidImage(format!(
                            "merge: missing regular hard link target {}",
                            cur.display()
                        ))
                    })?;
                match &node.body {
                    BodyRef::HardLink(next) => {
                        if !seen.insert(cur.clone()) {
                            return Err(crate::Error::InvalidImage(format!(
                                "merge: hard link cycle at {}",
                                cur.display()
                            )));
                        }
                        cur = next;
                    }
                    _ => break node.clone(),
                }
            };
            for name in seen {
                self.added.nodes.insert(name, source.clone());
            }
        }
        for (path, node) in self.added.nodes {
            self.lower.insert(path, node);
        }
        Ok(())
    }
}

fn apply_layer(layer: &Source, model: &mut MergeModel, layer_idx: &mut usize) -> Result<()> {
    if let Source::Layered(nested) = layer {
        for s in nested {
            apply_layer(s, model, layer_idx)?;
        }
        return Ok(());
    }
    let mut delta = Layer {
        lower: model,
        added: MergeModel::new(),
    };
    match layer {
        Source::HostDir(p) => apply_host_dir(p, &mut delta)?,
        #[cfg(feature = "tar")]
        Source::TarArchive { path, codec } => {
            apply_tar_layer(path, *codec, *layer_idx, &mut delta)?
        }
        #[cfg(not(feature = "tar"))]
        Source::TarArchive { .. } => return Err(crate::inspect::missing_feature("tar", "tar")),
        Source::Image(_) => {
            return Err(crate::Error::Unsupported(
                "merge: FS-image source layers are not yet wired (use tar layers or host dirs)"
                    .into(),
            ));
        }
        Source::Layered(_) => unreachable!(),
    }
    *layer_idx += 1;
    delta.finish()
}

fn apply_host_dir(root: &Path, model: &mut Layer<'_>) -> Result<()> {
    // Track inodes seen with nlink > 1: the first occurrence emits a real
    // file (BodyRef::Host); subsequent ones become hardlinks pointing back
    // to the first path. Scoped per host-dir layer and keyed on
    // (device, inode), since inode numbers only identify a file within
    // one filesystem and a tree can span a mount.
    #[cfg(unix)]
    let mut link_map: std::collections::HashMap<(u64, u64), PathBuf> =
        std::collections::HashMap::new();
    let mut stack: Vec<(PathBuf, PathBuf)> = vec![(root.to_path_buf(), PathBuf::from("/"))];
    while let Some((host, fs)) = stack.pop() {
        for entry in std::fs::read_dir(&host)? {
            let entry = entry?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy().into_owned();
            let dest = join_path(&fs, &name_str);
            let meta = entry.metadata()?;
            let ft = meta.file_type();
            if let Some(action) = whiteout_action(&fs, &name_str) {
                apply_action(action, model.lower);
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{FileTypeExt, MetadataExt};
                if ft.is_char_device() && meta.rdev() == 0 {
                    model.lower.remove_subtree(&dest);
                    continue;
                }
            }
            let (uid, gid, mode, mtime) = host_attrs(&meta);
            if ft.is_dir() {
                model.insert(
                    dest.clone(),
                    Node {
                        kind: EntryKind::Dir,
                        mode,
                        uid,
                        gid,
                        mtime,
                        dev_major: 0,
                        dev_minor: 0,
                        target: None,
                        xattrs: Vec::new(),
                        body: BodyRef::None,
                    },
                );
                stack.push((entry.path(), dest));
            } else if ft.is_symlink() {
                let target = std::fs::read_link(entry.path())?;
                model.insert(
                    dest,
                    Node {
                        kind: EntryKind::Symlink,
                        mode,
                        uid,
                        gid,
                        mtime,
                        dev_major: 0,
                        dev_minor: 0,
                        target: Some(target),
                        xattrs: Vec::new(),
                        body: BodyRef::None,
                    },
                );
            } else if ft.is_file() {
                // On Unix, files with nlink > 1 sharing an inode are hard
                // links; record the first path and emit subsequent ones
                // as BodyRef::HardLink so the destination preserves the
                // shared inode (or copies, on FAT/exFAT).
                #[cfg(unix)]
                let body = {
                    use std::os::unix::fs::MetadataExt;
                    if meta.nlink() > 1 {
                        let key = (meta.dev(), meta.ino());
                        match link_map.get(&key) {
                            Some(first) => BodyRef::HardLink(first.clone()),
                            None => {
                                link_map.insert(key, dest.clone());
                                BodyRef::Host(entry.path())
                            }
                        }
                    } else {
                        BodyRef::Host(entry.path())
                    }
                };
                #[cfg(not(unix))]
                let body = if meta.len() == 0 {
                    BodyRef::Empty
                } else {
                    BodyRef::Host(entry.path())
                };
                model.insert(
                    dest,
                    Node {
                        kind: EntryKind::Regular,
                        mode,
                        uid,
                        gid,
                        mtime,
                        dev_major: 0,
                        dev_minor: 0,
                        target: None,
                        xattrs: Vec::new(),
                        body,
                    },
                );
            }
        }
    }
    Ok(())
}

#[cfg(feature = "tar")]
fn apply_tar_layer(
    path: &Path,
    codec: Option<crate::compression::Algo>,
    layer: usize,
    model: &mut Layer<'_>,
) -> Result<()> {
    use crate::fs::tar::EntryKind as TarKind;

    // Build the metadata index over the (decompressed) stream — no body
    // reads, but `body_offset` is recorded so pass 2 can match the winner
    // entry on a fresh forward walk.
    let spec = path.to_string_lossy().into_owned();
    let index = match codec {
        Some(algo) => crate::repack::open_tar_stream_index(&spec, Some(algo))?,
        None => crate::repack::open_tar_stream_index(&spec, None)?,
    };

    let mut entries_seen: u64 = 0;
    for ix in index.entries() {
        crate::repack::check_entry_budget(&mut entries_seen)?;
        let e = &ix.entry;
        let canon = normalise_tar_path(&e.path);
        if canon.is_empty() {
            continue;
        }
        let parent = parent_of_str(&canon);
        let base = basename_of_str(&canon);
        if let Some(action) = whiteout_action(Path::new(&parent), &base) {
            apply_action(action, model.lower);
            continue;
        }
        let p = PathBuf::from(&canon);
        let xattrs: Vec<(String, Vec<u8>)> = e
            .xattrs
            .iter()
            .map(|x| (x.name.clone(), x.value.clone()))
            .collect();
        let mode = u32::from(e.mode);
        let uid = e.uid;
        let gid = e.gid;
        let mtime = e.mtime as i64;

        match e.kind {
            TarKind::Dir => {
                model.insert(
                    p,
                    Node {
                        kind: EntryKind::Dir,
                        mode,
                        uid,
                        gid,
                        mtime,
                        dev_major: 0,
                        dev_minor: 0,
                        target: None,
                        xattrs,
                        body: BodyRef::None,
                    },
                );
            }
            TarKind::Regular => {
                let body = if e.size == 0 {
                    BodyRef::Empty
                } else {
                    BodyRef::Tar {
                        layer,
                        body_offset: ix.body_offset,
                        size: e.size,
                    }
                };
                model.insert(
                    p,
                    Node {
                        kind: EntryKind::Regular,
                        mode,
                        uid,
                        gid,
                        mtime,
                        dev_major: 0,
                        dev_minor: 0,
                        target: None,
                        xattrs,
                        body,
                    },
                );
            }
            TarKind::Symlink => {
                let target = e.link_target.clone().unwrap_or_default();
                model.insert(
                    p,
                    Node {
                        kind: EntryKind::Symlink,
                        mode,
                        uid,
                        gid,
                        mtime,
                        dev_major: 0,
                        dev_minor: 0,
                        target: Some(PathBuf::from(target)),
                        xattrs,
                        body: BodyRef::None,
                    },
                );
            }
            TarKind::CharDev | TarKind::BlockDev => {
                // OverlayFS deletes are encoded as character device 0/0.
                if matches!(e.kind, TarKind::CharDev) && e.device_major == 0 && e.device_minor == 0
                {
                    model.lower.remove_subtree(&p);
                    continue;
                }
                let kind = if matches!(e.kind, TarKind::CharDev) {
                    EntryKind::Char
                } else {
                    EntryKind::Block
                };
                model.insert(
                    p,
                    Node {
                        kind,
                        mode,
                        uid,
                        gid,
                        mtime,
                        dev_major: e.device_major,
                        dev_minor: e.device_minor,
                        target: None,
                        xattrs,
                        body: BodyRef::None,
                    },
                );
            }
            TarKind::Fifo => {
                model.insert(
                    p,
                    Node {
                        kind: EntryKind::Fifo,
                        mode,
                        uid,
                        gid,
                        mtime,
                        dev_major: 0,
                        dev_minor: 0,
                        target: None,
                        xattrs,
                        body: BodyRef::None,
                    },
                );
            }
            TarKind::HardLink => {
                // `link_target` is the archive-relative path of the file
                // this entry links to. Normalise it to a canonical absolute
                // path so it matches the keys in `model.nodes`.
                let target = e.link_target.clone().unwrap_or_default();
                let target_path = normalise_tar_path(&target);
                if target_path.is_empty() {
                    continue;
                }
                model.insert(
                    p,
                    Node {
                        kind: EntryKind::Regular,
                        mode,
                        uid,
                        gid,
                        mtime,
                        dev_major: 0,
                        dev_minor: 0,
                        target: None,
                        xattrs,
                        body: BodyRef::HardLink(PathBuf::from(target_path)),
                    },
                );
            }
        }
    }
    Ok(())
}

#[cfg(feature = "tar")]
fn normalise_tar_path(p: &str) -> String {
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

/// A surviving tar body and its chosen destination name.
#[cfg(feature = "tar")]
struct TarWinner<'a> {
    offset: u64,
    size: u64,
    path: String,
    node: &'a Node,
}

#[cfg(feature = "tar")]
fn stream_tar_layer_winners<F, G>(
    files: &[TarWinner<'_>],
    path: &Path,
    codec: Option<crate::compression::Algo>,
    sink: &mut dyn crate::repack::RepackSink,
    to_meta: F,
    to_xattrs: &G,
) -> Result<()>
where
    F: Fn(&Node) -> crate::repack::RepackMeta + Copy,
    G: Fn(&Node) -> Vec<crate::fs::XattrPair>,
{
    use crate::fs::tar::EntryKind as TarKind;
    use crate::fs::tar::stream::TarStreamReader;

    let mut reader = crate::repack::open_tar_stream(path, codec)?;
    let mut tsr = TarStreamReader::new(&mut reader);
    for file in files {
        loop {
            let Some(mut se) = tsr.next_entry()? else {
                return Err(crate::Error::InvalidImage(format!(
                    "merge: missing body for {}",
                    file.path
                )));
            };
            if se.body_offset < file.offset {
                continue;
            }
            if se.body_offset != file.offset
                || !matches!(se.entry.kind, TarKind::Regular)
                || se.entry.size != file.size
            {
                return Err(crate::Error::InvalidImage(format!(
                    "merge: changed body for {}",
                    file.path
                )));
            }
            sink.put_file(
                &file.path,
                &mut se,
                file.size,
                to_meta(file.node),
                &to_xattrs(file.node),
            )?;
            crate::repack::note(&file.path);
            crate::repack::note_bytes(file.size);
            break;
        }
    }
    Ok(())
}

/// Populate `dst` with the result of merging `layers`. Builds the model in
/// memory then walks it into an `FsSink` — no temp file, RAM bounded by
/// tree metadata.
pub fn populate_from_layered(
    dst_dev: &mut dyn BlockDevice,
    dst: &mut dyn crate::fs::Filesystem,
    layers: &[Source],
) -> Result<()> {
    let model = MergeModel::build(layers)?;
    let mut sink = crate::repack::FsSink::new(dst, dst_dev).lossy();
    model.walk_into_sink(layers, &mut sink)
}

// ---------------------------------------------------------------- helpers

enum WhiteoutAction {
    Delete(PathBuf),
    Opaque(PathBuf),
}

fn whiteout_action(parent: &Path, name: &str) -> Option<WhiteoutAction> {
    if name == ".wh..wh..opq" {
        return Some(WhiteoutAction::Opaque(parent.to_path_buf()));
    }
    if let Some(rest) = name.strip_prefix(".wh.") {
        return Some(WhiteoutAction::Delete(join_path(parent, rest)));
    }
    None
}

fn apply_action(action: WhiteoutAction, model: &mut MergeModel) {
    match action {
        WhiteoutAction::Delete(p) => model.remove_subtree(&p),
        WhiteoutAction::Opaque(p) => model.make_opaque(&p),
    }
}

fn join_path(parent: &Path, name: &str) -> PathBuf {
    let mut s = parent.to_string_lossy().into_owned();
    if !s.ends_with('/') {
        s.push('/');
    }
    s.push_str(name);
    PathBuf::from(s)
}

#[cfg(feature = "tar")]
fn parent_of_str(path: &str) -> String {
    match path.rsplit_once('/') {
        Some((p, _)) => {
            if p.is_empty() {
                "/".to_string()
            } else {
                p.to_string()
            }
        }
        None => "/".to_string(),
    }
}

#[cfg(feature = "tar")]
fn basename_of_str(path: &str) -> String {
    match path.rsplit_once('/') {
        Some((_, b)) => b.to_string(),
        None => path.to_string(),
    }
}

#[cfg(unix)]
fn host_attrs(meta: &std::fs::Metadata) -> (u32, u32, u32, i64) {
    use std::os::unix::fs::MetadataExt;
    (meta.uid(), meta.gid(), meta.mode(), meta.mtime())
}

#[cfg(not(unix))]
fn host_attrs(_meta: &std::fs::Metadata) -> (u32, u32, u32, i64) {
    (0, 0, 0o644, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(kind: EntryKind) -> Node {
        Node {
            kind,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            dev_major: 0,
            dev_minor: 0,
            target: None,
            xattrs: Vec::new(),
            body: BodyRef::None,
        }
    }

    fn model_of(paths: &[(&str, EntryKind)]) -> MergeModel {
        let mut m = MergeModel::new();
        for (p, k) in paths {
            m.nodes.insert(PathBuf::from(p), Arc::new(node(*k)));
        }
        m
    }

    fn keys(m: &MergeModel) -> Vec<String> {
        m.nodes
            .keys()
            .map(|k| k.to_string_lossy().into_owned())
            .collect()
    }

    /// Whiteouts drop exactly the subtree: siblings whose names merely
    /// share a prefix (`/a-b`, `/a.b`, `/ab`) survive, which is what the
    /// component-ordered range scan relies on.
    #[test]
    fn whiteouts_remove_exactly_the_subtree() {
        use EntryKind::{Dir, Regular};
        let tree = [
            ("/", Dir),
            ("/a", Dir),
            ("/a/x", Dir),
            ("/a/x/y", Regular),
            ("/a/z", Regular),
            ("/a-b", Regular),
            ("/a.b", Regular),
            ("/ab", Dir),
            ("/ab/c", Regular),
            ("/b", Dir),
            ("/b/c", Regular),
            ("/b/d", Dir),
            ("/b/d/e", Regular),
            ("/c", Regular),
        ];
        let mut m = model_of(&tree);
        m.remove_subtree(Path::new("/a"));
        m.make_opaque(Path::new("/b"));
        assert_eq!(keys(&m), ["/", "/a-b", "/a.b", "/ab", "/ab/c", "/b", "/c"]);

        // Removing a leaf, or a path that isn't there, touches nothing else.
        m.remove_subtree(Path::new("/a.b"));
        m.remove_subtree(Path::new("/nope"));
        m.make_opaque(Path::new("/c"));
        assert_eq!(keys(&m), ["/", "/a-b", "/ab", "/ab/c", "/b", "/c"]);
    }

    /// A metadata-only sink gets the tar-layer winners from the model —
    /// no second decompression of any layer — in exactly the order, and
    /// with exactly the lengths, the body-streaming walk produces.
    #[cfg(feature = "tar")]
    #[test]
    fn metadata_only_walk_matches_streaming_walk_order() {
        use crate::fs::tar::{TarEntryMeta, TarStreamWriter};
        use crate::repack::walk_test_support::{RecordingSink, without_bodies};

        let dir = tempfile::tempdir().unwrap();
        let write_tar = |name: &str, files: &[(&str, &[u8])], whiteouts: &[&str]| {
            let mut buf = Vec::new();
            {
                let mut w = TarStreamWriter::new(&mut buf);
                for (p, body) in files {
                    w.add_file(
                        p,
                        &mut &body[..],
                        body.len() as u64,
                        TarEntryMeta::default(),
                        &[],
                    )
                    .unwrap();
                }
                for p in whiteouts {
                    w.add_file(p, &mut &b""[..], 0, TarEntryMeta::default(), &[])
                        .unwrap();
                }
                w.finish().unwrap();
            }
            let path = dir.path().join(name);
            std::fs::write(&path, buf).unwrap();
            Source::TarArchive { path, codec: None }
        };
        let lower = write_tar(
            "lower.tar",
            &[
                ("z/late", b"lower z"),
                ("a/one", b"lower one"),
                ("a/two", b"lower two"),
                ("gone/x", b"x"),
            ],
            &[],
        );
        let upper = write_tar(
            "upper.tar",
            &[
                ("a/two", b"upper two!"),
                ("m/new", b"new"),
                ("a/two", b"again"),
            ],
            &["gone/.wh.x"],
        );
        let layers = vec![lower, upper];
        let model = MergeModel::build(&layers).unwrap();

        let mut streamed = RecordingSink::new(true);
        model.walk_into_sink(&layers, &mut streamed).unwrap();
        let mut meta_only = RecordingSink::new(false);
        model.walk_into_sink(&layers, &mut meta_only).unwrap();

        assert_eq!(meta_only.log, without_bodies(&streamed.log));
        // The last duplicate in the upper layer won, and the whiteout held.
        assert!(
            streamed
                .log
                .iter()
                .any(|l| l.starts_with("file /a/two 5 ") && l.contains("body=[97, 103"))
        );
        assert!(!streamed.log.iter().any(|l| l.starts_with("file /gone/x")));
    }
}
