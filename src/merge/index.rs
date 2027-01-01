//! Use the normal host and image walkers for the metadata pass. Only
//! surviving file bodies are opened, when the output sink needs them.

use std::io::Read;
use std::path::Path;

use super::{BodyRef, Layer, Node, apply_action, whiteout_action};
use crate::Result;
use crate::fs::{DeviceKind, EntryKind, XattrPair};
use crate::repack::{RepackMeta, RepackSink};

pub(super) struct Index<'a, 'b> {
    pub layer: &'a mut Layer<'b>,
    pub number: usize,
    pub host: Option<&'a Path>,
    pub markers: bool,
}

fn node(kind: EntryKind, meta: RepackMeta, xattrs: &[XattrPair]) -> Node {
    Node {
        kind,
        mode: u32::from(meta.mode),
        uid: meta.uid,
        gid: meta.gid,
        mtime: i64::from(meta.mtime),
        dev_major: 0,
        dev_minor: 0,
        target: None,
        xattrs: xattrs
            .iter()
            .map(|a| (a.name.clone(), a.value.clone()))
            .collect(),
        body: BodyRef::None,
    }
}

impl Index<'_, '_> {
    fn record(&mut self, path: &str, entry: Node) {
        let path = Path::new(path);
        if self.markers {
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && let Some(action) = whiteout_action(path.parent().unwrap_or(Path::new("/")), name)
            {
                apply_action(action, self.layer.lower);
                return;
            }
            if entry.kind == EntryKind::Char && entry.dev_major == 0 && entry.dev_minor == 0 {
                self.layer.lower.remove_subtree(path);
                return;
            }
        }
        self.layer.insert(path.to_owned(), entry);
    }
}

impl RepackSink for Index<'_, '_> {
    fn reads_bodies(&self) -> bool {
        false
    }

    fn put_dir(&mut self, path: &str, meta: RepackMeta, attrs: &[XattrPair]) -> Result<()> {
        self.record(path, node(EntryKind::Dir, meta, attrs));
        Ok(())
    }

    fn put_file(
        &mut self,
        path: &str,
        _: &mut dyn Read,
        len: u64,
        meta: RepackMeta,
        attrs: &[XattrPair],
    ) -> Result<()> {
        self.describe_file(path, 0, len, meta, attrs)
    }

    fn describe_file(
        &mut self,
        path: &str,
        ino: u32,
        size: u64,
        meta: RepackMeta,
        attrs: &[XattrPair],
    ) -> Result<()> {
        let mut entry = node(EntryKind::Regular, meta, attrs);
        entry.body = if let Some(root) = self.host {
            BodyRef::Host {
                path: root.join(path.trim_start_matches('/')),
                size,
            }
        } else {
            BodyRef::Image {
                layer: self.number,
                path: path.to_owned(),
                ino,
                size,
            }
        };
        self.record(path, entry);
        Ok(())
    }

    fn put_symlink(
        &mut self,
        path: &str,
        target: &str,
        meta: RepackMeta,
        attrs: &[XattrPair],
    ) -> Result<()> {
        self.put_symlink_raw(path, target.as_bytes(), meta, attrs)
    }

    fn put_symlink_raw(
        &mut self,
        path: &str,
        target: &[u8],
        meta: RepackMeta,
        attrs: &[XattrPair],
    ) -> Result<()> {
        let mut entry = node(EntryKind::Symlink, meta, attrs);
        entry.target = Some(target.to_vec());
        self.record(path, entry);
        Ok(())
    }

    fn put_device(
        &mut self,
        path: &str,
        kind: DeviceKind,
        major: u32,
        minor: u32,
        meta: RepackMeta,
        attrs: &[XattrPair],
    ) -> Result<()> {
        let kind = match kind {
            DeviceKind::Char => EntryKind::Char,
            DeviceKind::Block => EntryKind::Block,
            DeviceKind::Fifo => EntryKind::Fifo,
            DeviceKind::Socket => EntryKind::Socket,
        };
        let mut entry = node(kind, meta, attrs);
        entry.dev_major = major;
        entry.dev_minor = minor;
        self.record(path, entry);
        Ok(())
    }

    fn put_hardlink(
        &mut self,
        path: &str,
        target: &str,
        meta: RepackMeta,
        attrs: &[XattrPair],
    ) -> Result<bool> {
        let mut entry = node(EntryKind::Regular, meta, attrs);
        entry.body = BodyRef::HardLink(target.into());
        self.record(path, entry);
        Ok(true)
    }

    fn finish(&mut self) -> Result<()> {
        Ok(())
    }
}
