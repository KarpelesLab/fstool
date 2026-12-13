//! Adapter for the generic filesystem API.

use super::Erofs;
use crate::block::BlockDevice;
use crate::fs::{
    DeviceKind, DirEntry, FileAttrs, FileMeta, FileReadHandle, FileSource, Filesystem,
    MutationCapability, StatFs,
};
use crate::{Error, Result};
use std::io::Read;
use std::path::{Path, PathBuf};

fn utf8(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error::InvalidArgument("erofs: non-UTF-8 path".into()))
}

fn immutable(op: &'static str) -> Result<()> {
    Err(Error::Immutable { kind: "erofs", op })
}

impl Filesystem for Erofs {
    fn mutation_capability(&self) -> MutationCapability {
        MutationCapability::Immutable
    }

    fn create_file(
        &mut self,
        _: &mut dyn BlockDevice,
        _: &Path,
        _: FileSource,
        _: FileMeta,
    ) -> Result<()> {
        immutable("create_file")
    }
    fn create_file_streaming(
        &mut self,
        _: &mut dyn BlockDevice,
        _: &Path,
        _: &mut dyn Read,
        _: u64,
        _: FileMeta,
    ) -> Result<()> {
        immutable("create_file")
    }
    fn create_dir(&mut self, _: &mut dyn BlockDevice, _: &Path, _: FileMeta) -> Result<()> {
        immutable("create_dir")
    }
    fn create_symlink(
        &mut self,
        _: &mut dyn BlockDevice,
        _: &Path,
        _: &Path,
        _: FileMeta,
    ) -> Result<()> {
        immutable("create_symlink")
    }
    fn create_device(
        &mut self,
        _: &mut dyn BlockDevice,
        _: &Path,
        _: DeviceKind,
        _: u32,
        _: u32,
        _: FileMeta,
    ) -> Result<()> {
        immutable("create_device")
    }
    fn remove(&mut self, _: &mut dyn BlockDevice, _: &Path) -> Result<()> {
        immutable("remove")
    }
    fn list(&mut self, dev: &mut dyn BlockDevice, path: &Path) -> Result<Vec<DirEntry>> {
        self.list_path(dev, utf8(path)?)
    }
    fn read_file<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &Path,
    ) -> Result<Box<dyn Read + 'a>> {
        Ok(Box::new(self.open_file_reader(dev, utf8(path)?)?))
    }
    fn open_file_ro<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &Path,
    ) -> Result<Box<dyn FileReadHandle + 'a>> {
        Ok(Box::new(self.open_file_reader(dev, utf8(path)?)?))
    }
    fn read_symlink(&mut self, dev: &mut dyn BlockDevice, path: &Path) -> Result<PathBuf> {
        Erofs::read_symlink(self, dev, utf8(path)?).map(PathBuf::from)
    }
    fn getattr(&mut self, dev: &mut dyn BlockDevice, path: &Path) -> Result<FileAttrs> {
        Ok(self.lookup(dev, utf8(path)?)?.attrs)
    }
    fn statfs(&mut self, _: &mut dyn BlockDevice) -> Result<StatFs> {
        Ok(StatFs {
            block_size: self.block_size,
            blocks: self.blocks,
            blocks_free: 0,
            blocks_avail: 0,
            inodes: self.inodes,
            inodes_free: 0,
            name_max: 255,
        })
    }
    fn flush(&mut self, _: &mut dyn BlockDevice) -> Result<()> {
        Ok(())
    }
}
