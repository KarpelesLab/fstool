//! Filesystems supported by the file-backed Image API. Keep this set narrow
//! so adding a new inspect backend does not silently enable it for writes.

use super::*;
#[cfg(feature = "exfat")]
use crate::fs::exfat::Exfat;
#[cfg(feature = "fat")]
use crate::fs::fat::{Fat32, FatFormatOpts};

#[derive(Clone, Copy, Debug)]
pub(super) enum Format {
    #[cfg(feature = "ext")]
    Ext4,
    #[cfg(feature = "fat")]
    Fat32,
    #[cfg(feature = "exfat")]
    Exfat,
}

impl Format {
    pub fn name(self) -> &'static str {
        match self {
            #[cfg(feature = "ext")]
            Self::Ext4 => "ext4",
            #[cfg(feature = "fat")]
            Self::Fat32 => "fat32",
            #[cfg(feature = "exfat")]
            Self::Exfat => "exfat",
        }
    }
}

pub(super) enum Volume {
    #[cfg(feature = "ext")]
    Ext(Box<Ext>),
    #[cfg(feature = "fat")]
    Fat(Box<Fat32>),
    #[cfg(feature = "exfat")]
    Exfat(Box<Exfat>),
}

impl Volume {
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        use crate::inspect::{FsKind, detect_fs};
        #[allow(unreachable_patterns)]
        match detect_fs(dev)? {
            #[cfg(feature = "ext")]
            FsKind::Ext => Ok(Self::Ext(Box::new(Ext::open(dev)?))),
            #[cfg(feature = "fat")]
            FsKind::Fat32 => Ok(Self::Fat(Box::new(Fat32::open(dev)?))),
            #[cfg(feature = "exfat")]
            FsKind::Exfat => Ok(Self::Exfat(Box::new(Exfat::open(dev)?))),
            _ => Err(Error::Unsupported(
                "image: expected an ext, FAT or exFAT filesystem".into(),
            )),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            #[cfg(feature = "ext")]
            Self::Ext(ext) => match ext.kind {
                FsKind::Ext2 => "ext2",
                FsKind::Ext3 => "ext3",
                FsKind::Ext4 => "ext4",
            },
            #[cfg(feature = "fat")]
            Self::Fat(fat) => fat.kind().as_str(),
            #[cfg(feature = "exfat")]
            Self::Exfat(_) => "exfat",
        }
    }

    pub fn fs(&mut self) -> &mut dyn Filesystem {
        match self {
            #[cfg(feature = "ext")]
            Self::Ext(ext) => ext.as_mut(),
            #[cfg(feature = "fat")]
            Self::Fat(fat) => fat.as_mut(),
            #[cfg(feature = "exfat")]
            Self::Exfat(exfat) => exfat.as_mut(),
        }
    }

    #[cfg(feature = "ext")]
    pub fn ext(&mut self) -> Option<&mut Ext> {
        #[allow(unreachable_patterns)]
        match self {
            Self::Ext(ext) => Some(ext),
            _ => None,
        }
    }

    pub fn is_fat_family(&self) -> bool {
        match self {
            #[cfg(feature = "ext")]
            Self::Ext(_) => false,
            #[cfg(feature = "fat")]
            Self::Fat(_) => true,
            #[cfg(feature = "exfat")]
            Self::Exfat(_) => true,
        }
    }
}

#[cfg(feature = "fat")]
impl ImageBuilderWithCredentials<'_> {
    pub(super) fn create_fat(
        self,
        path: PathBuf,
        kind: ImageKind,
        format: Format,
    ) -> Result<Image> {
        if self.options.autogrow == Some(true) {
            return Err(Error::Unsupported(
                "image: FAT and exFAT are fixed-size".into(),
            ));
        }
        let size = self.options.max_size.unwrap_or_default() / 512 * 512;
        if size == 0 {
            return Err(Error::InvalidArgument(
                "image: FAT and exFAT require max_size".into(),
            ));
        }
        let serial = crate::guid::new_v4().as_fields().0;
        let (disk, volume) = crate::block::imageops::write_new(&path, |tmp| {
            let mut disk = self.create_device(kind, tmp, size)?;
            let mut volume = match format {
                Format::Fat32 => {
                    let total_sectors = u32::try_from(size / 512).map_err(|_| {
                        Error::InvalidArgument("image: FAT32 exceeds 2^32 - 1 sectors".into())
                    })?;
                    let opts = FatFormatOpts {
                        total_sectors,
                        volume_id: serial,
                        ..Default::default()
                    };
                    Volume::Fat(Box::new(Fat32::format(&mut disk.dev, &opts)?))
                }
                #[cfg(feature = "exfat")]
                Format::Exfat => {
                    let opts = crate::fs::exfat::FormatOpts {
                        volume_serial_number: serial,
                        ..Default::default()
                    };
                    Volume::Exfat(Box::new(Exfat::format(&mut disk.dev, &opts)?))
                }
                #[cfg(feature = "ext")]
                Format::Ext4 => unreachable!("ext4 takes the journal-aware creation path"),
            };
            volume.fs().flush(&mut disk.dev)?;
            disk.dev.sync()?;
            Ok((disk, volume))
        })?;
        self.options.start(path, disk, volume, false)
    }
}
