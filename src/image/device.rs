//! Select a plaintext whole device or an owned, bounded partition.

use super::*;
use crate::block::SlicedBackend;
use crate::inspect;

/// Properties the generic BlockDevice interface does not carry.
#[derive(Clone, Copy)]
pub(super) struct Source {
    pub kind: ImageKind,
    pub encrypted: bool,
    pub partition: Option<usize>,
    #[cfg(feature = "ext")]
    pub limit: u64,
}

impl Source {
    #[cfg(feature = "ext")]
    pub fn journal(self, path: &Path) -> PathBuf {
        inspect::ext_journal_path(&inspect::Target {
            path: path.to_owned(),
            partition: self.partition,
            password: None,
        })
    }

    pub fn backing_chain(self, _path: &Path) -> Result<Vec<PathBuf>> {
        #[cfg(feature = "qcow2")]
        if self.kind == ImageKind::Qcow2 {
            return Qcow2Backend::backing_chain(_path);
        }
        Ok(Vec::new())
    }
}

pub(super) struct Disk {
    pub dev: Box<dyn BlockDevice>,
    pub source: Source,
}

impl Disk {
    pub fn open(
        path: &Path,
        partition: Option<usize>,
        password: Option<&str>,
        read_only: bool,
    ) -> Result<Self> {
        if !path.metadata()?.is_file() {
            return Err(Error::InvalidArgument(
                "image: expected a regular file".into(),
            ));
        }
        let kind = ImageKind::detect(path)?;
        #[allow(unused_mut)]
        let mut source = Source {
            kind,
            encrypted: false,
            partition,
            #[cfg(feature = "ext")]
            limit: u64::MAX,
        };
        let mut dev: Box<dyn BlockDevice> = match kind {
            #[cfg(feature = "qcow2")]
            ImageKind::Qcow2 => {
                let disk = match (read_only, password) {
                    #[cfg(feature = "qcow2-crypto")]
                    (true, Some(p)) => Qcow2Backend::open_encrypted_read_only(path, p)?,
                    #[cfg(feature = "qcow2-crypto")]
                    (false, Some(p)) => Qcow2Backend::open_encrypted(path, p)?,
                    (true, _) => Qcow2Backend::open_read_only(path)?,
                    (false, _) => Qcow2Backend::open(path)?,
                };
                source.encrypted = disk.header().crypt_method != 0;
                #[cfg(feature = "ext")]
                {
                    source.limit = disk.format_limit();
                }
                Box::new(disk)
            }
            ImageKind::Raw | ImageKind::Other => {
                let mut file = if read_only {
                    FileBackend::open_read_only(path)?
                } else {
                    FileBackend::open(path)?
                };
                #[cfg(feature = "luks")]
                if crate::block::luks::probe(&mut file).is_some() {
                    source.encrypted = true;
                    source.kind = ImageKind::Raw;
                }
                if source.kind != ImageKind::Raw {
                    return Err(Error::Unsupported(
                        "image: expected raw, LUKS or qcow2 with matching features enabled".into(),
                    ));
                }
                #[cfg(feature = "luks")]
                if source.encrypted {
                    let p = password.ok_or_else(|| {
                        Error::InvalidArgument("image: LUKS needs a password".into())
                    })?;
                    let volume = if read_only {
                        crate::block::LuksBackend::open_read_only(file, p)?
                    } else {
                        crate::block::LuksBackend::open(file, p)?
                    };
                    Box::new(volume) as Box<dyn BlockDevice>
                } else {
                    Box::new(file)
                }
                #[cfg(not(feature = "luks"))]
                {
                    let _ = (&mut file, password);
                    Box::new(file)
                }
            }
            _ => {
                return Err(Error::Unsupported(
                    "image: expected raw, LUKS or qcow2".into(),
                ));
            }
        };
        if let Some(index) = partition {
            let table = inspect::detect_partition_table(&mut dev)?
                .ok_or_else(|| Error::InvalidArgument("image: no partition table found".into()))?;
            let slice = crate::part::slice_partition(table.as_table(), &mut dev, index)?;
            let offset = slice.parent_offset();
            let len = slice.total_size();
            if !read_only {
                let selected = &table.partitions()[index];
                if selected.start_lba == 0
                    || table.partitions().iter().enumerate().any(|(i, p)| {
                        i != index
                            && p.size_lba > 0
                            && p.start_lba <= selected.end_lba()
                            && selected.start_lba <= p.end_lba()
                    })
                {
                    return Err(Error::InvalidImage(
                        "image: selected partition overlaps another partition or sector zero"
                            .into(),
                    ));
                }
            }
            dev = Box::new(SlicedBackend::new_owned(dev, offset, len)?);
        }
        Ok(Self { dev, source })
    }
}

impl ImageBuilderWithCredentials<'_> {
    pub(super) fn create_device(&self, kind: ImageKind, path: &Path, size: u64) -> Result<Disk> {
        let encrypted = self.password.is_some();
        let dev: Box<dyn BlockDevice> = match (kind, self.password) {
            (ImageKind::Raw, None) => Box::new(FileBackend::create(path, size)?),
            #[cfg(feature = "qcow2")]
            (ImageKind::Qcow2, None) => Box::new(Qcow2Backend::create(path, size, 65536)?),
            #[cfg(feature = "luks")]
            (ImageKind::Raw, Some(password)) => {
                let default = crate::block::luks::FormatOpts::default();
                let opts = self.luks_options.unwrap_or(&default);
                let total = opts
                    .payload_offset()
                    .checked_add(size)
                    .ok_or_else(|| Error::InvalidArgument("image: LUKS size overflow".into()))?;
                let file = FileBackend::create(path, total)?;
                Box::new(crate::block::luks::format(file, password, opts)?)
            }
            #[cfg(feature = "qcow2-crypto")]
            (ImageKind::Qcow2, Some(password)) => {
                use crate::block::luks::{FormatOpts, KdfChoice, Version};
                let default = FormatOpts {
                    version: Version::V1,
                    kdf: KdfChoice::Pbkdf2 {
                        iterations: 2_000_000,
                    },
                    ..Default::default()
                };
                Box::new(Qcow2Backend::create_encrypted(
                    path,
                    size,
                    65536,
                    password,
                    self.luks_options.unwrap_or(&default),
                )?)
            }
            (_, Some(_)) => {
                return Err(Error::Unsupported(
                    "image: encryption needs the luks or qcow2-crypto feature".into(),
                ));
            }
            _ => return Err(Error::Unsupported("image: enable the qcow2 feature".into())),
        };
        let source = Source {
            kind,
            encrypted,
            partition: None,
            #[cfg(feature = "ext")]
            limit: dev.max_size().unwrap_or(u64::MAX),
        };
        Ok(Disk { dev, source })
    }
}
