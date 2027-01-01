//! Shared destinations for browser file lists, file-backed repacks and
//! MemImage conversion. The source is walked once, without a sizing pass.

use crate::block::BlockDevice;
use crate::repack::RepackSink;
use crate::{Error, Result};

#[derive(Default)]
pub(crate) struct StreamOptions {
    pub volume_id: String,
    pub store_zip: bool,
}

/// Write to an initially empty, growable device. Returns the exact byte
/// length, including any padding required by the format. The caller owns
/// the source walk and its policy on unreadable entries.
pub(crate) fn write_streaming(
    target: &str,
    dst: &mut dyn BlockDevice,
    opts: &StreamOptions,
    walk: impl FnOnce(&mut dyn RepackSink) -> Result<()>,
) -> Result<u64> {
    if opts.store_zip && target != "zip" {
        return Err(Error::InvalidArgument("store only applies to ZIP".into()));
    }
    if !opts.volume_id.is_empty() && !matches!(target, "iso" | "iso9660" | "udf") {
        return Err(Error::InvalidArgument(
            "volume ID requires ISO or UDF".into(),
        ));
    }
    #[cfg(feature = "tar")]
    if target == "tar" || target.starts_with("tar.") {
        use std::io::{BufWriter, Write};
        // Keep the buffer outside the codec so its trailer also reaches
        // the device before we determine the length.
        let mut out = BufWriter::with_capacity(256 << 10, &mut *dst);
        {
            let writer: Box<dyn Write + '_> = match target.strip_prefix("tar.") {
                Some(name) => {
                    let algo = super::tar_codec(name).ok_or_else(|| {
                        Error::InvalidArgument(format!("unknown tar codec {name:?}"))
                    })?;
                    crate::compression::make_writer(algo, &mut out)?
                }
                None => Box::new(&mut out),
            };
            let mut sink = crate::repack::TarStreamSink::with_writer(writer);
            walk(&mut sink)?;
            sink.finish()?;
        }
        out.flush()?;
        drop(out);
        return Ok(dst.total_size());
    }

    #[cfg(any(feature = "iso9660", feature = "udf"))]
    let volume_id = if opts.volume_id.is_empty() {
        "FSTOOL".into()
    } else {
        opts.volume_id.clone()
    };

    #[cfg(any(
        feature = "archive",
        feature = "iso9660",
        feature = "udf",
        feature = "squashfs",
        feature = "cramfs",
        feature = "grf"
    ))]
    {
        use crate::fs::{Filesystem, FilesystemFactory};
        fn format<F: FilesystemFactory + 'static>(
            dst: &mut dyn BlockDevice,
            opts: F::FormatOpts,
        ) -> Result<Box<dyn Filesystem>> {
            Ok(Box::new(F::format(dst, &opts)?))
        }
        let mut fs = match target {
            #[cfg(feature = "archive")]
            "zip" => {
                use crate::fs::archive::zip::{Compression, ZipFormatOpts, ZipFs};
                let mut zip = ZipFormatOpts::default();
                if opts.store_zip || !zip.method.enabled() {
                    zip.method = Compression::Stored;
                }
                format::<ZipFs>(dst, zip)?
            }
            #[cfg(feature = "sevenz-write")]
            "7z" | "sevenz" => {
                format::<crate::fs::archive::sevenz_write::SevenZWriterFs>(dst, Default::default())?
            }
            #[cfg(feature = "archive")]
            "cpio" => format::<crate::fs::archive::cpio::CpioFs>(
                dst,
                crate::fs::archive::cpio::CpioFormatOpts,
            )?,
            #[cfg(feature = "archive")]
            "ar" => {
                format::<crate::fs::archive::ar::ArFs>(dst, crate::fs::archive::ar::ArFormatOpts)?
            }
            #[cfg(feature = "iso9660")]
            "iso" | "iso9660" => format::<crate::fs::iso9660::Iso9660>(
                dst,
                crate::fs::iso9660::FormatOpts {
                    volume_id,
                    application_id: "fstool".into(),
                    ..Default::default()
                },
            )?,
            #[cfg(feature = "udf")]
            "udf" => format::<crate::fs::udf::Udf>(
                dst,
                crate::fs::udf::FormatOpts {
                    volume_id,
                    application_id: "fstool".into(),
                    ..Default::default()
                },
            )?,
            #[cfg(feature = "squashfs")]
            "squashfs" => format::<crate::fs::squashfs::Squashfs>(dst, Default::default())?,
            #[cfg(feature = "cramfs")]
            "cramfs" => format::<crate::fs::cramfs::Cramfs>(dst, Default::default())?,
            #[cfg(feature = "grf")]
            "grf" => format::<crate::fs::grf::Grf>(dst, Default::default())?,
            other => return Err(super::unknown_target(other)),
        };
        walk(&mut crate::repack::FsSink::new(fs.as_mut(), dst).lossy())?;
        fs.flush(dst)?;
        let size = fs.image_len().unwrap_or_else(|| dst.total_size());
        // isoinfo scans sectors 16 through 47 even when the descriptor
        // terminator and all file data fit in a much smaller image.
        let size = if matches!(target, "iso" | "iso9660") {
            size.max(48 * 2048)
        } else {
            size
        };
        dst.grow_to(size)?;
        Ok(size)
    }
    #[cfg(not(any(
        feature = "archive",
        feature = "iso9660",
        feature = "udf",
        feature = "squashfs",
        feature = "cramfs",
        feature = "grf"
    )))]
    {
        let _ = (walk, dst);
        Err(super::unknown_target(target))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;
    use crate::memconv::{MemImage, supported_targets};
    use crate::repack::RepackMeta;

    #[test]
    fn streaming_targets_need_no_size_or_second_walk() {
        for t in supported_targets().into_iter().filter(|t| t.streaming) {
            let mut dst = MemoryBackend::growable();
            let data = b"contents";
            let size = write_streaming(t.id, &mut dst, &StreamOptions::default(), |sink| {
                sink.put_file(
                    "/hello.txt",
                    &mut &data[..],
                    data.len() as u64,
                    RepackMeta {
                        mode: 0o644,
                        ..Default::default()
                    },
                    &[],
                )
            })
            .unwrap_or_else(|e| panic!("{}: {e}", t.id));
            assert_eq!(size, dst.total_size(), "{}", t.id);
            if t.id == "iso" {
                assert!(size >= 48 * 2048);
            }
            let mut out =
                MemImage::open(dst.into_bytes()).unwrap_or_else(|e| panic!("{}: {e}", t.id));
            assert_eq!(
                out.read_file("/hello.txt")
                    .unwrap_or_else(|e| panic!("{}: {e}", t.id)),
                data,
                "{}",
                t.id
            );
        }
    }

    #[cfg(feature = "iso9660")]
    #[test]
    fn iso_refuses_unrepresentable_files_before_reading() {
        let mut dst = MemoryBackend::growable();
        let err = write_streaming("iso", &mut dst, &StreamOptions::default(), |sink| {
            sink.put_file(
                "/large",
                &mut std::io::empty(),
                1 << 32,
                RepackMeta::default(),
                &[],
            )
        })
        .unwrap_err();
        assert!(err.to_string().contains("UDF"));
        assert_eq!(dst.total_size(), 0);
    }

    #[cfg(feature = "archive")]
    #[test]
    fn archive_wrappers_preserve_declared_lengths_on_short_input() {
        // The Filesystem default buffers the entire body and substitutes
        // its actual size. Each archive wrapper must reach the streaming
        // builder, which detects EOF even for a borrowed, non-seekable body.
        for target in [
            "zip",
            "cpio",
            "ar",
            #[cfg(feature = "sevenz-write")]
            "7z",
        ] {
            let mut dst = MemoryBackend::growable();
            let result = write_streaming(target, &mut dst, &StreamOptions::default(), |sink| {
                sink.put_file("/file", &mut &b"x"[..], 2, RepackMeta::default(), &[])
            });
            assert!(
                matches!(result, Err(Error::Io(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof),
                "{target}: {result:?}"
            );
        }
    }
}
