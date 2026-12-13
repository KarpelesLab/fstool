#![cfg(feature = "btrfs")]

use fstool::block::MemoryBackend;
use fstool::fs::btrfs::Btrfs;
use fstool::inspect::{self, FsKind};

const SUPER: usize = 65536;

#[test]
fn magic_alone_is_not_a_valid_volume() {
    let mut bytes = vec![0; SUPER + 4096];
    bytes[SUPER + 64..SUPER + 72].copy_from_slice(b"_BHRfS_M");
    bytes[SUPER + 48..SUPER + 56].copy_from_slice(&(SUPER as u64).to_le_bytes());
    let mut dev = MemoryBackend::from_bytes(bytes.clone());
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Btrfs);
    let err = Btrfs::open(&mut dev).err().unwrap();
    assert!(err.to_string().contains("checksum"));
    bytes[SUPER + 136] = 2;
    let crc = fstool::crc::crc32c(&bytes[SUPER + 32..]);
    bytes[SUPER..SUPER + 4].copy_from_slice(&crc.to_le_bytes());
    assert!(matches!(
        Btrfs::open(&mut MemoryBackend::from_bytes(bytes)),
        Err(fstool::Error::Unsupported(_))
    ));
}

#[cfg(unix)]
mod external {
    use super::*;
    use fstool::block::{BlockDevice, FileBackend};
    use fstool::fs::Filesystem;
    use fstool::inspect::AnyFs;
    use std::fs;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::Path;
    use std::process::Command;

    fn fixture(profile: &str, large: bool) -> Option<(tempfile::TempDir, Vec<u8>)> {
        if Command::new("mkfs.btrfs")
            .arg("--version")
            .output()
            .is_err()
        {
            return None;
        }
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("root");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("sub/hello"), b"from btrfs").unwrap();
        std::os::unix::fs::symlink("sub/hello", src.join("link")).unwrap();
        let body: Vec<_> = (0..160017).map(|x| (x % 251) as u8).collect();
        fs::write(src.join("bytes"), &body).unwrap();
        fs::hard_link(src.join("bytes"), src.join("alias")).unwrap();
        let mut hole = fs::File::create(src.join("sparse")).unwrap();
        hole.seek(SeekFrom::Start(65537)).unwrap();
        hole.write_all(b"tail").unwrap();
        if large {
            for i in 0..225 {
                fs::write(src.join("sub").join(format!("file-{i}")), i.to_string()).unwrap();
            }
        }
        let image = tmp.path().join("disk");
        fs::File::create(&image)
            .unwrap()
            .set_len(128 << 20)
            .unwrap();
        let out = Command::new("mkfs.btrfs")
            .args([
                "-q",
                "-L",
                "reader",
                "-m",
                profile,
                "-n",
                "4096",
                "-s",
                "4096",
                "--rootdir",
            ])
            .arg(&src)
            .arg(&image)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        Some((tmp, body))
    }

    #[test]
    fn duplicated_metadata_multi_level_tree_and_uncompressed_data() {
        let Some((temp, body)) = fixture("dup", true) else {
            return;
        };
        let mut dev = FileBackend::open_read_only(temp.path().join("disk")).unwrap();
        let mut any = AnyFs::open(&mut dev).unwrap();
        assert_eq!(any.kind(), FsKind::Btrfs);
        assert_eq!(any.kind_string(), "btrfs");
        assert!(!any.supports_mutation());
        assert_eq!(any.list(&mut dev, "/sub").unwrap().len(), 226);
        assert_eq!(any.read_symlink(&mut dev, "link").unwrap(), "sub/hello");
        let mut data = Vec::new();
        any.copy_file_to(&mut dev, "/sub/hello", &mut data).unwrap();
        assert_eq!(data, b"from btrfs");
        data.clear();
        any.copy_file_to(&mut dev, "/sub/file-224", &mut data)
            .unwrap();
        assert_eq!(data, b"224");
        data.clear();
        any.copy_file_to(&mut dev, "/sparse", &mut data).unwrap();
        assert_eq!(&data[65537..], b"tail");
        assert!(data[..65537].iter().all(|&b| b == 0));
        let mut fs = inspect::open(&mut dev).unwrap();
        let attrs = fs.getattr(&mut dev, Path::new("/alias")).unwrap();
        assert_eq!(attrs.nlink, 2);
        assert_eq!(
            attrs.inode,
            fs.getattr(&mut dev, Path::new("/bytes")).unwrap().inode
        );
        let mut h = fs.open_file_ro(&mut dev, Path::new("/alias")).unwrap();
        assert_eq!(h.len(), body.len() as u64);
        h.seek(SeekFrom::Start(65533)).unwrap();
        data.clear();
        h.read_to_end(&mut data).unwrap();
        assert_eq!(data, body[65533..]);
    }

    #[test]
    fn single_metadata_tree_checksum_and_immutable_surface() {
        let Some((temp, _)) = fixture("single", false) else {
            return;
        };
        let path = temp.path().join("disk");
        let mut dev = FileBackend::open(&path).unwrap();
        let mut fs = Btrfs::open(&mut dev).unwrap();
        assert_eq!(fs.volume_name(), "reader");
        assert_eq!(fs.node_size(), 4096);
        assert_eq!(fs.sector_size(), 4096);
        assert!(matches!(
            fs.remove(&mut dev, Path::new("/bytes")),
            Err(fstool::Error::Immutable { .. })
        ));

        // Resolve the chunk root through the first system chunk stripe.
        let mut sb = [0; 4096];
        dev.read_at(SUPER as u64, &mut sb).unwrap();
        let u64_at = |i: usize| u64::from_le_bytes(sb[i..i + 8].try_into().unwrap());
        let logical = u64_at(88);
        let physical = u64_at(811 + 17 + 56) + (logical - u64_at(811 + 9));
        dev.write_at(physical + 32, &[0; 16]).unwrap();
        let err = Btrfs::open(&mut dev).err().unwrap();
        assert!(err.to_string().contains("checksum"));
    }
}
