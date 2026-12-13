#![cfg(all(feature = "cli", feature = "fat"))]

use fstool::Result;
use fstool::block::{BlockDevice, FileBackend};
use fstool::fs::{FileMeta, OpenFlags, StraightenOpts, StraightenStatus};
use fstool::inspect::{self, Target};
use std::io::Write;
use std::path::Path;
use std::process::Command;

fn command(dir: &Path, args: &[&str]) -> Vec<u8> {
    let output = Command::new(env!("CARGO_BIN_EXE_fstool"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

#[test]
fn straighten_preview_move_and_read_raw_data() -> Result<()> {
    let kinds = [
        "fat32",
        #[cfg(feature = "exfat")]
        "exfat",
    ];
    for kind in kinds {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        command(
            root,
            &["create", "-t", kind, "--size", "64MiB", "-o", "card.img"],
        );
        let img = root.join("card.img");
        let target = Target::parse(img.to_str().unwrap());
        let data = {
            let mut disk = FileBackend::open(&img)?;
            let mut fs = inspect::open(&mut disk)?;
            let unit = fs.statfs(&mut disk)?.block_size as usize;
            let data: Vec<_> = (0..unit + 63).map(|i| (i % 239) as u8).collect();
            // Allocate a bystander between the two halves of the file.
            for (name, contents) in [
                ("/boot.bin", &data[..unit]),
                ("/keep.bin", b"keep".as_slice()),
                ("/boot.bin", &data[unit..]),
            ] {
                let mut handle = fs.open_file_rw(
                    &mut disk,
                    Path::new(name),
                    OpenFlags {
                        create: true,
                        append: true,
                        ..Default::default()
                    },
                    Some(FileMeta::default()),
                )?;
                handle.write_all(contents)?;
                handle.sync()?;
            }
            fs.flush(&mut disk)?;
            disk.sync()?;
            data
        };
        // A read-only preview can run alongside a reader. Its proposed range
        // must not be advertised as the actual position of the bytes.
        let reader = FileBackend::open_read_only(&img)?;
        let preview = target.straighten_with("/boot.bin", &StraightenOpts { dry_run: true })?;
        assert_eq!(
            preview.status,
            StraightenStatus::WouldMove,
            "{kind}: {preview:?}"
        );
        assert_eq!(preview.fragments, 2);
        assert_eq!(preview.contiguous_range(), None);
        let plan: serde_json::Value = serde_json::from_slice(&command(
            root,
            &["straighten", "card.img", "/boot.bin", "-n", "--json"],
        ))
        .unwrap();
        assert_eq!(plan["status"], "would_move");
        assert_eq!(plan["offset"], preview.offset.unwrap());
        drop(reader);
        let report: serde_json::Value = serde_json::from_slice(&command(
            root,
            &[
                "straighten",
                "card.img",
                "--path-style",
                "native",
                r"\boot.bin",
                "--json",
            ],
        ))
        .unwrap();
        assert_eq!(report["status"], "moved");
        assert_eq!(report["file_size"], data.len());
        assert_eq!(report["valid_data_length"], data.len());
        assert_eq!(report["offset"], plan["offset"]);
        assert_eq!(report["original_offset"], plan["original_offset"]);
        let after = target.straighten("/boot.bin")?;
        assert_eq!(after.status, StraightenStatus::AlreadyContiguous);
        let range = after.contiguous_range().unwrap();
        assert_eq!(range.start, report["offset"].as_u64().unwrap());
        let mut raw = vec![0; (range.end - range.start) as usize];
        FileBackend::open_read_only(&img)?.read_at(range.start, &mut raw)?;
        assert_eq!(raw, data);
        assert_eq!(command(root, &["cat", "card.img", "/keep.bin"]), b"keep");
        assert_eq!(command(root, &["cat", "card.img", "/boot.bin"]), data);
        assert!(target.straighten("/missing").is_err());
        assert!(target.straighten("/").is_err());
    }
    Ok(())
}
