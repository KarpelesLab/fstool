#![cfg(all(feature = "std", feature = "fat"))]

use fstool::{
    Error, Image, Result,
    fs::{OpenFlags, Placement, StraightenStatus},
};
use std::io::Write;

#[test]
fn hosted_placement_on_both_formats() -> Result<()> {
    let formats = [
        Image::builder().fat32(),
        #[cfg(feature = "exfat")]
        Image::builder().exfat(),
    ];
    for builder in formats {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("card.raw");
        let mut img = builder.max_size(64 << 20).create(&path)?;
        let p = Placement {
            alignment: 1 << 20,
            min_offset: 8 << 20,
            end: Some((8 << 20) + 8192),
        };
        img.create_contiguous_in("/reserved.bin", 6000, p)?;
        assert_eq!(img.file_layout("/reserved.bin")?.extents[0].offset, 8 << 20);
        assert_eq!(img.read("/reserved.bin")?, vec![0; 6000]);
        assert!(img.create_contiguous("/reserved.bin", 0).is_err());
        assert_eq!(img.metadata("/reserved.bin")?.size, 6000);
        let before = img.free_space_stats()?;
        assert!(matches!(
            img.create_contiguous_in("/fail.bin", 8192, p),
            Err(Error::NoSpace { .. })
        ));
        assert_eq!(img.free_space_stats()?, before);
        assert!(img.metadata("/fail.bin").is_err());
        img.create_contiguous("/file", 2048)?;
        {
            let mut file = img.open_file_rw("/file", OpenFlags::default())?;
            file.write_all(b"test")?;
            file.sync()?;
        }
        img.preallocate("/file", 17221)?;
        img.preallocate("/file", 7)?;
        let contents = img.read("/file")?;
        assert_eq!(&contents[..4], b"test");
        assert_eq!(&contents[4..], vec![0; 17217]);
        let placement = Placement {
            alignment: 1 << 20,
            min_offset: 10 << 20,
            ..Default::default()
        };
        let moved = img.straighten_in("/file", placement, &Default::default())?;
        assert_eq!(moved.status, StraightenStatus::Moved);
        assert_eq!(moved.offset, Some(10 << 20));
        img.verify()?;
        img.close()?;
        let mut ro = Image::open_read_only(&path)?;
        assert_eq!(ro.read("/file")?, contents);
        assert!(ro.create_contiguous("/no", 1).is_err());
        assert!(ro.preallocate("/file", 2 << 20).is_err());
        assert_eq!(ro.file_layout("/file")?.extents.len(), 1);
    }
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn layout_creation_growth_and_free_space_json() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("card.img");
    Image::builder()
        .fat32()
        .max_size(64 << 20)
        .create(&path)?
        .close()?;
    let run = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_fstool"))
            .current_dir(dir.path())
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    let space = run(&["free-space", "card.img"]);
    let created = run(&[
        "create-contiguous",
        "card.img",
        "/file",
        "1234",
        "--align",
        "4KiB",
        "--min-offset",
        "8M",
    ]);
    assert_eq!(created["extents"][0]["offset"], 8 << 20);
    assert_eq!(created, run(&["layout", "card.img", "/file"]));
    assert_eq!(
        run(&["preallocate", "card.img", "/file", "8KiB"])["file_size"],
        8192
    );
    assert_eq!(
        run(&[
            "straighten",
            "card.img",
            "/file",
            "--min-offset",
            "10M",
            "--align",
            "1M",
            "--dry-run"
        ])["offset"],
        10 << 20
    );
    let after = run(&["free-space", "card.img"]);
    assert_eq!(
        space["free_bytes"].as_u64().unwrap() - after["free_bytes"].as_u64().unwrap(),
        8192
    );
    Ok(())
}
