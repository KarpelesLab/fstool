#![cfg(feature = "ext")]
//! ext external journal (`IMAGE.journal`) checked against e2fsprogs:
//! an image attached to its journal passes `e2fsck -fn -j <journal>`, a
//! settled one passes a plain `e2fsck -fn`, dumpe2fs reports the journal
//! features of each state, and e2fsck replays a transaction a crash left
//! in the journal file. Each test skips when its tool is missing.

use std::path::Path;
use std::process::{Command, Output};

use fstool::block::{BlockDevice, FileBackend};

#[path = "ext_common/linked_crash.rs"]
mod linked_crash;
use fstool::fs::ext::extjournal;
use fstool::fs::ext::{Ext, FormatOpts, FsKind};
use fstool::fs::{FileMeta, FileSource, Filesystem};
use linked_crash::Linked;

fn which(tool: &str) -> Option<std::path::PathBuf> {
    let out = Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {tool}"))
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?;
    let p = s.trim();
    if p.is_empty() { None } else { Some(p.into()) }
}

fn have_tools() -> bool {
    for t in ["e2fsck", "dumpe2fs"] {
        if which(t).is_none() {
            eprintln!("skipping: {t} not installed");
            return false;
        }
    }
    true
}

fn run(cmd: &str, args: &[&std::ffi::OsStr]) -> Output {
    Command::new(cmd).args(args).output().unwrap()
}

fn show(o: &Output) -> String {
    format!(
        "exit {:?}\nstdout:\n{}\nstderr:\n{}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn e2fsck_n(image: &Path, journal: Option<&Path>) -> Output {
    let mut args: Vec<&std::ffi::OsStr> = vec!["-fn".as_ref()];
    if let Some(j) = journal {
        args.push("-j".as_ref());
        args.push(j.as_os_str());
    }
    args.push(image.as_os_str());
    run("e2fsck", &args)
}

/// `dumpe2fs -h` output of `image`.
fn dumpe2fs(image: &Path) -> String {
    let o = run("dumpe2fs", &["-h".as_ref(), image.as_os_str()]);
    assert!(o.status.success(), "dumpe2fs failed: {}", show(&o));
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn features_line(dump: &str) -> String {
    dump.lines()
        .find(|l| l.starts_with("Filesystem features:"))
        .unwrap_or_default()
        .to_string()
}

fn format_image(path: &Path, block_size: u32, blocks: u32) -> (Ext, FileBackend) {
    let mut dev = FileBackend::create(path, blocks as u64 * block_size as u64).unwrap();
    let mut opts = FormatOpts::default();
    opts.kind = FsKind::Ext4;
    opts.block_size = block_size;
    opts.blocks_count = blocks;
    opts.inodes_count = 1024;
    opts.uuid = *b"fstool-extjrnl-0";
    opts.external_journal = true;
    opts.prezeroed = true;
    let ext = Ext::format_with(&mut dev, &opts).unwrap();
    (ext, dev)
}

/// Start a session like `extjournal::begin_session` does, but with the
/// journal file behind a [`Linked`] follower, so a crash of the image
/// stops the journal too.
fn begin_linked_session(
    ext: &mut Ext,
    dev: &mut dyn BlockDevice,
    journal: &Path,
    flag: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    let blocks = extjournal::default_journal_blocks(ext.layout.blocks_count as u64);
    let j = extjournal::create_journal_file(journal, ext.layout.block_size, blocks).unwrap();
    ext.attach_external_journal(dev, Box::new(Linked::follower(j, flag.clone())))
        .unwrap();
}

fn put(ext: &mut Ext, dev: &mut dyn BlockDevice, path: &str, body: Vec<u8>) {
    let len = body.len() as u64;
    ext.create_file(
        dev,
        Path::new(path),
        FileSource::Reader {
            reader: Box::new(std::io::Cursor::new(body)),
            len,
        },
        FileMeta::default(),
    )
    .unwrap();
}

fn read(ext: &mut Ext, dev: &mut dyn BlockDevice, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    std::io::Read::read_to_end(&mut ext.read_file(dev, Path::new(path)).unwrap(), &mut out)
        .unwrap();
    out
}

#[test]
fn attached_and_settled_images_pass_e2fsck() {
    if !have_tools() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("disk.ext4");
    let journal = extjournal::journal_path_for(&image);

    let (mut ext, mut dev) = format_image(&image, 4096, 16384);
    extjournal::begin_session(&mut ext, &mut dev, &journal).unwrap();
    assert!(journal.exists());
    ext.create_dir(&mut dev, Path::new("/dir"), FileMeta::default())
        .unwrap();
    for i in 0..40 {
        put(
            &mut ext,
            &mut dev,
            &format!("/dir/f{i}"),
            vec![i as u8; 1000 + i * 300],
        );
    }
    put(&mut ext, &mut dev, "/big", vec![0xA5; 3 << 20]);
    ext.flush(&mut dev).unwrap();

    // Attached: the image names its external journal and e2fsck, given
    // the file, finds both consistent.
    let o = e2fsck_n(&image, Some(&journal));
    assert!(
        o.status.success(),
        "e2fsck -j on attached image: {}",
        show(&o)
    );
    let dump = dumpe2fs(&image);
    let feats = features_line(&dump);
    assert!(feats.contains("has_journal"), "{dump}");
    assert!(!feats.contains("needs_recovery"), "{dump}");
    let uuid_line = dump
        .lines()
        .find(|l| l.starts_with("Journal UUID:"))
        .unwrap_or_else(|| panic!("no Journal UUID line:\n{dump}"));
    assert!(!uuid_line.contains("<none>"), "{uuid_line}");
    // The journal file is a journal device in its own right.
    let jdump = run("dumpe2fs", &["-h".as_ref(), journal.as_os_str()]);
    assert!(
        jdump.status.success(),
        "dumpe2fs on journal: {}",
        show(&jdump)
    );
    assert!(
        String::from_utf8_lossy(&jdump.stdout).contains("journal_dev"),
        "{}",
        show(&jdump)
    );

    // A second transaction on the attached image.
    ext.remove(&mut dev, Path::new("/dir/f3")).unwrap();
    put(&mut ext, &mut dev, "/dir/late", b"late".to_vec());
    ext.flush(&mut dev).unwrap();
    let o = e2fsck_n(&image, Some(&journal));
    assert!(
        o.status.success(),
        "e2fsck -j after 2nd commit: {}",
        show(&o)
    );

    // Settled: a plain journal-less ext4, and the file is gone.
    extjournal::end_session(&mut ext, &mut dev, &journal).unwrap();
    drop(ext);
    drop(dev);
    assert!(!journal.exists());
    let o = e2fsck_n(&image, None);
    assert!(o.status.success(), "e2fsck on settled image: {}", show(&o));
    let dump = dumpe2fs(&image);
    let feats = features_line(&dump);
    assert!(!feats.contains("has_journal"), "{dump}");
    assert!(!feats.contains("needs_recovery"), "{dump}");

    let mut dev = FileBackend::open(&image).unwrap();
    let mut ext = Ext::open(&mut dev).unwrap();
    assert_eq!(read(&mut ext, &mut dev, "/dir/late"), b"late");
    assert_eq!(read(&mut ext, &mut dev, "/big").len(), 3 << 20);
}

/// A crash between the journal commit and the checkpoint: e2fsck replays
/// our transaction from the external journal file, and the result is a
/// consistent filesystem holding the file the transaction created.
#[test]
fn e2fsck_replays_a_crashed_session_from_the_journal_file() {
    if !have_tools() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("crash.ext4");
    let journal = extjournal::journal_path_for(&image);

    let (mut ext, mut dev) = format_image(&image, 1024, 16384);
    let flag = linked_crash::flag();
    begin_linked_session(&mut ext, &mut dev, &journal, &flag);
    put(
        &mut ext,
        &mut dev,
        "/kept",
        b"committed before the crash".to_vec(),
    );
    ext.flush(&mut dev).unwrap();
    ext.create_dir(&mut dev, Path::new("/sub"), FileMeta::default())
        .unwrap();
    put(&mut ext, &mut dev, "/sub/new", vec![7u8; 5000]);
    // The first image write of this flush is the superblock flagging
    // needs_recovery; the machine stops right after it, journal file
    // included, so the checkpoint and the log's clean mark are lost.
    let mut cdev = Linked::leader(dev, 1, flag.clone());
    ext.flush(&mut cdev).unwrap();
    assert!(linked_crash::crashed(&flag));
    drop(ext);
    drop(cdev);

    let dump = dumpe2fs(&image);
    assert!(features_line(&dump).contains("needs_recovery"), "{dump}");

    let o = run(
        "e2fsck",
        &[
            "-fy".as_ref(),
            "-j".as_ref(),
            journal.as_os_str(),
            image.as_os_str(),
        ],
    );
    // 0 = clean, 1 = errors corrected (the summary counts written before
    // the checkpoint may be refreshed); anything else is a failure.
    assert!(
        matches!(o.status.code(), Some(0 | 1)),
        "e2fsck -fy -j replay: {}",
        show(&o)
    );
    let o = e2fsck_n(&image, Some(&journal));
    assert!(o.status.success(), "e2fsck -fn after replay: {}", show(&o));

    // fstool sees the replayed file, and settles the image.
    let mut dev = FileBackend::open(&image).unwrap();
    let mut ext = Ext::open(&mut dev).unwrap();
    extjournal::recover(&mut ext, &mut dev, &journal).unwrap();
    assert_eq!(read(&mut ext, &mut dev, "/sub/new"), vec![7u8; 5000]);
    assert_eq!(
        read(&mut ext, &mut dev, "/kept"),
        b"committed before the crash"
    );
    drop(ext);
    drop(dev);
    assert!(!journal.exists());
    let o = e2fsck_n(&image, None);
    assert!(o.status.success(), "e2fsck on settled image: {}", show(&o));
}

/// fstool itself replays a crashed session (no e2fsck involved), then
/// the settled image passes e2fsck.
#[test]
fn fstool_recovers_a_crashed_session() {
    if !have_tools() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("self.ext4");
    let journal = extjournal::journal_path_for(&image);

    let (mut ext, mut dev) = format_image(&image, 4096, 8192);
    let flag = linked_crash::flag();
    begin_linked_session(&mut ext, &mut dev, &journal, &flag);
    put(&mut ext, &mut dev, "/x", vec![1u8; 70_000]);
    let mut cdev = Linked::leader(dev, 1, flag.clone());
    ext.flush(&mut cdev).unwrap();
    drop(ext);
    drop(cdev);

    let mut dev = FileBackend::open(&image).unwrap();
    let mut ext = Ext::open(&mut dev).unwrap();
    assert!(ext.needs_recovery());
    assert!(extjournal::recover(&mut ext, &mut dev, &journal).unwrap());
    assert_eq!(read(&mut ext, &mut dev, "/x"), vec![1u8; 70_000]);
    drop(ext);
    drop(dev);
    assert!(!journal.exists());
    let o = e2fsck_n(&image, None);
    assert!(
        o.status.success(),
        "e2fsck after fstool recovery: {}",
        show(&o)
    );
}
