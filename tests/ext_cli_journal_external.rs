//! The CLI around ext write sessions and their external journal file:
//!
//! * `fstool add` / `shell` on an ext4 without a journal of its own
//!   journal into `IMAGE.journal` while they write and leave no file and
//!   a clean image behind; ext2 gets no journal unless `--ext-journal`
//!   asks; `--no-journal` writes without one, and a directory the journal
//!   file cannot be created in fails with an error naming that flag.
//! * A session killed mid-write, or crashed inside a commit, is
//!   recoverable: `fstool settle` replays the journal file, detaches and
//!   deletes it, and says so; it is a no-op on a clean image, removes a
//!   stale journal file, and explains how to repair an image whose
//!   journal file is gone.
//! * `fstool repack` can write an ext image that grows on demand,
//!   and `-O` reaches an ext destination's formatter.
//!
//! e2fsprogs checks run when `e2fsck` / `dumpe2fs` are installed and are
//! skipped otherwise; everything else needs only the fstool binary.

#![cfg(all(feature = "cli", feature = "ext"))]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

#[path = "ext_common/linked_crash.rs"]
mod linked_crash;
use linked_crash::Linked;

use fstool::block::{BlockDevice, FileBackend};
use fstool::fs::ext::extjournal;
use fstool::fs::ext::{Ext, FormatOpts, FsKind};
use fstool::fs::{FileMeta, FileSource, Filesystem};

const FSTOOL: &str = env!("CARGO_BIN_EXE_fstool");

fn have(tool: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {tool}"))
        .stdout(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn show(o: &Output) -> String {
    format!(
        "exit {:?}\nstdout:\n{}\nstderr:\n{}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// Run the fstool binary.
fn fstool_raw(args: &[&std::ffi::OsStr]) -> Output {
    Command::new(FSTOOL)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// Run the fstool binary; it must succeed.
fn fstool(args: &[&std::ffi::OsStr]) -> Output {
    let o = fstool_raw(args);
    assert!(o.status.success(), "fstool {args:?}: {}", show(&o));
    o
}

/// `e2fsck -fn` (with `-j journal` when given) must pass; skipped when
/// e2fsprogs is missing.
fn e2fsck_clean(image: &Path, journal: Option<&Path>) {
    if !have("e2fsck") {
        eprintln!("e2fsck not installed: skipping the e2fsck check");
        return;
    }
    let mut cmd = Command::new("e2fsck");
    cmd.arg("-fn");
    if let Some(j) = journal {
        cmd.arg("-j").arg(j);
    }
    let o = cmd.arg(image).output().unwrap();
    assert!(
        o.status.success(),
        "e2fsck -fn {}: {}",
        image.display(),
        show(&o)
    );
}

fn pattern(len: usize, seed: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_mul(31).wrapping_add(seed) % 251) as u8)
        .collect()
}

fn write_host(dir: &Path, name: &str, body: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    p
}

/// `fstool create -t KIND -O OPTS SRC -o IMG`.
fn create(kind: &str, opts: Option<&str>, src: &Path, img: &Path) {
    let mut args: Vec<&std::ffi::OsStr> = vec!["create".as_ref(), "-t".as_ref(), kind.as_ref()];
    if let Some(o) = opts {
        args.push("-O".as_ref());
        args.push(o.as_ref());
    }
    args.extend([src.as_os_str(), "-o".as_ref(), img.as_os_str()]);
    fstool(&args);
}

fn cat(img: &Path, path: &str) -> Vec<u8> {
    fstool(&["cat".as_ref(), img.as_os_str(), path.as_ref()]).stdout
}

/// Whether the superblock of `img` still names an (external) journal.
fn names_journal(img: &Path) -> bool {
    let mut dev = FileBackend::open_read_only(img).unwrap();
    let ext = Ext::open(&mut dev).unwrap();
    ext.external_journal_uuid().is_some()
}

/// A source tree with one file, and a scratch dir for host files.
fn fixture(tmp: &Path) -> (PathBuf, PathBuf, Vec<u8>) {
    let src = tmp.join("src");
    let host = tmp.join("host");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&host).unwrap();
    let body = pattern(9_000, 3);
    std::fs::write(src.join("orig"), &body).unwrap();
    (src, host, body)
}

/// A running `fstool shell IMG` with its stdin and stdout piped.
struct Shell {
    child: std::process::Child,
    out: BufReader<std::process::ChildStdout>,
}

impl Shell {
    fn spawn(pre: &[&str], img: &Path) -> Self {
        let mut child = Command::new(FSTOOL)
            .args(pre)
            .arg("shell")
            .arg(img)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        Self { child, out }
    }

    /// Send one command and wait for the output line containing `expect`
    /// (the shell has finished the command, flush included, once it
    /// prints it).
    fn run(&mut self, cmd: &str, expect: &str) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{cmd}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        loop {
            line.clear();
            let n = self.out.read_line(&mut line).unwrap();
            assert!(n > 0, "shell exited before printing {expect:?}");
            if line.contains(expect) {
                return;
            }
        }
    }

    /// Close stdin (EOF ends the shell) and wait for a clean exit.
    fn finish(mut self) {
        drop(self.child.stdin.take());
        let st = self.child.wait().unwrap();
        assert!(st.success(), "shell exited with {st}");
    }

    /// SIGKILL, as a crash or `kill -9` would end it.
    fn kill(mut self) {
        self.child.kill().unwrap();
        let _ = self.child.wait();
    }
}

impl Drop for Shell {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A plain `fstool add` on an ext4 with no journal inode journals into
/// the sibling file while it runs and leaves no file, and a clean,
/// journal-less image, behind.
#[test]
fn add_on_journalless_ext4_leaves_no_journal_and_a_clean_image() {
    let tmp = tempfile::tempdir().unwrap();
    let (src, host, orig) = fixture(tmp.path());
    let img = tmp.path().join("plain.ext4");
    create("ext4", Some("external_journal=true"), &src, &img);
    let journal = extjournal::journal_path_for(&img);
    assert!(!journal.exists());

    let body = pattern(40_000, 9);
    let h = write_host(&host, "new", &body);
    fstool(&[
        "add".as_ref(),
        img.as_os_str(),
        h.as_os_str(),
        "/new".as_ref(),
    ]);
    assert!(!journal.exists(), "add must delete {}", journal.display());
    assert!(!names_journal(&img), "add must leave a settled image");
    e2fsck_clean(&img, None);
    assert_eq!(cat(&img, "/new"), body);
    assert_eq!(cat(&img, "/orig"), orig);

    fstool(&["rm".as_ref(), img.as_os_str(), "/orig".as_ref()]);
    assert!(!journal.exists());
    e2fsck_clean(&img, None);
}

#[test]
fn invalid_paths_do_not_start_a_new_journal() {
    let tmp = tempfile::tempdir().unwrap();
    let (src, host, orig) = fixture(tmp.path());
    let img = tmp.path().join("plain.ext4");
    let h = write_host(&host, "new", b"new");
    std::fs::create_dir(src.join("dir")).unwrap();
    std::fs::write(src.join("dir/item"), b"inside").unwrap();
    create("ext4", Some("autogrow=true"), &src, &img);
    let journal = extjournal::journal_path_for(&img);
    let before = std::fs::read(&img).unwrap();
    let disk = img.as_os_str();
    for args in [
        vec!["rm".as_ref(), disk, "/missing".as_ref()],
        vec!["rm".as_ref(), disk, "/dir".as_ref()],
        vec!["rm".as_ref(), disk, "/".as_ref()],
        vec!["add".as_ref(), disk, h.as_os_str(), "/orig".as_ref()],
        vec!["add".as_ref(), disk, h.as_os_str(), "/absent/new".as_ref()],
        vec!["add".as_ref(), disk, h.as_os_str(), "/orig/new".as_ref()],
    ] {
        let out = fstool_raw(&args);
        assert!(!out.status.success(), "{args:?}: {}", show(&out));
        assert!(!journal.exists(), "{args:?} left a journal");
        assert!(
            std::fs::read(&img).unwrap() == before,
            "{args:?} modified the image"
        );
    }
    assert_eq!(cat(&img, "/orig"), orig);
    e2fsck_clean(&img, None);
    fstool(&["rm".as_ref(), disk, "/dir/item".as_ref()]);
    fstool(&["rm".as_ref(), disk, "/dir".as_ref()]);
    e2fsck_clean(&img, None);
}

/// While a write session is open its journal file exists and the image
/// names it; closing the session settles both.
#[test]
fn shell_session_journals_while_open() {
    let tmp = tempfile::tempdir().unwrap();
    let (src, host, _) = fixture(tmp.path());
    let img = tmp.path().join("sess.ext4");
    create("ext4", Some("autogrow=true"), &src, &img);
    let journal = extjournal::journal_path_for(&img);

    let body = pattern(20_000, 4);
    let h = write_host(&host, "f", &body);
    let mut sh = Shell::spawn(&[], &img);
    sh.run(&format!("put {} /f", h.display()), "put ");
    assert!(journal.exists(), "an open session journals into its file");
    #[cfg(any(unix, windows))]
    assert!(matches!(FileBackend::open_read_only(&img),
        Err(fstool::Error::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock));
    // Read a static byte copy to inspect the superblock while the shell
    // holds the writer lock on the original.
    let copy = tmp.path().join("checkpoint.ext4");
    std::fs::copy(&img, &copy).unwrap();
    assert!(names_journal(&copy));
    e2fsck_clean(&img, Some(&journal));
    sh.finish();
    assert!(!journal.exists());
    assert!(!names_journal(&img));
    e2fsck_clean(&img, None);
    assert_eq!(cat(&img, "/f"), body);
}

/// ext2 has no journal by design: no file unless `--ext-journal`.
#[test]
fn ext2_journals_only_when_asked() {
    let tmp = tempfile::tempdir().unwrap();
    let (src, host, _) = fixture(tmp.path());
    let img = tmp.path().join("two.ext2");
    create("ext2", None, &src, &img);
    let journal = extjournal::journal_path_for(&img);
    let h = write_host(&host, "f", &pattern(5_000, 1));

    let mut sh = Shell::spawn(&[], &img);
    sh.run(&format!("put {} /a", h.display()), "put ");
    assert!(!journal.exists(), "ext2 gets no journal by default");
    sh.finish();

    let mut sh = Shell::spawn(&["--ext-journal"], &img);
    sh.run(&format!("put {} /b", h.display()), "put ");
    assert!(journal.exists(), "--ext-journal journals an ext2 too");
    sh.finish();
    assert!(!journal.exists());
    assert!(!names_journal(&img));
    e2fsck_clean(&img, None);
}

/// `--no-journal` writes without the file; a directory the file cannot
/// be created in is an error that names the flag.
// Directory permissions are what make the journal file uncreatable;
// Windows has no mode bits to clear.
#[cfg(unix)]
#[test]
fn no_journal_flag_and_unwritable_directory() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let (src, host, _) = fixture(tmp.path());
    let dir = tmp.path().join("ro");
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join("img.ext4");
    create("ext4", Some("external_journal=true"), &src, &img);
    let journal = extjournal::journal_path_for(&img);
    let h = write_host(&host, "f", &pattern(7_000, 2));

    // Without journal: the shell's session creates no file.
    let mut sh = Shell::spawn(&["--no-journal"], &img);
    sh.run(&format!("put {} /nj", h.display()), "put ");
    assert!(!journal.exists(), "--no-journal must not create the file");
    sh.finish();
    e2fsck_clean(&img, None);

    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    // Root ignores directory permissions; nothing to test then.
    let probe = dir.join("probe");
    if std::fs::write(&probe, b"x").is_ok() {
        let _ = std::fs::remove_file(&probe);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        eprintln!("skipping the read-only directory check: running as root");
        return;
    }
    let o = fstool_raw(&[
        "add".as_ref(),
        img.as_os_str(),
        h.as_os_str(),
        "/x".as_ref(),
    ]);
    let msg = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(!o.status.success(), "add must fail: {}", show(&o));
    assert!(msg.contains("--no-journal"), "{msg}");
    assert!(msg.contains(&journal.display().to_string()), "{msg}");
    fstool(&[
        "--no-journal".as_ref(),
        "add".as_ref(),
        img.as_os_str(),
        h.as_os_str(),
        "/x".as_ref(),
    ]);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!journal.exists());
    e2fsck_clean(&img, None);
    assert_eq!(cat(&img, "/x"), pattern(7_000, 2));
}

/// A session killed between two commits leaves the image attached to a
/// clean journal file; `fstool settle` detaches and deletes it, and every
/// file the session wrote is there.
#[test]
fn killed_session_is_settled_by_fstool_settle() {
    let tmp = tempfile::tempdir().unwrap();
    let (src, host, orig) = fixture(tmp.path());
    let img = tmp.path().join("kill.ext4");
    create("ext4", Some("external_journal=true"), &src, &img);
    let journal = extjournal::journal_path_for(&img);
    let body = pattern(30_000, 8);
    let h = write_host(&host, "k", &body);

    let mut sh = Shell::spawn(&[], &img);
    sh.run(&format!("put {} /k", h.display()), "put ");
    sh.kill();
    assert!(journal.exists(), "a killed session leaves its journal file");
    assert!(names_journal(&img));
    e2fsck_clean(&img, Some(&journal));

    let o = fstool(&["settle".as_ref(), img.as_os_str()]);
    let said = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(said.contains("detached"), "{said}");
    assert!(!journal.exists());
    assert!(!names_journal(&img));
    e2fsck_clean(&img, None);
    assert_eq!(cat(&img, "/k"), body);
    assert_eq!(cat(&img, "/orig"), orig);

    // Settling again changes nothing.
    let before = std::fs::read(&img).unwrap();
    let o = fstool(&["settle".as_ref(), img.as_os_str()]);
    let said = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(said.contains("nothing to do"), "{said}");
    assert!(
        std::fs::read(&img).unwrap() == before,
        "a no-op settle wrote"
    );
}

fn format_external(image: &Path) -> (Ext, FileBackend) {
    let mut dev = FileBackend::create(image, 8 << 20).unwrap();
    let mut opts = FormatOpts::default();
    opts.kind = FsKind::Ext4;
    opts.block_size = 1024;
    opts.blocks_count = 8 << 10;
    opts.inodes_count = 512;
    opts.uuid = *b"fstool-cli-settl";
    opts.external_journal = true;
    opts.prezeroed = true;
    let ext = Ext::format_with(&mut dev, &opts).unwrap();
    (ext, dev)
}

fn put(ext: &mut Ext, dev: &mut dyn BlockDevice, path: &str, body: &[u8]) {
    ext.create_file(
        dev,
        Path::new(path),
        FileSource::Reader {
            reader: Box::new(std::io::Cursor::new(body.to_vec())),
            len: body.len() as u64,
        },
        FileMeta::with_mode(0o644),
    )
    .unwrap();
}

/// A write session (what `fstool add` runs) that crashes inside its
/// second commit, after the journal write and before the checkpoint: the
/// image says `needs_recovery` and only the journal file holds `/crash`.
/// Image and journal file stop together (see `linked_crash`).
fn crash_inside_commit(img: &Path, kept: &[u8], lost: &[u8]) -> PathBuf {
    let journal = extjournal::journal_path_for(img);
    let (mut ext, mut dev) = format_external(img);
    let flag = linked_crash::flag();
    let blocks = extjournal::default_journal_blocks(ext.layout.blocks_count as u64);
    let j = extjournal::create_journal_file(&journal, ext.layout.block_size, blocks).unwrap();
    ext.attach_external_journal(&mut dev, Box::new(Linked::follower(j, flag.clone())))
        .unwrap();
    put(&mut ext, &mut dev, "/kept", kept);
    ext.flush(&mut dev).unwrap();
    put(&mut ext, &mut dev, "/crash", lost);
    let mut cdev = Linked::leader(dev, 1, flag.clone());
    ext.flush(&mut cdev).unwrap();
    assert!(linked_crash::crashed(&flag));
    journal
}

#[test]
fn settle_replays_a_crash_inside_a_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let img = tmp.path().join("crash.ext4");
    let kept = pattern(12_000, 1);
    let lost = pattern(5_000, 2);
    let journal = crash_inside_commit(&img, &kept, &lost);
    {
        let mut dev = FileBackend::open_read_only(&img).unwrap();
        assert!(Ext::open(&mut dev).unwrap().needs_recovery());
    }

    let o = fstool(&["settle".as_ref(), img.as_os_str()]);
    let said = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(said.contains("replayed"), "{said}");
    assert!(said.contains("deleted"), "{said}");
    assert!(!journal.exists());
    assert!(!names_journal(&img));
    e2fsck_clean(&img, None);
    assert_eq!(cat(&img, "/kept"), kept);
    assert_eq!(cat(&img, "/crash"), lost);
}

/// The next `fstool add` recovers a crashed session too, then journals
/// its own write and settles.
#[test]
fn add_after_a_crash_recovers_first() {
    let tmp = tempfile::tempdir().unwrap();
    let img = tmp.path().join("crash-add.ext4");
    let kept = pattern(12_000, 5);
    let lost = pattern(6_000, 6);
    let journal = crash_inside_commit(&img, &kept, &lost);
    let more = pattern(15_000, 7);
    let h = write_host(tmp.path(), "more", &more);
    fstool(&[
        "add".as_ref(),
        img.as_os_str(),
        h.as_os_str(),
        "/more".as_ref(),
    ]);
    assert!(!journal.exists());
    assert!(!names_journal(&img));
    e2fsck_clean(&img, None);
    assert_eq!(cat(&img, "/crash"), lost);
    assert_eq!(cat(&img, "/more"), more);
}

/// A crashed image whose journal file is gone: `settle` refuses, names
/// the missing file and the e2fsck repair, and writes nothing.
#[test]
fn settle_without_the_journal_file_explains_the_repair() {
    let tmp = tempfile::tempdir().unwrap();
    let img = tmp.path().join("lost.ext4");
    let journal = crash_inside_commit(&img, &pattern(4_000, 1), &pattern(4_000, 2));
    std::fs::remove_file(&journal).unwrap();
    let before = std::fs::read(&img).unwrap();
    let o = fstool_raw(&["settle".as_ref(), img.as_os_str()]);
    assert!(!o.status.success(), "{}", show(&o));
    let msg = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(msg.contains("e2fsck -fy"), "{msg}");
    assert!(msg.contains(&journal.display().to_string()), "{msg}");
    assert!(std::fs::read(&img).unwrap() == before, "settle wrote");
}

/// A journal file left by a session that crashed while settling (the
/// image no longer names it) is deleted.
#[test]
fn settle_removes_a_stale_journal_file() {
    let tmp = tempfile::tempdir().unwrap();
    let (src, _, _) = fixture(tmp.path());
    let img = tmp.path().join("stale.ext4");
    create("ext4", Some("external_journal=true"), &src, &img);
    let journal = extjournal::journal_path_for(&img);
    extjournal::create_journal_file(&journal, 1024, 1024).unwrap();
    let o = fstool(&["settle".as_ref(), img.as_os_str()]);
    let said = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(said.contains("stale"), "{said}");
    assert!(!journal.exists());
    e2fsck_clean(&img, None);
}

/// Image, layered and streaming tar sources all use the growable layout.
#[test]
fn repack_autogrow_and_ext_options() {
    let tmp = tempfile::tempdir().unwrap();
    let (src, _, orig) = fixture(tmp.path());
    let a = tmp.path().join("a.ext4");
    let top = tmp.path().join("top");
    std::fs::create_dir(&top).unwrap();
    write_host(&top, "layer", b"top");
    create("ext4", None, &src, &a);

    let dst = tmp.path().join("dst.ext4");
    let check = || {
        assert!(
            Ext::open(&mut FileBackend::open(&dst).unwrap())
                .unwrap()
                .is_autogrow()
        );
        assert_eq!(cat(&dst, "/orig"), orig);
        e2fsck_clean(&dst, None);
    };
    for srcs in [vec![&a], vec![&src, &top]] {
        let mut args: Vec<&std::ffi::OsStr> = vec!["repack".as_ref()];
        args.extend(srcs.iter().map(|p| p.as_os_str()));
        args.extend([dst.as_os_str(), "-O".as_ref(), "autogrow=true".as_ref()]);
        fstool(&args);
        check();
    }

    assert_eq!(cat(&dst, "/layer"), b"top");
    #[cfg(feature = "tar")]
    if have("tar") {
        // Keep embedded colons, including Windows drive letters, intact.
        let tarball = tmp.path().join(if cfg!(windows) {
            "src.tar"
        } else {
            "src:01.tar"
        });
        let st = Command::new("tar")
            .arg("-cf")
            .arg(&tarball)
            .arg("-C")
            .arg(&src)
            .arg(".")
            .status()
            .unwrap();
        assert!(st.success());
        fstool(&[
            "repack".as_ref(),
            tarball.as_os_str(),
            dst.as_os_str(),
            "-t".as_ref(),
            "ext4".as_ref(),
            "-O".as_ref(),
            "autogrow=true".as_ref(),
        ]);
        check();
    }

    // An ext option reaches the formatter.
    fstool(&[
        "repack".as_ref(),
        a.as_os_str(),
        dst.as_os_str(),
        "-O".as_ref(),
        "volume_label=repacked".as_ref(),
    ]);
    {
        let mut dev = FileBackend::open_read_only(&dst).unwrap();
        let ext = Ext::open(&mut dev).unwrap();
        assert_eq!(&ext.sb.volume_name[..8], b"repacked");
    }
    e2fsck_clean(&dst, None);
    assert_eq!(cat(&dst, "/orig"), orig);

    // Streaming tar takes no -O. Builds without tar reject the
    // destination before reaching filesystem-specific option checks.
    #[cfg(feature = "tar")]
    {
        let tarout = tmp.path().join("out.tar");
        let o = fstool_raw(&[
            "repack".as_ref(),
            a.as_os_str(),
            tarout.as_os_str(),
            "-O".as_ref(),
            "volume_label=x".as_ref(),
        ]);
        assert!(!o.status.success(), "{}", show(&o));
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("streaming tar output does not accept -O"),
            "{}",
            show(&o)
        );
    }
}

/// A snapshot must wait for the source's journal to be detached. The
/// command never settles the base behind an active writer's back.
#[cfg(feature = "qcow2")]
#[test]
fn snapshot_waits_for_settle() {
    let tmp = tempfile::tempdir().unwrap();
    let (src, host, _) = fixture(tmp.path());
    let base = tmp.path().join("base.ext4");
    let child = tmp.path().join("child.qcow2");
    let journal = extjournal::journal_path_for(&base);
    create("ext4", Some("autogrow=true"), &src, &base);
    let h = write_host(&host, "f", b"before snapshot");
    let mut sh = Shell::spawn(&[], &base);
    sh.run(&format!("put {} /f", h.display()), "put ");
    sh.kill();
    let args = [
        "snapshot".as_ref(),
        base.as_os_str(),
        "-o".as_ref(),
        child.as_os_str(),
    ];
    let before = std::fs::read(&base).unwrap();
    let refused = fstool_raw(&args);
    assert!(!refused.status.success());
    assert!(
        show(&refused).contains("fstool settle"),
        "{}",
        show(&refused)
    );
    assert!(journal.exists() && !child.exists());
    assert_eq!(std::fs::read(&base).unwrap(), before);
    fstool(&["settle".as_ref(), base.as_os_str()]);
    fstool(&args);
    assert_eq!(cat(&child, "/f"), b"before snapshot");
    assert!(!fstool_raw(&args).status.success());
    assert_eq!(cat(&child, "/f"), b"before snapshot");
}

/// Exercise the whole CLI path. When QEMU is available, also have it
/// read the chain independently and check the resulting ext4 with e2fsck.
#[cfg(feature = "qcow2")]
#[test]
fn snapshot_grows_and_flattens() {
    use fstool::block::Qcow2Backend;
    let tmp = tempfile::tempdir().unwrap();
    let (src, host, orig) = fixture(tmp.path());
    let base = tmp.path().join("base.qcow2");
    let child = tmp.path().join("child.qcow2");
    let tip = tmp.path().join("tip.qcow2");
    let flat = tmp.path().join("flat.qcow2");
    create("ext4", Some("autogrow=true,block_size=4096"), &src, &base);
    let body = pattern(3 << 20, 17);
    let h = write_host(&host, "new", &body);
    for (parent, out, dest) in [(&base, &child, "/a"), (&child, &tip, "/b")] {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o444)).unwrap();
        }
        let before = std::fs::read(parent).unwrap();
        let size = Qcow2Backend::open_read_only(parent).unwrap().total_size();
        fstool(&[
            "snapshot".as_ref(),
            parent.as_os_str(),
            "-o".as_ref(),
            out.as_os_str(),
        ]);
        let info = fstool(&["info".as_ref(), out.as_os_str()]);
        let text = String::from_utf8_lossy(&info.stdout);
        assert!(
            text.contains("backing file:") && text.contains("grows on demand:"),
            "{text}"
        );
        fstool(&[
            "add".as_ref(),
            out.as_os_str(),
            h.as_os_str(),
            dest.as_ref(),
        ]);
        assert!(!extjournal::journal_path_for(out).exists());
        assert!(Qcow2Backend::open_read_only(out).unwrap().total_size() > size);
        assert_eq!(cat(out, dest), body);
        assert_eq!(cat(parent, "/orig"), orig);
        assert_eq!(std::fs::read(parent).unwrap(), before);
    }
    let info = fstool(&["info".as_ref(), tip.as_os_str()]);
    assert!(String::from_utf8_lossy(&info.stdout).contains("base.qcow2"));
    let refused = fstool_raw(&["convert".as_ref(), tip.as_os_str(), base.as_os_str()]);
    assert!(!refused.status.success());
    assert!(
        show(&refused).contains("backing file"),
        "{}",
        show(&refused)
    );
    fstool(&["convert".as_ref(), tip.as_os_str(), flat.as_os_str()]);
    assert!(
        Qcow2Backend::open_read_only(&flat)
            .unwrap()
            .backing_file()
            .is_none()
    );
    assert_eq!(cat(&flat, "/a"), body);
    assert_eq!(cat(&flat, "/b"), body);

    if have("qemu-img") {
        let raw = tmp.path().join("qemu.raw");
        for image in [&base, &child, &tip, &flat] {
            let o = Command::new("qemu-img")
                .arg("check")
                .arg(image)
                .output()
                .unwrap();
            assert!(o.status.success(), "{}", show(&o));
        }
        let o = Command::new("qemu-img")
            .arg("compare")
            .arg(&tip)
            .arg(&flat)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", show(&o));
        let o = Command::new("qemu-img")
            .args(["convert", "-O", "raw"])
            .arg(&tip)
            .arg(&raw)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", show(&o));
        e2fsck_clean(&raw, None);
        assert_eq!(cat(&raw, "/a"), body);
        assert_eq!(cat(&raw, "/b"), body);
    }
}

#[test]
fn cli_growth_limits_are_session_local() {
    let root = tempfile::tempdir().unwrap();
    let (src, host, orig) = fixture(root.path());
    let large = write_host(&host, "big", &pattern(3 << 20, 7));
    let path = root.path().join("disk.img");
    create("ext4", Some("autogrow=true"), &src, &path);
    let disk = path.as_os_str();
    let before = std::fs::read(&path).unwrap();
    let o = fstool_raw(&[
        "repack".as_ref(),
        disk,
        root.path().join("too-small.img").as_os_str(),
        "-O".as_ref(),
        "autogrow=true".as_ref(),
        "--max-size".as_ref(),
        "4KiB".as_ref(),
    ]);
    assert!(!o.status.success(), "{}", show(&o));
    assert!(!root.path().join("too-small.img").exists());
    let o = fstool_raw(&[
        "create".as_ref(),
        "-t".as_ref(),
        "ext4".as_ref(),
        host.as_os_str(),
        "-o".as_ref(),
        disk,
        "-O".as_ref(),
        "autogrow=true".as_ref(),
        "--max-size".as_ref(),
        "2MiB".as_ref(),
    ]);
    assert!(!o.status.success(), "{}", show(&o));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let args = ["add".as_ref(), disk, large.as_os_str(), "/big".as_ref()];
    let o = fstool_raw(&[&args[..], &["--max-size".as_ref(), "2MiB".as_ref()]].concat());
    assert!(!o.status.success(), "{}", show(&o));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("fstool settle"),
        "{}",
        show(&o)
    );
    assert!(extjournal::journal_path_for(&path).exists());
    assert!(path.metadata().unwrap().len() <= 2 << 20);
    fstool(&["settle".as_ref(), disk]);
    e2fsck_clean(&path, None);
    assert_eq!(cat(&path, "/orig"), orig);
    fstool(&args);
    let o = fstool(&["info".as_ref(), "--json".as_ref(), disk]);
    let stats: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(stats["virtual_bytes"], path.metadata().unwrap().len());
    assert!(stats["virtual_bytes"].as_u64().unwrap() > 3 << 20);
    assert!(stats["growth_limit"].as_u64().unwrap() > 3 << 20);
    assert!(stats["free_bytes"].is_u64());
    e2fsck_clean(&path, None);
}
