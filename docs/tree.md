# Listing, extracting and comparing images

All four commands accept a bare image or a one-based partition such as
`disk.img:2`. For encrypted images, supply `--password-file`. Comparison
and sync use the same CLI passphrase for both images. Library callers can
put a different password on each `inspect::Target`.

## Preview and copy

```sh
fstool ls source.img:1 /config -R --json
fstool extract source.img:1 saved-config /config --progress
fstool diff source.img:1 destination.img:1 --json
fstool sync source.img:1 destination.img:1 --dry-run --json
fstool sync source.img:1 destination.img:1 --progress
```

`ls --json` lists paths, kinds, inode numbers and sizes in lexical order.
Paths are canonical absolute paths in the volume. A backend that has no
inode number or cannot determine size from a listing can report zero.

`extract` writes the contents of the selected directory into a **new**
host directory. It creates regular files and directories, refuses symlinks,
special files, unsafe path components and name collisions, and never
overwrites an existing host path. Choose a private location. A partial
directory can remain if the operation is interrupted. File permissions,
ownership, timestamps, hard-link identity, resource forks and xattrs are
outside this byte-copy operation.

`diff` compares names, kinds, regular file contents and symbolic link
targets. It compares the target spelling, including repeated separators and
raw Unix bytes where supported. It reads file data in chunks, even when sizes and timestamps
match. Differences are successful results. An empty JSON array means the
trees matched. All paths use volume-relative names.

| JSON difference | Action during sync |
| --- | --- |
| `source_only` | Create a missing directory or regular file |
| `content` | Replace regular file contents |
| `destination_only` | Keep the entry by default. Remove it with `--delete`. |
| `type` | Stop and leave the original destination unchanged |

`sync` applies regular file and directory changes from the first image
to the second. It skips metadata-only changes. A changed symlink, a
special file, an unsupported operation or a detected hard-linked file
requiring overwrite stops the operation. A comparison preview reports
differences without guaranteeing they can be applied. Symlinks are never
followed in the tree walk. Keep all inputs offline and stable. Never sync
into a backing image used by other disks.

### Remove extra files

To mirror regular files and directories, review the proposed deletions first.

```sh
fstool sync source.img:1 destination.img:1 --delete --dry-run
fstool sync source.img:1 destination.img:1 --delete
```

**An empty source can empty the selected destination volume.** Check the
partition numbers. The text preview marks each extra path with `Delete`.
In JSON, `destination_only` identifies the same paths. The preview lists
differences even if a later operation may fail.

With `--delete`, fstool removes extra entries from the staged copy before
adding files, so it can reuse their space. Children are removed before
their parent directories. Extra symlinks, special files, detected hard links
and ambiguous removal paths stop the operation. Publication requires an
empty final diff. Permissions, timestamps and link identity remain outside
the comparison. In Rust, set `delete` on a default `tree::SyncOptions` and
call `tree::sync_with_options(&src, &dst, &options, &mut progress)`. The
progress callback receives a `delete` event before each removal.

### Staging and verification

The destination must be an existing, writable, regular image file.
Allow space for a second copy of the whole image, even for a single
partition. On sparse host filesystems the staged copy can take much less
space. It skips holes reported by the host and leaves zero-filled regions
unallocated. Staging progress counts logical bytes, including skipped regions.
Settle external journals first. fstool locks the destination,
copies it to a sibling, applies changes to the copy and reopens it. Before
renaming the copy over the destination, fstool checks that source files
match, any retained destination-only paths and types survive, and no external
journal has appeared. Ambiguous names on the destination can block the operation. A failure or cancellation
before publication leaves the original file in place. Existing hard links
to the host image still name the old image and host metadata can change.
No tree walk descends more than 256 levels. The directory index consumes
memory proportional to the number of entries and their path lengths.

## Rust

```rust
use fstool::{inspect::Target, tree, Result};
use std::sync::atomic::{AtomicBool, Ordering};

fn copy(stop: &AtomicBool) -> Result<()> {
    let src = Target::parse("source.img:1");
    let dst = Target::parse("destination.img:1");
    let mut progress = |event: tree::Progress<'_>| {
        eprintln!("{} {} {}", event.operation, event.path, event.bytes);
        !stop.load(Ordering::Relaxed)
    };
    for change in tree::diff(&src, &dst, &mut progress)? {
        println!("{:?} {}", change.difference, change.path);
    }
    tree::sync(&src, &dst, &mut progress)?;
    Ok(())
}
```

File and directory callbacks run on the caller's thread. `bytes` starts
at zero for each file and phase. Return `false` to stop at a cancellation
point and receive `Error::Cancelled { operation }`. The CLI checks for
Ctrl-C at the same boundaries when built with `unix-host` and a signal
subscription is available. Other builds use the default signal action. Keep callback work short and avoid
reopening the locked images.
