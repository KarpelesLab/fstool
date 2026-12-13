# Check the parent of a qcow2 backup

A normal incremental backup depends on an immutable checkpoint. If a file is replaced with another image of the same size, a structural check alone can miss it. Enable `qcow2-crypto` (included by default) and add `--parent-sha256` to record the SHA-256 digest of every logical byte visible through the checkpoint, including inherited content.

```sh
fstool snapshot backup work.qcow2 --since sunday.qcow2 --parent-sha256 -o delta.qcow2
fstool snapshot list delta.qcow2 --json
fstool snapshot verify delta.qcow2 --require-parent-sha256
fstool snapshot restore delta.qcow2 --require-parent-sha256 -o restored.raw
```

The list reports the recorded `parent_sha256` without reading the parent data. Verification and restore check each recorded digest in the chain automatically. A mismatch prevents output publication. Reading the whole logical checkpoint can take time, especially on large sparse disks. A build without `qcow2-crypto` refuses to perform the check. Ordinary backups remain available in that configuration.

If the backup comes from an untrusted location, keep the expected parent hash separately and supply it with `--expected-parent-sha256 HEX` to `verify` or `restore`. This works on older deltas without a recorded digest. A conflicting recorded value is an error. Use 64 hexadecimal digits. For a raw checkpoint, use the SHA-256 of the raw file. For qcow2, hash its flattened raw contents.

```rust
use fstool::block::Qcow2Backend;
use fstool::block::qcow2::ParentDigest;

fn restore(expected: &str) -> fstool::Result<()> {
    Qcow2Backend::restore_with_digest(
        "delta.qcow2",
        "restored.raw",
        ParentDigest::Expected(expected),
    )
}
```

Use `Qcow2Backend::backup_with_digest` to record the digest. The policy for `verify_chain_with_digest` and `restore_with_digest` can also be `ParentDigest::Required` or `ParentDigest::IfPresent`. The latter is the default used by `verify_chain` and `restore`.

The delta remains a qcow2 overlay. fstool stores the 32 raw digest bytes in the private `FSPH` header extension. Other readers can ignore it, and conversions can remove it. Opening a disk for ordinary I/O skips digest checks. The digest covers the checkpoint only. Verify the delta against a trusted source separately before relying on its contents.
