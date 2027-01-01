#!/usr/bin/env python3
"""Exercise ordered repack pairs and verify regular files using Python's tar reader.

Run after cargo build --release. Uses Python 3.9+ and a temporary directory.
Files include empty, zero-filled and pseudorandom bodies around block boundaries.
Use --formats to select a smaller set or --exclude fat12 for the 8192-file run.
"""

import argparse
import hashlib
from pathlib import Path
import random
import subprocess
import tarfile
import tempfile
import time


FORMATS = """
ext2 ext3 ext4 fat12 fat16 fat32 exfat hfs hfsplus affs ofs ntfs xfs f2fs
littlefs squashfs cramfs apfs grf iso udf zip cpio 7z tar
""".split()
LENGTHS = (0, 1, 5, 511, 512, 513, 1000, 1023, 1024, 1025, 4095, 4096, 4097,
           8193, 12000, 39199)


def populate(root, count):
    rng = random.Random(422)
    files = {}
    for i in range(count):
        name = f"d{i % 16:02d}/sample-{i:04d}.bin"
        length = LENGTHS[(i // 16 + i) % len(LENGTHS)]
        data = rng.randbytes(length) if i % 5 else bytes(length)
        file = root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
        files[name] = hashlib.sha256(data).digest()
    return files


def verify(archive, expected):
    missing = set(expected)
    with tarfile.open(archive, "r|") as stream:
        for member in stream:
            if not member.isfile():
                continue
            name = member.name.removeprefix("./")
            if name not in missing:
                raise ValueError(f"unexpected or duplicate file {name!r}")
            missing.remove(name)
            with stream.extractfile(member) as body:
                digest = hashlib.sha256()
                for block in iter(lambda: body.read(65536), b""):
                    digest.update(block)
            if digest.digest() != expected[name]:
                raise ValueError(f"wrong contents for {name!r}")
    if missing:
        raise ValueError(f"missing {len(missing)} files including {min(missing)!r}")


def matrix(binary, work, formats, count):
    source = work / "source"
    expected = populate(source, count)
    checked = work / "check.tar"
    passed = 0
    total = (len(formats) + 1) * len(formats)

    def repack(src, dst, kind):
        cmd = [binary, "repack", src, dst, "--shrink", "-t", kind]
        result = subprocess.run(cmd, capture_output=True)
        if result.returncode:
            raise ValueError(result.stderr.decode(errors="replace").strip())

    def check(src, dst, kind):
        nonlocal passed
        start = time.monotonic()
        try:
            repack(src, dst, kind)
            repack(dst, checked, "tar")
            verify(checked, expected)
        except (ValueError, OSError, tarfile.TarError) as error:
            print(f"{src.name} -> {kind} FAILED {error}", flush=True)
            return False
        finally:
            checked.unlink(missing_ok=True)
        passed += 1
        print(f"{src.name} -> {kind} OK {time.monotonic() - start:.3f}s", flush=True)
        return True

    sources = []
    for kind in formats:
        disk = work / f"input.{kind}"
        if check(source, disk, kind):
            sources.append(disk)
    for disk in sources:
        for kind in formats:
            out = work / f"output.{kind}"
            check(disk, out, kind)
            out.unlink(missing_ok=True)
        disk.unlink()
    print(f"{passed}/{total} conversions verified with {count} files each")
    return passed == total


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/fstool"))
    parser.add_argument("--files", type=int, default=64)
    parser.add_argument("--formats", choices=FORMATS, nargs="+", default=FORMATS)
    parser.add_argument("--exclude", choices=FORMATS, nargs="+", default=[])
    args = parser.parse_args()
    if args.files < 1:
        parser.error("--files must be positive")
    if not args.binary.is_file():
        parser.error(f"build fstool first or supply --binary ({args.binary} missing)")
    formats = [f for f in dict.fromkeys(args.formats) if f not in args.exclude]
    if not formats:
        parser.error("select at least one format")
    with tempfile.TemporaryDirectory(prefix="fstool-matrix-") as work:
        return 0 if matrix(args.binary.resolve(), Path(work), formats, args.files) else 1


if __name__ == "__main__":
    raise SystemExit(main())
