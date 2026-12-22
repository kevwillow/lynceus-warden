"""Generate and validate per-node keys for the optional mesh link."""

from __future__ import annotations

import argparse
import errno
import os
import stat
import sys
import tempfile
from pathlib import Path

from lynceus.mesh.payload import NODE_ID_RE, generate_key

DEFAULT_KEY_PATH = Path("/etc/lynceus/mesh-node.key")
DEFAULT_COLLECTOR_KEYS_DIR = Path("/etc/lynceus/mesh-keys")
_KEY_BYTES = 32


def _node_id(value: str) -> str:
    if not NODE_ID_RE.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "node_id must be 1-16 characters using only lowercase a-z, 0-9, and '-'"
        )
    return value


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lynceus-mesh-keygen",
        description="Generate a private HMAC key for one mesh node.",
    )
    parser.add_argument("node_id", type=_node_id)
    parser.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_KEY_PATH,
        help="key file to write (default: %(default)s)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="replace an existing key file",
    )
    return parser


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_key(path: Path, key: bytes, *, force: bool) -> None:
    if not force:
        # O_EXCL | O_NOFOLLOW: never clobber, never follow a planted symlink.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            try:
                os.fchmod(fd, 0o600)
                _write_all(fd, key)
                os.fsync(fd)
            finally:
                os.close(fd)
        except BaseException:
            # We created this file exclusively, so a partial key is ours to remove.
            path.unlink(missing_ok=True)
            raise
        return

    # --force: write a private temp file beside the target, fsync it, then
    # atomically rename over the old key. A failure at any point before the
    # rename leaves the old key untouched. rename() replaces a symlink at
    # ``path`` rather than following it.
    directory = path.parent
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=directory)
    try:
        try:
            os.fchmod(fd, 0o600)
            _write_all(fd, key)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise
    # The rename has happened: the new key is live and the old one is gone.
    # A failed directory sync must not be reported as "cannot write".
    try:
        _fsync_dir(directory)
    except OSError as exc:
        print(
            f"lynceus-mesh-keygen: warning: {path} was written, but syncing its "
            f"directory failed ({exc}); run `sync` before powering off.",
            file=sys.stderr,
        )


def load_key(path: str | Path) -> bytes:
    """Load a 32-byte mesh key, refusing anything but a private regular file.

    The file must be a regular file (not a symlink, FIFO, device or
    directory), owned by root or the current user, with no group-write and no
    "other" access (``mode & 0o027 == 0``, so 0600 and 0640 pass). It is opened
    with ``O_NOFOLLOW | O_NONBLOCK`` so a symlink or FIFO cannot redirect or
    block the read, and checks run on the opened descriptor (``fstat``), not
    the path, so the file cannot be swapped between check and read.
    """
    key_path = Path(path)
    try:
        fd = os.open(key_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"mesh key {key_path} is a symlink; refusing to follow it") from None
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"mesh key {key_path} is not a regular file")
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o027:
            raise ValueError(
                f"mesh key {key_path} has insecure mode {mode:04o}; fix with: chmod 640 {key_path}"
            )
        if info.st_uid not in {0, os.geteuid()}:
            raise ValueError(
                f"mesh key {key_path} is owned by uid {info.st_uid}; "
                f"it must be owned by root or uid {os.geteuid()}"
            )
        chunks = []
        remaining = _KEY_BYTES + 1
        while remaining:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(fd)
    key = b"".join(chunks)
    if len(key) != _KEY_BYTES:
        raise ValueError(f"mesh key {key_path} must contain exactly {_KEY_BYTES} bytes")
    return key


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    key = generate_key()
    try:
        _write_key(args.out, key, force=args.force)
    except FileExistsError:
        print(
            f"lynceus-mesh-keygen: {args.out} already exists; use --force to replace it",
            file=sys.stderr,
        )
        return 1
    except OSError as exc:
        print(f"lynceus-mesh-keygen: cannot write {args.out}: {exc}", file=sys.stderr)
        return 1

    collector_path = DEFAULT_COLLECTOR_KEYS_DIR / f"{args.node_id}.key"
    print(f"Wrote mesh key to {args.out} (mode 0600).")
    print("Next steps:")
    print("  1. For a system install (the services run as User=lynceus), let them read it:")
    print(f"       sudo chown root:lynceus {args.out} && sudo chmod 640 {args.out}")
    print("  2. Copy it to the collector over ssh (it never appears on screen):")
    print(f"       sudo cat {args.out} | ssh <collector> 'umask 077; cat > {args.node_id}.key'")
    print("     then on the collector:")
    print(
        f"       sudo install -D -m 640 -o root -g lynceus {args.node_id}.key {collector_path}"
        f" && shred -u {args.node_id}.key"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
