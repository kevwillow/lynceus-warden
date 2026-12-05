"""Generate and validate per-node keys for the optional mesh link."""

from __future__ import annotations

import argparse
import os
import re
import stat
import sys
from pathlib import Path

from lynceus.mesh.payload import generate_key

DEFAULT_KEY_PATH = Path("/etc/lynceus/mesh-node.key")
DEFAULT_COLLECTOR_KEYS_DIR = Path("/etc/lynceus/mesh-keys")
_NODE_ID_RE = re.compile(r"[a-z0-9-]{1,16}\Z")


def _node_id(value: str) -> str:
    if not _NODE_ID_RE.fullmatch(value):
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


def _write_key(path: Path, key: bytes, *, force: bool) -> None:
    flags = os.O_WRONLY | os.O_CREAT
    flags |= os.O_TRUNC if force else os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as output:
            fd = -1
            output.write(key)
    finally:
        if fd >= 0:
            os.close(fd)


def load_key(path: str | Path) -> bytes:
    """Load a 32-byte key whose file mode is no broader than 0640."""
    key_path = Path(path)
    mode = stat.S_IMODE(key_path.stat().st_mode)
    if mode & 0o027:
        raise ValueError(
            f"mesh key {key_path} has insecure mode {mode:04o}; fix with: chmod 640 {key_path}"
        )
    key = key_path.read_bytes()
    if len(key) != 32:
        raise ValueError(f"mesh key {key_path} must contain exactly 32 bytes")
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
    print("Next, copy it to the collector's keys_dir under the node ID:")
    print(f"  scp {args.out} <collector>:{collector_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
