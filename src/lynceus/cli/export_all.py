"""``lynceus-export-all``: every device, sighting and alert, written to a directory.

The web UI's /export download is capped so a Raspberry Pi does not build a huge
zip in memory; this has no cap because it streams rows straight to disk. See
``lynceus.export_all`` for what the bundle holds and what its manifest proves.
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
import time
from pathlib import Path

from .. import paths
from ..casefile.query import BadValue
from ..db import Database, is_lynceus_database
from ..export_all import BundleExists, kept_exports, write_directory
from .export_case import _parse_date, _parse_until, run_with_cleanup_on_signals

PROG = "lynceus-export-all"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=PROG,
        description=(
            "Export every device, sighting and alert as CSV, with a README and a "
            "SHA-256 manifest. Holds every device the scanner heard, bystanders "
            "included: treat it as personal data."
        ),
    )
    p.add_argument(
        "--out",
        type=Path,
        default=None,
        help="directory to write the bundle into (default: the current directory)",
    )
    p.add_argument("--db", default=None, help="path to the lynceus database")
    p.add_argument(
        "--scope",
        choices=("user", "system"),
        default="user",
        help="which installation's default database path to use (default: user)",
    )
    p.add_argument("--since", type=_parse_date, default=None, metavar="YYYY-MM-DD")
    p.add_argument(
        "--until",
        type=_parse_until,
        default=None,
        metavar="YYYY-MM-DD",
        help="inclusive: the whole of the named day, UTC",
    )
    p.add_argument(
        "--force",
        action="store_true",
        help="replace an earlier export of the same day in --out",
    )
    return p


def _fail(message: str) -> int:
    print(f"{PROG}: {message}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    return run_with_cleanup_on_signals(_run, argv)


def _run(argv: list[str] | None) -> int:
    args = _build_parser().parse_args(argv)
    if args.db is not None:
        db_path = args.db
    else:
        try:
            db_path = str(paths.default_db_path(args.scope))
        except (NotImplementedError, ValueError) as exc:
            return _fail(f"cannot resolve the default database path: {exc}")
    # sqlite3 creates a missing file, which would export an empty database
    # and exit 0. Refuse instead. stat, not Path.exists: from Python 3.14 on that
    # says False for a folder this user cannot enter.
    try:
        os.stat(db_path)
    except (FileNotFoundError, NotADirectoryError):
        return _fail(f"database not found: {db_path}")
    except OSError as exc:
        return _fail(
            f"could not read {db_path}: {exc}. Run as a user who may open that folder, "
            "or pass another --db."
        )
    if args.since is not None and args.until is not None and args.since > args.until:
        return _fail("--since is after --until")

    out_dir = (args.out or Path.cwd()).expanduser()
    for old in kept_exports(out_dir):
        print(
            f"{PROG}: an earlier export is still in {old}. Nothing was done to it.",
            file=sys.stderr,
        )
    db = None
    try:
        try:
            if not is_lynceus_database(db_path):
                return _fail(f"{db_path} is not a Lynceus database. Nothing was changed.")
            db = Database(db_path)
        except OSError as exc:
            return _fail(
                f"could not read {db_path}: {exc}. Check that this user may open it."
            )
        root, digest = write_directory(
            db,
            out_dir,
            now_ts=int(time.time()),
            since_ts=args.since,
            until_ts=args.until,
            overwrite=args.force,
        )
    except BundleExists as exc:
        if exc.ours:
            return _fail(
                f"{exc.root} already exists. Nothing was written. Use --force to replace "
                "it, or --out to write somewhere else."
            )
        return _fail(
            f"{exc.root} already exists and is not an unmodified lynceus export, so it "
            "will not be replaced, even with --force. Nothing was written. Use --out to "
            "write somewhere else."
        )
    except BadValue as exc:
        return _fail(f"{db_path}: {exc}")
    except OSError as exc:
        return _fail(
            f"could not write under {out_dir}: {exc}. Check that this user may write "
            "there and that it has room, or use --out."
        )
    except (sqlite3.Error, UnicodeDecodeError) as exc:
        # UnicodeDecodeError: SQLite's message quoted damaged text. Either way
        # the text may hold line breaks.
        reason = " ".join(str(exc).split())
        return _fail(
            f"could not read {db_path}: {reason}. It must be a Lynceus database that this "
            "user can write to: opening one brings it up to the current version. If it "
            "is damaged, restore a copy."
        )
    finally:
        if db is not None:
            db.close()

    print(f"wrote {root}/")
    print(f"manifest sha256:{digest}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
