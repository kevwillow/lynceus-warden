"""``lynceus-export-all``: every device, sighting and alert, written to a directory.

The web UI's /export download is capped so a Raspberry Pi does not build a huge
zip in memory; this has no cap because it streams rows straight to disk. See
``lynceus.export_all`` for what the bundle holds and what its manifest proves.
"""

from __future__ import annotations

import argparse
import signal
import sqlite3
import sys
import time
from pathlib import Path

from .. import paths
from ..db import Database, is_lynceus_database
from ..export_all import BundleExists, write_directory
from .export_case import _parse_date, _parse_until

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


def _exit_on_signal(signum, _frame) -> None:
    # Once is enough: a second one would cut short the cleanup the first began.
    for s in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, signal.SIG_IGN)
    raise SystemExit(128 + signum)


def main(argv: list[str] | None = None) -> int:
    # A plain SIGTERM, or SIGHUP from a dropped SSH session, skips every cleanup
    # and would leave a half-written copy of the data behind in a hidden folder.
    # One that is being ignored (nohup) stays ignored.
    ours = [
        s for s in (signal.SIGTERM, signal.SIGHUP) if signal.getsignal(s) == signal.SIG_DFL
    ]
    for s in ours:
        signal.signal(s, _exit_on_signal)
    try:
        return _run(argv)
    finally:
        for s in ours:
            signal.signal(s, signal.SIG_DFL)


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
    # and exit 0. Refuse instead.
    if not Path(db_path).exists():
        return _fail(f"database not found: {db_path}")
    if args.since is not None and args.until is not None and args.since > args.until:
        return _fail("--since is after --until")

    out_dir = (args.out or Path.cwd()).expanduser()
    db = None
    try:
        if not is_lynceus_database(db_path):
            return _fail(f"{db_path} is not a Lynceus database. Nothing was changed.")
        db = Database(db_path)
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
    except OSError as exc:
        return _fail(f"could not write under {out_dir}: {exc}")
    except sqlite3.Error as exc:
        return _fail(
            f"could not read {db_path}: {exc}. It must be a Lynceus database that this "
            "user can write to: opening one brings it up to the current version."
        )
    finally:
        if db is not None:
            db.close()

    print(f"wrote {root}/")
    print(f"manifest sha256:{digest}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
