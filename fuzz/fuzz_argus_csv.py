#!/usr/bin/env python3
"""Fuzz the Argus CSV reader with arbitrary file contents.

Contract: ``parse_argus_csv`` and ``_parse_date`` reject bad input with
``ValueError`` (``UnicodeDecodeError`` is one) and nothing else, because
``lynceus-import-argus`` turns ValueError into a clean error message and
anything else into a traceback. ``parse_argus_meta`` is best-effort and must
not raise on a file ``parse_argus_csv`` accepted.
"""

import logging
import os
import sys
import tempfile

import atheris

with atheris.instrument_imports():
    from lynceus.cli import import_argus

logging.disable(logging.CRITICAL)

_FD, _PATH = tempfile.mkstemp(suffix=".csv")


def TestOneInput(data: bytes) -> None:
    os.ftruncate(_FD, 0)
    os.pwrite(_FD, data, 0)
    try:
        rows = import_argus.parse_argus_csv(_PATH)
    except ValueError:
        return
    import_argus.parse_argus_meta(_PATH)
    for row in rows:
        for column in ("first_seen", "last_verified"):
            try:
                import_argus._parse_date(row[column])
            except ValueError:
                pass


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
