"""Full export: every device, sighting and alert, as CSV with a manifest.

The case file (``casefile/``) is the record for ONE device, built to be handed
to someone else, so it decides what may be disclosed. This is the operator's own
copy of the rows, for their own analysis. It holds every device the scanner
heard, bystanders included, and leaves out the evidence records, and the README
says both. It is not a backup: that is a copy of the database file and its -wal
file, taken with Lynceus stopped, into a new, empty folder.

Rows are streamed, so the command line needs little memory however big the
database is. The web download has to be built in memory, so it has two caps.
"""

from __future__ import annotations

import contextlib
import csv
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .casefile.manifest import manifest_from_hashes
from .casefile.query import BadValue, check_times
from .csv_safety import csv_safe_cell
from .db import Database, export_query

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None

#: The web download is refused above either of these and points to the CLI. The
#: first is checked before any work; the second catches rows that are few but huge.
MAX_WEB_ROWS = 200_000
MAX_WEB_BYTES = 64 * 1024 * 1024

README_NAME = "README.txt"
MANIFEST_NAME = "manifest.json"
_TABLES = ("devices", "sightings", "alerts", "locations")
_FILES = {README_NAME, *(f"data/{t}.csv" for t in _TABLES)}
#: A row this much newer than the export was stamped by a wrong clock, not
#: written by the daemon while the export ran.
FUTURE_GRACE_SECONDS = 300
_ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)

#: Unix-time columns, each followed in the CSV by a readable UTC copy.
_UTC_COLUMNS = {
    "ts": "time_utc",
    "first_seen": "first_seen_utc",
    "last_seen": "last_seen_utc",
    "exported_first": "exported_first_utc",
    "exported_last": "exported_last_utc",
    "note_updated_at": "note_updated_at_utc",
    "notified_at": "notified_at_utc",
}


class BundleExists(Exception):
    """The output directory is taken. ``ours`` says it is an earlier export."""

    def __init__(self, root: Path, *, ours: bool) -> None:
        super().__init__(f"{root} already exists")
        self.root = root
        self.ours = ours


class ExportTooLarge(Exception):
    pass


class OldExportKept(OSError):
    """The swap failed and the earlier export could not go back to its name."""

    def __init__(self, kept: Path, why: BaseException | None) -> None:
        # A signal has no text of its own worth printing.
        reason = str(why) if isinstance(why, Exception) else "interrupted"
        super().__init__(f"{reason}. The earlier export is whole in {kept}")


class _HashingWriter:
    """Encodes, hashes and counts what passes through to a binary file."""

    def __init__(self, fh, budget: list[int] | None) -> None:
        self._fh = fh
        self._budget = budget
        self._sha = hashlib.sha256()
        self._bytes = 0

    def write(self, text: str) -> None:
        data = text.encode("utf-8")
        if self._budget is not None:
            self._budget[0] -= len(data)
            if self._budget[0] < 0:
                raise ExportTooLarge
        self._sha.update(data)
        self._bytes += len(data)
        self._fh.write(data)

    def entry(self) -> dict:
        return {"sha256": self._sha.hexdigest(), "bytes": self._bytes}


def _utc(ts) -> str:
    if ts is None:
        return ""
    return datetime.fromtimestamp(int(ts), tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _bad_time(table: str, row, column: str) -> BadValue:
    """Name the stored value behind a time that would not convert."""
    who = row["id"] if table != "devices" else row["mac"]
    if column in ("exported_first", "exported_last"):  # summed up from sightings
        return BadValue("sightings", f"of device {who}", "ts")
    return BadValue(table, who, column)


def _write_csv(out, cursor, table: str) -> int:
    columns = [d[0] for d in cursor.description]
    writer = csv.writer(out, lineterminator="\n")
    header: list[str] = []
    for c in columns:
        header += [c, _UTC_COLUMNS[c]] if c in _UTC_COLUMNS else [c]
    writer.writerow(header)
    n = 0
    for row in cursor:
        cells = []
        for c, value in zip(columns, row, strict=True):
            cells.append(csv_safe_cell(value))
            if c in _UTC_COLUMNS:
                try:
                    cells.append(_utc(value))
                except (ValueError, TypeError, OverflowError, OSError):
                    raise _bad_time(table, row, c) from None
        writer.writerow(cells)
        n += 1
    return n


def _readme(*, now_ts, since_ts, until_ts, counts, future=0) -> str:
    if since_ts is None and until_ts is None:
        window = "all retained history"
    else:
        window = f"{_utc(since_ts) or 'the start'} to {_utc(until_ts) or 'the newest row'}"
    clock_note = (
        f"""\
  {future} row(s) are dated after this export was made, so the scanner's clock was
  wrong when they were recorded, or when this was exported. They are kept as they
  were recorded. Do not rely on their dates.

"""
        if future
        else ""
    )
    return f"""Lynceus Warden: full export

Exported {_utc(now_ts)} by Lynceus Warden {__version__}.
Window: {window}.
Rows: devices {counts["devices"]}, sightings {counts["sightings"]}, alerts {counts["alerts"]}.

Files
  data/devices.csv     every device, or with dates, each one sighted or
                       alerted on between them. first_seen,
                       last_seen and sighting_count cover the device's whole history;
                       the exported_ columns cover only the sightings in this export
  data/sightings.csv   every time the scanner heard a device: signal strength, network
                       name, and position when GPS with every sighting was on
  data/alerts.csv      every alert raised, with its rule and message. has_evidence is 1
                       when an evidence record exists for it
  data/locations.csv   the names behind each location_id
  manifest.json        a SHA-256 hash of each file above and one digest over them all

Times are unix seconds, with a UTC copy in the column after each one. Only the time
columns are checked. Every other column, such as rssi, the positions, sighting_count,
acknowledged, matched_watchlist_id and is_randomized, is written as it is stored,
even if that is not a number.

Text that starts with = + - @, a tab or a line break has a ' put in front of it, so
that a spreadsheet shows it instead of running it as a formula. The ' is not part of
what was recorded: a network named -home is written as '-home. When opening these in
a spreadsheet, set every column to text, or it may change names that look like
numbers or dates.

Not included
  Evidence records (the captured radio data behind an alert), the history of who
  acknowledged what, the watchlist, the allowlist, the rules, and the home presence
  settings (your schedule and home networks). Each device's case
  file has the evidence for its alerts, up to a limit, with some fields left out,
  and without what you marked do not publish. This is not a backup: to back up,
  stop all Lynceus programs, then copy the database file, and its -wal file if
  there is one, into a new, empty folder.

  Sightings older than sightings_retention_days, if that is set, were deleted before
  this export and cannot be in it.

What this does not show
{clock_note}  The positions are the scanner's position when it heard the device, not the
  device's own position. A sighting with no position means GPS recording was off,
  there was no GPS fix, the position was deleted, or the BLE bridge heard it.

  The manifest shows the files have not changed since they were exported. It does
  not show the recordings are accurate, and it was made by this installation, not
  by anyone independent. Keep a copy of manifest.json somewhere separate, or send
  its manifest_sha256 to someone, if you need to show later that nothing changed.

  This holds every device the scanner heard, including bystanders: neighbours,
  passers-by, their phones. Treat it as personal data. To hand one device's record
  to someone else, use that device's case file instead, which limits what it shows.
"""


def count_rows(db: Database, *, since_ts: int | None = None, until_ts: int | None = None) -> dict:
    counts = {}
    with db.unit(readonly=True) as conn:
        for table in ("devices", "sightings", "alerts"):
            sql, params = export_query(table, since_ts, until_ts)
            counts[table] = conn.execute(f"SELECT COUNT(*) FROM ({sql})", params).fetchone()[0]
    return counts


def _write_bundle(db, open_file, *, now_ts, since_ts, until_ts, max_bytes=None) -> str:
    """Stream every file through ``open_file(name)``; return the manifest digest."""
    budget = None if max_bytes is None else [max_bytes]
    hashes: dict[str, dict] = {}
    counts: dict[str, int] = {}
    # One read transaction, so the daemon writing meanwhile cannot leave a
    # sighting in one file whose device is missing from another.
    with db.unit(readonly=True) as conn:
        for table in ("sightings", "alerts"):
            check_times(conn, table)
        for table in _TABLES:
            name = f"data/{table}.csv"
            with open_file(name) as fh:
                out = _HashingWriter(fh, budget)
                cursor = conn.execute(*export_query(table, since_ts, until_ts))
                counts[table] = _write_csv(out, cursor, table)
            hashes[name] = out.entry()
        future = 0
        for table in ("sightings", "alerts"):
            sql, params = export_query(table, since_ts, until_ts)
            future += conn.execute(
                f"SELECT COUNT(*) FROM ({sql}) WHERE ts > :latest",
                {**params, "latest": now_ts + FUTURE_GRACE_SECONDS},
            ).fetchone()[0]
    with open_file(README_NAME) as fh:
        out = _HashingWriter(fh, budget)
        out.write(
            _readme(
                now_ts=now_ts, since_ts=since_ts, until_ts=until_ts, counts=counts, future=future
            )
        )
    hashes[README_NAME] = out.entry()
    manifest = manifest_from_hashes(hashes)
    with open_file(MANIFEST_NAME) as fh:
        fh.write((json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return manifest["manifest_sha256"]


def bundle_name(now_ts: int) -> str:
    return "lynceus-export-" + datetime.fromtimestamp(int(now_ts), tz=UTC).strftime("%Y-%m-%d")


def build_zip_bytes(
    db: Database, *, now_ts: int, since_ts: int | None = None, until_ts: int | None = None
) -> bytes:
    """The bundle as a zip in memory. Raises ExportTooLarge past MAX_WEB_BYTES."""
    root = bundle_name(now_ts)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:

        def open_file(name: str):
            info = zipfile.ZipInfo(filename=f"{root}/{name}", date_time=_ZIP_EPOCH)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            return zf.open(info, "w")

        _write_bundle(
            db,
            open_file,
            now_ts=now_ts,
            since_ts=since_ts,
            until_ts=until_ts,
            max_bytes=MAX_WEB_BYTES,
        )
    return buf.getvalue()


def _is_our_bundle(root: Path) -> bool:
    """True only when the directory holds one of these exports, unedited."""
    if root.is_symlink() or not root.is_dir():
        return False
    entries = list(root.rglob("*"))
    if any(p.is_symlink() for p in entries):
        return False
    # Folders count too: one somebody added would be deleted along with the rest.
    if {p.relative_to(root).as_posix() for p in entries} != _FILES | {MANIFEST_NAME, "data"}:
        return False
    try:
        manifest = json.loads((root / MANIFEST_NAME).read_text(encoding="utf-8"))
        if set(manifest["files"]) != _FILES or "manifest_sha256" not in manifest:
            return False
        for name, entry in manifest["files"].items():
            with (root / name).open("rb") as fh:
                if hashlib.file_digest(fh, "sha256").hexdigest() != entry["sha256"]:
                    return False
                if fh.tell() != entry["bytes"]:
                    return False
        return manifest == manifest_from_hashes(manifest["files"])
    except (OSError, ValueError, KeyError, TypeError):
        return False


def _listing(root: Path) -> dict:
    """Name, kind, size and time of everything under ``root``. Reads no file."""
    found = {}
    for p in root.rglob("*"):
        st = os.lstat(p)
        found[p.relative_to(root)] = (st.st_mode, st.st_size, st.st_mtime_ns)
    return found


def _lock(folder: Path, *, shared: bool = False) -> int | None:
    """Lock a work folder, so that another run can tell it is in use.

    A run holds its own, and the kernel lets go when the run dies. None where
    there are no such locks, and for ``shared``, which does not wait, when the
    folder is in use.
    """
    if fcntl is None:
        return None
    try:
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB if shared else fcntl.LOCK_EX)
    except OSError:
        os.close(fd)
        return None
    return fd


def _is_empty_folder(path: Path) -> bool:
    try:
        return not path.is_symlink() and not any(path.iterdir())
    except OSError:  # not a folder, or one this user cannot read
        return False


def kept_exports(out_dir) -> list[Path]:
    """Earlier exports still in a hidden folder under ``out_dir``.

    A run that was killed, or could not put one back, leaves them. This only
    looks. A folder that a running export holds is not listed, and on Windows,
    which has no such lock, nothing is.
    """
    try:
        works = sorted(Path(os.path.abspath(out_dir)).glob(".lynceus-export-*"))
    except OSError:  # the export itself says what is wrong with the folder
        return []
    found = []
    for work in works:
        lock = _lock(work, shared=True)
        if lock is None:
            continue
        try:
            old = work / "old"
            if os.path.lexists(old) and not _is_empty_folder(old):
                found.append(old)
        finally:
            os.close(lock)
    return found


def _move_to_free_name(src: Path, dst: Path) -> None:
    """Rename ``src`` to ``dst``, but only if nothing is there.

    A plain rename replaces an empty folder, so the name is taken with mkdir
    first. Windows refuses to replace anything, so it needs no help.
    """
    if os.name == "nt":
        src.rename(dst)
        return
    theirs = False
    try:
        # Inside the outer try, so a signal right after it still removes the folder.
        try:
            dst.mkdir(mode=0o700)
        except FileExistsError:
            theirs = True
            raise
        src.rename(dst)
    except BaseException:
        if not theirs:
            with contextlib.suppress(OSError):
                dst.rmdir()  # only goes if it is still empty
        raise


def _is_at(path: Path, what: os.stat_result) -> bool:
    try:
        return os.path.samestat(os.lstat(path), what)
    except OSError:
        return False


def _say_if_kept(old: Path, installed: bool) -> None:
    if not installed and os.path.lexists(old):
        raise OldExportKept(old, sys.exception())


def write_directory(
    db: Database,
    out_dir,
    *,
    now_ts: int,
    since_ts: int | None = None,
    until_ts: int | None = None,
    overwrite: bool = False,
) -> tuple[Path, str]:
    """Write the bundle under ``out_dir``; return its directory and digest.

    Built beside its final name and moved into place whole, so a full disk
    leaves no half-written export. ``overwrite`` replaces an earlier export and
    nothing else: a directory holding any other file or folder is refused. An
    empty folder under the name counts as free.

    The earlier export is deleted only once the new one stands under its final
    name. If the swap fails and the earlier one cannot be moved back, it stays
    in a hidden folder beside it and ``OldExportKept`` says where.
    """
    out_dir = Path(out_dir)
    root = out_dir / bundle_name(now_ts)
    if os.path.lexists(root) and not _is_empty_folder(root):
        ours = _is_our_bundle(root)
        if not (overwrite and ours):
            raise BundleExists(root, ours=ours)
    out_dir.mkdir(parents=True, exist_ok=True)
    # mkdtemp makes it 0700: this is personal data.
    work = Path(tempfile.mkdtemp(prefix=f".{root.name}-", dir=out_dir))
    lock = _lock(work)
    new, old = work / "new", work / "old"
    built, installed = None, False
    # Two layers, so a signal that cuts the cleanup short still reaches the
    # last one, which says where the earlier export is.
    try:
        try:
            (new / "data").mkdir(parents=True)
            digest = _write_bundle(
                db,
                lambda name: (new / name).open("wb"),
                now_ts=now_ts,
                since_ts=since_ts,
                until_ts=until_ts,
            )
            new.chmod(0o700)
            built = new.stat()
            try:
                with contextlib.suppress(OSError):
                    root.rmdir()  # goes only if it is an empty folder
                if overwrite and os.path.lexists(root):
                    # Look again: it may have changed while the new one was built.
                    # Hashed here, while it still has its name. Once moved aside it
                    # is only listed, which takes no time however big it is.
                    before = _listing(root)
                    if not _is_our_bundle(root):
                        raise BundleExists(root, ours=False)
                    root.rename(old)
                    if _listing(old) != before:
                        raise BundleExists(root, ours=False)
                _move_to_free_name(new, root)
            except BaseException:  # Ctrl-C too
                if os.path.lexists(old):
                    try:
                        if not _is_at(root, built):
                            # The new copy is about to go. ext4 hands its inode
                            # number to the next folder made, which may be the
                            # way back's own, so nothing may match it now.
                            built = None
                            # First, so a full disk has room for the way back.
                            shutil.rmtree(new, ignore_errors=True)
                    finally:
                        with contextlib.suppress(OSError):
                            _move_to_free_name(old, root)
                raise
        finally:
            # Only the new export under its final name lets the old one go.
            installed = built is not None and _is_at(root, built)
            doomed = work if installed else new
            try:
                shutil.rmtree(doomed, ignore_errors=True)
                if not installed:
                    with contextlib.suppress(OSError):
                        work.rmdir()  # stays if the old export is still in it
            except BaseException:  # a signal during the cleanup: finish it first
                shutil.rmtree(doomed, ignore_errors=True)
                raise
            finally:
                # In here, so that a signal cannot cost the line below.
                if lock is not None:
                    os.close(lock)
    finally:
        try:
            _say_if_kept(old, installed)
        except OldExportKept:
            raise
        except BaseException:  # a signal while saying it: say it all the same
            _say_if_kept(old, installed)
            raise
    return root, digest
