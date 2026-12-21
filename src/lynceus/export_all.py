"""Whole-database export: every device, sighting and alert, as CSV with a manifest.

The case file (``casefile/``) is the record for ONE device, built to be handed
to someone else, so it decides what may be disclosed. This is the operator's own
copy of everything: a backup, a handover to their own analyst, or the raw rows
behind a case file. It holds every device the scanner heard, bystanders included,
and the README says so.

The manifest is the case file's: SHA-256 per file and a digest over them. It
shows the files have not changed since export. It does not show the rows are
accurate, and the operator's own install produced it.
"""

from __future__ import annotations

import csv
import io
import json
import shutil
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .casefile.manifest import build_manifest
from .csv_safety import csv_safe_cell
from .db import Database

#: Above this many rows (devices + sightings + alerts) the web download is
#: refused and points to the CLI, which writes to disk with no cap. The web
#: export is built in memory on what may be a Raspberry Pi.
MAX_WEB_ROWS = 200_000

MANIFEST_NAME = "manifest.json"
_ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)

_DEVICE_COLUMNS = [
    "mac",
    "device_type",
    "first_seen",
    "last_seen",
    "sighting_count",
    "oui_vendor",
    "is_randomized",
    "ble_name",
    "ble_device_class",
    "probe_ssids",
    "notes",
]
_SIGHTING_COLUMNS = [
    "id",
    "mac",
    "ts",
    "rssi",
    "ssid",
    "location_id",
    "gps_lat",
    "gps_lon",
    "gps_alt",
]
_ALERT_COLUMNS = [
    "id",
    "ts",
    "rule_name",
    "rule_type",
    "mac",
    "severity",
    "message",
    "acknowledged",
    "note",
]


class BundleExists(Exception):
    def __init__(self, root: Path) -> None:
        super().__init__(f"{root} already exists")
        self.root = root


def _utc(ts) -> str:
    if ts is None:
        return ""
    return datetime.fromtimestamp(int(ts), tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _window(since_ts: int | None, until_ts: int | None, column: str = "ts"):
    clauses, params = [], []
    if since_ts is not None:
        clauses.append(f"{column} >= ?")
        params.append(int(since_ts))
    if until_ts is not None:
        clauses.append(f"{column} <= ?")
        params.append(int(until_ts))
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


def _device_filter(since_ts, until_ts):
    """All devices with no window; with one, devices sighted inside it."""
    where, params = _window(since_ts, until_ts)
    if not params:
        return "", []
    return f" WHERE mac IN (SELECT mac FROM sightings{where})", params


def count_rows(db: Database, *, since_ts: int | None = None, until_ts: int | None = None) -> dict:
    dev_where, dev_params = _device_filter(since_ts, until_ts)
    where, params = _window(since_ts, until_ts)
    conn = db._conn
    with db._lock:
        return {
            "devices": conn.execute(f"SELECT COUNT(*) FROM devices{dev_where}", dev_params)
            .fetchone()[0],
            "sightings": conn.execute(f"SELECT COUNT(*) FROM sightings{where}", params)
            .fetchone()[0],
            "alerts": conn.execute(f"SELECT COUNT(*) FROM alerts{where}", params).fetchone()[0],
        }


def _csv(db: Database, sql: str, params: list, columns: list[str], ts_columns: list[str]):
    """Rows as CSV, with a readable UTC column after each unix timestamp."""
    header: list[str] = []
    for c in columns:
        header.append(c)
        if c in ts_columns:
            header.append("time_utc" if c == "ts" else f"{c}_utc")
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(header)
    n = 0
    # kiss: the whole table is built in memory. Fine to a few million rows;
    # stream to the file if a real install outgrows that.
    with db._lock:
        rows = db._conn.execute(sql, params).fetchall()
    for row in rows:
        out = []
        for c in columns:
            out.append(csv_safe_cell(row[c]))
            if c in ts_columns:
                out.append(_utc(row[c]))
        writer.writerow(out)
        n += 1
    return buf.getvalue().encode("utf-8"), n


def _readme(*, now_ts, since_ts, until_ts, counts) -> bytes:
    if since_ts is None and until_ts is None:
        window = "everything in the database"
    else:
        window = f"{_utc(since_ts) or 'the start'} to {_utc(until_ts) or 'now'}"
    text = f"""Lynceus Warden: whole-database export

Exported {_utc(now_ts)} by Lynceus Warden {__version__}.
Window: {window}.
Contains {counts['devices']} devices, {counts['sightings']} sightings, {counts['alerts']} alerts.

Files
  data/devices.csv     every device in the window: when first and last seen, vendor,
                       names it advertised, and any notes you added
  data/sightings.csv   every time the scanner heard a device: signal strength, network
                       name, and position when GPS with every sighting was on
  data/alerts.csv      every alert raised, with its rule and message
  manifest.json        a SHA-256 hash of each file above and one digest over them all

Times are unix seconds, with a UTC copy in the column after each one.

What this is not
  The positions are the scanner's position when it heard the device, not the
  device's own position. A sighting with no position means GPS recording was off,
  there was no GPS fix, or the BLE bridge heard it.

  The manifest shows the files have not changed since they were exported. It does
  not show the recordings are accurate, and it was made by this installation, not
  by anyone independent. Keep a copy of manifest.json somewhere separate, or send
  its manifest_sha256 to someone, if you need to show later that nothing changed.

  This holds every device the scanner heard, including bystanders: neighbours,
  passers-by, their phones. Treat it as personal data. To hand one device's record
  to someone else, use that device's case file instead, which limits what it shows.
"""
    return text.encode("utf-8")


def build_artifacts(
    db: Database,
    *,
    now_ts: int,
    since_ts: int | None = None,
    until_ts: int | None = None,
) -> dict[str, bytes]:
    dev_where, dev_params = _device_filter(since_ts, until_ts)
    where, params = _window(since_ts, until_ts)
    devices, n_dev = _csv(
        db,
        f"SELECT {', '.join(_DEVICE_COLUMNS)} FROM devices{dev_where} ORDER BY first_seen, mac",
        dev_params,
        _DEVICE_COLUMNS,
        ["first_seen", "last_seen"],
    )
    sightings, n_sig = _csv(
        db,
        f"SELECT {', '.join(_SIGHTING_COLUMNS)} FROM sightings{where} ORDER BY ts, id",
        params,
        _SIGHTING_COLUMNS,
        ["ts"],
    )
    alerts, n_al = _csv(
        db,
        f"SELECT {', '.join(_ALERT_COLUMNS)} FROM alerts{where} ORDER BY ts, id",
        params,
        _ALERT_COLUMNS,
        ["ts"],
    )
    counts = {"devices": n_dev, "sightings": n_sig, "alerts": n_al}
    artifacts = {
        "README.txt": _readme(now_ts=now_ts, since_ts=since_ts, until_ts=until_ts, counts=counts),
        "data/devices.csv": devices,
        "data/sightings.csv": sightings,
        "data/alerts.csv": alerts,
    }
    artifacts[MANIFEST_NAME] = (
        json.dumps(build_manifest(artifacts), indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    return artifacts


def bundle_name(now_ts: int) -> str:
    return "lynceus-export-" + datetime.fromtimestamp(int(now_ts), tz=UTC).strftime("%Y-%m-%d")


def build_zip_bytes(artifacts: dict[str, bytes], root: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, payload in sorted(artifacts.items()):
            info = zipfile.ZipInfo(filename=f"{root}/{name}", date_time=_ZIP_EPOCH)
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, payload)
    return buf.getvalue()


def write_directory(
    artifacts: dict[str, bytes], out_dir, root_name: str, *, overwrite: bool = False
) -> Path:
    """Write under ``out_dir/root_name``. An existing bundle is refused, not
    merged into: leftover files would sit beside a manifest that does not cover
    them. With ``overwrite`` only a directory holding a manifest is replaced."""
    root = Path(out_dir) / root_name
    if root.exists() and any(root.iterdir()):
        if not overwrite or not (root / MANIFEST_NAME).exists():
            raise BundleExists(root)
        shutil.rmtree(root)
    root.mkdir(parents=True, exist_ok=True)
    for name, payload in artifacts.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
    return root
