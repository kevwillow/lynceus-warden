"""GPS per sighting: the receiver's fix, recorded only while the operator opts in."""

from __future__ import annotations

import math

import pytest

from lynceus import gps_setting
from lynceus.db import Database
from lynceus.kismet import parse_kismet_device

T = 1_700_000_100

BASE = {
    "kismet.device.base.macaddr": "0a:00:00:00:00:01",
    "kismet.device.base.type": "Wi-Fi Client",
    "kismet.device.base.first_time": 1_700_000_000,
    "kismet.device.base.last_time": T,
}


def _rec(lon=-71.06, lat=42.36, alt=12.5, fix_ts=T, **over):
    last = {
        "kismet.common.location.geopoint": [lon, lat],
        "kismet.common.location.alt": alt,
        "kismet.common.location.time_sec": fix_ts,
    }
    last.update(over)
    return dict(BASE, **{"kismet.device.base.location": {"kismet.common.location.last": last}})


class _TrackingDict(dict):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.accessed: list[str] = []

    def get(self, key, default=None):
        self.accessed.append(key)
        return super().get(key, default)

    def __getitem__(self, key):
        self.accessed.append(key)
        return super().__getitem__(key)


def _gps(raw):
    obs = parse_kismet_device(raw, capture_gps=True)
    assert obs is not None
    return (obs.gps_lat, obs.gps_lon, obs.gps_alt)


# --- parser -----------------------------------------------------------------


def test_flag_off_never_reads_the_location_block():
    """Privacy: the fix is the operator's own position. Off means not read."""
    raw = _TrackingDict(_rec())
    obs = parse_kismet_device(raw)
    assert obs is not None
    assert (obs.gps_lat, obs.gps_lon, obs.gps_alt) == (None, None, None)
    assert "kismet.device.base.location" not in raw.accessed


def test_flag_on_reads_lat_lon_alt_in_the_right_order():
    # Kismet's geopoint is [lon, lat]; swapping them is the classic bug.
    assert _gps(_rec(lon=-71.06, lat=42.36, alt=12.5)) == (42.36, -71.06, 12.5)


def test_missing_altitude_keeps_the_position():
    raw = _rec()
    del raw["kismet.device.base.location"]["kismet.common.location.last"][
        "kismet.common.location.alt"
    ]
    assert _gps(raw) == (42.36, -71.06, None)


@pytest.mark.parametrize(
    "raw",
    [
        dict(BASE),  # no location block
        _rec(lon=0, lat=0),  # Kismet's "no fix"
        _rec(lat=91.0),
        _rec(lon=-181.0),
        _rec(lat=math.nan),
        _rec(lat="42.36"),
        _rec(fix_ts=T - 121),  # stale: the GPS lost lock before this sighting
        _rec(fix_ts=T + 121),
        _rec(fix_ts=None),  # no fix time: cannot tell stale from fresh
    ],
    ids=["absent", "zero", "lat-range", "lon-range", "nan", "string", "stale", "future", "no-time"],
)
def test_no_usable_fix_records_no_position(raw):
    assert _gps(raw) == (None, None, None)


def test_fix_within_two_minutes_is_kept():
    assert _gps(_rec(fix_ts=T - 120))[0] == 42.36


def test_malformed_location_block_does_not_drop_the_device():
    raw = dict(BASE, **{"kismet.device.base.location": ["junk"]})
    assert _gps(raw) == (None, None, None)


# --- storage ----------------------------------------------------------------


@pytest.fixture
def db(tmp_path):
    d = Database(str(tmp_path / "g.db"))
    d.ensure_location("default", "Default")
    d.upsert_device("0a:00:00:00:00:01", "wifi", None, 1, T)
    yield d
    d.close()


def test_insert_sighting_stores_the_fix(db):
    gps_setting.set_enabled(db, True)
    db.insert_sighting("0a:00:00:00:00:01", T, -50, None, "default", gps=(42.36, -71.06, 12.5))
    row = db._conn.execute("SELECT gps_lat, gps_lon, gps_alt FROM sightings").fetchone()
    assert tuple(row) == (42.36, -71.06, 12.5)


def test_insert_sighting_without_a_fix_stores_nulls(db):
    db.insert_sighting("0a:00:00:00:00:01", T, -50, None, "default")
    row = db._conn.execute("SELECT gps_lat, gps_lon, gps_alt FROM sightings").fetchone()
    assert tuple(row) == (None, None, None)


@pytest.mark.parametrize("stored", [None, "0", "yes please", "1 ", "01"])
def test_insert_sighting_keeps_the_row_and_no_position_unless_on(db, stored):
    if stored is not None:
        db.set_state(gps_setting.KEY, stored)
    db.insert_sighting("0a:00:00:00:00:01", T, -50, "net", "default", gps=(42.36, -71.06, 12.5))
    rows = db._conn.execute("SELECT ssid, gps_lat, gps_lon, gps_alt FROM sightings").fetchall()
    assert [tuple(r) for r in rows] == [("net", None, None, None)]


def test_the_gps_switch_is_checked_in_the_same_step_as_the_write(db):
    """The GPS switch is checked in the same step as the write."""
    gps_setting.set_enabled(db, True)
    seen: list[str] = []
    db._conn.set_trace_callback(seen.append)
    db.insert_sighting("0a:00:00:00:00:01", T, -50, None, "default", gps=(42.36, -71.06, 12.5))
    db._conn.set_trace_callback(None)
    steps = [s for s in seen if s.split()[0].upper() not in ("BEGIN", "COMMIT")]
    assert len(steps) == 1, steps


# --- setting and poller -----------------------------------------------------

from lynceus.config import Config  # noqa: E402
from lynceus.kismet import DeviceObservation  # noqa: E402
from lynceus.poller import poll_once  # noqa: E402


def test_setting_is_off_by_default_and_round_trips(db):
    assert gps_setting.is_enabled(db) is False
    gps_setting.set_enabled(db, True)
    assert gps_setting.is_enabled(db) is True
    gps_setting.set_enabled(db, False)
    assert gps_setting.is_enabled(db) is False


def test_garbage_in_the_setting_reads_as_off(db):
    db.set_state(gps_setting.KEY, "yes please")
    assert gps_setting.is_enabled(db) is False


def test_clear_removes_every_stored_coordinate(db):
    gps_setting.set_enabled(db, True)
    db.insert_sighting("0a:00:00:00:00:01", T, -50, None, "default", gps=(42.36, -71.06, 12.5))
    db.insert_sighting("0a:00:00:00:00:01", T + 1, -50, None, "default")
    assert gps_setting.clear_coordinates(db) == (1, True)
    rows = db._conn.execute("SELECT gps_lat, gps_lon, gps_alt FROM sightings").fetchall()
    assert [tuple(r) for r in rows] == [(None, None, None)] * 2


class _Client:
    def __init__(self, obs=()):
        self.kwargs = {}
        self.obs = list(obs)

    def get_devices_since(self, since_ts, **kwargs):
        self.kwargs = kwargs
        return self.obs


def _cfg(tmp_path):
    rules = tmp_path / "rules.yaml"
    rules.write_text("rules: []\n")
    return Config(
        db_path=str(tmp_path / "g.db"),
        rules_path=str(rules),
        evidence_capture_enabled=False,
        kismet_health_check_on_startup=False,
    )


@pytest.mark.parametrize("on", [False, True])
def test_poll_asks_the_parser_for_gps_only_when_on(db, tmp_path, on):
    gps_setting.set_enabled(db, on)
    client = _Client()
    poll_once(client, db, _cfg(tmp_path), T)
    assert client.kwargs["capture_gps"] is on


def test_poll_stores_the_observation_fix_on_its_sighting(db, tmp_path):
    gps_setting.set_enabled(db, True)
    obs = DeviceObservation(
        mac="0a:00:00:00:00:02", device_type="wifi", first_seen=T, last_seen=T, rssi=-40,
        ssid=None, oui_vendor=None, is_randomized=True,
        gps_lat=42.36, gps_lon=-71.06, gps_alt=None,
    )
    poll_once(_Client([obs]), db, _cfg(tmp_path), T)
    row = db._conn.execute(
        "SELECT gps_lat, gps_lon, gps_alt FROM sightings WHERE mac = ?", ("0a:00:00:00:00:02",)
    ).fetchone()
    assert tuple(row) == (42.36, -71.06, None)


# --- case file --------------------------------------------------------------

import csv  # noqa: E402
import io  # noqa: E402

from lynceus.casefile.bundle import _short, build_artifacts  # noqa: E402
from lynceus.casefile.query import build_case_file  # noqa: E402

M = "0a:00:00:00:00:01"


def _seed_track(db):
    gps_setting.set_enabled(db, True)
    # Two sightings 3 m apart (same 4-decimal place), one across town, one with no fix.
    db.insert_sighting(M, T, -50, None, "default", gps=(42.360011, -71.060012, 10.0))
    db.insert_sighting(M, T + 60, -52, None, "default", gps=(42.360029, -71.060031, 11.0))
    db.insert_sighting(M, T + 3600, -48, None, "default", gps=(42.350000, -71.100000, None))
    db.insert_sighting(M, T + 7200, -60, None, "default")


def test_case_file_sightings_csv_carries_the_position(db):
    _seed_track(db)
    art = build_artifacts(build_case_file(db, M, now_ts=T + 9000))
    rows = list(csv.DictReader(io.StringIO(art["data/sightings.csv"].decode())))
    assert {"gps_lat", "gps_lon", "gps_alt"} <= set(rows[0])
    by_ts = {int(r["ts"]): r for r in rows}
    assert (by_ts[T]["gps_lat"], by_ts[T]["gps_lon"]) == ("42.360011", "-71.060012")
    assert by_ts[T + 7200]["gps_lat"] == ""


def test_case_file_groups_positions_into_places(db):
    _seed_track(db)
    case = build_case_file(db, M, now_ts=T + 9000)
    keys = ("lat", "lon", "sightings", "first_seen", "last_seen")
    places = [tuple(p[k] for k in keys) for p in case.gps_places]
    assert places == [
        (42.36, -71.06, 2, T, T + 60),
        (42.35, -71.1, 1, T + 3600, T + 3600),
    ]
    assert case.excluded_counts["sightings_without_position"] == 1


def test_case_file_places_cover_sightings_past_the_row_cap(db):
    _seed_track(db)
    case = build_case_file(db, M, now_ts=T + 9000, sighting_limit=1)
    assert len(case.sightings) == 1
    assert sum(p["sightings"] for p in case.gps_places) == 3


def test_case_file_html_lists_positions_with_a_geo_link_and_no_web_map(db):
    _seed_track(db)
    html = build_artifacts(build_case_file(db, M, now_ts=T + 9000))["case-file.html"].decode()
    assert "GPS positions" in html
    assert 'href="geo:42.3600,-71.0600"' in html
    assert "openstreetmap" not in html.lower() and "google" not in html.lower()


def test_case_file_without_positions_says_so(db):
    db.insert_sighting(M, T, -50, None, "default")
    html = build_artifacts(build_case_file(db, M, now_ts=T + 9000))["case-file.html"].decode()
    assert "none was recorded, or the stored positions were deleted" in " ".join(html.split())


# --- deletion is real --------------------------------------------------------


@pytest.mark.parametrize("secure_delete", [0, 1])  # the default differs between builds
def test_deleted_positions_are_gone_from_the_files_on_disk(tmp_path, secure_delete):
    """Blanking the column alone left the old value in the write-ahead log."""
    import struct

    path = tmp_path / "wal.db"
    d = Database(str(path))
    d._conn.execute(f"PRAGMA secure_delete = {secure_delete}")
    d.ensure_location("default", "Default")
    d.upsert_device(M, "wifi", None, 1, T)
    lat = 42.360123456
    gps_setting.set_enabled(d, True)
    for i in range(50):
        d.insert_sighting(M, T + i, -50, None, "default", gps=(lat, -71.0601234, 10.5))

    def on_disk():
        return b"".join(f.read_bytes() for f in tmp_path.glob("wal.db*"))

    needle = struct.pack(">d", lat)
    assert needle in on_disk()  # the search finds it before the delete
    assert gps_setting.clear_coordinates(d) == (50, True)
    assert needle not in on_disk()
    assert d._conn.execute("PRAGMA secure_delete").fetchone()[0] == secure_delete
    d.close()


def test_turning_gps_off_during_a_fetch_stores_no_position(db, tmp_path):
    gps_setting.set_enabled(db, True)
    obs = DeviceObservation(
        mac="0a:00:00:00:00:02", device_type="wifi", first_seen=T, last_seen=T, rssi=-40,
        ssid=None, oui_vendor=None, is_randomized=True, gps_lat=42.36, gps_lon=-71.06,
    )

    class SlowClient(_Client):
        def get_devices_since(self, since_ts, **kwargs):
            gps_setting.set_enabled(db, False)
            return [obs]

    poll_once(SlowClient(), db, _cfg(tmp_path), T)
    assert db.sighting_gps_summary()["count"] == 0


def test_case_file_readme_explains_the_added_apostrophe(db):
    db.insert_sighting(M, T, -50, "-home", "default")
    art = build_artifacts(build_case_file(db, M, now_ts=T + 9000))
    assert "'-home" in art["data/sightings.csv"].decode()
    assert "has a ' put in front of it" in " ".join(art["README.txt"].decode().split())


def test_case_file_says_when_a_record_is_dated_after_it_was_made(db):
    db.insert_sighting(M, T, -50, None, "default")
    plain = build_artifacts(build_case_file(db, M, now_ts=T + 9000))
    assert "dated after" not in plain["README.txt"].decode() + plain["case-file.html"].decode()
    db.insert_sighting(M, T + 9 * 86400, -50, None, "default")
    art = build_artifacts(build_case_file(db, M, now_ts=T + 9000))
    for name in ("README.txt", "case-file.html"):
        text = " ".join(art[name].decode().replace("</strong>", "").split())
        assert "1 record(s) here are dated after this file was made" in text, name


def test_case_file_keeps_coordinates_and_still_hides_every_address(db):
    """Twelve decimals is twelve hex digits; the address sweep blanked them."""
    other = "020000000009"
    gps_setting.set_enabled(db, True)
    db.insert_sighting(
        M, T, -50, f"v1.{other}", "default", gps=(42.360123456789, -71.060123456789, None)
    )
    db.add_alert(T, "r", M, f"fw 2.{other} with 1.{other[:-1]}a and {other}.", "low")
    art = build_artifacts(build_case_file(db, M, now_ts=T + 9000))
    assert "42.360123457,-71.060123457" in art["data/sightings.csv"].decode()
    everything = b"".join(art.values()).decode()
    assert other not in everything and f"{other[:-1]}a" not in everything


def test_evidence_numbers_survive_the_address_sweep():
    value = {"a": [{"lat": 42.360123456789}], "n": 3, "s": "1.020000000009", "b": True}
    assert _short(value) == {"a": [{"lat": 42.360123457}], "n": 3, "s": "1.020000000009", "b": True}
