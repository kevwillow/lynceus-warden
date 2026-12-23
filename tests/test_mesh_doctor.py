"""lynceus-mesh-doctor: each check, over a fake radio."""

from __future__ import annotations

import json
import os
import queue
from types import SimpleNamespace as NS

import pytest

pytest.importorskip("cbor2")

from lynceus.config import Config, MeshCollectorConfig, MeshConfig
from lynceus.db import Database, read_mesh_outbox_health
from lynceus.mesh import doctor
from lynceus.mesh.collector import Collector, Store
from lynceus.mesh.doctor import BROKEN, DEGRADED, OK, SKIPPED, run_checks, send_test
from lynceus.mesh.payload import encode_heartbeat
from lynceus.mesh.radio import Packet, RadioFacts, RadioLink, radio_facts

KEY = b"k" * 32
OUTPOST, HQ = 101, 202
T = 1_766_000_000
GOOD = RadioFacts(
    node_num=OUTPOST, firmware="2.7.26.54e0d8d", region_set=True, private_channel=True,
    known_keys=frozenset({HQ, OUTPOST}),
)


@pytest.fixture
def box(tmp_path, monkeypatch):
    """An outpost where everything is right."""
    monkeypatch.setattr(doctor, "mesh_libraries_missing", lambda: False)
    port, key = tmp_path / "port", tmp_path / "node.key"
    port.write_text("")
    key.write_bytes(KEY)
    key.chmod(0o600)
    Database(str(tmp_path / "l.db")).close()
    return Config(
        db_path=str(tmp_path / "l.db"),
        mesh=MeshConfig(
            enabled=True, node_id="o1", port=str(port), dest_node=HQ, key_path=str(key),
            collector=MeshCollectorConfig(
                db_path=str(tmp_path / "hq.db"), allowed_nodes=[OUTPOST], keys_dir=str(tmp_path)
            ),
        ),
    )


def _run(cfg, facts=GOOD, *, outpost=True, state=""):
    checks = run_checks(
        cfg, outpost=outpost, inspect=lambda port: facts, service_state=lambda unit: state,
        now=lambda: T,
    )
    return {c.name: c for c in checks}


def _alert(cfg, *, ts, state="queued"):
    db = Database(cfg.db_path)
    db.set_mesh_enabled(True)
    db.upsert_device("02:00:00:00:00:01", "wifi", None, 1, ts)
    alert_id = db.add_alert(ts, "r", "02:00:00:00:00:01", "m", "high", rule_type="watchlist_mac")
    if state == "expired":
        row = db.next_mesh_outbox_row(now_ts=ts, ack_timeout_s=60)
        db.mark_mesh_outbox_expired(row["id"], now_ts=ts)
    if state == "acked":
        db.mark_mesh_outbox_acked(alert_id, now_ts=ts + 5)
    db.close()


def test_a_healthy_outpost_has_nothing_to_fix(box):
    checks = _run(box)
    assert {c.status for c in checks.values()} == {OK, SKIPPED}
    assert [c.name for c in checks.values() if c.status == SKIPPED] == ["service"]


@pytest.mark.parametrize(
    ("change", "name", "status"),
    [
        ({"firmware": "2.7.14"}, "firmware", DEGRADED),
        ({"firmware": "2.4.9"}, "firmware", BROKEN),
        ({"firmware": ""}, "firmware", DEGRADED),
        ({"private_channel": False}, "channel key", BROKEN),
        ({"region_set": False}, "region", BROKEN),
        ({"known_keys": frozenset({OUTPOST})}, "other radio", DEGRADED),
    ],
)
def test_each_radio_problem_is_named_with_a_fix(box, change, name, status):
    checks = _run(box, RadioFacts(**{**vars(GOOD), **change}))
    assert checks[name].status == status and checks[name].fix
    assert [c.name for c in checks.values() if c.status in (DEGRADED, BROKEN)] == [name]


def test_missing_library_port_and_key(box, monkeypatch):
    os.unlink(box.mesh.port)
    os.chmod(box.mesh.key_path, 0o644)
    monkeypatch.setattr(doctor, "mesh_libraries_missing", lambda: True)
    checks = _run(box)
    assert checks["mesh extra"].status == BROKEN
    assert checks["radio port"].status == DEGRADED  # alerts wait; nothing is lost
    assert checks["signing key"].status == BROKEN and "0644" in checks["signing key"].detail
    assert "radio" not in checks
    os.unlink(box.mesh.key_path)
    assert "lynceus-mesh-keygen o1" in _run(box)["signing key"].fix


def test_a_radio_that_does_not_answer(box):
    def silent(port):
        raise OSError("timed out")

    checks = run_checks(box, outpost=True, inspect=silent, service_state=lambda u: "")
    assert {c.name: c.status for c in checks}["radio"] == DEGRADED


def test_service_state(box):
    def never(port):
        raise AssertionError("the service is using the port")

    checks = run_checks(box, outpost=True, inspect=never, service_state=lambda u: "active")
    by_name = {c.name: c for c in checks}
    assert by_name["service"].status == OK and by_name["radio"].status == SKIPPED
    failed = _run(box, state="failed")["service"]
    assert failed.status == BROKEN and "lynceus-mesh-bridge.service" in failed.fix


def test_service_needs_to_read_the_key(box, monkeypatch):
    monkeypatch.setattr(doctor, "_service_can_read", lambda path: False)
    assert _run(box)["signing key"].status == OK  # no service here
    check = _run(box, state="failed")["signing key"]
    assert check.status == BROKEN and "chown root:lynceus" in check.fix


def test_outbox(box):
    _alert(box, ts=T - 60)
    assert _run(box)["alerts"].status == OK
    _alert(box, ts=T - 660)
    stuck = _run(box)["alerts"]
    assert stuck.status == DEGRADED and "2 waiting, the oldest for 11 min" in stuck.detail


def test_outbox_counts_only_recent_giving_up(box):
    _alert(box, ts=T - 3 * 86400, state="expired")
    assert _run(box)["alerts"].status == OK
    _alert(box, ts=T - 86400, state="expired")
    assert "1 given up on" in _run(box)["alerts"].detail


def test_reading_the_outbox_never_creates_or_migrates_a_database(tmp_path, box):
    missing = tmp_path / "none.db"
    checks = _run(box.model_copy(update={"db_path": str(missing)}))
    assert checks["database"].status == BROKEN and not missing.exists()
    _alert(box, ts=T - 60, state="acked")
    assert read_mesh_outbox_health(box.db_path, T) == {
        "waiting": 0, "oldest_waiting_s": None, "acked": 1, "last_acked_ts": T - 55,
        "expired_recent": 0,
    }


def test_collector_side(box, tmp_path):
    os.rename(box.mesh.key_path, tmp_path / "o1.key")
    assert _run(box, outpost=False)["outposts"].status == DEGRADED
    store = Store(box.mesh.collector.db_path)
    try:
        data = encode_heartbeat(
            node="o1", install_id=b"install1", q=1, t=T, oq=0, ox=0, ir=None, key=KEY
        )
        c = Collector(
            store, box.mesh, {"o1": KEY}, RadioLink(lambda: None), clock=lambda: T - 6300
        )
        c.handle(Packet(data, OUTPOST, True))
        assert _run(box, outpost=False)["outposts"].status == OK
        box.mesh.hb_interval_s = 1799
        late = _run(box, outpost=False)["outposts"]
    finally:
        store.close()
    assert late.status == DEGRADED and "o1" in late.detail


def test_send_test_round_trip(box, tmp_path):
    store = Store(tmp_path / "hq2.db")
    told = []
    collector = Collector(store, box.mesh, {"o1": KEY}, RadioLink(lambda: None))
    collector._tell = lambda *a: told.append(a)

    class Radio:
        def __init__(self):
            self.inbox = queue.Queue()

        def send(self, data, dest):
            assert dest == HQ
            self.inbox.put(Packet(b"noise", HQ, True))
            self.inbox.put(Packet(collector.handle(Packet(data, OUTPOST, True)), HQ, True))

    try:
        assert send_test(box.mesh, KEY, Radio(), wait_s=2).status == OK
        assert [e["rt"] for e in store.events()] == ["test"]
        assert told == []  # stored, never pushed
    finally:
        store.close()


def test_send_test_without_an_answer(box):
    radio = NS(inbox=queue.Queue(), send=lambda data, dest: None)
    assert send_test(box.mesh, KEY, radio, wait_s=0.05).status == DEGRADED


@pytest.mark.parametrize(
    ("psk", "private"),
    [
        (b"", False), (b"\x00", False), (b"\x01", False),
        (bytes.fromhex("d4f1bb3a20290759f0bcffabcf4e6901"), False),
        (b"r" * 32, True),
    ],
)
def test_radio_facts(psk, private):
    iface = NS(
        myInfo=NS(my_node_num=OUTPOST),
        metadata=NS(firmware_version="2.7.26"),
        localNode=NS(
            channels=[NS(settings=NS(psk=psk))], localConfig=NS(lora=NS(region=1))
        ),
        nodesByNum={HQ: {"user": {"publicKey": "x"}}, 303: {"user": {}}, 404: {}},
    )
    facts = radio_facts(iface)
    assert facts.private_channel is private
    assert (facts.firmware, facts.region_set) == ("2.7.26", True)
    assert facts.known_keys == {HQ}
    assert len(psk) < 16 or psk.hex() not in repr(facts)


def test_cli_json_exit_code_and_unconfigured(tmp_path, capsys, box, monkeypatch):
    monkeypatch.setattr(doctor, "load_mesh_config", lambda prog, path: box)
    monkeypatch.setattr(doctor, "_service_state", lambda unit: "active")
    monkeypatch.setattr(doctor, "run_checks", lambda *a, **k: [
        doctor.Check("service", OK, "x"), doctor.Check("alerts", DEGRADED, "y", "z")])
    assert doctor.main(["--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["role"] == "outpost" and out["exit"] == 1 and out["checks"][1]["fix"] == "z"
    assert doctor.main(["--send-test"]) == 1  # refused while the service has the radio
    assert "not sent" in capsys.readouterr().out
    monkeypatch.setattr(doctor, "load_mesh_config", lambda prog, path: Config())
    assert doctor.main([]) == 2
    assert "docs/MESH.md" in capsys.readouterr().err


def test_settings_page_shows_the_link_only_when_it_is_on(box):
    from starlette.testclient import TestClient

    from lynceus.webui.app import create_app

    _alert(box, ts=T, state="acked")
    db = Database(box.db_path)
    try:
        page = TestClient(create_app(box, db)).get("/settings").text
        assert "LoRa alert link" in page and "1, last" in page
        off = box.model_copy(update={"mesh": MeshConfig()})
        assert "LoRa alert link" not in TestClient(create_app(off, db)).get("/settings").text
    finally:
        db.close()


def test_send_test_reports_a_hung_radio_instead_of_crashing(tmp_path, monkeypatch):
    from lynceus.mesh import radio as radio_mod

    class Hung:
        def __init__(self, port):
            self.inbox = None

        def send(self, data, dest):
            raise radio_mod.RadioStuck("the radio did not answer within 60s while sending")

        def close(self):
            raise radio_mod.RadioStuck("the radio did not answer within 15s while closing")

    monkeypatch.setattr(radio_mod, "MeshtasticRadio", Hung)
    key = tmp_path / "o1.key"
    key.write_bytes(b"k" * 32)
    key.chmod(0o600)
    mesh = {"enabled": True, "node_id": "o1", "port": "/dev/x", "dest_node": 202}
    check = doctor._run_send_test(Config(mesh=MeshConfig(**mesh, key_path=str(key))))
    assert check.status == BROKEN
    assert "did not answer" in check.detail


def test_an_outpost_never_heard_is_named_even_when_others_are_heard(box):
    store = Store(box.mesh.collector.db_path)
    try:
        data = encode_heartbeat(
            node="o1", install_id=b"install1", q=1, t=T, oq=0, ox=0, ir=None, key=KEY
        )
        c = Collector(store, box.mesh, {"o1": KEY}, RadioLink(lambda: None), clock=lambda: T)
        c.handle(Packet(data, OUTPOST, True))
        store.add_never_heard("o2")
        check = _run(box, outpost=False)["outposts"]
    finally:
        store.close()
    assert check.status == DEGRADED and check.detail == "never heard: o2"


@pytest.mark.parametrize(
    ("heard", "state", "detail"),
    [
        (T + 86400, "ok", "last heartbeat dated ahead of this clock, cannot tell: o1"),
        (T + 61, "ok", "last heartbeat dated ahead of this clock, cannot tell: o1"),
        # The collector's own verdict stands, whatever the clock has done since.
        (T - 60, "quiet", "unknown / unreachable: o1"),
        (T + 86400, "quiet", "unknown / unreachable: o1"),
    ],
)
def test_the_doctor_does_not_say_on_time_when_it_cannot_tell(box, heard, state, detail):
    store = Store(box.mesh.collector.db_path)
    store.add_heartbeat({"n": "o1", "b": b"install1", "q": 1, "oq": 0, "ox": 0}, now=heard)
    if state == "quiet":
        store.mark_quiet("o1")
    store.close()
    check = _run(box, outpost=False)["outposts"]
    assert (check.status, check.detail) == (DEGRADED, detail)


def test_a_heartbeat_dated_a_minute_ahead_is_still_on_time(box):
    store = Store(box.mesh.collector.db_path)
    store.add_heartbeat({"n": "o1", "b": b"install1", "q": 1, "oq": 0, "ox": 0}, now=T + 60)
    store.close()
    check = _run(box, outpost=False)["outposts"]
    assert (check.status, check.detail) == (OK, "1 heard on time")


def test_the_doctor_names_every_group(box):
    store = Store(box.mesh.collector.db_path)
    store.add_heartbeat({"n": "o1", "b": b"install1", "q": 1, "oq": 0, "ox": 0}, now=T - 86400)
    store.add_never_heard("o2")
    store.close()
    check = _run(box, outpost=False)["outposts"]
    assert check.detail == "unknown / unreachable: o1; never heard: o2"
