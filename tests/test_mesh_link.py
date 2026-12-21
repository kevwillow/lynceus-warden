"""The LoRa bridge and collector, end to end over a fake radio."""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading

import pytest
from pydantic import ValidationError

pytest.importorskip("cbor2")

from lynceus.config import Config, MeshCollectorConfig, MeshConfig
from lynceus.db import Database
from lynceus.mesh import bridge as bridge_mod
from lynceus.mesh import collector as collector_mod
from lynceus.mesh.bridge import Bridge
from lynceus.mesh.collector import REACK_SECONDS, Collector, Store, load_keys
from lynceus.mesh.payload import decode, encode_ack, encode_alert, encode_heartbeat
from lynceus.mesh.radio import REOPEN_SECONDS, Packet, RadioLink
from lynceus.notify import RecordingNotifier
from lynceus.poller import Poller

KEY, OTHER_KEY = b"k" * 32, b"o" * 32
OUTPOST, HQ, STRANGER = 101, 202, 303
MAC = "02:00:00:00:00:01"
T = 1_766_000_000
B1, B2 = b"install1", b"install2"


class Clock:
    """Wall and monotonic time that move together, only when told to."""

    def __init__(self):
        self.now = float(T)

    def __call__(self):
        return self.now


class FakeRadio:
    def __init__(self, on_send=None):
        self.inbox = queue.Queue()
        self.sent, self.lost, self.closed = [], False, False
        self.on_send = on_send

    def send(self, data, dest):
        if self.lost:
            raise OSError("unplugged")
        self.sent.append((data, dest))
        if self.on_send:
            self.on_send(data)

    def close(self):
        self.closed = True


class ExpiringInbox(queue.Queue):
    """An empty get moves the clock on, so waiting for a reply takes no real time."""

    def __init__(self, clock):
        super().__init__()
        self._clock = clock

    def get(self, block=True, timeout=None):
        try:
            return super().get(block=False)
        except queue.Empty:
            self._clock.now += timeout or 0
            raise


def _cfg(**kw):
    kw.setdefault("collector", MeshCollectorConfig(allowed_nodes=[OUTPOST]))
    return MeshConfig(enabled=True, node_id="o1", port="/dev/x", dest_node=HQ, **kw)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def db(tmp_path):
    d = Database(str(tmp_path / "out.db"))
    d.set_mesh_enabled(True)
    yield d
    d.close()


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "hq" / "hq.db")
    yield s
    s.close()


def _alert(db, ts=T, message="seen near the gate", **kw):
    db.upsert_device(MAC, "wifi", None, 1, ts)
    return db.add_alert(ts, "r", MAC, message, "high", rule_type="watchlist_mac", **kw)


def _bridge(db, clock, radio, **cfg):
    radio.inbox = ExpiringInbox(clock)
    link = RadioLink(lambda: radio, monotonic=clock)
    b = Bridge(db, _cfg(**cfg), KEY, link, clock=clock, monotonic=clock, quality=lambda: "ntp")
    return b


def _collector(store, clock, radio=None, notifier=None, **cfg):
    link = RadioLink(lambda: radio, monotonic=clock)
    return Collector(
        store, _cfg(**cfg), {"o1": KEY, "o2": OTHER_KEY}, link,
        notifier=notifier, clock=clock, monotonic=clock,
    )


def _state(db):
    return [tuple(r) for r in db._conn.execute("SELECT alert_id, state, attempts FROM mesh_outbox")]


def _kinds(radio):
    return [
        decode(d, key_for_node=lambda n: KEY, kinds=frozenset({"al", "hb"}))["k"]
        for d, _ in radio.sent
    ]


def _ack(db, e, *, b=None, key=KEY, from_num=HQ, pki=True):
    data = encode_ack(node="o1", install_id=b or db.get_mesh_install_id(), e=e, key=key)
    return Packet(data, from_num, pki)


def _al(e=1, *, b=B1, node="o1", key=KEY, t=T, rt="watchlist_mac", from_num=OUTPOST, pki=True):
    fields = {"e": e, "t": t, "rt": rt, "s": "high", "a": None}
    data = encode_alert(node=node, install_id=b, fields=fields, tq="ntp", ir=None, key=key)
    return Packet(data, from_num, pki, snr=5.5, rssi=-90)


def _hb(q, *, b=B1, key=KEY):
    data = encode_heartbeat(
        node="o1", install_id=b, q=q, t=T, oq=2, ox=1, ir=None, key=key
    )
    return Packet(data, OUTPOST, True)


# --- both ends together -----------------------------------------------------


def test_an_alert_is_stored_once_and_marked_delivered(db, store, clock):
    """The acceptance test: outpost to collector and back."""
    c = _collector(store, clock)

    def over_the_air(data):
        reply = c.handle(Packet(data, OUTPOST, True))
        if reply:
            radio.inbox.put(Packet(reply, HQ, True))

    radio = FakeRadio(on_send=over_the_air)
    alert_id = _alert(db)
    b = _bridge(db, clock, radio)
    assert b.step() is True
    assert _state(db) == [(alert_id, "acked", 1)]
    assert [(e["node"], e["e"], e["rt"]) for e in store.events()] == [
        ("o1", alert_id, "watchlist_mac")
    ]
    assert [n["state"] for n in store.nodes()] == ["ok"]  # its heartbeat arrived too
    assert b.step() is False


def test_nothing_identifying_goes_on_air(db, clock):
    radio = FakeRadio()
    _alert(db, message=f"HomeNetwork {MAC}")
    _bridge(db, clock, radio).step()
    on_air = b"".join(d for d, _ in radio.sent)
    assert b"HomeNetwork" not in on_air and MAC.encode() not in on_air
    assert {dest for _, dest in radio.sent} == {HQ}


# --- bridge -------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        {"e": 99},
        {"b": B2},
        {"key": OTHER_KEY},
        {"from_num": STRANGER},
        {"pki": False},
    ],
)
def test_only_the_collectors_own_confirmation_counts(db, clock, bad):
    alert_id = _alert(db)
    radio = FakeRadio()
    b = _bridge(db, clock, radio)
    radio.inbox.put(_ack(db, bad.pop("e", alert_id), **bad))
    b.step()
    assert _state(db) == [(alert_id, "sent", 1)]


def test_one_alert_on_air_at_a_time(db, clock):
    first, second = _alert(db), _alert(db)
    radio = FakeRadio()
    b = _bridge(db, clock, radio)
    b.step()
    assert _state(db) == [(first, "sent", 1), (second, "queued", 0)]
    assert _kinds(radio) == ["hb", "al"]


def test_retries_back_off_and_do_not_hold_up_newer_alerts(db, clock):
    first = _alert(db)
    radio = FakeRadio()
    b = _bridge(db, clock, radio, hb_interval_s=86400)
    b.step()
    clock.now += 2
    b.step()  # second try, after the first 60 s
    second = _alert(db)
    clock.now += 2
    b.step()  # first is waiting 120 s now, so the new one goes
    assert _state(db) == [(first, "sent", 2), (second, "sent", 1)]


@pytest.mark.parametrize(("attempts", "wait"), [(1, 60), (2, 120), (3, 240), (5, 900), (60, 900)])
def test_retry_wait_doubles_to_fifteen_minutes(db, attempts, wait):
    _alert(db)
    db._conn.execute(
        "UPDATE mesh_outbox SET state='sent', attempts=?, last_attempt_ts=?", (attempts, T)
    )
    db._conn.commit()
    assert db.next_mesh_outbox_row(now_ts=T + wait, ack_timeout_s=60) is None
    assert db.next_mesh_outbox_row(now_ts=T + wait + 1, ack_timeout_s=60) is not None


def test_gives_up_after_the_time_limit(db, clock):
    alert_id = _alert(db)
    b = _bridge(db, clock, FakeRadio())
    b.step()
    clock.now += 86401
    b.step()
    assert _state(db) == [(alert_id, "expired", 1)]


def test_the_default_try_limit_outlasts_the_time_limit(db, clock):
    alert_id = _alert(db)
    b = _bridge(db, clock, FakeRadio(), hb_interval_s=86400)
    while _state(db)[0][1] != "expired":
        assert clock.now < T + 2 * 86400
        b.step()
        clock.now += 5
    assert _state(db)[0][2] < b.cfg.max_attempts
    assert clock.now > T + 86400, alert_id


def test_an_old_looking_alert_still_gets_one_try(db, clock):
    """A Pi without a clock battery stamps alerts before NTP sets the date."""
    _alert(db, ts=1000)
    radio = FakeRadio()
    _bridge(db, clock, radio).step()
    assert _kinds(radio) == ["hb", "al"]


def test_an_alert_that_cannot_be_encoded_does_not_block_the_rest(db, clock):
    db.upsert_device(MAC, "wifi", None, 1, T)
    bad = db.add_alert(T, "r", MAC, "no rule type", "high")
    good = _alert(db)
    radio = FakeRadio()
    b = _bridge(db, clock, radio)
    b.step()
    b.step()
    assert _state(db) == [(bad, "expired", 0), (good, "sent", 1)]


def test_an_unplugged_radio_uses_up_no_tries(db, clock, caplog):
    alert_id = _alert(db)
    radios = [FakeRadio(), FakeRadio()]
    opened = []

    def open_radio():
        if len(opened) == 1 and clock.now < T + 100:
            raise OSError("no such port")
        radio = radios[len(opened)]
        radio.inbox = ExpiringInbox(clock)
        opened.append(radio)
        return radio

    link = RadioLink(open_radio, monotonic=clock)
    b = Bridge(db, _cfg(), KEY, link, clock=clock, monotonic=clock, quality=lambda: "ntp")
    assert link.get() is radios[0]
    radios[0].lost = True
    for _ in range(4):
        assert b.step() is False
        clock.now += REOPEN_SECONDS
    assert _state(db) == [(alert_id, "queued", 0)]
    assert radios[0].closed
    assert caplog.text.count("radio unavailable") == 1  # once per outage
    b.step()
    assert _state(db) == [(alert_id, "sent", 1)]


def test_heartbeat_counter_rises_across_a_restart_and_a_clock_step_back(db, clock):
    radio = FakeRadio()
    _bridge(db, clock, radio).step()
    clock.now -= 5000
    _bridge(db, clock, radio).step()
    first, second = (
        decode(d, key_for_node=lambda n: KEY, kinds=frozenset({"hb"})) for d, _ in radio.sent
    )
    assert second["q"] > first["q"]


# --- collector ----------------------------------------------------------------


def test_a_repeat_is_stored_once_and_confirmed_again_later(store, clock):
    c = _collector(store, clock)
    assert c.handle(_al()) is not None
    assert c.handle(_al()) is None  # a burst of replays gets one confirmation
    clock.now += REACK_SECONDS
    assert c.handle(_al()) is not None
    assert len(store.events()) == 1


@pytest.mark.parametrize(
    "packet",
    [
        _al(from_num=STRANGER),
        _al(pki=False),
        _al(key=OTHER_KEY),  # signed with another node's key
        _al(node="o3"),  # no key here
        Packet(b"\xff\x00junk", OUTPOST, True),
        Packet(b"", OUTPOST, True),
        Packet(b"\xa1" * 500, OUTPOST, True),
        Packet(encode_ack(node="o1", install_id=B1, e=1, key=KEY), OUTPOST, True),
    ],
)
def test_untrusted_packets_are_dropped_without_an_answer(store, clock, packet):
    c = _collector(store, clock)
    assert c.handle(packet) is None
    assert store.events() == [] and store.nodes() == []
    assert sum(c.dropped.values()) == 1


def test_nothing_is_confirmed_when_storing_fails(store, clock):
    radio = FakeRadio()
    c = _collector(store, clock, radio)
    store._events_db.execute("DROP TABLE mesh_events")
    radio.inbox.put(_al())
    c.step()
    assert radio.sent == []


def test_out_of_order_and_late_alerts_are_kept_and_marked(store, clock):
    c = _collector(store, clock)
    c.handle(_al(8))
    c.handle(_al(7))
    c.handle(_al(9, t=T - 2 * 86400))
    marks = {e["e"]: (e["ooo"], e["stale"]) for e in store.events()}
    assert marks == {8: (0, 0), 7: (1, 0), 9: (0, 1)}


def test_a_rebuilt_outpost_does_not_collide_with_its_old_alerts(store, clock):
    c = _collector(store, clock)
    c.handle(_al(1, b=B1))
    c.handle(_al(1, b=B2))
    assert len(store.events()) == 2


def test_replayed_heartbeats_are_ignored_even_from_an_old_install(store, clock):
    c = _collector(store, clock)
    c.handle(_hb(5, b=B1))
    c.handle(_hb(3, b=B2))
    clock.now += 1000
    for old in (_hb(5, b=B1), _hb(4, b=B1), _hb(3, b=B2)):
        c.handle(old)
    assert store.nodes()[0]["last_hb_ts"] == T


class _Now(RecordingNotifier):
    """Signals each push, which happens on another thread."""

    def __init__(self):
        super().__init__()
        self.pushed = threading.Semaphore(0)
        self.texts = []

    def send(self, severity, title, message, priority_override=None):
        self.texts.append(message)
        self.pushed.release()
        return True


def _run_until(c, clock, seconds):
    end = clock.now + seconds
    while clock.now < end:
        c.step()


def test_a_silent_node_is_reported_once_as_unreachable_then_as_back(store, clock):
    radio, notifier = FakeRadio(), _Now()
    radio.inbox = ExpiringInbox(clock)
    c = _collector(store, clock, radio, notifier, hb_interval_s=60)
    radio.inbox.put(_hb(1))
    _run_until(c, clock, 170)
    assert notifier.texts == []
    _run_until(c, clock, 60)
    assert notifier.pushed.acquire(timeout=5)
    assert len(notifier.texts) == 1
    assert "unknown / unreachable" in notifier.texts[0]
    assert "does not mean nothing was detected" in notifier.texts[0]
    c.handle(_hb(2))
    assert notifier.pushed.acquire(timeout=5)
    assert notifier.texts[1] == "o1: reachable again"


def test_a_collector_that_was_off_does_not_blame_the_nodes(store, clock):
    _collector(store, clock).handle(_hb(1))
    clock.now += 86400
    radio = FakeRadio()
    radio.inbox = ExpiringInbox(clock)
    c = _collector(store, clock, radio, hb_interval_s=60)
    c.step()
    assert store.nodes()[0]["state"] == "ok"
    _run_until(c, clock, 200)
    assert store.nodes()[0]["state"] == "quiet"


def test_test_alerts_are_stored_but_not_pushed(store, clock):
    notifier = _Now()
    c = _collector(store, clock, notifier=notifier)
    c.handle(_al(1, rt="test"))
    c.handle(_al(2))
    assert notifier.pushed.acquire(timeout=5)
    assert notifier.texts == ["o1: watchlist_mac high"]
    assert len(store.events()) == 2


def test_store_file_is_private(tmp_path):
    path = tmp_path / "s.db"
    Store(path).close()
    assert path.stat().st_mode & 0o777 == 0o600


def test_keys_dir_refuses_a_readable_key_and_an_empty_dir(tmp_path):
    with pytest.raises(ValueError, match="no <node_id>.key files"):
        load_keys(tmp_path)
    key = tmp_path / "o1.key"
    key.write_bytes(KEY)
    key.chmod(0o644)
    with pytest.raises(ValueError, match="insecure mode"):
        load_keys(tmp_path)
    key.chmod(0o640)
    assert load_keys(tmp_path) == {"o1": KEY}


# --- config, command line, isolation --------------------------------------------


def test_mesh_is_off_by_default_and_says_what_is_missing():
    assert Config().mesh.enabled is False
    with pytest.raises(ValidationError, match="mesh.node_id, mesh.port, mesh.dest_node"):
        MeshConfig(enabled=True)
    with pytest.raises(ValidationError, match="1-16 characters"):
        MeshConfig(node_id="North Barn")


@pytest.mark.parametrize("enabled", [True, False])
def test_the_daemon_applies_the_setting_at_startup(tmp_path, enabled):
    path = str(tmp_path / "p.db")
    before = Database(path)
    before.set_mesh_enabled(not enabled)
    before.close()
    fields = {"node_id": "o1", "port": "/dev/x", "dest_node": HQ}
    poller = Poller(
        Config(
            db_path=path,
            kismet_health_check_on_startup=False,
            mesh=MeshConfig(enabled=enabled, **fields),
        )
    )
    try:
        _alert(poller.db)
        assert len(_state(poller.db)) == int(enabled)
    finally:
        poller.db.close()


def _yaml(tmp_path, mesh):
    path = tmp_path / "lynceus.yaml"
    path.write_text(f"db_path: {tmp_path}/x.db\n{mesh}")
    return str(path)


OUTPOST_YAML = "mesh: {{enabled: true, node_id: o1, port: /dev/x, dest_node: 202, key_path: {k}}}\n"


def test_bridge_refuses_to_start_without_its_key_and_says_how_to_make_one(tmp_path, capsys):
    pytest.importorskip("meshtastic")
    path = _yaml(tmp_path, OUTPOST_YAML.format(k=tmp_path / "none.key"))
    assert bridge_mod.main(["--config", path]) == 1
    assert "lynceus-mesh-keygen o1" in capsys.readouterr().err


def test_bridge_says_when_mesh_is_off_or_the_library_is_missing(tmp_path, capsys, monkeypatch):
    assert bridge_mod.main(["--config", _yaml(tmp_path, "")]) == 1
    assert "mesh.enabled is false" in capsys.readouterr().err
    monkeypatch.setitem(sys.modules, "meshtastic", None)
    path = _yaml(tmp_path, OUTPOST_YAML.format(k=tmp_path / "none.key"))
    assert bridge_mod.main(["--config", path]) == 2
    assert "lynceus-warden[mesh]" in capsys.readouterr().err


def test_collector_list_shows_nodes_and_alerts(tmp_path, capsys, clock):
    path = _yaml(tmp_path, f"mesh: {{collector: {{db_path: {tmp_path}/hq.db}}}}\n")
    assert collector_mod.main(["--config", path, "--list"]) == 0
    assert "nothing received yet" in capsys.readouterr().out
    store = Store(tmp_path / "hq.db")
    c = _collector(store, clock)
    c.handle(_hb(1))
    c.handle(_al())
    store.close()
    assert collector_mod.main(["--config", path, "--list"]) == 0
    out = capsys.readouterr().out
    assert "o1: ok" in out and "2 waiting to send, 1 given up on" in out
    assert "watchlist_mac  high" in out


def test_daemon_and_web_ui_never_load_the_radio_library():
    code = (
        "import sys, lynceus.poller, lynceus.webui.app;"
        "print(sorted(m for m in sys.modules if m.split('.')[0] in ('meshtastic', 'cbor2')))"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True,
        env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)},
    )
    assert out.stdout.strip() == "[]"


def test_radio_wrapper_against_the_real_librarys_message_bus(monkeypatch):
    """No hardware: the library's serial class is replaced, its pubsub topics are real."""
    serial_interface = pytest.importorskip("meshtastic.serial_interface")
    from meshtastic import portnums_pb2
    from pubsub import pub

    from lynceus.mesh.radio import MeshtasticRadio

    calls = []

    class Iface:
        def __init__(self, devPath, timeout):
            pass

        def sendData(self, data, **kw):
            calls.append((data, kw))

        def close(self):
            pass

    monkeypatch.setattr(serial_interface, "SerialInterface", Iface)
    radio, other = MeshtasticRadio("/dev/x"), Iface("y", 1)
    topic = "meshtastic.receive.data.PRIVATE_APP"
    assert portnums_pb2.PortNum.Name(256) == "PRIVATE_APP"
    good = {
        "from": OUTPOST, "pkiEncrypted": True, "rxSnr": 5.5, "rxRssi": -90,
        "decoded": {"portnum": "PRIVATE_APP", "payload": b"hi"},
    }
    try:
        pub.sendMessage(topic, packet=good, interface=other)  # another radio's packet
        pub.sendMessage("meshtastic.receive", packet={"from": 1}, interface=radio._iface)
        pub.sendMessage(topic, packet=good, interface=radio._iface)
        assert radio.inbox.get_nowait() == Packet(b"hi", OUTPOST, True, 5.5, -90)
        assert radio.inbox.empty()
        radio.send(b"x", HQ)
        data, kw = calls[0]
        assert (data, kw["destinationId"], kw["pkiEncrypted"], kw["channelIndex"]) == (
            b"x", HQ, True, 0,
        )
        assert "portNum" not in kw  # the library's default is PRIVATE_APP
        pub.sendMessage("meshtastic.connection.lost", interface=other)
        assert radio.lost is False
        pub.sendMessage("meshtastic.connection.lost", interface=radio._iface)
        assert radio.lost is True
    finally:
        radio.close()


def test_a_send_that_fails_leaves_the_alert_queued(db, clock):
    alert_id = _alert(db)
    radio = FakeRadio()
    b = _bridge(db, clock, radio)
    b.step()  # the heartbeat and the first try go out
    db._conn.execute("UPDATE mesh_outbox SET state = 'queued', attempts = 0")
    db._conn.commit()

    def pulled_out(data):
        raise OSError("write failed")

    radio.on_send = pulled_out
    b.step()
    assert _state(db) == [(alert_id, "queued", 0)]
    assert radio.closed


def test_a_missing_radio_is_tried_every_thirty_seconds_not_constantly(clock):
    tries = []

    def open_radio():
        tries.append(clock.now)
        raise OSError("no such port")

    link = RadioLink(open_radio, monotonic=clock)
    for _ in range(61):
        assert link.get() is None
        clock.now += 1
    assert tries == [T, T + REOPEN_SECONDS, T + 2 * REOPEN_SECONDS]
