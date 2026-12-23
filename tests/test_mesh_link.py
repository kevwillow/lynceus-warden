"""The LoRa bridge and collector, end to end over a fake radio."""

from __future__ import annotations

import logging
import os
import queue
import subprocess
import sys
import threading
import time

import pytest
from pydantic import ValidationError

pytest.importorskip("cbor2")

from lynceus.config import Config, MeshCollectorConfig, MeshConfig
from lynceus.db import Database
from lynceus.mesh import bridge as bridge_mod
from lynceus.mesh import collector as collector_mod
from lynceus.mesh.bridge import Bridge
from lynceus.mesh.collector import (
    PUSH_GIVE_UP_SECONDS,
    PUSH_RETRY_SECONDS,
    REACK_SECONDS,
    Collector,
    Store,
    load_keys,
)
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


def _collector(store, clock, radio=None, notifier=None, keys=None, **cfg):
    link = RadioLink(lambda: radio, monotonic=clock)
    return Collector(
        store, _cfg(**cfg), keys or {"o1": KEY, "o2": OTHER_KEY}, link,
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
    c = _collector(store, clock, radio, notifier, keys={"o1": KEY}, hb_interval_s=60)
    radio.inbox.put(_hb(1))
    _run_until(c, clock, 170)
    assert notifier.texts == []
    _run_until(c, clock, 60)
    assert notifier.pushed.acquire(timeout=5)
    assert len(notifier.texts) == 1
    assert "unknown / unreachable" in notifier.texts[0]
    assert "does not mean nothing was detected" in notifier.texts[0]
    c.handle(_hb(2))
    c._push_thread.join(5)
    c.push_pending()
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
    _run_until(c, clock, 220)
    assert store.nodes()[0]["state"] == "quiet"


def test_test_alerts_are_stored_but_not_pushed(store, clock):
    notifier = _Now()
    c = _collector(store, clock, notifier=notifier)
    c.handle(_al(1, rt="test"))
    c.handle(_al(2))
    _push(c, notifier)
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
    assert bridge_mod.main(["--config", path]) == 2
    assert "lynceus-mesh-keygen o1" in capsys.readouterr().err


def test_bridge_says_when_mesh_is_off_or_the_library_is_missing(tmp_path, capsys, monkeypatch):
    assert bridge_mod.main(["--config", _yaml(tmp_path, "")]) == 2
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


# --- a radio that hangs ---------------------------------------------------------

HANGING_RADIO = """
import sys, threading, types
import lynceus.mesh.radio as radio
from lynceus.mesh import {module} as service

class Iface:
    def __init__(self, devPath, timeout):
        self.heartbeatTimer = threading.Timer(3600, print)  # not a daemon thread, as in the library
        self.heartbeatTimer.start()
    def sendData(self, data, **kw):
        threading.Event().wait()  # the library waits for queue space without a limit
    def close(self):
        threading.Event().wait()

import meshtastic.serial_interface
meshtastic.serial_interface.SerialInterface = Iface
radio.SEND_TIMEOUT_S = radio.CLOSE_TIMEOUT_S = 0.2
{extra}
sys.exit(service.main(["--config", sys.argv[1]]))
"""


def _run_hanging(module, config, extra=""):
    return subprocess.run(
        [sys.executable, "-c", HANGING_RADIO.format(module=module, extra=extra), config],
        capture_output=True, text=True, timeout=30,
        env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)},
    )


def _key_file(path):
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(KEY)
    path.chmod(0o600)
    return path


def test_a_bridge_whose_radio_hangs_exits_so_systemd_restarts_it(tmp_path):
    pytest.importorskip("meshtastic")
    db = Database(str(tmp_path / "x.db"))
    db.set_mesh_enabled(True)
    alert_id = _alert(db)
    db.close()
    config = _yaml(tmp_path, OUTPOST_YAML.format(k=_key_file(tmp_path / "o1.key")))
    out = _run_hanging("bridge", config)
    assert out.returncode == 1, out.stderr
    assert "the radio did not answer" in out.stderr
    db = Database(str(tmp_path / "x.db"))
    try:
        assert _state(db) == [(alert_id, "queued", 0)]  # nothing lost, no try used up
    finally:
        db.close()


def test_a_collector_whose_radio_hangs_exits_so_systemd_restarts_it(tmp_path):
    pytest.importorskip("meshtastic")
    _key_file(tmp_path / "keys" / "o1.key")
    config = _yaml(
        tmp_path,
        f"mesh: {{port: /dev/x, collector: {{db_path: {tmp_path}/hq.db,"
        f" keys_dir: {tmp_path}/keys, allowed_nodes: [{OUTPOST}]}}}}\n",
    )
    packet = _al()
    extra = (
        "init = Iface.__init__\n"
        "def with_a_packet(self, *a, **kw):\n"
        "    init(self, *a, **kw)\n"
        "    from pubsub import pub\n"
        "    pub.sendMessage('meshtastic.receive.data.PRIVATE_APP', interface=self, packet={"
        f"'from': {OUTPOST}, 'pkiEncrypted': True,"
        f" 'decoded': {{'portnum': 'PRIVATE_APP', 'payload': {packet.data!r}}}}})\n"
        "Iface.__init__ = with_a_packet\n"
    )
    out = _run_hanging("collector", config, extra)
    assert out.returncode == 1, out.stderr
    assert "the radio did not answer" in out.stderr
    store = Store(tmp_path / "hq.db")
    try:
        assert len(store.events()) == 1
        assert store.next_push() is None  # recorded before the exit
    finally:
        store.close()


def test_a_lost_radio_that_will_not_close_is_not_ignored(clock, monkeypatch):
    serial_interface = pytest.importorskip("meshtastic.serial_interface")
    from lynceus.mesh import radio as radio_mod

    never = threading.Event()

    class Iface:
        def __init__(self, devPath, timeout):
            pass

        def close(self):
            never.wait()

    monkeypatch.setattr(serial_interface, "SerialInterface", Iface)
    monkeypatch.setattr(radio_mod, "CLOSE_TIMEOUT_S", 0.1)
    link = RadioLink(lambda: radio_mod.MeshtasticRadio("/dev/x"), monotonic=clock)
    try:
        link.get()._lost = True
        with pytest.raises(radio_mod.RadioStuck):
            link.get()
        assert link.get() is None  # waits its thirty seconds first
        clock.now += REOPEN_SECONDS
        assert link.get() is not None
        link.close()  # shutting down: logged, never raised
    finally:
        never.set()


def test_a_stuck_send_ends_the_service_even_if_the_radio_would_close(db, store, clock):
    from lynceus.mesh.radio import RadioStuck

    def stuck(data):
        raise RadioStuck("the radio did not answer")

    _alert(db)
    with pytest.raises(RadioStuck):
        _bridge(db, clock, FakeRadio(on_send=stuck)).step()
    radio = FakeRadio(on_send=stuck)
    radio.inbox.put(_al())
    with pytest.raises(RadioStuck):
        _collector(store, clock, radio).step()
    assert len(store.events()) == 1


def test_owed_pushes_are_sent_and_recorded_before_a_stuck_radio_ends_the_service(store, clock):
    """Otherwise every restart would push the first alert again and never the second."""
    notifier = _Now()
    c = _collector(store, clock, notifier=notifier)
    c.handle(_al(1))
    c.handle(_al(2, rt="home_presence"))
    c.push_pending()  # the first is on its way when the radio turns out to be stuck
    c.finish_pushes(5)
    assert notifier.texts == ["o1: watchlist_mac high", "o1: home_presence high"]
    assert store.next_push() is None


@pytest.mark.parametrize("failure", ["refused", "never answers", "disk full"])
def test_a_push_that_fails_does_not_hold_up_the_exit(store, clock, failure):
    never = threading.Event()

    class Bad(_Now):
        def send(self, *a, **kw):
            super().send(*a, **kw)
            if failure == "never answers":
                never.wait()
            return failure == "disk full"

    notifier = Bad()
    c = Collector(store, _cfg(), {"o1": KEY}, RadioLink(lambda: None), notifier=notifier)
    c.handle(_al())
    if failure == "disk full":
        store._events_db.execute("PRAGMA query_only = ON")
    try:
        start = time.monotonic()
        c.finish_pushes(0.3)
        assert time.monotonic() - start < 3
        assert len(notifier.texts) == 1
        assert store.next_push() is not None
    finally:
        never.set()


@pytest.mark.parametrize("how", ["hangs", "exits"])
def test_opening_a_hung_radio_has_a_limit(clock, monkeypatch, caplog, how):
    """After a restart the radio can still be hung, and then opening it hangs too."""
    serial_interface = pytest.importorskip("meshtastic.serial_interface")
    from lynceus.mesh import radio as radio_mod

    never = threading.Event()

    def open_it(devPath, timeout):
        if how == "exits":
            sys.exit("no radio here")
        never.wait()

    monkeypatch.setattr(serial_interface, "SerialInterface", open_it)
    monkeypatch.setattr(radio_mod, "OPEN_LIMIT_S", 0.2)
    link = RadioLink(lambda: radio_mod.MeshtasticRadio("/dev/x"), monotonic=clock)
    try:
        if how == "exits":
            assert link.get() is None  # an ordinary failure: tried again later
            assert "gave up on /dev/x" in caplog.text
        else:
            with pytest.raises(radio_mod.RadioStuck):
                link.get()
            with pytest.raises(OSError, match="did not answer"):
                radio_mod.inspect_radio("/dev/x")  # what setup and the doctor use
    finally:
        never.set()


# --- alert numbers used twice, and pushes that fail -------------------------------


def test_a_number_reused_after_a_database_restore_is_kept_and_logged(store, clock, caplog):
    c = _collector(store, clock)
    assert c.handle(_al(5)) is not None
    clock.now += 1
    assert c.handle(_al(5, t=T + 900)) is not None  # confirmed, so it has to be stored
    assert sorted(e["t"] for e in store.events()) == [T, T + 900]
    assert "alert number 5 again" in caplog.text


def test_a_retry_with_new_import_data_is_still_the_same_alert(store, clock):
    c = _collector(store, clock)
    fields = {"e": 5, "t": T, "rt": "watchlist_mac", "s": "high"}
    for ir, a, tq in ((None, None, "unk"), (7, "0123456789abcdef", "ntp")):
        data = encode_alert(
            node="o1", install_id=B1, fields={**fields, "a": a}, tq=tq, ir=ir, key=KEY
        )
        c.handle(Packet(data, OUTPOST, True))
    assert len(store.events()) == 1


class _Flaky(_Now):
    """Fails as many times as it is told to, by returning False or by raising."""

    def __init__(self, *failures):
        super().__init__()
        self.failures = list(failures)

    def send(self, severity, title, message, priority_override=None):
        super().send(severity, title, message)
        if self.failures:
            failure = self.failures.pop(0)
            if failure is not False:
                raise failure
            return False
        return True


def _push(c, notifier):
    """Start the push that is owed and let the collector take in its result."""
    c.push_pending()
    assert notifier.pushed.acquire(timeout=5)
    c._push_thread.join(5)
    c.push_pending()


@pytest.mark.parametrize("failure", [False, RuntimeError("no network")])
def test_a_failed_push_is_tried_again(store, clock, failure):
    notifier = _Flaky(failure)
    c = _collector(store, clock, notifier=notifier)
    c.handle(_al())
    _push(c, notifier)
    c.push_pending()
    assert len(notifier.texts) == 1  # not straight away
    clock.now += PUSH_RETRY_SECONDS
    _push(c, notifier)
    clock.now += PUSH_RETRY_SECONDS
    c.push_pending()
    assert notifier.texts == ["o1: watchlist_mac high"] * 2


def test_an_alert_stored_just_before_a_crash_is_pushed_after_the_restart(store, clock):
    _collector(store, clock).handle(_al())
    clock.now += 600
    notifier = _Now()
    _push(_collector(store, clock, notifier=notifier), notifier)
    assert len(notifier.texts) == 1
    assert notifier.texts[0].startswith("o1: watchlist_mac high (received 20")


def test_a_push_is_given_up_after_a_day_and_says_which_alert(store, clock, caplog):
    notifier = _Flaky(False, False)
    c = _collector(store, clock, notifier=notifier)
    c.handle(_al())
    _push(c, notifier)
    clock.now += PUSH_GIVE_UP_SECONDS + 1
    _push(c, notifier)
    assert "gave up" in caplog.text and "o1: watchlist_mac high" in caplog.text
    clock.now += PUSH_RETRY_SECONDS
    c.push_pending()
    assert len(notifier.texts) == 2


def test_a_failed_unreachable_notice_is_tried_again(store, clock):
    notifier = _Flaky(False)
    c = _collector(store, clock, notifier=notifier)
    c.handle(_hb(1))
    store.mark_quiet("o1")
    _push(c, notifier)
    clock.now += PUSH_RETRY_SECONDS
    _push(c, notifier)
    assert len(notifier.texts) == 2 and "unreachable" in notifier.texts[1]


def test_a_push_that_cannot_be_recorded_is_not_sent_again(store, clock, caplog):
    """A full disk must not turn one alert into a push every minute."""
    notifier = _Now()
    radio = FakeRadio()
    radio.inbox = ExpiringInbox(clock)
    c = _collector(store, clock, radio, notifier)
    c.handle(_al())
    c.step()
    assert notifier.pushed.acquire(timeout=5)
    c._push_thread.join(5)
    store._events_db.execute("PRAGMA query_only = ON")
    _run_until(c, clock, 3 * PUSH_RETRY_SECONDS)
    assert "could not record" in caplog.text
    store._events_db.execute("PRAGMA query_only = OFF")
    _run_until(c, clock, 2 * PUSH_RETRY_SECONDS)
    assert len(notifier.texts) == 1


# --- keys in the log ----------------------------------------------------------------


def test_the_log_never_includes_what_the_radio_library_logs(monkeypatch):
    """The library logs messages from the radio, its private key included.

    Every command opens the radio through one of these two.
    """
    serial_interface = pytest.importorskip("meshtastic.serial_interface")
    from lynceus.mesh import radio as radio_mod

    library = logging.getLogger("meshtastic")
    while_open = []

    class Iface:
        def __init__(self, devPath, timeout):  # the radio sends its keys during this
            child = logging.getLogger("meshtastic.mesh_interface")
            while_open.append(child.isEnabledFor(logging.ERROR))

        def close(self):
            pass

    monkeypatch.setattr(serial_interface, "SerialInterface", Iface)
    before = library.level
    try:
        for open_it in (radio_mod.MeshtasticRadio, radio_mod.open_radio):
            library.setLevel(logging.DEBUG)
            opened = open_it("/dev/x")
            if open_it is radio_mod.open_radio:
                with opened:
                    pass
            else:
                opened.close()
        assert while_open == [False, False]
    finally:
        library.setLevel(before)


# --- alerts given up on -----------------------------------------------------


def test_a_give_up_is_counted_from_when_it_happened(db, clock):
    """With a time limit over two days the alert is already old when it is given up."""
    _alert(db)
    b = _bridge(db, clock, FakeRadio(), ttl_s=3 * 86400)
    b.step()
    clock.now += 3 * 86400 + 1
    b.step()
    assert db.mesh_outbox_health(int(clock()))["expired_recent"] == 1
    assert db.mesh_outbox_health(int(clock()) + 2 * 86400 - 1)["expired_recent"] == 1
    assert db.mesh_outbox_health(int(clock()) + 2 * 86400)["expired_recent"] == 0


def test_a_give_up_with_no_time_of_its_own_is_counted_by_the_alerts_age(db):
    """Rows written before the time was recorded."""
    _alert(db)
    db._conn.execute("UPDATE mesh_outbox SET state = 'expired'")
    db._conn.commit()
    assert db.mesh_outbox_health(T + 1)["expired_recent"] == 1
    assert db.mesh_outbox_health(T + 2 * 86400)["expired_recent"] == 0


class JumpClock(Clock):
    """``now`` is monotonic time; the wall clock can also jump away from it."""

    jump = 0.0

    def wall(self):
        return self.now + self.jump


def _jump_bridge(db, clock, radio, **cfg):
    radio.inbox = ExpiringInbox(clock)
    link = RadioLink(lambda: radio, monotonic=clock)
    return Bridge(
        db, _cfg(**cfg), KEY, link, clock=clock.wall, monotonic=clock, quality=lambda: "ntp"
    )


def _step_until(b, clock, at):
    while clock.now < at:
        b.step()
        clock.now += 5


@pytest.mark.parametrize("jump", [86400, -86400])
@pytest.mark.parametrize("at", [0, 3600], ids=["before-first-try", "during-silence"])
def test_a_clock_jump_does_not_end_the_retries_early(db, jump, at):
    clock, ttl = JumpClock(), 6 * 3600
    alert_id = _alert(db)
    b = _jump_bridge(db, clock, FakeRadio(), ttl_s=ttl)
    _step_until(b, clock, T + at)
    clock.jump = jump
    _step_until(b, clock, T + ttl - 60)
    assert _state(db)[0][1] == "sent"
    if jump < 0:  # by the wall clock the alert is still young
        _step_until(b, clock, T + ttl + 1000)
        assert _state(db)[0][1] == "sent"
    # It still ends: after the time limit, or later when the clock went back.
    _step_until(b, clock, T + ttl + max(0, -jump) + 1000)
    assert _state(db)[0][:2] == (alert_id, "expired")


@pytest.mark.parametrize("jump", [86400, -86400])
def test_a_clock_jump_after_the_silence_changes_nothing(db, jump):
    clock = JumpClock()
    alert_id = _alert(db)
    radio = FakeRadio()
    b = _jump_bridge(db, clock, radio)
    _step_until(b, clock, T + 3600)
    radio.on_send = lambda data: radio.inbox.put(_ack(db, alert_id))
    _step_until(b, clock, T + 7200)
    clock.jump = jump
    _step_until(b, clock, T + 8000)
    assert _state(db)[0][1] == "acked"


def test_a_restart_starts_the_time_limit_again_and_the_try_limit_still_ends_it(db):
    clock = JumpClock()
    _alert(db)
    _step_until(_jump_bridge(db, clock, FakeRadio()), clock, T + 100)
    clock.jump = 2 * 86400
    b = _jump_bridge(db, clock, FakeRadio(), max_attempts=10)
    _step_until(b, clock, T + 1000)
    assert _state(db)[0][1] == "sent"
    _step_until(b, clock, T + 8000)
    assert _state(db)[0][1:] == ("expired", 10)


# --- an outpost that goes silent ----------------------------------------------


def _listening(store, clock, **cfg):
    radio, notifier = FakeRadio(), _Now()
    radio.inbox = ExpiringInbox(clock)
    cfg.setdefault("hb_interval_s", 60)
    c = _collector(store, clock, radio, notifier, **cfg)
    return c, radio, notifier


def _states(store):
    return {n["node"]: n["state"] for n in store.nodes()}


@pytest.mark.parametrize("interval", [60, 1800])
def test_two_missed_heartbeats_are_not_reported_and_three_are(store, clock, interval):
    """Each heartbeat arrives a few seconds after it was due, as a real one does."""
    c, radio, _ = _listening(store, clock, hb_interval_s=interval)
    period = interval + 5
    radio.inbox.put(_hb(1))
    _run_until(c, clock, period)
    radio.inbox.put(_hb(2))
    c.step()
    heard = clock.now - 1
    # The next two are lost and the one after them arrives.
    while clock.now < heard + 3 * period:
        c.step()
        assert _states(store)["o1"] == "ok"
    radio.inbox.put(_hb(5))
    c.step()
    heard = clock.now - 1
    # Three lost.
    _run_until(c, clock, heard + 4 * period - clock.now)
    assert _states(store)["o1"] == "quiet"


# --- an outpost that was never heard ------------------------------------------

NEVER = (
    "o2: unknown / unreachable, no heartbeat has arrived yet. "
    "This does not mean nothing was detected there."
)


def _settle(c):
    """Send and record what is owed."""
    for _ in range(4):
        c.push_pending()
        if c._push_thread:
            c._push_thread.join(5)


def test_an_outpost_never_heard_is_reported_once(store, clock, caplog):
    c, radio, notifier = _listening(store, clock)
    radio.inbox.put(_hb(1))
    _run_until(c, clock, 200)
    assert _states(store) == {"o1": "ok"}
    _run_until(c, clock, 400)
    _settle(c)
    assert _states(store) == {"o1": "quiet", "o2": "quiet"}
    assert [t for t in notifier.texts if t.startswith("o2")] == [NEVER]
    assert caplog.text.count("o2: no heartbeat has arrived yet") == 1
    assert "o2: no heartbeat for" not in caplog.text


def test_never_heard_is_not_reported_again_after_a_restart(tmp_path, clock):
    def started():
        """A new process over the same file."""
        store = Store(tmp_path / "hq.db")
        c, _, notifier = _listening(store, clock, keys={"o2": OTHER_KEY})
        return store, c, notifier

    store, c, _ = started()
    _run_until(c, clock, 100)  # restarted before the report
    store.close()
    store, c, notifier = started()
    _run_until(c, clock, 200)
    _settle(c)
    assert store.nodes() == [] and notifier.texts == []
    _run_until(c, clock, 30)
    _settle(c)
    assert notifier.texts == [NEVER]
    store.close()
    store, c, notifier = started()
    _run_until(c, clock, 1000)
    _settle(c)
    store.close()
    assert notifier.texts == []


def test_a_first_heartbeat_days_later_clears_never_heard(store, clock, caplog):
    caplog.set_level(logging.INFO)
    keys = {"o1": KEY}
    c, radio, notifier = _listening(store, clock, keys=keys)
    _run_until(c, clock, 300)
    _settle(c)
    clock.now += 3 * 86400
    radio.inbox.put(_hb(1))
    c.step()
    _settle(c)
    assert _states(store) == {"o1": "ok"}
    assert notifier.texts == [NEVER.replace("o2", "o1"), "o1: reachable again"]
    assert "first heartbeat from o1" in caplog.text


def test_collector_list_says_never_heard(tmp_path, capsys, clock):
    path = _yaml(tmp_path, f"mesh: {{collector: {{db_path: {tmp_path}/hq.db}}}}\n")
    store = Store(tmp_path / "hq.db")
    c, _, _ = _listening(store, clock)
    c.handle(_hb(1))
    _run_until(c, clock, 300)
    store.close()
    assert collector_mod.main(["--config", path, "--list"]) == 0
    out = capsys.readouterr().out
    assert "o2: never heard, no heartbeat has arrived\n" in out
    assert "1970" not in out.split("Alerts")[0]


# --- clock changes and a radio that comes and goes ----------------------------


class _NoWait(threading.Event):
    """The collector's one-second pause without a radio takes no real time."""

    def wait(self, timeout=None):
        return self.is_set()


class _Outpost:
    """Heartbeats every 65 s while ``on``, fed to whatever the collector can hear."""

    def __init__(self, clock, radio):
        self.clock, self.radio, self.q, self.due, self.on = clock, radio, 0, clock.now, True
        self.heard_at = None

    def run(self, c, until, *, radio_up=lambda: True):
        while self.clock.now < until:
            up = radio_up()
            self.radio.lost = not up
            if self.clock.now >= self.due:
                self.due += 65
                self.q += 1
                if self.on and up and c._listening_since is not None:
                    self.radio.inbox.put(_hb(self.q))
                    self.heard_at = self.clock.now
            before = self.clock.now
            c.step()
            if self.clock.now == before:  # no radio: nothing moved the clock
                self.clock.now += 1


def _jump_collector(store, clock, up=lambda: True):
    radio, notifier = FakeRadio(), _Now()
    radio.inbox = ExpiringInbox(clock)

    def open_radio():
        if not up():
            raise OSError("no such port")
        radio.lost = False
        return radio

    c = Collector(
        store, _cfg(hb_interval_s=60), {"o1": KEY}, RadioLink(open_radio, monotonic=clock),
        notifier=notifier, stop=_NoWait(), clock=clock.wall, monotonic=clock,
    )
    return c, radio, notifier


@pytest.mark.parametrize("jump", [86400, -86400])
@pytest.mark.parametrize("when", ["before", "during"])
def test_a_clock_jump_on_the_collector_does_not_move_the_report(store, jump, when):
    clock = JumpClock()
    c, radio, notifier = _jump_collector(store, clock)
    outpost = _Outpost(clock, radio)
    outpost.run(c, T + 300)
    if when == "before":
        clock.jump = jump
        outpost.run(c, T + 1000)
        assert _states(store) == {"o1": "ok"}
    outpost.on = False
    heard = outpost.heard_at
    if when == "during":
        outpost.run(c, heard + 100)
        clock.jump = jump
    outpost.run(c, heard + 208)
    assert _states(store) == {"o1": "ok"}
    outpost.run(c, heard + 215)
    assert _states(store) == {"o1": "quiet"}


@pytest.mark.parametrize("jump", [86400, -86400])
def test_a_clock_jump_after_the_report_does_not_repeat_it(store, jump):
    clock = JumpClock()
    c, radio, notifier = _jump_collector(store, clock)
    outpost = _Outpost(clock, radio)
    outpost.run(c, T + 100)
    outpost.on = False
    outpost.run(c, T + 600)
    clock.jump = jump
    outpost.run(c, T + 1200)
    _settle(c)
    assert len(notifier.texts) == 1 and _states(store) == {"o1": "quiet"}
    outpost.on = True
    outpost.run(c, T + 1600)
    _settle(c)
    assert notifier.texts[1:] == ["o1: reachable again"] and _states(store) == {"o1": "ok"}


@pytest.mark.parametrize(("up", "down"), [(150, 40), (150, 600), (75, 40), (20, 40), (400, 86400)])
def test_a_radio_that_comes_and_goes_blames_nobody(store, caplog, up, down):
    clock = JumpClock()
    link_up = lambda: (clock.now - T) % (up + down) < up  # noqa: E731
    c, radio, notifier = _jump_collector(store, clock, link_up)
    store.add_heartbeat({"n": "o1", "b": B1, "q": 0, "oq": 0, "ox": 0}, now=T)
    outpost = _Outpost(clock, radio)
    outpost.run(c, T + 20 * (up + down), radio_up=link_up)
    assert _states(store) == {"o1": "ok"}
    assert "no heartbeat for" not in caplog.text  # not even for a moment


def test_heartbeats_that_all_fall_in_the_outages_blame_nobody(store, caplog):
    """The radio is never out for long, and each heartbeat is sent while it is."""
    clock = JumpClock()
    link_up = lambda: (clock.now - T) % 65 >= 5  # noqa: E731
    c, radio, _ = _jump_collector(store, clock, link_up)
    store.add_heartbeat({"n": "o1", "b": B1, "q": 0, "oq": 0, "ox": 0}, now=T)
    _Outpost(clock, radio).run(c, T + 2000, radio_up=link_up)
    assert _states(store) == {"o1": "ok"} and "no heartbeat for" not in caplog.text


def test_a_heartbeat_clears_what_earlier_stretches_proved(store):
    clock = JumpClock()
    link_up = lambda: not T + 150 <= clock.now < T + 200  # noqa: E731
    c, radio, _ = _jump_collector(store, clock, link_up)
    outpost = _Outpost(clock, radio)
    outpost.on = False
    store.add_heartbeat({"n": "o1", "b": B1, "q": 0, "oq": 0, "ox": 0}, now=T)
    outpost.run(c, T + 240, radio_up=link_up)
    c.handle(_hb(100))
    outpost.run(c, T + 440, radio_up=link_up)
    assert _states(store) == {"o1": "ok"}


@pytest.mark.parametrize("never", [False, True], ids=["gone silent", "never heard"])
def test_a_radio_that_comes_and_goes_does_not_put_off_a_real_report_for_ever(store, never):
    clock = JumpClock()
    link_up = lambda: (clock.now - T) % 190 < 150  # noqa: E731 - never 210 s in a row
    c, radio, notifier = _jump_collector(store, clock, link_up)
    outpost = _Outpost(clock, radio)
    outpost.on = not never
    outpost.run(c, T + 100, radio_up=link_up)
    outpost.on = False
    outpost.run(c, T + 800, radio_up=link_up)
    _settle(c)
    assert _states(store) == {"o1": "quiet"} and len(notifier.texts) == 1
    assert ("no heartbeat has arrived yet" in notifier.texts[0]) is never


def test_after_a_restart_the_collector_listens_the_full_time_again(store):
    clock = JumpClock()
    c, radio, _ = _jump_collector(store, clock)
    outpost = _Outpost(clock, radio)
    outpost.run(c, T + 100)
    outpost.on = False
    outpost.run(c, T + 200)  # most of the way to a report
    clock.jump = 86400
    c, radio, _ = _jump_collector(store, clock)
    outpost = _Outpost(clock, radio)
    outpost.on = False
    start = clock.now
    outpost.run(c, start + 208)
    assert _states(store) == {"o1": "ok"}
    outpost.run(c, start + 215)
    assert _states(store) == {"o1": "quiet"}


@pytest.mark.parametrize("bad", [2**62, 10**12])
def test_list_prints_an_alert_whose_time_is_not_a_valid_time(store, clock, capsys, bad):
    c = _collector(store, clock)
    c.handle(_al(1, t=bad))
    c.handle(_al(2))
    collector_mod.print_list(store, since=0)
    out = capsys.readouterr().out
    assert f"  {bad} (not a valid time)  o1  watchlist_mac  high" in out
    assert out.count("watchlist_mac  high") == 2


# --- the time limit with several alerts waiting -------------------------------


def _run_bridge(b, clock, until):
    while clock.now < until:
        if not b.step():
            clock.now += 2


def test_a_backlog_ends_after_about_a_day_like_a_single_alert(db):
    """Default settings, collector off. Only about 15 alerts fit in the sending time."""
    clock = JumpClock()
    for _ in range(100):
        _alert(db)
    b = _jump_bridge(db, clock, FakeRadio())
    while db.mesh_outbox_counts()["expired"] < 100:
        assert clock.now < T + 27 * 3600
        _run_bridge(b, clock, clock.now + 600)
    assert clock.now > T + 24 * 3600
    sends = db._conn.execute("SELECT SUM(attempts) FROM mesh_outbox").fetchone()[0]
    assert 1400 < sends < 1550


@pytest.mark.parametrize("days_before", [0, 3])
def test_an_alert_gets_its_full_time_after_a_clock_jump(db, days_before):
    clock = JumpClock()
    b = _jump_bridge(db, clock, FakeRadio())
    b.step()
    clock.now += days_before * 86400
    b.step()
    raised = clock.now
    _alert(db, ts=int(raised))
    _run_bridge(b, clock, raised + 3600)
    clock.jump = 86400
    _run_bridge(b, clock, raised + 86400 - 100)
    assert _state(db)[0][1] == "sent"
    _run_bridge(b, clock, raised + 86400 + 1000)
    assert _state(db)[0][1] == "expired"


def test_each_alert_has_its_own_time_limit(db):
    clock, ttl = JumpClock(), 6 * 3600
    _alert(db)
    b = _jump_bridge(db, clock, FakeRadio(), ttl_s=ttl)
    _run_bridge(b, clock, T + ttl + 1000)
    assert _state(db)[0][1] == "expired"
    second = _alert(db, ts=int(clock.now))
    _run_bridge(b, clock, clock.now + 3600)
    clock.jump = 86400
    _run_bridge(b, clock, clock.now + 1000)
    assert _state(db)[1][:2] == (second, "sent")


@pytest.mark.parametrize("ending", ["given up", "delivered"])
def test_an_ended_alert_is_forgotten(db, clock, ending):
    alert_id = _alert(db)
    radio = FakeRadio()
    b = _bridge(db, clock, radio, max_attempts=1)
    if ending == "delivered":
        radio.inbox.put(_ack(db, alert_id))
    b.step()
    if ending == "given up":
        clock.now += 1000
        b.step()
    assert _state(db)[0][1] == ("acked" if ending == "delivered" else "expired")
    assert b._trying_since == {}


# --- which outposts are reported ----------------------------------------------


def _heard(store, node, at=T):
    store.add_heartbeat({"n": node, "b": B1, "q": 1, "oq": 0, "ox": 0}, now=at)


def test_a_repeated_heartbeat_does_not_count_as_heard(store, clock):
    c, radio, _ = _listening(store, clock, keys={"o1": KEY})
    radio.inbox.put(_hb(1))
    _run_until(c, clock, 150)
    radio.inbox.put(_hb(1))
    _run_until(c, clock, 65)
    assert _states(store) == {"o1": "quiet"}


def test_a_listed_outpost_without_a_key_file_is_reported(store, clock):
    _heard(store, "o1")
    c, _, _ = _listening(store, clock, keys={"o2": OTHER_KEY})
    _run_until(c, clock, 215)
    assert _states(store)["o1"] == "quiet"


def test_two_outposts_that_go_silent_together_are_both_reported(store, clock):
    _heard(store, "o1")
    _heard(store, "o2")
    c, _, _ = _listening(store, clock)
    c.step()
    clock.now += 215
    c.step()
    assert _states(store) == {"o1": "quiet", "o2": "quiet"}
