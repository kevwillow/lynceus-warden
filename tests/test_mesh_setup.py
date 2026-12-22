"""lynceus-mesh-setup, against a pretend radio that keeps the settings written to it."""

from __future__ import annotations

import contextlib
import stat
from types import SimpleNamespace as NS

import pytest
import yaml

pytest.importorskip("cbor2")

from lynceus.config import load_config
from lynceus.mesh import doctor, setup
from lynceus.mesh.setup import SetupError, find_ports, plain, replace_file, with_mesh_block

OWN, HQ = 101, 202
CONFIG = "# mine\nkismet_url: http://127.0.0.1:2501  # keep me\npoll_interval_seconds: 30\n"


# --- lynceus.yaml ---


def test_mesh_block_is_added_and_updated_without_touching_the_rest():
    text = with_mesh_block(CONFIG, {"port": "/dev/a", "collector": {"allowed_nodes": [5]}})
    assert text.startswith(CONFIG)
    text += "log_level: DEBUG  # after\n"
    text = with_mesh_block(text, {"port": "/dev/b", "collector": {"keys_dir": "/k"}})
    data = yaml.safe_load(text)
    assert data["mesh"] == {"port": "/dev/b", "collector": {"allowed_nodes": [5], "keys_dir": "/k"}}
    assert data["log_level"] == "DEBUG" and "# keep me" in text and "# after" in text
    assert text.count("mesh:") == 1


@pytest.mark.parametrize(
    "text",
    [
        "mesh: {hb_interval_s: 60,\nport: /dev/a\n}\n",
        "mesh:\n  hb_interval_s: 60\n# note\n  port: /dev/a\n",
        "a: &x {hb_interval_s: 60}\nmesh: *x\n",
    ],
)
def test_a_block_it_cannot_edit_safely_is_left_to_the_person(text):
    with pytest.raises(SetupError, match="by hand|not valid"):
        with_mesh_block(text, {"port": "/dev/b"})


def test_two_mesh_blocks_are_refused_rather_than_written_twice():
    text = "mesh:\n  port: /dev/a\nmesh:\n  port: /dev/b\n"
    with pytest.raises(SetupError, match="more than one"):
        with_mesh_block(text, {"port": "/dev/c"})


def test_invalid_settings_are_refused_before_writing():
    with pytest.raises(SetupError, match="not valid"):
        with_mesh_block(CONFIG, {"enabled": True})


def test_replace_file_keeps_permissions_and_follows_a_link(tmp_path):
    real, link = tmp_path / "real.yaml", tmp_path / "l.yaml"
    real.write_text("old")
    real.chmod(0o640)
    link.symlink_to(real)
    replace_file(link, "new")
    assert link.is_symlink() and real.read_text() == "new"
    assert stat.S_IMODE(real.stat().st_mode) == 0o640
    assert sorted(p.name for p in tmp_path.iterdir()) == ["l.yaml", "real.yaml"]


# --- finding the radio ---


def test_only_radio_makers_are_listed_and_by_their_lasting_name(tmp_path):
    (tmp_path / "ttyUSB0").write_text("")
    by_id = tmp_path / "by-id"
    by_id.mkdir()
    (by_id / "usb-Radio").symlink_to(tmp_path / "ttyUSB0")
    ports = [
        NS(device=str(tmp_path / "ttyUSB0"), vid=0x10C4),
        NS(device="/dev/ttyACM0", vid=0x0483),  # a Flipper
        NS(device="/dev/ttyACM1", vid=0x303A),
        NS(device="/dev/ttyS0", vid=None),
    ]
    # Sorted, because the temp folder can come before or after /dev/ttyACM1.
    expected = sorted(["/dev/ttyACM1", str(by_id / "usb-Radio")])
    assert find_ports(lambda: ports, str(by_id)) == expected


def test_names_heard_over_the_air_cannot_drive_the_terminal():
    assert plain("a\x1b[2Jb\r\nc" + "x" * 99) == ("a[2Jbc" + "x" * 99)[:40]
    assert plain(None) == ""


# --- the whole thing ---


class FakeRadio:
    """Keeps the settings sent to it, except for the first ``deaf`` commits."""

    def __init__(self, psk=b"\x01"):
        from meshtastic.protobuf import channel_pb2, localonly_pb2

        self.channel = channel_pb2.Channel(index=0)
        self.channel.settings.psk = psk
        self.channel.settings.module_settings.position_precision = 13
        self.config = localonly_pb2.LocalConfig()
        self.config.lora.tx_power = 20
        self.config.position.position_broadcast_smart_enabled = True
        self.config.position.position_broadcast_secs = 900
        self.writes, self.deaf = [], 0

    @contextlib.contextmanager
    def open(self, port):
        channel, config = type(self.channel)(), type(self.config)()
        channel.CopyFrom(self.channel)
        config.CopyFrom(self.config)
        sent = []

        def commit():
            self.writes.append(sent)
            if self.deaf:
                self.deaf -= 1
                return
            assert sent == ["lora", "position", 0]
            self.channel.CopyFrom(channel)
            self.config.CopyFrom(config)
            if self.config.lora.use_preset:
                self.config.lora.coding_rate = 5  # as firmware 2.7.26 does

        node = NS(
            channels=[channel], localConfig=config, writeConfig=sent.append,
            writeChannel=sent.append, beginSettingsTransaction=lambda: None,
            commitSettingsTransaction=commit,
        )
        yield NS(
            localNode=node, myInfo=NS(my_node_num=OWN), metadata=NS(firmware_version="2.7.26"),
            nodesByNum={OWN: {}, HQ: {"user": {"longName": "hq\x1b", "publicKey": "x"}}},
        )


@pytest.fixture
def rig(tmp_path, monkeypatch):
    pytest.importorskip("meshtastic")
    radio = FakeRadio()
    monkeypatch.setattr(setup, "open_radio", radio.open)
    monkeypatch.setattr(setup, "after_reboot", lambda port: None)
    monkeypatch.setattr(setup, "_WRITE_GAP_S", 0)
    monkeypatch.setattr(setup, "find_ports", lambda: ["/dev/serial/by-id/radio"])
    state, calls = {"now": ""}, []
    monkeypatch.setattr(doctor, "_service_state", lambda unit: state["now"])
    monkeypatch.setattr(setup, "_systemctl", lambda *a: calls.append(a))
    path = tmp_path / "lynceus.yaml"
    path.write_text(CONFIG + f"mesh:\n  key_path: {tmp_path}/node.key\n")
    return NS(radio=radio, path=path, dir=tmp_path, state=state, calls=calls)


def _main(rig, *argv, answers=()):
    left = iter(answers)
    asked = []

    def ask(question):
        asked.append(question)
        return next(left)

    code = setup.main(["--config", str(rig.path), *argv], ask=ask)
    assert list(left) == [], f"unused answers; asked {asked}"
    return code


OUTPOST = ("--role", "outpost", "--node-id", "o1", "--peer", str(HQ), "--region", "us")


def test_outpost_answering_questions(rig, capsys):
    # role, private channel, region, change the radio, peer, name, write the config
    assert _main(rig, answers=["1", "y", "US", "y", "1", "o1", "y"]) == 0
    mesh = load_config(str(rig.path)).mesh
    assert (mesh.enabled, mesh.node_id, mesh.dest_node) == (True, "o1", HQ)
    assert mesh.port == "/dev/serial/by-id/radio"
    settings = rig.radio.channel.settings
    assert len(settings.psk) == 32 and settings.module_settings.position_precision == 0
    assert rig.radio.config.lora.region == 1
    assert rig.radio.config.position.position_broadcast_secs == 86400
    assert (rig.dir / "node.key").stat().st_size == 32
    link = rig.dir / "mesh-channel.url"
    assert stat.S_IMODE(link.stat().st_mode) == 0o600
    out = capsys.readouterr().out
    assert link.read_text().strip() not in out and settings.psk.hex() not in out
    assert "\x1b" not in out and str(OWN) in out


def test_a_second_run_changes_nothing_on_the_radio(rig):
    assert _main(rig, *OUTPOST, "--channel", "new", "--yes") == 0
    key, text, rig.radio.writes = (rig.dir / "node.key").read_bytes(), rig.path.read_text(), []
    assert _main(rig, "--role", "outpost", "--peer", str(HQ), "--yes") == 0
    assert rig.radio.writes == []
    assert (rig.dir / "node.key").read_bytes() == key and rig.path.read_text() == text


def test_dry_run_changes_nothing(rig, capsys):
    before = rig.path.read_text()
    assert _main(rig, *OUTPOST, "--channel", "new", "--dry-run") == 0
    assert rig.radio.writes == [] and rig.path.read_text() == before
    assert [p.name for p in rig.dir.iterdir()] == ["lynceus.yaml"]
    assert "nothing was changed" in capsys.readouterr().out


def test_the_other_radios_channel_file(rig):
    other = FakeRadio(psk=b"s" * 32)
    other.config.lora.region, other.config.lora.modem_preset = 3, 4
    other.config.lora.use_preset = True
    link = rig.dir / "link"
    link.write_text(setup.channel_link(other.channel.settings, other.config.lora) + "\n")
    args = ("--role", "outpost", "--node-id", "o1", "--peer", str(HQ), "--yes")
    assert _main(rig, *args, "--channel", str(link)) == 0
    assert rig.radio.channel.settings.psk == b"s" * 32
    assert rig.radio.channel.settings.module_settings.position_precision == 0
    lora = rig.radio.config.lora
    assert len(rig.radio.writes) == 1
    assert (lora.region, lora.modem_preset, lora.tx_power) == (3, 4, 20)
    assert not (rig.dir / "mesh-channel.url").exists()
    rig.radio.writes = []
    public = FakeRadio()
    link.write_text(setup.channel_link(public.channel.settings, public.config.lora))
    assert _main(rig, *args, "--channel", str(link)) == 2
    link.write_text("nonsense")
    assert _main(rig, *args, "--channel", str(link)) == 2
    assert rig.radio.writes == []


def test_yes_never_invents_an_answer(rig, capsys):
    assert _main(rig, "--yes") == 2
    assert "--role" in capsys.readouterr().err
    assert _main(rig, *OUTPOST, "--yes") == 2
    assert "--channel" in capsys.readouterr().err
    assert rig.radio.writes == []


def test_collector_keeps_the_outposts_it_had(rig):
    args = ("--role", "collector", "--region", "US", "--channel", "new", "--yes")
    assert _main(rig, *args, "--peer", "7") == 0
    assert _main(rig, *args, "--peer", "!00000008") == 0
    mesh = load_config(str(rig.path)).mesh
    assert mesh.collector.allowed_nodes == [7, 8] and mesh.enabled is False
    assert not (rig.dir / "node.key").exists()


def test_a_box_cannot_report_to_itself(rig):
    args = ("--role", "outpost", "--node-id", "o1", "--region", "US", "--channel", "new", "--yes")
    assert _main(rig, *args, "--peer", str(OWN)) == 2
    assert load_config(str(rig.path)).mesh.enabled is False


def test_a_radio_that_misses_a_write_is_sent_it_again(rig):
    rig.radio.deaf = 2
    assert _main(rig, *OUTPOST, "--channel", "new", "--yes") == 0
    assert len(rig.radio.writes) == 3
    link = (rig.dir / "mesh-channel.url").read_text().strip()
    assert setup.read_channel_link(link)[0].psk == rig.radio.channel.settings.psk


def test_a_lost_key_change_is_reported_even_when_the_old_key_was_private(rig, capsys):
    rig.radio.channel.settings.psk = b"p" * 32
    rig.radio.deaf = 99
    assert _main(rig, *OUTPOST, "--channel", "new", "--yes") == 2
    assert "did not keep" in capsys.readouterr().err
    assert load_config(str(rig.path)).mesh.enabled is False


def test_a_running_service_is_stopped_first_and_started_again_on_failure(rig):
    rig.state["now"] = "active"
    assert _main(rig, *OUTPOST, "--yes") == 2  # no --channel
    unit = "lynceus-mesh-bridge.service"
    assert rig.calls == [("stop", unit), ("start", unit)]
    rig.calls.clear()
    assert _main(rig, *OUTPOST, "--dry-run") == 2
    assert rig.calls == []
