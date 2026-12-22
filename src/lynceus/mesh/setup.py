"""``lynceus-mesh-setup``: set up one end of the LoRa alert link, question by question.

Safe to run again: it shows what each step would change and leaves alone what
is already right. Every question has an option, so a script or an AI assistant
can run it with ``--yes``. ``--dry-run`` changes nothing.
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import yaml

from ..config import Config, load_config
from .bridge import INSTALL_HINT, load_mesh_config, mesh_libraries_missing
from .payload import NODE_ID_RE
from .radio import RadioFacts, inspect_radio, open_radio, radio_facts

PROG = "lynceus-mesh-setup"
DEFAULT_CONFIG = "/etc/lynceus/lynceus.yaml"
CHANNEL_FILE = "mesh-channel.url"
POSITION_SECONDS = 86400
_REBOOT_WAIT_S = 90
#: Settings sent back to back get lost: measured on a Heltec V3 with firmware
#: 2.7.26, 5 of 8 kept with no gap and 8 of 8 with one second.
_WRITE_GAP_S = 1.0
_WRITE_TRIES = 3
#: USB makers used on Meshtastic boards: CP210x, CH34x, ESP32-S3, nRF52.
_RADIO_VENDORS = {0x10C4, 0x1A86, 0x303A, 0x239A}


class SetupError(Exception):
    """Something the person running this has to fix. The message says what."""


class Asker:
    """Questions, or their preset answers."""

    def __init__(self, *, yes: bool, ask: Callable[[str], str] = input) -> None:
        self.yes, self._ask = yes, ask

    def confirm(self, question: str) -> bool:
        return self.yes or self._ask(f"{question} [y/N] ").strip().lower() in ("y", "yes")

    def text(self, question: str, option: str, valid: Callable[[str], bool]) -> str:
        if self.yes:
            raise SetupError(f"with --yes, give {option}")
        for _ in range(3):
            answer = self._ask(f"{question}: ").strip()
            if valid(answer):
                return answer
            print("  That is not one of the possible answers.")
        raise SetupError("no usable answer")

    def choose(self, question: str, labels: list[str], option: str) -> int:
        for i, label in enumerate(labels, 1):
            print(f"  {i}. {label}")
        answer = self.text(
            f"{question} (1-{len(labels)})", option,
            lambda a: a.isdecimal() and 1 <= int(a) <= len(labels),
        )
        return int(answer) - 1


def plain(text: object) -> str:
    """A name heard over the air, with nothing that could act on the terminal."""
    return "".join(c for c in str(text or "") if c.isprintable())[:40]


# --- finding the radio ------------------------------------------------------


def find_ports(comports: Callable | None = None, by_id: str = "/dev/serial/by-id") -> list[str]:
    """Serial ports that could be a Meshtastic radio, by their lasting name if they have one."""
    if comports is None:
        from serial.tools.list_ports import comports
    lasting = {}
    if os.path.isdir(by_id):
        for name in sorted(os.listdir(by_id)):
            lasting[os.path.realpath(os.path.join(by_id, name))] = os.path.join(by_id, name)
    return [
        lasting.get(os.path.realpath(p.device), p.device)
        for p in sorted(comports(), key=lambda p: p.device)
        if p.vid in _RADIO_VENDORS
    ]


def pick_port(given: str | None, asker: Asker, ports: list[str]) -> str:
    if given and given != "auto":
        return given
    if not ports:
        raise SetupError(
            "no radio found on USB. Use a data cable, or give the port with --port"
        )
    if len(ports) == 1:
        return ports[0]
    return ports[asker.choose("Which port is the radio on?", ports, "--port")]


# --- the radio's own settings -----------------------------------------------


def region_names() -> list[str]:
    from meshtastic.protobuf import config_pb2

    return [n for n in config_pb2.Config.LoRaConfig.RegionCode.keys() if n != "UNSET"]


def read_channel_link(link: str):
    """The main channel and LoRa settings in ``link``. Raises SetupError if it is not private."""
    from meshtastic.protobuf import apponly_pb2

    from .radio import is_private_key

    channels = apponly_pb2.ChannelSet()
    try:
        data = link.split("#", 1)[1]
        channels.ParseFromString(base64.urlsafe_b64decode(data + "=" * (-len(data) % 4)))
    except Exception:  # noqa: BLE001 - no "#", bad base64, or not a channel set
        raise SetupError("it is not a Meshtastic channel link") from None
    if not channels.settings or not is_private_key(channels.settings[0].psk):
        raise SetupError("its channel uses a public key or none")
    return channels.settings[0], channels.lora_config


def channel_link(settings, lora) -> str:
    from meshtastic.protobuf import apponly_pb2

    channels = apponly_pb2.ChannelSet()
    channels.settings.append(settings)
    channels.lora_config.CopyFrom(lora)
    data = base64.urlsafe_b64encode(channels.SerializeToString()).decode().rstrip("=")
    return f"https://meshtastic.org/e/#{data}"


#: What two radios must share to hear each other. Power and the rest stay each radio's own.
_SHARED_LORA = (
    "region", "use_preset", "modem_preset", "channel_num", "frequency_offset",
    "override_frequency",
)
#: Unused while a preset is on, and the firmware then fills them in itself.
_SHARED_WITHOUT_PRESET = ("bandwidth", "spread_factor", "coding_rate")


@dataclass
class Wanted:
    """Settings to end up with. None leaves the radio's own."""

    region: str | None = None
    channel: object = None
    lora: object = None

    def apply(self, node) -> list[str]:
        """Put them in ``node``'s copy of the settings. What that changed, in words."""
        from meshtastic.protobuf import config_pb2

        changes = []
        lora, position = node.localConfig.lora, node.localConfig.position
        settings = node.channels[0].settings
        old = lora.SerializeToString()
        if self.lora is not None:
            names = _SHARED_LORA
            if not self.lora.use_preset:
                names += _SHARED_WITHOUT_PRESET
            for name in names:
                setattr(lora, name, getattr(self.lora, name))
        if self.region:
            lora.region = config_pb2.Config.LoRaConfig.RegionCode.Value(self.region)
        if lora.SerializeToString() != old:
            changes.append("LoRa: region and channel plan")
        if self.channel is not None and (settings.psk, settings.name) != (
            self.channel.psk, self.channel.name
        ):
            settings.psk, settings.name = self.channel.psk, self.channel.name
            changes.append("channel 0: a different private key")
        if settings.module_settings.position_precision:
            settings.module_settings.position_precision = 0
            changes.append("channel 0: stop sharing this radio's position")
        if (
            position.position_broadcast_smart_enabled
            or position.position_broadcast_secs != POSITION_SECONDS
        ):
            position.position_broadcast_smart_enabled = False
            position.position_broadcast_secs = POSITION_SECONDS
            changes.append("position reports: once a day at most")
        return changes


def write_radio(node, *, sleep=time.sleep) -> None:
    """Send ``node``'s copy of the settings to the radio, which then restarts."""
    for step in (
        node.beginSettingsTransaction,
        lambda: node.writeConfig("lora"),
        lambda: node.writeConfig("position"),
        lambda: node.writeChannel(0),
        node.commitSettingsTransaction,
    ):
        step()
        sleep(_WRITE_GAP_S)


def after_reboot(port: str, *, wait_s: float = _REBOOT_WAIT_S, sleep=time.sleep) -> None:
    """Wait until the radio answers again. It restarts after a settings change."""
    sleep(5)
    deadline = time.monotonic() + wait_s
    while True:
        try:
            inspect_radio(port)
            return
        except Exception as exc:  # noqa: BLE001 - serial and library errors alike
            if time.monotonic() > deadline:
                raise SetupError(f"the radio did not come back: {exc}. Replug it") from exc
            sleep(3)


# --- lynceus.yaml -----------------------------------------------------------


def with_mesh_block(text: str, changes: dict) -> str:
    """``text`` with its ``mesh:`` block updated. Everything else stays as it is.

    Raises SetupError if the result would not load, or would change anything else.
    """
    if len(re.findall(r"^mesh\s*:", text, re.M)) > 1:
        raise SetupError("the file has more than one mesh: block. Keep one, then run this again")
    before = yaml.safe_load(text) or {}
    old = before.get("mesh") or {}
    merged = {**old, **changes}
    if "collector" in changes:
        merged["collector"] = {**(old.get("collector") or {}), **changes["collector"]}
    block = yaml.safe_dump({"mesh": merged}, sort_keys=False)
    if "mesh" in before:
        lines, out, inside = text.splitlines(keepends=True), [], False
        for line in lines:
            if re.match(r"mesh\s*:", line):
                inside = True
                out.append(block)
                continue
            # The block runs to the next line that starts in the first column.
            if inside and line.strip() and not line[0].isspace():
                inside = False
            if not inside:
                out.append(line)
        new = "".join(out)
    else:
        new = text + ("" if not text or text.endswith("\n") else "\n") + "\n" + block
    try:
        after = yaml.safe_load(new)
    except yaml.YAMLError:
        after = None
    if after != {**before, "mesh": merged}:
        raise SetupError(f"cannot edit the file safely. Add this to it by hand:\n\n{block}")
    try:
        Config.model_validate(after)
    except ValueError as exc:
        raise SetupError(f"those settings are not valid: {exc}") from exc
    return new


def replace_file(path: Path, text: str) -> None:
    """Replace ``path`` in one step, keeping its owner and permissions."""
    path = path.resolve()
    info = path.stat()
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            os.fchown(fh.fileno(), info.st_uid, info.st_gid)
            os.fchmod(fh.fileno(), info.st_mode & 0o7777)
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


# --- the steps --------------------------------------------------------------


def _systemctl(*args: str) -> None:
    subprocess.run(["systemctl", *args], check=True, timeout=120)


def _want(args, asker: Asker, iface) -> Wanted:
    """What the radio should have, from the options, its own settings and the answers."""
    from meshtastic.util import genPSK256

    facts, settings = radio_facts(iface), iface.localNode.channels[0].settings
    want = Wanted(region=args.region and args.region.upper())
    new_key = args.channel == "new"
    if args.channel not in (None, "new", "keep"):
        try:
            want.channel, want.lora = read_channel_link(
                Path(args.channel).read_text(encoding="utf-8").strip()
            )
        except SetupError as exc:
            raise SetupError(f"cannot use {args.channel}: {exc}") from None
    elif not facts.private_channel and args.channel is None:
        if asker.yes:
            raise SetupError("with --yes, give --channel new, or the other radio's file")
        print("The radio's channel uses a public key, so anyone could read it.")
        new_key = asker.confirm("Make a new private one? (No, if the other radio has one)")
    if new_key:
        want.channel = type(settings)()
        want.channel.CopyFrom(settings)
        want.channel.psk = genPSK256()
    elif want.channel is None and not facts.private_channel:
        raise SetupError(
            "the radio needs the private channel of the other one. Copy its "
            f"{CHANNEL_FILE} here and add --channel FILE"
        )
    if not want.region and not (want.lora.region if want.lora is not None else facts.region_set):
        names = region_names()
        want.region = asker.text(
            f"LoRa region ({', '.join(names)})", "--region", lambda a: a.upper() in names
        ).upper()
    return want


def _save_channel(path: Path, link: str) -> None:
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(link + "\n")


def setup_radio(args, asker: Asker, port: str) -> RadioFacts:
    """Bring the radio's settings in line, and return what it says afterwards."""
    link_file = Path(args.config).resolve().parent / CHANNEL_FILE
    with open_radio(port) as iface:
        want = _want(args, asker, iface)
        node = iface.localNode
        changes = want.apply(node)
        if not changes:
            print("Radio: its settings are right")
            return radio_facts(iface)
        print("Radio, to change:\n  - " + "\n  - ".join(changes))
        if args.dry_run:
            return radio_facts(iface)
        if not asker.confirm("Change the radio?"):
            raise SetupError("stopped before changing the radio")
        new_key = want.channel is not None and want.lora is None
        if new_key:
            # Before the radio gets it, so the only copy cannot be lost.
            _save_channel(link_file, channel_link(node.channels[0].settings, node.localConfig.lora))
        write_radio(node)
    for tries_left in reversed(range(_WRITE_TRIES)):
        after_reboot(port)
        with open_radio(port) as iface:
            missing = want.apply(iface.localNode)
            if not missing:
                facts = radio_facts(iface)
                break
            if not tries_left:
                raise SetupError(
                    f"the radio did not keep: {'; '.join(missing)}. Replug it and try again"
                )
            print("The radio missed some of that; sending it again.")
            write_radio(iface.localNode)
    if new_key:
        print(
            f"The channel is in {link_file}. It holds the key: copy it to the other box, "
            f"run this there with --channel FILE, then delete both copies."
        )
    return facts


def pick_peers(args, asker: Asker, port: str, own: int, *, one: bool) -> list[int]:
    if args.peer:
        peers = args.peer
    else:
        with open_radio(port) as iface:
            heard = [
                (num, info.get("user") or {})
                for num, info in (iface.nodesByNum or {}).items()
                if num != own
            ]
        if not heard:
            raise SetupError(
                "this radio has not heard another one yet. Turn both on, wait a few minutes "
                "and run this again, or give its number with --peer"
            )
        labels = [f"{plain(u.get('longName')) or 'no name'} (number {num})" for num, u in heard]
        peers = [heard[asker.choose("Which one is the other end?", labels, "--peer")][0]]
    if own in peers:
        raise SetupError(f"{own} is this box's own radio; give the other one's number")
    if one and len(peers) != 1:
        raise SetupError("an outpost reports to one collector: give one --peer")
    return peers


def outpost_key(node_id: str, key_path: Path, *, as_service: bool, dry_run: bool) -> None:
    from ..cli import mesh_keygen

    if key_path.exists():
        mesh_keygen.load_key(key_path)
        print(f"Signing key: {key_path} is there already; kept")
    elif dry_run:
        print(f"Signing key: would be written to {key_path}")
        return
    elif mesh_keygen.main([node_id, "--out", str(key_path)]) != 0:
        raise SetupError("the signing key was not written")
    if as_service and not dry_run:
        import grp

        os.chown(key_path, 0, grp.getgrnam("lynceus").gr_gid)
        os.chmod(key_path, 0o640)


def run(args, asker: Asker) -> int:
    from .doctor import _service_state

    path = Path(args.config)
    config = load_mesh_config(PROG, args.config)
    if config is None:
        return 2
    roles = ("outpost", "collector")
    role = args.role or roles[
        asker.choose(
            "What is this box?",
            ["outpost: it detects, and sends alerts", "collector: it receives them"], "--role",
        )
    ]
    outpost = role == "outpost"
    unit = f"lynceus-mesh-{'bridge' if outpost else 'collector'}.service"
    state = _service_state(unit)
    as_service = bool(state)
    if not args.dry_run and not os.access(path, os.W_OK):
        raise SetupError(f"cannot write {path}. Run this with sudo")
    if state == "active":
        if args.dry_run:
            raise SetupError(f"{unit} is using the radio. Stop it first: systemctl stop {unit}")
        if not asker.confirm(f"{unit} is using the radio. Stop it for now?"):
            raise SetupError("stopped: the radio is in use")
        _systemctl("stop", unit)
        try:
            return _set_up(args, asker, config, unit, outpost=outpost, as_service=True)
        except BaseException:
            _systemctl("start", unit)
            raise
    return _set_up(args, asker, config, unit, outpost=outpost, as_service=as_service)


def _set_up(
    args, asker: Asker, config: Config, unit: str, *, outpost: bool, as_service: bool
) -> int:
    path, mesh = Path(args.config), config.mesh
    known_port = mesh.port if mesh.port and os.path.exists(mesh.port) else None
    port = pick_port(args.port or known_port, asker, find_ports())
    print(f"Radio port: {port}")
    facts = setup_radio(args, asker, port)
    peers = pick_peers(args, asker, port, facts.node_num, one=outpost)
    if outpost:
        node_id = args.node_id or mesh.node_id or asker.text(
            "Short name for this box. It goes on air, so not the place (a-z, 0-9, -)",
            "--node-id", lambda a: bool(NODE_ID_RE.fullmatch(a)),
        )
        changes = {"enabled": True, "node_id": node_id, "port": port, "dest_node": peers[0]}
    else:
        allowed = sorted({*mesh.collector.allowed_nodes, *peers})
        changes = {"enabled": False, "port": port, "collector": {"allowed_nodes": allowed}}
    text = with_mesh_block(path.read_text(encoding="utf-8"), changes)
    if outpost:
        outpost_key(node_id, Path(mesh.key_path), as_service=as_service, dry_run=args.dry_run)
    print(f"{path}, to set:\n" + yaml.safe_dump({"mesh": changes}, sort_keys=False).rstrip())
    if args.dry_run:
        print("Dry run: nothing was changed.")
        return 0
    if not asker.confirm("Write it?"):
        raise SetupError("stopped before writing the config")
    replace_file(path, text)
    load_config(str(path))
    if not outpost:
        print(
            f"Each outpost's key goes in {mesh.collector.keys_dir}/<its name>.key. "
            "Setup on the outpost prints the commands."
        )
    if as_service:
        question = "Start it now, and at every boot?" + (
            " From then on this box transmits." if outpost else ""
        )
        if asker.confirm(question):
            if outpost:
                _systemctl("restart", "lynceus.service")
            _systemctl("enable", "--now", unit)
    else:
        print(f"Start it with: {unit.removesuffix('.service')} --config {path}")
    print("\nDone. This radio's number, for the other box: "
          f"{facts.node_num}\nCheck both ends with: lynceus-mesh-doctor --config {path}")
    return 0


def _node_number(text: str) -> int:
    try:
        number = int(text[1:], 16) if text.startswith("!") else int(text)
    except ValueError:
        number = 0
    if not 0 < number < 0xFFFFFFFF:
        raise argparse.ArgumentTypeError(
            f"{text!r} is not a node number, like 123456789 or !075bcd15"
        )
    return number


def _node_id(text: str) -> str:
    if not NODE_ID_RE.fullmatch(text):
        raise argparse.ArgumentTypeError("use 1-16 characters: a-z, 0-9 and '-'")
    return text


def main(argv: list[str] | None = None, *, ask: Callable[[str], str] = input) -> int:
    parser = argparse.ArgumentParser(
        prog=PROG, description="Set up one end of the LoRa alert link. See docs/MESH.md."
    )
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="default: %(default)s")
    parser.add_argument("--role", choices=("outpost", "collector"))
    parser.add_argument("--port", help="the radio's serial port, or auto")
    parser.add_argument("--region", help="LoRa region, such as US or EU_868")
    parser.add_argument(
        "--channel", metavar="new|keep|FILE",
        help="make a new private channel, keep the radio's, or use the other radio's file",
    )
    parser.add_argument("--node-id", type=_node_id, help="outpost: this box's short name")
    parser.add_argument(
        "--peer", type=_node_number, action="append",
        help="the other radio's number. A collector can have several",
    )
    parser.add_argument("--yes", action="store_true", help="agree to every change, ask nothing")
    parser.add_argument("--dry-run", action="store_true", help="show the changes, make none")
    args = parser.parse_args(argv)
    if mesh_libraries_missing():
        print(f"{PROG}: {INSTALL_HINT}", file=sys.stderr)
        return 2
    if args.region and args.region.upper() not in region_names():
        parser.error(f"--region is one of {', '.join(region_names())}")
    try:
        return run(args, Asker(yes=args.yes, ask=ask))
    except SetupError as exc:
        print(f"{PROG}: {exc}", file=sys.stderr)
    except (EOFError, KeyboardInterrupt):
        print(f"\n{PROG}: stopped", file=sys.stderr)
    except (Exception, SystemExit) as exc:  # noqa: BLE001 - the radio library exits on errors
        print(f"{PROG}: failed: {exc}", file=sys.stderr)
    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
