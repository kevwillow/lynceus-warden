"""``lynceus-mesh-doctor``: say what is wrong with the LoRa link, and how to fix it.

Changes nothing on the radio or in the databases. ``--send-test`` is the one
option that transmits.
"""

from __future__ import annotations

import argparse
import contextlib
import grp
import json
import os
import pwd
import queue
import re
import sqlite3
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from ..config import Config
from ..db import read_mesh_outbox_health
from .bridge import INSTALL_HINT, clock_quality, load_mesh_config, mesh_libraries_missing
from .payload import PayloadError, decode, encode_alert

PROG = "lynceus-mesh-doctor"
OK, SKIPPED, DEGRADED, BROKEN = "ok", "skipped", "degraded", "broken"
_EXIT = {OK: 0, SKIPPED: 0, DEGRADED: 1, BROKEN: 2}
MIN_FIRMWARE, SAFE_FIRMWARE = (2, 5, 0), (2, 7, 15)
STUCK_SECONDS = 600
_SERVICE_USER = "lynceus"
_TEST_WAIT_S = 90


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    detail: str
    fix: str = ""


def _service_state(unit: str) -> str:
    """"active", another systemd state, or "" when the unit is not installed here."""
    try:
        out = subprocess.run(
            ["systemctl", "show", "-p", "LoadState,ActiveState", unit],
            capture_output=True, text=True, timeout=10, check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    return props.get("ActiveState", "") if props.get("LoadState") == "loaded" else ""


def check_service(state: str, unit: str) -> Check:
    if state == "active":
        return Check("service", OK, f"{unit} is running")
    if not state:
        return Check("service", SKIPPED, f"{unit} is not installed here")
    return Check(
        "service", BROKEN, f"{unit} is {state}",
        f"sudo systemctl enable --now {unit}, then: sudo journalctl -u {unit} -n 20",
    )


def _service_can_read(path: Path) -> bool:
    """Whether the ``lynceus`` account can read ``path``. True if there is no such account."""
    try:
        user = pwd.getpwnam(_SERVICE_USER)
    except KeyError:
        return True
    info = path.stat()
    if info.st_uid == user.pw_uid:
        return bool(info.st_mode & 0o400)
    groups = os.getgrouplist(_SERVICE_USER, user.pw_gid)
    return bool(info.st_mode & (0o040 if info.st_gid in groups else 0o004))


def check_keys(config: Config, *, outpost: bool, as_service: bool) -> Check:
    from ..cli.mesh_keygen import load_key
    from .collector import load_keys

    mesh = config.mesh
    try:
        if outpost:
            load_key(mesh.key_path)
            paths = [Path(mesh.key_path)]
        else:
            load_keys(mesh.collector.keys_dir)
            paths = sorted(Path(mesh.collector.keys_dir).glob("*.key"))
    except PermissionError as exc:
        return Check("signing key", SKIPPED, f"cannot read it as this user: {exc}", "Use sudo")
    except (OSError, ValueError) as exc:
        fix = (
            f"sudo lynceus-mesh-keygen {mesh.node_id} --out {mesh.key_path}"
            if outpost and not Path(mesh.key_path).exists()
            else "See docs/MESH.md, step 5"
        )
        return Check("signing key", BROKEN, str(exc), fix)
    for path in paths:
        if as_service and not _service_can_read(path):
            return Check(
                "signing key", BROKEN, f"the service cannot read {path}",
                f"sudo chown root:{_SERVICE_USER} {path} && sudo chmod 640 {path}",
            )
    return Check("signing key", OK, "present, private and readable")


def check_port(port: str, *, as_service: bool) -> Check:
    try:
        info = os.stat(port)
    except OSError:
        return Check(
            "radio port", DEGRADED, f"{port} is not there; alerts wait until it is",
            "Plug the radio in with a data cable, then: ls /dev/serial/by-id/",
        )
    try:
        group = grp.getgrgid(info.st_gid).gr_name
    except KeyError:
        group = str(info.st_gid)
    if as_service and group != "dialout":
        return Check(
            "radio port", DEGRADED,
            f"{port} belongs to the group {group}; the services use dialout",
            f"Unless you did already: sudo systemctl edit the unit, SupplementaryGroups={group}",
        )
    if not os.access(port, os.R_OK | os.W_OK):
        return Check(
            "radio port", BROKEN, f"this user cannot open {port}",
            f"sudo usermod -aG {group} $USER, then log out and in",
        )
    return Check("radio port", OK, port)


def _version(text: str) -> tuple[int, int, int] | None:
    match = re.match(r"(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(part) for part in match.groups()) if match else None


def check_radio(facts, peers: list[int]) -> list[Check]:
    """Checks on what an open radio said about itself."""
    version = _version(facts.firmware)
    if version is None:
        firmware = Check("firmware", DEGRADED, "the radio did not say its version", "Replug it")
    elif version < MIN_FIRMWARE:
        firmware = Check(
            "firmware", BROKEN, f"{facts.firmware} cannot encrypt to one radio",
            "Update it at https://flasher.meshtastic.org",
        )
    elif version < SAFE_FIRMWARE:
        firmware = Check(
            "firmware", DEGRADED, f"{facts.firmware} has a known flaw (CVE-2025-53627)",
            "Update to 2.7.15 or newer at https://flasher.meshtastic.org",
        )
    else:
        firmware = Check("firmware", OK, facts.firmware)
    channel = (
        Check("channel key", OK, "private")
        if facts.private_channel
        else Check(
            "channel key", BROKEN, "channel 0 uses a public key or none",
            "Give both radios the same private channel: docs/MESH.md, step 3",
        )
    )
    region = (
        Check("region", OK, "set")
        if facts.region_set
        else Check("region", BROKEN, "not set, so the radio stays silent", "docs/MESH.md, step 3")
    )
    missing = [p for p in peers if p not in facts.known_keys]
    peer = (
        Check(
            "other radio", DEGRADED,
            f"no public key yet for {', '.join(map(str, missing))}",
            "Turn both radios on within range and wait for each to list the other",
        )
        if missing
        else Check("other radio", OK, "known")
    )
    return [firmware, region, channel, peer]


def check_outbox(health: dict) -> Check:
    if health["expired_recent"]:
        return Check(
            "alerts", DEGRADED,
            f"{health['expired_recent']} given up on in the last two days",
            "They are still in the web UI. Check that the collector is on and in range",
        )
    if health["oldest_waiting_s"] is not None and health["oldest_waiting_s"] > STUCK_SECONDS:
        return Check(
            "alerts", DEGRADED,
            f"{health['waiting']} waiting, the oldest for {health['oldest_waiting_s'] // 60} min",
            "Check that the collector is on and in range",
        )
    return Check("alerts", OK, f"{health['waiting']} waiting, {health['acked']} delivered")


def check_nodes(db_path: str, *, interval_s: int, now: int) -> Check:
    from .collector import QUIET_AFTER_INTERVALS

    if not Path(db_path).exists():
        return Check("outposts", DEGRADED, "nothing received yet", "Start the outpost's bridge")
    conn = sqlite3.connect(f"{Path(db_path).resolve().as_uri()}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT node, last_hb_ts, state FROM mesh_nodes ORDER BY node"
        ).fetchall()
    finally:
        conn.close()
    if not rows:
        return Check("outposts", DEGRADED, "none heard yet", "Start the outpost's bridge")
    never = [node for node, ts, _ in rows if not ts]
    silence = QUIET_AFTER_INTERVALS * interval_s
    quiet = [
        node for node, ts, state in rows if ts and (state == "quiet" or now - ts > silence)
    ]
    # The stored time is from the wall clock. One over a minute in the future says
    # the clock has changed since, and nothing about how long ago it was heard.
    ahead = [node for node, ts, _ in rows if ts > now + 60 and node not in quiet]
    wrong = [
        f"{what}: {', '.join(nodes)}"
        for what, nodes in (
            ("unknown / unreachable", quiet),
            ("never heard", never),
            ("last heartbeat dated ahead of this clock, cannot tell", ahead),
        )
        if nodes
    ]
    if wrong:
        return Check(
            "outposts", DEGRADED, "; ".join(wrong),
            "Check their power and radio. It does not mean nothing was detected there",
        )
    return Check("outposts", OK, f"{len(rows)} heard on time")


def run_checks(
    config: Config,
    *,
    outpost: bool,
    inspect: Callable[[str], object],
    service_state: Callable[[str], str] = _service_state,
    now: Callable[[], float] = time.time,
) -> list[Check]:
    mesh = config.mesh
    unit = f"lynceus-mesh-{'bridge' if outpost else 'collector'}.service"
    state = service_state(unit)
    if mesh_libraries_missing():
        checks = [Check("mesh extra", BROKEN, "not installed", INSTALL_HINT.split("Run: ")[-1])]
    else:
        checks = [Check("mesh extra", OK, "installed")]
    checks.append(check_service(state, unit))
    checks.append(check_keys(config, outpost=outpost, as_service=bool(state)))
    port = check_port(mesh.port, as_service=bool(state))
    checks.append(port)
    if state == "active":
        checks.append(
            Check("radio", SKIPPED, "in use by the service",
                  f"To check it too: sudo systemctl stop {unit}, and start it again after")
        )
    elif port.status != BROKEN and os.path.exists(mesh.port) and checks[0].status == OK:
        peers = [mesh.dest_node] if outpost else mesh.collector.allowed_nodes
        try:
            facts = inspect(mesh.port)
        except Exception as exc:  # noqa: BLE001 - serial and library errors alike
            checks.append(
                Check("radio", DEGRADED, f"it did not answer: {exc}",
                      "Close the phone app or any program using the port, then replug the radio")
            )
        else:
            checks.append(Check("radio", OK, f"node {facts.node_num}"))
            checks += check_radio(facts, peers)
    try:
        if outpost:
            checks.append(check_outbox(read_mesh_outbox_health(config.db_path, int(now()))))
        else:
            checks.append(
                check_nodes(
                    mesh.collector.db_path, interval_s=mesh.hb_interval_s, now=int(now())
                )
            )
    except sqlite3.Error as exc:
        checks.append(
            Check(
                "database", BROKEN, f"cannot read it: {exc}",
                "Start lynceus.service once, or use sudo",
            )
        )
    return checks


def send_test(mesh, key: bytes, radio, *, wait_s: float = _TEST_WAIT_S) -> Check:
    """Send one test alert and wait for the collector to confirm it."""
    # A random install id keeps the test out of this box's real alert numbering.
    install_id, e = os.urandom(8), int(time.time())
    fields = {"e": e, "t": e, "rt": "test", "s": "low", "a": None}
    radio.send(
        encode_alert(
            node=mesh.node_id, install_id=install_id, fields=fields,
            tq=clock_quality(), ir=None, key=key,
        ),
        mesh.dest_node,
    )
    deadline = time.monotonic() + wait_s
    while (left := deadline - time.monotonic()) > 0:
        try:
            packet = radio.inbox.get(timeout=left)
        except queue.Empty:
            break
        if packet.from_num != mesh.dest_node or not packet.pki:
            continue
        try:
            ack = decode(
                packet.data,
                key_for_node=lambda n: key if n == mesh.node_id else None,
                kinds=frozenset({"ack"}),
            )
        except PayloadError:
            continue
        if ack["b"] == install_id and ack["e"] == e:
            return Check("test alert", OK, "stored and confirmed by the collector")
    return Check(
        "test alert", DEGRADED, f"no confirmation in {wait_s:.0f} seconds",
        "Run this with the collector's service on, and read its log",
    )


def _run_send_test(config: Config) -> Check:
    from ..cli.mesh_keygen import load_key
    from .radio import MeshtasticRadio, RadioStuck

    try:
        key = load_key(config.mesh.key_path)
        radio = MeshtasticRadio(config.mesh.port)
    except Exception as exc:  # noqa: BLE001 - key, serial and library errors alike
        return Check("test alert", BROKEN, f"not sent: {exc}", "Fix the checks above first")
    try:
        return send_test(config.mesh, key, radio)
    except Exception as exc:  # noqa: BLE001
        return Check("test alert", BROKEN, f"sending failed: {exc}", "Replug the radio")
    finally:
        with contextlib.suppress(RadioStuck):  # the result above already says it
            radio.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Check the LoRa alert link. Exit code: 0 healthy, 1 degraded, 2 broken.",
    )
    parser.add_argument(
        "--config", default="/etc/lynceus/lynceus.yaml", help="default: %(default)s"
    )
    parser.add_argument("--json", action="store_true", help="print the results as JSON")
    parser.add_argument(
        "--send-test", action="store_true",
        help="outpost only: transmit one test alert and wait for the confirmation",
    )
    args = parser.parse_args(argv)
    config = load_mesh_config(PROG, args.config)
    if config is None:
        return 2
    mesh = config.mesh
    outpost = mesh.enabled
    if not outpost and not (mesh.port and mesh.collector.allowed_nodes):
        print(
            f"{PROG}: the mesh link is not set up in {args.config}. See docs/MESH.md",
            file=sys.stderr,
        )
        return 2
    if args.send_test and not outpost:
        print(f"{PROG}: --send-test runs on the outpost", file=sys.stderr)
        return 2
    from .radio import inspect_radio

    checks = run_checks(config, outpost=outpost, inspect=inspect_radio)
    if args.send_test:
        if any(c.name == "service" and c.status == OK for c in checks):
            checks.append(
                Check("test alert", DEGRADED, "not sent: the service is using the radio",
                      "sudo systemctl stop lynceus-mesh-bridge, run this again, then start it")
            )
        else:
            checks.append(_run_send_test(config))
    code = max(_EXIT[c.status] for c in checks)
    if args.json:
        role = "outpost" if outpost else "collector"
        print(json.dumps({"role": role, "exit": code, "checks": [asdict(c) for c in checks]}))
        return code
    for c in checks:
        print(f"{c.status:9} {c.name}: {c.detail}")
        if c.fix:
            print(f"{'':9}   fix: {c.fix}" if c.status != SKIPPED else f"{'':9}   {c.fix}")
    return code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
