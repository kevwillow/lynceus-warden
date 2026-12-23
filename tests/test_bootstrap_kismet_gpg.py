"""``_gpg`` against a real child process: its time limit, and what is left
behind after it ends each way. The stand-in is a ``gpg`` first on PATH that
records its pid and its throwaway home, then behaves as told."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from lynceus.cli import bootstrap_kismet as bk

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux only")

STAND_IN = """#!{python}
import os, sys, time
home = sys.argv[sys.argv.index("--homedir") + 1]
with open({record!r} + ".part", "w") as f:
    f.write(f"{{os.getpid()}}\\n{{home}}\\n{{' '.join(sys.argv[1:])}}\\n")
os.replace({record!r} + ".part", {record!r})
mode = os.environ["STAND_IN_MODE"]
if mode == "hang":
    time.sleep(60)
sys.exit(2 if mode == "fail" else 0)
"""


@pytest.fixture
def stand_in(tmp_path, monkeypatch):
    record = tmp_path / "record"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    gpg = bin_dir / "gpg"
    gpg.write_text(STAND_IN.format(python=sys.executable, record=str(record)))
    gpg.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    return record


def _is_running(pid: int) -> bool:
    """False once it has ended, even while nobody has reaped it yet."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return False
    return stat.rsplit(")", 1)[1].split()[0] != "Z"


def _assert_nothing_left(record: Path) -> None:
    pid, home, argv = record.read_text().splitlines()
    assert "--no-autostart" in argv.split(), "gpg may start an agent that outlives it"
    assert not Path(home).exists(), f"{home} was left behind"
    deadline = time.monotonic() + 10
    while _is_running(int(pid)):
        assert time.monotonic() < deadline, f"gpg (pid {pid}) is still running"
        time.sleep(0.02)


@pytest.mark.parametrize("mode, code", [("ok", 0), ("fail", 2)])
def test_the_throwaway_home_goes_after_success_and_after_an_error(
    stand_in, monkeypatch, mode, code
):
    monkeypatch.setenv("STAND_IN_MODE", mode)
    before = signal.getsignal(signal.SIGTERM)

    assert bk._gpg(["--dearmor"], b"data").returncode == code

    _assert_nothing_left(stand_in)
    assert signal.getsignal(signal.SIGTERM) == before


def test_a_gpg_that_hangs_is_stopped_and_the_message_says_what_to_do(stand_in, monkeypatch):
    monkeypatch.setenv("STAND_IN_MODE", "hang")
    assert bk.GPG_TIMEOUT_SECONDS == 60
    monkeypatch.setattr(bk, "GPG_TIMEOUT_SECONDS", 3)

    with pytest.raises(bk.BootstrapError) as stopped:
        bk._gpg(["--dearmor"], b"data")

    assert "did not finish within 3 seconds" in str(stopped.value)
    assert "Action:" in str(stopped.value)
    _assert_nothing_left(stand_in)


@pytest.mark.parametrize(
    "signum, code", [(signal.SIGTERM, 128 + signal.SIGTERM), (signal.SIGINT, 130)]
)
def test_a_signal_during_gpg_stops_it_and_removes_its_home(
    stand_in, monkeypatch, signum, code
):
    monkeypatch.setenv("STAND_IN_MODE", "hang")
    # The default handlers, whatever this test run was started with.
    script = (
        "import signal, sys\n"
        "signal.signal(signal.SIGTERM, signal.SIG_DFL)\n"
        "signal.signal(signal.SIGINT, signal.default_int_handler)\n"
        "from lynceus.cli import bootstrap_kismet as bk\n"
        "bk.run = lambda args: bk._gpg(['--dearmor'], b'data').returncode\n"
        "sys.exit(bk.main([]))\n"
    )
    child = subprocess.Popen([sys.executable, "-c", script])
    try:
        deadline = time.monotonic() + 30
        while not stand_in.exists():
            assert child.poll() is None, "the run ended before gpg started"
            assert time.monotonic() < deadline, "gpg never started"
            time.sleep(0.02)
        child.send_signal(signum)
        assert child.wait(timeout=30) == code
    finally:
        child.kill()
        child.wait()

    _assert_nothing_left(stand_in)


def test_an_ignored_sigterm_stays_ignored(stand_in, monkeypatch):
    monkeypatch.setenv("STAND_IN_MODE", "ok")
    before = signal.signal(signal.SIGTERM, signal.SIG_IGN)
    seen = []
    real_run = subprocess.run

    def run(*args, **kwargs):
        seen.append(signal.getsignal(signal.SIGTERM))
        return real_run(*args, **kwargs)

    monkeypatch.setattr(bk.subprocess, "run", run)
    try:
        bk._gpg(["--dearmor"], b"data")
    finally:
        signal.signal(signal.SIGTERM, before)

    assert seen == [signal.SIG_IGN]


def _processes_naming(text: str) -> list[str]:
    found = []
    for cmdline in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            args = cmdline.read_bytes().replace(b"\0", b" ").decode(errors="replace")
        except OSError:
            continue
        if text in args:
            found.append(args)
    return found


@pytest.mark.skipif(
    not (shutil.which("gpg") and shutil.which("gpgconf")), reason="no real gpg"
)
def test_the_real_gpg_accepts_a_key_and_leaves_no_process(tmp_path, monkeypatch):
    """A made-up key through the whole download check, without the download."""
    maker = Path(f"/tmp/lynceus-test-key-{os.getpid()}")
    maker.mkdir(mode=0o700)
    gpg = ["gpg", "--homedir", str(maker), "--batch"]
    try:
        subprocess.run(
            [*gpg, "--passphrase", "", "--quick-generate-key", "made-up", "ed25519"],
            check=True,
            capture_output=True,
            timeout=60,
        )
        armored = subprocess.run(
            [*gpg, "--armor", "--export"], check=True, capture_output=True, timeout=60
        ).stdout
    finally:
        subprocess.run(["gpgconf", "--homedir", str(maker), "--kill", "all"], check=False)
        shutil.rmtree(maker)
    keyring = tmp_path / "keyring.gpg"
    monkeypatch.setattr(bk, "KISMET_KEYRING_PATH", keyring)
    monkeypatch.setattr(bk, "_download_kismet_gpg_key", lambda: armored)
    homes = []
    real_run = subprocess.run

    def run(cmd, **kwargs):
        homes.append(cmd[cmd.index("--homedir") + 1])
        return real_run(cmd, **kwargs)

    monkeypatch.setattr(bk.subprocess, "run", run)

    bk._fetch_kismet_key(dry_run=False)

    assert keyring.read_bytes()
    assert len(homes) == 2
    for home in homes:
        assert not Path(home).exists()
        assert not _processes_naming(home)
