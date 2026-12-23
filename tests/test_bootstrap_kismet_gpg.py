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
from concurrent.futures import ThreadPoolExecutor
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
open(os.path.join(home, "trustdb.gpg"), "w").close()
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
    handled = (signal.SIGTERM, signal.SIGINT)
    before = [signal.getsignal(s) for s in handled]

    assert bk._gpg(["--dearmor"], b"data").returncode == code

    _assert_nothing_left(stand_in)
    assert [signal.getsignal(s) for s in handled] == before


def test_a_gpg_that_hangs_is_stopped_and_the_message_says_what_to_do(stand_in, monkeypatch):
    monkeypatch.setenv("STAND_IN_MODE", "hang")
    assert bk.GPG_TIMEOUT_SECONDS == 60
    monkeypatch.setattr(bk, "GPG_TIMEOUT_SECONDS", 3)

    started = time.monotonic()
    with pytest.raises(bk.BootstrapError) as stopped:
        bk._gpg(["--dearmor"], b"data")
    # The stand-in ends by itself after 60 s, which must not be what ended it.
    assert time.monotonic() - started < 30

    assert "did not finish within 3 seconds" in str(stopped.value)
    assert "Action:" in str(stopped.value)
    _assert_nothing_left(stand_in)


#: Runs ``_gpg`` through ``main``, with the default handlers whatever this test
#: run was started with. ``HOOKS`` lines can make it signal itself.
CHILD = (
    "import os, signal, sys, tempfile\n"
    "signal.signal(signal.SIGTERM, signal.SIG_DFL)\n"
    "signal.signal(signal.SIGINT, signal.default_int_handler)\n"
    "from lynceus.cli import bootstrap_kismet as bk\n"
    "def signalling(module, name, signum, *, after=False):\n"
    "    real = getattr(module, name)\n"
    "    def hooked(*args, **kwargs):\n"
    "        if not after:\n"
    "            os.kill(os.getpid(), signum)\n"
    "        result = real(*args, **kwargs)\n"
    "        if after:\n"
    "            os.kill(os.getpid(), signum)\n"
    "        return result\n"
    "    setattr(module, name, hooked)\n"
    "bk.run = lambda args: bk._gpg(['--dearmor'], b'data').returncode\n"
    "HOOKS\n"
    "sys.exit(bk.main([]))\n"
)

EXIT_CODES = [(signal.SIGTERM, 128 + signal.SIGTERM), (signal.SIGINT, 130)]


@pytest.mark.parametrize("signum, code", EXIT_CODES)
@pytest.mark.parametrize("step", ["unlink", "rmdir"])
def test_a_signal_while_the_home_is_being_removed_still_removes_it(
    stand_in, monkeypatch, step, signum, code
):
    monkeypatch.setenv("STAND_IN_MODE", "ok")
    hooks = (
        f"real = os.{step}\n"
        f"def once(*a, **k):\n"
        f"    os.{step} = real\n"
        f"    os.kill(os.getpid(), {int(signum)})\n"
        f"    return real(*a, **k)\n"
        f"os.{step} = once"
    )

    done = subprocess.run(
        [sys.executable, "-c", CHILD.replace("HOOKS", hooks)], timeout=60, check=False
    )

    assert done.returncode == code
    _assert_nothing_left(stand_in)


@pytest.mark.parametrize("signum, code", EXIT_CODES)
def test_a_signal_as_the_home_is_made_still_removes_it(
    stand_in, tmp_path, monkeypatch, signum, code
):
    """gpg never starts, so the home is recorded here instead of by the stand-in."""
    made = tmp_path / "made"
    hooks = (
        "real = tempfile.mkdtemp\n"
        "def recorded(*a, **k):\n"
        "    home = real(*a, **k)\n"
        f"    open({str(made)!r}, 'w').write(home)\n"
        "    return home\n"
        "tempfile.mkdtemp = recorded\n"
        f"signalling(tempfile, 'mkdtemp', {int(signum)}, after=True)"
    )

    done = subprocess.run(
        [sys.executable, "-c", CHILD.replace("HOOKS", hooks)], timeout=60, check=False
    )

    assert done.returncode == code
    assert not Path(made.read_text()).exists()


@pytest.mark.parametrize("signum, code", EXIT_CODES)
def test_a_signal_during_gpg_stops_it_and_removes_its_home(
    stand_in, monkeypatch, signum, code
):
    monkeypatch.setenv("STAND_IN_MODE", "hang")
    # A SIGTERM is sent again at every step of the removal. The first one of the
    # run is ignored from then on; after Ctrl+C one is enough.
    hooks = (
        "signalling(os, 'unlink', signal.SIGTERM)\n"
        "signalling(os, 'rmdir', signal.SIGTERM)"
        if signum == signal.SIGTERM
        else ""
    )
    child = subprocess.Popen([sys.executable, "-c", CHILD.replace("HOOKS", hooks)])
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


@pytest.mark.parametrize("signum, code", EXIT_CODES)
def test_a_signal_before_gpg_is_known_to_the_handler_still_stops_it(
    stand_in, monkeypatch, signum, code
):
    """gpg is running, but the handler has no process to kill yet."""
    monkeypatch.setenv("STAND_IN_MODE", "hang")
    hooks = (
        "import subprocess, time\n"
        "class Started(subprocess.Popen):\n"
        "    def __init__(self, *a, **k):\n"
        "        super().__init__(*a, **k)\n"
        f"        while not os.path.exists({str(stand_in)!r}):\n"
        "            time.sleep(0.02)\n"
        f"        os.kill(os.getpid(), {int(signum)})\n"
        "subprocess.Popen = Started"
    )

    done = subprocess.run(
        [sys.executable, "-c", CHILD.replace("HOOKS", hooks)], timeout=30, check=False
    )

    assert done.returncode == code
    _assert_nothing_left(stand_in)


def test_gpg_runs_from_a_thread(stand_in, monkeypatch):
    """No handler can be set there, so none is tried."""
    monkeypatch.setenv("STAND_IN_MODE", "ok")
    with ThreadPoolExecutor(max_workers=1) as pool:
        assert pool.submit(bk._gpg, ["--dearmor"], b"data").result().returncode == 0

    _assert_nothing_left(stand_in)


def test_an_ignored_sigterm_stays_ignored(stand_in, monkeypatch):
    monkeypatch.setenv("STAND_IN_MODE", "ok")
    before = signal.signal(signal.SIGTERM, signal.SIG_IGN)
    seen = []
    real_popen = subprocess.Popen

    def popen(*args, **kwargs):
        seen.append(signal.getsignal(signal.SIGTERM))
        return real_popen(*args, **kwargs)

    monkeypatch.setattr(bk.subprocess, "Popen", popen)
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
    real_popen = subprocess.Popen

    def popen(cmd, **kwargs):
        homes.append(cmd[cmd.index("--homedir") + 1])
        return real_popen(cmd, **kwargs)

    monkeypatch.setattr(bk.subprocess, "Popen", popen)

    bk._fetch_kismet_key(dry_run=False)

    assert keyring.read_bytes()
    assert len(homes) == 2
    for home in homes:
        assert not Path(home).exists()
        assert not _processes_naming(home)
