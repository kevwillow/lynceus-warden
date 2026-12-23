"""One run at a time, the data folder's mode, exported functions, and dry runs
without root. Everything runs in the throwaway root of ``test_install_sh``.
"""

from __future__ import annotations

import fcntl
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from tests.test_install_sh import REPO_ROOT, _Sandbox, _stub

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="install.sh is Linux-only")

_DATA = "var/lib/lynceus"
_LOCK = "run/lynceus-install.lock"
_BUSY = "Another Lynceus install or uninstall is running. Nothing was changed.\n"
_WHOLE = (
    "opt/lynceus/.venv/bin/pip",
    "usr/local/bin/lynceus",
    "etc/systemd/system/lynceus.service",
    "etc/systemd/system/lynceus-ui.service",
    "etc/systemd/system/lynceus-refresh.service",
    "etc/systemd/system/lynceus-refresh.timer",
    "etc/lynceus",
    _DATA,
    "var/log/lynceus",
)


def _installable(box: _Sandbox, pause: str = "0") -> _Sandbox:
    """Stand-ins so that a real ``--system`` install runs in the sandbox."""
    shutil.copytree(REPO_ROOT / "systemd", box.install_sh.parent / "systemd")
    _stub(
        box.bin / "python3",
        '[[ "$1" == -c || "$3" == --help ]] && exit 0\n'
        f"sleep {pause}\n"
        'mkdir -p "$3/bin"\n'
        "printf '#!/usr/bin/env bash\\n[[ \"$1\" != show ]]\\n' > \"$3/bin/pip\"\n"
        'chmod 0755 "$3/bin/pip"\n',
    )
    _stub(box.bin / "chown", f'echo "chown $*" >> "{box.calls}"\n')
    _stub(box.bin / "useradd", "")
    return box


def _install(box, *args, **kw):
    return box.run("--system", *args, script=box.install_sh, **kw)


def _mode(box, path: str = _DATA) -> int:
    return stat.S_IMODE((box.root / path).stat().st_mode)


@pytest.fixture
def box(tmp_path):
    return _Sandbox(tmp_path)


# ---- the mode of the data folder ------------------------------------------


@pytest.mark.parametrize("umask", [0o022, 0o077])
def test_a_new_data_folder_gets_mode_0750(box, umask):
    old = os.umask(umask)
    try:
        r = _install(_installable(box))
    finally:
        os.umask(old)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _mode(box) == 0o750


@pytest.mark.parametrize(
    ("before", "after"),
    [(0o755, 0o750), (0o775, 0o750), (0o777, 0o750), (0o750, 0o750), (0o700, 0o700),
     (0o500, 0o500), (0o2755, 0o2750)],
    ids=oct,
)
def test_an_update_only_takes_bits_away(box, before, after):
    _installable(box).install()
    (box.root / _DATA).chmod(before)
    r = _install(box)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _mode(box) == after


def test_the_mode_behind_a_linked_data_folder_is_left(box):
    target = box.tmp / "disk"
    target.mkdir()
    target.chmod(0o755)
    (box.root / _DATA).symlink_to(target)
    r = _install(_installable(box))
    assert r.returncode == 0, r.stdout + r.stderr
    assert stat.S_IMODE(target.stat().st_mode) == 0o755
    assert "The mode of that folder is not changed." in r.stdout


@pytest.fixture
def open_box():
    """A sandbox that another account can reach: pytest's tmp_path is closed."""
    base = Path(tempfile.mkdtemp(prefix="lynceus-test-"))
    base.chmod(0o755)
    old = os.umask(0o022)
    try:
        yield _Sandbox(base)
    finally:
        os.umask(old)
        for folder, names, _ in os.walk(base):
            for name in names:
                if not os.path.islink(os.path.join(folder, name)):
                    os.chmod(os.path.join(folder, name), 0o755)
        shutil.rmtree(base)


_WRITE = (
    "import sqlite3, sys\n"
    "db = sqlite3.connect(sys.argv[1], timeout=5)\n"
    "db.execute('PRAGMA journal_mode=WAL')\n"
    "db.execute('CREATE TABLE IF NOT EXISTS t (x)')\n"
    "db.execute('INSERT INTO t VALUES (1)')\n"
    "db.commit()\n"
)


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to run as other accounts")
def test_services_write_the_database_and_other_accounts_do_not(open_box):
    service, member, other = 61001, 61002, 61003
    box = _installable(open_box)
    r = _install(box)
    assert r.returncode == 0, r.stdout + r.stderr
    data = box.root / _DATA
    os.chown(data, service, service)
    database = data / "lynceus.db"

    def as_account(uid, groups, code, *args):
        return subprocess.run(
            ["/usr/bin/python3", "-I", "-c", code, *map(str, args)],
            user=uid, group=uid, extra_groups=groups, cwd="/",
            capture_output=True, text=True, timeout=30,
        )

    for _ in range(2):  # the second time the file is there already
        wrote = as_account(service, [], _WRITE, database)
        assert wrote.returncode == 0, wrote.stderr
    listing = "import os, sys; os.listdir(sys.argv[1]); open(sys.argv[2], 'rb').read(1)"
    assert as_account(member, [service], listing, data, database).returncode == 0
    assert as_account(member, [service], _WRITE, database).returncode != 0
    for code, args in ((listing, (data, database)), (_WRITE, (database,))):
        refused = as_account(other, [], code, *args)
        assert refused.returncode != 0, refused.stdout
    folder_only = "import os, sys; os.open(sys.argv[1], os.O_RDONLY)"
    assert as_account(other, [], folder_only, data).returncode != 0


@pytest.mark.parametrize("document", ["deploy/README.md", "docs/SMOKE.md"])
def test_commands_on_the_system_database_run_as_the_service_account(document):
    text = (REPO_ROOT / document).read_text(encoding="utf-8")
    spans = [s for s in text.split("`") if "lynceus-seed-watchlist --db /var/lib" in s]
    assert spans and all(s.startswith("sudo -u lynceus ") for s in spans)


# ---- one run at a time -----------------------------------------------------


def _held(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = path.open("a")
    fcntl.flock(handle, fcntl.LOCK_EX)
    return handle


@pytest.mark.parametrize("action", ["install", "uninstall", "wrapper"])
def test_a_system_run_is_refused_while_another_holds_the_lock(box, action):
    _installable(box).install()
    with _held(box.root / _LOCK):
        before = box.snapshot()
        if action == "install":
            r = _install(box)
        elif action == "uninstall":
            r = box.run("--purge")
        else:
            r = box.run("--system", "--purge", script=box.uninstall_sh)
        assert r.returncode == 1, r.stdout + r.stderr
        assert r.stderr == _BUSY
        assert box.snapshot() == before
        assert not box.removals.exists()
        assert not box.called()


@pytest.mark.parametrize("args", [("--user",), ("--uninstall", "--user", "--purge")])
def test_a_user_run_is_refused_while_another_holds_the_lock(box, args):
    _installable(box).user(uid=1000)
    mine = box.user_install()
    with _held(box.tmp / "home/.local/state/lynceus-install.lock"):
        before = box.snapshot()
        r = box.run(*args, script=box.install_sh)
        assert r.returncode == 1, r.stdout + r.stderr
        assert r.stderr == _BUSY
        assert box.snapshot() == before
        assert all(path.exists() for path in mine)


def test_the_user_lock_is_private_and_outlives_a_purge(box):
    box.user(uid=1000)
    box.user_install()
    r = box.run("--uninstall", "--user", "--purge", script=box.install_sh)
    assert r.returncode == 0, r.stdout + r.stderr
    lock = box.tmp / "home/.local/state/lynceus-install.lock"
    assert stat.S_IMODE(lock.stat().st_mode) == 0o600
    assert not box.called()


def test_root_gives_a_new_user_lock_to_the_owner_of_the_home(box):
    _installable(box).user_install()
    r = box.run("--uninstall", "--user", script=box.install_sh)
    assert r.returncode == 0, r.stdout + r.stderr
    home = box.tmp / "home"
    lock = home / ".local/state/lynceus-install.lock"
    assert f"chown -h --reference={home} -- {lock}" in box.called()


def test_a_lock_that_is_a_link_is_refused(box):
    box.install()
    (box.root / _LOCK).symlink_to(box.tmp / "elsewhere")
    r = box.run("--purge")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "is not a plain file" in r.stderr
    assert not (box.tmp / "elsewhere").exists()
    assert box.exists(_DATA)


def test_a_dry_run_takes_no_lock(box):
    box.install()
    r = box.run("--purge", "--dry-run")
    assert r.returncode == 0, r.stdout + r.stderr
    assert not box.exists(_LOCK)
    with _held(box.root / _LOCK):
        r = box.run("--purge", "--dry-run")
        assert r.returncode == 0, r.stdout + r.stderr


def test_without_flock_the_run_says_so_and_goes_on(box):
    box.install()
    tools = box.tmp / "tools"
    tools.mkdir()
    for tool in ("bash", "dirname", "uname", "readlink", "rm", "rmdir"):
        (tools / tool).symlink_to(shutil.which(tool, path=os.defpath))
    path = str(tools)
    # Where rm on PATH is a wrapper in its own folder, keep it in front.
    wrapper = Path(shutil.which("rm")).parent
    if not (wrapper / "flock").exists():
        path = f"{wrapper}{os.pathsep}{path}"
    r = box.run("--purge", system_path=path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.count("flock is not installed, so it was not checked") == 1
    assert not box.exists(_DATA)


def test_a_program_left_running_does_not_keep_the_lock(box):
    box.install()
    _stub(box.bin / "pgrep", 'sleep 15 </dev/null >/dev/null 2>&1 &\necho $! > "$0.pid"\nexit 1\n')
    pid_file = box.bin / "pgrep.pid"
    try:
        assert box.run().returncode == 0
        os.kill(int(pid_file.read_text()), 0)  # it is still running
        first = int(pid_file.read_text())
        r = box.run()
        assert r.returncode == 0, r.stdout + r.stderr
        os.kill(first, signal.SIGKILL)
    finally:
        if pid_file.exists():
            try:
                os.kill(int(pid_file.read_text()), signal.SIGKILL)
            except ProcessLookupError:
                pass


def test_a_killed_run_leaves_nothing_that_blocks_the_next(box):
    box.install()
    ready = box.tmp / "ready"
    _stub(box.bin / "pgrep", f'echo "$PPID $$" > "{ready}"\nexec sleep 15 >/dev/null 2>&1\n')
    env = dict(os.environ, PATH=f"{box.bin}{os.pathsep}{os.environ['PATH']}")
    first = subprocess.Popen(
        ["bash", str(box.install_sh), "--uninstall", "--system"],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 10
        while not (ready.exists() and ready.read_text().endswith("\n")):
            assert time.monotonic() < deadline
            time.sleep(0.02)
        assert box.run().stderr == _BUSY
        first.kill()  # the script only; the program it started lives on
        first.wait()
        box.pgrep()
        r = box.run()
        assert r.returncode == 0, r.stdout + r.stderr
    finally:
        os.killpg(first.pid, signal.SIGKILL)
        first.wait()


@pytest.mark.parametrize("pair", [("install", "uninstall"), ("uninstall", "uninstall")],
                         ids="-".join)
def test_parallel_runs_never_overlap(box, pair):
    """50 rounds of two runs started together. Each step they take is logged, so
    two successes are only accepted when one run ended before the other began."""
    _installable(box, pause="0.02")
    log = box.tmp / "steps.log"
    for name in ("systemctl", "chown", "pgrep", "rm", "rmdir", "mkdir"):
        stub = box.bin / name
        if stub.exists():
            body = stub.read_text().split("\n", 1)[1]
        else:
            body = f'exec {shutil.which(name)} "$@"\n'
        _stub(stub, f'echo "$TAG" >> "{log}"\nsleep 0.003\n{body}')
    env = dict(os.environ, PATH=f"{box.bin}{os.pathsep}{os.environ['PATH']}",
               HOME=str(box.tmp / "home"))
    refused = 0
    for round_ in range(50):
        _install(box, env_extra={"TAG": "setup"})
        if pair[0] == "install" and round_ % 2:
            box.run("--purge", env_extra={"TAG": "setup"})
        log.write_text("")
        order = (0, 1) if round_ % 4 < 2 else (1, 0)  # neither one always starts first
        runs = {}
        for i in order:
            action = pair[i]
            args = ["--system"] if action == "install" else ["--uninstall", "--system", "--purge"]
            runs[i] = subprocess.Popen(
                ["bash", str(box.install_sh), *args], env=dict(env, TAG=str(i)),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
        results = {i: (p.communicate(timeout=30)[1], p.returncode) for i, p in runs.items()}
        succeeded = [i for i, (_, code) in results.items() if code == 0]
        for err, code in results.values():
            assert code == 0 or (code == 1 and err == _BUSY), (round_, code, err)
        assert succeeded, (round_, results)
        refused += 2 - len(succeeded)
        steps = log.read_text().split()
        changes = sum(a != b for a, b in zip(steps, steps[1:], strict=False))
        assert changes <= 1, (round_, "the two runs overlapped", steps)
        assert set(steps) == {str(i) for i in succeeded}, (round_, steps)
        present = [box.exists(path) for path in _WHOLE]
        assert all(present) or not any(present), (round_, dict(zip(_WHOLE, present, strict=True)))
    print(f"{pair}: {refused} of 50 rounds had a refused run")
    assert refused, "the runs never met, so nothing was shown"


# ---- functions from the calling shell --------------------------------------

_NAMES = ["rm", "unset", "declare", "read", "builtin", "command", "set", "exec", "cd",
          "printf", "rmdir", "exit", "return", "eval", "id", "["]


def _shadow(name: str) -> dict[str, str]:
    return {f"BASH_FUNC_{name}%%": "() {  echo SHADOWED >&2; }"}


@pytest.mark.parametrize("posix", [False, True], ids=["", "posix"])
@pytest.mark.parametrize("script", ["install.sh", "uninstall.sh"])
@pytest.mark.parametrize("name", _NAMES)
def test_an_exported_function_is_not_used(box, name, script, posix):
    # In POSIX mode bash itself refuses a function named like a special builtin,
    # before the script starts.
    if posix and name in ("unset", "set", "exec", "exit", "return", "eval"):
        pytest.skip("bash does not start a script with this")
    box.install()
    seen = box.tmp / "child-env"
    _stub(box.bin / "pgrep", f'env > "{seen}"\nexit 1\n')
    env = _shadow(name)
    if posix:
        env["POSIXLY_CORRECT"] = "1"
    args = ("--system", "--purge")
    if script == "install.sh":
        args = ("--uninstall", *args)
    r = box.run(*args, script=getattr(box, script.replace(".", "_")), env_extra=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "SHADOWED" not in r.stdout + r.stderr
    for gone in _WHOLE[1:]:
        assert not box.exists(gone), gone
    # Started in POSIX mode, bash does not take "[" in as a function; it only
    # hands the variable on.
    if not (posix and name == "["):
        assert "BASH_FUNC_" not in seen.read_text()


@pytest.mark.parametrize("script", ["install.sh", "uninstall.sh"])
def test_the_shebang_drops_functions_too(box, script):
    box.install()
    env = dict(os.environ, PATH=f"{box.bin}{os.pathsep}{os.environ['PATH']}", **_shadow("rm"))
    args = ["--uninstall"] if script == "install.sh" else []
    r = subprocess.run(
        [str(box.install_sh.parent / script), *args, "--system", "--purge"],
        env=env, capture_output=True, text=True, timeout=30,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert not box.exists(_DATA)


@pytest.mark.parametrize("script", ["install.sh", "uninstall.sh"])
def test_a_function_that_cannot_be_dropped_stops_the_run(box, script):
    box.install()
    startup = box.tmp / "startup.sh"
    # Only in the script under test: the wrapper starts a second one.
    startup.write_text(f'[[ "$0" != */{script} ]] || {{ rm() {{ :; }}; readonly -f rm; }}\n')
    r = box.run("--system", "--purge", script=getattr(box, script.replace(".", "_")),
                env_extra={"BASH_ENV": str(startup)})
    assert r.returncode == 1, r.stdout + r.stderr
    assert "Could not drop the functions" in r.stderr
    assert box.exists(_DATA)


# ---- a dry run without root -------------------------------------------------


@pytest.fixture
def closed_prefix(open_box):
    """/opt/lynceus closed to the account the script runs as."""
    box = open_box
    box.install()
    box.user(uid=65534)
    (box.root / "opt/lynceus").chmod(0o000)

    def run(*args, script):
        return box.run(*args, script=script, user=65534 if os.geteuid() == 0 else None)

    yield box, run
    (box.root / "opt/lynceus").chmod(0o755)


def test_a_dry_run_purge_says_it_cannot_see_the_prefix(closed_prefix):
    box, run = closed_prefix
    r = run("--uninstall", "--system", "--purge", "--dry-run", script=box.install_sh)
    assert r.returncode == 0, r.stdout + r.stderr
    prefix = box.root / "opt/lynceus"
    venv = f"A real run removes {prefix}/.venv if it is there."
    assert f"Cannot see inside {prefix}. {venv}" in r.stdout
    assert "A real run removes it only if it is empty once the venv is gone." in r.stdout
    assert f"DRY-RUN: rmdir {prefix}" not in r.stdout


def test_a_dry_run_install_says_it_cannot_see_the_venv(closed_prefix):
    box, run = closed_prefix
    shutil.rmtree(box.root / "etc/lynceus")
    shutil.rmtree(box.root / _DATA)
    r = run("--system", "--dry-run", script=box.install_sh)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "not known whether this is an update" in r.stdout
    assert "A real run reuses a venv that is there" in r.stdout
    assert "Only if none is there, it runs:\nDRY-RUN: python3 -m venv " in r.stdout
    assert "Installing fresh" not in r.stdout
    assert "Creating venv" not in r.stdout


def test_the_wrapper_says_it_cannot_see_a_system_install(closed_prefix):
    box, run = closed_prefix
    r = run("--purge", "--dry-run", script=box.uninstall_sh)
    assert r.returncode == 2, r.stdout + r.stderr
    assert f"Cannot see inside {box.root}/opt/lynceus" in r.stderr
    assert "No Lynceus install detected" not in r.stderr


def test_the_wrapper_goes_on_with_a_user_install_and_says_so(closed_prefix):
    box, run = closed_prefix
    box.user_install()
    r = run("--dry-run", script=box.uninstall_sh)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"Cannot see inside {box.root}/opt/lynceus" in r.stderr
    assert "Uninstalling Lynceus (--user)" in r.stdout


# ---- what the deploy files say the web page does ----------------------------


@pytest.mark.parametrize("path", ["deploy/README.md", "deploy/lynceus-ui.service"])
def test_deploy_files_do_not_call_the_web_page_read_only(path):
    assert "read-only dashboard" not in (REPO_ROOT / path).read_text(encoding="utf-8")
