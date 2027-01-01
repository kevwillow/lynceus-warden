"""One run at a time, the data folder's mode, exported functions, and dry runs
without root. Everything runs in the throwaway root of ``test_install_sh``.
"""

from __future__ import annotations

import errno
import fcntl
import os
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from tests.test_install_sh import (
    REPO_ROOT,
    _quoted,
    _Sandbox,
    _stub,
    _usual_umask,  # noqa: F401  (autouse, so importing it is enough)
)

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


def _python(box: _Sandbox, build: str, first: str = "") -> None:
    """A python3 that runs the real one for ``-c``, passes the venv check and
    makes a venv with ``build``. A call without -I is refused."""
    _stub(
        box.bin / "python3",
        '[[ "$1" == -I ]] || exit 97\n'
        f"{first}"
        f'[[ "$2" != -c ]] || exec "{sys.executable}" "$@"\n'
        '[[ "$4" != --help ]] || exit 0\n'
        'venv="${@: -1}"\nmkdir -p "$venv/bin"\necho new > "$venv/built"\n'
        f"{build}",
    )


def _installable(box: _Sandbox, pause: str = "0") -> _Sandbox:
    """Stand-ins so that a real ``--system`` install runs in the sandbox."""
    shutil.copytree(REPO_ROOT / "systemd", box.install_sh.parent / "systemd")
    _python(
        box,
        f"sleep {pause}\n"
        "printf '#!/usr/bin/env bash\\n[[ \"$1\" != show ]]\\n' > \"$venv/bin/pip\"\n"
        'chmod 0755 "$venv/bin/pip"\n',
    )
    _stub(box.bin / "chown", f'echo "chown $*" >> "{box.calls}"\n')
    _stub(box.bin / "useradd", "")
    _stub(box.bin / "sync", f'echo "sync" >> "{box.calls}"\n')  # not the real disks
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
    assert "The mode of that folder is 755 and is not changed." in r.stdout
    assert f"sudo chmod g-w,o-rwx {box.root / _DATA}\n" in r.stdout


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
                    os.chmod(os.path.join(folder, name), 0o700)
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
                pass  # the process is already gone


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


_USER_WHOLE = (
    ".local/share/lynceus/.venv/bin/pip",
    ".local/bin/lynceus",
    ".config/lynceus",
    ".local/share/lynceus",
    ".local/state/lynceus",
)
_PAIRS = [("install", "install"), ("install", "uninstall"), ("uninstall", "uninstall")]


@pytest.mark.parametrize("scope", ["--system", "--user"])
@pytest.mark.parametrize("pair", _PAIRS, ids="-".join)
def test_parallel_runs_never_overlap(box, pair, scope):
    """50 rounds of two runs started together. Each step they take is logged, so
    two successes are only accepted when one run ended before the other began."""
    _installable(box, pause="0.02")
    if scope == "--user":
        box.user(uid=1000)
    log = box.tmp / "steps.log"
    for name in ("systemctl", "chown", "pgrep", "rm", "rmdir", "mkdir", "ln"):
        stub = box.bin / name
        if stub.exists():
            body = stub.read_text().split("\n", 1)[1]
        else:
            body = f'exec {shutil.which(name)} "$@"\n'
        # The folder of the lock file is made before the lock is taken.
        _stub(
            stub,
            f'[[ "${{!#}}" == */.local/state ]] || {{ echo "$TAG" >> "{log}"; sleep 0.003; }}\n'
            f"{body}",
        )
    home = box.tmp / "home"
    env = dict(os.environ, PATH=f"{box.bin}{os.pathsep}{os.environ['PATH']}", HOME=str(home))
    flags = {"install": [scope], "uninstall": ["--uninstall", scope, "--purge"]}

    def alone(action):
        r = box.run(*flags[action], script=box.install_sh, env_extra={"TAG": "setup"})
        assert r.returncode == 0, r.stdout + r.stderr

    refused = 0
    for round_ in range(50):
        alone("install")
        if "install" in pair and round_ % 2:
            alone("uninstall")
        log.write_text("")
        order = (0, 1) if round_ % 4 < 2 else (1, 0)  # neither one always starts first
        runs = {}
        for i in order:
            runs[i] = subprocess.Popen(
                ["bash", str(box.install_sh), *flags[pair[i]]], env=dict(env, TAG=str(i)),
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
        assert set(steps) <= {str(i) for i in succeeded}, (round_, steps)
        if scope == "--system":
            present = [box.exists(path) for path in _WHOLE]
        else:
            present = [os.path.lexists(home / path) for path in _USER_WHOLE]
        assert all(present) or not any(present), (round_, present)
        if pair == ("install", "install"):
            assert all(present), (round_, present)
    print(f"{scope} {pair}: {refused} of 50 rounds had a refused run")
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


def _as_outsider(box):
    def run(*args, script):
        return box.run(*args, script=script, user=65534 if os.geteuid() == 0 else None)

    return run


@pytest.fixture(params=[0o000, 0o111, 0o444], ids=oct)
def closed_prefix(open_box, request):
    """/opt/lynceus closed to the account the script runs as: nothing, only
    search, or only read."""
    box = open_box
    box.install()
    box.user(uid=65534)
    (box.root / "opt/lynceus").chmod(request.param)
    yield box, _as_outsider(box), request.param
    (box.root / "opt/lynceus").chmod(0o755)


def test_a_dry_run_purge_says_it_cannot_see_the_prefix(closed_prefix):
    box, run, mode = closed_prefix
    r = run("--uninstall", "--system", "--purge", "--dry-run", script=box.install_sh)
    assert r.returncode == 0, r.stdout + r.stderr
    prefix = box.root / "opt/lynceus"
    venv = f"A real run removes {prefix}/.venv if it is there."
    assert f"Cannot see inside {prefix}. {venv}" in r.stdout
    assert "A real run removes it only if it is empty once the venv is gone." in r.stdout
    assert f"DRY-RUN: rmdir {prefix}" not in r.stdout


def test_a_dry_run_install_says_it_cannot_see_the_venv(closed_prefix):
    box, run, mode = closed_prefix
    shutil.rmtree(box.root / "etc/lynceus")
    shutil.rmtree(box.root / _DATA)
    r = run("--system", "--dry-run", script=box.install_sh)
    assert r.returncode == 0, r.stdout + r.stderr
    # A folder that can be searched still shows a venv asked for by name.
    known = "Already installed" if mode & 0o111 else "not known whether this is an update"
    assert known in r.stdout
    assert "A real run reuses a venv that is there" in r.stdout
    assert "if it has bin/pip" in r.stdout
    assert "Otherwise it rebuilds the venv:\nDRY-RUN: python3 -I -m venv " in r.stdout
    assert "Installing fresh" not in r.stdout
    assert "Creating venv" not in r.stdout


def test_the_wrapper_says_it_cannot_see_a_system_install(closed_prefix):
    box, run, mode = closed_prefix
    if mode & 0o111:  # the venv can be looked up by name, so it is found
        r = run("--purge", "--dry-run", script=box.uninstall_sh)
        assert r.returncode == 0, r.stdout + r.stderr
        assert "so it was not checked for a system install" not in r.stderr
        return
    r = run("--purge", "--dry-run", script=box.uninstall_sh)
    assert r.returncode == 2, r.stdout + r.stderr
    assert f"Cannot see inside {box.root}/opt/lynceus" in r.stderr
    assert "No Lynceus install detected" not in r.stderr


def test_the_wrapper_goes_on_with_a_user_install_and_says_so(closed_prefix):
    box, run, mode = closed_prefix
    box.user_install()
    if mode & 0o111:
        pytest.skip("the venv can be seen")
    r = run("--dry-run", script=box.uninstall_sh)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"Cannot see inside {box.root}/opt/lynceus" in r.stderr
    assert "Uninstalling Lynceus (--user)" in r.stdout


# ---- what the deploy files say the web page does ----------------------------


@pytest.mark.parametrize("path", ["deploy/README.md", "deploy/lynceus-ui.service"])
def test_deploy_files_do_not_call_the_web_page_read_only(path):
    assert "read-only dashboard" not in (REPO_ROOT / path).read_text(encoding="utf-8")


# ---- root removes a --user install from its own home only -------------------

_ACCOUNT = 61001  # a number with no name on this machine
_needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="needs root to run as other accounts")


def _user_lock(box) -> Path:
    return box.tmp / "home/.local/state/lynceus-install.lock"


def _give(path: Path, uid: int = _ACCOUNT) -> None:
    os.lchown(path, uid, uid)
    if not path.is_symlink():
        for folder, names, files in os.walk(path):
            for name in (*names, *files):
                os.lchown(os.path.join(folder, name), uid, uid)


def _as_account(box, *args, script=None, env_extra=None):
    """A run by the account. The stand-ins that log each rm lead to programs on
    this machine's PATH that another account may not reach, so they go."""
    for name in ("rm", "rmdir"):
        (box.bin / name).unlink(missing_ok=True)
    box.user(uid=_ACCOUNT)
    return box.run(*args, script=script or box.install_sh, user=_ACCOUNT,
                   system_path=os.defpath, env_extra=env_extra)


def _command(box, account: str, *flags: str) -> str:
    """The line that tells how to run this as the account that owns the home.
    sudo refuses a number with no account, so setpriv takes it."""
    if account.startswith("#"):
        number = account[1:]
        start = f"sudo setpriv --reuid={number} --regid={number} --clear-groups"
    else:
        start = f"sudo -u {account} -H"
    return (
        f"  {start} env HOME={_quoted(box.tmp / 'home')} "
        f"{_quoted(box.install_sh)} --uninstall --user{''.join(' ' + f for f in flags)}\n"
    )


@_needs_root
def test_the_command_printed_for_a_number_runs(open_box):
    box = open_box
    box.roots_home(box.tmp / "root-home")
    mine = box.user_install()
    _give(box.tmp / "home")
    r = box.run("--uninstall", "--user", "--purge", script=box.install_sh)
    line = r.stderr.splitlines()[-1].strip()
    assert line.startswith("sudo "), r.stderr
    again = subprocess.run(
        ["bash", "-c", line.removeprefix("sudo ")], capture_output=True, text=True, timeout=30,
        env=dict(os.environ, PATH=os.defpath),
    )
    assert again.returncode == 0, again.stdout + again.stderr
    assert not any(path.exists() for path in mine)


@_needs_root
def test_the_printed_command_names_an_account_that_has_a_name(open_box):
    box = open_box  # nobody has no login shell
    box.roots_home(box.tmp / "root-home")
    box.user_install()
    _give(box.tmp / "home", 65534)
    r = box.run("--uninstall", "--user", script=box.install_sh)
    assert r.returncode == 2, r.stdout + r.stderr
    assert r.stderr.endswith(_command(box, "nobody")), r.stderr


_ONE_LINE = "Run this as the account that installed it.\n"

# The six rows of the second review's finding 3: the folder that becomes a link,
# and where it points.
_LINKS = {
    "bin": (".local/bin", "usr/local/bin"),
    "share-opt": (".local/share", "opt"),
    "share-var": (".local/share", "var/lib"),
    "config": (".config", "etc"),
    "state": (".local/state", "var/log"),
    "local": (".local", "usr/local"),
}
# The two rows of finding 2, then other homes.
_OTHER_HOMES = [*_LINKS, "lock-link", "lock-pipe", "home-of-roots", "roots-link",
                "empty", "dot", "slash"]


def _another_home(box, case: str) -> str:
    """A user install next to a system one, in a home that is not root's own.
    Returns what HOME is set to."""
    box.roots_home(box.tmp / "root-home")
    (box.tmp / "root-home").mkdir()
    box.install()
    box.user_install()
    home = box.tmp / "home"
    if case in _LINKS:
        folder, target = _LINKS[case]
        (home / folder).mkdir(parents=True, exist_ok=True)
        shutil.rmtree(home / folder)
        (home / folder).symlink_to(box.root / target)
    elif case.startswith("lock"):
        _user_lock(box).parent.mkdir(parents=True, exist_ok=True)
        if case == "lock-link":
            _user_lock(box).symlink_to(box.file("etc/target"))
        else:
            os.mkfifo(_user_lock(box))
    if case != "home-of-roots":
        _give(home)
    if case == "roots-link":
        (box.tmp / "way").symlink_to(home)
        return str(box.tmp / "way")
    return {"empty": "", "dot": f"{box.tmp}/./home", "slash": f"{home}/"}.get(case, str(home))


@_needs_root
@pytest.mark.parametrize("script", ["install.sh", "uninstall.sh"])
@pytest.mark.parametrize("flags", [[], ["--purge"], ["--dry-run"], ["--purge", "--dry-run"]],
                         ids=["", "purge", "dry", "purge-dry"])
@pytest.mark.parametrize("case", _OTHER_HOMES)
def test_root_stops_in_a_home_that_is_not_its_own(open_box, case, flags, script):
    box = open_box
    home = _another_home(box, case)
    entry = os.lstat(_user_lock(box)) if case.startswith("lock") else None
    before = box.snapshot()
    start = () if script == "uninstall.sh" else ("--uninstall",)
    r = box.run(*start, "--user", *flags, script=box.install_sh.parent / script,
                env_extra={"HOME": home})
    assert r.returncode == 2, r.stdout + r.stderr
    assert r.stdout == "" and box.snapshot() == before
    if entry is None:
        assert not os.path.lexists(_user_lock(box))
    else:
        assert os.lstat(_user_lock(box)) == entry
    if case in ("home-of-roots", "empty"):
        assert r.stderr.endswith(_ONE_LINE) and r.stderr.count("\n") == 1, r.stderr
    else:
        lines = r.stderr.splitlines()
        assert len(lines) == 2 and lines[1].startswith("  sudo setpriv --reuid=61001 "), r.stderr
        assert lines[1].endswith(" ".join(["--uninstall", "--user", *flags])), r.stderr


@_needs_root
def test_the_environment_cannot_name_roots_home(open_box):
    box = open_box
    home = _another_home(box, "dot")
    r = box.run("--uninstall", "--user", script=box.install_sh,
                env_extra={"HOME": home, "ROOT_HOME": home})
    assert r.returncode == 2, r.stdout + r.stderr


@_needs_root
def test_roots_home_is_the_account_lists(tmp_path):
    """The script as it is in the repository. A dry run changes nothing."""
    import pwd

    for home, code in ((pwd.getpwuid(0).pw_dir, 0), (str(tmp_path), 2)):
        r = subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--uninstall", "--user", "--dry-run"],
            env=dict(os.environ, HOME=home, ROOT_HOME=str(tmp_path)),
            capture_output=True, text=True, timeout=30,
        )
        assert r.returncode == code, (home, r.stdout + r.stderr)


@_needs_root
@pytest.mark.parametrize("written", ["{}", "{}/./", "{}/", "a link to it"])
def test_root_uninstalls_from_its_own_home(open_box, written):
    box = open_box
    mine = box.user_install()
    home = box.tmp / "home"
    (home / ".config").rename(box.tmp / "disk")  # a link root made
    (home / ".config").symlink_to(box.tmp / "disk")
    if written == "a link to it":
        (box.tmp / "way").symlink_to(home)
        written = str(box.tmp / "way")
    r = box.run("--uninstall", "--user", "--purge", script=box.install_sh,
                env_extra={"HOME": written.format(home)})
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (box.tmp / "disk/lynceus").exists()
    assert not any(path.exists() for path in mine[2:])


# An account that is not root is not checked at all.

_OTHER_OWNER = 61002


def _everyones(path: Path, uid: int) -> None:
    """Every file shows one owner and can be written, as on some mounts."""
    _give(path, uid)
    for folder, names, files in os.walk(path):
        for name in (*names, *files, "."):
            if not os.path.islink(os.path.join(folder, name)):
                os.chmod(os.path.join(folder, name), 0o777)


@_needs_root
@pytest.mark.parametrize("flags", [[], ["--purge"]], ids=["", "purge"])
@pytest.mark.parametrize("case", ["mount", "linked-disk", "state-of-roots", "home-of-roots"])
def test_an_account_is_not_checked(open_box, case, flags):
    box = open_box
    box.user_install()
    home = box.tmp / "home"
    _give(home)
    if case == "mount":
        _everyones(home, _OTHER_OWNER)
    elif case == "linked-disk":
        (home / ".config").rename(box.tmp / "disk")
        (home / ".config").symlink_to(box.tmp / "disk")
        _everyones(box.tmp / "disk", _OTHER_OWNER)
        os.lchown(home / ".config", _ACCOUNT, _ACCOUNT)
    elif case == "state-of-roots":
        shutil.rmtree(home / ".local/state/lynceus")
        os.chown(home / ".local/state", 0, 0)
    else:
        os.chown(home, 0, 0)
    r = _as_account(box, "--uninstall", "--user", *flags)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (home / ".local/share/lynceus/.venv").exists()
    if flags:
        assert not (home / ".config/lynceus").exists()
        assert not (home / ".local/share/lynceus").exists()


@_needs_root
def test_an_account_with_an_empty_home_is_as_before(open_box):
    box = open_box
    r = _as_account(box, "--uninstall", "--user", env_extra={"HOME": ""})
    assert r.returncode == 0, r.stdout + r.stderr
    assert "No --user install found" in r.stdout


def test_the_wrapper_does_not_advise_another_home(box):
    box.file("etc/lynceus/lynceus.yaml")
    r = box.run(script=box.uninstall_sh)
    assert r.returncode == 2, r.stdout + r.stderr
    assert "HOME" not in r.stderr
    assert "uninstall.sh --user as that account" in r.stderr


@pytest.mark.parametrize("script", ["install.sh", "uninstall.sh"])
def test_help_says_which_home_root_removes_from(script):
    out = subprocess.run(
        ["bash", str(REPO_ROOT / script), "--help"],
        capture_output=True, text=True, timeout=15, check=True,
    ).stdout
    said = " ".join(out.split())
    assert "Root removes a --user install from its own home only." in said


def test_a_user_uninstall_with_nothing_to_remove_makes_nothing(box):
    (box.tmp / "home").mkdir()
    made = box.tmp / "mkdir-called"
    _stub(box.bin / "mkdir", f'echo "$*" >> "{made}"\n')
    r = box.run("--uninstall", "--user", script=box.install_sh)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "No --user install found" in r.stdout
    assert not made.exists()
    assert list((box.tmp / "home").iterdir()) == []


def test_nothing_to_remove_is_still_refused_while_another_run_holds_the_lock(box):
    box.user(uid=1000)
    with _held(_user_lock(box)):
        r = box.run("--uninstall", "--user", script=box.install_sh)
    assert r.returncode == 1, r.stdout + r.stderr
    assert r.stderr == _BUSY


# ---- the lock: opening it ---------------------------------------------------


def _nfs_flock(box) -> None:
    """flock as on NFS: no exclusive lock on a file open for reading only."""
    _stub(
        box.bin / "flock",
        'while read -r key value; do [[ $key == flags: ]] && flags=$value; done '
        '< "/proc/$$/fdinfo/${!#}"\n'
        '(( 8#$flags & 3 )) || { echo "flock: Bad file descriptor" >&2; exit 65; }\n'
        f'exec {shutil.which("flock")} "$@"\n',
    )


@pytest.mark.parametrize("scope", ["--user", "--system"])
def test_the_lock_works_where_only_a_writable_file_can_be_locked(box, scope):
    _installable(box).user(uid=0 if scope == "--system" else 1000)
    _nfs_flock(box)
    for args in ((scope,), ("--uninstall", scope)):
        r = box.run(*args, script=box.install_sh)
        assert r.returncode == 0, r.stdout + r.stderr
        assert "not checked" not in r.stdout
    lock = box.root / _LOCK if scope == "--system" else _user_lock(box)
    with _held(lock):
        r = box.run(scope, script=box.install_sh)
        assert r.returncode == 1 and r.stderr == _BUSY, r.stdout + r.stderr


def _without_proc(box, *args):
    """The script in a mount namespace of its own with /proc taken away, so
    that there is no /dev/fd either."""
    env = dict(os.environ, PATH=f"{box.bin}{os.pathsep}{os.environ['PATH']}",
               HOME=str(box.tmp / "home"), **_shadow("rm"))
    script = (
        'unset -f rm; umount -l /proc && [[ ! -e /dev/fd/0 ]] || exit 99\n'
        'exec env "BASH_FUNC_rm%%=() {  echo SHADOWED >&2; }" bash "$@"'
    )
    return subprocess.run(
        ["unshare", "--mount", "--propagation", "private", "bash", "-c",
         script,
         "_", str(box.install_sh), *args],
        capture_output=True, text=True, env=env, timeout=30,
    )


@_needs_root
@pytest.mark.parametrize("scope", ["--user", "--system"])
def test_install_and_uninstall_work_without_proc(box, scope):
    _installable(box).user(uid=0 if scope == "--system" else 1000)
    for args in ((scope,), ("--uninstall", scope, "--purge")):
        r = _without_proc(box, *args)
        assert r.returncode == 0, r.stdout + r.stderr
        assert "SHADOWED" not in r.stderr and "/dev/fd" not in r.stderr, r.stderr
        assert "not checked whether another" not in r.stdout
    assert not box.exists(_DATA)
    lock = box.root / _LOCK if scope == "--system" else _user_lock(box)
    with _held(lock):
        r = _without_proc(box, scope)
    assert r.returncode == 1 and r.stderr == _BUSY, r.stdout + r.stderr


def test_a_lock_file_that_goes_away_is_made_again_for_its_owner_only(box):
    box.install()
    startup = box.tmp / "startup.sh"
    startup.write_text(
        'if [[ "$0" == */install.sh ]]; then\n'
        "    set -T\n"
        f'    gone="{box.root / _LOCK}"\n'
        """    trap '[[ $BASH_COMMAND != mask=* ]] || command rm -f "$gone"' DEBUG\n"""
        "fi\n"
    )
    old = os.umask(0)
    try:
        r = box.run("--purge", env_extra={"BASH_ENV": str(startup)})
    finally:
        os.umask(old)
    assert r.returncode == 0, r.stdout + r.stderr
    assert stat.S_IMODE((box.root / _LOCK).stat().st_mode) == 0o600


@pytest.mark.parametrize("scope", ["--user", "--system"])
def test_the_lock_works_with_a_flock_that_has_no_exit_code_option(box, scope):
    """BusyBox flock knows -n but not -E."""
    _installable(box).user(uid=0 if scope == "--system" else 1000)
    _stub(
        box.bin / "flock",
        '[[ " $* " != *" -E "* ]] || { echo "flock: invalid option" >&2; exit 1; }\n'
        f'exec {shutil.which("flock")} "$@"\n',
    )
    for args in ((scope,), ("--uninstall", scope)):
        r = box.run(*args, script=box.install_sh)
        assert r.returncode == 0, r.stdout + r.stderr
        assert "not checked" not in r.stdout
    with _held(box.root / _LOCK if scope == "--system" else _user_lock(box)):
        r = box.run(scope, script=box.install_sh)
    assert r.returncode == 1 and r.stderr == _BUSY, r.stdout + r.stderr


def test_a_link_put_there_just_before_the_lock_file_is_made_is_not_followed(box):
    box.install()
    target = box.tmp / "elsewhere"
    plant = f'ln -s "{target}" "{box.root / _LOCK}"'
    startup = box.tmp / "startup.sh"
    startup.write_text(
        'if [[ "$0" == */install.sh ]]; then\n'
        "    set -T\n"
        f"""    trap '[[ $BASH_COMMAND != ": > "* ]] || {plant}' DEBUG\n"""
        "fi\n"
    )
    r = box.run("--purge", env_extra={"BASH_ENV": str(startup)})
    assert (box.root / _LOCK).is_symlink(), r.stdout + r.stderr
    assert not target.exists()


# ---- the lock: when it cannot be had ----------------------------------------


def _unusable_lock(box, scope: str, how: str) -> Path:
    lock = box.root / _LOCK if scope == "--system" else _user_lock(box)
    if how == "no-folder":  # /run is missing, or ~/.local/state is a link to nothing
        if scope == "--system":
            lock.parent.rmdir()
        else:
            shutil.rmtree(lock.parent)
            lock.parent.symlink_to(box.tmp / "nowhere/state")
    elif how == "folder":
        lock.mkdir(parents=True)
    elif how == "pipe":
        lock.parent.mkdir(parents=True, exist_ok=True)
        os.mkfifo(lock)
    elif how == "link":
        lock.parent.mkdir(parents=True, exist_ok=True)
        lock.symlink_to(box.tmp / "elsewhere")
    else:
        _stub(box.bin / "flock", "echo 'flock: No locks available' >&2\nexit 65\n")
    return lock


@pytest.mark.parametrize("how", ["no-folder", "folder", "pipe", "link", "flock-fails"])
@pytest.mark.parametrize("scope", ["--user", "--system"])
def test_an_uninstall_goes_on_without_a_lock_and_an_install_stops(box, scope, how):
    _installable(box).user(uid=0 if scope == "--system" else 1000)
    box.install()
    mine = box.user_install()
    _unusable_lock(box, scope, how)
    before = box.snapshot()
    r = box.run(scope, script=box.install_sh)
    assert r.returncode == 1, r.stdout + r.stderr
    assert r.stderr.endswith("Nothing was changed.\n") and r.stderr.count("\n") == 1, r.stderr
    assert box.snapshot() == before

    r = box.run("--uninstall", scope, "--purge", script=box.install_sh)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.count("so it was not checked whether another install or uninstall") == 1
    assert "line " not in r.stderr
    assert not (box.tmp / "elsewhere").exists()
    if scope == "--system":
        assert not box.exists(_DATA)
    else:
        assert not any(path.exists() for path in mine)


@_needs_root
def test_a_lock_file_that_cannot_be_opened(open_box):
    box = _installable(open_box)
    box.user_install()
    _give(box.tmp / "home")
    _user_lock(box).parent.mkdir(parents=True, exist_ok=True)
    _user_lock(box).touch(mode=0o600)  # root's
    r = _as_account(box, "--user")
    assert r.returncode == 1, r.stdout + r.stderr
    assert f"lock file {_user_lock(box)}. Nothing was changed.\n" in r.stderr
    assert "line " not in r.stderr
    r = _as_account(box, "--uninstall", "--user")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Could not make or open the lock file" in r.stdout


@_needs_root
def test_a_home_that_cannot_be_written_with_nothing_installed(open_box):
    box = open_box
    (box.tmp / "home").mkdir(mode=0o555)
    os.chown(box.tmp / "home", 65534, 65534)
    box.user(uid=65534)
    r = box.run("--uninstall", "--user", script=box.install_sh, user=65534)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "No --user install found" in r.stdout


# ---- programs in $( ) do not keep the lock ----------------------------------


@pytest.mark.parametrize(
    ("program", "args", "action"),
    [
        ("systemctl", "is-active", "uninstall"),
        ("systemctl", "is-active", "install"),
        ("pgrep", "-u", "uninstall"),
        ("readlink", "--", "uninstall"),
        ("id", "-u", "uninstall"),
        ("id", "-u", "install"),
        ("readlink", "--", "install"),
        ("stat", "-L", "install"),
    ],
)
def test_a_program_still_running_after_a_kill_does_not_keep_the_lock(box, program, args, action):
    _installable(box).install()
    if action == "install":
        shutil.rmtree(box.root / _DATA)
        (box.tmp / "disk").mkdir()
        (box.root / _DATA).symlink_to(box.tmp / "disk")
    ready = box.tmp / "ready"
    stub = box.bin / program
    if stub.exists():
        otherwise = stub.read_text().split("\n", 1)[1]
    else:
        otherwise = f'exec {shutil.which(program)} "$@"\n'
    # Hangs on the first call of this kind that is made while the lock is held.
    lock, flock = box.root / _LOCK, shutil.which("flock")
    _stub(
        stub,
        f'if [[ "$1" == {args} ]] && ! [[ {program} == id && $# -gt 1 ]] '
        f'&& [[ -e "{lock}" ]] && ! {flock} -n "{lock}" true; then\n'
        f'    : > "{ready}"; exec sleep 15 >/dev/null 2>&1\nfi\n{otherwise}',
    )
    env = dict(os.environ, PATH=f"{box.bin}{os.pathsep}{os.environ['PATH']}")
    flags = ["--system"] if action == "install" else ["--uninstall", "--system"]
    first = subprocess.Popen(
        ["bash", str(box.install_sh), *flags], env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 10
        while not ready.exists():
            assert time.monotonic() < deadline and first.poll() is None, "never reached"
            time.sleep(0.02)
        first.kill()
        first.wait()
        with (box.root / _LOCK).open() as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)  # raises if held
    finally:
        os.killpg(first.pid, signal.SIGKILL)
        first.wait()


# ---- a failed step stops the run --------------------------------------------


@pytest.mark.parametrize("scope", ["--user", "--system"])
def test_a_failed_step_stops_the_install_with_its_exit_code(box, scope):
    _installable(box).user(uid=0 if scope == "--system" else 1000)
    stub = box.bin / "python3"
    stub.write_text(stub.read_text().replace('[[ "$1" != show ]]', "exit 7"))
    r = box.run(scope, script=box.install_sh)
    assert r.returncode == 7, r.stdout + r.stderr
    assert "install complete" not in r.stdout
    assert not box.exists("usr/local/bin/lynceus")
    assert not (box.tmp / "home/.local/bin").exists()


# ---- a half-made venv -------------------------------------------------------

_PARTS = ("bin", "include", "lib", "lib64", "pyvenv.cfg")
_AGAIN = "Modules you added to it by hand have to be installed again."


def _half_made(venv: Path) -> list[Path]:
    """A venv without bin/pip, with things of the operator's beside its parts."""
    for folder in ("bin", "include", "lib/site-packages"):
        (venv / folder).mkdir(parents=True)
    (venv / "lib/site-packages/by-hand.py").write_text("x")
    (venv / "lib64").symlink_to("lib")
    (venv / "pyvenv.cfg").write_text("old")
    kept = [venv / "notes", venv / "my folder/a", venv / ".hidden", venv / "share/a"]
    for path in kept:
        path.parent.mkdir(exist_ok=True)
        path.write_text("keep")
    return kept


def test_only_the_parts_of_a_venv_are_removed_to_rebuild_it(box):
    _installable(box)
    venv = box.root / "opt/lynceus/.venv"
    kept = _half_made(venv)
    elsewhere = box.tmp / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "keep").write_text("keep")
    shutil.rmtree(venv / "include")
    (venv / "include").symlink_to(elsewhere)
    r = _install(box)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _AGAIN in r.stdout
    assert [path.read_text() for path in kept] == ["keep"] * len(kept)
    removals = box.removals.read_text()
    for part in _PARTS:  # what is mounted inside a part is left alone
        assert f" rm -rf --one-file-system -- {venv / part}\n" in removals, part
    assert (elsewhere / "keep").read_text() == "keep"
    assert (venv / "bin/pip").exists()
    for part in _PARTS[1:]:
        assert not os.path.lexists(venv / part), part


def test_a_real_venv_is_whole_again_over_what_was_kept(tmp_path):
    venv = tmp_path / ".venv"
    kept = tmp_path / ".venv/notes"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    kept.write_text("keep")
    for part in _PARTS:
        path = venv / part
        if path.is_symlink() or path.is_file():
            path.unlink()
        else:
            shutil.rmtree(path, ignore_errors=True)
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    assert (venv / "bin/pip").exists() and kept.read_text() == "keep"


def _linked_venv(box, linked: str, real: Path) -> Path:
    """The venv path leads through a link into ``real``; returns where it ends."""
    prefix = box.root / "opt/lynceus"
    if linked == "prefix":
        prefix.symlink_to(real)
        return real / ".venv"
    if linked == "opt":
        (box.root / "opt").rmdir()
        (box.root / "opt").symlink_to(real)
        return real / "lynceus/.venv"
    prefix.mkdir()
    (prefix / ".venv").symlink_to(real / "venv")
    return real / "venv"


@pytest.mark.parametrize("dry", [[], ["--dry-run"]], ids=["", "dry"])
@pytest.mark.parametrize("linked", ["venv", "prefix", "opt"])
def test_a_half_made_venv_behind_a_link_stops_with_the_folder_to_remove(box, linked, dry):
    _installable(box)
    real = box.tmp / "real"
    real.mkdir()
    venv = _linked_venv(box, linked, real)
    kept = _half_made(venv)
    before = box.snapshot()
    r = _install(box, *dry)
    said = r.stdout if dry else r.stderr
    path = box.root / "opt/lynceus/.venv"
    assert r.returncode == (0 if dry else 1), r.stdout + r.stderr
    assert f"{path} has no bin/pip and is reached through a link" in said
    assert f"Remove the folder {path} by hand" in said
    assert all(p.exists() for p in kept)
    assert [p for p in before if p not in box.snapshot()] == []
    assert not box.exists("usr/local/bin/lynceus")


@pytest.mark.parametrize("linked", ["venv", "prefix"])
def test_an_empty_folder_behind_a_link_gets_its_venv(box, linked):
    _installable(box)
    real = box.tmp / "real"
    (real / "venv").mkdir(parents=True)
    venv = _linked_venv(box, linked, real)
    venv.mkdir(exist_ok=True)
    (venv / "lost+found").mkdir()
    r = _install(box)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (venv / "bin/pip").exists()


def test_a_user_venv_behind_a_linked_folder_is_not_taken_apart(box):
    _installable(box).user(uid=1000)
    home = box.tmp / "home"
    (box.tmp / "disk").mkdir()
    home.mkdir()
    (home / ".local").symlink_to(box.tmp / "disk")
    kept = _half_made(home / ".local/share/lynceus/.venv")
    r = box.run("--user", script=box.install_sh)
    assert r.returncode == 1, r.stdout + r.stderr
    assert f"Remove the folder {home / '.local/share/lynceus/.venv'} by hand" in r.stderr
    assert all(p.exists() for p in kept)


# ---- more dry runs without root ---------------------------------------------


@pytest.mark.parametrize("closed", ["venv", "venv/bin"])
def test_a_dry_run_install_says_it_cannot_see_into_a_closed_venv(open_box, closed):
    box = open_box
    box.file("opt/lynceus/.venv/bin/pip").chmod(0o755)
    box.user(uid=65534)
    folder = box.root / "opt/lynceus" / closed.replace("venv", ".venv")
    folder.chmod(0o000)
    try:
        r = _as_outsider(box)("--system", "--dry-run", script=box.install_sh)
    finally:
        folder.chmod(0o755)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "if it has bin/pip" in r.stdout
    assert "Creating venv" not in r.stdout


@_needs_root
@pytest.mark.parametrize("pip", ["closed to others", "a link into a closed folder"])
def test_a_dry_run_does_not_guess_about_a_pip_it_cannot_run(open_box, pip):
    box = open_box
    path = box.file("opt/lynceus/.venv/bin/pip")
    if pip == "closed to others":
        path.chmod(0o700)
    else:
        (box.tmp / "closed").mkdir(mode=0o700)
        path.unlink()
        path.symlink_to(box.tmp / "closed/pip")
    box.user(uid=65534)
    r = _as_outsider(box)("--system", "--dry-run", script=box.install_sh)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Cannot tell whether" in r.stdout
    assert "A real run reuses a venv that has it, and otherwise rebuilds it." in r.stdout
    assert "has no bin/pip" not in r.stdout and "rm -rf" not in r.stdout


@pytest.mark.parametrize("action", ["install", "uninstall"])
@pytest.mark.parametrize(
    "parent", ["opt", "etc/systemd/system", "var/lib", "etc/systemd", "usr/local", "var"]
)
def test_a_dry_run_names_a_closed_parent_folder(open_box, parent, action):
    box = open_box
    box.install()
    box.user(uid=65534)
    folder = box.root / parent
    folder.chmod(0o000)
    try:
        args = ("--system",) if action == "install" else ("--uninstall", "--system", "--purge")
        r = _as_outsider(box)(*args, "--dry-run", script=box.install_sh)
    finally:
        folder.chmod(0o755)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"Cannot see inside {folder}, so this plan may leave out what is there." in r.stdout
    assert "Installing fresh" not in r.stdout
    if parent == "opt":
        assert "Creating venv" not in r.stdout
        venv = box.root / "opt/lynceus/.venv"
        assert (f"A real run removes {venv}" in r.stdout) == (action == "uninstall")


def test_the_wrapper_says_it_cannot_see_into_a_closed_opt(open_box):
    box = open_box
    box.install()
    box.user(uid=65534)
    (box.root / "opt").chmod(0o000)
    try:
        r = _as_outsider(box)("--dry-run", script=box.uninstall_sh)
    finally:
        (box.root / "opt").chmod(0o755)
    assert r.returncode == 2, r.stdout + r.stderr
    assert f"Cannot see inside {box.root}/opt, so" in r.stderr


def test_a_dry_run_says_when_proc_hides_other_accounts(open_box):
    box = open_box
    box.install()
    box.user(uid=65534)
    (box.root / "proc/1/status").chmod(0o000)
    r = _as_outsider(box)("--uninstall", "--system", "--dry-run", script=box.install_sh)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "/proc hides the processes of other accounts" in r.stdout
    (box.root / "proc/1/status").chmod(0o644)
    r = _as_outsider(box)("--uninstall", "--system", "--dry-run", script=box.install_sh)
    assert "/proc hides" not in r.stdout


# ---- the data folder is closed from the start -------------------------------


def test_a_new_data_folder_is_never_open(box):
    _installable(box)
    seen = box.tmp / "mode-when-made"
    _stub(
        box.bin / "mkdir",
        f'{shutil.which("mkdir")} "$@" || exit\n'
        f'[[ "${{!#}}" != */var/lib/lynceus ]] || stat -c %a "${{!#}}" > "{seen}"\n',
    )
    old = os.umask(0)
    try:
        r = _install(box)
    finally:
        os.umask(old)
    assert r.returncode == 0, r.stdout + r.stderr
    assert seen.read_text() == "750\n"


@pytest.mark.parametrize("umask", [0o000, 0o022, 0o077, 0o777], ids=oct)
def test_the_callers_umask_does_not_decide_the_modes(box, umask):
    _installable(box)
    old = os.umask(umask)
    try:
        r = _install(box)
    finally:
        os.umask(old)
    assert r.returncode == 0, r.stdout + r.stderr
    for path in ("opt/lynceus", "opt/lynceus/.venv", "opt/lynceus/.venv/bin", "var/log/lynceus"):
        assert _mode(box, path) == 0o755, path
    assert _mode(box) == 0o750


# ---- a start file that changes IFS ------------------------------------------


@pytest.mark.parametrize("script", ["install.sh", "uninstall.sh"])
def test_a_start_file_that_changes_ifs_does_no_harm(box, script):
    box.install()
    box.pgrep("4242\\n4343\\n", 0)
    startup = box.tmp / "startup.sh"
    startup.write_text("IFS=:\nrm() { :; }\n")
    args = ("--system", "--purge")
    if script == "install.sh":
        args = ("--uninstall", *args)
    path = getattr(box, script.replace(".", "_"))
    r = box.run(*args, script=path, env_extra={"BASH_ENV": str(startup)})
    assert "still running: 4242 (lynceus), 4343 (lynceus)." in r.stderr, r.stdout + r.stderr
    box.pgrep()
    r = box.run(*args, script=path, env_extra={"BASH_ENV": str(startup)})
    assert r.returncode == 0, r.stdout + r.stderr
    assert not box.exists(_DATA)


def test_the_security_notes_checkpoint_runs_as_the_service_account():
    text = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "  sudo -u lynceus sqlite3 /var/lib/lynceus/lynceus.db " in text


# ---- what the caller's environment can give --------------------------------


@_needs_root
@pytest.mark.parametrize("script", ["install.sh", "uninstall.sh"])
def test_a_uid_in_the_environment_does_not_let_root_on(open_box, script):
    box = open_box
    home = _another_home(box, "dot")
    before = box.snapshot()
    start = () if script == "uninstall.sh" else ("--uninstall",)
    r = box.run(*start, "--user", "--purge", script=box.install_sh.parent / script,
                env_extra={"HOME": home, "EUID": "1000", "UID": "1000"})
    assert r.returncode == 2, r.stdout + r.stderr
    assert box.snapshot() == before


@_needs_root
@pytest.mark.parametrize("script", ["install.sh", "uninstall.sh"])
def test_a_uid_in_the_environment_does_not_stop_an_account(open_box, script):
    box = open_box
    box.roots_home(box.tmp / "root-home")
    box.user_install()
    _give(box.tmp / "home")
    start = () if script == "uninstall.sh" else ("--uninstall",)
    r = _as_account(box, *start, "--user", script=box.install_sh.parent / script,
                    env_extra={"EUID": "0", "UID": "0"})
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (box.tmp / "home/.local/share/lynceus/.venv").exists()


@pytest.mark.parametrize(("uid", "given", "code"), [(0, "1000", 2), (1000, "0", 0)],
                         ids=["root", "account"])
def test_a_uid_in_the_environment_does_not_decide_the_sudo_refusal(box, uid, given, code):
    _installable(box).user(uid=uid)
    r = box.run("--user", script=box.install_sh, env_extra={"EUID": given, "UID": given})
    assert r.returncode == code, r.stdout + r.stderr
    assert ("Refusing to install --user under sudo" in r.stderr) is (code == 2)


def _own_names() -> list[str]:
    """Every variable the two scripts read, and the shell's own that would
    change what they do."""
    found = {"BASH_SOURCE", "UID", "EUID"}
    found |= {"IFS", "CDPATH", "GLOBIGNORE", "FUNCNEST", "POSIXLY_CORRECT"}
    for script in ("install.sh", "uninstall.sh"):
        text = (REPO_ROOT / script).read_text(encoding="utf-8")
        found |= set(re.findall(r"\$\{?[#!]?([A-Za-z_]\w*)", text))
    # The two left to the caller on purpose.
    return sorted(found - {"HOME", "PATH"})


_SCENARIOS = {
    "system install": ("install.sh", ["--system"], 0),
    "system dry run": ("install.sh", ["--uninstall", "--system", "--purge", "--dry-run"], 0),
    "system purge": ("install.sh", ["--uninstall", "--system", "--purge"], 0),
    "wrapper": ("uninstall.sh", ["--system", "--purge"], 0),
    "wrapper finds it": ("uninstall.sh", ["--purge"], 0),
    "user install": ("install.sh", ["--user"], 1000),
    "user purge": ("install.sh", ["--uninstall", "--user", "--purge"], 1000),
}


def _outcome(base: Path, scenario: str, env: dict) -> tuple:
    """Exit code, output and what is left, with the sandbox's own path removed.
    The script is started by a relative path, as CDPATH only acts on those."""
    base.mkdir()
    script, args, uid = _SCENARIOS[scenario]
    box = _installable(_Sandbox(base))
    box.user(uid=uid)
    if uid:
        box.user_install()
    else:
        box.install()
        box.file("opt/lynceus/notes")  # so that the prefix is not empty
    decoy = base / "decoy/repo"
    decoy.mkdir(parents=True)
    env = {key: value.replace("DECOY", str(decoy.parent)) for key, value in env.items()}
    r = box.run(*args, script=f"repo/{script}", cwd=base, env_extra=env)
    # With extdebug every bash says that it has no debugger to start.
    stderr = "".join(
        line for line in r.stderr.splitlines(keepends=True)
        if "bashdb" not in line and "cannot start debugger" not in line
    )
    left = sorted(
        str(p.relative_to(base)) for p in base.rglob("*")
        if p.parts[len(base.parts)] in ("root", "home")
    )
    return (r.returncode, r.stdout.replace(str(base), "."), stderr.replace(str(base), "."), left)


def _every_shopt() -> str:
    """Every option BASHOPTS can carry. None of them makes bash do nothing."""
    listed = subprocess.run(
        ["bash", "-c", "shopt"], capture_output=True, text=True, timeout=15, check=True
    ).stdout
    return ":".join(line.split()[0] for line in listed.splitlines())


@pytest.mark.parametrize("options", ["", _every_shopt()], ids=["", "every-shopt"])
@pytest.mark.parametrize("value", ["1", "/nonexistent", "*"])
@pytest.mark.parametrize("scenario", _SCENARIOS)
def test_variables_from_the_environment_change_nothing(tmp_path, scenario, value, options):
    env = dict.fromkeys(_own_names(), value)
    env["CDPATH"] = "DECOY"
    if options:
        env["BASHOPTS"] = options
    plain = _outcome(tmp_path / "a", scenario, {})
    assert plain[0] == 0, plain
    assert _outcome(tmp_path / "b", scenario, env) == plain


@pytest.mark.parametrize("written", ["way", "way/./"])
def test_a_link_to_roots_home_that_changes_during_the_run(box, written):
    box.user_install()
    other = box.tmp / "other"
    (other / ".local/share/lynceus/.venv").mkdir(parents=True)
    (other / ".config/lynceus").mkdir(parents=True)
    way = box.tmp / "way"
    way.symlink_to(box.tmp / "home")
    startup = box.tmp / "startup.sh"
    startup.write_text(
        'if [[ "$0" == */install.sh ]]; then\n'
        "    set -T\n"
        f'    from="{way}" to="{other}"\n'
        '    change="ln -sfn"\n'
        """    trap '[[ $BASH_COMMAND != refuse_another_home ]] || $change "$to" "$from"' DEBUG\n"""
        "fi\n"
    )
    r = box.run("--uninstall", "--user", "--purge", script=box.install_sh,
                env_extra={"HOME": f"{box.tmp}/{written}", "BASH_ENV": str(startup)})
    assert r.returncode == 0, r.stdout + r.stderr
    assert way.resolve() == other  # it did change
    assert (other / ".config/lynceus").is_dir()
    assert (other / ".local/share/lynceus/.venv").is_dir()
    assert not (box.tmp / "home/.config/lynceus").exists()


@pytest.mark.parametrize("purge", [[], ["--purge"]], ids=["", "purge"])
@pytest.mark.parametrize("script", ["install.sh", "uninstall.sh"])
def test_roots_home_in_other_letters_is_not_roots_home(box, script, purge):
    box.user_install()  # the sandbox's ROOT_HOME is <tmp>/home
    other = box.tmp / "HOME"
    (other / ".local/share/lynceus/.venv").mkdir(parents=True)
    (other / ".config/lynceus").mkdir(parents=True)
    before = box.snapshot()
    start = () if script == "uninstall.sh" else ("--uninstall",)
    r = box.run(*start, "--user", *purge, script=box.install_sh.parent / script,
                env_extra={"HOME": str(other), "BASHOPTS": "nocasematch"})
    assert r.returncode == 2, r.stdout + r.stderr
    assert box.snapshot() == before


@pytest.mark.parametrize("closed", ["", ".venv", ".venv/bin"], ids=["data", "venv", "bin"])
def test_a_real_user_install_reuses_a_venv_it_cannot_list(open_box, closed):
    box = _installable(open_box)
    venv = box.tmp / "home/.local/share/lynceus/.venv"
    (venv / "bin").mkdir(parents=True)
    _stub(venv / "bin/pip", '[[ "$1" != show ]]\n')
    if os.geteuid() == 0:
        _give(box.tmp / "home", _ACCOUNT)
    folder = venv.parent / closed
    folder.chmod(0o311)  # can be passed through, not listed
    try:
        if os.geteuid() == 0:
            r = _as_account(box, "--user")
        else:
            box.user(uid=os.geteuid())
            r = box.run("--user", script=box.install_sh)
    finally:
        folder.chmod(0o755)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"Reusing existing venv at {venv}" in r.stdout
    assert "Cannot see inside" not in r.stdout and "A real run" not in r.stdout


@pytest.mark.parametrize("script", ["install.sh", "uninstall.sh"])
def test_an_option_in_other_letters_stays_unknown(box, script):
    box.install()
    r = box.run("--SYSTEM", "--DRY-RUN", script=box.install_sh.parent / script,
                env_extra={"BASHOPTS": "nocasematch"})
    assert r.returncode == 2, r.stdout + r.stderr
    assert "Unknown option: --SYSTEM" in r.stderr


# ---- running services keep the old code -------------------------------------

_OLD_CODE = "Lynceus is still running with the files from before this install. To restart it:\n"


def _services(box, daemon: str, ui: str) -> None:
    """The state systemctl prints for each service. "" is a call that fails."""
    _stub(
        box.bin / "systemctl",
        f'echo "systemctl $*" >> "{box.calls}"\n'
        '[[ "$1" == is-active ]] || exit 0\n'
        f'case "$2" in lynceus.service) state="{daemon}" ;; '
        f'lynceus-ui.service) state="{ui}" ;; *) state=active ;; esac\n'
        '[[ -n "$state" ]] && echo "$state"\n'
        '[[ "$state" == active ]]\n',
    )


def _restarts(box) -> list[str]:
    return [c for c in box.called() if c.split()[:2] == ["systemctl", "restart"]]


@pytest.mark.parametrize(
    ("daemon", "ui", "units"),
    [
        ("active", "active", "lynceus.service lynceus-ui.service"),
        ("active", "inactive", "lynceus.service"),
        ("inactive", "active", "lynceus-ui.service"),
        ("reloading", "failed", "lynceus.service"),
        # Waiting to restart, so it starts with the new code by itself.
        ("activating", "active", "lynceus-ui.service"),
    ],
)
def test_an_update_says_which_running_services_need_a_restart(box, daemon, ui, units):
    _installable(box)
    _services(box, daemon, ui)
    r = _install(box)
    assert r.returncode == 0, r.stdout + r.stderr
    message = f"{_OLD_CODE}    sudo systemctl restart {units}\n"
    assert f"System install complete.\n\n{message}\nNext steps:\n" in r.stdout
    assert _restarts(box) == []


@pytest.mark.parametrize("state", ["inactive", "failed", "activating", ""])
def test_no_restart_message_when_no_service_is_running(box, state):
    """``""`` is ``is-active`` failing with nothing printed."""
    _installable(box)
    _services(box, state, state)
    r = _install(box)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "System install complete.\n\nNext steps:\n" in r.stdout
    assert "systemctl restart" not in r.stdout
    assert "systemctl is-active lynceus.service" in box.called()
    assert _restarts(box) == []


@pytest.mark.parametrize("args", [("--system", "--dry-run"), ("--user",)])
def test_dry_run_and_user_installs_do_not_ask_about_services(box, args):
    _installable(box)
    _services(box, "active", "active")
    if args == ("--user",):
        box.user(uid=1000)
    r = box.run(*args, script=box.install_sh)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _OLD_CODE not in r.stdout
    assert [c for c in box.called() if c.startswith("systemctl")] == []


# ---- a venv that is not root's is built again ------------------------------
#
# Up to 1.5.1 a --system install gave /opt/lynceus to the service account, so
# root must not run anything from a venv it left behind. Without root a test
# gets that state with box.nothing_is_roots().

_VENV = "opt/lynceus/.venv"
_OLD = "opt/lynceus/.venv.being-replaced"
_TRASH = "opt/lynceus/.venv.replaced"
_MARK = ".built-by-root"
_ONCE = "did not finish, or from Lynceus 1.6.0 or older"
_BLEAK = "The old venv has bleak, which the Bluetooth bridge needs"
_BACK = "The update did not finish. The old venv is back at"


def _old_venv(box, new_pip: str = "") -> Path:
    """An installed venv whose pip leaves a mark when it is run. The venv built
    after it has a pip that runs ``new_pip`` first."""
    _installable(box)
    pip = box.tmp / "new-pip"
    _new_pip(box, new_pip)
    _python(box, f'cp "{pip}" "$venv/bin/pip"\n')
    venv = box.root / _VENV
    box.file(f"{_VENV}/lib/by-hand.py")
    box.file(f"{_VENV}/pyvenv.cfg", "old")
    box.file(f"{_VENV}/{_MARK}", "")  # finished by this installer, so reused
    (venv / "bin").mkdir()
    _stub(venv / "bin/pip", f'echo "$*" >> "{box.tmp}/old-pip-ran"\n[[ "$1" != show ]]\n')
    (venv / "lib64").symlink_to("lib")
    return venv


def _new_pip(box, body: str = "") -> None:
    _stub(box.tmp / "new-pip", f'{body}\n[[ "$1" != show ]]\n')


def _tree(folder: Path) -> list:
    return sorted(
        (str(p.relative_to(folder)), p.lstat().st_uid, p.lstat().st_mode,
         p.read_bytes() if p.is_file() and not p.is_symlink() else None)
        for p in folder.rglob("*")
    )


def _real_chown(box) -> None:
    """For a test that runs as root: owners do change. The machine need not
    have a lynceus account, so those two calls are left out."""
    _stub(
        box.bin / "chown",
        'for a in "$@"; do [[ "$a" != *:lynceus ]] || exit 0; done\n'
        f'exec {shutil.which("chown")} "$@"\n',
    )


def _assert_rebuilt(box, r) -> None:
    assert r.returncode == 0, r.stdout + r.stderr
    venv = box.root / _VENV
    assert (venv / "bin/pip").exists()
    assert not (venv / "lib/by-hand.py").exists()
    assert not (box.tmp / "old-pip-ran").exists()
    assert not box.exists(_OLD) and not box.exists(_TRASH)
    assert _AGAIN in r.stdout


@_needs_root
@pytest.mark.parametrize(
    "foreign", ["everything", "one file", "the top folder", "a link"]
)
def test_a_venv_with_anything_not_roots_is_built_again(box, foreign):
    venv = _old_venv(box)
    _real_chown(box)
    prefix = venv.parent
    if foreign == "everything":
        _give(prefix)
    else:
        path = {"one file": venv / "lib/by-hand.py", "the top folder": venv,
                "a link": venv / "lib64"}[foreign]
        os.lchown(path, _ACCOUNT, _ACCOUNT)
    r = _install(box)
    _assert_rebuilt(box, r)
    assert prefix.stat().st_uid == 0


@_needs_root
def test_only_a_foreign_prefix_is_taken_back_and_its_venv_reused(box):
    venv = _old_venv(box)
    _real_chown(box)
    os.chown(venv.parent, _ACCOUNT, _ACCOUNT)
    venv.parent.chmod(0o777)
    r = _install(box)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"Reusing existing venv at {venv}" in r.stdout
    assert venv.parent.stat().st_uid == 0 and stat.S_IMODE(venv.parent.stat().st_mode) == 0o755


def test_a_venv_that_is_all_roots_is_reused(box):
    venv = _old_venv(box)
    r = _install(box)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"Reusing existing venv at {venv}" in r.stdout
    assert (box.tmp / "old-pip-ran").exists() and (venv / "lib/by-hand.py").exists()
    assert not box.exists(_OLD) and not box.exists(_TRASH)


def test_the_prefix_is_closed_before_the_old_venv_is_moved(box):
    venv = _old_venv(box)
    box.nothing_is_roots()
    venv.parent.chmod(0o777)
    _stub(
        box.bin / "mv",
        f'echo "mv $(stat -c %a "{venv.parent}")" >> "{box.calls}"\n'
        f'exec {shutil.which("mv")} "$@"\n',
    )
    _assert_rebuilt(box, _install(box))
    calls = box.called()
    assert calls.index(f"chown root:root {venv.parent}") < calls.index("mv 755")
    assert "mv 777" not in calls


@pytest.mark.parametrize(
    ("stop", "code"),
    [("exit 1", 1), ('kill -TERM "$PPID"', 143), ('kill -INT "$PPID"', 130),
     ('kill -HUP "$PPID"', 129), ('kill -PIPE "$PPID"', 141)],
    ids=["pip fails", "TERM", "INT", "HUP", "PIPE"],
)
def test_a_stopped_rebuild_puts_the_old_venv_back(box, stop, code):
    venv = _old_venv(box, f'[[ "$1" != install ]] || {{ {stop}; }}')
    box.nothing_is_roots()
    before = _tree(venv)
    r = _install(box)
    assert r.returncode == code, r.stdout + r.stderr
    assert _BACK in r.stderr
    assert _tree(venv) == before
    assert not box.exists(_OLD) and not box.exists(_TRASH)
    assert not (box.tmp / "old-pip-ran").exists()
    assert not box.exists("usr/local/bin/lynceus")


@pytest.mark.parametrize("then", ["succeeds", "fails"])
def test_the_run_after_a_killed_rebuild_ends_well(box, then):
    venv = _old_venv(box, 'kill -KILL "$PPID"')
    box.nothing_is_roots()
    before = _tree(venv)
    assert _install(box).returncode != 0
    assert _tree(box.root / _OLD) == before  # nothing ran to put it back
    assert (venv / "bin/pip").exists()
    if then == "succeeds":
        _new_pip(box)
        _assert_rebuilt(box, _install(box))
    else:
        _new_pip(box, "exit 1")
        r = _install(box)
        assert r.returncode != 0
        assert _tree(venv) == before  # the old one, not the unfinished one
        assert not box.exists(_OLD)


def test_a_killed_run_between_the_move_and_the_build_is_picked_up(box):
    venv = _old_venv(box, "exit 1")
    box.nothing_is_roots()
    before = _tree(venv)
    venv.rename(box.root / _OLD)
    box.file(f"{_TRASH}/left")
    assert _install(box).returncode != 0
    assert _tree(venv) == before
    assert not box.exists(_OLD) and not box.exists(_TRASH)


@pytest.mark.parametrize("dry", [[], ["--dry-run"]], ids=["", "dry"])
@pytest.mark.parametrize("linked", ["venv", "prefix"])
def test_a_link_to_what_is_not_roots_stops_before_any_change(box, linked, dry):
    _installable(box).nothing_is_roots()
    real = box.tmp / "real"
    real.mkdir()
    venv = _linked_venv(box, linked, real)
    (venv / "bin").mkdir(parents=True)
    _stub(venv / "bin/pip", f'echo "$*" >> "{box.tmp}/old-pip-ran"\n')
    before = box.snapshot()
    r = _install(box, *dry)
    said = r.stdout if dry else r.stderr
    link = box.root / "opt/lynceus" / (".venv" if linked == "venv" else "")
    assert r.returncode == (0 if dry else 1), r.stdout + r.stderr
    assert f"Remove the link {str(link).rstrip('/')}, then run this again." in said
    assert box.snapshot() == before
    assert not box.called()
    assert not (box.tmp / "old-pip-ran").exists()
    if dry:
        assert r.stdout.endswith("A real run stops here.\n"), r.stdout


@pytest.mark.parametrize("before", [True, False], ids=["swapped", "new"])
def test_a_link_made_just_before_the_prefix_is_closed_is_not_followed(box, before):
    """The account can write to the prefix until root has taken it back."""
    _installable(box).nothing_is_roots()
    real = box.tmp / "real"
    (real / "bin").mkdir(parents=True)
    _stub(real / "bin/pip", f'echo "$*" >> "{box.tmp}/old-pip-ran"\n[[ "$1" != show ]]\n')
    venv = box.root / _VENV
    if before:
        box.file(f"{_VENV}/bin/pip").chmod(0o755)
    else:
        venv.parent.mkdir()
    _stub(
        box.bin / "chown",
        f'if [[ "$*" == "root:root {venv.parent}" && ! -L "{venv}" ]]; then\n'
        f'    [[ ! -e "{venv}" ]] || {shutil.which("mv")} "{venv}" "{venv.parent}/aside"\n'
        f'    ln -s "{real}" "{venv}"\nfi\n',
    )
    r = _install(box)
    assert r.returncode == 1, r.stdout + r.stderr
    assert f"Remove the link {venv}, then run this again." in r.stderr
    assert "Nothing was changed." not in r.stderr
    assert not (box.tmp / "old-pip-ran").exists()


@_needs_root
@pytest.mark.parametrize("foreign", ["the link", "a file behind it"])
def test_a_venv_link_is_followed_only_while_all_of_it_is_roots(box, foreign):
    _installable(box)
    real = box.tmp / "real"
    real.mkdir()
    venv = _linked_venv(box, "venv", real)
    (venv / "bin").mkdir(parents=True)
    _stub(venv / "bin/pip", f'echo "$*" >> "{box.tmp}/old-pip-ran"\n')
    link = box.root / _VENV
    os.lchown(link if foreign == "the link" else venv / "bin/pip", _ACCOUNT, _ACCOUNT)
    r = _install(box)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "Nothing was changed." in r.stderr
    assert link.is_symlink() and not (box.tmp / "old-pip-ran").exists()


@pytest.mark.parametrize("leftover", [False, True], ids=["", "leftover"])
def test_a_dry_run_says_the_venv_is_built_again(box, leftover):
    venv = _old_venv(box)
    box.nothing_is_roots()
    if leftover:
        venv.rename(box.root / _OLD)
    before = box.snapshot()
    r = _install(box, "--dry-run")
    assert r.returncode == 0, r.stdout + r.stderr
    assert box.snapshot() == before
    assert not (box.tmp / "old-pip-ran").exists()
    assert _AGAIN in r.stdout
    assert f"DRY-RUN: mv -T -- {venv} {box.root / _OLD}\n" in r.stdout
    assert f"DRY-RUN: python3 -I -m venv {venv}\n" in r.stdout
    assert "Reusing" not in r.stdout
    assert "old 'lynceus' distribution" not in r.stdout
    assert (f"A real run first puts {box.root / _OLD} back" in r.stdout) is leftover


@_needs_root
@pytest.mark.parametrize("linked", [False, True], ids=["", "linked prefix"])
@pytest.mark.parametrize("closed", ["lib", ""], ids=["a folder inside", "the venv"])
def test_a_dry_run_that_cannot_see_all_of_the_venv_says_so(open_box, closed, linked):
    box = open_box
    prefix = box.root / "opt/lynceus"
    if linked:
        (box.tmp / "real").mkdir()
        prefix.symlink_to(box.tmp / "real")
    box.file(f"{_VENV}/bin/pip").chmod(0o755)
    folder = box.root / _VENV / closed
    folder.mkdir(exist_ok=True)
    box.user(uid=65534)
    folder.chmod(0o700)
    r = _as_outsider(box)("--system", "--dry-run", script=box.install_sh)
    assert r.returncode == 0, r.stdout + r.stderr
    if linked:
        assert f"Cannot see all of what {prefix} points to." in r.stdout
    else:
        assert "A real run builds a new venv if it is from 1.6.0 or older, or" in r.stdout


def test_a_user_install_reuses_its_venv_whoever_owns_it(box):
    _installable(box).user(uid=1000)
    box.nothing_is_roots()
    pip = box.tmp / "home/.local/share/lynceus/.venv/bin/pip"
    pip.parent.mkdir(parents=True)
    _stub(pip, '[[ "$1" != show ]]\n')
    r = box.run("--user", script=box.install_sh)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Reusing existing venv" in r.stdout


@pytest.mark.parametrize("dry", [[], ["--dry-run"]], ids=["", "dry"])
@pytest.mark.parametrize("purge", [[], ["--purge"]], ids=["", "purge"])
def test_uninstall_removes_what_a_stopped_update_left(box, purge, dry):
    box.install()
    box.file(f"{_OLD}/bin/pip")
    box.file(f"{_TRASH}/bin/pip")
    r = box.run(*purge, *dry)
    assert r.returncode == 0, r.stdout + r.stderr
    for left in (_VENV, _OLD, _TRASH):
        assert box.exists(left) is bool(dry), left
    assert "it is not empty" not in r.stdout
    if purge and not dry:
        assert not box.exists("opt/lynceus")


# ---- what the account could still do to the new venv -----------------------


def _default_acl(folder: Path, name: str = "system.posix_acl_default") -> None:
    """As ``setfacl -d -m u:<account>:rwx``, packed as the kernel keeps it."""
    nobody = 0xFFFFFFFF
    entries = [(0x01, 7, nobody), (0x02, 7, _ACCOUNT), (0x04, 5, nobody),
               (0x10, 7, nobody), (0x20, 5, nobody)]
    value = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)
    try:
        os.setxattr(folder, name, value)
    except OSError as error:
        if error.errno != errno.ENOTSUP:
            raise
        pytest.skip("this filesystem takes no ACLs")


def _acls(path: Path) -> list[str]:
    return [name for name in os.listxattr(path) if name.startswith("system.posix_acl")]


@pytest.mark.parametrize("linked", [False, True], ids=["", "linked prefix"])
def test_the_prefix_loses_its_default_acl_before_the_venv_is_built(box, linked):
    prefix = box.root / "opt/lynceus"
    if linked:
        (box.tmp / "real").mkdir()
        prefix.symlink_to(box.tmp / "real")
        _installable(box)
    else:
        _old_venv(box)
        box.nothing_is_roots()
    _default_acl(prefix)
    r = _install(box)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not _acls(prefix)
    venv = prefix / ".venv"
    assert (venv / "built").read_text() == "new\n"
    for path in (venv, *venv.rglob("*")):
        if not path.is_symlink():
            assert not _acls(path), path
            assert not path.stat().st_mode & 0o022, path


def test_a_dry_run_leaves_the_default_acl_and_says_so(box):
    venv = _old_venv(box)
    box.nothing_is_roots()
    _default_acl(venv.parent)
    stub = box.bin / "python3"
    stub.write_text(stub.read_text().replace("\n", f'\necho "python3 $*" >> "{box.calls}"\n', 1))
    r = _install(box, "--dry-run")
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"A real run removes ACLs of {venv.parent} that could let" in r.stdout
    assert _acls(venv.parent)
    assert not [call for call in box.called() if "removexattr" in call]


def test_a_default_acl_that_cannot_be_removed_stops_the_run(box):
    venv = _old_venv(box)
    box.nothing_is_roots()
    before = _tree(venv)
    # The real code, pointed at a path that is not there.
    _python(box, "", f'[[ "$3" != *removexattr* ]] || '
                     f'exec "{sys.executable}" -I -c "$3" "{box.tmp}/gone" "${{@:5}}"\n')
    r = _install(box)
    assert r.returncode == 1, r.stdout + r.stderr
    assert f"Could not remove the ACLs of {venv.parent}" in r.stderr
    assert _tree(venv) == before and not box.exists(_OLD)


@_needs_root
def test_the_account_cannot_write_into_the_new_venv(open_box):
    box = open_box
    venv = _old_venv(box)
    _real_chown(box)
    _give(venv.parent)
    _default_acl(venv.parent)

    def account_writes(path: Path) -> bool:
        return subprocess.run(
            [shutil.which("touch"), str(path)], user=_ACCOUNT, group=_ACCOUNT,
            extra_groups=[], capture_output=True,
        ).returncode == 0

    probe = venv.parent / "probe"
    probe.mkdir()
    assert account_writes(probe / "x")  # the ACL does give it write access
    shutil.rmtree(probe)
    _assert_rebuilt(box, _install(box))
    made = [venv, *(p for p in venv.rglob("*") if not p.is_symlink())]
    assert venv / "built" in made
    for path in made:
        assert not account_writes(path / "planted" if path.is_dir() else path), path


def test_python_files_where_it_is_started_are_not_run(box):
    _installable(box)
    # The real python for both checks before the install, -I or not.
    _stub(
        box.bin / "python3",
        '[[ "$1" != -c && "$2" != -c && "${@: -1}" != --help ]] '
        f'|| exec "{sys.executable}" "$@"\n'
        'mkdir -p "${@: -1}/bin"\n'
        'printf \'#!/usr/bin/env bash\\nexec "%s" "%s" "$@"\\n\' '
        f'"{sys.executable}" "{box.tmp}/pip.py" > "${{@: -1}}/bin/pip"\n'
        'chmod 0755 "${@: -1}/bin/pip"\n',
    )
    planted, ran = box.tmp / "planted", box.tmp / "planted-ran"
    planted.mkdir()
    for name in ("venv.py", "runpy.py", "sitecustomize.py"):
        (planted / name).write_text(f"open({str(ran)!r}, 'a').write({name!r})\n")
    # As a real pip: a python script, started without -I.
    (box.tmp / "pip.py").write_text("import sys; sys.exit('show' in sys.argv)\n")
    r = _install(box, cwd=planted, env_extra={"PYTHONPATH": str(planted)})
    assert r.returncode == 0, r.stdout + r.stderr
    assert (box.root / _VENV / "bin/pip").exists()
    assert not ran.exists(), ran.read_text()


@pytest.mark.parametrize("mode", [0o664, 0o646], ids=oct)
def test_a_venv_others_may_write_to_is_built_again(box, mode):
    venv = _old_venv(box)
    (venv / "lib/by-hand.py").chmod(mode)
    _assert_rebuilt(box, _install(box))


@pytest.mark.parametrize("mode", [0o2775, 0o757], ids=oct)
def test_a_linked_prefix_others_may_write_to_stops_the_run(box, mode):
    _installable(box)
    real = box.tmp / "real"
    real.mkdir()
    venv = _linked_venv(box, "prefix", real)
    venv.mkdir()
    real.chmod(mode)
    before = box.snapshot()
    r = _install(box)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "not all of it is root's alone" in r.stderr
    assert box.snapshot() == before


@_needs_root
def test_a_linked_prefix_whose_folder_alone_is_the_accounts_stops_the_run(box):
    _installable(box)
    real = box.tmp / "real"
    real.mkdir()
    venv = _linked_venv(box, "prefix", real)
    venv.mkdir()
    os.chown(real, _ACCOUNT, _ACCOUNT)
    before = box.snapshot()
    r = _install(box)
    assert r.returncode == 1, r.stdout + r.stderr
    assert f"Remove the link {box.root / 'opt/lynceus'}, then run this again." in r.stderr
    assert box.snapshot() == before


# ---- a removal that fails, and the order of the last steps ------------------

_STOP_ALL = "Stop the lynceus services and every other program of the lynceus account"


@pytest.mark.parametrize("where", ["left over", "putting back", "at the end"])
def test_an_old_venv_that_cannot_be_removed_stops_with_what_to_do(box, where):
    venv = _old_venv(box)
    box.nothing_is_roots()
    if where == "left over":
        box.file(f"{_TRASH}/left")
        box.fail_on("rm", _TRASH)
    elif where == "putting back":
        venv.rename(box.root / _OLD)
        box.file(f"{_VENV}/unfinished")
        box.fail_on("rm", _VENV)
    else:
        box.fail_on("rm", _TRASH)
    r = _install(box)
    assert r.returncode == 1, r.stdout + r.stderr
    assert _STOP_ALL in r.stderr
    assert "install complete" not in r.stdout
    if where == "putting back":
        assert box.exists(_OLD)
    if where == "at the end":
        assert _BACK not in r.stderr
        assert box.exists(_TRASH) and not (venv / "lib/by-hand.py").exists()


def _logged(box, name: str, first: str = "") -> None:
    """A ``name`` that notes the call, runs ``first`` and then the real one."""
    _stub(
        box.bin / name,
        f'echo "{name} $*" >> "{box.calls}"\n{first}\nexec {shutil.which(name)} "$@"\n',
    )


def test_sync_runs_before_the_old_venv_is_renamed(box):
    venv = _old_venv(box)
    box.nothing_is_roots()
    _logged(box, "mv")
    _assert_rebuilt(box, _install(box))
    calls = box.called()
    old, trash = box.root / _OLD, box.root / _TRASH
    assert calls.index("sync") < calls.index(f"mv -T -- {old} {trash}")
    # chown -R must not make an old venv look like root's.
    assert calls.index(f"mv -T -- {old} {trash}") < calls.index(f"chown -R root:root {venv.parent}")


def test_a_dry_run_lists_the_sync(box):
    _old_venv(box)
    box.nothing_is_roots()
    r = _install(box, "--dry-run")
    assert "DRY-RUN: sync\nDRY-RUN: mv -T -- " in r.stdout, r.stdout


def test_a_kill_while_the_old_venv_is_deleted_keeps_the_new_one(box):
    venv = _old_venv(box)
    script = box.install_sh.read_text()
    box.nothing_is_roots()
    _stub(
        box.bin / "rm",
        f'[[ "${{!#}}" != "{box.root / _TRASH}" ]] || {{ kill -KILL "$PPID"; exit 1; }}\n'
        f'exec {shutil.which("rm")} "$@"\n',
    )
    assert _install(box).returncode != 0
    assert box.exists(_TRASH) and not (venv / "lib/by-hand.py").exists()
    box.install_sh.write_text(script)  # the new venv is root's
    box.fail_on()
    r = _install(box)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"Reusing existing venv at {venv}" in r.stdout
    assert not (venv / "lib/by-hand.py").exists()
    assert not box.exists(_TRASH) and not box.exists(_OLD)


def test_a_second_signal_does_not_stop_the_old_venv_going_back(box):
    failed = box.tmp / "pip-failed"
    venv = _old_venv(box, f'[[ "$1" != install ]] || {{ : > "{failed}"; exit 1; }}')
    box.nothing_is_roots()
    before = _tree(venv)
    for name in ("rm", "mv"):
        _logged(box, name, f'[[ ! -e "{failed}" ]] || kill -TERM "$PPID"')
    r = _install(box)
    assert r.returncode == 1, r.stdout + r.stderr
    assert _BACK in r.stderr
    assert _tree(venv) == before and not box.exists(_OLD)


def test_a_link_planted_at_the_old_venv_name_is_removed_not_followed(box):
    venv = _old_venv(box)
    outside = box.tmp / "outside"
    outside.mkdir()
    (outside / "keep").write_text("keep")
    (box.root / _OLD).symlink_to(outside)
    r = _install(box)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not box.exists(_OLD)
    assert (outside / "keep").read_text() == "keep"
    assert not venv.is_symlink() and (venv / "lib/by-hand.py").exists()


# ---- mounts, modes and ACLs the account may have left ------------------------


def _mount(box, at: str, user_id: int = 1000, kind: str = "fuse.bindfs") -> None:
    box.file(
        "proc/self/mountinfo",
        "29 1 259:2 / / rw,relatime shared:1 - ext4 /dev/x rw,user_id=1000\n"
        f"99 29 0:71 / {at} rw,nosuid,nodev shared:9 - {kind} bindfs "
        f"rw,user_id={user_id},group_id=1000,allow_other\n",
    )


@pytest.mark.parametrize("dry", [[], ["--dry-run"]], ids=["", "dry"])
@pytest.mark.parametrize("at", ["", "/.venv", "/.venv/lib"], ids=["prefix", "venv", "inside"])
def test_another_accounts_mount_stops_the_run(box, at, dry):
    venv = _old_venv(box)
    _mount(box, f"{venv.parent}{at}")
    before = box.snapshot()
    r = _install(box, *dry)
    assert r.returncode == (0 if dry else 1), r.stdout + r.stderr
    assert f"sudo umount {venv.parent}{at}" in (r.stdout if dry else r.stderr)
    assert box.snapshot() == before
    assert not box.called() and not (box.tmp / "old-pip-ran").exists()


def test_another_accounts_mount_behind_a_link_stops_the_run(box):
    _installable(box)
    real = box.tmp / "a folder"
    real.mkdir()
    _linked_venv(box, "venv", real).mkdir()
    _mount(box, str(real / "venv/lib").replace(" ", r"\040"))
    r = _install(box)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "sudo umount " in r.stderr and "lib" in r.stderr


def test_a_mount_made_after_the_first_look_stops_the_run(box):
    """The account owns the old venv until it is moved, so it can mount there."""
    venv = _old_venv(box)
    _mount(box, str(venv))
    info = box.root / "proc/self/mountinfo"
    info.rename(box.tmp / "later")
    _stub(
        box.bin / "find",
        f'[[ "$2" != "{venv}" ]] || cp "{box.tmp}/later" "{info}"\n'
        f'exec {shutil.which("find")} "$@"\n',
    )
    r = _install(box)
    assert r.returncode == 1, r.stdout + r.stderr
    assert f"sudo umount {venv}" in r.stderr
    assert not (box.tmp / "old-pip-ran").exists()


@pytest.mark.parametrize("other", ["root's", "a neighbour", "not fuse"])
def test_other_mounts_do_not_stop_the_run(box, other):
    venv = _old_venv(box)
    if other == "root's":
        _mount(box, str(venv), user_id=0)
    elif other == "a neighbour":
        _mount(box, f"{venv.parent}-other")
    else:
        _mount(box, str(venv), kind="ext4")
    r = _install(box)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize("fails", [False, True], ids=["", "pip fails"])
@pytest.mark.parametrize("mode", [0o700, 0o750, 0o777], ids=oct)
def test_the_service_account_can_enter_the_prefix(box, mode, fails):
    venv = _old_venv(box, '[[ "$1" != install ]] || exit 1' if fails else "")
    box.nothing_is_roots()
    venv.parent.chmod(mode)
    r = _install(box)
    assert r.returncode == int(fails), r.stdout + r.stderr
    assert stat.S_IMODE(venv.parent.stat().st_mode) == 0o755


def test_the_prefix_loses_its_access_acl(box):
    venv = _old_venv(box)
    box.nothing_is_roots()
    _default_acl(venv.parent, "system.posix_acl_access")
    assert _acls(venv.parent)
    _assert_rebuilt(box, _install(box))
    assert not _acls(venv.parent)
    assert stat.S_IMODE(venv.parent.stat().st_mode) == 0o755


def test_a_python_that_makes_group_writable_files_does_not_rebuild_each_time(box):
    _installable(box)
    _python(
        box,
        'printf \'#!/usr/bin/env bash\\n[[ "$1" != show ]]\\n\' > "$venv/bin/pip"\n'
        'chmod 0755 "$venv/bin/pip"\necho x > "$venv/bin/activate"\n'
        'chmod 0664 "$venv/bin/activate"\n',
    )
    assert _install(box).returncode == 0
    r = _install(box)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Reusing existing venv" in r.stdout


@pytest.mark.parametrize("linked", ["", "venv", "prefix"])
def test_a_venv_that_cannot_be_looked_through_is_not_trusted(box, linked):
    if linked:
        _installable(box)
        (box.tmp / "real").mkdir()
        _linked_venv(box, linked, box.tmp / "real").mkdir()
    else:
        _old_venv(box)
    _stub(box.bin / "find", "exit 1\n")
    r = _install(box)
    if linked:
        assert r.returncode == 1, r.stdout + r.stderr
        assert "Nothing was changed." in r.stderr
    else:
        _assert_rebuilt(box, r)


# ---- a venv from 1.6.0 or older, and bleak --------------------------------


def test_a_venv_without_the_mark_is_built_again_once(box):
    venv = _old_venv(box)
    (venv / _MARK).unlink()
    r = _install(box)
    _assert_rebuilt(box, r)
    assert _ONCE in r.stdout and "root's alone" not in r.stdout
    assert (venv / _MARK).read_bytes() == b""
    r = _install(box)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"Reusing existing venv at {venv}" in r.stdout and _ONCE not in r.stdout


@pytest.mark.parametrize("marked", [True, False], ids=["marked", "no mark"])
@pytest.mark.parametrize("leftover", [False, True], ids=["", "leftover"])
def test_a_dry_run_says_whether_the_venv_is_from_1_6_0(box, leftover, marked):
    venv = _old_venv(box)
    if not marked:
        (venv / _MARK).unlink()
    if leftover:
        venv.rename(box.root / _OLD)
    before = box.snapshot()
    r = _install(box, "--dry-run")
    assert r.returncode == 0, r.stdout + r.stderr
    assert box.snapshot() == before and not (box.tmp / "old-pip-ran").exists()
    assert (_ONCE in r.stdout) is not marked
    assert (f"DRY-RUN: mv -T -- {venv} {box.root / _OLD}\n" in r.stdout) is not marked
    assert f"DRY-RUN: touch {venv / _MARK}\n" in r.stdout


def test_a_stopped_first_rebuild_leaves_no_mark_so_the_next_builds_again(box):
    venv = _old_venv(box, '[[ "$1" != install ]] || exit 1')
    (venv / _MARK).unlink()
    before = _tree(venv)
    r = _install(box)
    assert r.returncode == 1 and _BACK in r.stderr, r.stdout + r.stderr
    assert _tree(venv) == before
    _new_pip(box)
    _assert_rebuilt(box, _install(box))


def _add_bleak(venv: Path) -> None:
    (venv / "lib/python3.12/site-packages/bleak").mkdir(parents=True)


@pytest.mark.parametrize("bleak", [True, False], ids=["bleak", "no bleak"])
@pytest.mark.parametrize("why", ["another's", "no mark"])
def test_a_rebuild_installs_bleak_again_if_the_old_venv_had_it(box, why, bleak):
    venv = _old_venv(box, f'echo "pip $*" >> "{box.calls}"')
    if why == "no mark":
        (venv / _MARK).unlink()
    else:
        box.nothing_is_roots()
    if bleak:
        _add_bleak(venv)
    r = _install(box)
    _assert_rebuilt(box, r)
    wanted = f"pip install --upgrade {box.install_sh.parent}" + ("[ble]" if bleak else "")
    assert wanted in box.called(), box.called()
    assert (_BLEAK in r.stdout) is bleak


@pytest.mark.parametrize("leftover", [False, True], ids=["", "leftover"])
def test_a_dry_run_shows_that_bleak_is_installed_again(box, leftover):
    venv = _old_venv(box)
    box.nothing_is_roots()
    _add_bleak(venv)
    if leftover:
        venv.rename(box.root / _OLD)
    r = _install(box, "--dry-run")
    assert r.returncode == 0, r.stdout + r.stderr
    wanted = _quoted(f"{box.install_sh.parent}[ble]")
    assert f"DRY-RUN: {venv}/bin/pip install --upgrade {wanted}\n" in r.stdout
    assert _BLEAK in r.stdout


def test_a_reused_venv_with_bleak_is_left_as_it_is(box):
    venv = _old_venv(box)
    _add_bleak(venv)
    r = _install(box)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"Reusing existing venv at {venv}" in r.stdout and _BLEAK not in r.stdout
    assert (venv / "lib/python3.12/site-packages/bleak").is_dir()
    ran = (box.tmp / "old-pip-ran").read_text().splitlines()
    assert f"install --upgrade {box.install_sh.parent}" in ran and "[ble]" not in "".join(ran)
