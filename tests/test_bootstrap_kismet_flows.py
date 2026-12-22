"""Failure flows of `cli/bootstrap_kismet.py`, driven through the real `main()`.

The five sibling files test the functions one at a time, mostly with their
neighbours stubbed out. This file covers what that leaves: what the operator
sees, and what is left on disk, when a run breaks partway and is run again.

Only the edges of the host are faked: apt, gpg, usermod, the network,
/etc/group and stdin. Prompts, file writes, backups and exit codes are real, and
every file lives under ``tmp_path``.

Permission errors are raised by a fake rather than by ``chmod``, because the
suite may run as root, and root ignores file modes.

Synthetic names only (wlan0, hci0, synth-operator).
"""

from __future__ import annotations

import builtins
import errno
import http.client
import io
import subprocess
from pathlib import Path

import pytest

from lynceus.cli import bootstrap_kismet as bk

OPERATOR = "synth-operator"
OPERATOR_CONF = "# my notes\nhttpd_password=hunter2\n"
WIFI_LINE = "source=wlan0:type=linuxwifi"


class _Stdin:
    """Answers prompts in order. An exception in the list is raised instead,
    which is how Ctrl+C at a prompt reaches ``input()``."""

    def __init__(self, *answers) -> None:
        self.answers = list(answers)

    def readline(self, *_args) -> str:
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer + "\n"


class _Response:
    """What ``urlopen`` returns. ``body`` may be an exception, for a
    connection that opens and then dies during ``read()``."""

    def __init__(self, body) -> None:
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def read(self) -> bytes:
        if isinstance(self.body, BaseException):
            raise self.body
        return self.body


class _Host:
    """A fresh Debian host. Installing the package puts kismet on PATH and
    creates its config directory and group, as the real .deb does."""

    def __init__(self, root: Path) -> None:
        self.keyring = root / "keyrings" / "kismet.gpg"
        self.sources = root / "sources.list.d" / "kismet.list"
        self.conf_dir = root / "etc-kismet"
        self.conf = self.conf_dir / "kismet_site.conf"
        self.group_file: str | OSError = "root:x:0:\n"
        self.kismet_on_path = False
        self.package_ships_binary = True
        self.key_body: bytes | BaseException = b"FAKE-ARMORED-KEY"
        self.downloads = 0
        self.commands: list[str] = []
        #: command -> (exit code, stderr), or an exception to raise
        self.broken: dict[str, tuple[int, bytes] | BaseException] = {}

    def install_kismet(self) -> None:
        self.kismet_on_path = self.package_ships_binary
        self.conf_dir.mkdir(exist_ok=True)
        self.group_file = "root:x:0:\nkismet:x:999:\n"

    def urlopen(self, _url, timeout):
        self.downloads += 1
        return _Response(self.key_body)

    def run(self, cmd, *, check=False, **_kwargs):
        # "apt-get update" / "apt-get install", otherwise the program name.
        name = " ".join(cmd[:2]) if cmd[0] == "apt-get" else cmd[0]
        self.commands.append(name)
        outcome = self.broken.get(name, (0, b""))
        if isinstance(outcome, BaseException):
            raise outcome
        code, stderr = outcome
        if code:
            if check:
                raise subprocess.CalledProcessError(code, cmd, b"", stderr)
            return subprocess.CompletedProcess(cmd, code, b"", stderr)
        if name == "apt-get install":
            self.install_kismet()
        if name == "usermod":
            self.group_file = f"root:x:0:\nkismet:x:999:{OPERATOR}\n"
        return subprocess.CompletedProcess(cmd, 0, b"DEARMORED", b"")

    def which(self, name):
        found = name != "kismet" or self.kismet_on_path
        return f"/usr/bin/{name}" if found else None

    def open(self, path, *args, **kwargs):
        if path != "/etc/group":
            return builtins.open(path, *args, **kwargs)
        if isinstance(self.group_file, OSError):
            raise self.group_file
        return io.StringIO(self.group_file)

    def leftovers(self) -> list[str]:
        """Names in the config directory other than the config itself."""
        return sorted(p.name for p in self.conf_dir.iterdir() if p != self.conf)


@pytest.fixture
def host(monkeypatch, tmp_path) -> _Host:
    h = _Host(tmp_path)
    monkeypatch.setenv("SUDO_USER", OPERATOR)
    monkeypatch.setattr(bk, "_is_root", lambda: True)
    monkeypatch.setattr(bk, "KISMET_KEYRING_PATH", h.keyring)
    monkeypatch.setattr(bk, "KISMET_SOURCES_LIST_PATH", h.sources)
    monkeypatch.setattr(bk, "KISMET_SITE_CONF_DIRS", (h.conf_dir,))
    monkeypatch.setattr(bk, "detect_distro", lambda: ("debian", "bookworm"))
    monkeypatch.setattr(bk, "detect_wifi_monitor_capable", lambda: ["wlan0"])
    monkeypatch.setattr(bk, "detect_bluetooth_interfaces", lambda: ["hci0"])
    monkeypatch.setattr(bk, "describe_interface", lambda iface, kind: "")
    # Both default to real paths (/tmp and /sys); they have their own tests below.
    monkeypatch.setattr(bk, "warn_about_stale_lockfiles", lambda: False)
    monkeypatch.setattr(bk, "warn_about_lingering_kismon_vifs", lambda: False)
    monkeypatch.setattr(bk.subprocess, "run", h.run)
    monkeypatch.setattr(bk.shutil, "which", h.which)
    monkeypatch.setattr(bk.urllib.request, "urlopen", h.urlopen)
    monkeypatch.setattr(bk, "open", h.open, raising=False)
    return h


@pytest.fixture
def installed(host) -> _Host:
    """The host after Kismet is installed, with an operator-edited config."""
    host.install_kismet()
    host.conf.write_text(OPERATOR_CONF, encoding="utf-8")
    return host


# --- installing: a step breaks, then a second run ---------------------------


@pytest.mark.parametrize(
    "failure",
    [
        http.client.IncompleteRead(b"-----BEGIN PGP", 3000),
        TimeoutError("The read operation timed out"),
        ConnectionResetError(errno.ECONNRESET, "Connection reset by peer"),
    ],
    ids=["cut-short", "stalled", "reset"],
)
def test_a_key_download_that_dies_partway_is_reported_and_installs_nothing(
    host, capsys, failure
):
    """``urlopen`` wraps errors from opening the connection in ``URLError``, but
    errors from ``read()`` arrive raw. Both are the same event to the operator."""
    host.key_body = failure

    assert bk.main(["--install", "--yes"]) == 1

    assert "failed to download Kismet GPG key" in capsys.readouterr().err
    assert not host.keyring.exists()
    assert not host.sources.exists()
    assert host.commands == []


def test_a_rejected_key_leaves_nothing_behind_so_the_next_run_starts_again(host, capsys):
    """A login page served in place of the key makes gpg exit 2. If the apt
    source were written anyway, the next run would see it, skip the key step,
    and never recover."""
    host.broken["gpg"] = (2, b"gpg: no valid OpenPGP data found.\n")

    assert bk.main(["--install", "--yes"]) == 1
    assert "no valid OpenPGP data found" in capsys.readouterr().err
    assert not host.keyring.exists()
    assert not host.sources.exists()

    host.broken.clear()
    assert bk.main(["--install", "--yes"]) == 0
    assert host.downloads == 2
    assert host.keyring.read_bytes() == b"DEARMORED"
    assert host.sources.exists()


@pytest.mark.parametrize(
    "step, failure, exit_code, message",
    [
        ("apt-get update", (100, b"E: Could not get lock\n"), 1, "Could not get lock"),
        (
            "apt-get install",
            (100, b"E: Unable to fetch some archives\n"),
            1,
            "Unable to fetch some archives",
        ),
        ("apt-get install", KeyboardInterrupt(), 130, "cancelled"),
    ],
    ids=["update-fails", "install-fails", "ctrl-c-during-install"],
)
def test_a_run_that_stops_in_apt_is_finished_by_the_next_run(
    host, capsys, step, failure, exit_code, message
):
    """The stopped run must not touch Kismet's config, and the next one must
    repeat the apt steps without fetching the key again."""
    host.broken[step] = failure

    assert bk.main(["--install", "--yes"]) == exit_code
    assert message in capsys.readouterr().err
    assert not host.conf.exists()

    host.broken.clear()
    host.commands.clear()
    assert bk.main(["--install", "--yes"]) == 0
    assert host.downloads == 1
    assert host.commands == ["apt-get update", "apt-get install", "usermod"]
    assert WIFI_LINE in host.conf.read_text(encoding="utf-8")


def test_an_install_that_leaves_no_kismet_binary_is_a_failure(host, capsys):
    """apt can exit 0 without a usable kismet on PATH. Carrying on would end
    in "Kismet bootstrap complete" for a sensor that cannot start."""
    host.package_ships_binary = False

    assert bk.main(["--install", "--yes"]) == 1

    captured = capsys.readouterr()
    assert "not on PATH" in captured.err
    assert "bootstrap complete" not in captured.out
    assert not host.conf.exists()


# --- writing the config -----------------------------------------------------


@pytest.mark.parametrize("code", [errno.EACCES, errno.EROFS, errno.ENOSPC])
def test_a_config_that_cannot_be_written_is_reported_and_left_alone(
    installed, monkeypatch, capsys, code
):
    """Root can still be refused: a read-only mount, an immutable file, a full
    disk. The module promises exit 1 and a message, not a traceback."""

    def _refuse(src, dst):
        raise OSError(code, "synthetic refusal", str(dst))

    monkeypatch.setattr(bk.os, "replace", _refuse)

    assert bk.main(["--yes"]) == 1

    err = capsys.readouterr().err
    assert "synthetic refusal" in err
    assert str(installed.conf) in err
    assert installed.conf.read_text(encoding="utf-8") == OPERATOR_CONF
    assert installed.leftovers() == [], "a half-written temporary file was left"


def test_a_config_that_cannot_be_read_is_not_overwritten(installed, monkeypatch, capsys):
    """Treating an unreadable file as an empty one would replace the
    operator's settings with a fresh header."""
    real_read_text = Path.read_text

    def _refuse(self, *args, **kwargs):
        if self == installed.conf:
            raise PermissionError(errno.EACCES, "Permission denied", str(self))
        return real_read_text(self, *args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(Path, "read_text", _refuse)
        assert bk.main(["--yes"]) == 1

    assert f"could not read {installed.conf}" in capsys.readouterr().err
    assert installed.conf.read_text(encoding="utf-8") == OPERATOR_CONF


def test_a_config_that_is_not_utf8_is_reported_and_left_alone(installed, capsys):
    """One Latin-1 character in a comment is enough to stop the decoder."""
    original = b"# caf\xe9 sensor\nhttpd_password=hunter2\n"
    installed.conf.write_bytes(original)

    assert bk.main(["--yes"]) == 1

    err = capsys.readouterr().err
    assert str(installed.conf) in err
    assert "UTF-8" in err
    assert installed.conf.read_bytes() == original


def test_ctrl_c_at_a_later_prompt_discards_the_earlier_answer(
    installed, monkeypatch, capsys
):
    """Yes to Wi-Fi, then Ctrl+C at the Bluetooth question: nothing was
    confirmed as a whole, so nothing is written."""
    monkeypatch.setattr("sys.stdin", _Stdin("y", KeyboardInterrupt()))

    assert bk.main([]) == 130

    captured = capsys.readouterr()
    assert "Use Bluetooth controller hci0" in captured.out, "stopped too early"
    assert "cancelled" in captured.err
    assert installed.conf.read_text(encoding="utf-8") == OPERATOR_CONF
    assert installed.commands == []


def test_ctrl_c_during_the_write_leaves_no_temporary_file(installed, monkeypatch):
    """``fsync`` can take seconds on an SD card, so this is a real window. The
    temporary file is a full copy of the config, password included."""

    def _interrupt(_fd):
        raise KeyboardInterrupt

    monkeypatch.setattr(bk.os, "fsync", _interrupt)

    assert bk.main(["--yes"]) == 130

    assert installed.conf.read_text(encoding="utf-8") == OPERATOR_CONF
    assert installed.leftovers() == []


# --- --reset-config ---------------------------------------------------------


def test_a_reset_that_cannot_move_the_old_config_stops_there(
    installed, monkeypatch, capsys
):
    """Without a backup there must be no fresh file either."""

    def _refuse(self, target):
        raise PermissionError(errno.EACCES, "Permission denied", str(self), None, str(target))

    monkeypatch.setattr(Path, "rename", _refuse)

    assert bk.main(["--reset-config", "--yes"]) == 1

    assert str(installed.conf) in capsys.readouterr().err
    assert installed.conf.read_text(encoding="utf-8") == OPERATOR_CONF


def test_a_reset_that_fails_after_the_backup_says_where_the_backup_is(
    installed, monkeypatch, capsys
):
    """The old config has already been moved away at this point, so the backup
    is the only copy. The operator must be told its name, and the second run
    must not touch it."""

    def _full_disk(_fd):
        raise OSError(errno.ENOSPC, "No space left on device")

    with monkeypatch.context() as m:
        m.setattr(bk.os, "fsync", _full_disk)
        assert bk.main(["--reset-config", "--yes"]) == 1

    assert not installed.conf.exists()
    [backup] = installed.leftovers()
    assert backup in capsys.readouterr().out

    assert bk.main(["--reset-config", "--yes"]) == 0
    assert installed.leftovers() == [backup]
    assert (installed.conf_dir / backup).read_text(encoding="utf-8") == OPERATOR_CONF
    assert WIFI_LINE in installed.conf.read_text(encoding="utf-8")


def test_two_resets_in_the_same_second_keep_both_backups(installed, monkeypatch):
    """Backups are named by whole seconds and ``rename`` replaces silently, so
    a quick second run could destroy the operator's original with a copy of
    the file the first run generated."""
    monkeypatch.setattr(bk.time, "time", lambda: 1_700_000_000.5)

    assert bk.main(["--reset-config", "--yes"]) == 0
    assert bk.main(["--reset-config", "--yes"]) == 0

    backups = [
        (installed.conf_dir / name).read_text(encoding="utf-8")
        for name in installed.leftovers()
    ]
    assert len(backups) == 2
    assert OPERATOR_CONF in backups, "the operator's original config was destroyed"


# --- group membership -------------------------------------------------------


def test_a_failed_usermod_is_retried_without_repeating_the_config(installed, capsys):
    """usermod is the last step, so the config is already written when it
    fails. The second run finishes the job and adds no duplicate sources."""
    installed.broken["usermod"] = (10, b"usermod: cannot lock /etc/group\n")

    assert bk.main(["--yes"]) == 1
    captured = capsys.readouterr()
    assert "cannot lock /etc/group" in captured.err
    assert "bootstrap complete" not in captured.out
    after_first = installed.conf.read_text(encoding="utf-8")

    installed.broken.clear()
    assert bk.main(["--yes"]) == 0
    assert installed.commands == ["usermod", "usermod"]
    assert installed.conf.read_text(encoding="utf-8") == after_first
    assert after_first.count(WIFI_LINE) == 1

    # A third run finds the operator in the group and leaves usermod alone.
    assert bk.main(["--yes"]) == 0
    assert installed.commands == ["usermod", "usermod"]


def test_an_unreadable_group_file_stops_with_an_error(installed, capsys):
    """Not being able to check the group must not read as "all done"."""
    installed.group_file = PermissionError(errno.EACCES, "Permission denied")

    assert bk.main(["--yes"]) == 1

    captured = capsys.readouterr()
    assert "group does not exist" in captured.err
    assert "bootstrap complete" not in captured.out
    assert installed.commands == []


# --- what an earlier crashed Kismet left behind -----------------------------


def test_stale_lockfiles_are_named_with_the_command_that_removes_them(
    monkeypatch, tmp_path, capsys
):
    """The warning is the operator's only pointer to the cleanup; the script
    deliberately does not remove the files itself."""
    lock = tmp_path / ".kismet_cap_linux_wlan0"
    monkeypatch.setattr(
        bk, "find_stale_kismet_lockfiles", lambda pattern: [(lock, 0, 0o600)]
    )

    assert bk.warn_about_stale_lockfiles() is True

    out = capsys.readouterr().out
    assert f"sudo rm {lock}" in out
    assert "0600" in out


def test_a_lockfile_that_vanishes_during_the_scan_is_ignored(tmp_path):
    """Kismet may exit between the directory listing and the check. A dangling
    link gives the same result every time: listed, but nothing to stat."""
    (tmp_path / ".kismet_cap_linux_wlan0").symlink_to(tmp_path / "gone")

    assert bk.find_stale_kismet_lockfiles(str(tmp_path / ".kismet_cap_linux_*")) == []


def test_lingering_monitor_interfaces_are_named_with_the_command_that_removes_them(
    tmp_path, capsys
):
    for name in ("wlan0", "kismon0"):
        (tmp_path / name).mkdir()

    assert bk.warn_about_lingering_kismon_vifs(tmp_path) is True

    out = capsys.readouterr().out
    assert "sudo iw dev kismon0 del" in out
    assert "wlan0" not in out, "a normal adapter was listed for removal"
