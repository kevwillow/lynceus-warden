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
from tests.fake_popen import popen_over

ARMORED_KEY = b"FAKE-ARMORED-KEY\n-----END PGP PUBLIC KEY BLOCK-----\n"
PUB_LINE = b"pub:-:4096:1:SYNTHKEYID:0:::-:::scESC:\n"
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
        self.key_body: bytes | BaseException = ARMORED_KEY
        #: what ``gpg --show-keys`` answers for a key it was not told to reject
        self.show_keys: tuple[int, bytes] = (0, PUB_LINE)
        self.rejected_keys: set[bytes] = set()
        self.dearmor_exit = 0
        self.gpg_homes: list[Path] = []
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

    def run(self, cmd, *, check=False, **kwargs):
        # "apt-get update" / "apt-get install", otherwise the program name.
        name = " ".join(cmd[:2]) if cmd[0] == "apt-get" else cmd[0]
        self.commands.append(name)
        if name == "gpg" and "--homedir" in cmd:
            home = Path(cmd[cmd.index("--homedir") + 1])
            assert home.is_dir(), "gpg was given a home that does not exist"
            self.gpg_homes.append(home)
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
        if "--show-keys" in cmd:
            code, stdout = self.show_keys
            if kwargs["input"] in self.rejected_keys:
                code, stdout = 2, b""
            return subprocess.CompletedProcess(cmd, code, stdout, b"gpg: synthetic\n")
        code = self.dearmor_exit if "--dearmor" in cmd else 0
        return subprocess.CompletedProcess(cmd, code, b"DEARMORED", b"")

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
    monkeypatch.setattr(bk.subprocess, "Popen", popen_over(h.run))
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
    # "gpg" is the check of the installed key
    assert host.commands == ["gpg", "apt-get update", "apt-get install", "usermod"]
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


# --- the preview ------------------------------------------------------------


def _added(out: str) -> list[str]:
    return [line for line in out.splitlines() if line.startswith("  + ")]


def _snapshot(folder: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in folder.iterdir()}


@pytest.mark.parametrize("flags", [[], ["--reset-config"]], ids=["append", "reset"])
@pytest.mark.parametrize(
    "existing",
    [None, OPERATOR_CONF, f"{WIFI_LINE}\n"],
    ids=["no-file", "no-sources", "lists-wlan0"],
)
def test_a_dry_run_names_the_lines_the_real_run_adds(host, capsys, flags, existing):
    host.install_kismet()
    if existing is not None:
        host.conf.write_text(existing, encoding="utf-8")
    before = _snapshot(host.conf_dir)

    assert bk.main([*flags, "--dry-run", "--yes"]) == 0
    preview = capsys.readouterr().out
    assert _snapshot(host.conf_dir) == before

    assert bk.main([*flags, "--yes"]) == 0
    real = capsys.readouterr().out

    assert _added(preview) == _added(real)
    reset_of_a_file = bool(flags) and existing is not None
    assert ("would back up" in preview) == reset_of_a_file
    assert ("would be backed up" in preview) == reset_of_a_file
    assert ("was backed up" in preview) is False


# --- the signing key --------------------------------------------------------


OUR_SOURCE = "deb [signed-by={}] https://example.invalid/apt bookworm main\n"


def _configure_source(host: _Host, key: bytes | None, named: Path | None = None) -> str:
    text = OUR_SOURCE.format(named or host.keyring)
    host.sources.parent.mkdir(parents=True, exist_ok=True)
    host.sources.write_text(text, encoding="utf-8")
    if key is not None:
        host.keyring.parent.mkdir(parents=True, exist_ok=True)
        host.keyring.write_bytes(key)
        host.keyring.chmod(0o644)
    return text


def _assert_gpg_homes_are_short_and_gone(host: _Host) -> None:
    assert host.commands.count("gpg") == len(host.gpg_homes), "gpg ran without --homedir"
    for home in host.gpg_homes:
        assert home.parent == Path("/tmp")
        assert not home.exists()


@pytest.mark.parametrize(
    "key_body, show_keys",
    [
        (b"FAKE-ARMORED-KEY\n", (0, PUB_LINE)),
        (ARMORED_KEY, (2, PUB_LINE)),
        (ARMORED_KEY, (0, b"uid:-::::::::synthetic:\n")),
    ],
    ids=["end-line", "gpg-exit", "pub-line"],
)
def test_the_downloaded_key_is_checked_before_anything_is_written(
    host, capsys, key_body, show_keys
):
    host.key_body = key_body
    host.show_keys = show_keys

    assert bk.main(["--install", "--yes"]) == 1

    assert "downloaded Kismet key" in capsys.readouterr().err
    assert not host.keyring.exists()
    assert not host.sources.exists()
    assert "apt-get update" not in host.commands
    _assert_gpg_homes_are_short_and_gone(host)


@pytest.mark.parametrize("configured", [False, True], ids=["new", "configured"])
@pytest.mark.parametrize(
    "failure",
    [FileNotFoundError(errno.ENOENT, "gpg"), PermissionError(errno.EACCES, "gpg")],
    ids=["missing", "refused"],
)
def test_a_gpg_that_cannot_run_is_an_error_and_changes_nothing(
    host, capsys, configured, failure
):
    if configured:
        _configure_source(host, b"INSTALLED")
    host.broken["gpg"] = failure

    assert bk.main(["--install", "--yes"]) == 1

    assert "could not run gpg" in capsys.readouterr().err
    assert host.downloads == (0 if configured else 1)
    assert host.sources.exists() == configured
    assert (host.keyring.read_bytes() if configured else None) == (
        b"INSTALLED" if configured else None
    )
    assert "apt-get update" not in host.commands


@pytest.mark.parametrize("on_path", [False, True], ids=["no-kismet", "kismet-present"])
@pytest.mark.parametrize("installed_key", [None, b"BAD"], ids=["missing", "rejected"])
def test_an_unusable_installed_key_is_fetched_again(host, capsys, installed_key, on_path):
    if on_path:
        host.install_kismet()
    text = _configure_source(host, installed_key)
    host.rejected_keys = {b"BAD"}

    assert bk.main(["--install", "--yes"]) == 0

    assert "downloading it again" in capsys.readouterr().out
    assert host.downloads == 1
    assert host.keyring.read_bytes() == b"DEARMORED"
    assert host.sources.read_text(encoding="utf-8") == text
    _assert_gpg_homes_are_short_and_gone(host)


@pytest.mark.parametrize("on_path", [False, True], ids=["no-kismet", "kismet-present"])
def test_a_good_installed_key_is_not_downloaded_again(host, on_path):
    if on_path:
        host.install_kismet()
    text = _configure_source(host, b"GOOD")

    assert bk.main(["--install", "--yes"]) == 0

    assert host.downloads == 0
    assert host.keyring.read_bytes() == b"GOOD"
    assert host.sources.read_text(encoding="utf-8") == text
    assert "gpg" in host.commands, "the installed key was never checked"
    _assert_gpg_homes_are_short_and_gone(host)


@pytest.mark.parametrize(
    "text",
    [
        "deb [signed-by=/elsewhere/own.gpg] https://example.invalid bookworm main\n",
        "deb [signed-by={}.old] https://example.invalid bookworm main\n",
        "# deb [signed-by={}] https://example.invalid bookworm main\n",
    ],
    ids=["other-keyring", "longer-name", "commented-out"],
)
def test_a_source_that_names_another_keyring_is_left_alone(host, text):
    host.sources.parent.mkdir(parents=True)
    host.sources.write_text(text.format(host.keyring), encoding="utf-8")

    assert bk.main(["--install", "--yes"]) == 0

    assert host.downloads == 0
    assert "gpg" not in host.commands
    assert not host.keyring.exists()
    assert host.sources.read_text(encoding="utf-8") == text.format(host.keyring)


def test_a_failed_replacement_leaves_the_installed_files_as_they_were(host, capsys):
    text = _configure_source(host, b"BAD")
    host.rejected_keys = {b"BAD"}
    host.key_body = b"FAKE-ARMORED-KEY\n"

    assert bk.main(["--install", "--yes"]) == 1

    assert host.keyring.read_bytes() == b"BAD"
    assert host.sources.read_text(encoding="utf-8") == text
    assert "apt-get update" not in host.commands


@pytest.mark.parametrize("on_path", [False, True], ids=["no-kismet", "kismet-present"])
def test_a_dry_run_says_it_would_fetch_the_key_and_downloads_nothing(host, capsys, on_path):
    host.kismet_on_path = on_path
    host.group_file = "kismet:x:999:\n"
    text = _configure_source(host, b"BAD")
    host.rejected_keys = {b"BAD"}

    assert bk.main(["--install", "--dry-run", "--yes"]) == 0

    assert f"DRY-RUN: download {bk.KISMET_GPG_KEY_URL}" in capsys.readouterr().out
    assert host.downloads == 0
    assert host.keyring.read_bytes() == b"BAD"
    assert host.sources.read_text(encoding="utf-8") == text


@pytest.mark.parametrize("installed_key", [b"BAD", b"GOOD"])
def test_the_keyring_ends_up_readable_by_apt(host, installed_key):
    _configure_source(host, installed_key)
    host.keyring.chmod(0o600)
    host.rejected_keys = {b"BAD"}

    assert bk.main(["--install", "--yes"]) == 0

    assert host.downloads == 1
    assert host.keyring.stat().st_mode & 0o777 == 0o644


@pytest.mark.parametrize("broken", ["download", "gpg"])
@pytest.mark.parametrize("on_path", [False, True], ids=["apt-step", "apt-skipped"])
def test_a_key_that_cannot_be_repaired_still_exits_1(host, capsys, on_path, broken):
    if on_path:
        host.install_kismet()
    _configure_source(host, b"BAD")
    host.rejected_keys = {b"BAD"}
    if broken == "download":
        host.key_body = TimeoutError("synthetic timeout")
    else:
        host.broken["gpg"] = FileNotFoundError(errno.ENOENT, "gpg")

    assert bk.main(["--install", "--yes"]) == 1

    captured = capsys.readouterr()
    expected = "failed to download" if broken == "download" else "could not run gpg"
    assert expected in captured.err
    assert host.keyring.read_bytes() == b"BAD"
    # only a run that skips the apt step goes on to set up Kismet
    assert host.conf.exists() == on_path
    assert ("usermod" in host.commands) == on_path


@pytest.mark.parametrize(
    "line, ours",
    [
        ('deb [signed-by="{ours}"] https://example.invalid x main', True),
        ("deb [signed-by='{ours}'] https://example.invalid x main", True),
        ("deb [signed-by=/elsewhere/a.gpg,{ours}] https://example.invalid x main", True),
        ("deb [signed-by={ours},/elsewhere/a.gpg] https://example.invalid x main", True),
        ("deb [signed-by=/elsewhere/a.gpg] https://example.invalid x main"
         " # signed-by={ours}", False),
    ],
    ids=["double-quoted", "single-quoted", "list-last", "list-first", "trailing-comment"],
)
def test_which_keyring_a_source_names(host, line, ours):
    host.sources.parent.mkdir(parents=True)
    host.sources.write_text(line.format(ours=host.keyring) + "\n", encoding="utf-8")

    assert bk.main(["--install", "--yes"]) == 0

    assert host.downloads == int(ours)
    assert host.keyring.exists() == ours


def test_a_dry_run_without_gpg_says_the_key_was_not_checked(host, monkeypatch, capsys):
    host.install_kismet()
    _configure_source(host, b"INSTALLED")
    host.broken["gpg"] = FileNotFoundError(errno.ENOENT, "gpg")
    monkeypatch.setattr(bk.shutil, "which", lambda n: None if n == "gpg" else host.which(n))

    assert bk.main(["--install", "--dry-run", "--yes"]) == 0

    assert "was not checked" in capsys.readouterr().out
    assert host.downloads == 0


def test_a_failing_dearmor_writes_nothing(host, capsys):
    host.dearmor_exit = 2

    assert bk.main(["--install", "--yes"]) == 1

    assert "gpg --dearmor failed" in capsys.readouterr().err
    assert not host.keyring.exists()
    assert not host.sources.exists()


def test_a_key_that_cannot_be_read_still_finishes_a_run_without_apt(host, monkeypatch, capsys):
    host.install_kismet()
    _configure_source(host, b"INSTALLED")
    real_read_bytes = Path.read_bytes

    def _refuse(self):
        if self == host.keyring:
            raise PermissionError(errno.EACCES, "Permission denied", str(self))
        return real_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", _refuse)

    assert bk.main(["--install", "--yes"]) == 1

    captured = capsys.readouterr()
    assert "signing key was not repaired" in captured.err
    assert "bootstrap complete" in captured.out
    assert host.conf.exists()
    assert "usermod" in host.commands
