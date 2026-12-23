"""lynceus-bootstrap-kismet -- install + configure Kismet on Debian/Ubuntu/Kali.

Walks a fresh host from "no Kismet installed" to "Kismet installed,
configured for the operator's interfaces, kismet group set up, ready
for the operator to launch the web UI, set the admin password, and
generate an API key." Closes the "what do I do before running
lynceus-setup?" gap for new operators.

Contrast with ``install.sh``: install.sh is OFFLINE by design (its
threat-model invariant — codified in its header comment). This script
IS allowed network calls — it adds the Kismet apt repo, runs apt
update, and installs the kismet package.

Operator flow:

  1. git clone + ./install.sh                (Lynceus, offline)
  2. install Kismet (distro pkg manager, or `--install` on apt distros)
  3. sudo lynceus-bootstrap-kismet           (configure sources + group)
  4. open http://localhost:2501              (set password)
  5. Settings -> API Keys -> Create          (operator does this)
  6. sudo lynceus-setup                      (configure Lynceus)

This script does step 3 (and step 2's apt install when `--install` is
given). Step 5 requires a running Kismet web UI and cannot be automated
-- the operator does the web ceremony.

Default behaviour assumes Kismet is already installed and only configures
it (interface auto-detection, kismet_site.conf patching, group
membership). Pass ``--install`` to also add the Kismet apt repo and
install the package on Debian/Ubuntu/Kali.

Non-destructive + idempotent. Re-runnable from any state:

  * already-installed kismet?           skip the install step
  * already-configured apt source?      skip add-source; with --install,
                                        re-fetch our key if it is unusable
  * pre-existing kismet_site.conf?      append-only, never overwrite
  * operator already in kismet group?   skip usermod

The apt-install path (``--install``) is bounded to Debian/Ubuntu/Kali
(which includes Raspberry Pi OS Bookworm: it reports ID=debian so it
falls into the Debian branch automatically). On any other distro,
``--install`` prints a "manual install required" pointer and exits 0.

The default (no ``--install``) runs on any Linux host: interface
auto-detection, kismet_site.conf patching (in /etc/kismet/ or
/usr/local/etc/kismet/, auto-detected), and group membership. This is
the path Parrot OS, Mint, Devuan, etc. operators use after installing
Kismet via their own distro's tooling. ``--skip-install`` is accepted as
a no-op for compatibility (it was the explicit opt-out before the
default flipped); ``--no-network`` refuses apt/network work and overrides
``--install``.

Exit codes:
  0 -- success, OR unsupported distro (operator action: install manually)
  1 -- recoverable failure (operator action: fix + re-run)
  2 -- tool-level failure (run not root, etc.)
"""

from __future__ import annotations

import argparse
import http.client
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from collections.abc import Callable, Iterable
from pathlib import Path

from .. import __version__
from ._adapter_descriptors import (
    _enrich_adapter_from_sysfs,
    format_adapter_descriptor,
)

# --- Constants -------------------------------------------------------------
#
# All literals verified against https://www.kismetwireless.net/packages/
# during the rc5 investigation. If Kismet changes any of these (key URL,
# keyring path, sources.list location, codename mapping), update here
# and bump the touch.

KISMET_GPG_KEY_URL = "https://www.kismetwireless.net/repos/kismet-release.gpg.key"
KISMET_KEYRING_PATH = Path("/usr/share/keyrings/kismet-archive-keyring.gpg")
KISMET_SOURCES_LIST_PATH = Path("/etc/apt/sources.list.d/kismet.list")
KISMET_PACKAGE = "kismet"
KISMET_GROUP = "kismet"
#: Checking one small key takes well under a second, even on a slow Pi.
GPG_TIMEOUT_SECONDS = 60
# Candidate directories Kismet may have laid down its config under,
# probed in order. /etc/kismet/ is the apt-package convention;
# /usr/local/etc/kismet/ is what Kismet's own build-from-source
# emits with the default --prefix=/usr/local. We auto-detect rather
# than hardcoding so default-path operators on from-source builds
# don't have to hand-edit afterward.
KISMET_SITE_CONF_DIRS: tuple[Path, ...] = (
    Path("/etc/kismet"),
    Path("/usr/local/etc/kismet"),
)
KISMET_SITE_CONF_FILENAME = "kismet_site.conf"
KISMET_WEB_UI_URL = "http://localhost:2501"

UNSUPPORTED_POINTER_URL = "https://www.kismetwireless.net/packages/"

# Kismet capture-helper lockfile glob. Each capture binary (linuxwifi,
# linuxbluetooth, ...) drops a lockfile here while it owns its phy.
# Running Kismet once as root leaves a root-owned file behind that the
# kismet user can't unlink due to /tmp's sticky bit (EPERM, retry loop
# every 5s — see the v0.7.6 smoke probe v2 section 5). Bootstrap-kismet
# detects the symptom and surfaces the cleanup command rather than
# silently inheriting the deadlock.
KISMET_CAP_LOCKFILE_GLOB = "/tmp/.kismet_cap_linux_*"

# Distro ID -> set of supported VERSION_CODENAMEs the Kismet apt repo
# carries. Kali rolling reports VERSION_CODENAME=kali-rolling but the
# repo path is just `kali` -- handled as a special case below.
SUPPORTED_DEBIAN_CODENAMES: tuple[str, ...] = ("bookworm", "trixie")
SUPPORTED_UBUNTU_CODENAMES: tuple[str, ...] = ("focal", "jammy", "noble", "plucky")


# --- Errors -----------------------------------------------------------------


class BootstrapError(Exception):
    """Operator-actionable failure. Caught at the main() boundary and
    rendered to stderr; exits 1. Distinguished from RuntimeError so
    tests can assert which failure mode they're exercising.
    """


# --- Subprocess + IO helpers ------------------------------------------------


def _print(msg: str = "") -> None:
    """Plain stdout. Wrapped so tests can monkeypatch easily."""
    print(msg)


def _err(msg: str) -> None:
    print(msg, file=sys.stderr)


def _run(
    cmd: list[str],
    *,
    dry_run: bool,
    check: bool = True,
    capture: bool = False,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[bytes] | None:
    """Run ``cmd`` (list, never shell=True). In dry-run, print the
    rendered command and return None. On real runs, returns the
    CompletedProcess. ``check=True`` (default) raises BootstrapError
    with the stderr tail on non-zero exit so the caller never has to
    handle CalledProcessError directly.
    """
    rendered = " ".join(_shell_quote(arg) for arg in cmd)
    if dry_run:
        _print(f"DRY-RUN: {rendered}")
        return None

    try:
        result = subprocess.run(
            cmd,
            input=input_bytes,
            capture_output=capture or check,
            check=False,
        )
    except FileNotFoundError as exc:
        raise BootstrapError(
            f"command not found: {cmd[0]} -- {exc}. Install it (e.g. "
            f"sudo apt install <package>) and re-run."
        ) from exc

    if check and result.returncode != 0:
        tail = (result.stderr or b"").decode("utf-8", errors="replace").strip()
        if not tail:
            tail = (result.stdout or b"").decode("utf-8", errors="replace").strip()
        raise BootstrapError(
            f"command failed (exit {result.returncode}): {rendered}\n  {tail}"
        )
    return result


def _shell_quote(arg: str) -> str:
    """Render an argument for the dry-run preview. Not used to actually
    invoke the command (which always goes through ``subprocess.run``
    with the list form).
    """
    if not arg or any(c in arg for c in ' \t"\'\\$`'):
        return "'" + arg.replace("'", "'\\''") + "'"
    return arg


# --- Privilege + environment checks ----------------------------------------


def _is_root() -> bool:
    """True iff effective uid is 0. Linux/POSIX only."""
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _real_operator_user() -> str | None:
    """The real operator behind ``sudo``. SUDO_USER when set + non-root;
    otherwise None (we won't add ``root`` to the kismet group --
    capabilities are the point of the group, and root already has them).
    """
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root":
        return sudo_user
    return None


# --- /etc/os-release parsing + distro gate ---------------------------------


def parse_os_release(content: str) -> dict[str, str]:
    """Parse /etc/os-release content into a dict.

    /etc/os-release is shell-syntax KEY=VALUE pairs; values may be
    quoted. We do NOT shell out -- this is a pure-Python parser so
    distro detection works on any host the script's tests can import
    on (including non-Linux dev machines).
    """
    result: dict[str, str] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if (
            len(value) >= 2
            and value[0] == value[-1]
            and value[0] in ('"', "'")
        ):
            value = value[1:-1]
        result[key] = value
    return result


def detect_distro(
    os_release_path: Path = Path("/etc/os-release"),
) -> tuple[str | None, str | None]:
    """Return ``(distro_id, repo_codename)``.

    - On Kali: ``("kali", "kali")`` -- the Kismet repo uses the literal
      ``kali`` codename, not the ``kali-rolling`` value
      /etc/os-release reports.
    - On supported Debian: ``("debian", "<bookworm|trixie>")``.
    - On supported Ubuntu: ``("ubuntu", "<focal|jammy|noble|plucky>")``.
    - On unsupported distros (Fedora, Arch, etc.) OR on supported
      distro at an unsupported version: ``(None, None)``.

    Returning a 2-tuple lets the caller distinguish "wrong distro"
    from "right distro, wrong version" if needed in future; v1 treats
    both as the same "manual install" case.
    """
    try:
        content = os_release_path.read_text(encoding="utf-8")
    except OSError:
        return None, None
    fields = parse_os_release(content)
    distro_id = fields.get("ID", "").lower()
    codename = fields.get("VERSION_CODENAME", "").lower()

    if distro_id == "kali":
        return "kali", "kali"
    if distro_id == "debian":
        if codename in SUPPORTED_DEBIAN_CODENAMES:
            return "debian", codename
        return None, None
    if distro_id == "ubuntu":
        if codename in SUPPORTED_UBUNTU_CODENAMES:
            return "ubuntu", codename
        return None, None
    return None, None


# --- State probes ----------------------------------------------------------


def _kismet_installed() -> bool:
    """``which kismet`` -- a Kismet binary on PATH is good enough; we
    don't care which version. The post-install probe goes deeper.
    """
    return shutil.which("kismet") is not None


def _apt_source_configured() -> bool:
    """True iff our sources.list.d file already exists. Exact match on
    KISMET_SOURCES_LIST_PATH; a hand-rolled source list at a different
    filename will look "missing" to us and trigger an add -- by design,
    so we always own a known-good copy.
    """
    return KISMET_SOURCES_LIST_PATH.exists()


def resolve_site_conf_path(
    dirs: tuple[Path, ...] | None = None,
) -> Path | None:
    """Return ``<dir>/kismet_site.conf`` for the first existing dir in
    ``dirs``, or ``None`` if none exist.

    Used to handle both the apt-package convention (``/etc/kismet/``)
    and the from-source-build default (``/usr/local/etc/kismet/``).
    When neither dir exists Kismet is not installed in a layout we
    recognise; the caller warns rather than guessing a path.

    When ``dirs`` is None, the candidate set is read from
    ``KISMET_SITE_CONF_DIRS`` at call time -- intentionally a late
    lookup so monkeypatching that module global in tests works.
    """
    candidates = dirs if dirs is not None else KISMET_SITE_CONF_DIRS
    for d in candidates:
        if d.is_dir():
            return d / KISMET_SITE_CONF_FILENAME
    return None


def _group_exists(group: str) -> bool:
    """Best-effort grep of /etc/group. If the file is unreadable (very
    unusual), assume the group doesn't exist so the operator gets a
    clear error rather than a silent skip.
    """
    try:
        with open("/etc/group", encoding="utf-8") as fh:
            for line in fh:
                name, _, _rest = line.partition(":")
                if name == group:
                    return True
    except OSError:
        return False
    return False


def _user_in_group(user: str, group: str) -> bool:
    """True iff ``user`` appears in ``group``'s member list in
    /etc/group. Does NOT check primary GID -- in practice the kismet
    group is supplementary on every install path we support.
    """
    try:
        with open("/etc/group", encoding="utf-8") as fh:
            for line in fh:
                parts = line.rstrip("\n").split(":")
                if len(parts) >= 4 and parts[0] == group:
                    members = [m for m in parts[3].split(",") if m]
                    return user in members
    except OSError:
        return False
    return False


# --- Stale lockfile detection (v0.7.7 Touch 2) -----------------------------


def find_stale_kismet_lockfiles(
    glob_pattern: str = KISMET_CAP_LOCKFILE_GLOB,
) -> list[tuple[Path, int, int]]:
    """Return ``[(path, uid, mode), ...]`` for root-owned, restrictive
    Kismet capture-helper lockfiles under /tmp.

    A lockfile here owned by root with no group/other write (i.e. a
    leftover from a prior ``sudo kismet`` run) silently kills capture
    when Kismet next starts as the kismet user: the capture helper
    tries to unlink, /tmp's sticky bit denies non-root removal, the
    helper retries every 5 seconds for hours, and no observation ever
    reaches the daemon. Bootstrap-kismet surfaces the path + cleanup
    command so the operator can clear it before launching Kismet.

    A lockfile owned by the kismet user (active session) is NOT
    flagged — that's the documented in-use case and clearing it would
    break a running capture.

    Read-only by design: callers warn and name ``sudo rm <path>``;
    bootstrap-kismet does NOT auto-remove (sticky-bit removal by tool
    is dangerous, and the operator may have a legitimate session).
    """
    import glob as _glob
    found: list[tuple[Path, int, int]] = []
    for raw in _glob.glob(glob_pattern):
        p = Path(raw)
        try:
            st = p.stat()
        except OSError:
            continue
        if st.st_uid != 0:
            continue
        if st.st_mode & 0o022:
            continue
        found.append((p, st.st_uid, st.st_mode & 0o777))
    return found


def warn_about_stale_lockfiles(
    glob_pattern: str = KISMET_CAP_LOCKFILE_GLOB,
) -> bool:
    """Print operator-facing warning + cleanup command for each stale
    Kismet capture-helper lockfile found. Returns True if at least one
    lockfile was surfaced.

    Non-blocking — bootstrap continues regardless. The warning's job
    is to make the symptom visible BEFORE the operator launches
    Kismet and waits hours wondering why no observations land.
    """
    stale = find_stale_kismet_lockfiles(glob_pattern)
    if not stale:
        return False
    _print("")
    _print("WARNING: stale Kismet capture-helper lockfile(s) detected:")
    for p, _uid, mode in stale:
        _print(f"  {p}  (owner: root, mode: {mode:04o})")
    _print(
        "  Earlier Kismet session as root left these behind; non-root "
        "Kismet cannot unlink them due to /tmp's sticky bit, so capture "
        "will fail with 'Operation not permitted' and retry every 5s."
    )
    _print("  Clean up before starting Kismet:")
    for p, _uid, _mode in stale:
        _print(f"    sudo rm {p}")
    return True


# --- Lingering monitor VIF detection (v0.7.7 Touch 8) ----------------------


def find_lingering_kismon_vifs(
    sys_class_net: Path = Path("/sys/class/net"),
) -> list[str]:
    """Return interface names matching ``kismon*`` under ``/sys/class/net``.

    Kismet's monitor-mode VIFs are runtime-created and torn down on
    clean shutdown. A lingering kismon* entry means a prior Kismet
    runtime crashed or was killed mid-session without cleanup;
    bootstrap-kismet surfaces the cleanup command (``sudo iw dev
    <name> del``) so a fresh capture won't fight the old VIF for the
    same phy.

    Read-only — bootstrap-kismet does NOT auto-remove. The candidate
    Wi-Fi filter (``filter_kismet_monitor_vifs``) already prevents
    the operator from accidentally selecting one as a capture source;
    the warning is separate, naming the lingering interfaces so the
    operator can clean them up before the next Kismet run.
    """
    if not sys_class_net.is_dir():
        return []
    try:
        names = sorted(
            e.name for e in sys_class_net.iterdir() if e.name.startswith("kismon")
        )
    except OSError:
        return []
    return names


def warn_about_lingering_kismon_vifs(
    sys_class_net: Path = Path("/sys/class/net"),
) -> bool:
    """Print operator-facing warning + cleanup commands for each
    lingering kismon* VIF in sysfs. Returns True if any were found.

    Non-blocking.
    """
    vifs = find_lingering_kismon_vifs(sys_class_net)
    if not vifs:
        return False
    _print("")
    _print("WARNING: lingering Kismet monitor VIF(s) in sysfs:")
    for name in vifs:
        _print(f"  {name}")
    _print(
        "  A previous Kismet runtime created these monitor-mode VIFs "
        "and didn't tear them down on shutdown. Bootstrap-kismet will "
        "continue, but they may interfere with new captures on the "
        "same phy. Remove them before starting Kismet:"
    )
    for name in vifs:
        _print(f"    sudo iw dev {name} del")
    return True


# --- Kismet apt repo install -----------------------------------------------


def _download_kismet_gpg_key(url: str = KISMET_GPG_KEY_URL) -> bytes:
    """Fetch the ASCII-armored key body. Uses urllib (stdlib) to avoid
    a hard dep on wget being installed on a minimal host.
    """
    try:
        with urllib.request.urlopen(url, timeout=30) as resp:
            return resp.read()
    except (OSError, http.client.HTTPException) as exc:
        # URLError (an OSError) covers a connection that never opened. One
        # that dies during read() arrives as a bare timeout or reset, or as
        # IncompleteRead, which is an HTTPException.
        raise BootstrapError(
            f"failed to download Kismet GPG key from {url}: {exc}.\n"
            f"  Action: check network connectivity and re-run, or re-run "
            f"without --install if Kismet is already installed."
        ) from exc


def _gpg(args: list[str], data: bytes) -> subprocess.CompletedProcess[bytes]:
    """Run gpg on ``data`` with a throwaway home, so root's keyring is not
    touched. /tmp keeps the path short enough for gpg's sockets.

    The home is removed however this ends. SIGTERM and Ctrl+C are only noted
    while it exists: gpg is killed, the home goes, and the signal is acted on
    after that. An exception raised from a handler could cut the removal
    short, or leave ``subprocess`` waiting for good on its own lock.
    ``--no-autostart`` keeps gpg from starting an agent that would outlive it.
    """
    caught: list[int] = []
    running: list[subprocess.Popen[bytes]] = []

    def note(signum: int, _frame) -> None:
        caught.append(signum)
        for proc in running:
            proc.kill()

    # Only a signal that still does what it does by default, and only from the
    # main thread, where Python allows a handler.
    ours = {}
    if threading.current_thread() is threading.main_thread():
        ours = {
            signum: default
            for signum, default in (
                (signal.SIGTERM, signal.SIG_DFL),
                (signal.SIGINT, signal.default_int_handler),
            )
            if signal.getsignal(signum) == default
        }
    for signum in ours:
        signal.signal(signum, note)
    try:
        with tempfile.TemporaryDirectory(prefix="lk-", dir="/tmp") as home:
            cmd = ["gpg", "--homedir", home, "--batch", "--no-autostart", *args]
            try:
                with subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                ) as proc:
                    running.append(proc)
                    try:
                        if caught:  # it arrived before there was a gpg to kill
                            proc.kill()
                        out, err = proc.communicate(data, timeout=GPG_TIMEOUT_SECONDS)
                    except BaseException:
                        proc.kill()
                        raise
                return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
            except subprocess.TimeoutExpired as exc:
                raise BootstrapError(
                    f"gpg did not finish within {GPG_TIMEOUT_SECONDS} seconds, "
                    f"so it was stopped.\n"
                    f"  Action: check that `gpg --version` answers and that /tmp "
                    f"has free space, then re-run."
                ) from exc
            except OSError as exc:
                raise BootstrapError(
                    f"could not run gpg: {exc}. Install it first: sudo apt install gnupg"
                ) from exc
    finally:
        for signum, default in ours.items():
            signal.signal(signum, default)
        if caught:
            if caught[0] == signal.SIGINT:
                raise KeyboardInterrupt
            raise SystemExit(128 + caught[0])


def _key_problem(key: bytes) -> str | None:
    """Why ``key`` is not a usable public key, or None if it is one."""
    result = _gpg(["--show-keys", "--with-colons"], key)
    if result.returncode != 0:
        tail = (result.stderr or b"").decode("utf-8", errors="replace").strip()
        return f"gpg --show-keys failed (exit {result.returncode}): {tail}"
    # field 2 of a pub: line: i = invalid, e = expired, r = revoked
    validity = [
        line.split(b":")[1]
        for line in result.stdout.splitlines()
        if line.startswith(b"pub:")
    ]
    if not validity:
        return "gpg found no public key in it"
    if all(v in (b"i", b"e", b"r") for v in validity):
        return "every key in it is invalid, expired or revoked"
    return None


def _fetch_kismet_key(*, dry_run: bool) -> None:
    """Download the signing key, check it, and write it to the keyring."""
    _print(f"Downloading Kismet GPG key from {KISMET_GPG_KEY_URL}")
    if dry_run:
        _print(f"DRY-RUN: download {KISMET_GPG_KEY_URL}")
        _print(f"DRY-RUN: gpg --dearmor > {KISMET_KEYRING_PATH}")
        return
    armored = _download_kismet_gpg_key()

    if not shutil.which("gpg"):
        raise BootstrapError(
            "gpg not found on PATH. Install it first: "
            "sudo apt install gnupg"
        )
    refused = "the downloaded Kismet key was not accepted, so nothing was written"
    if b"-----END PGP PUBLIC KEY BLOCK-----" not in armored:
        raise BootstrapError(
            f"{refused}: it has no END PGP PUBLIC KEY BLOCK line. Re-run to "
            f"download it again."
        )
    result = _gpg(["--dearmor"], armored)
    if result.returncode != 0:
        tail = (result.stderr or b"").decode("utf-8", errors="replace")
        raise BootstrapError(f"{refused}: gpg --dearmor failed: {tail.strip()}")
    problem = _key_problem(result.stdout)
    if problem:
        raise BootstrapError(f"{refused}: {problem}")

    _print(f"Writing keyring to {KISMET_KEYRING_PATH}")
    _atomic_write_bytes(KISMET_KEYRING_PATH, result.stdout, mode=0o644)
    # A replaced file keeps its old mode, and apt's own user has to read this one.
    os.chmod(KISMET_KEYRING_PATH, 0o644)


def _repair_installed_key(*, dry_run: bool) -> None:
    """If the apt source relies on our keyring, check the installed key and
    fetch it again when it is missing or unusable. The source is not changed.
    """
    try:
        source = KISMET_SOURCES_LIST_PATH.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return
    named = [
        path
        for line in source.splitlines()
        for value in re.findall(r"""signed-by=["']?([^\s\]"']+)""", line.split("#")[0])
        for path in value.split(",")
    ]
    if str(KISMET_KEYRING_PATH) not in named:
        return

    if not KISMET_KEYRING_PATH.exists():
        problem = "the file is missing"
    elif not KISMET_KEYRING_PATH.stat().st_mode & 0o004:
        problem = "apt's own user cannot read it"
    elif dry_run and not shutil.which("gpg"):
        _print(f"DRY-RUN: gpg not found, so {KISMET_KEYRING_PATH} was not checked")
        return
    else:
        installed = KISMET_KEYRING_PATH.read_bytes()
        if b"-----BEGIN PGP PUBLIC KEY BLOCK-----" in installed:
            problem = "it is ASCII-armored, and a .gpg keyring must be binary"
        else:
            problem = _key_problem(installed)
    if problem:
        _print(
            f"Kismet key at {KISMET_KEYRING_PATH} cannot be used ({problem}); "
            f"downloading it again."
        )
        _fetch_kismet_key(dry_run=dry_run)


def install_kismet_apt_repo(codename: str, *, dry_run: bool) -> None:
    """Register the Kismet apt repo for ``codename``. Idempotent: if
    the sources.list file is already present we leave it alone, on
    the assumption that an existing one was either dropped by us on
    a prior run or hand-rolled by the operator. Either way, we don't
    silently overwrite -- it would clobber a deliberate edit. If it
    names our keyring, the installed key is still checked.

    Writes:
      - /usr/share/keyrings/kismet-archive-keyring.gpg  (dearmored key)
      - /etc/apt/sources.list.d/kismet.list             (deb line)
    Runs:
      - apt update

    Order matters: key first, then sources file, then update. Putting
    apt update before either causes a "NO_PUBKEY" hiccup that confuses
    operators reading the log.
    """
    if _apt_source_configured():
        _print(
            f"Kismet apt source already at {KISMET_SOURCES_LIST_PATH}; "
            f"skipping add-source."
        )
        _repair_installed_key(dry_run=dry_run)
    else:
        _fetch_kismet_key(dry_run=dry_run)

        deb_line = (
            f"deb [signed-by={KISMET_KEYRING_PATH}] "
            f"https://www.kismetwireless.net/repos/apt/release/{codename} "
            f"{codename} main\n"
        )
        _print(f"Writing apt source to {KISMET_SOURCES_LIST_PATH}")
        if dry_run:
            _print(f"DRY-RUN: write {KISMET_SOURCES_LIST_PATH}")
            _print(f"DRY-RUN: {deb_line.strip()}")
        else:
            KISMET_SOURCES_LIST_PATH.parent.mkdir(parents=True, exist_ok=True)
            _atomic_write_text(KISMET_SOURCES_LIST_PATH, deb_line, mode=0o644)

    _print("Running apt update")
    _run(["apt-get", "update"], dry_run=dry_run, check=True)


def install_kismet_package(*, dry_run: bool) -> None:
    """``apt-get install -y kismet``. Idempotent at the apt layer --
    re-running on an already-installed system is a no-op.
    """
    _print(f"Installing {KISMET_PACKAGE} package (apt-get install -y {KISMET_PACKAGE})")
    # DEBIAN_FRONTEND=noninteractive so apt doesn't try to throw a
    # debconf prompt at a non-tty operator -- Kismet's postinst asks
    # "Install kismet with suid root?" by default.
    env = os.environ.copy()
    env["DEBIAN_FRONTEND"] = "noninteractive"
    if dry_run:
        _print(
            f"DRY-RUN: DEBIAN_FRONTEND=noninteractive apt-get install -y "
            f"{KISMET_PACKAGE}"
        )
        return
    try:
        result = subprocess.run(
            ["apt-get", "install", "-y", KISMET_PACKAGE],
            env=env,
            capture_output=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise BootstrapError(
            f"apt-get not found -- this script requires Debian/Ubuntu/Kali: {exc}"
        ) from exc
    if result.returncode != 0:
        tail = (result.stderr or b"").decode("utf-8", errors="replace").strip()
        raise BootstrapError(
            f"apt-get install failed (exit {result.returncode}): {tail or '(no stderr)'}"
        )


# --- Wi-Fi + Bluetooth interface detection ---------------------------------


def parse_iw_dev(output: str) -> list[tuple[str, str]]:
    """Parse `iw dev` output into ``[(phy, iface), ...]``.

    `iw dev` format:

        phy#0
            Interface wlan0
                ifindex 3
                ...
        phy#1
            Interface wlan1
                ...

    A single phy may carry multiple Interface entries; we record each.
    Phy lines look like ``phy#N``; we re-emit them as ``phyN`` to
    match what ``iw phy <name> info`` expects.
    """
    pairs: list[tuple[str, str]] = []
    current_phy: str | None = None
    phy_re = re.compile(r"^phy#(\d+)$")
    iface_re = re.compile(r"^\s*Interface\s+(\S+)\s*$")
    for line in output.splitlines():
        m = phy_re.match(line.strip())
        if m:
            current_phy = f"phy{m.group(1)}"
            continue
        m = iface_re.match(line)
        if m and current_phy is not None:
            pairs.append((current_phy, m.group(1)))
    return pairs


def parse_iw_phy_info_supports_monitor(output: str) -> bool:
    """True iff `iw phy <phy> info` output advertises monitor mode in
    the "Supported interface modes:" section.

    Section shape:

        Supported interface modes:
             * IBSS
             * managed
             * AP
             * AP/VLAN
             * monitor
             * mesh point

    We scan until the first non-``\\s*\\* `` line after the header,
    or end-of-output.
    """
    in_section = False
    bullet_re = re.compile(r"^\s*\*\s*(.+?)\s*$")
    for line in output.splitlines():
        if "Supported interface modes" in line:
            in_section = True
            continue
        if in_section:
            m = bullet_re.match(line)
            if not m:
                # End of bullet list; section over.
                break
            if m.group(1).strip().lower() == "monitor":
                return True
    return False


def detect_wifi_monitor_capable() -> list[str]:
    """Return interface names that support monitor mode.

    Runs `iw dev` to enumerate (phy, iface) pairs, then probes each
    phy via `iw phy <phy> info`. If `iw` is missing on PATH we return
    an empty list rather than raising -- the operator on a minimal
    install can still proceed with --interface explicitly, or skip
    Wi-Fi entirely.

    Kismet's own runtime-created monitor VIFs (``kismon0``, ``kismon1``,
    ...) are filtered out via ``filter_kismet_monitor_vifs`` before
    returning: a VIF backed by the same phy as a candidate parent
    adapter is Kismet's auto-created shadow and must never be
    operator-selectable (see Touch 1 of the v0.7.7 smoke aftermath
    arc — picking one results in double-registration of the same
    physical adapter and capture failure).
    """
    if shutil.which("iw") is None:
        return []
    try:
        dev_result = subprocess.run(
            ["iw", "dev"], capture_output=True, text=True, check=False
        )
    except OSError:
        return []
    if dev_result.returncode != 0:
        return []
    pairs = parse_iw_dev(dev_result.stdout)
    capable_pairs: list[tuple[str, str]] = []
    for phy, iface in pairs:
        try:
            info = subprocess.run(
                ["iw", "phy", phy, "info"],
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError:
            continue
        if info.returncode == 0 and parse_iw_phy_info_supports_monitor(info.stdout):
            capable_pairs.append((phy, iface))
    return filter_kismet_monitor_vifs(capable_pairs)


def filter_kismet_monitor_vifs(pairs: list[tuple[str, str]]) -> list[str]:
    """Drop ``kismon*`` interfaces whose phy is shared with another
    candidate (those are Kismet's auto-created monitor-mode VIFs;
    selecting them as capture sources double-registers the physical
    adapter and breaks capture).

    Two-signal match: name pattern ``kismon*`` AND phy shared with
    another candidate. Name-only filtering would false-positive an
    operator who renamed their adapter "kismon-test" but doesn't
    actually have it backing another candidate. A kismon* with no
    shared phy (orphaned, parent unplugged) is preserved so the
    operator can decide.

    Filtered interfaces are logged at DEBUG so future debugging can
    confirm what was dropped. Returns the surviving interface names
    in their input order.
    """
    import logging
    logger = logging.getLogger(__name__)
    phy_counts: dict[str, int] = {}
    for phy, _iface in pairs:
        phy_counts[phy] = phy_counts.get(phy, 0) + 1
    survivors: list[str] = []
    for phy, iface in pairs:
        if iface.startswith("kismon") and phy_counts.get(phy, 0) > 1:
            logger.debug(
                "filter_kismet_monitor_vifs: dropping %s on %s "
                "(Kismet runtime VIF; shared phy)",
                iface,
                phy,
            )
            continue
        survivors.append(iface)
    return survivors


def detect_bluetooth_interfaces(
    sys_class_path: Path = Path("/sys/class/bluetooth"),
) -> list[str]:
    """Enumerate hci* devices via sysfs.

    Sysfs is the canonical source -- ``/sys/class/bluetooth/hci*`` is
    populated by the kernel for every controller, regardless of
    whether ``bluetoothctl`` is installed or the bluetooth.service is
    running. ``bluetoothctl list`` and ``hciconfig`` both rely on
    additional userspace plumbing that may or may not be present on
    a fresh host. sysfs has none of those failure modes.
    """
    if not sys_class_path.is_dir():
        return []
    names = []
    try:
        for entry in sorted(sys_class_path.iterdir()):
            if entry.name.startswith("hci") and entry.name[3:].isdigit():
                names.append(entry.name)
    except OSError:
        return []
    return names


# --- kismet_site.conf patching ---------------------------------------------


_SOURCE_LINE_RE = re.compile(r"^\s*source\s*=\s*([^:\s]+)")


def existing_source_interfaces(content: str) -> set[str]:
    """Return the set of interface names already present as the head
    of a ``source=<iface>...`` line in ``content``. Comments and blank
    lines are ignored. Used by the patcher to enforce idempotency
    without textually-exact-matching the whole line (the operator may
    have added their own ``:name=foo`` suffix, which we preserve).
    """
    out: set[str] = set()
    for line in content.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        m = _SOURCE_LINE_RE.match(line)
        if m:
            out.add(m.group(1))
    return out


def build_source_line(iface: str, kind: str) -> str:
    """Render a single ``source=`` line. ``kind`` is ``"wifi"`` or
    ``"bt"``. We always emit the explicit ``type=`` form so the
    operator and Kismet agree on the driver -- the auto-detect form
    works but is harder to debug when an interface gets misclassified.
    """
    if kind == "wifi":
        return f"source={iface}:type=linuxwifi"
    if kind == "bt":
        return f"source={iface}:type=linuxbluetooth"
    raise ValueError(f"unknown source kind: {kind!r}")


def kismet_site_conf_additions(
    existing_content: str,
    wifi_ifaces: Iterable[str],
    bt_ifaces: Iterable[str],
) -> list[str]:
    """Compute the list of source= lines that need appending.

    Idempotency invariant: for any iface already present as the head
    of an existing source= line, we skip -- regardless of whatever
    suffix the operator has tacked on. This preserves operator
    customisations (``:name=foo``, ``:channel_list=...``) instead of
    silently rewriting them.
    """
    present = existing_source_interfaces(existing_content)
    additions: list[str] = []
    for iface in wifi_ifaces:
        if iface not in present:
            additions.append(build_source_line(iface, "wifi"))
    for iface in bt_ifaces:
        if iface not in present:
            additions.append(build_source_line(iface, "bt"))
    return additions


def _atomic_write_bytes(path: Path, content: bytes, *, mode: int = 0o644) -> None:
    """Write ``content`` atomically: tmpfile in same dir, fsync, replace.
    Prevents a partially-written file being read by Kismet if the
    daemon is already running with the file open.

    ``mode`` applies to *creation only*. When ``path`` already exists its
    current mode is carried over to the replacement, because tmpfile+replace
    substitutes a brand-new inode: without this, every re-run would reset the
    file to ``mode`` and silently undo an operator's own hardening. That is
    not hypothetical for ``kismet_site.conf`` — Kismet honours
    ``httpd_password=`` there, ``patch_kismet_site_conf`` preserves such
    lines verbatim, and the default here is world-readable ``0o644``.
    Measured before the fix: a ``0o600`` secret-bearing conf came back
    ``0o644`` with the password still in it.

    This is the same invariant ``Database`` already keeps for the db file
    ("chmods on first creation, not on reopen").
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except FileNotFoundError:
        pass
    fd, tmpname = tempfile.mkstemp(
        prefix=f".{path.name}.", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmpname, mode)
        os.replace(tmpname, path)
    except BaseException:  # Ctrl+C too, or the temporary copy stays behind
        try:
            os.unlink(tmpname)
        except OSError:
            pass
        raise


def _atomic_write_text(path: Path, content: str, *, mode: int = 0o644) -> None:
    _atomic_write_bytes(path, content.encode("utf-8"), mode=mode)


def backup_kismet_site_conf(path: Path, *, dry_run: bool) -> Path | None:
    """Rename ``path`` to ``<path>.bak-<unix-ts>`` so a fresh write can follow.

    Returns the backup path on success, or ``None`` when ``path`` does not
    exist (nothing to back up — a fresh write will land cleanly without
    any rename). In dry-run, prints the rename and returns the path that
    WOULD have been created so the closing hint stays accurate.

    The unix-ts suffix lets the operator run ``--reset-config`` repeatedly
    without overwriting prior backups; if that name is taken (two runs in
    the same second) the next free second is used. Operators recovering
    a clobbered customisation use
    ``mv kismet_site.conf.bak-<ts> kismet_site.conf``.
    """
    if not path.exists():
        return None
    ts = int(time.time())
    backup = path.parent / f"{path.name}.bak-{ts}"
    while backup.exists():  # rename() would silently replace it
        ts += 1
        backup = path.parent / f"{path.name}.bak-{ts}"
    if dry_run:
        _print(f"DRY-RUN: rename {path} -> {backup}")
        return backup
    path.rename(backup)
    return backup


def patch_kismet_site_conf(
    path: Path,
    wifi_ifaces: Iterable[str],
    bt_ifaces: Iterable[str],
    *,
    dry_run: bool,
    start_empty: bool = False,
) -> list[str]:
    """Add missing source= lines for the selected interfaces. Returns
    the list of lines that were added (or would have been, in
    dry-run). The caller surfaces them to the operator as the "diff".

    File creation: if the file is absent we lay down a minimal header
    comment + the source lines. Pre-existing content is appended to,
    never replaced -- the patcher reads, computes the diff, and
    re-writes the full body via _atomic_write_text. Operator
    customisations (any non-source line, any source= for an iface we
    weren't asked to touch) are preserved verbatim.

    ``start_empty`` ignores what is in the file: a ``--reset-config`` preview
    needs it, because a dry run leaves the old file in place.
    """
    try:
        existing = ""
        if not start_empty and path.exists():
            existing = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise BootstrapError(
            f"could not read {path}: {exc}. Action: check that the "
            f"directory exists and the script is running as root."
        ) from exc
    except UnicodeDecodeError as exc:
        raise BootstrapError(
            f"could not read {path}: it is not valid UTF-8 ({exc}). Action: "
            f"re-save it as UTF-8 and re-run. The file was not changed."
        ) from exc

    additions = kismet_site_conf_additions(existing, wifi_ifaces, bt_ifaces)
    if not additions:
        _print(f"{path}: no changes needed (all selected interfaces already configured)")
        return []

    if existing == "":
        body = (
            "# kismet_site.conf -- operator overrides.\n"
            "# Managed (append-only) by lynceus-bootstrap-kismet.\n"
            "# Hand-edits below are preserved on re-run.\n"
            "\n"
            "# Capture sources:\n"
            + "\n".join(additions)
            + "\n"
        )
    else:
        sep = "" if existing.endswith("\n") else "\n"
        body = (
            existing
            + sep
            + "\n# Added by lynceus-bootstrap-kismet:\n"
            + "\n".join(additions)
            + "\n"
        )

    _print(f"{path}: adding {len(additions)} line(s):")
    for line in additions:
        _print(f"  + {line}")

    if dry_run:
        _print(f"DRY-RUN: would write {path}")
        return additions

    _atomic_write_text(path, body, mode=0o644)
    return additions


# --- Group membership ------------------------------------------------------


def add_user_to_kismet_group(user: str, *, dry_run: bool) -> None:
    """``usermod -aG kismet <user>``. The caller has already verified
    the group exists and the user is not yet a member.
    """
    _print(f"Adding {user} to the {KISMET_GROUP} group")
    _run(["usermod", "-aG", KISMET_GROUP, user], dry_run=dry_run, check=True)


# --- Interactive prompts ---------------------------------------------------


def _prompt_yes_no(
    question: str,
    *,
    default: bool = True,
    input_fn: Callable[[str], str] = input,
) -> bool:
    """Y/n (default Y) or y/N (default N) prompt. EOFError on stdin
    closed -> use default. Repeats on invalid input until we get a
    parseable answer. Behaves the same as the setup-wizard prompts
    so operators get a consistent UX.
    """
    suffix = " [Y/n] " if default else " [y/N] "
    while True:
        try:
            raw = input_fn(question + suffix).strip().lower()
        except EOFError:
            return default
        if not raw:
            return default
        if raw in ("y", "yes"):
            return True
        if raw in ("n", "no"):
            return False
        _print("  Please answer 'y' or 'n'.")


# --- Closing pointer -------------------------------------------------------


_CLOSING_RULE = "=" * 60


def print_closing_pointer(
    operator: str | None,
    *,
    skip_install: bool = False,
    distro_supported: bool = True,
    kismet_on_path: bool = True,
    site_conf_path: Path | None = None,
    site_conf_skipped: bool = False,
    backup_path: Path | None = None,
    dry_run: bool = False,
) -> None:
    """The "what now?" block. Always the last thing printed on a
    success path.

    Adapts to what actually happened on this run:

    - ``skip_install`` + ``distro_supported=False``: note that apt
      install was skipped because the distro isn't in the matrix.
    - ``kismet_on_path=False``: tell the operator Kismet is not on
      PATH and point them at the upstream packaging.
    - ``site_conf_skipped=True``: warn that no kismet_site.conf was
      written because neither candidate dir existed.
    - ``site_conf_path`` set + non-default: surface which path was
      patched so a from-source operator isn't surprised.

    The kismet-group log-out caveat is mentioned even when the
    operator was already in the group -- harmless, and avoids a
    "did I miss a step?" moment.
    """
    relog_target = operator if operator else "your operator user"
    _print("")
    _print(_CLOSING_RULE)
    _print("Kismet bootstrap complete.")
    _print("")

    # Up-front notes about anything unusual that happened.
    notes: list[str] = []
    if skip_install and not distro_supported:
        notes.append(
            "apt-install path was skipped: this distro is not in the "
            "Kismet-apt matrix (Debian/Ubuntu/Kali). Interface config "
            "+ permissions were still applied where possible."
        )
    if not kismet_on_path:
        notes.append(
            "Kismet was not installed by this script and is not on PATH. "
            "Install it per https://www.kismetwireless.net/packages/ "
            "(or your distro's package manager, or re-run with --install "
            "on Debian/Ubuntu/Kali), then re-run lynceus-bootstrap-kismet "
            "to configure it."
        )
    if site_conf_skipped:
        candidates = ", ".join(str(d) for d in KISMET_SITE_CONF_DIRS)
        notes.append(
            f"No kismet_site.conf was written: none of the candidate "
            f"directories exist ({candidates}). Install Kismet first, "
            f"then re-run lynceus-bootstrap-kismet to apply interface config."
        )
    elif site_conf_path is not None and site_conf_path.parent != KISMET_SITE_CONF_DIRS[0]:
        notes.append(
            f"kismet_site.conf was written to {site_conf_path} "
            f"(non-default — from-source build layout detected)."
        )
    if backup_path is not None:
        done = "would be" if dry_run else "was"
        notes.append(
            f"--reset-config: previous kismet_site.conf {done} backed up to "
            f"{backup_path}. Restore with: mv {backup_path} {site_conf_path}"
        )

    if notes:
        _print("Notes:")
        for n in notes:
            for i, line in enumerate(_wrap_note(n)):
                prefix = "  - " if i == 0 else "    "
                _print(prefix + line)
        _print("")

    _print("Next steps:")
    _print(
        f"  1. Log out and log back in as {relog_target} so the kismet"
    )
    _print("     group takes effect (current shells don't pick up new groups).")
    if kismet_on_path:
        _print("  2. Start Kismet:")
        _print("       sudo systemctl start kismet")
        _print("     OR (foreground, for first-launch password setup):")
        _print("       kismet")
    else:
        _print("  2. Install Kismet (see note above), then start it:")
        _print("       sudo systemctl start kismet")
        _print("     OR (foreground, for first-launch password setup):")
        _print("       kismet")
    _print(f"  3. Open the web UI:    {KISMET_WEB_UI_URL}")
    _print("  4. Set your password (Kismet prompts on first launch).")
    _print("  5. Generate an API key:")
    _print("       Settings -> API Keys -> Create")
    _print("       Name: lynceus  |  Role: readonly")
    _print("  6. Run: sudo lynceus-setup --system --web")
    _print("     (web wizard; opens a browser-based configuration form.")
    _print("      Use plain `sudo lynceus-setup --system` for the terminal-")
    _print("      based wizard. Either auto-locates the API key from disk;")
    _print("      you typically won't need to copy-paste it. --system")
    _print("      lands the config at /etc/lynceus/lynceus.yaml where the")
    _print("      daemon reads it; without it the wizard refuses to run as")
    _print("      root rather than silently writing to /root/.config.)")
    # Re-run discoverability tip. The operator who just used --reset-config
    # obviously knows about it; everyone else gets a one-liner so a
    # future adapter removal doesn't strand a stale source= line they
    # don't know how to clean up.
    if backup_path is None:
        _print("")
        _print(
            "Tip: removed an adapter since the last run? Re-run with "
            "--reset-config"
        )
        _print(
            "     to back up the existing kismet_site.conf and write a "
            "fresh one."
        )
    _print(_CLOSING_RULE)


def _wrap_note(text: str, width: int = 66) -> list[str]:
    """Soft-wrap a note paragraph to ``width`` cols on word boundaries."""
    words = text.split()
    lines: list[str] = []
    current = ""
    for w in words:
        if current and len(current) + 1 + len(w) > width:
            lines.append(current)
            current = w
        else:
            current = f"{current} {w}".strip()
    if current:
        lines.append(current)
    return lines or [""]


def print_unsupported_pointer(distro_id: str | None) -> None:
    """Unsupported-distro message printed when ``--install`` was given on a
    distro outside the apt matrix. Clean exit 0 -- the operator isn't
    broken, they just need to install Kismet manually.

    The default path (no ``--install``) never reaches this pointer: it
    assumes Kismet is present and proceeds straight to configuration.
    """
    label = distro_id or "unknown"
    _print("")
    _print(_CLOSING_RULE)
    _print(f"Distro '{label}' is not in the Kismet-apt matrix.")
    _print("")
    _print("The --install path of lynceus-bootstrap-kismet handles")
    _print("Debian, Ubuntu, and Kali only. On other distros, install")
    _print("Kismet manually following the official packaging instructions:")
    _print("")
    _print(f"  {UNSUPPORTED_POINTER_URL}")
    _print("")
    _print("Then re-run lynceus-bootstrap-kismet (without --install) to get")
    _print("the interface configuration + group-membership steps (supported")
    _print("on any Linux), or skip straight to: sudo lynceus-setup")
    _print(_CLOSING_RULE)


# --- CLI argparse ----------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="lynceus-bootstrap-kismet",
        description=(
            "Configure Kismet for Lynceus capture (kismet_site.conf source "
            "lines + kismet group membership), then point the operator at "
            "the web-UI ceremony (set password, create API key) that "
            "lynceus-setup picks up afterward. By default it assumes Kismet "
            "is already installed; pass --install to also install it via apt "
            "on Debian/Ubuntu/Kali. Idempotent: safe to re-run. Requires "
            "root (apt, setcap, /etc/kismet ownership). install.sh remains "
            "offline; this script is the one Lynceus CLI that uses the "
            "network beyond lynceus-import-argus, and only when --install "
            "is given."
        ),
    )
    p.add_argument(
        "--install",
        action="store_true",
        help=(
            "Install Kismet via its apt repo (Debian/Ubuntu/Kali) before "
            "configuring. Without this flag, bootstrap assumes Kismet is "
            "already present and only configures sources + group membership."
        ),
    )
    p.add_argument(
        "--skip-install",
        action="store_true",
        help=(
            "Deprecated no-op: skipping the apt install is now the default, "
            "so this flag has no effect. Accepted for backward compatibility "
            "(scripts that passed it still work). Use --install to opt into "
            "the apt install."
        ),
    )
    p.add_argument(
        "--interface",
        action="append",
        default=[],
        metavar="NAME",
        help=(
            "Add this interface to kismet_site.conf without auto-detection. "
            "May be given multiple times. Pairs with --interface-type to "
            "force a kind; defaults to 'wifi'."
        ),
    )
    p.add_argument(
        "--interface-type",
        choices=("wifi", "bt"),
        default="wifi",
        help=(
            "Kind for --interface entries when used. Default: %(default)s."
        ),
    )
    p.add_argument(
        "--no-network",
        action="store_true",
        help=(
            "Refuse any apt / network operation; overrides --install if both "
            "are given. Useful for offline operators who installed Kismet "
            "manually. (The default already performs no network operations, "
            "so this only matters alongside --install.)"
        ),
    )
    p.add_argument(
        "--reset-config",
        action="store_true",
        help=(
            "Back up the existing kismet_site.conf to "
            "kismet_site.conf.bak-<unix-ts>, then write a fresh file from "
            "the current interface detection. Use after removing an adapter "
            "so the prior source= line doesn't linger. Operator hand-edits "
            "outside the source= block (e.g. httpd_*, log_prefix) are "
            "preserved in the .bak file and can be restored with mv."
        ),
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Print every command + file write that would happen, without "
            "executing. Operator-facing prompts still appear, so the "
            "preview reflects the real interactive choices."
        ),
    )
    p.add_argument(
        "--yes",
        action="store_true",
        help=(
            "Accept every Y/n prompt with its default (Y). Useful for "
            "scripted bootstrap; the script still emits the same output."
        ),
    )
    p.add_argument(
        "--version",
        action="version",
        version=f"lynceus-bootstrap-kismet {__version__}",
    )
    return p


# --- Orchestrator ----------------------------------------------------------


#: sysfs class directories, as module attributes so a test can point them at a
#: fixture. Deliberately NOT default parameters like ``detect_wifi_monitor_
#: capable``'s: the check below runs deep inside ``_select_interfaces``, which
#: is driven by an argparse Namespace, and threading a path through it for
#: testability only would be worse than naming the two directories once.
_SYS_CLASS_NET = Path("/sys/class/net")
_SYS_CLASS_BLUETOOTH = Path("/sys/class/bluetooth")


def _warn_if_interface_absent(iface: str, kind: str) -> bool:
    """Warn when an operator-named capture interface is not on this system.

    Returns True if it is present.

    ⛔ A WARNING, never a refusal. ``--interface`` exists precisely to bypass
    detection -- a remote capture rig, or an adapter that will be plugged in
    later -- so blocking would break the workflow the flag was added for.

    But leaving it silent is the worse failure for this tool specifically.
    ``--interface wlan99`` wrote ``source=wlan99:type=linuxwifi`` and reported
    success; Kismet then captures nothing and the operator believes their
    sensor is watching. "Configured, capturing nothing" is indistinguishable
    from "nothing is out there" -- the same ambiguity the heartbeat and the
    Kismet-loss alert exist to remove, arriving here before either can help.
    """
    # ⛔ A sysfs lookup only means anything for a plain interface NAME. `base /
    # iface` is path arithmetic, not a child lookup: `""` and `"."` resolve to
    # `base` itself (which exists, so the check silently passed), and an
    # ABSOLUTE iface discards `base` entirely -- `--interface /etc/passwd` was
    # reported present. Measured: '', '.', '..', '/etc/passwd' and
    # 'wlan0/../wlan0' all returned present with NO warning, and every one of
    # them would then be written into kismet_site.conf as a capture source.
    # Kernel interface names cannot contain '/' or NUL and cannot be '.' or
    # '..', so anything else is not a name and no lookup can vindicate it.
    if (
        iface != Path(iface).name
        or iface in ("", ".", "..")
        or "/" in iface
        or "\0" in iface
    ):
        _print(
            f"  ! {iface!r} is not a valid interface name -- Kismet will capture "
            f"nothing from it. Interface names cannot contain '/' or be '.' / "
            f"'..'; pass the adapter name on its own, like 'wlan0' or 'hci0'."
        )
        return False

    base = _SYS_CLASS_NET if kind == "wifi" else _SYS_CLASS_BLUETOOTH
    # 🪤 A MISSING class tree is not evidence that the interface is missing --
    # `Path.exists()` returns False for it and never raises, so the OSError
    # branch below does not cover this. In a container with no /sys/class/net
    # mounted, every name produced a confident "not present" that meant nothing.
    # Same reasoning as the OSError branch: no evidence, so no claim.
    try:
        if not base.is_dir():
            return True
    except OSError:
        return True

    try:
        present = (base / iface).exists()
    except OSError:
        # Unreadable sysfs (container, hardened mount). Absence of evidence is
        # not evidence of absence: staying quiet is right, because a warning we
        # cannot substantiate is the noise that teaches operators to ignore it.
        return True
    if present:
        return True

    # ⛔ Absent from the tree implied by `kind` -- but is it simply the other
    # kind? `--interface-type` defaults to `wifi`, so an operator adding a
    # Bluetooth adapter with `--interface hci0` (the obvious invocation) used to
    # get `hci0 is not present under /sys/class/net ... otherwise check the
    # name`. Measured on a host with a real hci0: byte-identical to the warning
    # for `wlan99`, which genuinely does not exist. But the name was RIGHT and
    # only the kind was wrong, so an operator who checks the name, finds it
    # correct and dismisses the warning ends up with
    # `source=hci0:type=linuxwifi` -- which Kismet cannot open. That is the
    # exact "configured, capturing nothing" state this warning exists to
    # prevent, reached by following the warning's own advice.
    #
    # Two causes with opposite fixes must not share one sentence. The
    # information to separate them was already here: look in the other tree
    # before blaming the name.
    other = _SYS_CLASS_BLUETOOTH if kind == "wifi" else _SYS_CLASS_NET
    other_kind = "bt" if kind == "wifi" else "wifi"
    try:
        in_other = (other / iface).exists()
    except OSError:
        # Same reasoning as the base lookup: an unreadable OTHER tree means the
        # sharper diagnosis cannot be substantiated, so fall through to the
        # general one rather than guessing at a cause.
        in_other = False

    # ⛔ Being in the other tree is not enough to name a remedy, and getting
    # this wrong reintroduces the very defect this branch was added to fix.
    # `/sys/class/bluetooth` holds only bluetooth controllers, so a hit there
    # does prove `bt`. But `/sys/class/net` holds ethernet, loopback, bridges,
    # VLANs, tunnels and every veth a container ever made -- so a hit there
    # proves nothing about WIFI. Measured: `--interface eth0 --interface-type
    # bt` was advised to "pass --interface-type wifi", which yields
    # `source=eth0:type=linuxwifi` -- a source Kismet cannot capture with,
    # recommended in the tool's own voice. A concrete wrong remedy is worse
    # than the vague right one, so the wifi direction demands positive proof:
    # the `wireless` attribute, which the kernel creates only for cfg80211
    # devices.
    if in_other and other_kind == "wifi":
        try:
            in_other = (other / iface / "wireless").exists()
        except OSError:
            in_other = False

    if in_other:
        _print(
            f"  ! {iface} is not a {kind} interface, but it IS present under "
            f"{other}. Kismet would be told "
            f"'{build_source_line(iface, kind)}' and would capture nothing "
            f"from it. The name is right and the kind is wrong -- pass "
            f"--interface-type {other_kind}."
        )
        return False

    # Present as a network device but NOT wireless: also worth naming, because
    # "check the name" is wrong here too -- the name is fine and the device
    # simply cannot do what is being asked of it.
    try:
        wired = other_kind == "wifi" and (other / iface).exists()
    except OSError:
        wired = False
    if wired:
        _print(
            f"  ! {iface} is a network interface but not a wireless one (no "
            f"{other / iface / 'wireless'}), so Kismet cannot capture with it. "
            f"Lynceus needs a wifi adapter that supports monitor mode, or a "
            f"bluetooth controller with --interface-type bt."
        )
        return False

    _print(
        f"  ! {iface} is not present under {base} -- Kismet will capture "
        f"nothing from it. That is expected if the adapter is not plugged in "
        f"yet or lives on a remote rig; otherwise check the name."
    )
    return False


def describe_interface(iface: str, kind: str) -> str:
    """Render a plain-text descriptor for ``iface`` of ``kind`` from sysfs.

    Returns an empty string when no descriptive fields are readable
    (non-Linux host, sysfs hidden, kernel module loaded but device dir
    not yet populated). The caller treats an empty descriptor as "no
    disambiguator available" and falls back to the bare interface name
    in the prompt.

    ``kind`` is ``"wifi"`` or ``"bt"``: chooses /sys/class/net/ or
    /sys/class/bluetooth/ — the same convention used by the wizard's
    enumerate_capture_adapters helper. Sharing the descriptor logic
    with the wizard (via ``_adapter_descriptors``) keeps the bootstrap
    prompts and the web wizard rows showing identical text for the
    same physical adapter.
    """
    if kind == "wifi":
        device_dir = Path("/sys/class/net") / iface / "device"
    elif kind == "bt":
        device_dir = Path("/sys/class/bluetooth") / iface / "device"
    else:
        return ""
    enrichment = _enrich_adapter_from_sysfs(device_dir)
    return format_adapter_descriptor(enrichment)


def _select_interfaces(
    args: argparse.Namespace,
    input_fn: Callable[[str], str],
) -> tuple[list[str], list[str]]:
    """Return ``(wifi_to_configure, bt_to_configure)``.

    Operator flow:
      * --interface flags: bypass detection entirely (categorised by
        --interface-type).
      * Otherwise: enumerate, show, ask Y per interface.

    "No interfaces" is not an error -- the operator may have a remote
    capture rig they'll configure manually, or only one kind of radio.
    We log a note and continue.
    """
    if args.interface:
        kind = "wifi" if args.interface_type == "wifi" else "bt"
        # Each name is checked independently: one bad entry among several must
        # not be masked by the good ones, and a good one must not be flagged
        # because a sibling was wrong.
        for iface in args.interface:
            _warn_if_interface_absent(iface, kind)
        if kind == "wifi":
            return list(args.interface), []
        return [], list(args.interface)

    yes_default = args.yes
    yes_fn = (lambda q, default=True: True) if yes_default else (
        lambda q, default=True: _prompt_yes_no(
            q, default=default, input_fn=input_fn
        )
    )

    _print("")
    _print("Detecting capture interfaces...")
    wifi_candidates = detect_wifi_monitor_capable()
    bt_candidates = detect_bluetooth_interfaces()

    if not wifi_candidates:
        _print("  No Wi-Fi monitor-capable interfaces found.")
    if not bt_candidates:
        _print("  No Bluetooth controllers found.")

    wifi_selected: list[str] = []
    for iface in wifi_candidates:
        descriptor = describe_interface(iface, "wifi")
        label = f"{iface} — {descriptor}" if descriptor else iface
        if yes_fn(f"Use Wi-Fi interface {label} for Kismet capture?", True):
            wifi_selected.append(iface)

    bt_selected: list[str] = []
    for iface in bt_candidates:
        descriptor = describe_interface(iface, "bt")
        label = f"{iface} — {descriptor}" if descriptor else iface
        if yes_fn(f"Use Bluetooth controller {label} for Kismet capture?", True):
            bt_selected.append(iface)

    return wifi_selected, bt_selected


def run(args: argparse.Namespace, *, input_fn: Callable[[str], str] = input) -> int:
    """Main flow. Returns an exit code; main() forwards it to sys.exit."""

    # Root gate -- needed for apt, setcap, /etc/kismet ownership,
    # usermod. --dry-run is also gated so the preview reflects what an
    # operator would actually have to run.
    if not _is_root():
        _err(
            "lynceus-bootstrap-kismet: must run as root. "
            "Re-run with sudo: sudo lynceus-bootstrap-kismet"
        )
        return 2

    # Linux gate -- everything below assumes apt + /etc/os-release.
    if sys.platform != "linux":
        _err(
            f"lynceus-bootstrap-kismet: Linux only "
            f"(detected platform: {sys.platform}). On other platforms, "
            f"install Kismet manually and run lynceus-setup."
        )
        return 2

    # Install path -- OPT-IN as of v0.7.10. The default assumes Kismet is
    # already installed and only configures sources + group membership;
    # pass --install to add the apt repo and install the package. The old
    # default was the reverse (install unless --skip-install), so most
    # operators on a host that already has Kismet were prompted into an apt
    # path they didn't want. --skip-install is now the default behaviour
    # and is accepted as a no-op for backward compatibility. --no-network
    # refuses any apt/network work and so wins over an explicit --install.
    if args.no_network and args.install:
        _print(
            "--no-network refuses apt/network operations; not installing "
            "Kismet despite --install."
        )
    do_install = args.install and not args.no_network
    skip_install = not do_install

    # Distro gate guards ONLY the apt-install path; interface config + group
    # membership are distro-agnostic and run anywhere Linux + Kismet are
    # present. With the install flip this only matters when the operator
    # asked to install (--install) on a distro outside the apt matrix.
    distro_id, codename = detect_distro()
    distro_supported = distro_id is not None

    if not distro_supported and do_install:
        # Operator asked to install via apt on an unsupported distro: point
        # them at the manual-install instructions + exit 0.
        print_unsupported_pointer(distro_id)
        return 0

    if distro_supported and do_install:
        _print(
            f"Detected distro: {distro_id} (codename: {codename}). "
            f"Installing Kismet via apt."
        )
    elif distro_supported:
        _print(
            f"Detected distro: {distro_id} (codename: {codename}). "
            f"Assuming Kismet is already installed (pass --install to "
            f"install it via apt); configuring sources + permissions."
        )
    else:
        _print(
            "Unsupported distro for the Kismet apt-install path "
            "(handled distros: Debian, Ubuntu, Kali). Continuing with "
            "interface config + permissions only (Kismet assumed already "
            "installed; --install would install via apt on a supported "
            "distro)."
        )

    # v0.7.7 Touch 2: surface stale root-owned capture-helper lockfiles
    # before the operator commits to a fresh Kismet run. Non-blocking;
    # the operator runs the named cleanup commands manually (auto-removal
    # under /tmp's sticky bit is risky and could break an active session).
    warn_about_stale_lockfiles()

    # v0.7.7 Touch 8: surface lingering kismon* monitor-mode VIFs that
    # a prior Kismet runtime left in sysfs. Non-blocking; operator runs
    # `sudo iw dev <name> del` to clean up before the next capture.
    warn_about_lingering_kismon_vifs()

    key_not_repaired = False
    if not skip_install:
        if _kismet_installed():
            _print("kismet binary already on PATH.")
            if args.yes:
                # --yes accepts every Y/n prompt with its default. This
                # one defaults to N, so --yes skips re-install.
                proceed_install = False
            else:
                proceed_install = _prompt_yes_no(
                    "Re-run apt-get install kismet anyway?",
                    default=False,
                    input_fn=input_fn,
                )
            if proceed_install:
                install_kismet_apt_repo(codename or "", dry_run=args.dry_run)
                install_kismet_package(dry_run=args.dry_run)
            else:
                _print("Skipping apt install (kismet already present).")
                # An unusable key breaks every apt update on the host. Nothing
                # below needs apt, so a failure here does not stop the setup.
                try:
                    _repair_installed_key(dry_run=args.dry_run)
                except (BootstrapError, OSError) as exc:
                    _err(f"lynceus-bootstrap-kismet: {exc}")
                    key_not_repaired = True
        else:
            install_kismet_apt_repo(codename or "", dry_run=args.dry_run)
            install_kismet_package(dry_run=args.dry_run)
            if not args.dry_run and not _kismet_installed():
                raise BootstrapError(
                    "apt-get install succeeded but the 'kismet' binary "
                    "is not on PATH. Investigate before re-running."
                )

    # Site-config dir auto-detection. Apt/distro installs land under
    # /etc/kismet/; from-source builds default to /usr/local/etc/kismet/.
    site_conf_path = resolve_site_conf_path()

    # Interface selection -- always run. Configuration is the default
    # path; only the apt install is gated behind --install.
    wifi_selected, bt_selected = _select_interfaces(args, input_fn)

    site_conf_skipped = False
    backup_path: Path | None = None
    if not wifi_selected and not bt_selected:
        _print(
            "\nNo interfaces selected for kismet_site.conf. Skipping "
            "config patch."
        )
    elif site_conf_path is None:
        # Kismet config dir isn't laid down yet. Don't guess a path --
        # warn clearly with both candidates so the operator can install
        # Kismet then re-run.
        candidates = ", ".join(str(d) for d in KISMET_SITE_CONF_DIRS)
        _print(
            f"\nWARNING: no Kismet config directory found. Looked for: "
            f"{candidates}. Skipping kismet_site.conf patch -- install "
            f"Kismet first, then re-run lynceus-bootstrap-kismet to apply "
            f"interface config."
        )
        site_conf_skipped = True
    else:
        if args.reset_config:
            backup_path = backup_kismet_site_conf(
                site_conf_path, dry_run=args.dry_run
            )
            if backup_path is not None:
                done = "would back up" if args.dry_run else "backed up"
                _print(
                    f"\n--reset-config: {done} existing "
                    f"{site_conf_path} -> {backup_path}"
                )
            else:
                _print(
                    f"\n--reset-config: no existing {site_conf_path} to "
                    f"back up; writing fresh."
                )
        _print(f"\nUsing kismet_site.conf at {site_conf_path}")
        patch_kismet_site_conf(
            site_conf_path,
            wifi_selected,
            bt_selected,
            dry_run=args.dry_run,
            start_empty=args.reset_config,
        )

    # Group membership -- the .deb postinst creates the group + sets
    # capabilities; on non-apt installs (from-source, manual) the
    # operator may have created the group themselves or Kismet may
    # have done it during install. Either way, surface a missing group
    # rather than paper over.
    operator = _real_operator_user()
    if operator is None:
        _print(
            "\nNote: SUDO_USER not set or runs as root. Skipping kismet "
            "group membership step -- the user that will run Kismet "
            "should be added manually:"
        )
        _print(f"  sudo usermod -aG {KISMET_GROUP} <user>")
    else:
        if not _group_exists(KISMET_GROUP):
            # On supported distros, missing group means the apt postinst
            # didn't behave -- worth investigating before adding caps
            # via some other path. On unsupported distros it likely
            # means Kismet's group ceremony hasn't run yet (operator
            # is mid-install). Same exit 1 either way; the message
            # tells them which case they're in.
            if distro_supported:
                _err(
                    f"\nERROR: {KISMET_GROUP!r} group does not exist. The "
                    f"Kismet .deb is expected to create it during "
                    f"postinst; if it isn't there, the package install "
                    f"didn't complete cleanly. Check `dpkg -l kismet` "
                    f"and the install log."
                )
            else:
                _err(
                    f"\nERROR: {KISMET_GROUP!r} group does not exist. On a "
                    f"non-apt Kismet install, this usually means Kismet "
                    f"is not installed yet, or the build did not create "
                    f"the group. Install Kismet first (see "
                    f"https://www.kismetwireless.net/packages/), then "
                    f"re-run lynceus-bootstrap-kismet."
                )
            return 1
        if _user_in_group(operator, KISMET_GROUP):
            _print(f"\n{operator} is already in the {KISMET_GROUP} group; skipping usermod.")
        else:
            add_user_to_kismet_group(operator, dry_run=args.dry_run)

    print_closing_pointer(
        operator,
        skip_install=skip_install,
        distro_supported=distro_supported,
        kismet_on_path=_kismet_installed(),
        site_conf_path=site_conf_path,
        site_conf_skipped=site_conf_skipped,
        backup_path=backup_path,
        dry_run=args.dry_run,
    )
    if key_not_repaired:
        _err(
            "lynceus-bootstrap-kismet: the Kismet signing key was not repaired "
            "(see the error above)."
        )
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        return run(args)
    except BootstrapError as exc:
        _err(f"lynceus-bootstrap-kismet: {exc}")
        return 1
    except OSError as exc:
        # Root can still be refused: read-only mount, immutable file, full
        # disk. Same contract as BootstrapError: a message and exit 1.
        _err(
            f"lynceus-bootstrap-kismet: stopped by a system error: {exc}. "
            f"Fix it and re-run."
        )
        return 1
    except KeyboardInterrupt:
        # Ctrl-C mid-run (e.g. during the apt step) should read as a clean
        # cancellation, not Python's default unhandled-exception traceback.
        # Exit 130 (128 + SIGINT) matches lynceus-setup's convention.
        _err("\nlynceus-bootstrap-kismet: cancelled.")
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
