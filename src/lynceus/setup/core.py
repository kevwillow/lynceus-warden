"""Pure config-application core for ``lynceus-setup``.

This module owns the deterministic side-effect chain that lynceus-setup
performs once the operator has answered every prompt: write
``lynceus.yaml``, scaffold ``severity_overrides.yaml``, create + chown
``data_dir`` and ``log_dir``, subprocess into ``lynceus-import-argus``
to import the bundled watchlist, and (when the caller has decided)
write ``rules.yaml``.

The chain is wrapped in ``apply_config(config, ...)`` so neither the
CLI wizard (``lynceus.cli.setup``) nor the eventual run-once web wizard
(Phase 2) has to re-implement the order-sensitive permissions sequence
that closes rc1 bugs S1, S2, and Bug 6. The two frontends differ only
in how they collect input and stream progress — see ``ProgressSink``.

All file-write helpers preserved verbatim from the pre-refactor
``lynceus.cli.setup`` module. They are re-exported there for back-compat
so the 200 existing setup-wizard tests' import paths keep working.
"""

from __future__ import annotations

import errno
import importlib.resources
import logging
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import TypeAdapter, ValidationError

from lynceus import paths
from lynceus.ble_bridge_checks import bridge_source_name
from lynceus.config import BleBridgeConfig, Config
from lynceus.kismet import KismetClient
from lynceus.redact import load_yaml, url_without_password
from lynceus.setup.models import ApplyReport, ApplyStep, ArgusChoice, ProgressSink
from lynceus.yaml_duplicates import warn_duplicate_keys

logger = logging.getLogger(__name__)


# --- Errors -----------------------------------------------------------------


class SetupError(Exception):
    """Raised by the wizard helpers for operator-actionable failures.

    Caught at the ``run_wizard`` boundary and rendered to stderr with a
    non-zero exit code. Distinguished from ad-hoc ``RuntimeError`` so a
    test can assert exactly which failure mode it's exercising.
    """


# --- Platform indirection ---------------------------------------------------


def _is_windows() -> bool:
    """Indirection point for tests — monkeypatch this rather than ``os.name``,
    which would also flip pathlib's native Path subclass at runtime.

    That is not a style preference. ``os.name`` reaches the interpreter-wide
    ``os`` singleton, so a ``"nt"`` patch on POSIX makes pytest's own failure
    reporting build a WindowsPath and raise NotImplementedError, which pytest
    escalates to INTERNALERROR and which aborts the whole session. Measured:
    it killed the first Linux run of this suite at 42%.
    """
    return os.name == "nt"


def _is_macos() -> bool:
    """Indirection point for tests — monkeypatch this rather than
    ``sys.platform``, for the same reason as ``_is_windows``."""
    return sys.platform == "darwin"


def _frontend_is_windows() -> bool:
    """Lazy lookup of ``_is_windows`` through the CLI frontend module.

    The 200-test suite predates the F6 Phase 1 split and pins the
    "are we on Windows?" branch via ``monkeypatch.setattr(wiz,
    "_is_windows", ...)``. After the move, the file-write helpers in
    this module would consult their own module-local ``_is_windows``,
    so the test patch on ``cli.setup._is_windows`` would not reach
    them. Routing the check through the CLI frontend at call time
    preserves the existing test seam without a 30-site test edit.

    The import is intentionally lazy: ``cli.setup`` re-imports from
    this module at load time, so an eager import here would cycle. By
    call time both modules are fully loaded and the lookup is a
    ``sys.modules`` dict hit.
    """
    from lynceus.cli import setup as _frontend
    return _frontend._is_windows()


def _frontend_is_macos() -> bool:
    """Lazy lookup of ``_is_macos`` through the CLI frontend module.

    Same seam and same laziness rationale as ``_frontend_is_windows``; see
    that docstring. Exists so the ``--system`` Linux-only guards below can be
    driven from a test without patching ``sys.platform``, which is the
    interpreter-wide singleton and therefore also steers ``paths._platform()``
    and anything else in the process that reads it.
    """
    from lynceus.cli import setup as _frontend
    return _frontend._is_macos()


def _frontend_render_config_yaml(answers: dict) -> str:
    """Late lookup of ``render_config_yaml`` through the CLI frontend.

    Same compat shim as ``_frontend_is_windows``: the legacy test
    ``test_existing_rules_path_in_lynceus_yaml_does_not_duplicate``
    patches ``wiz.render_config_yaml`` to inject a pre-existing
    ``rules_path:`` and asserts that the post-render append-rules-path
    code path detects the existing key and skips the duplicate. The
    patched render must reach ``apply_config``'s render call, which
    would otherwise resolve to this module's local binding and miss
    the patch.
    """
    from lynceus.cli import setup as _frontend
    return _frontend.render_config_yaml(answers)


def _make_verify_kismet_client(config: Config) -> KismetClient:
    """Construct the ``KismetClient`` used by the source-name cross-check.

    Indirection point for tests — monkeypatching this is the clean way
    to inject a fake source-listing response without touching the
    production HTTP-client constructor. Production callers (CLI + web
    wizards) never override it; they get a real client wired against
    the validated ``Config.kismet_url`` / ``Config.kismet_api_key``.
    """
    return KismetClient(config.kismet_url, config.kismet_api_key)


# Recovery copy reused by every non-OK outcome of the cross-check.
# Plain English, no jargon ("source_allowlist gate" stays in code).
# Single source of truth so the skipped / warning messages stay in
# lockstep as the operator copy iterates.
#
# Names the apt-supported distro matrix (Debian / Ubuntu / Kali) and
# the --install opt-in inline so operators recognise that the bare
# invocation -- which no longer touches apt after the default flip --
# is the universal path that configures sources on any distro, while
# --install is the Debian/Ubuntu/Kali opt-in that also apt-installs
# Kismet. Cross-references DEPLOYMENT.md for the manual-install steps
# non-apt distros need.
_VERIFY_KISMET_SOURCES_RECOVERY = (
    "Run lynceus-bootstrap-kismet (it configures capture sources "
    "without touching apt; on Debian/Ubuntu/Kali add --install to also "
    "install Kismet -- see docs/DEPLOYMENT.md) if you haven't yet, or "
    "check kismet_site.conf source names."
)


def _frontend_import_bundled_watchlist(
    db_path: str, override_file: str | None
) -> tuple[bool, str]:
    """Late lookup of ``import_bundled_watchlist`` through the CLI frontend.

    Seven legacy tests stub the bundled-import subprocess via
    ``monkeypatch.setattr(wiz, "import_bundled_watchlist", fake_bundled)``
    and drive ``run_wizard`` end-to-end. After the move, ``apply_config``
    calling ``import_bundled_watchlist`` directly would hit this
    module's binding, not the patched ``wiz.`` binding. Routing through
    ``cli.setup`` at call time preserves the test seam.
    """
    from lynceus.cli import setup as _frontend
    return _frontend.import_bundled_watchlist(
        db_path=db_path, override_file=override_file
    )


# --- Atomic writes + system-mode permissions --------------------------------
#
# rc1 had three independent footguns in the way it laid down state under
# ``--system`` mode:
#
#   * Bug 6: config written 0600 root:root → ``User=lynceus`` daemon could
#     not read it → unit failed on first start.
#   * S1:    data_dir + lynceus.db owned by root → daemon could not write
#     → first poll failed with "attempt to write a readonly database".
#   * S2:    secrets-bearing config briefly world-readable between
#     ``write_text`` and the follow-up ``chmod`` (race window in BOTH user
#     and system mode).
#
# The fix is a coordinated change: ``_atomic_write`` collapses the S2
# race by setting the target mode at fd-creation time, and the
# ``_apply_system_perms_*`` helpers give system mode a clean ownership
# story (``root:lynceus 0640`` for files, ``lynceus:lynceus 0750`` for
# directories the daemon must write to). User mode behaviour is
# unchanged — the helpers are wired in only when ``scope == "system"``.


def _atomic_write(path: Path, content: str, *, mode: int = 0o600) -> None:
    """Write ``content`` to ``path``, leaving it at exactly ``mode``.

    Closes the S2 race: the legacy "write the file then chmod" two-step
    leaves a window in which the file exists with umask-derived bits
    (typically world-readable ``0o644``) before the chmod lands. Anyone
    reading the file in that interval sees the secret-bearing config
    in the clear. Setting the mode in the ``os.open`` flags eliminates
    that window for a file being CREATED.

    ⛔ ``os.open``'s ``mode`` argument applies to creation ONLY. POSIX
    ignores it when the path already exists, and ``O_TRUNC`` empties the
    file without touching a single permission bit. So on the rewrite path
    -- an operator reconfiguring, which is the common case -- a
    pre-existing ``0o644`` ``lynceus.yaml`` survived untouched and was
    refilled with the Kismet API key and ntfy topic in cleartext. The
    ``os.fchmod`` below is what actually makes the mode true; it runs
    against the open descriptor before any content is written, so the
    secret is never on disk under the old, broader bits.

    🪤 ``cli.bootstrap_kismet._atomic_write_bytes`` needs the OPPOSITE
    fix and the two must not be conflated. That one writes a tmpfile and
    ``os.replace``s it, producing a NEW inode whose mode would otherwise
    reset an operator's hardening, so it *preserves* the existing mode.
    This one reuses the SAME inode, so it must *enforce*. Pinned by
    ``tests/test_setup_core_file_modes.py`` and
    ``tests/test_bootstrap_kismet_file_modes.py`` respectively.

    On Windows the POSIX mode bits are meaningless, so we fall back to
    ``path.write_text`` to match the chmod-skip pattern used elsewhere.
    """
    if _frontend_is_windows():
        path.write_text(content, encoding="utf-8")
        return
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        # Enforce on the descriptor, not the path: fchmod cannot be raced
        # by a symlink swap between the open and the chmod, and the file
        # is still empty here because O_TRUNC has already run.
        os.fchmod(fh.fileno(), mode)
        fh.write(content)


def _apply_system_perms_to_file(path: Path, *, group: str = "lynceus", mode: int = 0o640) -> None:
    """Set ``root:<group>`` ownership and ``mode`` on a system-mode file.

    Used for ``/etc/lynceus/lynceus.yaml`` and the severity-overrides
    file: the config is owned by root (so a compromised daemon cannot
    rewrite its own config) but readable by the lynceus group (so the
    ``User=lynceus`` daemon can actually load it).
    """
    if _frontend_is_windows():
        return
    if _frontend_is_macos():
        raise SetupError("--system mode is Linux-only with systemd; not supported on macOS.")
    import grp

    try:
        gid = grp.getgrnam(group).gr_gid
    except KeyError as exc:
        raise SetupError(
            f"Group '{group}' does not exist. "
            "Run `sudo ./install.sh --system` first to create the system user/group."
        ) from exc
    os.chown(str(path), 0, gid)
    os.chmod(str(path), mode)


def _apply_system_perms_to_dir(
    path: Path,
    *,
    owner: str = "lynceus",
    group: str = "lynceus",
    mode: int = 0o750,
) -> None:
    """Set ``<owner>:<group>`` ownership and ``mode`` on a system-mode dir.

    Used for ``/var/lib/lynceus`` and ``/var/log/lynceus``: the daemon
    needs to create files in these directories, so they must be owned
    by the lynceus user, not root. Same shape as
    ``_apply_system_perms_to_file`` but resolves a UID too.
    """
    if _frontend_is_windows():
        return
    if _frontend_is_macos():
        raise SetupError("--system mode is Linux-only with systemd; not supported on macOS.")
    import grp
    import pwd

    try:
        uid = pwd.getpwnam(owner).pw_uid
    except KeyError as exc:
        raise SetupError(
            f"User '{owner}' does not exist. "
            "Run `sudo ./install.sh --system` first to create the system user/group."
        ) from exc
    try:
        gid = grp.getgrnam(group).gr_gid
    except KeyError as exc:
        raise SetupError(
            f"Group '{group}' does not exist. "
            "Run `sudo ./install.sh --system` first to create the system user/group."
        ) from exc
    os.chown(str(path), uid, gid)
    os.chmod(str(path), mode)


def _chown_db_files(db_path: Path, *, owner: str = "lynceus", group: str = "lynceus") -> list[str]:
    """Give the DB and its sidecars to ``owner:group`` at ``0o640``.

    ⛔ **Through a descriptor opened with O_NOFOLLOW, never by path.** This
    runs as root inside the data directory, which the lynceus user owns, so
    that user can plant ``lynceus.db-wal -> /etc/shadow``. ``is_file``,
    ``os.chown`` and ``os.chmod`` all follow symlinks and would hand root's
    file to the daemon account. A symlink fails the open (ELOOP) and is
    skipped; anything that is not a regular file is skipped too. Cold review
    2026-12-12.
    """
    import grp
    import pwd

    try:
        uid = pwd.getpwnam(owner).pw_uid
        gid = grp.getgrnam(group).gr_gid
    except KeyError as exc:
        raise SetupError(
            f"User or group '{owner}:{group}' does not exist. "
            "Run `sudo ./install.sh --system` first to create the system user/group."
        ) from exc
    chowned: list[str] = []
    # Only what SQLite makes: a backup beside a moved database is the operator's.
    for suffix in ("", "-journal", "-shm", "-wal"):
        candidate = db_path.with_name(db_path.name + suffix)
        try:
            fd = os.open(str(candidate), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as exc:
            # A symlink (ELOOP), a file that is not there (ENOENT) or a
            # socket (ENXIO) is skipped. Anything else is a real failure: the
            # DB would stay root-owned, so it must not read as success.
            if exc.errno in (errno.ELOOP, errno.ENOENT):
                continue
            if exc.errno == errno.ENXIO:
                try:
                    is_socket = stat.S_ISSOCK(os.lstat(candidate).st_mode)
                except FileNotFoundError:
                    continue
                if is_socket:
                    continue
            raise
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                continue
            os.fchown(fd, uid, gid)
            os.fchmod(fd, 0o640)
        finally:
            os.close(fd)
        chowned.append(str(candidate))
    return chowned


# --- Defaults ---------------------------------------------------------------

DEFAULT_UI_PORT = 8765
# Bound the bundled-watchlist subprocess so a stuck lynceus-import-argus
# cannot wedge --system setup at the import step with no visible
# progress. Sized for the 22k-row bundled CSV running on Pi-class
# hardware (Raspberry Pi 4/5 on SD-card storage): cli/import_argus.py's
# pass-3 commits per row (one `db.transaction()` block per survivor), so
# wall-clock import time on a Pi SD card is dominated by sqlite fsync
# and can run several minutes. The previous 120s ceiling was sized for
# a much smaller bundled CSV and fired on real Pi hardware during the
# v0.7.0 Linux smoke. 600s gives generous headroom; any real import
# that needs longer wants to be the operator's explicit follow-up
# `lynceus-import-argus --from-github` rather than the wizard's
# auto-import.
BUNDLED_IMPORT_TIMEOUT_SECONDS = 600


SEVERITY_OVERRIDES_TEMPLATE = """\
# Lynceus severity overrides — consumed by TWO layers:
#
#   IMPORT-TIME (lynceus-import-argus --override-file): keys
#     vendor_overrides, geographic_filter, confidence_downgrade_threshold.
#     Edits require re-importing to apply.
#
#   RUNTIME (the poller / daemon): keys device_category_severity,
#     suppress_categories, suppress_vendors, pattern_overrides,
#     vendor_severity. Edits require only a daemon restart;
#     already-imported rows fire at the new severity (or are
#     suppressed) without re-importing.
#
# Each section is optional. Uncomment and edit only what you want to change.
# Each section below carries an inline `# LAYER:` tag so it's clear which
# layer (and what action) the change requires.

# vendor_overrides:           # LAYER: IMPORT-TIME — re-import to apply
#   # Force a specific severity for any record from this manufacturer at
#   # IMPORT time. Use the literal string "drop" to skip records from a
#   # vendor entirely — that "drop" is import-skip semantics (the row
#   # never lands in the DB). For RUNTIME-only vendor suppression on
#   # already-imported rows, use suppress_vendors below instead; for
#   # RUNTIME-only vendor severity tuning, use vendor_severity below.
#   "ACME Surveillance Inc": high
#   "Hobbyist Drone Co":     drop

# vendor_severity:            # LAYER: RUNTIME — daemon restart applies live
#   # Vendor-level severity remap. Maps manufacturer strings
#   # (case-insensitive exact match on the watchlist row's
#   # manufacturer, same comparison shape as suppress_vendors below)
#   # to a severity literal (low / med / high). The runtime remap
#   # counterpart to suppress_vendors: tune severity across every
#   # device from a vendor without enumerating individual rows.
#   #
#   # Precedence: more specific than device_category_severity (a
#   # vendor remap on an alpr device wins over alpr → med); less
#   # specific than pattern_overrides (a row-level remap on the same
#   # row wins over the vendor remap). Suppression at either layer
#   # (suppress_vendors / suppress_categories) always wins — vendor
#   # remap is not an UNSUPPRESS knob.
#   #
#   # Distinct from import-time vendor_overrides above: that key's
#   # "drop" sentinel means skip-at-import. vendor_severity is a
#   # separate RUNTIME key so the "drop" semantic stays unambiguous.
#   #
#   # Example: bump every surveillance camera vendor to high
#   # regardless of category:
#   #   "Axon Enterprise, Inc.": high
#   #   "Flock Safety":          high

# device_category_severity:   # LAYER: BOTH — daemon restart applies live
#   # Remap the severity for an Argus device_category.
#   # Import time bakes this into the watchlist row at write time;
#   # the poller re-applies it at alert time on top of whatever was
#   # baked, so an edit takes effect on the next daemon restart with
#   # no re-import needed. Built-ins:
#   #   imsi_catcher=high, alpr=high, body_cam=med, drone=med,
#   #   gunshot_detect=med, hacking_tool=high, in_vehicle_router=med,
#   #   unknown=low.
#   imsi_catcher: high
#   drone: low
#   # automotive_telematics: med
#   # # Forward-compat category from Argus §F.1. Argus v1.4.1 ships the
#   # # `automotive_telematics` device_category enum value but with zero
#   # # active rows; the Parrot Automotive arm and v1.4.2 cellular-IoT
#   # # vendor backlog will populate the category later. Seating the
#   # # hint at `med` now so operator severity is already tuned when
#   # # the data lands. (Argus engineer's "medium" → Lynceus's "med"
#   # # literal; `medium` is not in VALID_SEVERITIES and would silently
#   # # disable the override.)

# pattern_overrides:          # LAYER: RUNTIME — daemon restart applies live
#   # Row-level severity remap keyed by argus_record_id (16-hex
#   # stable Argus identifier on watchlist_metadata.argus_record_id).
#   # More specific than device_category_severity above — carves
#   # individual rows out of the category-level default. Less
#   # specific than suppress_categories / suppress_vendors above:
#   # if either suppression layer fires for a row, this remap is
#   # never consulted (per-row UNSUPPRESS is not a feature). Only
#   # rows imported from Argus have argus_record_id populated;
#   # operator-supplied rows seeded via lynceus-seed-watchlist
#   # without metadata fall through to the category layer.
#   #
#   # Find an argus_record_id for a row of interest with:
#   #   sqlite3 lynceus.db "SELECT m.argus_record_id, w.pattern,
#   #                              w.severity, m.vendor
#   #                       FROM watchlist w
#   #                       JOIN watchlist_metadata m
#   #                         ON w.id = m.watchlist_id
#   #                       LIMIT 5;"
#   #
#   # Example: bump a specific row from baked low → high.
#   #   "a1b2c3d4e5f60718": high

# suppress_categories:        # LAYER: RUNTIME — daemon restart applies live
#   # Categories listed here produce NO alerts at runtime, even if
#   # delegation rules in rules.yaml are active for the matched
#   # pattern_type. The matching row stays in the watchlist DB (the
#   # importer is unaffected); only alert emission is suppressed.
#   # Useful when an operator wants to keep enrichment metadata for
#   # a category without producing alerts on it.
#   # - some_category

# suppress_vendors:           # LAYER: RUNTIME — daemon restart applies live
#   # Manufacturers listed here produce NO alerts at runtime, even if
#   # delegation rules in rules.yaml are active for the matched
#   # pattern_type. Comparison is case-insensitive exact match
#   # (lowercase + whitespace-trim normalization applied to both sides),
#   # so casing and accidental leading/trailing spaces do not matter —
#   # but partial substrings do NOT match (use vendor_overrides above
#   # for import-time skip-by-substring).
#   # Use the canonical vendor string from the watchlist row (the same
#   # string the Argus CSV exports in the `manufacturer` column).
#   # Runtime cousin of vendor_overrides' "drop" sentinel; the watchlist
#   # row stays in the DB, only alert emission is silenced. Vendor
#   # suppression takes precedence over the category-driven keys above.
#   # - "Mitsubishi Electric US, Inc."

# geographic_filter:          # LAYER: IMPORT-TIME — re-import to apply
#   # Only import records whose geographic_scope matches one of these values
#   # (records with scope "global" are always kept). Empty/unset = no filter.
#   - US
#   - global

# confidence_downgrade_threshold: 70   # LAYER: IMPORT-TIME — re-import to apply
# # Argus records below this confidence (0-100) get their severity downgraded
# # one notch (high -> med, med -> low) at import. Set to 0 to disable.

# argus_schema_version_accept_list:   # LAYER: IMPORT-TIME — re-import to apply
#   # Operator-tunable accept-list for the Argus CSV's
#   # `# meta: schema_version=N` ingress value. Values outside this
#   # list trip a WARNING-without-abort during import; values in the
#   # list are accepted silently. Defaults to ["25", "26"] (the
#   # v1.4.1 transition window — pre-Phase-1 regen anchor exports
#   # were tagged "25", v1.4.1 ships at "26"). Set to null or [] to
#   # disable the check entirely; older Argus exports without a
#   # schema_version key always pass silently (no regression for
#   # archived-export imports).
#   - "25"
#   - "26"
"""


# --- YAML serialization helpers ---------------------------------------------


def _yaml_str(value: str) -> str:
    """Quote a string for safe inclusion in a single-line YAML value."""
    if value is None:
        return "null"
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    # YAML reads a line break inside quotes as a space.
    escaped = "".join(c if c.isprintable() else f"\\U{ord(c):08x}" for c in escaped)
    return f'"{escaped}"'


def _yaml_bool(value: bool) -> str:
    return "true" if value else "false"


# Kept in step with the model default rather than restated, so the emitted
# file and BleBridgeConfig cannot drift apart.
_DEFAULT_BLE_ADAPTER = BleBridgeConfig().adapter


# --- Config write -----------------------------------------------------------


def _previous_heartbeat_enabled(target: Path) -> bool:
    """The operator's current ``heartbeat_enabled``, or ``False`` if unknowable.

    Seeds the wizard's heartbeat prompt on a ``--reconfigure`` run so pressing
    Enter keeps what is already there. Without it, the prompt would default to
    ``False`` and the wizard would offer switching off a safety feature as the
    path of least resistance.

    ⛔ Deliberately does NOT go through ``Config``. This runs before the wizard
    has collected anything, on a file the operator may have broken -- and the
    whole reason they are re-running setup may be that the config no longer
    loads. Raising here, or refusing to prompt, would make a bad config
    unfixable by the tool whose job is to fix it. Every failure returns the
    ``False`` default and the operator is asked normally.

    ⚠️ ``False`` on an unreadable file is not a silent clobber: the prompt is
    still shown and answered, and the value the operator gives is what gets
    written.
    """
    try:
        raw = yaml.safe_load(target.read_text(encoding="utf-8"))
        # Read it the way Config does: `1` and a quoted "true" are also on.
        return TypeAdapter(bool).validate_python(raw["heartbeat_enabled"])
    # ValueError: bytes that are not UTF-8, an impossible date, not a bool.
    # KeyError and TypeError: no such key, or the file is not a mapping.
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError):
        return False


_NTFY_PAIR = {"ntfy_url": "http://placeholder.invalid", "ntfy_topic": "placeholder"}

#: The settings in lynceus.yaml that the wizards ask about.
_ASKED_SETTINGS = (
    "kismet_url",
    "kismet_api_key",
    "kismet_sources",
    "capture",
    "ble_bridge",
    "ntfy_url",
    "ntfy_topic",
    "min_rssi",
    "heartbeat_enabled",
    "severity_overrides_path",
)


def stored_answers(path: Path) -> tuple[dict | None, str | None, list[str]]:
    """``(answers, problem, rejected)`` for ``--reconfigure``.

    ``answers`` is what each wizard question holds in the existing file, as the
    daemon reads it, so Enter can keep it. None when there is nothing to read,
    and then ``problem`` says why if the file is there. ``rejected`` names the
    settings ``Config`` refuses, which are offered their defaults.
    """
    existing, problem = _existing_mapping(path)
    if problem is not None or not existing:
        return None, problem, []
    good: dict = {}
    rejected: list[str] = []
    for key in _ASKED_SETTINGS:
        # The wizard writes both ntfy settings empty when ntfy is off.
        if existing.get(key) is None or (key in _NTFY_PAIR and existing[key] == ""):
            continue
        # One at a time, so one bad value does not lose the others. Config wants
        # ntfy_url and ntfy_topic together.
        try:
            Config(**{**(_NTFY_PAIR if key in _NTFY_PAIR else {}), key: existing[key]})
        except ValidationError:
            rejected.append(key)
        else:
            good[key] = existing[key]
    # A stored key or topic was set for the stored address, not for the default.
    for address, secret in (("kismet_url", "kismet_api_key"), ("ntfy_url", "ntfy_topic")):
        if address in rejected:
            good.pop(secret, None)
    pair = {key: good.pop(key) for key in _NTFY_PAIR if key in good}
    config = Config(**good)
    ntfy = Config(**{**_NTFY_PAIR, **pair})
    answers = _answers_from_config(config)
    answers.update(
        ntfy_url=(ntfy.ntfy_url or "") if "ntfy_url" in pair else "",
        ntfy_topic=(ntfy.ntfy_topic or "") if "ntfy_topic" in pair else "",
        kismet_sources=config.kismet_sources,
        min_rssi=config.min_rssi,
        severity_overrides_path=config.severity_overrides_path,
    )
    del answers["ble_bridge_flush_interval"]  # not asked; apply_config keeps it
    if "min_rssi" in rejected:
        del answers["min_rssi"]  # so the wizard's own default is offered, not "no floor"
    return answers, None, rejected


def sources_not_listed(stored: dict, sources: list[dict]) -> list[str]:
    """The stored capture sources that Kismet lists by neither name nor interface.

    The name of the Bluetooth bridge is not among them: Kismet never lists it.
    """
    known = {src.get(key) for src in sources for key in ("name", "interface")}
    known.add(bridge_source_name(stored["ble_bridge_adapter"]))
    return [name for name in stored["kismet_sources"] or [] if name not in known]


def same_address(a: str, b: str) -> bool:
    """True when two addresses differ at most in their login."""
    return url_without_password(a or "") == url_without_password(b or "")


def render_config_yaml(answers: dict) -> str:
    """Build the lynceus.yaml content with section comments. Hand-rolled so
    the operator gets explanatory comments, not a bare yaml.safe_dump."""
    sources_lines = ["kismet_sources:"]
    for src in answers["kismet_sources"]:
        sources_lines.append(f"  - {_yaml_str(src)}")
    lines = [
        "# Lynceus configuration — generated by lynceus-setup.",
        "# Edit this file directly, or re-run `lynceus-setup --reconfigure`.",
        "",
        "# --- Kismet source ---",
        "# REST API endpoint and the cookie token used to authenticate.",
        f"kismet_url: {_yaml_str(answers['kismet_url'])}",
        f"kismet_api_key: {_yaml_str(answers['kismet_api_key'])}",
        "",
        "# --- Capture sources ---",
        "# Inclusive filter on Kismet source (adapter) names. Only observations",
        "# from listed sources are processed; others are silently dropped.",
        *sources_lines,
        "",
        "# --- Tier 1 passive metadata capture ---",
        "# Privacy-sensitive toggles. probe_ssids reveals device WiFi history",
        "# (off by default). ble_friendly_names captures BLE GAP advertisement",
        "# names — broadcast publicly with intent (on by default).",
        "capture:",
        f"  probe_ssids: {_yaml_bool(answers['probe_ssids'])}",
        f"  ble_friendly_names: {_yaml_bool(answers['ble_friendly_names'])}",
        "",
        "# --- Passive BLE bridge (opt-in, off unless you asked for it) ---",
        "# This is a capture path of its own, NOT a decoder over Kismet's data:",
        "# Kismet's Bluetooth datasource hands over no advertisement payload, so",
        "# the bridge opens its own passive scan to get one. It therefore needs",
        "# an adapter Kismet is not already capturing on — check kismet_sources",
        "# above and Kismet's own source= lines. Passive throughout: it listens",
        "# and matches, and never connects, pairs, or probes.",
        "ble_bridge:",
        f"  enabled: {_yaml_bool(answers.get('ble_bridge_enabled', False))}",
        f"  adapter: {_yaml_str(answers.get('ble_bridge_adapter') or _DEFAULT_BLE_ADAPTER)}",
        # ⛔ `flush_interval` is the one BleBridgeConfig field the wizard never
        # asks about, and `ble_bridge:` as a whole IS rewritten here — so unlike
        # the top-level settings it cannot be rescued by carry_forward_settings
        # (appending a second `ble_bridge:` key would make YAML take the last
        # one and drop enabled/adapter with it). Emitted only when set, so a
        # fresh install's file is unchanged.
        # `test_no_unhandled_wizard_owned_subkey` DERIVES the unowned nested
        # sub-keys and fails if a new one appears, rather than trusting this
        # comment to stay true.
        *(
            [f"  flush_interval: {int(answers['ble_bridge_flush_interval'])}"]
            if answers.get("ble_bridge_flush_interval") is not None
            else []
        ),
        "",
        "# --- Notifications (ntfy) ---",
        "# Topic acts as the shared secret — anyone who knows it can publish",
        "# AND subscribe. Pick something unguessable. Empty strings disable ntfy.",
        f"ntfy_url: {_yaml_str(answers['ntfy_url'])}",
        f"ntfy_topic: {_yaml_str(answers['ntfy_topic'])}",
        "",
        "# --- Heartbeat / dead-man's switch ---",
        "# The only feature that pushes when nothing has happened. Off unless you",
        "# asked for it. It names a wedged poll loop, failing persists and",
        "# undelivered alerts rather than claiming health it has not verified --",
        "# a cheerful 'still watching' sent while ingest is dead is worse than",
        "# no heartbeat at all. A quiet RF environment is deliberately NOT",
        "# unhealthy.",
        # ⛔ The wizard ASKS about this now, so the renderer owns it and emits
        # it unconditionally. That makes seeding the prompt from the operator's
        # CURRENT value load-bearing rather than a nicety: `carry_forward_
        # settings` derives its preserved set by parsing this text, so an
        # emitted key is no longer protected by it, and a prompt defaulting to
        # False would let Enter switch off a heartbeat somebody turned on by
        # hand. Both frontends seed it with `_previous_heartbeat_
        # enabled` -- cli/setup.py's prompt and web/steps_capture.py's box.
        #
        # ⚠️ That function's docstring names `heartbeat_enabled` as its flagship
        # example of a hand-edited setting a re-run destroyed. It is no longer
        # an example of that, because it is no longer unasked. Changing this
        # without moving the seeding is how it becomes one again.
        f"heartbeat_enabled: {_yaml_bool(answers.get('heartbeat_enabled', False))}",
        "",
        "# --- RSSI floor ---",
        "# Drop observations weaker than this RSSI in dBm. -70 is reasonable",
        "# indoors; -85 is more permissive.",
        f"min_rssi: {'null' if answers['min_rssi'] is None else int(answers['min_rssi'])}",
        "",
        # ⛔ `ui_bind_port: 8765` used to be emitted here from DEFAULT_UI_PORT,
        # a module constant — not from any answer, because the wizard has never
        # asked about the port. That made it the one setting that LOOKED
        # operator-configured in the generated file and was silently reset to
        # 8765 by every `--reconfigure`. Emitting nothing is not a behaviour
        # change for a fresh install: Config.ui_bind_port defaults to
        # DEFAULT_UI_PORT anyway, so an absent key and `8765` load identically.
        # Absent, it is now carried forward like every other setting the wizard
        # does not own. Pinned by `test_fresh_install_port_matches_the_default`.
    ]
    return "\n".join(lines)


def write_config(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(path, content)


def carry_forward_settings(
    existing_path: Path, rendered: str
) -> tuple[dict, dict[str, str], str | None]:
    """Settings in an existing ``lynceus.yaml`` that ``rendered`` would destroy.

    ``--reconfigure`` writes the whole file anew. The wizards start their
    questions from the stored values (``stored_answers``), but they collect
    ten answers, while ``Config`` has forty fields — so every
    setting the operator hand-edited was reverted to its default by any re-run,
    with the wizard reporting success. Measured on a hand-edited config: rotating
    the Kismet API key silently reverted **eight** settings, among them
    ``heartbeat_enabled`` (the dead-man's switch — the one feature whose entire
    job is to notice when nothing is happening) and ``ntfy_auth_token`` (after
    which every alert to an authenticated ntfy server fails to deliver, while the
    config still looks complete because ``ntfy_url`` and ``ntfy_topic`` survived).

    That the operator would hand-edit is not an assumption: the generated file's
    own header says "Edit this file directly, or re-run `lynceus-setup
    --reconfigure`", ``preflight_existing`` says "Use --reconfigure to overwrite,
    or edit it manually", and the wizard says "To enable later, edit lynceus.yaml
    or run lynceus-setup --reconfigure". All three offer the two as equivalent
    alternatives, and one of them destroys the other's work.

    ⭐ The owned set is DERIVED by parsing ``rendered`` — never transcribed into a
    constant here. A hand-listed set is the same disease as the mac_range columns
    (Finding 31): two writers disagreeing about which field carries the meaning.
    Add a field to the renderer and it becomes owned automatically; stop
    rendering one and it becomes preserved automatically.

    ⛔ **Only settings the merged config will actually LOAD are carried forward**,
    and the rest are reported by name. ``Config`` sets ``extra="forbid"``, so
    carrying an unrecognised key forward verbatim makes the config fail to load —
    turning a typo into a daemon that will not start. Measured: an existing file
    holding ``heartbeat_interal_hours: 12`` (one transposed letter) survived
    ``--reconfigure`` and then raised ``ValidationError`` at load. That is a
    REGRESSION the carry-forward introduced: before it, the misspelling was
    discarded and the wizard produced a runnable config. Recovering from a typo
    by re-running setup is exactly what an operator would try, so preservation
    must not take that away.

    🪤 **A name check is not enough, and stopping there was the first fix's own
    bug.** ``heartbeat_interval_hours: nope`` is a perfectly good key with a
    value ``Config`` rejects, so filtering on ``Config.model_fields`` alone still
    produced a config the daemon could not load. The candidate document is
    therefore VALIDATED, and any carried key whose value pydantic rejects is
    dropped too. Both checks derive from ``Config`` itself, so a field added,
    renamed or re-validated there moves them with no edit here.

    ⚠️ A validation failure caused by the WIZARD's own answers is left alone — it
    is not the carried block's fault and silently dropping operator settings to
    paper over it would be the worse error.

    Returns ``(preserved, dropped, error)``. ``dropped`` maps each discarded key
    to why, so the caller can name it: an operator cannot fix a typo they are
    never shown.

    ⚠️ ``error`` is a REPORT, not a refusal: the caller still has to decide what
    to do with a file it could not read. See ``apply_config``, which backs the
    file up and refuses if it cannot.
    """
    existing, error = _existing_mapping(existing_path)
    if error is not None:
        return {}, {}, error
    # The renderer's own output is the authority on what the wizard owns.
    rendered_keys = yaml.safe_load(rendered) or {}
    candidates = {k: v for k, v in existing.items() if k not in rendered_keys}
    known = set(Config.model_fields)
    dropped: dict[str, str] = {}

    # 🪤 YAML keys are not necessarily strings: `123: value` is a legal mapping,
    # and an int key sorted or joined against str keys raised TypeError — AFTER
    # the config had been written, so the wizard crashed mid-apply having
    # already replaced the file. Report every key as text; a non-string key
    # cannot name a Config field anyway.
    preserved: dict = {}
    for key, value in candidates.items():
        if isinstance(key, str) and key in known:
            preserved[key] = value
        else:
            dropped[str(key)] = "not a Lynceus setting"

    # Then the value check, because a valid NAME can still carry a value that
    # stops the file loading. Bounded by construction: each pass drops at least
    # one key or stops.
    while preserved:
        try:
            Config(**{**rendered_keys, **preserved})
            break
        except ValidationError as exc:
            bad = {
                str(err["loc"][0]): err.get("msg", "invalid value")
                for err in exc.errors()
                if err.get("loc") and str(err["loc"][0]) in preserved
            }
            if not bad:
                # The failure is in the wizard's own answers, not in what we
                # carried. Not ours to paper over by discarding operator data.
                break
            for key, why in bad.items():
                dropped[key] = f"value rejected: {why}"
                preserved.pop(key, None)

    return preserved, dropped, None


def _backup_unreadable_config(path: Path) -> Path:
    """Copy a config we could not parse aside before it is overwritten.

    Mirrors ``cli/bootstrap_kismet.backup_kismet_site_conf``'s shape — a
    timestamp-suffixed sibling — rather than inventing a second convention.
    Byte-for-byte via ``shutil.copy2``: the file did not parse, so re-serialising
    it is not an option, and its unparseable form is exactly what the operator
    needs in order to see what went wrong.

    Never overwrites an existing backup; if one is already there, keeps counting.
    Raises ``OSError`` when it cannot write, which the caller turns into a refusal.
    """
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(path.stat().st_mtime))
    candidate = path.with_name(f"{path.name}.unreadable-{stamp}")
    n = 1
    while candidate.exists():
        candidate = path.with_name(f"{path.name}.unreadable-{stamp}.{n}")
        n += 1
    shutil.copy2(path, candidate)
    return candidate


def _existing_mapping(path: Path) -> tuple[dict, str | None]:
    """Load ``path`` as a YAML mapping. Never raises; reports why instead.

    Shared by ``carry_forward_settings`` and ``apply_config``'s nested-sub-key
    seeding so the two cannot disagree about what "the previous config" was.
    """
    if not path.exists():
        return {}, None
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return {}, f"could not read {path}: {exc}"
    try:
        loaded = load_yaml(raw)
    except (yaml.YAMLError, ValueError) as exc:  # ValueError: an impossible date
        return {}, f"could not parse {path}: {exc}"
    if loaded is None:
        return {}, None
    if not isinstance(loaded, dict):
        return {}, f"{path} is not a YAML mapping; carried nothing forward"
    # ⚠️ `--reconfigure` CARRIES FORWARD what this returns, so a duplicate is
    # not merely misread here -- the losing value is dropped and the winning
    # one is rewritten into the new file as though the operator had chosen it.
    # Finding 36 is what happens when this function's answer is wrong.
    warn_duplicate_keys(path, logger=logger, subject="config file")
    return loaded, None


def render_carried_forward_block(preserved: dict) -> str:
    """Serialize carried-forward settings as an appendable YAML block.

    ``yaml.safe_dump`` rather than the hand-rolled ``_yaml_str`` helpers: these
    values are arbitrary operator data (nested ``co_observation`` mappings,
    ``kismet_source_locations`` dicts, ints, nulls), and hand-rolling the
    escaping for that is how a config file stops parsing.
    """
    if not preserved:
        return ""
    body = yaml.safe_dump(preserved, default_flow_style=False, sort_keys=True)
    return (
        "\n# --- Settings preserved from your previous config ---\n"
        "# The wizard does not ask about these, so `--reconfigure` carries them\n"
        "# forward verbatim rather than reverting them to defaults. Edit freely.\n"
        + body
    )


def _stored_text(target: Path, key: str) -> str | None:
    """The path setting ``key`` as the existing file writes it, or None if unusable."""
    try:
        value = _existing_mapping(target)[0].get(key)
        # Config takes a blank or a NUL, and neither names a file.
        if not isinstance(value, str) or not value.strip() or "\0" in value:
            return None
        Config(**{key: value})
    except (OSError, ValueError):  # a ValidationError is a ValueError
        return None
    return value


def stored_path(target: Path, key: str, default: Path) -> Path:
    """The operator's path for ``key`` in the existing config, else ``default``.

    Setup keeps a path the operator moved. Writing the default back gave them a
    new empty allowlist or database.
    """
    value = _stored_text(target, key)
    return default if value is None else Path(value)


def _relative_path_note(written: dict[str, str]) -> str | None:
    keys = [key for key, value in written.items() if not os.path.isabs(value)]
    if not keys:
        return None
    subject = (
        f"{keys[0]} is a relative path, so it depends"
        if len(keys) == 1
        else f"{' and '.join(keys)} are relative paths, so they depend"
    )
    return f"{subject} on the folder a program is started in. A full path is safer."


def scaffold_severity_overrides(path: Path) -> bool:
    """Create the default override file if it doesn't already exist.
    Returns True when newly created, False when an existing file was kept."""
    if path.exists():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(path, SEVERITY_OVERRIDES_TEMPLATE)
    return True


ALLOWLIST_TEMPLATE = """\
# Lynceus allowlist — local-known devices that should not raise alerts
# even when they appear on the Argus watchlist or match a delegation
# rule. Edits take effect on daemon restart (no re-import needed).
#
# Each entry is a {pattern, pattern_type, optional reason} triple.
# pattern_type values: mac, ble_local_name, ble_manufacturer_id,
# drone_id_prefix. See docs/CONFIGURATION.md for the full schema.
#
# Example (uncomment + edit):
# - pattern: aa:bb:cc:dd:ee:ff
#   pattern_type: mac
#   reason: my own phone
# - pattern: "Tile-*"
#   pattern_type: ble_local_name
#   reason: household Tile trackers
"""


def scaffold_allowlist(path: Path) -> bool:
    """Create the default allowlist file if it doesn't already exist.

    Returns True when newly created, False when an existing file was
    kept untouched. Mirrors the scaffold_severity_overrides shape so
    a future move-both-into-a-helper refactor is uniform.
    """
    if path.exists():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(path, ALLOWLIST_TEMPLATE)
    return True


# --- Argus import -----------------------------------------------------------


BUNDLED_WATCHLIST_PACKAGE = "lynceus.data"
BUNDLED_WATCHLIST_RESOURCE = "default_watchlist.csv"
BUNDLED_ABSENT_MESSAGE = "no bundled watchlist"


def import_bundled_watchlist(db_path: str, override_file: str | None) -> tuple[bool, str]:
    """Auto-import the bundled default_watchlist.csv when shipped in
    ``lynceus.data``. Returns ``(success, message)``.

    Silently returns ``(False, "no bundled watchlist")`` when the data
    package or CSV resource is missing — that is the expected case for
    source builds without bundled threat data, not an error. On subprocess
    failure returns ``(False, "import failed: <reason>")`` with stderr (or
    stdout) captured in the reason. On success returns ``(True, <summary>)``
    where the summary is the import_argus summary line if recognisable.
    """
    try:
        resource = importlib.resources.files(BUNDLED_WATCHLIST_PACKAGE).joinpath(
            BUNDLED_WATCHLIST_RESOURCE
        )
    except (ModuleNotFoundError, FileNotFoundError):
        return False, BUNDLED_ABSENT_MESSAGE
    try:
        present = resource.is_file()
    except (FileNotFoundError, OSError):
        return False, BUNDLED_ABSENT_MESSAGE
    if not present:
        return False, BUNDLED_ABSENT_MESSAGE

    try:
        with importlib.resources.as_file(resource) as csv_path:
            cmd = [
                "lynceus-import-argus",
                "--input",
                str(csv_path),
                "--db",
                db_path,
            ]
            if override_file:
                cmd += ["--override-file", override_file]
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
            except FileNotFoundError:
                return False, "import failed: lynceus-import-argus not found on PATH"
            # Bound the wait so a stuck child cannot wedge --system setup
            # silently. The previous unbounded communicate() would leave
            # the wizard hanging with no progress output if
            # lynceus-import-argus itself hung on, say, a malformed DB
            # file or a stuck sqlite lock — the operator-visible symptom
            # was identical to the "after-completion silent hang" the
            # explicit-completion-marker fix addresses below.
            try:
                stdout, stderr = proc.communicate(
                    timeout=BUNDLED_IMPORT_TIMEOUT_SECONDS
                )
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
                return False, (
                    f"import failed: lynceus-import-argus exceeded "
                    f"{BUNDLED_IMPORT_TIMEOUT_SECONDS}s timeout (process killed)"
                )
            rc = proc.returncode
    except (FileNotFoundError, OSError) as e:
        return False, f"import failed: {e}"

    if rc != 0:
        detail = (stderr or stdout or f"exit code {rc}").strip().splitlines()
        reason = detail[-1] if detail else f"exit code {rc}"
        return False, f"import failed: {reason}"

    summary = next(
        (line for line in stdout.splitlines() if line.lstrip().startswith("imported")),
        "imported successfully",
    )
    return True, summary


# --- Enable-alerting helpers ------------------------------------------------
#
# DELEGATION_RULES drives both the per-pattern-type counts (so the wizard
# only prompts for types with at least one row in the watchlist DB) and
# the rules.yaml rendering. The CLI frontend asks the prompts; the core
# only provides the data shape and the writers.

# Each tuple: (rule_name in YAML, rule_type, pattern_type in DB, plural
# label used in the prompt, description shown in rules.yaml).
#
# rule_type / pattern_type intentionally diverge for ble_uuid: the
# pattern_type column in the watchlist table is ``ble_uuid``, and the
# rule_type used by rules.py is also ``ble_uuid`` (without the
# ``watchlist_`` prefix the four other delegation types carry — see
# rules.py:27 / 75 / 98). Match what an operator will read in their
# generated rules.yaml rather than inventing a third name.
DELEGATION_RULES: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "argus_mac_range",
        "watchlist_mac_range",
        "mac_range",
        "MAC ranges",
        "Argus mac_range corpus — IEEE registry sub-allocations",
    ),
    (
        "argus_mac",
        "watchlist_mac",
        "mac",
        "MAC addresses",
        "Argus + bundled exact-MAC watchlist",
    ),
    (
        "argus_oui",
        "watchlist_oui",
        "oui",
        "vendor prefixes",
        "Argus + bundled OUI watchlist",
    ),
    (
        "argus_ssid",
        "watchlist_ssid",
        "ssid",
        "SSID patterns",
        "Argus + bundled SSID watchlist",
    ),
    (
        "argus_ble_uuid",
        "ble_uuid",
        "ble_uuid",
        "BLE UUIDs",
        "Argus + bundled BLE service-UUID watchlist",
    ),
    (
        "argus_ble_manufacturer_id",
        "watchlist_ble_manufacturer_id",
        "ble_manufacturer_id",
        "BLE manufacturer IDs",
        "Argus BLE manufacturer-ID watchlist (Bluetooth SIG company IDs)",
    ),
    (
        "argus_drone_id_prefix",
        "watchlist_drone_id_prefix",
        "drone_id_prefix",
        "drone Remote-ID prefixes",
        "Argus drone Remote-ID prefix watchlist (ANSI/CTA-2063-A)",
    ),
    (
        "argus_ble_local_name",
        "watchlist_ble_local_name",
        "ble_local_name",
        "BLE local names",
        "Argus BLE local-name watchlist (Flock Safety device names)",
    ),
)


# Rules below are NOT delegation rules: their `patterns:` lists name real
# decoded values (not a sentinel for "consult the watchlist DB"), and the
# `severity` field below is the one that fires at alert time, not a
# placeholder for the matched watchlist row's severity column. The
# ble_device_class rule, in particular, decodes the class from the BLE
# advertisement itself (see lynceus/ble_continuity.py); the Kismet
# classic-HCI path surfaces no payload to decode, so the rule is inert
# unless the passive BLE bridge is on. The wizard derives the rule's
# active/commented state from the operator's ble_bridge.enabled answer
# rather than adding a new prompt -- nothing but the bridge ever
# populates the decoded class column, and enabling the rule alongside
# the bridge is the only configuration that does what the operator
# asked for.
#
# Tuple shape mirrors DELEGATION_RULES: (name, rule_type, severity,
# patterns_inline, description). patterns_inline is rendered as a
# YAML inline list rather than the delegation idiom `patterns: []`.
DECODED_CLASS_RULES: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "apple_find_my",
        "ble_device_class",
        "med",
        "find_my_separated, find_my",
        "Apple Find My tracker away from its owner",
    ),
)


def count_watchlist_by_pattern_type(db_path: str) -> dict[str, int]:
    """Return a ``{pattern_type: count}`` map of watchlist rows.

    Every delegation-relevant pattern_type appears as a key; missing
    types map to 0. If the database file is absent, unreadable, or
    lacks the ``watchlist`` table (source build with no bundled CSV,
    never imported), every key maps to 0 and the caller silently skips
    every per-type prompt — the wizard offers no alerting flow when
    there's nothing to alert on.
    """
    counts = {pattern_type: 0 for (_, _, pattern_type, _, _) in DELEGATION_RULES}
    if not Path(db_path).exists():
        return counts
    try:
        conn = sqlite3.connect(db_path)
        try:
            rows = conn.execute(
                "SELECT pattern_type, COUNT(*) FROM watchlist GROUP BY pattern_type"
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error as exc:
        logger.warning("watchlist count query failed for %s: %s", db_path, exc)
        return counts
    for pattern_type, n in rows:
        if pattern_type in counts:
            counts[pattern_type] = int(n)
    return counts


def render_rules_yaml(
    enabled_rule_types: set[str],
    *,
    ble_bridge_enabled: bool = False,
) -> str:
    """Build rules.yaml content with selected delegation rule_types active.

    Every delegation entry appears in the output. Entries whose
    rule_type is in ``enabled_rule_types`` are uncommented and active;
    the rest ship as commented-out templates the operator can enable
    later by hand. The bundled ``config/rules.yaml`` template is the
    structural model; the generated file is leaner (delegation-only,
    no in-memory pattern examples) so the file an operator opens after
    the wizard runs is small enough to scan top-to-bottom.

    Severity for delegation matches is sourced from the matched
    watchlist row (see rules.py:643+), not from the ``severity`` field
    below — the inline comment on each entry reminds the operator.

    The decoded-class section (currently just ``apple_find_my``) is
    appended after the delegation entries. The rule is ACTIVE when
    ``ble_bridge_enabled`` is True and commented-out otherwise — the
    bridge is the only path that populates ``ble_device_class``, so the
    rule cannot fire without it; turning it on alongside the bridge is
    the only configuration that does what the operator asked for. The
    loud call-out above the block tells the operator plainly which is
    which and how to flip it.
    """
    lines = [
        "# Lynceus detection rules — generated by lynceus-setup.",
        "# Edit this file directly to enable additional rule_types, or",
        "# re-run `lynceus-setup --reconfigure` to regenerate it.",
        "#",
        "# Each entry below corresponds to a delegation rule_type. An",
        "# ACTIVE entry alerts on every matching row of that pattern_type",
        "# currently in the watchlist DB. The `severity` field is",
        "# IGNORED for delegation — the emitted alert's severity comes",
        "# from the matched watchlist row's severity column (populated",
        "# by lynceus-import-argus from device_category).",
        "#",
        "# To enable a rule_type later: uncomment its block.",
        "# To disable: comment the block back out.",
        "",
        "rules:",
    ]
    for index, (name, rule_type, _pt, _label, description) in enumerate(DELEGATION_RULES):
        if index > 0:
            lines.append("")
        active = rule_type in enabled_rule_types
        prefix = "  " if active else "  # "
        lines.extend(
            [
                f"{prefix}- name: {name}",
                f"{prefix}  rule_type: {rule_type}",
                f"{prefix}  severity: low  # ignored — actual severity comes from the matched row",
                f"{prefix}  patterns: []",
                f'{prefix}  description: "{description}"',
            ]
        )
    # ---- Decoded BLE device class section --------------------------------
    # The rule below is NOT delegation: patterns are real, severity is the
    # one that fires. Loud call-out so an operator reading the file knows
    # which case they got, why, and how to change it.
    lines.append("")
    lines.extend(
        [
            "  # ---- Apple Find My (decoded BLE device class) ----",
            "  # Alerts on Apple Find My trackers detected away from their owner.",
            "  # Unlike the watchlist_* entries above this is NOT delegated: the",
            "  # class is decoded from the BLE advertisement payload itself, so",
            "  # the patterns below are real and the `severity` field is the one",
            "  # that fires — not a watchlist DB lookup.",
            "  #",
            (
                "  # ACTIVE because the BLE bridge (ble_bridge.enabled in"
                if ble_bridge_enabled
                else "  # Currently COMMENTED because the BLE bridge (ble_bridge.enabled in"
            ),
            "  # lynceus.yaml) is on. Nothing else populates `ble_device_class` —"
            if ble_bridge_enabled
            else "  # lynceus.yaml) is off. Nothing else populates `ble_device_class` —",
            "  # the Kismet classic-HCI path surfaces no advertisement payload to",
            "  # decode — so this rule cannot fire without the bridge.",
            "  #",
            (
                "  # To disable: comment the block back out, or set"
                if ble_bridge_enabled
                else "  # To enable: set ble_bridge.enabled to true in lynceus.yaml AND"
            ),
            (
                "  # ble_bridge.enabled to false in lynceus.yaml."
                if ble_bridge_enabled
                else "  # uncomment the block below."
            ),
        ]
    )
    prefix = "  " if ble_bridge_enabled else "  # "
    for index, (name, rule_type, severity, patterns_inline, description) in enumerate(
        DECODED_CLASS_RULES
    ):
        if index > 0:
            lines.append("")
        lines.extend(
            [
                f"{prefix}- name: {name}",
                f"{prefix}  rule_type: {rule_type}",
                f"{prefix}  severity: {severity}",
                f"{prefix}  patterns: [{patterns_inline}]",
                f'{prefix}  description: "{description}"',
            ]
        )
    lines.append("")
    return "\n".join(lines)


def append_rules_path_to_config(target: Path, rules_path: Path) -> None:
    """Append a ``rules_path:`` setting to an existing lynceus.yaml.

    The wizard writes lynceus.yaml before the enable-alerting flow
    runs, so the rules_path chosen during that flow lands as an append
    on the already-secure file. Appending preserves the file's
    existing mode (set atomically by ``_atomic_write`` during the
    original ``write_config`` call) and avoids re-applying the
    system-mode chown/chmod we already did.
    """
    with target.open("a", encoding="utf-8") as fh:
        fh.write("\n# --- Rules engine ---\n")
        fh.write("# Path to rules.yaml, wired by lynceus-setup's\n")
        fh.write("# enable-alerting flow. Unset → no rules load → no alerts fire.\n")
        fh.write(f"rules_path: {_yaml_str(str(rules_path))}\n")


# --- Argus operator-choice helpers ------------------------------------------
#
# The web wizard's argus step (Tier-4 opt-in flow) lets the operator
# choose how to load the Argus watchlist: skip entirely, import the
# bundled snapshot, fetch from GitHub, or import a local file. The
# helpers below subprocess into ``lynceus-import-argus`` so the apply
# pipeline reuses the same import code path the standalone CLI uses
# (no duplicate fetch / parse logic in the wizard).
#
# Return shape is ``(success, message)`` — identical to
# ``import_bundled_watchlist`` — so the dispatcher in
# ``_emit_argus_choice_step`` can render any successful import with one
# branch.


def _run_import_argus_subprocess(
    argv_tail: list[str],
    *,
    db_path: Path,
    override_file: Path | None,
) -> tuple[bool, str]:
    """Subprocess wrapper around ``lynceus-import-argus``.

    ``argv_tail`` provides the input-source flags (``--input <path>``
    or ``--from-github`` plus its options) so the same wrapper serves
    the file and github paths. Returns ``(success, message)``.
    """
    cmd = ["lynceus-import-argus", *argv_tail, "--db", str(db_path)]
    if override_file:
        cmd += ["--override-file", str(override_file)]
    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
    except FileNotFoundError:
        return False, "import failed: lynceus-import-argus not found on PATH"
    try:
        stdout, stderr = proc.communicate(timeout=BUNDLED_IMPORT_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        return False, (
            f"import failed: lynceus-import-argus exceeded "
            f"{BUNDLED_IMPORT_TIMEOUT_SECONDS}s timeout (process killed)"
        )
    rc = proc.returncode
    if rc != 0:
        detail = (stderr or stdout or f"exit code {rc}").strip().splitlines()
        reason = detail[-1] if detail else f"exit code {rc}"
        return False, f"import failed: {reason}"
    summary = next(
        (line for line in stdout.splitlines() if line.lstrip().startswith("imported")),
        "imported successfully",
    )
    return True, summary


def _validate_file_csv_path(raw_path: str) -> tuple[bool, str]:
    """Fail-fast validation for the operator-supplied file import path.

    Returns ``(ok, message)``. The named path is included in every
    failure message so the operator can copy-paste from the apply
    summary into a shell without re-typing.
    """
    if not raw_path:
        return False, "Argus file import path was empty."
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        return False, f"Argus file import path is not absolute: {raw_path}"
    if not candidate.exists():
        return False, f"Argus file import path does not exist: {raw_path}"
    if not candidate.is_file():
        return False, f"Argus file import path is not a regular file: {raw_path}"
    try:
        with candidate.open("rb") as fh:
            header = fh.read(8)
    except OSError as exc:
        return False, f"Argus file import path is not readable: {raw_path} ({exc})"
    # The Argus CSV always starts with the ``# meta:`` comment line per
    # parse_argus_csv's prefix check. A bytewise head sniff is cheaper
    # than a full parse and surfaces a wrong-file-type early.
    if not header.startswith(b"# meta:"):
        return False, (
            f"Argus file import path does not look like an Argus CSV "
            f"(expected leading '# meta:' line): {raw_path}"
        )
    return True, str(candidate)


def _emit_argus_choice_step(
    *,
    choice: ArgusChoice,
    db_path: Path,
    severity_overrides_path: Path,
    emit,
) -> bool:
    """Dispatch on ``ArgusChoice.mode`` and emit a single import step.

    Returns ``True`` when the import actually landed data in the DB
    (drives the system-mode chown_db_files gate). False for every other
    terminal state (skip, warning, failure).
    """
    name = "import_bundled_watchlist"
    if choice.mode == "skip":
        emit(
            ApplyStep(
                name=name,
                status="skipped",
                message=(
                    "Watchlist load skipped per operator choice. "
                    "Existing watchlist data, if any, is unchanged."
                ),
                detail={"argus_choice": "skip"},
            )
        )
        return False
    if choice.mode == "bundled":
        ok, msg = _frontend_import_bundled_watchlist(
            db_path=str(db_path),
            override_file=str(severity_overrides_path),
        )
        if msg == BUNDLED_ABSENT_MESSAGE:
            emit(
                ApplyStep(
                    name=name,
                    status="failed",
                    message=(
                        "Bundled Argus snapshot is not shipped with this "
                        "Lynceus install. Reinstall the package, or pick "
                        "a different load mode (GitHub / File)."
                    ),
                    detail={"argus_choice": "bundled", "reason": msg},
                )
            )
            return False
        emit(
            ApplyStep(
                name=name,
                status="ok" if ok else "failed",
                message=msg,
                detail={"argus_choice": "bundled", "db_path": str(db_path)},
            )
        )
        return ok
    if choice.mode == "github":
        repo = choice.github_repo or "kevwillow/argus-db"
        argv_tail = ["--from-github", "--repo", repo]
        if choice.github_ref:
            argv_tail += ["--ref", choice.github_ref]
        ok, msg = _run_import_argus_subprocess(
            argv_tail,
            db_path=db_path,
            override_file=severity_overrides_path,
        )
        if ok:
            emit(
                ApplyStep(
                    name=name,
                    status="ok",
                    message=f"{msg} (fetched from {repo}@{choice.github_ref or 'latest'})",
                    detail={
                        "argus_choice": "github",
                        "github_repo": repo,
                        "github_ref": choice.github_ref,
                        "db_path": str(db_path),
                    },
                )
            )
            return True
        # GitHub failure degrades to warning (not failed) — the operator
        # can retry, switch to bundled / file / skip, or continue.
        emit(
            ApplyStep(
                name=name,
                status="warning",
                message=(
                    f"GitHub Argus fetch failed: {msg}. "
                    f"Retry, switch to Bundled or File, or re-run the "
                    f"wizard and pick Skip to continue without a "
                    f"watchlist refresh."
                ),
                detail={
                    "argus_choice": "github",
                    "github_repo": repo,
                    "github_ref": choice.github_ref,
                },
            )
        )
        return False
    if choice.mode == "file":
        valid, validated = _validate_file_csv_path(choice.file_path or "")
        if not valid:
            emit(
                ApplyStep(
                    name=name,
                    status="failed",
                    message=validated,
                    detail={"argus_choice": "file", "file_path": choice.file_path},
                )
            )
            return False
        ok, msg = _run_import_argus_subprocess(
            ["--input", validated],
            db_path=db_path,
            override_file=severity_overrides_path,
        )
        emit(
            ApplyStep(
                name=name,
                status="ok" if ok else "failed",
                message=msg,
                detail={
                    "argus_choice": "file",
                    "file_path": validated,
                    "db_path": str(db_path),
                },
            )
        )
        return ok
    # Type system should make this unreachable; defensive emit so an
    # unknown future mode doesn't crash the apply pipeline.
    emit(
        ApplyStep(
            name=name,
            status="failed",
            message=f"Unknown argus_choice.mode: {choice.mode!r}",
            detail={"argus_choice": choice.mode},
        )
    )
    return False


# --- apply_config -----------------------------------------------------------


TOKEN_LEFT_BEHIND = (
    "The stored ntfy_auth_token was for another ntfy server, so it was not kept. "
    "Add it to lynceus.yaml if the new server needs one."
)


def _server(url: object) -> tuple[str, str]:
    """Scheme and host:port of an address, without any login."""
    try:
        parts = urlsplit(url_without_password(str.__str__(url))) if isinstance(url, str) else None
    except ValueError:  # a stored address that doesn't parse, about to be replaced
        parts = None
    return (parts.scheme.lower(), parts.netloc.lower()) if parts else ("", "")


def _answers_from_config(config: Config) -> dict:
    """Build the dict ``render_config_yaml`` expects from a validated ``Config``.

    The hand-rolled renderer was originally written against the wizard's
    in-progress ``answers`` dict; this adapter lets ``apply_config``
    drive the same renderer without rewriting it. ``ntfy_url`` /
    ``ntfy_topic`` are stringified (renderer expects empty string for
    "skip ntfy", not ``None``).
    """
    return {
        "kismet_url": config.kismet_url,
        "kismet_api_key": config.kismet_api_key or "",
        "kismet_sources": list(config.kismet_sources or []),
        "probe_ssids": config.capture.probe_ssids,
        "ble_friendly_names": config.capture.ble_friendly_names,
        "ble_bridge_enabled": config.ble_bridge.enabled,
        "ble_bridge_adapter": config.ble_bridge.adapter,
        "ble_bridge_flush_interval": config.ble_bridge.flush_interval,
        "ntfy_url": config.ntfy_url or "",
        "ntfy_topic": config.ntfy_topic or "",
        "min_rssi": config.min_rssi,
        # The renderer owns this key now (packet P2). Without carrying it
        # through, --reconfigure would silently revert an operator who
        # hand-edited heartbeat_enabled: true back to the renderer default.
        "heartbeat_enabled": config.heartbeat_enabled,
    }


def apply_config(
    config: Config,
    *,
    scope: Literal["user", "system"],
    target_path: Path,
    severity_overrides_path: Path,
    allowlist_path: Path,
    enabled_rule_types: set[str] | None,
    run_bundled_import: bool = True,
    argus_choice: ArgusChoice | None = None,
    progress: ProgressSink | None = None,
) -> ApplyReport:
    """Run the deterministic side-effect chain for a validated ``Config``.

    Returns an ``ApplyReport`` carrying one ``ApplyStep`` per phase in
    the exact emission order required by the rc1 system-mode fixes:

      1. ``write_config``                — render + atomic write +
                                            ``root:lynceus 0640`` under
                                            ``--system``.
      2. ``scaffold_severity_overrides`` — template (or kept existing)
                                            + perms.
      3. ``create_data_dir``             — ``mkdir(exist_ok=True)`` +
                                            ``lynceus:lynceus 0750``
                                            under ``--system``.
      4. ``create_log_dir``              — same shape for the log dir.
      5. ``import_bundled_watchlist``    — subprocess into
                                            ``lynceus-import-argus``
                                            (skipped when
                                            ``run_bundled_import``
                                            is False).
      6. ``chown_db_files``              — sqlite DB + sidecars to
                                            ``lynceus:lynceus 0640``;
                                            ``--system`` only and gated
                                            on import success (S1).
      7. ``write_rules``                 — render + atomic write +
                                            perms; gated on
                                            ``enabled_rule_types`` non-
                                            empty AND
                                            ``Config.rules_path`` set.

    The ``--system`` chown sequence between (4) and (6) is the rc1 fix
    that closes S1: the daemon (``User=lynceus``) must own its data
    directory before sqlite first writes to it, and the bundled-import
    output must be chowned after the subprocess returns. Reordering for
    "code clarity" silently re-introduces the bug — pin the order with
    a regression test.

    ``progress.record(step)`` fires synchronously per step. ``progress``
    is optional; passing ``None`` runs the chain silently and the caller
    inspects the returned ``ApplyReport.steps`` instead.

    Raises ``SetupError`` when a system-mode perms call fails (missing
    ``lynceus`` user/group, macOS host). The exception fires from inside
    the helper that raised; the partial ``ApplyReport`` is not returned
    in that case.
    """
    recorded: list[ApplyStep] = []

    def _emit(step: ApplyStep) -> None:
        recorded.append(step)
        if progress is not None:
            progress.record(step)

    # 1. write_config — render + atomic write + perms under --system.
    answers = _answers_from_config(config)
    # ⛔ `ble_bridge.flush_interval` needs seeding here, not in
    # carry_forward_settings, because `ble_bridge:` IS a rendered key: it is
    # rewritten wholesale, so the sub-key cannot be appended afterwards without
    # a duplicate YAML key silently discarding enabled/adapter. On the
    # --reconfigure path `config` is built from the wizard's answers, and the
    # wizard never asks about flush_interval, so it arrives here as None even
    # when the operator set it. Read it back off the existing file instead.
    if answers.get("ble_bridge_flush_interval") is None:
        prior, _ = _existing_mapping(target_path)
        prior_bridge = prior.get("ble_bridge")
        if isinstance(prior_bridge, dict) and prior_bridge.get("flush_interval") is not None:
            answers["ble_bridge_flush_interval"] = prior_bridge["flush_interval"]
    content = _frontend_render_config_yaml(answers)
    if config.rules_path:
        # Single-render path: caller pre-decided alerting and pre-set
        # Config.rules_path, so emit it inline rather than appending
        # later. Same wire format as ``append_rules_path_to_config``
        # would produce; an operator reading either file sees the same
        # comment block.
        content = (
            content
            + "\n# --- Rules engine ---\n"
            + "# Path to rules.yaml, wired by lynceus-setup's\n"
            + "# enable-alerting flow. Unset → no rules load → no alerts fire.\n"
            + f"rules_path: {_yaml_str(config.rules_path)}\n"
        )
    # The wizard scaffolds severity_overrides.yaml unconditionally
    # (step 2 below). Pre-touchup, the path was never wired into
    # lynceus.yaml, so on next daemon start the override file was
    # silently unused — operators had to hand-edit the config. Persist
    # the scaffolded path here so edits to the runtime sections
    # (device_category_severity, suppress_categories) take effect on
    # restart without further config surgery.
    content = (
        content
        + "\n# --- Severity overrides ---\n"
        + "# Path to severity_overrides.yaml. Edits to the runtime\n"
        + "# sections (device_category_severity, suppress_categories)\n"
        + "# take effect on daemon restart; no re-import needed.\n"
        + f"severity_overrides_path: {_yaml_str(str(severity_overrides_path))}\n"
    )
    # Persist the allowlist path so the dashboard's /allowlist page
    # surfaces an empty-but-existing allowlist (operator can append
    # local-known devices without first hand-editing lynceus.yaml).
    # Pre-v0.7.6 this field was None on every fresh install and the
    # dashboard read "No allowlist_path configured" indefinitely.
    stored_allow = _stored_text(target_path, "allowlist_path")
    if stored_allow is not None and Path(stored_allow) != allowlist_path:
        stored_allow = None  # the caller chose another file
    content = (
        content
        + "\n# --- Allowlist ---\n"
        + "# Path to allowlist.yaml — local-known devices that should\n"
        + "# not raise alerts. Edits take effect on daemon restart.\n"
        + f"allowlist_path: {_yaml_str(stored_allow or str(allowlist_path))}\n"
    )
    # Persist the canonical XDG/FHS database path so the daemon opens
    # the same SQLite file the wizard just imported the watchlist into.
    # Pre-Tier-3 the wizard never wrote db_path: into lynceus.yaml; the
    # daemon fell through to Config's "lynceus.db" default — a
    # CWD-relative path — and opened a different file than apply_config
    # imported into. On real hardware the watchlist appeared empty to the
    # live process despite the import succeeding. Writing db_path: explicitly
    # closes the gap on every fresh install; load_config back-fills legacy
    # yamls without the field for backward compat.
    # A path the operator already has is kept, and written as they wrote it.
    stored_db = _stored_text(target_path, "db_path")
    db_path = stored_path(target_path, "db_path", paths.default_db_path(scope))
    # Looked at before anything below makes a folder there.
    db_folder_missing = db_path != paths.default_db_path(scope) and not os.path.isdir(
        db_path.parent
    )
    content = (
        content
        + "\n# --- Database ---\n"
        + "# Path to the SQLite database the daemon polls into and the\n"
        + "# UI reads from. Defaults to the XDG/FHS data path for the\n"
        + "# install scope; edit only if you have a reason to relocate.\n"
        + f"db_path: {_yaml_str(stored_db or str(db_path))}\n"
    )
    # Carry forward whatever the operator set that the wizard does not ask
    # about. Must be computed BEFORE write_config — that call is the atomic
    # overwrite that used to destroy these settings.
    preserved, dropped_keys, preserve_error = carry_forward_settings(target_path, content)
    # The ntfy access token belongs to the server it was set for. Nobody typed
    # it for another one, so it is not sent there.
    token_left_behind = False
    if "ntfy_auth_token" in preserved and config.ntfy_url:
        old = _existing_mapping(target_path)[0].get("ntfy_url")
        if _server(old) != _server(config.ntfy_url):
            del preserved["ntfy_auth_token"]
            token_left_behind = True
    content = content + render_carried_forward_block(preserved)
    # ⛔ If we could not READ the previous config, we must not silently destroy
    # it. Reporting a warning while `write_config` overwrites the file anyway is
    # fail-OPEN with respect to the operator's data: one YAML typo, or a
    # transient permission problem, and every hand-edited setting — including
    # `ntfy_auth_token` and any other secret in there — is gone, with the only
    # notice arriving after the bytes have already been replaced.
    #
    # Refusing outright would be wrong too: re-running setup over a config that
    # no longer parses is a legitimate, likely recovery move, and blocking it
    # strands the operator. So: keep a copy, then proceed. If even the copy
    # cannot be made, THEN refuse — at that point we would be destroying data we
    # cannot give back.
    backup_path: Path | None = None
    if preserve_error is not None and target_path.exists():
        try:
            backup_path = _backup_unreadable_config(target_path)
        except OSError as exc:
            raise SetupError(
                f"Refusing to overwrite {target_path}: it could not be read "
                f"({preserve_error}) and a backup could not be written either "
                f"({exc}). Overwriting now would destroy settings that cannot "
                f"be recovered. Move the file aside by hand and re-run."
            ) from exc
    write_config(target_path, content)
    if scope == "system":
        _apply_system_perms_to_file(target_path)
    kept = {"db_path": stored_db, "allowlist_path": stored_allow}
    relative_note = _relative_path_note({k: v for k, v in kept.items() if v is not None})
    # ⚠️ A previous config we could not read is reported as a WARNING, not
    # swallowed. "ok" here would tell the operator their settings were handled
    # when the truth is that we do not know what they were — and the file has
    # already been overwritten by the time they could check.
    _emit(
        ApplyStep(
            name="write_config",
            status=(
                "warning"
                if (preserve_error or dropped_keys or token_left_behind or relative_note)
                else "ok"
            ),
            message=(
                f"Config written to {target_path}. The previous config could not "
                f"be read ({preserve_error}), so its settings were NOT carried "
                f"forward — a byte-for-byte copy is at {backup_path}"
                if preserve_error
                else (
                    f"Config written to {target_path}"
                    + (
                        f" (carried forward {len(preserved)} setting"
                        f"{'' if len(preserved) == 1 else 's'} the wizard does "
                        f"not ask about: {', '.join(sorted(preserved))})"
                        if preserved
                        else ""
                    )
                    + (
                        f". DROPPED {len(dropped_keys)} setting"
                        f"{'' if len(dropped_keys) == 1 else 's'} that would have "
                        f"stopped the daemon loading this file at all: "
                        + "; ".join(f"{k} ({why})" for k, why in sorted(dropped_keys.items()))
                        if dropped_keys
                        else ""
                    )
                    + (f". {TOKEN_LEFT_BEHIND}" if token_left_behind else "")
                    + (f". {relative_note}" if relative_note else "")
                )
            ),
            detail={
                "path": str(target_path),
                "carried_forward": sorted(preserved),
                "dropped": dict(sorted(dropped_keys.items())),
                "token_left_behind": token_left_behind,
                "carry_forward_error": preserve_error,
                "backup_path": str(backup_path) if backup_path else None,
                **({"relative_path_note": relative_note} if relative_note else {}),
            },
        )
    )

    # 2. scaffold_severity_overrides — template (or keep existing) + perms.
    created = scaffold_severity_overrides(severity_overrides_path)
    if scope == "system":
        # Apply on every system run, not just when newly scaffolded:
        # an existing file inherited from a botched rc1 install may
        # still be 0600 root:root and unreadable by the daemon.
        _apply_system_perms_to_file(severity_overrides_path)
    _emit(
        ApplyStep(
            name="scaffold_severity_overrides",
            status="ok",
            message=(
                f"Scaffolded {severity_overrides_path}"
                if created
                else f"Kept existing {severity_overrides_path}"
            ),
            detail={
                "path": str(severity_overrides_path),
                "scaffolded": created,
            },
        )
    )

    # 2b. scaffold_allowlist — template (or keep existing) + perms.
    # Same shape as scaffold_severity_overrides: create an empty
    # commented YAML at the allowlist_path if the operator doesn't
    # already have one, so the dashboard's /allowlist page reads a
    # real (empty) allowlist instead of "No allowlist_path configured."
    # A moved allowlist is the operator's file, so setup never creates or
    # changes it.
    moved = stored_allow is not None and allowlist_path != paths.default_allowlist_path(scope)
    allowlist_created = False if moved else scaffold_allowlist(allowlist_path)
    if scope == "system" and not moved:
        _apply_system_perms_to_file(allowlist_path)
    missing = moved and not os.path.isfile(allowlist_path)
    if missing:
        allowlist_message = (
            f"Allowlist {allowlist_path} is not there. Setup did not create it, "
            "and the path stays in the config. Lynceus will not start while the "
            "file is missing."
        )
    elif allowlist_created:
        allowlist_message = f"Scaffolded {allowlist_path}"
    else:
        allowlist_message = f"Kept existing {allowlist_path}"
    _emit(
        ApplyStep(
            name="scaffold_allowlist",
            status="warning" if missing else "ok",
            message=allowlist_message,
            detail={
                "path": str(allowlist_path),
                "scaffolded": allowlist_created,
            },
        )
    )

    # 3. + 4. create_data_dir / create_log_dir — mkdir + perms.
    # Defensive: ensure data + log directories exist before we hand off
    # to lynceus-import-argus. On a fresh box neither exists, and
    # sqlite refuses to open ``<missing>/lynceus.db`` with "unable to
    # open database file". Under --system the daemon (User=lynceus)
    # also needs to OWN these directories, otherwise the first poll
    # fails with "attempt to write a readonly database".
    data_dir = paths.default_data_dir(scope)
    log_dir = paths.default_log_dir(scope)
    data_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    if scope == "system":
        _apply_system_perms_to_dir(data_dir)
        _apply_system_perms_to_dir(log_dir)
    _emit(
        ApplyStep(
            name="create_data_dir",
            status="ok",
            message=f"Ready: {data_dir}",
            detail={"path": str(data_dir)},
        )
    )
    _emit(
        ApplyStep(
            name="create_log_dir",
            status="ok",
            message=f"Ready: {log_dir}",
            detail={"path": str(log_dir)},
        )
    )

    # 5. import_bundled_watchlist — argus_choice dispatch (operator-driven).
    #
    # When ``argus_choice`` is provided the wizard frontend has captured
    # the operator's explicit preference for how (or whether) to load
    # the Argus watchlist:
    #
    #   * skip    → step status ``skipped``; the existing watchlist is
    #               left untouched (no clear, no import).
    #   * bundled → calls the same subprocess as the legacy auto-import
    #               against the wheel-shipped CSV.
    #   * github  → calls ``lynceus-import-argus --from-github``. Network
    #               or parse failures degrade to ``warning`` (not
    #               ``failed``) so the apply still completes and the
    #               operator can retry / switch modes.
    #   * file    → calls the same subprocess as bundled against an
    #               operator-named CSV; bad path is a hard failure.
    #
    # When ``argus_choice`` is None the legacy ``run_bundled_import``
    # bool gates the auto-bundled-import path. The CLI wizard frontend
    # still relies on this default so its existing test surface keeps
    # passing.
    bundled_ok = False
    # The importer would create a missing folder, so it is not run for a moved
    # database without one. An unmounted disk must not get an empty database.
    wants_import = argus_choice.mode != "skip" if argus_choice else run_bundled_import
    if wants_import and db_folder_missing:
        _emit(
            ApplyStep(
                name="import_bundled_watchlist",
                status="failed",
                message=(
                    f"The database folder {db_path.parent} does not exist, so nothing "
                    "was imported. Mount the disk or create the folder, then run "
                    "setup again"
                ),
                detail={"db_path": str(db_path)},
            )
        )
    elif argus_choice is not None:
        bundled_ok = _emit_argus_choice_step(
            choice=argus_choice,
            db_path=db_path,
            severity_overrides_path=severity_overrides_path,
            emit=_emit,
        )
    elif run_bundled_import:
        bundled_ok, bundled_msg = _frontend_import_bundled_watchlist(
            db_path=str(db_path),
            override_file=str(severity_overrides_path),
        )
        if bundled_msg == BUNDLED_ABSENT_MESSAGE:
            _emit(
                ApplyStep(
                    name="import_bundled_watchlist",
                    status="skipped",
                    message="No bundled watchlist resource shipped",
                    detail={"reason": BUNDLED_ABSENT_MESSAGE},
                )
            )
        elif bundled_ok:
            _emit(
                ApplyStep(
                    name="import_bundled_watchlist",
                    status="ok",
                    message=bundled_msg,
                    detail={"db_path": str(db_path)},
                )
            )
        else:
            _emit(
                ApplyStep(
                    name="import_bundled_watchlist",
                    status="failed",
                    message=bundled_msg,
                    detail={"db_path": str(db_path)},
                )
            )
    else:
        _emit(
            ApplyStep(
                name="import_bundled_watchlist",
                status="skipped",
                message="run_bundled_import=False",
            )
        )

    # 6. chown_db_files — system-mode only, gated on import success.
    # The DB must be OWNED by lynceus (not just group-readable) so the
    # daemon can write to it — root:lynceus 0640 would let the first
    # poll fail with "attempt to write a readonly database". We reuse
    # the dir helper because it already does the ``lynceus:lynceus``
    # lookup; mode is overridden to 0o640 to keep DB files
    # non-executable.
    if scope == "system" and bundled_ok:
        chowned = _chown_db_files(db_path)
        _emit(
            ApplyStep(
                name="chown_db_files",
                status="ok",
                message=(
                    f"Applied lynceus:lynceus 0640 to {len(chowned)} DB file(s)"
                ),
                detail={"files": chowned},
            )
        )
    else:
        # Operator-readable skip reason. The terse "scope=user"
        # string read as alarming in the v0.7.0 Linux smoke (the ⏭
        # icon next to a cryptic literal looked like a partial
        # failure). User-scope installs intentionally skip the chown
        # — the daemon runs as the operator, not the lynceus system
        # user, so file ownership is already correct without it.
        reason = (
            "Not applicable for user-scope install "
            "(DB files are already owned by the operator)"
            if scope != "system"
            else "Bundled Argus import did not complete; "
            "leaving DB files unchowned so the operator can re-run "
            "after fixing the underlying import failure"
        )
        _emit(
            ApplyStep(
                name="chown_db_files",
                status="skipped",
                message=reason,
            )
        )

    # 7. write_rules — render + atomic write + perms.
    # Gated on Config.rules_path set AND (delegation types selected OR
    # the BLE bridge is enabled). The CLI frontend in v0.6.x runs its
    # alerting prompts AFTER apply_config returns (so per-type counts
    # reflect the just-imported DB), so this branch is only exercised
    # by callers that pre-decide alerting — the eventual web wizard,
    # and Touch 2's new tests.
    #
    # The bridge leg of the OR is new (Packet B). Without it, an operator
    # who enables the passive BLE bridge but answers N at every
    # delegation prompt ends up with ``enabled_rule_types == set()`` and
    # ``config.rules_path`` still wired in — and the Find My rule,
    # which is derived from the bridge answer rather than asked for in
    # its own prompt, never lands on disk. Widening the gate is the
    # exact defect the packet exists to fix; the no-bridge-no-delegation
    # case still writes nothing (the legacy behaviour).
    # ⛔ TWO REASONS TO WRITE, AND THEY DO NOT HAVE THE SAME AUTHORITY.
    #
    # A delegation selection is the operator answering a question about their
    # rules, so writing the file is what they asked for. The BLE bridge being
    # enabled is NOT that: it is an answer about CAPTURE, and treating it as
    # permission to replace a rules file was measured destroying a
    # hand-authored ruleset on a reconfigure -- the operator turned a radio on
    # and lost their detection rules, with no confirmation and no backup.
    #
    # So the bridge leg may CREATE the file and must never OVERWRITE it. The
    # CLI path has an explicit overwrite prompt for exactly this; apply_config
    # has no way to ask, so it declines instead of guessing.
    writing_for_delegation = bool(enabled_rule_types)
    writing_for_bridge = config.ble_bridge.enabled and not writing_for_delegation
    rules_target = Path(config.rules_path) if config.rules_path else None
    if rules_target is not None and writing_for_bridge and rules_target.exists():
        _emit(
            ApplyStep(
                name="write_rules",
                status="skipped",
                message=(
                    f"Left {rules_target} untouched: it already exists, and the "
                    "only reason to write it was the BLE bridge being enabled. "
                    "Add an apple_find_my rule by hand to alert on Find My "
                    "trackers."
                ),
                detail={"path": str(rules_target), "reason": "would_overwrite"},
            )
        )
    elif config.rules_path and (writing_for_delegation or writing_for_bridge):
        # ⛔ `enabled_rule_types` is `set[str] | None`, and until the bridge leg
        # was added to the gate above, the gate ITSELF guaranteed it was truthy
        # by the time control reached here. It no longer does: an operator with
        # the bridge on and no alerting selection opens this branch with None,
        # and `rt in None` is a TypeError, not a quiet wrong answer. Widening a
        # guard silently changes what every line under it may assume.
        selected: set[str] = enabled_rule_types or set()
        assert rules_target is not None
        rules_target.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(
            rules_target,
            render_rules_yaml(
                selected,
                ble_bridge_enabled=config.ble_bridge.enabled,
            ),
        )
        if scope == "system":
            _apply_system_perms_to_file(rules_target)
        # `active` powers the operator-facing count + the `enabled`
        # detail list. Include the Find My rule_type when the bridge is
        # on so both numbers reflect what the daemon will actually see
        # in the file we just wrote (the old definition under-counted
        # by one when the bridge was on but no delegation types were).
        active = sorted(
            rt for (_n, rt, _pt, _l, _d) in DELEGATION_RULES if rt in selected
        )
        if config.ble_bridge.enabled:
            active.append("ble_device_class")
            active.sort()
        _emit(
            ApplyStep(
                name="write_rules",
                status="ok",
                message=(
                    f"Wrote rules.yaml to {rules_target} with "
                    f"{len(active)} active rule(s)"
                ),
                detail={"path": str(rules_target), "enabled": active},
            )
        )
    else:
        if not config.rules_path:
            reason = (
                "enabled_rule_types or BLE bridge enabled but Config.rules_path not set"
                if (enabled_rule_types or config.ble_bridge.enabled)
                else "Alerting not enabled by caller"
            )
        else:
            reason = "Config.rules_path set but neither delegation types nor BLE bridge enabled"
        _emit(
            ApplyStep(
                name="write_rules",
                status="skipped",
                message=reason,
            )
        )

    # 8. verify_kismet_sources — apply-time cross-check between the
    # kismet_sources the operator chose in wizard step 4 and the
    # source names Kismet actually exposes via its REST API. Catches
    # the silent-drop class of bug B2 made loud at runtime: if the
    # configured name doesn't match a Kismet source name, the poller's
    # allowlist gate drops every observation from that adapter and the
    # dashboard looks broken with no obvious cause.
    #
    # Non-blocking by design. Three terminal states:
    #   * ok       — every configured name appears in Kismet's list.
    #   * warning  — some configured names are NOT in Kismet's list.
    #                Report names the specific mismatches + recovery
    #                copy. Does NOT flip overall_status.
    #   * skipped  — nothing to verify (kismet_sources is None) OR
    #                Kismet was unreachable at apply time. The
    #                operator can re-run the wizard to retry; the
    #                runtime drop counter still catches the case at
    #                poll time.
    configured = list(config.kismet_sources or [])
    if not configured:
        _emit(
            ApplyStep(
                name="verify_kismet_sources",
                status="skipped",
                message="No Kismet sources configured; cross-check not applicable.",
            )
        )
    else:
        try:
            client = _make_verify_kismet_client(config)
            # only_running=False matches against EVERY source Kismet
            # has configured, not just currently-running ones. A
            # source in transient error state still has its name set
            # in kismet_site.conf — restricting the comparison to
            # running sources would false-positive during a flap.
            # Name match is the cross-check's job; run-state is the
            # operator's separate problem (Kismet's own UI surfaces
            # it, and B2's runtime drop counter catches the case
            # downstream).
            exposed_raw = client.list_sources(only_running=False)
        except Exception as exc:
            # Broad catch is intentional: any failure to reach Kismet
            # or parse its response degrades to skipped, never to
            # failed. The cross-check is verification, not state
            # mutation — a failure here must not prevent the apply
            # pipeline from completing.
            logger.warning(
                "verify_kismet_sources: could not query Kismet sources: %s", exc
            )
            _emit(
                ApplyStep(
                    name="verify_kismet_sources",
                    status="skipped",
                    message=(
                        "Could not reach Kismet to verify source names — "
                        "observations may silently drop if your "
                        "kismet_sources entries don't match Kismet's "
                        "configured sources. "
                        + _VERIFY_KISMET_SOURCES_RECOVERY
                    ),
                    detail={"configured": configured, "error": str(exc)},
                )
            )
        else:
            exposed_names = sorted(
                {
                    s.get("name", "")
                    for s in exposed_raw
                    if isinstance(s, dict) and s.get("name")
                }
            )
            mismatched = sorted(
                sources_not_listed(
                    {
                        "kismet_sources": configured,
                        "ble_bridge_adapter": config.ble_bridge.adapter,
                    },
                    [s for s in exposed_raw if isinstance(s, dict)],
                )
            )
            if not mismatched:
                _emit(
                    ApplyStep(
                        name="verify_kismet_sources",
                        status="ok",
                        message="Kismet source names verified.",
                        detail={
                            "configured": configured,
                            "exposed": exposed_names,
                        },
                    )
                )
            else:
                # Two-list warning copy: show BOTH what Kismet is
                # exposing AND what lynceus.yaml expects so the
                # operator knows which side to edit without running
                # diagnostic commands. v0.7.4 surfaced only the
                # lynceus side, which left operators guessing whether
                # to edit kismet_site.conf or re-run the wizard. The
                # _VERIFY_KISMET_SOURCES_RECOVERY clause is preserved
                # so the apt-matrix / --install / DEPLOYMENT.md
                # hints stay visible to operators on non-apt distros.
                matched = sorted(set(configured) - set(mismatched))
                if matched:
                    matched_clause = (
                        f" The {', '.join(repr(n) for n in matched)} "
                        f"source(s) match; observations from the "
                        f"unmatched name(s) ({', '.join(mismatched)}) "
                        f"will silently drop."
                    )
                else:
                    matched_clause = (
                        " No source names match — the poller will "
                        "silently drop every observation."
                    )
                _emit(
                    ApplyStep(
                        name="verify_kismet_sources",
                        status="warning",
                        message=(
                            f"Kismet exposes sources: "
                            f"{list(exposed_names)}. Lynceus expects: "
                            f"{configured}.{matched_clause} To fix, "
                            f"edit /etc/kismet/kismet_site.conf "
                            f"source= line(s) to match what you "
                            f"selected in the wizard, OR re-run "
                            f"`sudo lynceus-setup --web` to select "
                            f"adapters that match Kismet's current "
                            f"configuration. "
                            + _VERIFY_KISMET_SOURCES_RECOVERY
                        ),
                        detail={
                            "mismatched": mismatched,
                            "configured": configured,
                            "exposed": exposed_names,
                        },
                    )
                )

    return ApplyReport(steps=tuple(recorded))
