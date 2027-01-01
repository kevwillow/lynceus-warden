#!/usr/bin/env bash
#
# install.sh. Linux installer for Lynceus.
#
# Modes:
#   ./install.sh [--user]                        (default when not root)
#   sudo ./install.sh --system                   (system-wide; needs systemd)
#   ./install.sh --uninstall [--user|--system]   (reverse an install)
#
# Lynceus installs into a dedicated Python venv to comply with PEP 668
# (the externally-managed-environment policy enforced by current
# Debian/Ubuntu/Kali system Pythons). The lynceus-* console scripts
# are exposed via symlinks from the venv's bin/ into a directory on
# PATH so operators do not need to activate the venv manually.
#
# This script is intentionally self-contained. Only pip uses the network, for
# packages from the Python package index. Operators must `git clone` the repo
# first.
# We do not ship a curl|bash one-liner, that contradicts the project's
# threat model.

# Functions exported by the calling shell would stand in for the programs and
# builtins used here, so all are dropped before anything else runs. In POSIX
# mode bash finds unset before a function of that name, and an assignment
# cannot be replaced by a function.
POSIXLY_CORRECT=1
unset -f unset builtin declare read
unset POSIXLY_CORRECT
# Read without < <( ) or <<<, which need /dev/fd or a file in /tmp.
list="$(declare -F)"
while [[ -n "$list" ]]; do
    line="${list%%$'\n'*}"
    list="${list#"$line"}"
    list="${list#$'\n'}"
    builtin unset -f -- "${line#declare -f* }"
done
unset list line
if [[ -n "$(declare -F)" ]]; then
    echo "Could not drop the functions defined in this shell. Nothing was changed." >&2
    exit 1
fi

set -euo pipefail
# A start file named by BASH_ENV may have changed it.
IFS=$' \t\n'
# Inherited, these would change where cd goes, how deep functions may call, where
# python3 and pip look for code and, from BASHOPTS, whether == ignores case. Every variable read here is set here
# first, except HOME and PATH, which are the caller's.
unset CDPATH FUNCNEST PYTHONPATH PYTHONHOME
shopt -u nocasematch

# $0, not BASH_SOURCE: a BASH_SOURCE in the environment replaces bash's own.
SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"

# Root's own home, from the account list: neither HOME nor the environment.
ROOT_HOME=~root
# Root in its own home goes by that name from here on: a link in HOME could
# change between the check and a removal.
if [[ "$(id -u)" -eq 0 && "$HOME" -ef "$ROOT_HOME" ]]; then
    HOME="$ROOT_HOME"
fi
SYSTEMD_SRC_DIR="$SCRIPT_DIR/systemd"
SYSTEMD_DEST_DIR="/etc/systemd/system"

USER_VENV="$HOME/.local/share/lynceus/.venv"
USER_BIN_DIR="$HOME/.local/bin"
USER_CONFIG_DIR="$HOME/.config/lynceus"
USER_DATA_DIR="$HOME/.local/share/lynceus"
USER_STATE_DIR="$HOME/.local/state/lynceus"
SYSTEM_PREFIX="/opt/lynceus"
SYSTEM_VENV="$SYSTEM_PREFIX/.venv"
# While a new venv is built the old one is kept here. It is renamed to the
# second name, then deleted, once the new one is finished. Names nobody would
# pick for a copy of their own: a run takes what is at the first one back.
SYSTEM_VENV_OLD="$SYSTEM_PREFIX/.venv.being-replaced"
SYSTEM_VENV_TRASH="$SYSTEM_PREFIX/.venv.replaced"
# An empty file in a --system venv this installer has finished. 1.6.0 and older
# gave the service account's old venv to root, so that one looks like root's.
# kiss: an account that knew this name could have made the file before an update
# to 1.6.0. Updates straight to a later release never trust its venv.
VENV_MARK=".built-by-root"
# The account that must own all of a --system venv, and alone may write it.
ROOT_UID=0
# 1 once install_system has decided not to reuse the venv.
REBUILD=0
# "[ble]" when the venv that is replaced has bleak.
BLE_EXTRA=""
SYSTEM_BIN_DIR="/usr/local/bin"
# One install or uninstall at a time. Neither file is in a folder --purge
# removes, and both are readable by their owner only.
SYSTEM_LOCK="/run/lynceus-install.lock"
USER_LOCK="$HOME/.local/state/lynceus-install.lock"

# Mirrors [project.scripts] in pyproject.toml. Any new entry point added
# there must be appended here so the symlink layer keeps it on PATH.
#
# ⛔ That sentence was the ONLY thing holding these two lists together, and it
# did not hold: `lynceus-export-case` shipped in v1.1.1 and was never added
# here, so on a --system install it was the one console script that never
# reached /usr/local/bin. Found 2026-08-25 while adding `lynceus-ui-passwd` —
# an instruction in a comment is not a control. Parity is now derived and
# asserted by tests/test_install_console_scripts_parity.py, which reads both
# files, so this list can no longer drift in silence.
CONSOLE_SCRIPTS=(
    lynceus
    lynceus-ui
    lynceus-ui-passwd
    lynceus-quickstart
    lynceus-setup
    lynceus-seed-watchlist
    lynceus-import-argus
    lynceus-validate
    lynceus-bootstrap-kismet
    lynceus-export-config
    lynceus-export-case
    lynceus-export-all
    lynceus-reset-config
)

ACTION=install
SCOPE=""
SCOPE_EXPLICIT=0
DRY_RUN=0
PURGE=0

usage() {
    cat <<'EOF'
Usage: install.sh [--user | --system] [--uninstall] [--dry-run] [--purge] [--help]

Actions:
  (default)     Install Lynceus.
  --uninstall   Reverse an install. Combine with --user or --system to
                pick the scope; defaults to --user when not root,
                --system when root (same euid rule as install).
                With --system it stops while a process of the lynceus
                account is running. Lynceus commands started as root
                are not noticed.

Scopes (apply to BOTH install and uninstall):
  --user        Per-user scope. Venv at ~/.local/share/lynceus/.venv,
                symlinks in ~/.local/bin/. XDG dirs:
                ~/.config/lynceus, ~/.local/share/lynceus,
                ~/.local/state/lynceus. No systemd integration; no
                root required.
  --system      System-wide scope. Venv at /opt/lynceus/.venv,
                symlinks in /usr/local/bin/. Creates the lynceus
                system user, lays down /etc/lynceus, /var/lib/lynceus,
                /var/log/lynceus, copies the systemd units into
                /etc/systemd/system, and runs daemon-reload. Does NOT
                auto-enable the units. Requires systemd.

Only one install or uninstall of a scope runs at a time. A second one says
so, changes nothing and exits non-zero. A dry run is not held up. An uninstall
that cannot make its lock says so and goes on.

Root removes a --user install from its own home only. With another HOME it
stops, removes nothing and says how to run it as that account.

Options:
  --dry-run     Print every command that would have run, without
                running it. --system in dry-run does NOT require root,
                so operators can preview the plan from a normal shell.
  --purge       Only valid with --uninstall. With --user, also deletes
                ~/.config/lynceus, ~/.local/share/lynceus, and
                ~/.local/state/lynceus (the latter two contain
                lynceus.db and logs). With --system, also deletes
                /etc/lynceus, /var/lib/lynceus and /var/log/lynceus,
                and /opt/lynceus if nothing is left in it. Where one of
                these is a link, only the link is removed.
  --help, -h    Show this help and exit.

Lynceus uses a dedicated Python venv to comply with PEP 668 (the
externally-managed-environment policy on Debian/Ubuntu/Kali). Operators
do not need to activate the venv manually; the symlinks make the
lynceus-* commands appear on PATH transparently. install.sh never
adds --break-system-packages, the venv is the whole point.

Lynceus is Linux-only for systemd integration. On macOS and Windows,
run "pip install -e ." from a clone, the Python tools (lynceus,
lynceus-ui, lynceus-setup, lynceus-quickstart) all work, but service
automation is unavailable.

After --user install:
  lynceus-setup                                # configure
  lynceus-quickstart                           # dev/demo
  lynceus-import-argus --from-github           # refresh watchlist (network)

After --system install:
  sudo lynceus-setup --system
  sudo systemctl enable --now lynceus.service lynceus-ui.service
  sudo lynceus-import-argus --scope system --from-github   # refresh watchlist
EOF
}

log() { printf '%s\n' "$*"; }
err() { printf '%s\n' "$*" >&2; }

run() {
    if [[ "$DRY_RUN" -eq 1 ]]; then
        printf 'DRY-RUN:'
        printf ' %q' "$@"
        printf '\n'
    else
        "$@"
    fi
}

# --- argument parsing ------------------------------------------------------

while [[ $# -gt 0 ]]; do
    case "$1" in
        --user)
            if [[ -n "$SCOPE" && "$SCOPE" != "user" ]]; then
                err "Cannot combine --$SCOPE and --user."; exit 2
            fi
            SCOPE=user
            SCOPE_EXPLICIT=1
            ;;
        --system)
            if [[ -n "$SCOPE" && "$SCOPE" != "system" ]]; then
                err "Cannot combine --$SCOPE and --system."; exit 2
            fi
            SCOPE=system
            SCOPE_EXPLICIT=1
            ;;
        --uninstall)
            ACTION=uninstall
            ;;
        --purge)   PURGE=1 ;;
        --dry-run) DRY_RUN=1 ;;
        --help|-h) usage; exit 0 ;;
        *)
            err "Unknown option: $1"
            err ""
            usage >&2
            exit 2
            ;;
    esac
    shift
done

# --purge only makes sense with --uninstall.
if [[ "$PURGE" -eq 1 && "$ACTION" != "uninstall" ]]; then
    err "--purge is only valid together with --uninstall."
    exit 2
fi

# --- platform check (must happen before anything platform-specific) --------

UNAME_S="$(uname -s 2>/dev/null || echo unknown)"
if [[ "$UNAME_S" != "Linux" ]]; then
    err "install.sh supports Linux only. On macOS or Windows, use 'pip install -e .' from a clone."
    exit 1
fi

# --- default scope ---------------------------------------------------------

if [[ -z "$SCOPE" ]]; then
    if [[ "$(id -u)" -eq 0 ]]; then
        SCOPE=system
    else
        SCOPE=user
    fi
fi

# Refuse `sudo ./install.sh --user`. With EUID=0, $HOME resolves to
# /root (sudo doesn't reset HOME by default on most distros), so the
# install lands in /root/.local/share/lynceus/, not the operator's
# home, and not where any subsequent non-sudo `lynceus-*` invocation
# would look. Silent re-routing is worse than refusal: the operator's
# last touch surface (install) must NOT silently switch scopes.
# Mirror the lynceus-setup refusal at src/lynceus/cli/setup.py:1412.
# Auto-resolved user (no explicit --user flag) under EUID=0 already
# took the --system branch above, so this only fires on explicit
# `sudo ./install.sh --user`. Bypassed during --dry-run so an operator
# can still preview the user-scope plan from a root shell.
if [[ "$ACTION" == "install" && "$SCOPE" == "user" && "$SCOPE_EXPLICIT" -eq 1 \
      && "$DRY_RUN" -eq 0 && "$(id -u)" -eq 0 ]]; then
    err "Refusing to install --user under sudo."
    err ""
    err "Running as root with --user scope would install to"
    err "  /root/.local/share/lynceus/"
    err "which is not your home directory and not where lynceus expects"
    err "to find data. Did you mean one of:"
    err ""
    err "  sudo ./install.sh             # system-wide (recommended)"
    err "  ./install.sh --user           # user scope, no sudo"
    exit 2
fi

# --- pre-flight ------------------------------------------------------------

require_python() {
    if ! command -v python3 >/dev/null 2>&1; then
        err "Python 3 not found on PATH. Install python3 (>=3.11) and re-run."
        exit 1
    fi
    if ! python3 -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
        local v
        v="$(python3 -I -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
        err "Python >= 3.11 required (found $v)."
        exit 1
    fi
}

require_venv_module() {
    # Some Debian/Ubuntu/Kali images ship python3 without the venv
    # module; it lives in a separate apt package. Detect that here so
    # we fail fast with an actionable hint instead of crashing midway
    # through the install.
    if ! python3 -I -m venv --help >/dev/null 2>&1; then
        err "python3-venv is required. On Debian/Ubuntu/Kali: sudo apt install python3-venv. Aborting."
        exit 1
    fi
}

require_systemctl() {
    if ! command -v systemctl >/dev/null 2>&1; then
        err "systemctl not found. --system requires systemd."
        exit 1
    fi
}

preflight() {
    # python3 + python3-venv are install-only requirements. Uninstall
    # must work on a box where Python has already been removed,
    # operators tearing down a host should not be blocked by a missing
    # interpreter.
    if [[ "$ACTION" == "install" ]]; then
        require_python
        require_venv_module
    fi
    # systemctl is needed for both install-system (to copy + reload
    # units) and uninstall-system (to stop/disable + reload).
    if [[ "$SCOPE" == "system" ]]; then
        require_systemctl
    fi
}

# --- one run at a time -----------------------------------------------------
#
# A $( ) is a copy of this shell and has the lock too. So each program in one,
# from here on, is started with exec: it then ends the copy, lock and all.

cannot_lock() {
    if [[ "$ACTION" == uninstall ]]; then
        # An uninstall must work on a full disk, so it goes on.
        log "$1, so it was not checked whether another install or uninstall is running."
        return 0
    fi
    err "$1. Nothing was changed."
    exit 1
}

# Runs "$@" while holding the lock of the scope. The kernel drops the lock when
# the script ends, however it ends.
with_lock() {
    # A dry run changes nothing, and a --system run without root is refused.
    if [[ "$DRY_RUN" -eq 1 ]] || [[ "$SCOPE" == system && "$(id -u)" -ne 0 ]]; then
        "$@"
        return
    fi
    if ! command -v flock >/dev/null 2>&1; then
        log "flock is not installed, so it was not checked whether another install or uninstall is running."
        "$@"
        return
    fi
    local lock="$SYSTEM_LOCK" status=0
    if [[ "$SCOPE" == user ]]; then
        lock="$USER_LOCK"
        mkdir -p -- "${lock%/*}" 2>/dev/null || true
    fi
    if [[ ! -e "$lock" && ! -L "$lock" ]]; then
        # noclobber creates the file only if it is new, and follows no link.
        # Another run may create it first, which is fine.
        ( umask 077; set -C; : > "$lock" ) 2>/dev/null || true
    fi
    if [[ -L "$lock" || ( -e "$lock" && ! -f "$lock" ) ]]; then
        cannot_lock "$lock is not a plain file"
        "$@"
        return
    fi
    # For reading and writing: NFS locks only a file that is open for writing.
    # umask 077 in case the file has gone since and is made again here.
    local mask
    mask="$(umask)"
    umask 077
    if ! { { :; } 9<>"$lock"; } 2>/dev/null; then
        umask "$mask"
        cannot_lock "Could not make or open the lock file $lock"
        "$@"
        return
    fi
    {
        umask "$mask"
        # No -E: BusyBox flock does not have it. 1 is a held lock.
        flock -n 9 2>/dev/null || status=$?
        if [[ "$status" -eq 1 ]]; then
            err "Another Lynceus install or uninstall is running. Nothing was changed."
            exit 1
        elif [[ "$status" -ne 0 ]]; then
            cannot_lock "Could not lock $lock"
        fi
        # So that no program started from here keeps the lock. Not followed
        # by || or if: that would turn set -e off in all of "$@".
        "$@" 9>&-
    } 9<>"$lock"
}

# Only root can remove what the account that asked for it could not, so root
# removes a --user install from its own home alone. Other accounts are not
# checked: what they may remove is what they may remove by hand.
refuse_another_home() {
    # Not $EUID: bash keeps one that the environment already has.
    if [[ "$(id -u)" -ne 0 || "$HOME" == "$ROOT_HOME" ]]; then
        return 0
    fi
    local uid name again
    uid="$(stat -L -c %u -- "$HOME" 2>/dev/null)" || uid=0
    if [[ "$uid" -eq 0 ]]; then
        err "Nothing was removed: $(quoted "$HOME") is not root's own home. Run this as the account that installed it."
        exit 2
    fi
    name="$(stat -L -c %U -- "$HOME")"
    if [[ "$name" == UNKNOWN ]]; then
        # A number with no account. sudo -u refuses those.
        again=(sudo setpriv --reuid="$uid" --regid="$(stat -L -c %g -- "$HOME")" --clear-groups)
    else
        again=(sudo -u "$name" -H)
    fi
    again+=(env "HOME=$HOME" "$SCRIPT_DIR/install.sh" --uninstall --user)
    [[ "$PURGE" -eq 0 ]] || again+=(--purge)
    [[ "$DRY_RUN" -eq 0 ]] || again+=(--dry-run)
    err "Nothing was removed: $(quoted "$HOME") belongs to another account. Run this as that account:"
    printf ' ' >&2
    printf ' %q' "${again[@]}" >&2
    printf '\n' >&2
    exit 2
}

# True if a --user install, or anything it left, is there.
user_install_found() {
    [[ -d "$USER_VENV" || -d "$USER_CONFIG_DIR" || -d "$USER_DATA_DIR" \
       || -d "$USER_STATE_DIR" || -L "$USER_BIN_DIR/lynceus" ]]
}

report_no_user_install() {
    log "Uninstalling Lynceus (--user)"
    log "No --user install found. Checked:"
    log "  $USER_VENV"
    log "  $USER_CONFIG_DIR"
    log "  $USER_DATA_DIR"
    log "  $USER_STATE_DIR"
    log "  $USER_BIN_DIR/lynceus (symlink)"
    log ""
    log "If you installed system-wide, try: sudo $0 --uninstall --system"
}

# --- venv + symlink helpers -----------------------------------------------

# True if $1, or a folder above it up to but not including $2, is a link.
link_on_the_way() {
    local path="$1"
    while [[ -n "$path" && "$path" != "$2" ]]; do
        if [[ -L "$path" ]]; then
            return 0
        fi
        path="${path%/*}"
    done
    return 1
}

# True for a folder this user cannot list, so nothing can be said about what is
# in it. Never true for root, so only a dry run can meet it in a --system plan.
cannot_see_into() { [[ -d "$1" && ! ( -r "$1" && -x "$1" ) ]]; }
# The same for a folder whose files are only looked up by name.
cannot_reach() { [[ -d "$1" && ! -x "$1" ]]; }
prefix_unseen() { cannot_reach /opt || cannot_see_into "$SYSTEM_PREFIX"; }

# A dry run by an ordinary user: name the folders it cannot look into.
note_unseen() {
    local folder
    for folder in /opt /etc /etc/systemd /etc/systemd/system /usr/local /usr/local/bin \
                  /var /var/lib /var/log; do
        if cannot_reach "$folder"; then
            log "Cannot see inside $folder, so this plan may leave out what is there."
        fi
    done
}

# What find calls not root's alone: another account owns it, or the group or
# everyone may write it. Write access for one more account (an ACL) shows as
# group write. A link's own mode means nothing. Call it in a $( ).
not_roots_alone() {
    exec find -H "$@" \( ! -user "$ROOT_UID" -o ! -type l \( -perm -020 -o -perm -002 \) \) -print -quit 2>/dev/null
}

# 0 if $1, or anything in it, is not root's alone, 1 if all of it is, and 2 if
# none was found but not all of it could be looked at. A link at $1 is
# followed, links inside it are not.
not_roots() {
    local found status=0
    found="$(not_roots_alone "$1")" || status=$?
    [[ -z "$found" ]] || return 0
    [[ "$status" -eq 0 ]] || return 2
    return 1
}

# True if the link or folder $1 itself is not root's. A link is not followed.
owned_by_another() {
    [[ -n "$(exec find "$1" -maxdepth 0 ! -user "$ROOT_UID" 2>/dev/null)" ]]
}

# Sets status to 3, which stops the run, if $1, reached through the link $2, is
# not root's alone.
check_behind() {
    status=0
    not_roots "$1" || status=$?
    if [[ "$status" -eq 0 ]]; then
        status=3
    elif [[ "$status" -eq 2 ]]; then
        if [[ "$DRY_RUN" -eq 1 ]]; then
            log "Cannot see all of what $2 points to. A real run stops if something there is not root's alone."
        else
            status=3
        fi
    fi
}

# A FUSE mount can show its files as root's while another account decides what is
# in them. Root makes none here with a user_id= other than 0.
# kiss: a look, not a lock. Only with user_allow_other in /etc/fuse.conf (off by
# default) can another account show root anything, and then mounts that come and
# go at the right moments could still get past this.
check_mounts() {
    local path top at rest why tops=("$SYSTEM_PREFIX")
    for path in "$SYSTEM_PREFIX" "$SYSTEM_VENV"; do
        if top="$(exec readlink -f -- "$path" 2>/dev/null)"; then
            tops+=("$top")
        fi
    done
    [[ -r /proc/self/mountinfo ]] || return 0
    while read -r _ _ _ _ at rest; do
        [[ "$rest" =~ \ -\ fuse.*[\ ,]user_id=[1-9] ]] || continue
        printf -v at '%b' "$at"  # a space is \040 there
        for top in "${tops[@]}"; do
            [[ "$at" == "$top" || "$at" == "$top"/* ]] || continue
            why="Another account has mounted something at $(quoted "$at"), so what is there cannot be trusted. Unmount it (sudo umount $(quoted "$at")), then run this again."
            if [[ "$DRY_RUN" -eq 1 ]]; then
                log "$why A real run stops here."
                exit 0
            fi
            err "$why"
            exit 1
        done
    done < /proc/self/mountinfo
}

# A link at /opt/lynceus or at the venv is used as before only while all that is
# behind it is root's alone. Otherwise nothing is run or moved through it: the
# run stops here, a dry run too. $1 is the last thing a real run says.
check_system_links() {
    local link="" status=0
    prefix_unseen && return 0  # only a dry run, which says so later
    if [[ -L "$SYSTEM_VENV" ]]; then
        link="$SYSTEM_VENV"
        if owned_by_another "$link"; then
            status=3
        else
            check_behind "$link" "$link"
        fi
    fi
    # /opt is root's, so nobody else can have made a link at the prefix. The
    # folder behind it must be root's alone, or an account could swap the venv.
    if [[ "$status" -ne 3 && -L "$SYSTEM_PREFIX" ]]; then
        link="$SYSTEM_PREFIX"
        if [[ -n "$(not_roots_alone "$link" -maxdepth 0)" ]]; then
            status=3
        elif [[ -e "$SYSTEM_VENV" ]]; then
            check_behind "$SYSTEM_VENV" "$link"
        fi
    fi
    [[ "$status" -eq 3 ]] || return 0
    local target why
    target="$(exec readlink -- "$link")" || target="?"
    why="$link is a link to $(quoted "$target"), and not all of it is root's alone (another account owns or can write to some of it), so nothing there is run or moved. Remove the link $link, then run this again."
    if [[ "$DRY_RUN" -eq 1 ]]; then
        # The rest of the plan would not happen.
        log "$why A real run stops here."
        exit 0
    fi
    err "$why"
    err "$1"
    exit 1
}

# chown and chmod leave ACLs. A default one would give an account write access to
# everything made in the folder from here on. An access one is only switched off,
# and the next setfacl would switch it on again. A folder behind a link passed
# check_system_links, so what it has stays, except for the default one.
drop_acls() {
    if [[ "$DRY_RUN" -eq 1 ]]; then
        log "A real run removes ACLs of $1 that could let another account write there, if it has any."
        return 0
    fi
    local names=(system.posix_acl_default)
    [[ -L "$1" ]] || names+=(system.posix_acl_access)
    # Neither "there is none" nor "no ACLs on this filesystem" is an error.
    if ! python3 -I -c 'import errno, os, sys
for name in sys.argv[2:]:
    try:
        os.removexattr(sys.argv[1], name)
    except OSError as e:
        if e.errno not in (errno.ENODATA, errno.ENOTSUP):
            sys.exit(str(e))' "$1" "${names[@]}"; then
        err "Could not remove the ACLs of $1, so another account could write there. Nothing was installed."
        exit 1
    fi
}

# For a venv, or what is left of one, that the lynceus account may still be
# writing in, which can make rm fail.
remove_or_stop() {
    run rm -rf --one-file-system -- "$1" && return 0
    err "Could not remove all of $1. Stop the lynceus services and every other program of the lynceus account, then run this again."
    exit 1
}

# While $SYSTEM_VENV_OLD is there, what is at $SYSTEM_VENV was not finished.
put_old_venv_back() {
    run rm -rf --one-file-system -- "$SYSTEM_VENV" \
        && run mv -T -- "$SYSTEM_VENV_OLD" "$SYSTEM_VENV"
}

# The EXIT trap while a new venv is built. The old one goes back with the owners
# it had, so the next run still sees that it is not root's and builds again.
rebuild_stopped() {
    local status=$?
    trap '' HUP INT TERM PIPE  # a second signal must not stop this
    set +e
    if [[ -e "$SYSTEM_VENV_OLD" ]]; then
        if put_old_venv_back; then
            err "The update did not finish. The old venv is back at $SYSTEM_VENV. Another account may have changed it, so do not run a lynceus command with sudo until an update has finished."
        else
            err "The update did not finish, and the old venv could not be put back. It is at $SYSTEM_VENV_OLD. Run this again."
        fi
    fi
    exit "$status"
}

# Releases up to 1.5.1 gave /opt/lynceus to the service account. Nothing in a
# venv that is not all root's alone is run: it is moved aside and a new one is
# built at the same path, as a venv cannot be moved once it is built.
prepare_system_venv() {
    local venv="$SYSTEM_VENV" status=0
    if prefix_unseen; then  # only a dry run
        log "Cannot see inside $SYSTEM_PREFIX. A real run builds a new venv if $venv is from 1.6.0 or older, or something in it is not root's alone."
        return 0
    fi
    # First the prefix itself, so that nothing in it can be swapped from here
    # on. /opt is root's, so the prefix cannot become a link after this check.
    if [[ ! -L "$SYSTEM_PREFIX" ]]; then
        run chown root:root "$SYSTEM_PREFIX"
        run chmod go-w "$SYSTEM_PREFIX"
    fi
    # Again, as its account could still make a link there until now. In a dry
    # run nothing has changed since the first time.
    if [[ "$DRY_RUN" -eq 0 ]]; then
        check_system_links "Nothing was installed."
        check_mounts
    fi
    # After the check, so a folder behind a link is only changed if it passed.
    drop_acls "$SYSTEM_PREFIX"
    # The service account has to get in. It owned the folder before, so the
    # folder may have a mode that lets only its owner in.
    if [[ ! -L "$SYSTEM_PREFIX" ]]; then
        run chmod 0755 "$SYSTEM_PREFIX"
    fi
    # Left by a run that was killed. We never make a link at the old name.
    if [[ -e "$SYSTEM_VENV_TRASH" || -L "$SYSTEM_VENV_TRASH" ]]; then
        remove_or_stop "$SYSTEM_VENV_TRASH"
    fi
    if [[ -L "$SYSTEM_VENV_OLD" ]]; then
        run rm -f -- "$SYSTEM_VENV_OLD"
    elif [[ -e "$SYSTEM_VENV_OLD" ]]; then
        if [[ "$DRY_RUN" -eq 1 ]]; then
            log "A real run first puts $SYSTEM_VENV_OLD back, left by a run that was stopped."
            venv="$SYSTEM_VENV_OLD"
        else
            log "Putting back $SYSTEM_VENV_OLD, left by a run that was stopped."
        fi
        remove_or_stop "$SYSTEM_VENV"
        run mv -T -- "$SYSTEM_VENV_OLD" "$SYSTEM_VENV"
    fi
    # check_system_links has seen to a link.
    [[ -e "$venv" && ! -L "$venv" ]] || return 0
    not_roots "$venv" || status=$?
    local why="Not all of $SYSTEM_VENV is root's alone (another account owns or can write to some of it), so nothing in it is run and a new venv is built."
    if [[ "$status" -eq 1 ]]; then
        check_mounts  # again, one made since would look like root's
        # Without bin/pip it is half made, which create_or_update_venv repairs.
        [[ -x "$venv/bin/pip" && ! -e "$venv/$VENV_MARK" ]] || return 0
        why="$SYSTEM_VENV is from an install that did not finish, or from Lynceus 1.6.0 or older, when the service account may have been able to write to it. A new one is built, once."
    elif [[ "$DRY_RUN" -eq 1 && "$status" -eq 2 ]]; then
        # A real run that cannot look at all of it builds again too.
        log "Cannot see all of $venv. A real run builds a new venv if it is from 1.6.0 or older, or something in it is not root's alone."
        return 0
    fi
    REBUILD=1
    log "$why Modules you added to it by hand have to be installed again."
    # Only looked for, nothing there is run. Without it Bluetooth capture would
    # stop with no error.
    if compgen -G "$venv/lib/python*/site-packages/bleak" >/dev/null; then
        BLE_EXTRA="[ble]"
        log "The old venv has bleak, which the Bluetooth bridge needs, so it is installed again."
    fi
    if [[ "$DRY_RUN" -eq 0 ]]; then
        trap rebuild_stopped EXIT
        trap 'exit 129' HUP
        trap 'exit 130' INT
        trap 'exit 143' TERM
        trap 'exit 141' PIPE
    fi
    if ! run mv -T -- "$SYSTEM_VENV" "$SYSTEM_VENV_OLD"; then
        err "Could not move $SYSTEM_VENV aside. Nothing in it was run."
        exit 1
    fi
}

# The new venv is finished. One rename marks that, then the old one is deleted.
drop_old_venv() {
    [[ "$REBUILD" -eq 1 ]] || return 0
    # The rename must not reach the disk before the new venv does: after a power
    # cut the next run would keep a half-written venv and delete the old one.
    run sync
    run mv -T -- "$SYSTEM_VENV_OLD" "$SYSTEM_VENV_TRASH"
    trap - EXIT HUP INT TERM PIPE
    remove_or_stop "$SYSTEM_VENV_TRASH"
}

create_or_update_venv() {
    local venv="$1"
    # editable=1 installs `pip install -e` (an __editable__*.pth pointing
    # back at $SCRIPT_DIR/src); editable=0 copies the package into the
    # venv. --user installs editable for dev convenience. --system MUST
    # NOT: $SCRIPT_DIR lives in the invoking operator's $HOME, which the
    # `lynceus` service user can't traverse, so a systemd daemon running
    # as User=lynceus crashes at import every start. A non-editable
    # install makes /opt/lynceus self-contained and independent of $HOME.
    local editable="${2:-0}"
    # Links above this folder are the machine's or the account's home itself.
    local top=""
    if [[ "$SCOPE" == user ]]; then
        top="$HOME"
    fi
    # Only a dry run guesses. A real run does what it finds.
    if [[ "$REBUILD" -eq 1 ]]; then
        # A dry run moved nothing, so do not look at what is still there.
        log "Creating venv at $venv"
        run python3 -I -m venv "$venv"
    elif [[ "$DRY_RUN" -eq 1 ]] && { cannot_reach "${venv%/*/*}" || cannot_see_into "${venv%/*}" \
       || cannot_see_into "$venv" || cannot_see_into "$venv/bin"; }; then
        log "Cannot see inside $venv or a folder above it. A real run reuses a venv that is there if it has bin/pip, and removes an old 'lynceus' distribution from it. Otherwise it rebuilds the venv:"
        run python3 -I -m venv "$venv"
    elif [[ -d "$venv" && -x "$venv/bin/pip" ]]; then
        log "Reusing existing venv at $venv"
    elif [[ "$DRY_RUN" -eq 1 && ( -L "$venv/bin/pip" || ( -e "$venv/bin/pip" && ! -O "$venv/bin/pip" ) ) ]]; then
        # There, but not for this account to run. Root may well be able to.
        log "Cannot tell whether $venv/bin/pip can be run. A real run reuses a venv that has it, and otherwise rebuilds it."
        run python3 -I -m venv "$venv"
    elif [[ -d "$venv" ]] && link_on_the_way "$venv" "$top" \
         && [[ -e "$venv/bin" || -e "$venv/lib" || -e "$venv/pyvenv.cfg" ]]; then
        local why="$venv has no bin/pip and is reached through a link, so nothing in it is removed. Remove the folder $venv by hand, then run this again."
        if [[ "$DRY_RUN" -eq 0 ]]; then
            err "$why"
            exit 1
        fi
        log "$why A real run stops here."
    elif [[ -d "$venv" ]] && ! link_on_the_way "$venv" "$top"; then
        # An install that was stopped halfway. pip is only put back into a venv
        # that is not there, so its parts go first. The rest of the folder stays.
        log "Rebuilding the venv at $venv, it has no bin/pip. Modules you added to it by hand have to be installed again."
        local part
        for part in bin include lib lib64 pyvenv.cfg; do
            run rm -rf --one-file-system -- "$venv/$part"
        done
        run python3 -I -m venv "$venv"
    else
        log "Creating venv at $venv"
        run python3 -I -m venv "$venv"
    fi
    run "$venv/bin/pip" install --upgrade pip
    # The distribution was renamed lynceus -> lynceus-warden (the PyPI name).
    # Installed side by side, both would own the same lynceus/ files and
    # removing either later would delete the other's code, so an existing
    # install under the old name goes first. Config and data are untouched.
    if [[ "$DRY_RUN" -eq 1 ]]; then
        # A dry run starts nothing from the venv, so it cannot ask.
        if [[ "$REBUILD" -eq 0 && -e "$venv/bin/pip" ]]; then
            log "A real run removes an old 'lynceus' distribution from this venv if there is one."
        fi
    elif [[ -x "$venv/bin/pip" ]] && "$venv/bin/pip" show -q lynceus >/dev/null 2>&1; then
        log "Removing the old 'lynceus' distribution (now 'lynceus-warden')"
        run "$venv/bin/pip" uninstall -y lynceus
    fi
    # NEVER --break-system-packages here, installing into a venv is
    # exactly what PEP 668 expects, so the policy does not apply.
    if [[ "$editable" -eq 1 ]]; then
        run "$venv/bin/pip" install --upgrade -e "$SCRIPT_DIR"
    else
        run "$venv/bin/pip" install --upgrade "$SCRIPT_DIR$BLE_EXTRA"
    fi
}

create_symlinks() {
    local venv="$1"
    local bindir="$2"
    run mkdir -p "$bindir"
    local script
    for script in "${CONSOLE_SCRIPTS[@]}"; do
        # Idempotent: rm -f then ln -s rather than ln -sf, so a stale
        # regular file at the target gets replaced cleanly.
        run rm -f "$bindir/$script"
        run ln -s "$venv/bin/$script" "$bindir/$script"
    done
}

remove_symlinks() {
    local bindir="$1"
    log "Removing $bindir symlinks for: ${CONSOLE_SCRIPTS[*]}"
    local script
    for script in "${CONSOLE_SCRIPTS[@]}"; do
        if [[ -L "$bindir/$script" || -e "$bindir/$script" ]]; then
            run rm -f "$bindir/$script"
        fi
    done
}

# --- removal helpers for --uninstall --system ------------------------------
#
# These run as root, so none of them follows a link.

# Paths that could not be removed, and systemctl commands that failed.
# uninstall_system lists both at the end.
LEFT=()
FAILED=()

# try_remove <command...> <path>: like run, but a failure is remembered
# instead of ending the script halfway. A path that is gone anyway, such as
# one another uninstall removed first, is not left over.
try_remove() {
    if ! run "$@"; then
        local path="${!#}"
        if [[ -e "$path" || -L "$path" ]]; then
            LEFT+=("$path")
        fi
    fi
}

# Names and link targets read from the disk are printed quoted.
quoted() { printf '%q' "$1"; }

# Removes a command only when it is our link into the venv.
remove_system_symlinks() {
    log "Removing $SYSTEM_BIN_DIR symlinks for: ${CONSOLE_SCRIPTS[*]}"
    local script path target
    for script in "${CONSOLE_SCRIPTS[@]}"; do
        path="$SYSTEM_BIN_DIR/$script"
        if [[ -L "$path" ]]; then
            target="$(exec readlink -- "$path")" || target="?"
            if [[ "$target" == "$SYSTEM_VENV/bin/$script" ]]; then
                try_remove rm -f "$path"
            else
                log "Leaving $path, a link to $(quoted "$target"), not to the venv."
            fi
        elif [[ -f "$path" ]]; then
            log "Leaving $path, it is not our link. If pip put it there, 'pip uninstall lynceus-warden' may be what you need."
        elif [[ -e "$path" ]]; then
            log "Leaving $path, it is not our link."
        fi
    done
}

try_systemctl() {
    run systemctl "$@" || FAILED+=("systemctl $*")
}

report_problems() {
    if [[ ${#FAILED[@]} -gt 0 ]]; then
        err "These commands failed:"
        printf '  %s\n' "${FAILED[@]}" >&2
    fi
    if [[ ${#LEFT[@]} -gt 0 ]]; then
        err "Could not remove:"
        printf '  %s\n' "${LEFT[@]}" >&2
    fi
}

# Prints "PID (name)" for each live process among the PIDs given.
live_processes() {
    local pid key value name state threads list=""
    for pid in "$@"; do
        [[ -e "/proc/$pid" ]] || continue  # it has ended
        name="" state="" threads=""
        while read -r key value; do
            case "$key" in
                Name:) name="$value" ;;
                State:) state="$value" ;;
                Threads:) threads="$value" ;;
            esac
        done 2>/dev/null < "/proc/$pid/status" || true
        [[ -n "$state" || -e "/proc/$pid" ]] || continue  # it ended while read
        # A zombie with one thread cannot write and cannot be killed. With more,
        # the others still run.
        [[ "$state" == Z* && "$threads" == 1 ]] && continue
        list+="${list:+, }$pid ($(quoted "$name"))"
    done
    printf '%s' "$list"
}

# A running Lynceus writes in the folders we delete, so nothing is removed
# while a process of its account is left.
require_stopped() {
    id -u lynceus >/dev/null 2>&1 || return 0
    # With hidepid, pgrep finds no process of another account. Root sees all.
    if [[ "$DRY_RUN" -eq 1 && -e /proc/self ]] && ! { read -r _ < /proc/1/status; } 2>/dev/null; then
        log "/proc hides the processes of other accounts, so this dry run cannot tell whether Lynceus is running. A real run as root checks."
    fi
    local unchecked=""
    if ! command -v pgrep >/dev/null 2>&1; then
        unchecked="pgrep is not installed"
    elif [[ ! -e /proc/self ]]; then
        unchecked="/proc is not mounted"  # pgrep would find nothing
    fi
    if [[ -n "$unchecked" ]]; then
        log "$unchecked, so it was not checked whether Lynceus is still running."
        return 0
    fi
    local pids status=0 live="" found
    pids="$(exec pgrep -u lynceus)" || status=$?
    case "$status" in
        0)
            # shellcheck disable=SC2086  # one argument for each PID
            live="$(live_processes $pids)"
            [[ -n "$live" ]] || return 0
            found="A process of the lynceus account is still running: $live."
            ;;
        1) return 0 ;;  # no such process
        *) found="Could not check whether Lynceus is still running (pgrep failed)." ;;
    esac
    if [[ "$DRY_RUN" -eq 1 ]]; then
        log "Note: $found A real run stops here if that is still so after it stops the services."
        return 0
    fi
    report_problems
    err "$found"
    err "Nothing more was removed."
    if [[ -n "$live" ]]; then
        err "Stop it, then run this again."
    fi
    exit 1
}

remove_link() {
    local target
    target="$(exec readlink -- "$1")" || target="?"
    log "$1 is a link to $(quoted "$target"). Removing the link, not what it points at."
    try_remove rm -f "$1"
}

# Removes a folder the installer made, with everything in it.
remove_tree() {
    if [[ -L "$1" ]]; then
        remove_link "$1"
    elif [[ -d "$1" ]]; then
        # --one-file-system skips another filesystem mounted inside the folder.
        # It does not stop at a bind mount from the same disk.
        try_remove rm -rf --one-file-system "$1"
    elif [[ -e "$1" ]]; then
        log "$1 is not a folder, so the installer did not make it. Leaving it."
    fi
}

# /opt/lynceus goes only when it is empty. rmdir, never rm -rf.
remove_prefix_if_empty() {
    if [[ -L "$SYSTEM_PREFIX" || ! -d "$SYSTEM_PREFIX" ]]; then
        remove_tree "$SYSTEM_PREFIX"  # a link, a file or nothing: no rm -rf
        return 0
    fi
    if prefix_unseen; then
        log "Cannot see inside $SYSTEM_PREFIX. A real run removes it only if it is empty once the venv is gone."
        return 0
    fi
    local entry found=()
    shopt -u failglob  # an empty folder is not an error
    for entry in "$SYSTEM_PREFIX"/* "$SYSTEM_PREFIX"/.[!.]* "$SYSTEM_PREFIX"/..?*; do
        [[ -e "$entry" || -L "$entry" ]] || continue
        # A dry run removed nothing, so skip the venv the real run removes.
        if [[ "$DRY_RUN" -eq 1 && ( "$entry" == "$SYSTEM_VENV" \
              || "$entry" == "$SYSTEM_VENV_OLD" || "$entry" == "$SYSTEM_VENV_TRASH" ) ]] \
           && [[ -L "$entry" || -d "$entry" ]]; then
            continue
        fi
        found+=("$entry")
    done
    if [[ ${#found[@]} -eq 0 ]]; then
        try_remove rmdir "$SYSTEM_PREFIX"
    else
        log "Leaving $SYSTEM_PREFIX, it is not empty:"
        printf '  %q\n' "${found[@]}"
    fi
}

note_path_if_missing() {
    local bindir="$1"
    case ":${PATH:-}:" in
        *":$bindir:"*) return 0 ;;
    esac
    log ""
    log "Note: $bindir is not on your PATH. Add it so the lynceus-* commands resolve, e.g.:"
    log ""
    log "    echo 'export PATH=\"$bindir:\$PATH\"' >> ~/.bashrc"
    log "    source ~/.bashrc"
}

# --- post-install "next steps" hint ----------------------------------------
#
# Prints a numbered getting-started block at the end of a successful
# install. Adapts to install scope so a --user install doesn't tell the
# operator to enable a system-wide systemd unit, and a --system install
# uses sudo + --scope system on the wizard. Detailed runbook lives in
# docs/DEPLOYMENT.md; we reference it rather than duplicating content.

print_next_steps() {
    local scope="$1"  # user | system
    local sudo_pfx setup_scope

    if [[ "$scope" == "system" ]]; then
        sudo_pfx="sudo "
        setup_scope=" --system"
    else
        sudo_pfx=""
        setup_scope=""
    fi

    log ""
    log "Next steps:"
    log ""
    log "  1. Install Kismet (the data source Lynceus polls)."
    log "     bootstrap assumes Kismet is already present and only configures"
    log "     capture sources + group; pass --install to also apt-install it."
    log "     Pick the line that matches your host:"
    log "       Debian / Ubuntu / Kali / Raspberry Pi OS (Bookworm):"
    log "           sudo lynceus-bootstrap-kismet --install"
    log "         (apt repo + kismet package, then interface config + group)"
    log "       Other Linux distros (Parrot, Mint, Devuan, Fedora, Arch):"
    log "         install Kismet via your distro's package manager or"
    log "         https://www.kismetwireless.net/packages/, then:"
    log "           sudo lynceus-bootstrap-kismet"
    log "         (interface config + group only; no apt install)"
    log "       Already have Kismet:"
    log "           sudo lynceus-bootstrap-kismet"
    log ""
    log "  2. Log out and log back in so the kismet group takes effect"
    log "     (running shells don't pick up new groups)."
    log ""
    log "  3. Start Kismet and create a read-only API key for Lynceus:"
    log "         sudo systemctl start kismet"
    log "         open http://localhost:2501  # set admin password on first visit"
    log "         Settings -> API Keys -> Create  (name: lynceus, role: readonly)"
    log ""
    log "  4. Configure Lynceus:"
    log "         ${sudo_pfx}lynceus-setup${setup_scope}"
    log "     The wizard auto-locates the API key from ~/.kismet/session.db"
    log "     (no copy-paste in the common case), prompts for ntfy + probe-"
    log "     SSID capture, generates lynceus.yaml, and auto-imports the"
    log "     bundled threat-data watchlist."
    log "     Or, for a browser-based wizard with the same questions:"
    log "         ${sudo_pfx}lynceus-setup${setup_scope} --web"
    log "     (prints a loopback URL with a single-use token; open it in"
    log "     a browser to walk through the same 12-step flow)."
    log ""

    if [[ "$scope" == "system" ]]; then
        log "  5. Enable Lynceus (production):"
        log "         sudo systemctl enable --now lynceus.service lynceus-ui.service"
        log ""
        log "  6. (Optional) Enable weekly Argus watchlist refresh."
        log "     Off by default; this is the only Lynceus surface that opts"
        log "     the host into a recurring"
        log "     outbound network call:"
        log "         sudo systemctl enable --now lynceus-refresh.timer"
    else
        log "  5. Run Lynceus (dev / demo, foreground):"
        log "         lynceus-quickstart"
        log "     Launches the daemon + web UI and opens a browser tab;"
        log "     Ctrl+C shuts both down cleanly."
    fi

    log ""
    log "Full runbook + troubleshooting:  docs/DEPLOYMENT.md"
    log "Post-install verification:       docs/SMOKE.md"
}

# An update replaces the files under services that are running, and they go on
# with the old code until restarted. Say so, and leave the restart to the
# operator. "activating" is a unit waiting to restart, which starts with the new
# code by itself. lynceus-refresh is started fresh by its timer each time.
say_restart_needed() {
    local unit state
    local running=()
    for unit in lynceus.service lynceus-ui.service; do
        # A failed call prints no state, and must not fail a finished install.
        state="$(exec systemctl is-active "$unit" 2>/dev/null)" || true
        if [[ "$state" == active || "$state" == reloading ]]; then
            running+=("$unit")
        fi
    done
    [[ ${#running[@]} -gt 0 ]] || return 0
    log ""
    log "Lynceus is still running with the files from before this install. To restart it:"
    log "    sudo systemctl restart ${running[*]}"
}

# --- modes -----------------------------------------------------------------

install_user() {
    log "Installing Lynceus (--user) from $SCRIPT_DIR"

    if [[ -d "$USER_CONFIG_DIR" || -d "$USER_DATA_DIR" || -d "$USER_VENV" ]]; then
        log "Already installed; updating."
    else
        log "Installing fresh."
    fi

    run mkdir -p "$USER_CONFIG_DIR" "$USER_DATA_DIR" "$USER_STATE_DIR"

    create_or_update_venv "$USER_VENV" 1  # editable: dev convenience
    create_symlinks "$USER_VENV" "$USER_BIN_DIR"
    note_path_if_missing "$USER_BIN_DIR"

    log ""
    log "User install complete."
    print_next_steps user
}

install_system() {
    if [[ "$DRY_RUN" -eq 0 && "$(exec id -u)" -ne 0 ]]; then
        err "Use sudo for --system."
        exit 1
    fi

    log "Installing Lynceus (--system) from $SCRIPT_DIR"
    # What is made here has the same modes whatever the caller's umask is.
    umask 022
    if [[ "$DRY_RUN" -eq 1 ]]; then
        note_unseen
    fi

    if [[ -d /etc/lynceus || -d /var/lib/lynceus || -d "$SYSTEM_VENV" ]]; then
        log "Already installed; updating."
    elif prefix_unseen || cannot_reach /var/lib; then
        log "Cannot see inside $SYSTEM_PREFIX or /var/lib, so it is not known whether this is an update."
    else
        log "Installing fresh."
    fi

    check_mounts
    check_system_links "Nothing was changed."

    if ! id -u lynceus >/dev/null 2>&1; then
        log "Creating system user 'lynceus'."
        run useradd --system --user-group --no-create-home --shell /usr/sbin/nologin lynceus
    fi

    run mkdir -p "$SYSTEM_PREFIX"
    prepare_system_venv
    create_or_update_venv "$SYSTEM_VENV" 0  # non-editable: $HOME-independent
    run touch "$SYSTEM_VENV/$VENV_MARK"
    # Before the chown below, which must not make an old venv look like root's.
    drop_old_venv
    # root:root, not the daemon user. root runs these entry points
    # (sudo lynceus-setup, lynceus-import-argus, lynceus-bootstrap-kismet via
    # the /usr/local/bin symlinks), so a lynceus-owned venv let the service
    # account rewrite code root executes. The units never write here:
    # ProtectSystem=strict, and /opt is not in ReadWritePaths. Explicit rather
    # than implied. This does not make an old lynceus-owned venv safe to use:
    # prepare_system_venv has built a new one in its place by now.
    run chown -R root:root "$SYSTEM_PREFIX"
    # Some builds of Python make files in a venv that the group may write. Left
    # like that, the next update would not reuse it.
    run chmod -R go-w "$SYSTEM_VENV"

    create_symlinks "$SYSTEM_VENV" "$SYSTEM_BIN_DIR"

    local data_is_new=0
    [[ -e /var/lib/lynceus || -L /var/lib/lynceus ]] || data_is_new=1
    run mkdir -p /etc/lynceus /var/log/lynceus
    # Closed from the moment it is there.
    local mask
    mask="$(umask)"
    umask 027
    run mkdir -p /var/lib/lynceus
    umask "$mask"
    # /etc/lynceus is root-owned but lynceus-group readable so the
    # daemon (User=lynceus) can traverse the directory to reach
    # lynceus.yaml. Without this 0750 grant, file-level perms on
    # lynceus.yaml don't matter. Directory-traversal denies the
    # daemon up front.
    run chown root:lynceus /etc/lynceus
    run chmod 0750 /etc/lynceus
    run chown -R lynceus:lynceus /var/lib/lynceus /var/log/lynceus
    # The data folder is closed to other users. On an update bits are only
    # taken away, so a stricter mode the operator set stays.
    if [[ -L /var/lib/lynceus ]]; then
        local target mode
        target="$(exec readlink -- /var/lib/lynceus)" || target="?"
        mode="$(exec stat -L -c %a -- /var/lib/lynceus 2>/dev/null)" || mode="not known"
        log "/var/lib/lynceus is a link to $(quoted "$target"). The mode of that folder is $mode and is not changed."
        log "To close it to other users: sudo chmod g-w,o-rwx /var/lib/lynceus"
    elif cannot_reach /var/lib; then
        log "A real run gives a new data folder mode 0750, and takes group write and others' bits from an old one."
    elif [[ "$data_is_new" -eq 1 ]]; then
        run chmod 0750 /var/lib/lynceus
    else
        run chmod g-w,o-rwx /var/lib/lynceus
    fi

    run install -m 0644 "$SYSTEMD_SRC_DIR/lynceus.service"         "$SYSTEMD_DEST_DIR/lynceus.service"
    run install -m 0644 "$SYSTEMD_SRC_DIR/lynceus-ui.service"      "$SYSTEMD_DEST_DIR/lynceus-ui.service"
    # lynceus-refresh.{service,timer} ship installed-but-NOT-enabled,
    # the same posture install.sh applies to lynceus.service. Enabling
    # the timer is the only Lynceus surface that opts the host into a
    # recurring outbound network call (--from-github), so it stays an
    # explicit operator decision.
    run install -m 0644 "$SYSTEMD_SRC_DIR/lynceus-refresh.service" "$SYSTEMD_DEST_DIR/lynceus-refresh.service"
    run install -m 0644 "$SYSTEMD_SRC_DIR/lynceus-refresh.timer"   "$SYSTEMD_DEST_DIR/lynceus-refresh.timer"
    run systemctl daemon-reload

    log ""
    log "System install complete."
    # A dry run replaces nothing.
    if [[ "$DRY_RUN" -eq 0 ]]; then
        say_restart_needed
    fi
    print_next_steps system
}

uninstall_user() {
    # If nothing's there at all, tell the operator clearly and exit 0
    # rather than silently doing a bunch of no-op rms. Most likely the
    # operator picked the wrong scope.
    if ! user_install_found; then
        report_no_user_install
        return 0
    fi
    log "Uninstalling Lynceus (--user)"

    remove_symlinks "$USER_BIN_DIR"

    # USER_VENV sits inside USER_DATA_DIR. We delete it explicitly here
    # so non-purge runs still drop the install artifact (the venv) while
    # preserving the operator's lynceus.db, which also lives under
    # USER_DATA_DIR.
    if [[ -d "$USER_VENV" ]]; then
        log "Removing venv at $USER_VENV"
        run rm -rf "$USER_VENV"
    fi

    if [[ "$PURGE" -eq 1 ]]; then
        log "Purging $USER_CONFIG_DIR, $USER_DATA_DIR, $USER_STATE_DIR."
        run rm -rf "$USER_CONFIG_DIR" "$USER_DATA_DIR" "$USER_STATE_DIR"
    else
        log "Preserving:"
        log "  $USER_CONFIG_DIR  (config)"
        log "  $USER_DATA_DIR    (contains lynceus.db)"
        log "  $USER_STATE_DIR   (logs / runtime state)"
        log "Pass --purge to remove them."
    fi

    log ""
    log "User uninstall complete."
}

uninstall_system() {
    if [[ "$DRY_RUN" -eq 0 && "$(exec id -u)" -ne 0 ]]; then
        err "Use sudo for --uninstall --system."
        exit 1
    fi

    log "Uninstalling Lynceus systemd integration"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        note_unseen
    fi

    local unit state
    local units=(lynceus.service lynceus-ui.service lynceus-refresh.timer lynceus-refresh.service)
    for unit in "${units[@]}"; do
        if systemctl is-enabled "$unit" >/dev/null 2>&1; then
            try_systemctl disable "$unit"
        fi
        # "activating" is a unit waiting to restart: stop that too.
        state="$(exec systemctl is-active "$unit" 2>/dev/null)" || true
        if [[ "$state" == active || "$state" == reloading || "$state" == activating ]]; then
            try_systemctl stop "$unit"
        fi
    done

    require_stopped

    local file
    for unit in "${units[@]}"; do
        file="$SYSTEMD_DEST_DIR/$unit"
        if [[ -L "$file" ]]; then
            remove_link "$file"  # a masked unit is a link to /dev/null
        elif [[ -f "$file" ]]; then
            try_remove rm -f "$file"
        fi
    done
    try_systemctl daemon-reload

    remove_system_symlinks

    log "Removing venv at $SYSTEM_VENV (if present)."
    if [[ -L "$SYSTEM_PREFIX" ]]; then
        # The path to the venv goes through the link, so leave it there.
        local target
        target="$(exec readlink -- "$SYSTEM_PREFIX")" || target="?"
        log "$SYSTEM_PREFIX is a link to $(quoted "$target"). The venv there is not removed."
    elif prefix_unseen; then
        log "Cannot see inside $SYSTEM_PREFIX. A real run removes $SYSTEM_VENV if it is there."
    else
        remove_tree "$SYSTEM_VENV"
        # Left by an update that was stopped.
        remove_tree "$SYSTEM_VENV_OLD"
        remove_tree "$SYSTEM_VENV_TRASH"
    fi

    if [[ "$PURGE" -eq 1 ]]; then
        log "Purging /etc/lynceus, /var/lib/lynceus and /var/log/lynceus."
        remove_tree /etc/lynceus
        remove_tree /var/lib/lynceus
        remove_tree /var/log/lynceus
        remove_prefix_if_empty
    else
        log "Leaving /etc/lynceus, /var/lib/lynceus and /var/log/lynceus in place. Pass --purge to remove them."
    fi

    if [[ ${#LEFT[@]} -gt 0 || ${#FAILED[@]} -gt 0 ]]; then
        err ""
        err "Uninstall incomplete."
        report_problems
        exit 1
    fi

    log ""
    log "Uninstall complete. The 'lynceus' system user has been kept; run"
    log "'sudo userdel lynceus' if you want to remove it."
}

# --- entry point -----------------------------------------------------------

preflight

case "$ACTION:$SCOPE" in
    install:user)     with_lock install_user ;;
    install:system)   with_lock install_system ;;
    uninstall:user)
        refuse_another_home
        # With nothing to remove, and no lock file that another run could hold,
        # no folder and no file is made.
        if user_install_found || [[ -e "$USER_LOCK" ]]; then
            with_lock uninstall_user
        else
            report_no_user_install
        fi
        ;;
    uninstall:system) with_lock uninstall_system ;;
    *)
        err "Internal error: unknown ACTION:SCOPE '$ACTION:$SCOPE'"
        exit 2
        ;;
esac
