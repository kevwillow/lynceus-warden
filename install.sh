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
# This script is intentionally self-contained and does not fetch
# anything from the network. Operators must `git clone` the repo first.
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

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SYSTEMD_SRC_DIR="$SCRIPT_DIR/systemd"
SYSTEMD_DEST_DIR="/etc/systemd/system"

USER_VENV="$HOME/.local/share/lynceus/.venv"
USER_BIN_DIR="$HOME/.local/bin"
USER_CONFIG_DIR="$HOME/.config/lynceus"
USER_DATA_DIR="$HOME/.local/share/lynceus"
USER_STATE_DIR="$HOME/.local/state/lynceus"
SYSTEM_PREFIX="/opt/lynceus"
SYSTEM_VENV="$SYSTEM_PREFIX/.venv"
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

A --user uninstall works on your own account's files only, also as root. Where
the home, or a folder or link on the way, is another account's, it stops and
prints what to run instead.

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
    if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
        local v
        v="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
        err "Python >= 3.11 required (found $v)."
        exit 1
    fi
}

require_venv_module() {
    # Some Debian/Ubuntu/Kali images ship python3 without the venv
    # module; it lives in a separate apt package. Detect that here so
    # we fail fast with an actionable hint instead of crashing midway
    # through the install.
    if ! python3 -m venv --help >/dev/null 2>&1; then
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

# --- whose folders a --user uninstall may touch ------------------------------
#
# It removes files by name. A folder or link of another account on the way can
# lead anywhere, so only the account's own are walked, root's account included.

# The uid that owns $1 itself, not what a link points at.
owner_of() { stat -c %u -- "$1" 2>/dev/null || echo unknown; }

system_or_mine() {
    local uid
    uid="$(owner_of "$1")"
    [[ "$uid" == "$EUID" || "$uid" == 0 ]]
}

# Follows the link $1. Each link on the way must be root's or this account's,
# and so must each folder above where it ends.
link_is_sound() {
    local hop="$1" target hops=0
    while [[ -L "$hop" ]]; do
        system_or_mine "$hop" && (( ++hops < 40 )) || return 1
        target="$(readlink -- "$hop")" || return 1
        [[ "$target" == /* ]] || target="${hop%/*}/$target"
        hop="$target"
    done
    [[ -e "$hop" ]] || return 0  # it leads nowhere, so nothing is reached
    hop="$(readlink -f -- "$hop")" || return 1
    while hop="${hop%/*}"; [[ -n "$hop" ]]; do
        system_or_mine "$hop" || return 1
    done
}

# Walks $1 from / down. Returns 0 and sets NOT_MINE at the first folder or link
# that may not be walked. From the home $2 downward each must be this account's.
# The home itself may be reached by root's links, and above it root's folders
# are the system's own.
found_on_the_way() {
    local rest="$1" home="$2" seen="" part
    while [[ -n "$rest" ]]; do
        part="${rest%%/*}"
        rest="${rest#"$part"}"
        rest="${rest#/}"
        [[ -n "$part" && "$part" != . ]] || continue
        seen+="/$part"
        [[ -e "$seen" || -L "$seen" ]] || return 1
        NOT_MINE="$seen"
        if [[ "$seen" == "$home"/* ]]; then
            [[ "$(owner_of "$seen")" == "$EUID" ]] || return 0
            if [[ -L "$seen" ]]; then
                link_is_sound "$seen" || return 0
                [[ ! -e "$seen" || -O "$seen" ]] || return 0
            fi
        elif [[ -L "$seen" ]]; then
            link_is_sound "$seen" || return 0
        else
            system_or_mine "$seen" || return 0
        fi
        if [[ "$seen" == "$home" && ! -O "$seen" ]]; then
            return 0
        fi
    done
    return 1
}

# Stops a --user uninstall before anything is made, opened or removed.
refuse_other_accounts() {
    local home="${HOME:-/}" own="" rest part path script
    [[ "$home" == /* ]] || home="$PWD/$home"
    # The home as the walk writes it.
    rest="$home"
    while [[ -n "$rest" ]]; do
        part="${rest%%/*}"
        rest="${rest#"$part"}"
        rest="${rest#/}"
        [[ -z "$part" || "$part" == . ]] || own+="/$part"
    done

    local walk=("$home" "${USER_LOCK%/*}") removed=("$USER_VENV")
    if [[ "$PURGE" -eq 1 ]]; then
        removed+=("$USER_CONFIG_DIR" "$USER_DATA_DIR" "$USER_STATE_DIR")
    fi
    for path in "${removed[@]}"; do
        # A link is removed by itself, so only the way to it counts.
        if [[ -L "$path" ]]; then
            walk+=("${path%/*}")
        elif [[ -e "$path" ]]; then
            walk+=("$path")
        fi
    done
    for script in "${CONSOLE_SCRIPTS[@]}"; do
        if [[ -L "$USER_BIN_DIR/$script" || -e "$USER_BIN_DIR/$script" ]]; then
            walk+=("$USER_BIN_DIR")
            break
        fi
    done

    for path in "${walk[@]}"; do
        [[ "$path" == /* ]] || path="$PWD/$path"
        if found_on_the_way "$path" "$own"; then
            refuse_as_another_account
        fi
    done
}

refuse_as_another_account() {
    local home="${HOME:-/}" uid name again
    if [[ -e "$home" && ! -O "$home" ]]; then
        uid="$(stat -L -c %u -- "$home")"
        name="$(stat -L -c %U -- "$home")"
        if [[ "$name" == UNKNOWN ]]; then
            # A number with no account. sudo -u refuses those.
            again=(sudo setpriv --reuid="$uid" --regid="$(stat -L -c %g -- "$home")" --clear-groups)
        else
            again=(sudo -u "$name" -H)
        fi
        again+=(env "HOME=$HOME" "$SCRIPT_DIR/install.sh" --uninstall --user)
        [[ "$PURGE" -eq 0 ]] || again+=(--purge)
        [[ "$DRY_RUN" -eq 0 ]] || again+=(--dry-run)
        err "Nothing was removed: $(quoted "$home") belongs to another account. Run this as that account:"
        printf ' ' >&2
        printf ' %q' "${again[@]}" >&2
        printf '\n' >&2
    else
        name="$(stat -c %U -- "$NOT_MINE" 2>/dev/null)" || name="?"
        err "Nothing was removed: $(quoted "$NOT_MINE") belongs to another account ($name), or leads through its folders. Remove it or make it yours, then run this again."
    fi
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
    for folder in /opt /etc /etc/systemd/system /usr/local/bin /var/lib /var/log; do
        if cannot_reach "$folder"; then
            log "Cannot see inside $folder, so this plan may leave out what is there."
        fi
    done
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
    if cannot_reach "${venv%/*/*}" || cannot_see_into "${venv%/*}" \
       || cannot_see_into "$venv" || cannot_see_into "$venv/bin"; then
        log "Cannot see inside $venv or a folder above it. A real run reuses a venv that is there if it has bin/pip, and removes an old 'lynceus' distribution from it. Otherwise it rebuilds the venv:"
        run python3 -m venv "$venv"
    elif [[ -d "$venv" && -x "$venv/bin/pip" ]]; then
        log "Reusing existing venv at $venv"
    elif [[ "$DRY_RUN" -eq 1 && ( -L "$venv/bin/pip" || ( -e "$venv/bin/pip" && ! -O "$venv/bin/pip" ) ) ]]; then
        # There, but not for this account to run. Root may well be able to.
        log "Cannot tell whether $venv/bin/pip can be run. A real run reuses a venv that has it, and otherwise rebuilds it."
        run python3 -m venv "$venv"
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
        run python3 -m venv "$venv"
    else
        log "Creating venv at $venv"
        run python3 -m venv "$venv"
    fi
    run "$venv/bin/pip" install --upgrade pip
    # The distribution was renamed lynceus -> lynceus-warden (the PyPI name).
    # Installed side by side, both would own the same lynceus/ files and
    # removing either later would delete the other's code, so an existing
    # install under the old name goes first. Config and data are untouched.
    if [[ -x "$venv/bin/pip" ]] && "$venv/bin/pip" show -q lynceus >/dev/null 2>&1; then
        log "Removing the old 'lynceus' distribution (now 'lynceus-warden')"
        run "$venv/bin/pip" uninstall -y lynceus
    fi
    # NEVER --break-system-packages here, installing into a venv is
    # exactly what PEP 668 expects, so the policy does not apply.
    if [[ "$editable" -eq 1 ]]; then
        run "$venv/bin/pip" install --upgrade -e "$SCRIPT_DIR"
    else
        run "$venv/bin/pip" install --upgrade "$SCRIPT_DIR"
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
        if [[ "$DRY_RUN" -eq 1 && "$entry" == "$SYSTEM_VENV" ]] \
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
        log "     Default off so install.sh stays offline-by-default; this is"
        log "     the only Lynceus surface that opts the host into a recurring"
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

    if ! id -u lynceus >/dev/null 2>&1; then
        log "Creating system user 'lynceus'."
        run useradd --system --user-group --no-create-home --shell /usr/sbin/nologin lynceus
    fi

    run mkdir -p "$SYSTEM_PREFIX"
    create_or_update_venv "$SYSTEM_VENV" 0  # non-editable: $HOME-independent
    # root:root, not the daemon user. root runs these entry points
    # (sudo lynceus-setup, lynceus-import-argus, lynceus-bootstrap-kismet via
    # the /usr/local/bin symlinks), so a lynceus-owned venv let the service
    # account rewrite code root executes. The units never write here:
    # ProtectSystem=strict, and /opt is not in ReadWritePaths. Explicit rather
    # than implied so an update also repairs an install that an earlier
    # release chowned to lynceus.
    run chown -R root:root "$SYSTEM_PREFIX"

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
    # explicit operator decision. Install.sh's offline invariant
    # holds.
    run install -m 0644 "$SYSTEMD_SRC_DIR/lynceus-refresh.service" "$SYSTEMD_DEST_DIR/lynceus-refresh.service"
    run install -m 0644 "$SYSTEMD_SRC_DIR/lynceus-refresh.timer"   "$SYSTEMD_DEST_DIR/lynceus-refresh.timer"
    run systemctl daemon-reload

    log ""
    log "System install complete."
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
        refuse_other_accounts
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
