#!/usr/bin/env bash
#
# uninstall.sh. Thin convenience wrapper around `install.sh --uninstall`.
#
# Operators look for an uninstall.sh next to install.sh; we ship one
# so the discoverability gap doesn't push them into hand-rolled rm
# commands. All real work lives in install.sh, this script just
# auto-detects the install scope by looking for the venv marker
# directories and execs install.sh with the right flags.
#
# Like install.sh, this is intentionally self-contained and OFFLINE,
# no network access of any kind.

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
# Inherited, these would change where cd goes, how deep functions may call and,
# from BASHOPTS, whether == ignores case. Every variable read here is set here
# first, except HOME and PATH, which are the caller's.
unset CDPATH FUNCNEST
shopt -u nocasematch

# $0, not BASH_SOURCE: a BASH_SOURCE in the environment replaces bash's own.
SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
INSTALL_SH="$SCRIPT_DIR/install.sh"

USER_VENV_MARKER="$HOME/.local/share/lynceus/.venv"
SYSTEM_VENV_MARKER="/opt/lynceus/.venv"

SCOPE=""
PASSTHRU=()

usage() {
    cat <<'EOF'
Usage: uninstall.sh [--user | --system] [--purge] [--dry-run] [--help]

Reverses a Lynceus install. With no scope flag, auto-detects by
looking for the venv marker directory:
  --user   marker: ~/.local/share/lynceus/.venv
  --system marker: /opt/lynceus/.venv

Run as root, a system install also counts when /opt/lynceus or a lynceus
systemd unit exists, so an uninstall that stopped halfway can be finished.
/etc/lynceus, /var/lib/lynceus and /var/log/lynceus may have been kept on
purpose, so they never choose --system by themselves: the script names them
and asks for --system. A user install next to any of these asks too.

If both markers are present, refuses to guess and asks the operator
to pass --user or --system explicitly. If neither is present, prints
where it looked and points at `./install.sh --uninstall --user|--system`
for non-standard installs.

Root removes a --user install from its own home only. With another HOME it
stops, removes nothing and says how to run it as that account.

Options:
  --user        Force the per-user uninstall path.
  --system      Force the system-wide uninstall path (requires sudo).
  --purge       Also delete config / data / state directories. With
                --user that's the three XDG dirs; with --system that's
                /etc/lynceus, /var/lib/lynceus and /var/log/lynceus,
                and /opt/lynceus if nothing is left in it. Where one of
                these is a link, only the link is removed.
  --dry-run     Print every command that would have run, without
                running it.
  --help, -h    Show this help and exit.

This is a thin wrapper. All real work happens in install.sh; see
`./install.sh --help` for the full flag reference.
EOF
}

err() { printf '%s\n' "$*" >&2; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --user)
            if [[ -n "$SCOPE" && "$SCOPE" != "user" ]]; then
                err "Cannot combine --$SCOPE and --user."; exit 2
            fi
            SCOPE=user
            ;;
        --system)
            if [[ -n "$SCOPE" && "$SCOPE" != "system" ]]; then
                err "Cannot combine --$SCOPE and --system."; exit 2
            fi
            SCOPE=system
            ;;
        --purge|--dry-run)
            PASSTHRU+=("$1")
            ;;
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

# --- scope auto-detection --------------------------------------------------

if [[ -z "$SCOPE" ]]; then
    user_present=0
    system_present=0
    [[ -d "$USER_VENV_MARKER" ]]   && user_present=1
    [[ -d "$SYSTEM_VENV_MARKER" ]] && system_present=1
    system_found="$SYSTEM_VENV_MARKER"

    # Without root a closed /opt or /opt/lynceus hides the venv. Say so.
    hidden=""
    if [[ -d /opt && ! -x /opt ]]; then
        hidden=/opt
    elif [[ -d /opt/lynceus && ! -x /opt/lynceus ]]; then
        hidden=/opt/lynceus
    fi
    if [[ -n "$hidden" ]]; then
        err "Cannot see inside $hidden, so it was not checked for a system install."
        if [[ "$user_present" -eq 1 ]]; then
            err "Run as root, this looks inside, and asks which one when both are there."
        else
            err "Nothing was removed. Run with sudo, which looks inside, or pass --system"
            err "(with --dry-run for a preview)."
            exit 2
        fi
    fi

    # As root, what an uninstall left behind counts too: the venv goes first,
    # and without this the next run would take the user install instead. The
    # data folders may have been kept on purpose, so they never choose
    # --system by themselves.
    data_found=()
    if [[ "$system_present" -eq 0 && "$(id -u)" -eq 0 ]]; then
        for path in /opt/lynceus \
                    /etc/systemd/system/lynceus.service \
                    /etc/systemd/system/lynceus-ui.service \
                    /etc/systemd/system/lynceus-refresh.timer \
                    /etc/systemd/system/lynceus-refresh.service; do
            if [[ -e "$path" || -L "$path" ]]; then
                system_present=1
                system_found="$path"
                break
            fi
        done
        for path in /etc/lynceus /var/lib/lynceus /var/log/lynceus; do
            if [[ -e "$path" || -L "$path" ]]; then
                data_found+=("$path")
            fi
        done
    fi

    # A user install next to anything of the system one: ask.
    if [[ "$user_present" -eq 1 && "$system_present" -eq 0 && ${#data_found[@]} -gt 0 ]]; then
        system_present=1
        system_found="${data_found[0]}"
    fi

    if [[ "$user_present" -eq 0 && "$system_present" -eq 0 && ${#data_found[@]} -gt 0 ]]; then
        err "Only Lynceus data folders were found. They may have been kept on purpose:"
        for path in "${data_found[@]}"; do
            err "  $path"
        done
        err ""
        err "Nothing was removed. Re-run with --system to work on them. For another"
        err "account's user install, run uninstall.sh --user as that account."
        exit 2
    fi

    if [[ "$user_present" -eq 1 && "$system_present" -eq 1 ]]; then
        err "Both --user and --system installs detected:"
        err "  $USER_VENV_MARKER"
        err "  $system_found"
        err ""
        err "Re-run with --user or --system to pick one explicitly."
        exit 2
    fi

    if [[ "$user_present" -eq 0 && "$system_present" -eq 0 ]]; then
        err "No Lynceus install detected. Looked for:"
        err "  $USER_VENV_MARKER"
        err "  $SYSTEM_VENV_MARKER"
        err ""
        err "If Lynceus was installed to a non-standard location, run"
        err "install.sh directly: ./install.sh --uninstall --user|--system"
        exit 1
    fi

    if [[ "$user_present" -eq 1 ]]; then
        SCOPE=user
    else
        SCOPE=system
    fi
fi

# --- delegate --------------------------------------------------------------

# ${ARR[@]+"${ARR[@]}"} guards against the unbound-variable error that
# `set -u` raises when expanding an empty bash array.
exec "$INSTALL_SH" --uninstall "--$SCOPE" ${PASSTHRU[@]+"${PASSTHRU[@]}"}
