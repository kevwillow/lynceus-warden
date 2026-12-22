# Keeping the two sets of systemd files in step

Branch `claude/service-files-match`, from `main` at 3e4bd2a.

## Result

- `install.sh --system` installs `systemd/`. It never uses `deploy/`.
- The `bluetooth` group is **not needed**, so it was not added.
- The `deploy/` units lacked six sandbox settings that the installed units have. Added.
- The installed daemon now starts after Kismet, as the `deploy/` one already did.
- A new test fails on any difference that is not on a short list.
- Memory and CPU limits are unchanged. See "Decision for the owner".

## What each file is for

| File | Purpose | Installed by install.sh |
| --- | --- | --- |
| `systemd/lynceus.service` | the daemon | yes, not enabled |
| `systemd/lynceus-ui.service` | the web UI | yes, not enabled |
| `systemd/lynceus-refresh.service` | one watchlist refresh from GitHub | yes, not enabled |
| `systemd/lynceus-refresh.timer` | runs that refresh weekly | yes, not enabled |
| `deploy/lynceus.service` | the daemon, for the manual wheel install in `deploy/README.md` | no |
| `deploy/lynceus-ui.service` | the web UI, for the same manual install | no |
| `deploy/lynceus.env.example` | optional environment file for the manual install | no |

`deploy/` has no refresh service or timer.

## Every difference (before this change)

"Both" means the daemon unit and the UI unit.

| Setting | Units | `systemd/` | `deploy/` | Now |
| --- | --- | --- | --- | --- |
| `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups`, `RestrictNamespaces`, `LockPersonality` | both | `true` | absent | **fixed**, added to `deploy/` |
| `RestrictAddressFamilies` | both | `AF_INET AF_INET6 AF_UNIX` | absent | **fixed**, added to `deploy/` |
| `After=kismet.service` | daemon | absent | present | **fixed**, added to `systemd/` |
| `ExecStart` program path | both | `/opt/lynceus/.venv/bin/` | `/usr/local/bin/` | on purpose |
| `StandardOutput`, `StandardError` | both | files in `/var/log/lynceus/` | absent (journal) | on purpose |
| `EnvironmentFile` | both | absent | `-/etc/lynceus/lynceus.env` | on purpose |
| `StateDirectory`, `LogsDirectory` and their modes | both | absent, install.sh makes the directories | `lynceus`, `0750` | on purpose |
| `ReadWritePaths` | both | data and log directories | data directory only | on purpose: `LogsDirectory=` makes the log directory writable |
| `Wants=lynceus.service` | UI | present | absent | on purpose: a comment there says the UI can run alone |
| `MemoryMax`, `CPUQuota` | both | absent | daemon 256M, 50%; UI 128M, 25% | owner's decision |
| `Description`, `Documentation`, comments, line order | both | differ | differ | not compared; no effect on the service |

"On purpose" is my reading of the comments, `install.sh` and `deploy/README.md`. No commit explains the choices.

## Bluetooth: the group is not needed

Verified by reading:

- `src/lynceus/bridges/ble.py` scans with `bleak` in passive mode. In bleak 3.1.0 that is a D-Bus call, `RegisterMonitor` on `org.bluez`, over the system bus. The bridge and bleak's BlueZ code open no raw Bluetooth socket.
- BlueZ's `src/bluetooth.conf` at 5.55, 5.66, 5.82 and current master contains `<policy context="default"> <allow send_destination="org.bluez"/>`. That covers every local user.
- Raspberry Pi's package (`RPi-Distro/bluez`, branch `pios/bullseye`, 5.55) adds a `bluetooth` group rule **and keeps** the rule for everyone. The group adds no access.
- The sandbox does not block it. D-Bus uses a Unix socket and `AF_UNIX` is allowed. `AF_BLUETOOTH` is not needed.
- `install.sh` neither adds the user to the group nor writes a drop-in. It does not need to.
- systemd 252 and 257 source: a `SupplementaryGroups=` name that can't be looked up makes the start fail with the GROUP exit status. The BlueZ package creates `bluetooth`, so a machine without BlueZ may not have it. A test now keeps the setting out of these units.
- The same source calls `initgroups()` for `User=`, so `usermod -aG bluetooth lynceus` works without a unit change if a machine does have a strict policy. `deploy/README.md` now says so.

Verified by running, with no radio: a private `dbus-daemon`, the stock system rules, Raspberry Pi's patched policy, a stand-in `org.bluez`, and the real bleak 3.1.0 passive scanner as user `nobody` with no extra groups.

| Policy | Client's extra groups | Result |
| --- | --- | --- |
| Raspberry Pi's | none | scan started and stopped; BlueZ's callback reached the client |
| changed to deny everyone but the group | none | `org.freedesktop.DBus.Error.AccessDenied` |
| changed to deny everyone but the group | `bluetooth` | scan started and stopped |

The second and third rows show the setup can detect a denial.

Not verified: the packaged policy on Debian or Raspberry Pi OS bookworm and trixie (those package servers were not reachable), and the full unit under systemd with a real adapter.

## Decision for the owner: memory and CPU limits

The installed units have no limits. Measured here on x86-64 with Python 3.11, no Kismet, after importing the bundled watchlist: daemon 50 MB; UI 72 MB idle and 83 MB after opening seven pages. A Pi, real traffic and large exports were not measured.

1. **Leave as is.** No risk of a limit killing the daemon. A leak or a runaway request can use the whole Pi.
2. **Copy the `deploy/` values.** One rule for both. The UI had about 45 MB to spare in this light test, so 128M may be tight for exports.
3. **Copy them with a higher UI limit**, for example 256M. More room, still bounded.
4. **Use `MemoryHigh=` rather than `MemoryMax=`.** systemd slows the service and reclaims memory instead of killing it. The service can become very slow.
5. **Remove the limits from `deploy/`.** The sets match, and nobody is protected.

My suggestion is 3, after measuring peak memory on a Pi during an export and a watchlist import. Reaching `MemoryMax` kills the daemon; systemd restarts it, but detection stops in between.

Reports from users say Raspberry Pi firmware turns the kernel's memory controller off by default. If so, `MemoryMax` does nothing there, including in `deploy/` today. Check this first.

## Changes

| File | Lines | Change |
| --- | --- | --- |
| `systemd/lynceus.service` | +5 -1 | `After=kismet.service`; comment on the group |
| `deploy/lynceus.service` | +6 | six sandbox settings |
| `deploy/lynceus-ui.service` | +6 | six sandbox settings |
| `deploy/README.md` | +21 | how the sets differ; Bluetooth |
| `tests/test_service_files_match.py` | new | the comparison |

`systemd/lynceus-ui.service` did not need a change.

**Risk: low.**

- `After=` only sets the order. If `kismet.service` doesn't exist it does nothing, and it does not wait for Kismet's web API, so the daemon's own retry is still needed.
- The six settings already apply to the same programs in the installed units. They reach a manual install only when someone copies the new file.
- Existing installs change only when `install.sh` is run again.

## Commands and output

Python 3.11 venv, as root, in a cloud container (4 cores, systemd 255).

New test before the fix:

```
$ pytest -q tests/test_service_files_match.py
[Service] LockPersonality: (systemd/, deploy/) is ('true', None), ON_PURPOSE says no difference
  (and five more sandbox settings, for both units)
[Unit] After: (systemd/, deploy/) is ('network-online.target', 'kismet.service network-online.target'), ON_PURPOSE says no difference
2 failed, 12 passed
```

After the fix: `14 passed`. Nine planted defects each made it fail: a removed `NoNewPrivileges`, a removed `LockPersonality`, a weaker `ProtectSystem`, `User=root`, a changed `MemoryMax`, a changed command line, a removed `EnvironmentFile`, a `bluetooth` group in both sets, and a new unit only in `deploy/`. Adding two empty mesh units to `systemd/` still passed.

Full suite, run as four separate `pytest -q` processes that together cover all 270 test files (5774 tests collected, 5774 accounted for):

```
part 0: 2 failed, 1241 passed, 2 skipped   exit 1
part 1: 1583 passed, 2 skipped             exit 0
part 2: 1748 passed                        exit 0
part 3: 1194 passed, 2 skipped             exit 0
total:  2 failed, 5766 passed, 6 skipped
```

The two failures are not from this branch:

```
FAILED tests/test_setup_wizard.py::test_main_refuses_existing_config_without_reconfigure
FAILED tests/test_setup_wizard.py::test_main_returns_zero_on_full_skip_probes_run
```

They fail the same way on an unchanged 3e4bd2a. The wizard refuses to run as root, and this container runs as root. As user `nobody`, `test_setup_wizard.py`, `test_install_sh.py` and the new file together gave `305 passed`, with nothing skipped.

Skips: two need a non-root user (`test_install_sh.py:232`, `:283`); one needs the Argus CSV (`test_import_argus.py:3472`); one needs a system dictionary (`test_watchlist_literal_stems.py:131`); two pages have no select box to test (`test_forms_submit_their_own_defaults.py:204`).

```
$ ruff check .
All checks passed!                         exit 0
$ python scripts/check_identifier_hygiene.py
identifier hygiene: OK (70 MACs, 14 SSIDs, 3 exempted commit(s), all accounted for)   exit 0
```

The hygiene check first exited 1 because the clone was shallow. The result above is after fetching the full history.

`systemd-analyze verify`, with temporary stand-ins for the programs, as CI does: no output and exit 0 for all six unit files. As a control, `ProtectSystem=banana` printed `Failed to parse protect system value, ignoring: banana` and still exited 0. Without the stand-ins the only message was that the programs are not installed.

## Check on a real Raspberry Pi

1. `cat /sys/fs/cgroup/cgroup.controllers`: is `memory` listed? If not, memory limits have no effect.
2. `grep -A3 'context="default"' /usr/share/dbus-1/system.d/bluetooth.conf /etc/dbus-1/system.d/bluetooth.conf` (one of the two exists): does it say `allow`?
3. With the installed unit, `bleak` installed and the BLE bridge on: does the daemon log say `BLE passive scan started`, with no `AccessDenied`, and do sightings arrive?
4. On a Pi without the BlueZ package: does `lynceus.service` start?
5. Do both `deploy/` units start and work with the six new settings, and can the daemon write its database?
6. After a reboot: does `systemctl show -p After lynceus.service` list `kismet.service`, and does the daemon connect?
7. Peak memory: `systemctl show -p MemoryPeak lynceus.service lynceus-ui.service` after an export and an import (needs item 1; `MemoryPeak` needs a recent systemd).

## Found in files I don't own, or outside the task

- `docs/SMOKE.md:17` gives the limits "in `deploy/`" without saying that `install.sh` installs units with no limits.
- Several docs, and the setup wizard's last page (`apply_complete.html:92`), tell people to read `journalctl -u lynceus`. The installed units log to `/var/log/lynceus/`, so that command does not show the daemon's own log lines there.
- `deploy/lynceus.env.example` offers `LYNCEUS_LOG_LEVEL`, but nothing in `src/` reads it. The setting is `log_level` in `lynceus.yaml`.
- `deploy/README.md` still calls the UI read-only and says it has no login. The main README describes an optional password and pages that make changes.
- `BACKLOG.md` lines 1603, 1640, 1671: the group question and the unit drift can be closed; the limits remain open.

## Open questions

1. Which option for the memory and CPU limits?
2. Should the installed units log to the journal, or should the docs point to the log files?
