# Deployment runbook: fresh host to working Lynceus

End-to-end install runbook for an operator with a fresh Kali / Debian
/ Ubuntu laptop who wants Lynceus capturing, alerting, and the web UI
serving locally.

Each step has an **action** (the command to run), an **expected
output** (so you can tell whether it worked), and a brief
**explanation** (why this step exists). If any step fails, **stop
and debug** before moving on. Later steps assume earlier ones
landed cleanly. The cross-referenced docs (`CONFIGURATION.md`,
`RULES.md`, `NTFY_SETUP.md`, `SMOKE.md`) carry the deep-dive content;
this runbook is the install spine.

> **Platform.** This runbook targets **Linux** (Kali / Debian / Ubuntu).
> Lynceus's release packaging, systemd integration, and `install.sh`
> are Linux-only. macOS and Windows are **development-only**: see
> [docs/WINDOWS_DEV.md](WINDOWS_DEV.md) for the dev-only flow on
> non-Linux hosts.

> **Time budget.** Allow 30–45 minutes for a fresh-host install if
> Kismet is being installed from scratch. Subsequent re-runs (after
> the bootstrap step) are 5–10 minutes.

## Prerequisites

Before you start, confirm:

- A clean Kali / Debian-stable / Ubuntu-LTS host with `sudo` access.
- At least one WiFi adapter capable of monitor mode, OR a Bluetooth
  controller (`hci*`). Lynceus needs at least one capture surface;
  it polls Kismet and matches what Kismet hears. If you have a
  built-in WiFi-only laptop and no USB monitor-mode adapter, you
  can still run Lynceus on the BT controller alone, but coverage
  will be narrow.
- Network connectivity for the install steps that pull packages
  (`install.sh` contacts only the Python package index;
  `lynceus-bootstrap-kismet` and `lynceus-import-argus
  --from-github` are the other network-using helpers).
- An ntfy broker decision: ntfy.sh (free, public), self-hosted
  ntfy, or skip notifications entirely. See
  [docs/NTFY_SETUP.md](NTFY_SETUP.md) for the trade-offs.

## 1. Clone the repository

**Action:**

```sh
git clone https://github.com/kevwillow/lynceus-warden
cd lynceus-warden
```

**Expected:** `lynceus-warden` directory exists; `git log -1` shows
the tip commit you intend to install. If you're installing a tagged
release, `git checkout v0.5.0` (substitute your target tag).

**Explanation:** Lynceus is installed from source. There is no
PyPI package and no `curl | bash` installer by design. Read the
script before running it.

## 2. Install Lynceus

**Action (user install, recommended for laptop use):**

```sh
./install.sh --user
```

**Action (system install, for a dedicated host or Pi):**

```sh
sudo ./install.sh --system
```

**Expected:** the installer creates a Python venv (at
`~/.local/share/lynceus/.venv` for `--user`, `/opt/lynceus/.venv`
for `--system`), installs the wheel into it, and creates console-
script symlinks. The trailing lines should list every `lynceus-*`
command it installed. No errors. Confirm `lynceus --version` works
on `PATH`:

```sh
lynceus --version
# lynceus 0.5.0 (or your target version)
```

**Explanation:** `install.sh` contacts nothing but the Python
package index. It uses a dedicated venv to comply
with PEP 668 on Debian-family distros where the system Python is
externally-managed. See `README.md` §Installation for the full
flag set (`--dry-run`, `--uninstall`, `--purge`).

To update, get the new code and run the same command again. A
`--system` update does not restart running services, so they keep the
old code until you do. The installer prints the command.

A `--system` update from 1.6.0 or older builds a new venv, once, and does not
run anything from the old one, because up to 1.5.1 it belonged to the `lynceus`
account. Later updates reuse the venv while all of it is owned by root and no
other account can write to it. If the old venv had `bleak`, which the Bluetooth
bridge needs, the new one gets it too. Other modules you added by hand have to
be installed again. If the new venv can't be finished, the old one is put back
and the services can still start. After a power cut the next run does that. Run
the update again before you use a `lynceus-*` command with sudo.

The installer also sets `/opt/lynceus` to mode 0755 and removes its ACLs,
because they could let another account write there. Behind a link at
`/opt/lynceus` the mode stays and only a default ACL is removed. If
`/opt/lynceus` or the venv is a link to something another account owns or can
write to, the installer stops and says which link to remove. It also stops at a
FUSE mount that another account made in there.

**Troubleshoot:**
- `python3 -m venv` errors: `sudo apt install python3-venv` on
  Debian/Ubuntu/Kali. The installer surface lists the per-distro
  package name.
- `lynceus-*` commands not found on `PATH`: `~/.local/bin` (for
  `--user`) or `/usr/local/bin` (for `--system`) isn't on `PATH`.
  Add it to your shell profile. `install.sh --user` prints a
  one-liner hint when it detects this.

## 3. Bootstrap Kismet

By default `lynceus-bootstrap-kismet` assumes Kismet is already
installed and only configures it. Pass `--install` to ALSO add the
official Kismet apt repo and install the `kismet` package first. That
apt path covers Debian, Ubuntu, and Kali only.

**Action (Debian/Ubuntu/Kali: let Lynceus install Kismet too):**

```sh
sudo lynceus-bootstrap-kismet --install
```

**Expected:** the helper adds the official Kismet apt repo, installs
the `kismet` package, detects monitor-mode-capable WiFi adapters
plus any `hci*` Bluetooth controllers, patches
`/etc/kismet/kismet_site.conf` (append-only, your edits survive),
and adds your user to the `kismet` group. The final line summarizes
what it did. Idempotent. Safe to re-run if you add hardware later.

**Action (other distros: Parrot, Fedora, Arch, RHEL, etc.: or any
host where Kismet is already installed):**

The apt-install path (`--install`) covers Debian, Ubuntu, and Kali
only. On other distros, install Kismet manually per
[kismetwireless.net/packages](https://www.kismetwireless.net/packages/)
(every Linux distro is supported on the Kismet side, there's a
package or build instructions for each), then run:

```sh
sudo lynceus-bootstrap-kismet
```

The bare invocation skips the apt step and runs only the
distro-agnostic parts: monitor-mode adapter detection, the
`kismet_site.conf` patch, and adding your user to the `kismet`
group. Same idempotent re-run safety as the `--install` path.

**Then, log out and back in** so the `kismet` group membership takes
effect.

**Verify:**

```sh
groups | tr ' ' '\n' | grep -x kismet
# kismet
sudo systemctl status kismet  # should be enabled (may not yet be running)
```

**Explanation:** Lynceus does not capture directly. It polls
Kismet over its REST API. Kismet handles the radio capture, channel
hopping, and source attribution. `lynceus-bootstrap-kismet` is the
ONE Lynceus CLI that touches the network during install (the
`install.sh` invariant of contacting only the Python package index
is preserved by keeping this helper as a separate, opt-in step).

## 4. Start Kismet and create the API key

**Action:**

```sh
sudo systemctl start kismet
sudo systemctl enable kismet  # auto-start on boot
xdg-open http://localhost:2501 || firefox http://localhost:2501
```

In the browser:

1. Set the admin password (Kismet prompts on first visit).
2. Navigate to **Settings → API Keys**.
3. Create a new key named `lynceus`, role `readonly`.
4. Copy the key value to your clipboard. You'll need it in step 5.

**Expected:** Kismet's web UI loads, the admin password is set, and
the new `lynceus` key appears in the API Keys list. Kismet's
service is `active (running)` (`sudo systemctl status kismet`).

**Explanation:** Lynceus needs Kismet running before its own
configuration wizard can probe for connectivity. The API key is
read-only. Lynceus never writes back to Kismet.

## 5. Configure Lynceus

**Action:**

```sh
lynceus-setup
```

Pass `--web` instead if you'd prefer the browser-based wizard added in v0.7.0, same questions, validated through the same `Config` constructor, loopback-bound on port 8766 with a single-use token. Useful on headless / SSH-tunneled Pi installs where copy-pasting values into a remote terminal feels fiddly. Every other flag (`--user`, `--system`, `--reconfigure`, `--skip-probes`, `--output`) works identically.

The wizard:

1. Probes Kismet at `http://localhost:2501` and auto-locates the
   API key from `~/.kismet/session.db` (so you usually don't need
   the key you copied, the wizard finds it automatically).
2. Asks about probe SSID capture (privacy-sensitive, defaults to
   **off**; opt in only if you understand the implications).
3. Detects available Bluetooth (`hci*`) adapters and offers to add
   them as Kismet sources.
4. Prompts for ntfy broker URL + topic, OR press Enter to skip
   notifications. See [docs/NTFY_SETUP.md](NTFY_SETUP.md) for
   broker selection guidance.
5. Auto-imports the bundled threat-data watchlist (~22.5k Argus
   rows). No manual import needed for the default coverage.

**Expected:** the wizard ends with a `Setup complete, exiting.`
line and writes `lynceus.yaml` to the canonical config dir
(`~/.config/lynceus/lynceus.yaml` for user install,
`/etc/lynceus/lynceus.yaml` for system install). The DB at the
canonical data path now exists and is populated with the bundled
watchlist.

**Explanation:** `lynceus-setup` is the primary configuration tool.
It probes for connectivity rather than asking you to copy-paste
endpoints, and the prompts are scoped to operator decisions
(capture surface, privacy posture, notification target). See
[docs/CONFIGURATION.md](CONFIGURATION.md) for the full schema
reference if you want to hand-edit `lynceus.yaml` later
(`lynceus-setup --reconfigure` rewrites; without that flag it
refuses to clobber). With `--reconfigure` each question about
`lynceus.yaml` starts from what the file holds, so Enter (or Next in
the browser) keeps it. The alerting questions still default to no. A
stored login, API key or ntfy topic is not shown in full. At the ntfy
address, `off` (or an empty box in the browser) turns ntfy off. A new
Kismet address does not get the stored API key, and a new ntfy server
does not get the stored topic or `ntfy_auth_token`.
Setup keeps the `db_path` and `allowlist_path` the file already has.
A relative one stays as written, and setup says that a full path is
safer. Setup does not create or change a moved allowlist, and does
not import into a moved database whose folder is missing. It says so
in both cases.

## 6. Refresh the watchlist from upstream Argus (optional)

**Action:**

```sh
lynceus-import-argus --from-github
```

**Expected:** the importer fetches the latest Argus CSV from
GitHub Releases, caches it under
`<data-dir>/argus-cache/<ref>__argus_export.csv`, and reports the
number of rows imported / updated / skipped / dropped. Idempotent.
Re-running against unchanged content writes only the `import_runs`
staleness-signal row; the `watchlist` and `watchlist_metadata`
tables are not touched (per the v0.6.0 per-Argus-record dedup
rework). The report's `dropped_peer_collision` and
`dropped_in_import_dup` counters surface upstream-emitted dup
shapes the importer gates at per-row dispatch; see
[`ARGUS_DEDUP_SHAPES.md`](ARGUS_DEDUP_SHAPES.md) for the bucket
inventory. `dropped_peer_collision` also counts a record whose pattern is
already stored under a different `argus_record_id` (not the seeder's own
`yaml-` ids): it is not stored, the stored row is left as it is, and a WARNING
names both ids.

**Explanation:** The bundled watchlist that `lynceus-setup` imported
is a point-in-time snapshot. `--from-github` pulls the latest tagged
Argus release for the fresh corpus. Air-gapped operators pass
`--input <path-to-csv>` instead. This is the second of two CLIs
that touch the network during install.

## 7. Validate the configuration

**Action:**

```sh
lynceus-validate
# or for system install:
sudo -u lynceus lynceus-validate --scope system
```

**Expected:** stdout shows each config file with `OK` plus a one-line
summary; the trailing line reads `Summary: 0 errors, 0 warnings
across N files`. Exit code 0. If there are warnings, read them.
They may surface typos in optional files (severity overrides,
allowlist) that would silently disable a layer at daemon startup.

**Explanation:** `lynceus-validate` is the pre-flight check. It
re-uses the daemon's actual config loaders, so any error it
reports is what the daemon would hit at startup. Run this every
time you edit a YAML file. (`lynceus-validate` also hosts the
`rollback` subcommand for reversing DB migrations, see
[docs/CONFIGURATION.md §Database migration rollback](CONFIGURATION.md#database-migration-rollback)
for that operator-facing flow.)

## 7a. Optional: set a web UI password

**Action:**

```sh
sudo -u lynceus lynceus-ui-passwd --config /etc/lynceus/lynceus.yaml
```

**Expected:** two prompts, then `Web UI password set.` and a reminder to restart
`lynceus-ui`.

**Explanation.** On a loopback bind this is optional — the bind is the control,
and everything on the box is already the operator. Set one if the machine has
other users or other processes you would rather not have acknowledging alerts.

⛔ **On a non-loopback bind it is not optional.** `lynceus-ui` refuses to start
with `ui_bind_host` set to anything but loopback and no password configured; it
exits `2` and prints this command. That is deliberate: the previous behaviour was
a loud banner and a server that started anyway.

⚠️ **A password is not TLS.** lynceus serves plain HTTP. Over a non-loopback bind
the password and its session cookie cross the network in the clear, which is a
longer-lived disclosure than the dashboard itself. Prefer keeping the bind on
loopback and reaching it through an SSH tunnel or Tailscale — see
[docs/CONFIGURATION.md §Web UI authentication](CONFIGURATION.md#web-ui-authentication)
for the full trade-off, the session lifetimes, and what to do if the password is
lost (there is no reset link, by design).

Run as the user that owns the state directory — `sudo -u lynceus` above for a
system install — so the credentials file lands owned by the account
`lynceus-ui` runs as. The file is written `0600`; `lynceus-ui` prints a warning
at startup if it later finds it readable by anyone else.

## 8a. Enable the systemd units (system install only)

**Action:**

```sh
sudo systemctl enable --now lynceus.service lynceus-ui.service
sudo systemctl status lynceus lynceus-ui
```

**Expected:** both units are `active (running)`. `journalctl -u
lynceus -n 50 --no-pager` shows the startup health check passed,
then one poll-cycle log line per `poll_interval_seconds`. No Python
tracebacks.

**Explanation:** the installer copies the hardened systemd units
(`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, restricted
namespaces, the `lynceus` system user) into
`/etc/systemd/system/` but doesn't auto-enable them. Enabling +
starting is the explicit operator decision.

**Optional: auto-refresh timer.** If you want the watchlist to
refresh on a schedule (default weekly), enable
`lynceus-refresh.timer`:

```sh
sudo systemctl enable --now lynceus-refresh.timer
sudo systemctl list-timers lynceus-refresh.timer
```

See `README.md` §Bundled threat data for the timer's behaviour
and the `systemctl edit` flow for customizing the cadence.

## 8b. Run in foreground (user install / dev / demo)

**Action:**

```sh
lynceus-quickstart
```

**Expected:** the launcher starts the poller daemon + the web UI
in the same process group, opens `http://localhost:8765` in your
browser, and streams log output to your terminal. Ctrl+C shuts
everything down cleanly.

**Explanation:** `lynceus-quickstart` is the convenience launcher
for development and demonstration. It is **not** suitable for
unattended operation, for that, install system-wide and use the
systemd units (step 8a above).

## 9. Smoke verification

Run through [docs/SMOKE.md](SMOKE.md) to confirm:

- Kismet is capturing (step 1 there).
- The Lynceus daemon is polling cleanly (step 2 there).
- The web UI is reachable and `/healthz` responds (step 3 there).
- Sightings are landing in the DB (step 4 there).
- The watchlist table is populated (step 5 there).
- An end-to-end alert fires when a watched MAC is observed (the
  remaining SMOKE steps).

SMOKE.md is the authoritative post-install verification surface and
covers every check + troubleshoot bullet. This runbook intentionally
does not duplicate its content.

## Common issues

The five operator-facing failure modes that surface most often during
fresh-host install. Each maps to a step above; if you hit one, the
fix is usually a one-line config change, not a re-install.

### 1. Kismet API key auto-detect fails

**Symptom:** `lynceus-setup` reports "could not locate Kismet API
key from session.db" and prompts you to paste the key manually.

**Cause:** the Kismet web admin password was set under a different
user account, OR Kismet hasn't yet written `~/.kismet/session.db`
because no admin login has happened.

**Fix:** open `http://localhost:2501`, log in via the web UI once
(this populates `session.db`), then re-run `lynceus-setup
--reconfigure`. Alternatively, paste the API key value from
step 4 into the wizard prompt.

### 2. `lynceus-*` commands not found on PATH after install

**Symptom:** `lynceus: command not found` immediately after a
successful `install.sh` run.

**Cause:** the install's bin directory isn't on `PATH`. For
`--user`, that's `~/.local/bin`; for `--system`, that's
`/usr/local/bin`. The `--user` case is the common one on minimal
Kali installs. The directory exists and contains the symlinks
but isn't on `PATH` for non-login shells.

**Fix:** `install.sh --user` prints a one-liner shell-profile
addition when it detects this. Apply it (or the equivalent for
your shell) and start a new terminal. For zsh:

```sh
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
source ~/.zshrc
```

### 3. Kismet sees the WiFi adapter but it's not in monitor mode

**Symptom:** the all-sources curl (from
[docs/SMOKE.md](SMOKE.md) step 1) reports the source name but its
`kismet.datasource.running` is `0`.

**Cause:** the kernel's NetworkManager is holding the interface in
managed mode, OR the adapter doesn't actually support monitor mode
(some onboard chipsets don't).

**Fix:** `sudo airmon-ng check kill` releases NetworkManager
control; if the adapter still won't switch, check
`iw list | grep -A 8 'Supported interface modes'` for `monitor`
support. If the adapter genuinely doesn't support monitor mode,
you need a different USB adapter. Alfa AWUS036ACS and similar
RTL8812AU-based devices are common Kali-compatible choices.

### 4. ntfy notifications never arrive

**Symptom:** the UI shows alerts; ntfy phone notifications don't.

**Cause:** the topic name is wrong (case-sensitive!), OR the phone
app isn't subscribed to the same topic, OR you're behind a captive
portal that blocks the ntfy WebSocket.

**Fix:** check `journalctl -u lynceus | grep -i ntfy` for the
URL the daemon is hitting. Copy that exact URL into your phone's
ntfy app subscription. The topic is the last path segment; spaces
and dashes matter. If the broker URL is `https://ntfy.sh/secret-foo`,
subscribe to `secret-foo` on the phone, NOT `Secret-Foo` or
`secret_foo`. See [docs/NTFY_SETUP.md](NTFY_SETUP.md) for the
end-to-end verification flow.

### 5. systemd unit fails to start with "permission denied"

**Symptom:** `lynceus.service` (system install) fails on
`systemctl start` with `Permission denied` on
`/var/lib/lynceus/lynceus.db` or `/etc/lynceus/lynceus.yaml`.

**Cause:** the install left a file with the wrong ownership.
`install.sh --system` sets `root:lynceus 0640` on the config and
`lynceus:lynceus 0750` on the data folder; a re-install on top of a
prior user-install can leave residual `0600 root:root` bits.

**Fix:**

```sh
sudo systemctl stop lynceus-refresh.timer    # only if you turned on the weekly refresh
sudo systemctl stop lynceus lynceus-ui
pgrep -u lynceus
```

That stops Lynceus before changing its files. The pgrep command must print
nothing. A "not loaded" message for a unit you don't have is fine. Then:

```sh
sudo chown -R root:lynceus /etc/lynceus
sudo chmod 0750 /etc/lynceus
sudo find /etc/lynceus -type d -exec chmod 0750 {} +
sudo find /etc/lynceus -type f -exec chmod 0640 {} +
sudo chown -R lynceus:lynceus /var/lib/lynceus /var/log/lynceus
sudo systemctl restart lynceus lynceus-ui
sudo systemctl start lynceus-refresh.timer    # only if you turned on the weekly refresh
```

If the residual is more tangled, `sudo ./install.sh --uninstall
--system` followed by a fresh `sudo ./install.sh --system` is the
clean restart. `--uninstall` preserves data; pass `--purge` only
if you want to wipe state too.

### 6. Wizard warns "Kismet doesn't currently expose these source name(s)"

**Symptom:** at the end of `lynceus-setup` (CLI or `--web`), an
apply-step warning fires naming one or more of the adapter names you
selected. E.g. *Kismet doesn't currently expose these source
name(s): wlan0. Observations from them will silently drop.* The
wizard still completes; this is non-blocking.

**Cause:** the name the wizard wrote into `kismet_sources` doesn't
match a `source=<dev>:name=<name>` entry in Kismet's
`kismet_site.conf`. The poller filters incoming observations against
that name; a mismatch drops every observation from the affected
adapter and the dashboard looks empty.

**Fix:**

- **Green-field install** (you haven't bootstrapped Kismet's
  capture config yet): run `sudo lynceus-bootstrap-kismet` to write
  `kismet_site.conf` with matching `name=` values, then re-run
  `lynceus-setup --reconfigure`.
- **Names drifted** (e.g. you hand-edited `kismet_site.conf` or
  the wizard's auto-detected interface name doesn't agree with what
  Kismet calls the source): open `/etc/kismet/kismet_site.conf` and
  either rename the `name=` segment to match what the wizard wrote
  into `lynceus.yaml`, or re-run `lynceus-setup --reconfigure` and
  select the name that already appears in
  `kismet_site.conf`.

**Adjacent symptom: "Could not reach Kismet to verify source
names":** Kismet wasn't responding to its REST API at apply time
(daemon not started, firewall, wrong URL). The cross-check skips
rather than warns and the wizard finishes regardless; re-run
`lynceus-setup --reconfigure` once Kismet is up if you want the
verification to actually run. This is a transient state, distinct
from the name-mismatch case above.

## Going further

After install, the operator-facing documentation surfaces are:

- [docs/CONFIGURATION.md](CONFIGURATION.md). Schema reference,
  worked examples, multi-adapter deployments, web UI POST routes,
  database migration rollback flow.
- [docs/RULES.md](RULES.md). The rules engine, the five rule
  types, severity tiers, allowlist semantics.
- [docs/NTFY_SETUP.md](NTFY_SETUP.md). Ntfy broker selection,
  phone app setup, end-to-end verification, privacy notes.
- [docs/SMOKE.md](SMOKE.md). First-run smoke checklist (also
  the post-restart verification surface).
- [README.md](../README.md). Project overview, install summary,
  CLI surface, architecture diagram.

For backlog / deferred items, see [BACKLOG.md](../BACKLOG.md). For
the project's release history and per-version operator-facing
notes, see [CHANGELOG.md](../CHANGELOG.md).
