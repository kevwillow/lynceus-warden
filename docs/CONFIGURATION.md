# Configuration reference

Lynceus reads a single YAML config file at startup. The path is passed via `--config` (e.g. the systemd unit invokes `lynceus --config /etc/lynceus/lynceus.yaml`). Every field has a default; only override what your environment requires.

The schema is defined in [src/lynceus/config.py](../src/lynceus/config.py) and rejects unknown fields. A typo will fail validation rather than silently being ignored.

## Field reference

| Field | Type | Default | Description | Example |
| --- | --- | --- | --- | --- |
| `kismet_url` | string | `http://127.0.0.1:2501` | Base URL of the Kismet REST API. Must include scheme (`http://` or `https://`); scheme-less values like `127.0.0.1:2501` are rejected at load. No `@` after the host part, no tab and no line break. In a name or password, write `/` as `%2F` and `@` as `%40`. | `http://192.168.1.10:2501` |
| `kismet_api_key` | string \| null | `null` | Kismet API key (sent as the `KISMET` cookie). Required for any Kismet instance with auth enabled. | `abc123def456...` |
| `kismet_fixture_path` | string \| null | `null` | Path to a JSON fixture matching the Kismet device-list shape. When set, lynceus uses `FakeKismetClient` and never makes HTTP calls. Useful for offline development and tests. | `tests/fixtures/kismet_devices.json` |
| `kismet_fixture_shift_to_now` | boolean | `false` | Development and demo flag. When true, shifts every timestamp in the loaded `kismet_fixture_path` fixture by one constant offset so the newest record reads as about an hour old, keeping the fixture's relative spread but making an old capture look current. It has no effect unless `kismet_fixture_path` is also set, and it is not something a real deployment turns on. | `true` |
| `db_path` | string | `lynceus.db` | Path to the SQLite database file. Override to a stable absolute path on production. | `/var/lib/lynceus/lynceus.db` |
| `location_id` | string | `default` | Identifier recorded on every sighting. Use to distinguish multiple Pis. | `home` |
| `location_label` | string | `Default Location` | Human-readable label paired with `location_id`. | `Living Room` |
| `poll_interval_seconds` | integer | `60` | Seconds between Kismet polls. Minimum `5`; lower values are rejected at load. | `30` |
| `log_level` | string | `INFO` | One of `DEBUG`, `INFO`, `WARNING`, `ERROR`. | `DEBUG` |
| `rules_path` | string \| null | `null` | Path to a `rules.yaml` file. When unset, no rules are evaluated and no alerts fire. | `/etc/lynceus/rules.yaml` |
| `allowlist_path` | string \| null | `null` | Path to an `allowlist.yaml` file. When unset, nothing is allowlisted. | `/etc/lynceus/allowlist.yaml` |
| `ui_allowlist_path` | string \| null | `null` | Where the daemon writes the suppressions made from the web UI ("allowlist this device", "snooze"). When unset it is derived: the file sits in the STATE directory beside `db_path`, not beside `allowlist_path`. It is daemon-written state rather than operator config, and on a `--system` install the config directory is deliberately not writable by the daemon. An install upgrading from a version that wrote it beside `allowlist_path` needs no action: that file is read until the first UI suppression, which copies its entries across. | `/var/lib/lynceus/allowlist_ui.yaml` |
| `alert_dedup_window_seconds` | integer | `3600` | Suppress repeated alerts for the same `(rule_name, mac)` pair within this many seconds. Set to `0` to disable dedup (every hit becomes an alert). Minimum `0`. | `1800` |
| `heartbeat_enabled` | boolean | `false` | Periodic "still watching" push, so that silence becomes meaningful. Without it, a dead daemon and a quiet environment look identical to the operator. Requires ntfy. | `true` |
| `heartbeat_interval_hours` | integer | `24` | How often the heartbeat is delivered. The clock runs from the last *delivered* heartbeat, not the last attempted one. Minimum `1`. | `12` |
| `ntfy_url` | string \| null | `null` | Base URL of the ntfy server. When set, `ntfy_topic` is required. No `@` after the host part, no tab and no line break. In a name or password, write `/` as `%2F` and `@` as `%40`. For end-to-end setup including phone app installation, see [NTFY_SETUP.md](NTFY_SETUP.md). | `https://ntfy.sh` |
| `ntfy_topic` | string \| null | `null` | ntfy topic to publish alerts to. When set, `ntfy_url` is required. | `my-lynceus-alerts` |
| `ntfy_auth_token` | string \| null | `null` | Optional bearer token for protected topics. | `tk_...` |
| `ui_bind_host` | string | `127.0.0.1` | Host interface for the web UI (`lynceus-ui`). Loopback by default. Non-loopback values require `ui_allow_remote: true`. | `0.0.0.0` |
| `ui_bind_port` | integer | `8765` | TCP port the UI listens on. Range `[1, 65535]`. | `9000` |
| `ui_allow_remote` | bool | `false` | Permit binding the UI to a non-loopback address. Required `true` to expose the UI off-host, and gated explicitly because doing so is a decision rather than a default. A non-loopback bind **also** requires a web UI password — `lynceus-ui` refuses to start without one. | `true` |
| `ui_allowed_hosts` | list[string] | `[]` | Extra hostnames the web UI answers to while no password is set. `localhost`, `127.0.0.1` and any other IP address always work; every other name gets a 400, so a hostile web page cannot read the UI through your browser (DNS rebinding). Needed only when you reach a UI with no password by another name, such as through `tailscale serve` or a reverse proxy. Plain names only: no `http://`, port or `*`. With a password set, this is not used: every page with data needs you to sign in, though `/healthz.json` and the sign-in page still answer to any name. | `[pi.tailnet.ts.net]` |
| `ui_auth_path` | string \| null | `null` | Where the web UI password hash is stored. `null` derives it as `ui_auth.json` in the state directory beside `db_path`. This names the **file**, it is not the password — write it with `lynceus-ui-passwd`. See [Web UI authentication](#web-ui-authentication). | `/var/lib/lynceus/ui_auth.json` |
| `kismet_sources` | list[string] \| null | `null` | Inclusive filter on Kismet source (adapter) names. When set, only observations seen by at least one listed source are processed; others are silently dropped (DEBUG-logged). Source names match exactly. Omit or unset to accept every source. | `[alfa-2.4ghz, builtin-bt]` |
| `kismet_source_locations` | dict[string, string] \| null | `null` | Per-source location override. Maps Kismet source names to `location_id` values; sightings observed by a matching source are recorded under that override rather than the global `location_id`. Sources not listed fall back to `location_id`. | `{alfa-2.4ghz: wifi-corner, builtin-bt: bt-corner}` |
| `min_rssi` | integer \| null | `null` | Drop observations weaker than this RSSI threshold (dBm). Range `[-120, 0]`. Observations with no RSSI report are kept regardless. Unset disables RSSI filtering. | `-85` |
| `kismet_timeout_seconds` | float | `10.0` | How long (seconds) to wait for Kismet to answer. Range `(0, 120]`. A whole reply also has a total limit: six times this and at least 180 seconds for the device list, three times this and at least 30 seconds for the other requests. | `15.0` |
| `kismet_health_check_on_startup` | bool | `true` | Probe Kismet's `/system/status.json` once at poller startup; after 3 failed tries the daemon exits, and systemd starts it again. It also sends one "cannot start" notice, at most once an hour (after a send that failed, it tries again after 15 minutes), and "reachable again" once a later start finds Kismet. Set `false` to skip the check (e.g. when starting lynceus before Kismet is ready). | `false` |
| `evidence_capture_enabled` | bool | `true` | Whether to capture an evidence snapshot when an alert fires. Each snapshot stores the full Kismet device record (subject to `capture.*` redaction) plus RSSI history; storage cost grows with alert volume and `evidence_retention_days`. Set `false` on storage-constrained Pis. | `false` |
| `evidence_retention_days` | int | `90` | How long to keep evidence rows before the daily prune deletes them. Range `[1, 3650]`. Increase for transparency-reporting use cases; decrease to reduce on-disk exposure of operator-side data. | `30` |
| `evidence_store_gps` | bool | `false` | Whether to store the OPERATOR's GPS fix in evidence rows. Kismet's geopoint is the receiver's location, not the observed device's, so enabling this builds a high-resolution operator-movement log retained per `evidence_retention_days`. Opt-in by default. See the README privacy section. | `true` |
| `severity_overrides_path` | string \| null | `null` | Path to a `severity_overrides.yaml` file. It holds **ten** keys across two layers that are consumed by different code at different times. See [`severity_overrides.yaml`: two layers, one file](#severity_overridesyaml-two-layers-one-file) below, because "when does my edit take effect" has two different answers. | `/etc/lynceus/severity_overrides.yaml` |
| `watchlist_staleness_warn_days` | integer | `30` | Age at which `/settings` marks the imported watchlist stale. The bundled `lynceus-refresh.timer` runs weekly, comfortably inside this window, so the badge stays cold on a host that has enabled it. | `14` |

### `capture`: Tier 1 passive metadata

Nested block. Both toggles govern whether broadcast metadata is stored on the device row; when a toggle is off the poller does not read the underlying Kismet field at all, so opt-out means the data never enters the Lynceus process.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `capture.probe_ssids` | bool | `false` | Store the probe-request SSID list Wi-Fi clients broadcast, effectively a partial history of the networks a device has joined. **Off by default and deliberately so:** capturing it by default would point Lynceus at bystanders rather than at surveillance equipment. `lynceus-setup` prompts explicitly, and `/settings` renders a prominent recording warning when it is on. |
| `capture.ble_friendly_names` | bool | `true` | Store the BLE GAP friendly name (e.g. `Tile_a1b2`). On by default: these are broadcast publicly and with intent, and they materially help triage. |

### `ble_bridge`: passive BLE capture bridge

Nested block, **off by default**. This is a capture path of its own, not a decoder running over Kismet's data: Kismet's classic Bluetooth datasource surfaces no advertisement payload, so the bridge opens its own passive `bleak` scan to feed the `ble_uuid`, `ble_manufacturer_id`, `ble_device_class`, and drone Remote-ID matchers.

It therefore needs a Bluetooth adapter **Kismet is not already capturing on**. Read [the enablement notes in the README](../README.md) before turning it on: some configurations make an enabled bridge silently useless or noisy, and `/settings` names the ones it finds.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `ble_bridge.enabled` | bool | `false` | Run the passive BLE scan in a background thread alongside the Kismet poll loop, with its own DB connection. Enabling changes no existing poll behaviour. |
| `ble_bridge.adapter` | string | `hci1` | HCI adapter the bridge scans on. Must not be an adapter Kismet holds. Kismet claims an adapter for the lifetime of the daemon. |
| `ble_bridge.flush_interval` | integer \| null | `null` | Bridge tick interval in seconds, independent of the Kismet poll loop. Minimum `1`. `null` falls back to `poll_interval_seconds`. |

Observations from the bridge are stamped with a synthetic source of `ble:<adapter>` (e.g. `ble:hci1`). `kismet_sources` and `min_rssi` filter only what Kismet reports. They are not applied to the bridge, so `kismet_sources` does not need that name.

### `co_observation`: co-observation explorer

Nested block, **off by default**. A read-only panel showing which other devices keep turning up at the same time as a given device. It adds no capture path, raises no alerts, and changes no schema.

**It makes no statistical claim, deliberately.** There is no labelled corpus, no ground truth, and, decisively, sensor uptime is not recorded anywhere, so absence of data cannot be distinguished from absence of a device. The panel reports counts the operator reads; it does not score, rank by suspicion, or label a relationship. An earlier scored design was withdrawn after it was measured returning maximum confidence for the always-present neighbour it existed to demote.

⚠️ `enabled` is a **security control, not a preference**. Iterating the route across every MAC reconstructs an association graph, and a stolen operator session can request thousands of endpoints even though each page shows 25. A capability that is off cannot be enumerated at all. Leave it off unless you need it.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `co_observation.enabled` | bool | `false` | Expose the co-observation panel and its route, and include co-observers in case-file exports (web and CLI). Off by default; while off the route is indistinguishable from a device that does not exist, so the toggle is not itself a probe oracle, and a case file says co-observers were not looked up. |
| `co_observation.window_days` | integer | `30` | How far back the query looks. Range `1`–`3650`. `sightings` is never pruned, so an unstated horizon would silently control every result. |
| `co_observation.proximity_seconds` | integer | `300` | *W*: two sightings at one location within this many seconds of each other are co-observed. Range `0`–`86400`; `0` means the same second. The UI offers 1/5/15-minute presets and always shows the value in use. |
| `co_observation.gap_seconds` | integer | `900` | How long a device must be unseen before its next sighting starts a new observation run. Range `1`–`86400`. The default tolerates a missed poll tick at a 60s interval without splitting one stay into two. |
| `co_observation.max_candidates` | integer | `25` | Candidates returned per request. Range `1`–`200`. Truncation is always shown ("showing 25 of 137"), never silent. |

Run boundaries are **inferred from observations**, never arrival and departure: an anchor continuously present but logged intermittently during sensor trouble becomes many runs, not many visits.

### `sightings_retention_days`: observation history retention

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `sightings_retention_days` | integer \| null | `null` | Delete sightings older than this many days. Range `1`–`3650`. **`null` means never prune**, which is what every Lynceus install has always done. |

⛔ **This deletes evidence, and the deletion is irreversible.** It is off by default deliberately: an upgrade must never silently discard an operator's observation history. Nothing is pruned until you set it.

Why you might: at a 60-second poll interval one continuously-present device contributes roughly 1,440 rows a day, so `sightings` grows without bound and eventually fills a Pi. That unbounded growth is also why `co_observation.window_days` exists: the query has to supply a horizon the schema does not.

The prune runs from the poll loop at most once per 24 hours, and logs what it deleted at INFO so a run leaves a trail in `journalctl`. The cutoff is exclusive: a row exactly at the boundary is kept. Only `sightings` is touched. Alerts are your record of what was decided and outlive the observations behind them, and devices keep their identity after their rows age out.

⚠️ Once set, `/devices/<mac>` states that older sightings were deleted. Without that line the existing "showing N of M" count would imply the rest are still retrievable.

### GPS with every sighting (set in the web UI, not in this file)

Off by default. Turned on and off on `/settings`, card "GPS with every sighting", and stored in the database (`poller_state` key `sighting_gps`), so no restart is needed: the next poll reads it.

While it is on, each sighting from Kismet stores the scanner's GPS fix (`gps_lat`, `gps_lon`, `gps_alt` on `sightings`). It needs a GPS receiver on the scanner and Kismet set up to use it (gpsd). A fix is stored only when it is in range, is not Kismet's `0,0` "no fix", and was taken within 120 seconds of the sighting, so a stale fix from before the GPS lost lock never lands on a sighting. The BLE bridge has no GPS source, so its sightings never carry a position. While it is off, the Kismet parser does not read the location block at all.

⚠️ **This is a log of your own movements**, kept as long as the sightings themselves (`sightings_retention_days`, default forever). Turning it off keeps what was stored; the same card has a "Delete stored positions" button, behind a confirm tick, that blanks them all and scrubs the old values from the database file and its write-ahead log. If the database was busy at that moment, the page says so, and restarting every Lynceus service finishes the job. Copies you made earlier keep theirs, and so do positions in alert evidence. It is separate from `evidence_store_gps`, which stores a fix only in the evidence snapshot taken when an alert fires.

The positions appear in a device's case file (`data/sightings.csv` and a "GPS positions" table grouped to about 11 m) and in the full export.

### `severity_overrides.yaml`: two layers, one file

One file, two consumers, two different answers to "when does my edit take effect". You may maintain either subset or both; `lynceus-validate` accepts all ten keys.

**Import-time layer.** Read by `lynceus-import-argus --override-file`, so an edit takes effect **at your next import** and changes what is written into the watchlist.

| key | what it does |
| --- | --- |
| `vendor_overrides` | operator-local vendor naming |
| `geographic_filter` | which rows are admitted by scope |
| `confidence_downgrade_threshold` | confidence floor applied on import |
| `argus_schema_version_accept_list` | which Argus CSV schema versions are accepted |

**Runtime layer.** Read by the daemon, the BLE bridge and the web UI's liveness view. With one exception these do **not** change the stored watchlist; they change what the engine does with it at evaluation time.

| key | what it does |
| --- | --- |
| `device_category_severity` | remap severity by device category. ⚠️ **BOTH layers**, see the note below |
| `suppress_categories` | drop hits by device category |
| `suppress_vendors` | drop hits by vendor |
| `vendor_severity` | remap severity by vendor |
| `pattern_overrides` | assign severity per pattern (does **not** suppress) |
| `suppress_pattern_categories` | drop hits on `(pattern_type AND device_category)` together |

⚠️ **`device_category_severity` is the exception: it is read by BOTH layers.** The importer bakes it into `watchlist.severity` at write time (`import_argus.py:388`, on INSERT and on UPDATE of already-imported rows), and the runtime layer re-applies it at alert time on top of whatever was baked. So editing it and restarting changes what already-imported rows fire at, without re-importing the corpus. `rules.py:287` states this outright. This table filed it as runtime-only from #257 until 2026-09-01.

⛔ **A runtime edit needs a daemon restart, NOT an import.** `load_runtime_severity_overrides` runs once in `Poller.__init__`, and the poller's mtime file-watch covers the allowlist files only. Re-running an import will not pick up a runtime change, and neither will waiting.

```bash
sudo systemctl restart lynceus
```

⚠️ **The list above is ten keys because the model has ten.** This enumeration named four of them until 2026-08-31 and omitted the whole runtime half, while telling operators their edits would take effect "at the next import". The same drift bit `lynceus-validate`, which called two working keys "unknown" (#254); its key list is now derived from `RuntimeSeverityOverride` rather than transcribed. This table is still transcribed, so check it against `rules.py` before trusting it.

### Cross-field validation

- If `kismet_fixture_path` is set together with a non-default `kismet_url`, lynceus logs a warning and the fixture wins.
- `ntfy_url` and `ntfy_topic` must be set as a pair. Setting only one fails validation.
- Setting `ui_bind_host` to anything other than `127.0.0.1` / `localhost` requires `ui_allow_remote: true`, and `lynceus-ui` does not start there until a password is set (see [Web UI authentication](#web-ui-authentication)). Lynceus serves plain HTTP, so off-host the password is not encrypted on the way.
- Unknown top-level keys cause a load-time error (`extra='forbid'`).
- `sightings_retention_days` must be `>=` `co_observation.window_days` whenever the co-observation panel is enabled. Pruning below the window would leave the panel rendering "the last N days" over a table that no longer covers them: every count would be truthful about the rows it found and wrong about the period it claims, with nothing on screen saying so. Rejected at load rather than warned about, because once rendered the wrong number is indistinguishable from the right one.


## Worked examples

### 1. Home apartment, one Pi, one ntfy topic

A single Pi watching the apartment, alerts pushed to a personal ntfy topic.

```yaml
kismet_url: http://127.0.0.1:2501
kismet_api_key: paste-from-kismet-ui

db_path: /var/lib/lynceus/lynceus.db

location_id: home
location_label: Apartment

poll_interval_seconds: 60
log_level: INFO

rules_path: /etc/lynceus/rules.yaml
allowlist_path: /etc/lynceus/allowlist.yaml
alert_dedup_window_seconds: 3600

ntfy_url: https://ntfy.sh
ntfy_topic: lynceus-home-4b7e2f9a1c6d
```

### 2. Office, allowlist for known coworkers

Same shape as the home install, with an aggressive allowlist for coworker phones, laptops, and headphones to keep the noise down. The allowlist itself lives in `allowlist.yaml`; `lynceus.yaml` just points at it.

```yaml
kismet_url: http://127.0.0.1:2501
kismet_api_key: paste-from-kismet-ui

db_path: /var/lib/lynceus/lynceus.db

location_id: office
location_label: Office (3rd floor)

poll_interval_seconds: 120
log_level: INFO

rules_path: /etc/lynceus/rules.yaml
allowlist_path: /etc/lynceus/allowlist.yaml

# Tighter dedup: in a busy office, repeating every 30 min is enough.
alert_dedup_window_seconds: 1800

ntfy_url: https://ntfy.sh
ntfy_topic: lynceus-office-2e8f5b1d7a3c
ntfy_auth_token: tk_replace_me
```

The matching `allowlist.yaml`:

```yaml
entries:
  - pattern: A4:83:E7:11:22:33
    pattern_type: mac
    note: my laptop
  - pattern: AA:BB:CC
    pattern_type: oui
    note: company-issued thinkpads (vendor block)
  - pattern: corp-wifi
    pattern_type: ssid
    note: office SSID, don't alert on the AP itself
```

### 3. Travel mode, elevated severity defaults

A portable Pi for hotel and conference deployments. Faster poll, no dedup, separate ntfy topic so travel alerts don't mix with home traffic. The lynceus config doesn't have a "travel mode" flag. You configure travel posture by tightening the dedup window and pointing at a stricter `rules.yaml`.

```yaml
kismet_url: http://127.0.0.1:2501
kismet_api_key: paste-from-kismet-ui

db_path: /var/lib/lynceus/travel.db

location_id: travel
location_label: Travel Pi

# Faster polling: you may only be in a given location for hours.
poll_interval_seconds: 30
log_level: DEBUG

rules_path: /etc/lynceus/rules.travel.yaml
allowlist_path: /etc/lynceus/allowlist.travel.yaml

# Disable dedup entirely: every hit is interesting on the road.
alert_dedup_window_seconds: 0

ntfy_url: https://ntfy.sh
ntfy_topic: lynceus-travel-9d4c1a8b3e5f
```

The companion `rules.travel.yaml` should bump the `new_non_randomized_device` rule from `low` to `med` or `high`, and add aggressive `watchlist_oui` entries for known surveillance vendors. See [RULES.md](RULES.md) for the rule schema.

## Multi-adapter deployments

Two adapters on a single Pi, say a 2.4 GHz Wi-Fi monitor and an internal Bluetooth radio, let you label sightings by which adapter heard them. This is the right shape for a Pi placed in a corner of the room where you want to know whether a device was *seen on Wi-Fi* (so it's at LAN range) versus *seen on Bluetooth* (closer, weaker, more interesting).

Configure Kismet with both `source=` lines first; lynceus doesn't drive Kismet's adapter selection. Then on the lynceus side, list the source names and (optionally) attach a location label per source:

```yaml
kismet_url: http://127.0.0.1:2501
kismet_api_key: paste-from-kismet-ui

db_path: /var/lib/lynceus/lynceus.db

# Default location for sightings whose source isn't listed below.
location_id: living-room
location_label: Living Room

# Only process observations seen by these adapters. Other Kismet sources
# (e.g. an RTL-SDR running for 433 MHz traffic) are silently dropped.
kismet_sources:
  - alfa-2.4ghz
  - builtin-bt

# Per-source override: tag each observation with the adapter's location.
# Useful when the two radios have meaningfully different ranges.
kismet_source_locations:
  alfa-2.4ghz: living-room-wifi
  builtin-bt: living-room-bt

# Optional: drop weak observations early. -85 dBm is roughly the floor
# below which RSSI is too noisy to be useful for proximity reasoning.
min_rssi: -85

# Tighter than the default 10s, since the local Kismet is on the same Pi.
kismet_timeout_seconds: 5.0

# Default; explicit here for visibility. With multi-adapter setups, a
# misconfigured Kismet (e.g. one of the sources failed to attach) is a
# common cause of "lynceus is silent": fail fast at startup so you notice.
kismet_health_check_on_startup: true

rules_path: /etc/lynceus/rules.yaml
allowlist_path: /etc/lynceus/allowlist.yaml
```

Verifying the per-source labelling once the daemon is running:

```bash
sudo -u lynceus sqlite3 /var/lib/lynceus/lynceus.db \
  "SELECT location_id, COUNT(*) FROM sightings GROUP BY location_id;"
```

Both `living-room-wifi` and `living-room-bt` should appear with non-zero counts within an hour. If one is missing, the corresponding Kismet `source=` line is probably failing to attach. Check `kismet -d` output for that adapter.

## Web UI authentication

One operator, one password. Off by default on a loopback bind; **mandatory** on any
other bind.

```bash
lynceus-ui-passwd --config /etc/lynceus/lynceus.yaml   # set or change
lynceus-ui-passwd --config … --check                   # is one set? (exit 0 = yes)
lynceus-ui-passwd --config … --remove                  # turn it off again
lynceus-ui-passwd --config … --stdin < secretfile      # for provisioning scripts
```

On a `--system` install, run it as the service user, for example
`sudo -u lynceus lynceus-ui-passwd --config /etc/lynceus/lynceus.yaml`. Run as
root, it writes a root-owned `0600` file that `lynceus-ui` cannot read.

The hash goes in `ui_auth.json` in the state directory (mode `0600`), **not** in
`lynceus.yaml` — that file gets quoted in bug reports and copied between machines.
Override the location with `ui_auth_path`.

### What it does and does not protect

| | |
|---|---|
| **Default install** (loopback, no password) | Unchanged from every previous release. Every route is reachable by any local user or process on the box. Fine for a single-operator Pi; it is why the password is opt-in here rather than forced. |
| **Password set** | Every route needs a session except `/login`, `/static`, `/healthz` and `/healthz.json`. Sessions are server-side, idle out after 8 hours, and expire absolutely after 7 days. |
| **Non-loopback bind, no password** | `lynceus-ui` prints a refusal naming `lynceus-ui-passwd` and exits `2`. It does not start. |

⛔ **A password does not encrypt anything.** lynceus serves no TLS. Bound off-loopback
over plain HTTP, the password and the session cookie it issues cross the network in the
clear and can be replayed — a longer-lived disclosure than the dashboard itself. An SSH
tunnel (`ssh -L 8765:127.0.0.1:8765 you@host`) or a private network such as Tailscale
remains the supported remote path, and both encrypt the hop this one does not.

### Things worth knowing before you are surprised by them

- **Setting a password does not affect a running server.** The file is read once at
  startup. Restart `lynceus-ui`.
- **Restarting logs you out.** Sessions live in memory, deliberately: it makes sign-out
  and revocation real rather than a signature scheme with a revocation list bolted on.
- **`/healthz` and `/healthz.json` stay reachable without a session.** They are the
  documented monitoring contract and the readiness probe `lynceus-quickstart` polls.
  Measured 2026-08-25 with a watchlist row, a device row and an alert present: neither
  names a MAC, a vendor or a description — aggregate counts, staleness, version and
  ruleset size only. Pinned by `tests/test_webui_auth.py`, which greps the response
  bytes rather than trusting this paragraph.
- **Five wrong passwords locks that client address out for five minutes.** The lockout
  is checked before the password is verified, so a guessing loop cannot pin a Pi's CPU
  down with scrypt work it was going to be refused for anyway.
- **Lost the password?** There is no recovery flow and no reset link. Delete
  `ui_auth.json` (or `lynceus-ui-passwd --remove`) on the host and set a new one. If the
  bind is non-loopback, the UI will refuse to start in the window between the two.

## Web UI routes

The `lynceus-ui` server (separate process from the daemon) serves these routes against the same SQLite database. All paths are mounted at the root.

Read-only views:

| Path | What it shows |
| --- | --- |
| `/` | Index: severity counts (24h / 7d / 30d), 30-day sparkline, recent unacknowledged alerts, recent devices, Kismet reachability. |
| `/alerts` | Paginated alerts list with filters for severity, ack state, absolute date or datetime range (`since`/`until` accept both `YYYY-MM-DD` and `YYYY-MM-DDTHH:MM[:SS]`, interpreted as UTC), relative time `window` (1h/24h/7d/30d), `rule_type`, free-text `search` (rule name + message), and free-text `q` (MAC + message + manufacturer). |
| `/alerts/{id}` | Alert detail with action history (ack/unack audit trail). |
| `/devices` | Paginated devices list with filters for device type and randomization state. |
| `/devices/{mac}` | Device detail with sighting history. |
| `/rules` | Current ruleset (rendered from `rules_path`, read-only). |
| `/watchlist` | Bundled + imported watchlist entries (vendor / category / confidence from Argus metadata). |
| `/watchlist/{id}` | Watchlist entry detail. |
| `/allowlist` | Allowlist management surface: paginated list, search + filter by `pattern_type`, add-one form, bulk-remove form. Mutation endpoints listed below. |
| `/presence` | Home presence: whether it is armed, the setup form, the walk test and the test-mode counts. See [RULES.md](RULES.md). |
| `/presence/walk` | The walk test's device table on its own; the page refreshes it. |
| `/export` | Full export: how many rows there are, and a form for `/export.zip` (optional `since`/`until` dates, UTC). The zip holds devices, sightings, alerts and location names as CSV, a README and a SHA-256 manifest. Evidence records are left out, and it is not a backup. Refused with 413 above 200,000 rows or 64 MB, where `lynceus-export-all` takes over. |
| `/export.zip` | The download itself. |
| `/settings` | Capture state, the GPS-with-every-sighting switch, Kismet/ntfy connectivity, watchlist origin breakdown, system info. Sensitive values redacted server-side. |
| `/healthz` | Schema version, table counts, last poll timestamp (HTML). |
| `/healthz.json` | Same as `/healthz` in machine-readable JSON. |

Mutation endpoints (POST, redirect on success):

| Path | What it does |
| --- | --- |
| `/alerts/{id}/ack` | Acknowledge a single alert; records actor and optional note. |
| `/alerts/{id}/unack` | Reverse a prior acknowledgement; records actor and optional note. |
| `/alerts/{id}/snooze` | Snooze a single alert (suppresses future hits for the same `(rule, target)` pair until expiry). |
| `/alerts/{id}/allowlist` | Promote the alert's MAC to a new allowlist entry (operator confirms `pattern_type` and adds an optional note). |
| `/alerts/{id}/allowlist/remove` | Reverse a prior allowlist promotion. |
| `/alerts/bulk-ack` | Acknowledge a list of alert IDs (form field `alert_ids`, capped at 1000). |
| `/alerts/ack-all-visible` | Acknowledge everything matching the current `/alerts` filter (capped at 1000; the cap is enforced via a count read before any write). |
| `/allowlist/add` | Add a single allowlist entry (`pattern`, `pattern_type`, optional `note`). Validated against the eight supported `pattern_type` values. A pattern may not hold control characters or line breaks. An `ssid` pattern may be 32 bytes at most, or 128 if it contains a backslash. A note may be 500 characters at most. |
| `/allowlist/bulk_remove` | Remove a list of allowlist entries by composite key (`pattern_type` + `pattern`). |
| `/presence/config` | Save the home presence setup. |
| `/presence/arm`, `/presence/disarm`, `/presence/resume` | Arm or disarm now, or go back to the schedule. |
| `/presence/household` | Mark a device from the walk test as yours, which adds it to the allowlist. |
| `/presence/test-reset` | Clear the test-mode counts. |
| `/settings/sighting-gps` | Turn GPS with every sighting on (`on=1`) or off (anything else). |
| `/settings/sighting-gps/clear` | Blank every stored sighting position. Refused with 400 unless `confirm=yes`. |

All POST routes require the CSRF token: a cookie set on the first GET, plus the matching token in a hidden form field. The token has an 8-hour TTL and rotates with the cookie. The included templates wire this up automatically; if you build your own forms, see [src/lynceus/webui/csrf.py](../src/lynceus/webui/csrf.py) for the protocol.

## Poll-tick observability

Every poll cycle the daemon writes five counters to the database, admitted observations plus three drop reasons, and emits one INFO heartbeat line to journalctl. The aim is to make a working-but-silent daemon distinguishable from a stuck one without needing DEBUG logging or a SQLite shell.

Where to read them:

- **Dashboard**. The "last poll" card on `/` shows when the most recent tick completed, how many observations were admitted, and a per-reason breakdown of anything dropped. The relative-time stamp ("just now", "5m ago") makes a stalled daemon obvious at a glance.
- **journalctl**. Every tick logs one INFO line of the form `poll tick: 5 admitted, 1 dropped (source_allowlist=0, min_rssi=0, unparseable=1)`. Grep `journalctl -u lynceus.service` for `poll tick:` to confirm the heartbeat is firing.
- **/healthz + /healthz.json**: both surfaces include the same counters in a `poll_tick` block, plus an `is_stale` boolean that flips true when the last tick is more than 2× `poll_interval_seconds` old. Monitoring scripts read the JSON; operators glance at the HTML.

The three drop reasons map to the three silent-drop sites in the poll loop, each with operator-readable copy on the dashboard:

- **allowlist mismatch** (`dropped_source_allowlist`). The observation came from a Kismet datasource that isn't in your `kismet_sources` list. Common when you've added a new adapter to Kismet but haven't updated `lynceus.yaml` to include it.
- **below signal threshold** (`dropped_min_rssi`). The observation's RSSI is weaker than your configured `min_rssi`. If you've cranked the threshold to filter distant noise, expect a steady non-zero count here.
- **unrecognized device type** (`dropped_unparseable`). Kismet returned a record whose `kismet.device.base.type` isn't in the Lynceus type map (e.g. RTL433 traffic from a 433 MHz datasource you're running in parallel). Harmless when intentional.

## When polls keep failing

If 3 polls in a row fail and Kismet does not answer its status request either, you get "Kismet unreachable". If Kismet does answer it, you get "Kismet polls keep failing" when the device request is what fails, or "polls keep failing" for anything else, such as a locked or full database. The notice names the kind of error, and the HTTP status if there was one. Each comes once until a poll works again, and then you get "reachable again" or "polls work again".

## When Kismet's device list is too large or too slow

Each poll asks Kismet for the devices seen since the last poll that worked. A reply over 64 MiB (or with too many values), or one that does not arrive within its total time (six times `kismet_timeout_seconds`, and at least 180 seconds), fails the poll. The list asked for next time would only be longer, so after 3 such polls in a row Lynceus asks only for what Kismet saw since one `poll_interval_seconds` before the last failed poll was started. It keeps doing that until a poll works, and then goes on as usual.

- **What is lost.** A device seen only in the skipped time is not recorded. A device seen in that time and still around is stored by the next poll that works. When polls work again, one ERROR line in the log and one ntfy notice give the start and end of the skipped time.
- **What counts.** Too large and too slow count together. A device request whose last retry gets no answer within `kismet_timeout_seconds` counts too if Kismet answers its status request. Other failures (Kismet down, a refused login, a database error) skip nothing and do not count. They do not restart the count either, so a Kismet that also drops out between such replies still gets there.
- **Not skipped.** Nothing is skipped on a tick where the clock is untrusted. The count is kept in memory, so a restart of Lynceus starts it again.
- **If the short request fails too**, Lynceus records no devices from Kismet until a poll works. Restart Kismet. The Bluetooth bridge is not affected.

## Reload semantics

The config is read **once at startup**, with one exception that is easy to get backwards:

| file | when your edit takes effect |
| --- | --- |
| `allowlist.yaml` / `allowlist_ui.yaml` | ⭐ **live, no restart.** The poller stats both files before every tick and reloads on an mtime change (`_maybe_reload_allowlist`). |
| `lynceus.yaml` | restart |
| `rules.yaml` | restart |
| `severity_overrides.yaml`, runtime keys | restart (see [two layers, one file](#severity_overridesyaml-two-layers-one-file)) |
| `severity_overrides.yaml`, import-time keys | next `lynceus-import-argus` run |

```bash
sudo systemctl restart lynceus
sudo systemctl restart lynceus-ui
```

⚠️ **This section listed `allowlist.yaml` as restart-only until 2026-08-31.** That was true when written and stopped being true once the mtime watch landed; the watch exists precisely so that an operator edit, and every UI button click that writes `allowlist_ui.yaml`, take effect without a restart.

General live reload (SIGHUP or a control socket) for the *other* files is tracked in [BACKLOG.md](../BACKLOG.md) under web-UI editing. That work needs the validation/rollback machinery first. Until then, plan to bundle those edits and restart deliberately rather than tweaking and hoping.

## Database upgrades

Lynceus upgrades its database by itself when it starts. Each migration and its `schema_migrations` row are one transaction, so a program that is killed, loses power or runs out of disk leaves the database as it was before or after that migration. The next start carries on. Free some space first if the disk filled up.

While one program upgrades, others that start wait for it and log `waiting for the upgrade lock` once a minute.

Releases up to 1.6.0 could be stopped between a migration and its row, after which no start worked. Lynceus now adds the missing row, and logs one line, when it is certain the whole migration is there. Otherwise it stops with a message that names the migration. Restore a backup of the database: stop all Lynceus programs, delete the `-wal` and `-shm` files next to the database, then copy the backup over it, and the backup's own `-wal` file if you saved one (each backup is a copy made into a new, empty folder). On a system install, give the files back to the service: `sudo chown -R lynceus:lynceus /var/lib/lynceus`. If that happens on a brand new database that never started, it holds no data and can be deleted instead.

## Database migration rollback

Lynceus tracks DB schema state via the `schema_migrations` table: one row per applied migration, populated when the migration runner first ran the corresponding `NNN_*.sql` file. As of v0.5.0 every shipped migration has a paired `NNN_*_down.sql` rollback file, and `lynceus-validate rollback` is the operator surface for reversing applied migrations.

> **Back up the DB first. Always.** Rollback is destructive: every migration that added a column or table loses the rows in it on the way down. Run `sqlite3 <DB_PATH> ".backup '<DB_PATH>.bak-$(date +%Y%m%d%H%M%S)'"` (or, with all Lynceus programs stopped, copy the file, together with its `-wal` file if there is one, into a new, empty folder) before invoking rollback. On a `--system` install the data folder is closed to other users: run `sqlite3` as `sudo -u lynceus`, or copy the files with `sudo cp`.

Stop all Lynceus programs first: rollback does not stop them, and a running one does not hold the upgrade lock. `lynceus-validate rollback` first upgrades the database to the newest version and then rolls back.

**Invocation.**

```sh
# User install (default ~/.local/share/lynceus/lynceus.db):
lynceus-validate rollback --target-version 17 --yes

# System install (default /var/lib/lynceus/lynceus.db):
sudo -u lynceus lynceus-validate rollback --scope system --target-version 17 --yes

# Explicit DB path (e.g. a copy you want to test against):
lynceus-validate rollback --db /tmp/lynceus.db --target-version 0 --yes
```

`--target-version N` reverses every migration with version > N. `--target-version 0` rolls everything back; the resulting DB has only the `schema_migrations` bookkeeping table. The legacy no-subcommand invocation (`lynceus-validate --scope user`) still runs the config validator unchanged.

**Confirmation prompt.** Interactive runs (stdin is a tty) prompt for an explicit `yes` to confirm the operator has taken a backup. `--yes` skips the prompt and is REQUIRED for scripted / non-tty use; without it the runner refuses with exit code 2.

**Conditional-reverse migrations.** Migrations 011, 013, 014, and 019 relaxed CHECK constraints on `watchlist.pattern_type` and `devices.device_type` to admit new identifier categories. Their down files tighten the CHECK back to the pre-migration set via a table rebuild. If rows of the newly-disallowed type exist (e.g. you have `mac_range` rows in the watchlist and you're trying to roll back past 011), the rebuild's `INSERT ... SELECT` raises `CHECK constraint failed` and the rollback aborts AT THAT STEP. Earlier migrations in the chain that already reverted stay reverted; the offending step's `schema_migrations` row is preserved. To proceed: either delete the offending rows manually first (e.g. `DELETE FROM watchlist WHERE pattern_type='mac_range';`) or restore from a backup taken before the migration applied, then re-invoke rollback.

**Irreversible migrations.** Migration 010 (`normalize_watchlist_patterns`) ran a one-way `UPDATE` that case-folded `watchlist.pattern` and collapsed separators. The pre-normalization text is not recoverable from the post-normalization row. There's no forensic column to reverse from. Its down file carries the sentinel comment `IRREVERSIBLE:` which the runner detects: it logs a `WARNING`, removes the `schema_migrations` row so the chain can continue past this point, and executes NO SQL. The current data state is unchanged. If you need the original pattern text restored, you must do so from a pre-010 backup before re-running rollback.

**Schema-version after rollback.** Each step that successfully runs (or skips, for IRREVERSIBLE) removes its `schema_migrations` row, in the same transaction as its SQL. A rollback that is killed or fails leaves the steps already done and nothing of the step in progress. Rollback waits for the upgrade lock. After `--target-version 0`, the table is empty. Restarting the daemon at that point will RE-APPLY the full chain forward via the standard `_apply_migrations` path. Handy if you wanted to roll back, edit a seed CSV, then start fresh. If you don't want that, stop the daemon and keep it stopped until you've inspected the state.

**Recovery from a bad rollback.** Stop all Lynceus programs, delete the `-wal` and `-shm` files next to the database, restore the backup you took at the start (you took one, right?) with its own `-wal` file if you saved one (each backup is a copy made into a new, empty folder), on a system install run `sudo chown -R lynceus:lynceus /var/lib/lynceus`, restart the daemon, confirm `lynceus-validate` reports a clean config, and (if the rollback was triggered by a real problem) think about whether the issue is in the DB or in the schema-migration logic itself.
