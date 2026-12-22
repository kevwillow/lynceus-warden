# lynceus backlog

Deferred features and known followups, captured here so they don't get lost.

## v0.2 release notes

What landed in the v0.2 cycle:

- Project skeleton, packaging, and console scripts (`lynceus`, `lynceus-ui`,
  `lynceus-seed-watchlist`).
- SQLite schema with bundled migrations and a `poller_state` table for
  incremental polling.
- Kismet REST client with multi-source support, startup health check,
  and a fixture-driven fake client for offline development.
- Poll loop with YAML config (pydantic v2 validation), signal handling,
  and a `--once` smoke-test mode.
- Rules engine and allowlist, both YAML-defined, with a configurable
  alert-deduplication window.
- BLE service-UUID extraction and a matching `ble_uuid` rule type for
  AirTag-class trackers.
- ntfy.sh notifier with priority and emoji tags by severity, plus null
  and recording variants for tests.
- Read-only FastAPI web UI: dashboard, alerts list and detail, devices
  list and detail, rules and allowlist views; pagination, filtering,
  single and bulk alert acknowledgement with audit trail; CSRF middleware
  on POST routes; localhost-bound by default.
- Hardened systemd units for the daemon and UI, with env-file template.
- Watchlist seeding CLI with bundled threat OUIs and BLE tracker UUIDs,
  plus user-supplied YAML.
- Documentation: README, configuration reference, rules reference, smoke
  checklist, Windows dev guide, deploy guide, status snapshot.

## Deferred features (revisit when conditions met)

### Argus surveillance-equipment database
A versioned, community-maintainable watchlist of RF signatures for known
surveillance hardware: marked police vehicle WiFi/BT, body-worn cameras,
dashcams, license plate readers, Flock and similar fixed camera systems.
Maintained in a separate project (argus-db) and consumed by lynceus via
the dedicated `lynceus-import-argus` CLI, which lands rows into the
watchlist + watchlist_metadata side table. Continued work here is
data-gathering, not lynceus-side integration -- the importer shipped in
v0.5.0.
- **Trigger**: when a useful baseline of real-world signatures has been
  collected. Data work first; lynceus-side ingest is already in place.
- **Estimated**: data-gathering effort dominates; lynceus-side work is
  bounded to schema or importer changes if the CSV contract evolves.
- **Notes**: maintain in its own repo or sub-tree so the dataset can
  evolve at its own pace and be forked. Permissive licence on the
  dataset so derivatives are allowed. Detection only. Lynceus does not
  jam, spoof, or otherwise interfere with any of the equipment in the
  list, and the project's "passive-only" stance applies to Argus too.

### Stingray hunter bridge
Re-emits hunter alerts to Lynceus ntfy topic. Independent module under
`src/lynceus/bridges/stingray.py`, doesn't touch core.
- **Trigger**: when active SIM is in the hotspot AND hunter is operational.
- **Estimated**: 1 prompt, ~200 LOC + tests.
- **Notes**: ADB workaround NOT recommended. Wait for SIM. Building before
  the hunter is operational means the integration drifts out of sync with
  Rayhunter/Crocodile Hunter releases before it's ever exercised.

### Single-emit-with-resolved-severity mode for multi-rule matches
`rules.evaluate()` emits one RuleHit per matching rule per observation;
a device on the watchlist by both mac AND oui produces two alert rows
at two potentially-different severities for the same poll-cycle
observation. This is intentional (see CHANGELOG `[Unreleased] §
Documentation`, audit-first design, dedup window collapses
near-duplicates downstream). If operators report ntfy/alert-list noise
that the dedup window doesn't smooth out, the alternative is an opt-in
"single-emit with resolved severity" mode: highest-severity-wins
across the matching set, one alert row, configurable via the existing
runtime overrides surface. NOT a default change. The current emit
semantics let operators see which rule chains are catching what
across the same observation, which is information the merged path
would hide.
- **Trigger**: real-world operator report of multi-rule noise that
  the dedup window can't absorb, OR a request to attribute a single
  alert to a single resolved cause for downstream tooling.
- **Estimated**: 1 prompt, ~100 LOC in `rules.evaluate()` + a config
  knob + tests. Architecturally cheap. The loop already collects all
  hits before returning; a post-loop resolve step is small.
- **Notes**: until then, do NOT "fix" the multi-emit behavior. It is
  the locked semantic. Diagnostic test
  `tests/test_diag_rules.py::test_diag_rules_severity_resolution`
  pins the current behavior; future contributors who read it asking
  "shouldn't this resolve?" should be pointed at this entry.

### L-RULES-10: SSID case/whitespace handling for the `ssid` pattern_type
The existing exact-match `ssid` pattern_type (case-sensitive per
IEEE 802.11) deliberately does NOT case-fold or strip whitespace. The
new `ssid_pattern` pattern_type (rc6, migration 019) is case-
insensitive substring; that scope intentionally does not retroactively
change `ssid`. If operators report missed alerts due to case drift on
exact watchlist entries (vs. observed SSIDs from the same vendor), the
fix would be either: (a) normalize at write time (would change stored
data, needs migration), or (b) normalize at match time (preserve
stored data, fold at lookup, symmetric to the ssid_pattern matcher).
- **Trigger**: operator reports of missed exact-ssid alerts traced to
  case mismatch between watchlist entry and Kismet observation.
- **Estimated**: 1 prompt, ~30 LOC + tests + migration if (a) wins.
- **Notes**: ssid_pattern covers the substring-with-case-insensitivity
  use case already, so the remaining gap is narrow. Default to deferral
  until a real miss is observed.

### Per-Argus-record dedup model
Operational symptom (pre-v0.6.0): re-importing the bundled Argus CSV
inflated counters (31 false-new + 21 false-updated) and thrashed
`updated_at` on 25 `watchlist_metadata` rows per re-import (99
mutating SQL statements against unchanged content). The pre-v0.6.0
hypothesis recorded here, "same-pattern Argus rows differing only
in `device_category`", was falsified by scouting in 2026-05-XX:
**0 of 15** peer-collide groups in the bundled CSV differ on
device_category. The actual upstream-emitted shapes are documented
in [docs/ARGUS_DEDUP_SHAPES.md](docs/ARGUS_DEDUP_SHAPES.md).

**Status: operational thrash fix landed in v0.6.0** via two import-
side gates and a layered idempotency short-circuit in
`upsert_metadata`. See the CHANGELOG `Fixed` entry under
`[Unreleased]` for the full landing summary. Second-run mutation
count on the bundled CSV is now 1 (`import_runs` INSERT); counter
math invariant balances; new `dropped_peer_collision` and
`dropped_in_import_dup` counters surface the gated rows in the
operator-facing report. Both gates adjudicate among colliding
members via an explicit highest-severity-wins tiebreak chain
(severity rank → confidence → earliest CSV index) so the policy
is operator-protective rather than dependent on Argus emission
order; see [docs/ARGUS_DEDUP_SHAPES.md](docs/ARGUS_DEDUP_SHAPES.md)
"Tiebreak policy" for the chain rationale and the audit of which
bundled-CSV groups carry severity drift.

**Schema-side rework still possible if operationally useful**
(v0.7.0+ candidate, conditional). The v0.6.0 fix preserves the
1:1 `watchlist_metadata.watchlist_id UNIQUE` constraint and uses
first-occurrence-wins. The collapsed peer-row's
manufacturer/source/category data is dropped at import time,
not persisted. If operators ever need access to per-peer-row
metadata (e.g., severity override edge cases that depend on
which device_category Flock-the-ALPR-vendor canonicalizes to,
currently first-Argus-row-wins), the rework to consider is an
`argus_record_id`-keyed `watchlist_metadata` (drop the
`watchlist_id UNIQUE` constraint, allow 1:N), plus a row-level
dispatch decision in `rules.py` to pick which peer's
severity/category to apply per observation. Non-trivial migration
+ blast radius (LEFT-JOIN consumers across `get_watchlist_with_
metadata`, `list_watchlist_with_metadata`, `/watchlist` UI,
`/watchlist.csv` export, alert payload metadata embed). Defer
until a concrete operator pain-point materializes; the v0.6.0 fix
is the right resting place absent that.

**Upstream-side context**: the Argus emission itself is the actual
root cause of the dup shapes. Bucket A (peer-collide) reflects
Argus emitting both legacy and canonical mac_range forms, and both
short and zero-padded ble_manufacturer_id / ble_uuid forms, as
distinct records. Bucket B (in-import-dup) reflects Argus emitting
the same `argus_record_id` 2-3× with content drift across
primary_registry vs crowdsourced sources. An upstream-side
canonicalization in Argus would eliminate both buckets at source.
See [docs/ARGUS_DEDUP_SHAPES.md](docs/ARGUS_DEDUP_SHAPES.md) for
the inventory and the upstream-tracking pointer.

### Argus data quality observations relayed upstream
The 2026-05-17 Argus export contains a `'Flock-*'` row typed as
`ssid_exact` (almost certainly should be `ssid_pattern`) and duplicate
`'Flock'` + `'Flock-230503'` rows differing only in `device_category`.
The importer warns on wildcards and lets dedup collapse the duplicates,
but the upstream curation is what would fix this cleanly. Forward via
the Argus issue tracker when convenient; the next Argus refresh after
the fix will pick it up naturally and the lynceus-side warning counter
should drop to zero.

### BLE 16-bit short UUID expansion, SHIPPED
Was: extend `normalize_uuid` to accept 16-bit shorts and expand to the full
128-bit form via the standard base UUID (`0000XXXX-0000-1000-8000-00805F9B34FB`),
triggered when we observe a real-world miss.

The trigger fired and the work landed. The miss was total and silent: the
observation side required the dashed 128-bit form while the watchlist side
already expanded shorts, so an operator who watchlisted `fd5a` stored
`0000fd5a-0000-1000-8000-00805f9b34fb` and every advertisement of that device
arrived as `fd5a`, was rejected, and was dropped with a DEBUG line. The entry
could never fire. Both sides now call one function, measured on `main`:

    patterns.normalize_pattern('ble_uuid', 'fd5a') -> 0000fd5a-0000-1000-8000-00805f9b34fb
    kismet.normalize_uuid('fd5a')                  -> 0000fd5a-0000-1000-8000-00805f9b34fb

⚠️ Kept here rather than deleted because the old "parser drops shorts at DEBUG
level" note sat in this file long enough to be quoted as current, and was still
being repeated in `docs/PROJECT_STATUS.md` (in the shipped-limitations list AND
the deferred list) until 2026-08-24. An entry that describes a defect the
project has since removed is worse than no entry.

### Web UI editing for rules and allowlist
Currently read-only views exist; YAML editing is the only path to change them.
- **Trigger**: when YAML editing becomes annoying enough to justify the
  validation/rollback/audit complexity.
- **Estimated**: 3-4 prompts, includes form validation, optimistic-locking
  via a content hash, undo via the existing audit-trail pattern.

### Stalking heuristics (multi-location detection)
Requires real captured baseline data to design well. Deferred indefinitely;
revisit when a real-world capture corpus is large enough to characterise
"normal" in the deployment environment.
- **Trigger**: enough real-world data to know what "normal" looks like in
  your environment.

### Watchful snooze: possible Phase 3 enhancements
Phase 1 (backend foundation), Phase 2a (operator-action backend), and
Phase 2b (operator-facing UI) all shipped in rc6 -- the feature is
complete and usable. Future work would be reactive to operator
experience rather than planned now. Candidates a few weeks of real
usage might surface:
- ntfy-pushed weekly digest (current digest is render-on-load on
  `/watchful` per locked decision 7d; if operators ask for a pushed
  summary, the existing helper just needs a notifier wire-up)
- per-entry sighting timeline (current detail page shows aggregate
  counts; a per-sighting log would require schema and is deferred
  unless operators ask for it)
- bulk-action surface (e.g. select-all-archived → bulk dismiss);
  unclear whether watchful's expected steady-state size makes this
  worth the UI complexity
- richer audit predicates on `/watchful` (e.g. "escalated then
  archived without action", the schema already supports this via
  `escalated_at IS NOT NULL AND archived_at IS NOT NULL`)
- **Trigger**: real-world operator feedback after a few weeks of
  usage; not worth pre-designing.

### Allowlist auto-learn mode
First N hours after install, everything seen goes into a "candidate
allowlist" you review and accept rather than firing alerts on.
- **Trigger**: confirmed false-positive volume in early deployments.

### /alerts column resize (override CSS)
/alerts is the one list table without resizable columns. It was left as a
bare table because its action column relies on it: the 2-row action-control
flex (commit d7ebbef) and the width:auto inline ack/watch buttons (29ce7be)
are documented to depend on nothing clamping the cell. Putting /alerts on the
data_table macro applies table-layout:fixed + table[data-table-id] td
{overflow:hidden}, which would clip the bulk-ack form's interactive controls.
- **Trigger**: when resize on /alerts is wanted enough to justify dedicated
  override CSS.
- **Estimated**: investigation-first arc. Needs override CSS that exempts the
  action column from the fixed-layout overflow clamp without regressing
  d7ebbef or 29ce7be; resize-only opt-in (the per-feature macro flags from
  4ab16a8 already allow resize without hide/sort). Rig render-check required.
- **Notes**: the bulk-ack <form> wrapper + select-checkbox column + nested
  per-row forms make this the most structurally involved table to convert.

### Filter-aware /alerts ack/watch row swap
/alerts ack/unack/watch currently always keep the row and re-render it in the
new state (htmx, d886a18). This is correct on the default "all alerts" view,
but on a filtered view (e.g. unacked-only) an acked row no longer matches the
active filter and should be REMOVED, like the home page does. Instead it
persists until reload.
- **Trigger**: when filtered /alerts views are used enough that stale-after-
  action rows are a real annoyance.
- **Estimated**: medium. The htmx route handler must know the active filter,
  decide remove-vs-rerender per action (empty-body removal vs _alert_row.html
  partial), and the row forms must convey enough filter context. Regression
  tests on both no-JS (303) and htmx paths, across filtered + unfiltered.
- **Notes**: do NOT bundle with the Pico-specificity styling arc. That table
  is already fragile; adding filter-aware swap logic on top risks tangled
  debugging. Sequence after styling is stable.

## Co-observation red team, 2026-08-06: unfixed items

Findings from adversarially attacking the co-observation explorer. The four confirmed defects were
fixed in PR #16, and `shared_probe_ssids`'s corpus-linear cost was fixed straight after and is no
longer on this list. That was the one item listed here that was a defect rather than a judgement.
What remains is hardening and one product question. Full register with every measurement is in
those PRs.

### ~~No `Cache-Control` on the co-observation 404~~ ✅ FIXED 2026-08-14 (#34)
`_absent()` now sends `Cache-Control: no-store`. It is the shared response for **both** "capability
off" and "no such device", so it is a statement about which MACs the operator has seen. That is the
exact fact the shared response exists to withhold. The previous protection was incidental (the CSRF
`Set-Cookie`) and would have vanished silently the day those cookies moved or became conditional.

### ~~The audit line is written before the query it describes~~ ✅ FIXED 2026-08-14 (#34)
⭐ **The fix was NOT "move the line after the query".** That re-introduces red-team finding 1 (fixed
in #16), where a failed query leaves no trace at all and an attacker who can provoke failures erases
themselves from the one control Decision 6 kept after rejecting rate limiting. The attempt is now
logged *as* an attempt and the outcome recorded separately; the exception is re-raised unchanged, so
a broken feature is not hidden from the operator by a handler meant to fix a log.

### Coverage thresholds are still uncalibrated
`_CO_COVERAGE_MIN_RUNS = 20` and `_CO_COVERAGE_SHARE = 0.25` were reasoned, then validated only
against seeded data. The 2026-08-06 wave fixed the *cliff* those constants created but deliberately
did not tune the numbers themselves. Kev's field capture could settle them.

### "No ranking of suspicion" vs what the layout communicates
The panel promises counts only, no ranking. Verified facts: the default sort is
`shared_anchor_runs DESC` and `LIMIT` is applied **after** it, so position controls not just
prominence but **inclusion** ("Showing 25 of N"); the set-aside groups are a classification; shared
SSIDs are ordered rarest-first; the demoted group has no drill-down affordance. Whether that
amounts to a suspicion ranking expressed through layout is a **product judgement**, not a code
defect. It is recorded so it is argued once, deliberately, rather than rediscovered.

## Production-readiness pass, 2026-08-13: unfixed items

Findings from the shippable/shareable audit at `d66d844`. The defects that were fixed are recorded
in `docs/AUDIT_REGISTER.md` (Wave 5, Findings 12–17) with their measurements. What follows is what
was found and deliberately **not** taken on in that remediation.

### ✅ RESOLVED 2026-08-25 (#234) — Web UI has no authentication: 23 unauthenticated state-changing routes
Measured: nothing in `src/lynceus/webui/` implements auth of any kind; loopback binding is the only
control, and `ui_allow_remote: true` (`config.py:178,368`) removes it. There are 23 `@app.post`
routes, including `/devices/{mac}/allowlist`, `/rules/{rule_type}/snooze` and
`/alerts/{id}/ack`. CSRF does not help against a direct LAN attacker, who simply reads the token.

Concrete attack: someone on the same network allowlists **their own** tracker; the operator is never
alerted and the UI shows nothing wrong. They can also read `/probes`, which is the probe-SSID history
of every device in range. That is the most sensitive data the system holds, and it is about
bystanders rather than the operator.

⭐ **CORRECTED 2026-08-21. The self-limiting half of this entry is gone, deliberately.** This said
the exposure was "partially self-limiting, by a bug rather than by design": `ui_allow_remote`
attached `Secure` to the CSRF cookie while the bundled Uvicorn serves plain HTTP, so a browser
never returned the cookie and every state-changing form answered 403. That bug is fixed, because
it made the one documented remote path unusable.

⛔ **It was never a control.** It stopped browsers, which means it stopped the operator. A caller
using curl sets both halves of the double-submit itself and was never impeded for a moment, and
`SameSite=Strict` already handled the browser-driven case. What it actually bought was that remote
deployments stayed broken enough that nobody left one running, which is an accident, not a defence.

⇒ What replaces it is honesty rather than a brake: `webui/server.py` now prints an unmissable
startup banner whenever the bind is off-loopback, naming that there is no authentication and that
`/probes` is bystander history. It goes to **stderr, not the logger**, so `log_level: ERROR`
cannot silence it, and it is keyed on the **bind host** rather than on `ui_allow_remote`, so
permitting remote access while staying on loopback stays quiet.

- **Trigger**: any deployment story beyond "loopback, single operator". A shared house, a second
  device, or the first user who asks for remote access.
- **Interim, and what the docs say now**: SSH port-forwarding or a private network such as
  Tailscale is the supported remote path. ✅ The loud startup warning is built.
- **Estimated**: real work. Session auth + a login surface + rate limiting, or delegate it to a
  reverse proxy and document that as the only supported remote mode.

### ✅ RESOLVED 2026-08-25 — single-operator password + session shipped

Kev chose the second of the three shapes above. `webui/auth.py` implements it: scrypt password
hashing, server-side sessions (8h idle / 7d absolute), per-client login rate limiting with a
lockout, and an **ASGI middleware** rather than per-route `Depends()` — 42 routes is a list a new
route falls off, and this repo has shipped that failure twice already. `lynceus-ui-passwd` writes
the hash to `ui_auth.json` in the state directory at `0600`.

⭐ **What actually closes the exposure is the refusal, not the password.** A password nobody sets
is a feature shipped switched off. `webui/server.remote_bind_refusal` makes `lynceus-ui` **exit 2
rather than start** on a non-loopback bind with no credential, printing the command that fixes it.
On loopback it stays opt-in, because there the bind is the control and forcing a password on every
existing single-operator install would be an upgrade that locks people out of their own dashboard.

⚠️ **Two things this deliberately does NOT do**, recorded so they are not mistaken for oversights:

1. **No TLS.** A password authenticates the operator; it does nothing about the wire. Off-loopback
   over plain HTTP the password and its session cookie are readable and replayable in transit —
   *worse* than the old exposure in one respect, because a credential outlives a snapshot. The
   startup banner now says exactly this, and the supported remote path is unchanged: tunnel it.
2. **No accounts, roles or per-user audit.** One operator, one password. If that stops being true,
   `webui/auth.py` is the wrong shape and should be replaced rather than extended.

Residual, and the honest limit: the rate limiter keys on the peer socket address, so behind a
reverse proxy every caller shares one bucket and one attacker can lock the operator out. Not a
supported deployment — both documented remote paths preserve the peer — and trusting an
`X-Forwarded-For` any unauthenticated caller can write would be worse. Stated in `auth.py`.

### Web UI auth red-team, 2026-08-25: findings deliberately NOT taken

A cold `gpt-5.6-sol` read of the auth surface at `f4e4f3b` returned 8 findings.
Four were real and fixed in #234 (the credentials double-read fail-open, the
last-one-wins CSRF cookie parser, the symlink-following credentials write, and a
`purge_expired` docstring that claimed a bound it does not provide). The rest are
recorded here so they are argued once rather than rediscovered by the next reader.

- **Unbounded request body on `/login`.** `csrf._read_body` accumulates every
  chunk into a list with no size limit, and `/login` is auth-exempt, so any caller
  who can reach the port can drive a Pi into memory pressure without a password,
  a session, or even a valid CSRF pair. ⚠️ **Pre-existing, not introduced by the
  auth work** — `_read_body` is untouched by #234 and the whole UI was
  unauthenticated before it. Genuinely worth fixing.
  - **Trigger**: any off-loopback deployment, or the first time the UI is put
    behind something that does not itself cap request bodies.
  - **Estimated**: small. A byte ceiling in `_read_body` plus a 413.

- **The login lockout is bypassed by rotating the source address.** The limiter
  keys on the peer address, so an attacker with a `/64` (or simply several hosts)
  sends four wrong passwords from each and never fills a bucket. ⭐ This is the
  MIRROR IMAGE of the residual recorded directly above, and both follow from the
  same key: a peer-keyed limiter over-groups behind a proxy and under-groups
  across a prefix. scrypt and the minimum length still bound useful guessing.
  - **Estimated**: a global failure budget alongside the per-client one, or
    per-prefix bucketing for v6. Both add a way to lock out the real operator, so
    this is a design conversation, not a patch.

- **Group/world-writable credentials are reported, never refused.** ⛔ **Not a
  defect — a deliberate decision**, stated in `server.py`: "refusing to start on a
  file they chmod'd themselves turns advice into an outage." The red team's added
  angle is fair and was not in the original reasoning: an over-broad mode is an
  **integrity** problem, not only a disclosure one, because a local principal who
  can write the file can substitute a hash they know and simply log in. POSIX ACLs
  are not examined at all. Recorded as a decision to revisit, not a bug.

- **`purge_expired` does not bound concurrent live sessions.** The misleading
  docstring was corrected in #234; the behaviour was not. Nothing removes a
  session inside both its idle and absolute windows, so a caller who knows the
  password can hold open arbitrarily many. Marginal — it requires the password —
  and a hard cap risks locking out an operator with several devices.
  - **Trigger**: if sessions ever stop being one-operator.

### ✅ RESOLVED 2026-08-14 (#31) — Silent pipeline death: the daemon stays alive with ingest stopped
A persistent DB lock, disk-full, or a changed Kismet devices-schema is caught per-tick by
`run_forever` and logged, while the runtime-loss state machine deliberately stays quiet because
Kismet's health endpoint is still reachable (`poller.py:1257+`). Process alive, Kismet alive,
ingest and alerting stopped, operator untold. `test_poller_runtime_kismet_loss.py` correctly
prevents a *false* "Kismet down" for DB failures, but nothing requires a truthful
"storage/pipeline degraded" notification in its place.
- ~~**Trigger**: take with the heartbeat work.~~ ✅ **TAKEN 2026-08-14 (#31).** The heartbeat
  reports this case explicitly rather than staying quiet: a watermark held at
  `POLL_WATERMARK_MAX_HOLDS` renders as "observations are failing to persist (capture data is being
  lost)", and the heartbeat is sent at raised priority instead of the low-priority path. ⛔ It never
  claims health it has not verified. Forcing `healthy = True` fails five tests.

### Test gaps worth pinning (analysis only, no tests written)
Ranked by consequence. The suite is **5,116 tests as measured 2026-08-25** (this line read
"~3,260" until then) and genuinely strong on rules, UI, import and
evidence; these are gaps *between* well-tested units, on failure paths.

- ~~**Watermark advances past a failed record.**~~ ✅ **FIXED 2026-08-14**, and it was a live
  defect rather than just a coverage gap: the device was measured permanently lost, because the
  watermark is set to the tick time while `last_seen` is older. Bounded hold
  (`POLL_WATERMARK_MAX_HOLDS`), which retries transient failures without reintroducing the
  poison-record livelock the unconditional advance was defending against. See audit register
  Finding 19.
- ~~**BLE flush → alert handoff.**~~ ✅ **COVERED 2026-08-14.** Measured: with the handoff broken,
  45 existing BLE tests still passed and the new suite caught it. See Finding 20.
- ~~**Migration replay atomicity.**~~ ✅ **PINNED 2026-08-14 (#29).** ⚠️ And the finding it
  produced had a **real state under a false cause**: a crash cannot reach the lossy replay, because
  `commit()` is inside the per-migration loop (`db.py:479`), so a crash at N leaves N+1..HEAD unrun
  and the column-adding migration has not run yet. The state (*schema ahead of stamp*) is real but
  reachable only via `rollback_to`'s skip-but-unstamp branches. #37 closes the accidental one.
- ~~**The real Kismet HTTP client.**~~ ✅ **PINNED 2026-08-14 (#29).**
- **`cli/bootstrap_kismet.py` (now 1,759 lines), PARTIALLY covered.** ✅ File modes (#25) and
  ✅ the named case above, `--interface` pointing at a device that is not present, which now warns
  rather than silently configuring a source Kismet cannot open (#36).
  ⚠️ ~~**Still unpinned:** distro detection, source-line generation, backup/atomic patching and
  dry-run.~~ ✅ **STALE — measured 2026-08-25 and all four were already covered** by
  `tests/test_bootstrap_kismet_behaviour.py`, which this entry predates. Believing it cost a
  session the start of a packet it did not need.
  ⇒ **Coverage is a number, so measure it rather than reasoning from this list.** Measured at
  `f9e7e3c`: **47%**, 340 of 643 statements missed. The genuinely-uncovered probe surfaces
  (`parse_iw_dev`, `parse_iw_phy_info_supports_monitor`, `filter_kismet_monitor_vifs`,
  `detect_bluetooth_interfaces`, `_shell_quote`, `backup_kismet_site_conf`,
  `find_stale_kismet_lockfiles`, `_build_parser`) were then pinned by 44 tests in
  `tests/test_bootstrap_kismet_probes.py`, taking it to **59%** (263 missed).
  ⚠️ **Still uncovered, counted rather than estimated** (statements missed, measured 2026-08-25):
  `run` 86, `install_kismet_apt_repo` 58, `_select_interfaces` 32, `install_kismet_package` 26,
  `detect_wifi_monitor_capable` 25, `print_unsupported_pointer` 15, `_prompt_yes_no` 13, `main` 12.
  These want subprocess mocking and an `input_fn` harness rather than pure-function
  input/output, which is why they were left: a different kind of test, not more of the same.
  🪤 `tests/test_bootstrap_kismet.py` is **gitignored** (it embeds the rig adapter MAC and account
  name), so anything written there is invisible to CI. New cover belongs in a tracked file with
  synthetic fixtures only.
- ~~**Clock jumps.**~~ ✅ **FIXED 2026-08-14 (#35)** for the retention half, and it was a live
  defect: measured **29 of 30** in-window sightings deleted on a +30d excursion, with `evidence.py`
  worse because it is on by default. ⛔ **Not fixable inside `retention.py`.** From there, "the
  clock jumped forward" and "the table holds only old rows" are the same observation, and an
  existing test *requires* the second to delete everything. Fixed with a `time.monotonic()` anchor
  in `Poller`, which declines to call the prunes at all while the clock is untrusted, with a bounded
  hold. ⚠️ ~~**Still open:** the `last_poll_ts` cursor half. A forward excursion still makes later
  polls ask Kismet for devices "since the future".~~ ✅ **STALE — the cursor half landed.**
  Verified 2026-08-25 against `c64a194`: `poller.py` takes the `watermark = None` branch when
  `clock_is_trusted` is false and logs that it is deliberately NOT advancing, so a jumped clock
  cannot poison `last_poll_ts`. Pinned by six tests in `tests/test_clock_jump_poll_watermark.py`,
  including that the hold neither spends nor resets the PERSIST-retry budget (`POLL_WATERMARK_HOLDS`
  belongs to PR #24, and an operator with a jumped clock AND a failing disk must not silently lose
  it). Both halves of the wall-clock class are now closed.

### ~~Heartbeat / dead-man's switch~~ ✅ SHIPPED 2026-08-14 (#31)
Built on migration 024's delivery-tracked path, as the sequencing below required. `heartbeat_enabled`
(default **false**) and `heartbeat_interval_hours` (default 24); migration 025 adds a `heartbeats`
table mirroring the alert delivery columns, and `/settings` reports whether the switch is armed and
when it last arrived.

⛔ **The invariant it rests on: it never claims health it has not verified.** A cheerful "still
watching" sent while ingest is dead is *worse* than no heartbeat, because it converts unease into
false confidence on the one channel the operator trusts. It names a wedged poll loop, failing
persists and undelivered alerts, and raises priority when unhealthy. 🪤 A quiet RF environment is
deliberately **not** unhealthy.

⚠️ **Open, and Kev's call: nothing prompts for it.** It is off by default and the setup wizard does
not offer it, so a safety feature ships unused. Adding a prompt is a UX decision with 200+ wizard
tests behind it.

The original rationale, kept because the sequencing argument is what made it correct:

The one genuinely new feature worth building, deferred until the delivery path is trustworthy
(audit register Finding 12). Every other failure mode now alerts. Kismet loss alerts and recovers,
systemd restarts on failure, the allowlist fails safe. But if the daemon dies, the host loses power,
the SD card wears out, or ntfy delivery itself breaks, the operator's phone simply goes quiet.
**Quiet is indistinguishable from "you are safe"**, which is the worst possible failure for this
product.

A configurable low-priority "still watching, N devices seen, last alert Xh ago" push makes silence
falsifiable, and continuously exercises the delivery path so a broken topic or auth token surfaces
within a day instead of at the moment it matters.
- **Trigger**: after Finding 12's delivery fix lands. Building it on the current fire-and-forget
  path would inherit the same defect.
- **Estimated**: ~150 LOC + config knob + tests. Cheap; the value is in the sequencing.

## Followups for technical debt

### ✅ RESOLVED 2026-08-25 — CSRF token rotation on session boundaries
~~v0.2 ships a single token per cookie session (8 hours). Rotation on
auth events comes when auth lands.~~

Auth landed (#234), and it landed **with** the rotation: a successful `/login`
appends a second `set-cookie` carrying a freshly generated CSRF token, because
the double-submit token is self-issued to anyone who can GET a page and one
collected before sign-in would otherwise still be valid after it.
`build_csrf_cookie` was lifted to module scope precisely so the login handler
could reuse the attribute list rather than grow a second copy that quietly loses
`SameSite`.

⚠️ **Logout does NOT rotate it**, and that asymmetry is deliberate rather than
overlooked: the login-side rule is "nothing an unauthenticated caller planted may
survive authentication", and a CSRF token with no session cookie beside it is
inert. Recorded so it is argued once rather than rediscovered.

⭐ A separate defect in the same area WAS found and fixed in #234: the CSRF
cookie parser was last-one-wins on duplicates while the session reader refuses
them, so a sibling origin under the same registrable domain could supply both
halves of the double-submit pair. Conflicting names are now dropped.

### Per-request DB connection pool
v0.2 uses a single shared connection with `check_same_thread=False`.
Safe under WAL + single-writer access pattern. If concurrent UI writes
become real (form-driven rule editing), revisit with a small connection pool.

### Migration packaging revisit on more install paths
Currently tested under editable install + wheel install. If we ever build
a Debian/Arch package, validate migration discovery there too.

### `flake8-bugbear extend-immutable-calls` audit
Currently exempts `fastapi.Form`. Confirm coverage extends to `Query`,
`Depends`, `Path`, `Body`, `Header`, `Cookie` if any are added later.

### Reverse-proxy path prefix support
Currently base.html uses literal /static/ paths. If we ever support
deployment behind a reverse proxy at a non-root path, switch to
url_for('static', path=...) and update tests to assert the resolved
path rather than the literal substring.

### Auto-shift-to-now in FakeKismetClient, SHIPPED
Was: extend FakeKismetClient with auto_shift_to_now / auto_shift_anchor_seconds
params, applied lazily on the first get_devices_since call, surfaced through
Config as kismet_fixture_auto_shift.

What shipped differs from the proposal above. FakeKismetClient now takes
shift_to_now: bool = False, applied eagerly in __init__ rather than lazily on
first get_devices_since, and surfaced through Config as
kismet_fixture_shift_to_now rather than kismet_fixture_auto_shift. The shift
anchors to FIXTURE_ANCHOR_LAG_SECONDS (one hour) before now rather than to
now itself, because the poll loop distrusts future-dated records: a fixture
shifted flush to the current instant produces timestamps that race ahead of
the poll interval and look like clock skew to the ingest path. Consumed by
`lynceus-quickstart --demo` (kismet_fixture_shift_to_now: true in the
generated demo config) so the bundled fixture always reads as fresh instead
of needing manual rebumping.

### Brittle position-sensitive layout tests
Several gitignored layout tests assert CSS rules via naive first-occurrence
string matching (e.g. content.find(".table-scroll") / find(".watchful-
actions")). These have tripped twice when a CSS *comment* contained the
matched selector literal before the real rule, forcing comment rewordings
that don't reflect a real code problem. Harden the matching to target the
actual rule (e.g. match a selector-plus-brace pattern, or parse the rule
block) rather than first textual occurrence.
⚠️ **NOT stale, and broader than written — audited 2026-08-25.** A cold pass proposed closing this
on the strength of `tests/test_webui.py:4036`, which *is* hardened
(`content.find("\n.table-scroll {")`, anchored on selector-plus-brace). But the naive form
survives in the same TRACKED file at `tests/test_webui.py:1812`
(`body.find(".ack-button-inline")`), so the entry should say "layout tests" rather than
"gitignored layout tests".
🪤 **The audit could not see the gitignored half at all**: all ten `tests/*.py` entries in
`.gitignore` are ABSENT from this checkout, so neither a local sweep nor CI can speak for them.
- **Trigger**: next time one of these tests trips on a comment, OR any arc
  that already touches these test files.
- **Notes**: tests are gitignored (OPSEC), so this is local-only test
  maintenance, no repo commit for the tests themselves.

### README integrity: ble_uuid-dependent claims vs the current capture path
The README advertises "BLE service UUID" matching and "AirTag-class tracker
recognition", both of which ride the `ble_uuid` surface, which does not fire
on the current Kismet classic-HCI capture path (see "BLE advertisement-payload
capture" under Network capture features). The claims describe built, tested
matchers that are inert in the field.
**Still open after the bridge landed.** Building the capture path was the
first of the two ways to make the README accurate, but it does not by itself
make the claims true: the bridge is OFF by default (BLE-G1 curation), so in a
default deployment the claims remain inert. "BLE service UUID matching" becomes
accurate once the bridge is enabled and curated; **"AirTag-class tracker
recognition" needs more than that**. Distinguishing an AirTag from any other
Apple device is exactly the Find My / Apple Continuity decoder arc, ~~which has
not started~~ ⚠️ **which has since LANDED (verified 2026-08-25):
`src/lynceus/ble_continuity.py` classifies an Apple advert into
`find_my_separated` / `find_my` / `find_my_paired` / `airpods` / `nearby`, and
its own entry below is marked "landed (unreleased), and now actually
reachable."** The remaining blocker for the README claim is therefore the
bridge being OFF by default (BLE-G1), not the decoder. Softening that claim
should not wait on either.
- **Trigger**: now actionable. The bridge decision resolved in the "build it"
  direction. Re-check the claims once the bridge is enabled + curated, and
  again after the Find My decoder lands.
- **Notes**: deliberately NOT bundled into the docs commit that closed the
  bridge arc. README wording is its own change with its own review. Options
  unchanged: soften to "implemented, pending a capture path", or gate the
  wording on the feature flag.

### G4 operator-seeded collision: argus_record_id durability signal
The v0.9.2 G4 fix preserves operator-seeded watchlist severities on an Argus
collision using `existing_md is None` as the "operator-seeded" proxy. That
proxy also catches an Argus row whose `argus_record_id` was re-keyed upstream
(it too reads metadata-None) and would be preserved as if operator-seeded. A
harmless WARN + declined update rather than the silent clobber it replaced, but
still a misfire.
- **Trigger**: the operator-override flag work, OR observed Argus record_id
  churn that mislabels real Argus rows as operator-seeded.
- **Notes**: the precise signal is `get_metadata_by_watchlist_id is None`;
  deferred to the operator-override flag arc per the G4 commit.

### A2 startup allowlist-failure ntfy: assert the deferred emit
The v0.9.2 A2 fix raises an operator ntfy when the allowlist fails to load at
startup, but the emit is deferred until `build_notifier` runs and is a no-op
when ntfy is unconfigured (the CRITICAL log is then the sole signal). No test
asserts the deferred ntfy actually fires when ntfy IS configured.
- **Trigger**: next arc touching the allowlist loader or startup notifier
  wiring.
- **Notes**: tests are gitignored (OPSEC); local-only diagnostic to add.

### A2 _load_ui_entries fail-open sibling
The A2 fix hardened the load-bearing suppression loader; the UI sibling loader
`_load_ui_entries` keeps its lenient corrupt → WARNING → empty behavior. It is
daemon-managed and not the suppression surface, so this is a lower-severity
asymmetry, explicitly left unfixed in v0.9.2.
- **Trigger**: if the UI read views ever become suppression-relevant, or any
  arc already in `_load_ui_entries`.

### Stale diagnostic: test_diag_home_ack_flow content assertions
`test_diag_home_ack_flow` asserts page content (hx attributes) that has since
moved into the `_alert_row.html` partial, so it fails pre-existingly under
`pytest -m diagnostic`. Not a regression. The assertions are stale against the
current template split.
- ✅ **STALE ON BOTH COUNTS — verified 2026-08-25 at `c64a194`.**
  1. It does not fail. `pytest tests/test_diag_home_ack_flow.py -m diagnostic` → **1 passed**.
  2. It is not gitignored. `tests/test_diag_home_ack_flow.py` is **tracked**; `git check-ignore`
     returns nothing for it. The gitignored set is the ten files listed in `.gitignore`, and this
     is not one of them.
  ⇒ Nothing to do. Kept rather than deleted because the entry is the record of a belief that was
  acted on twice.

## Network capture features

### Per-band filtering (2.4/5/6 GHz)
Currently filtering is per-source (adapter), not per-band. If the same
adapter captures multiple bands and we want to alert differently per band,
we'd need to extract Kismet's frequency field per observation.
Trigger: when one-source-per-band setup proves insufficient.

### Retry policy on Kismet API failures
Currently a single failed poll is silently logged and the next poll
proceeds. If transient failures become noisy, add exponential backoff
with a circuit breaker.

### ~~Kismet-died notification~~ ✅ SHIPPED in 0.9.1, entry was stale
Verified 2026-08-13: `poller.py:1257-1310` implements exactly this. A runtime
loss alerts once after `RUNTIME_KISMET_LOSS_THRESHOLD = 3` consecutive failed
ticks (~3 min at the default interval), re-probes `health_check()` to avoid
paging on a transient blip, and sends a **recovery** notification when Kismet
comes back. `priority_override=4` keeps it below the 5 reserved for
watchlist hits. Original text kept below for provenance:

> Lynceus can detect Kismet unreachability (via health_check) but doesn't
> currently alert via ntfy when this happens. Add a "lynceus infrastructure
> alert" tier that fires on kismet-down, db-locked, etc.

⚠️ The "db-locked, etc." half is **not** done. See "Silent pipeline death"
under the 2026-08-13 items below.

### Per-channel filtering
Same logic as per-band. Wait until the simpler primitives prove
insufficient.

### BLE advertisement-payload capture (passive bleak bridge)
The `ble_uuid`, `ble_manufacturer_id`, and drone Remote-ID matchers did not fire
on the Kismet capture path: Kismet's classic-HCI Bluetooth datasource surfaces
no advertisement payload, so service UUIDs, 16-bit company ids, and Remote-ID
serials never reached the matcher. Rig-confirmed 2026-06-17 that a BlueZ/bleak
passive scan on the *same* adapter DOES surface company ids and service UUIDs.
The data exists; Kismet's classic path just doesn't expose it.

**Status: the capture bridge landed (unreleased)**. `lynceus.bridges.ble`
plus daemon wiring, flag-gated on `ble_bridge.enabled` and OFF by default;
hardware-validated end to end from inside the daemon. See the CHANGELOG
`[Unreleased]` entry for the landing summary.

**What is NOT done is the half this entry always said was the harder half:
the matching strategy.** Company-id alone is too coarse, one id covers a
whole vendor, so the bridge is built but must not be enabled against a raw
company-id watchlist. The remaining work is split into the numbered
enablement gates below (BLE-G1 … BLE-G8); ~~BLE-G1 and BLE-G2 are blocking~~
**BLE-G1 is the only blocking gate left** — BLE-G2 was decided 2026-08-25 (keep
the source gate explicit), and G3/G4/G6/G8 were all found already implemented.
The payload-format-signature work that makes company ids useful is tracked
separately as the Find My / Apple Continuity decoder arc.
- **Trigger**: ~~gates BLE-G1 and BLE-G2 cleared~~ **BLE-G1 cleared** (G2 decided),
  then flip `ble_bridge.enabled`.
- **Notes**: passive-only, consistent with the project stance. Observe and
  match, never connect/pair/probe; the shipped scanner is passive-mode with no
  connect path. Pairs with the README-integrity follow-up (the README already
  claims BLE-UUID / AirTag-class recognition that rides this surface) and the
  D2 drone field-path confirmation below. D2 is unaffected by this landing and
  still needs a live drone capture.

### BLE-G1: watchlist curation before enabling the bridge (BLOCKING)

⭐ **MEASURED 2026-08-22 against the shipped `default_watchlist.csv` (41,508 rows,
schema_version=31). The gate is real and its PREMISE is wrong.** Every number
below is counted from the CSV in the wheel, not estimated.

**The premise that fails.** This entry used to say the curation decision "is
Argus-side data work, not lynceus-side code". The decision is Argus-side. The
mechanism to express it does not exist in lynceus, so the code half is not
optional:

    ble_manufacturer_id   3969 rows   3967 unknown, 2 cctv_camera
    ble_company_id         715 rows    713 unknown, 1 drone, 1 hacking_tool

Both Argus types collapse to the single watchlist `pattern_type`
`ble_manufacturer_id` (`IDENTIFIER_TYPE_MAP`, `import_argus.py:72`), so the rule
consumes **4,684 rows of which 4 carry an actionable category**. 0.085% signal.
3,969 distinct company ids is the Bluetooth SIG registry, which is to say every
Apple, Samsung, Google and Xiaomi device in range.

⚠️ **Those rows are in the database on every install TODAY.** The commented-out
rule is the only thing holding the storm back, and a commented YAML line is not
a safety boundary.

**Why no existing knob can fix it.** 80.3% of the whole corpus (33,329 rows) is
`device_category=unknown`, and of those, 17,778 are `mac_range` and 8,904 are
hostnames. So `suppress_categories: [unknown]` or
`device_category_severity: {unknown: drop}` would take out the backbone of the
detection that works. Checked one at a time, and each fails on a different
dimension:

    vendor_overrides       4,193 distinct BLE manufacturers, 180 of them also
                           own non-BLE rows, so dropping by vendor is collateral
    geographic_filter      BLE rows are scope '' (3969) / global (707) / US (8);
                           31,435 non-BLE rows are ALSO ''. Not disjoint
    confidence_*           3,968 of 3,969 sit at a flat 85. No discrimination
    pattern_overrides      assigns severity, does not suppress. "low" still fires

⇒ ~~**No knob keys on `pattern_type`.** The needed predicate is the conjunction
`(pattern_type, device_category)` and the config language cannot say it.~~
✅ **SHIPPED 2026-08-26 (#242). The config language can now say it.**
`suppress_pattern_categories` in `severity_overrides.yaml` takes exactly that
conjunction:

```yaml
suppress_pattern_categories:
  ble_manufacturer_id: [unknown]
```

Both halves must match, so this carves `unknown` away from one pattern_type
without touching the 17,806 `mac_range` and 12,055 hostname rows that carry
the detection which works. That was the whole reason `suppress_categories`
could not be used.

⇒ **The code half of this gate is closed, the mechanism to measure it SHIPPED
2026-08-27 (#246, #248, #251), and the measurement has now been TAKEN.**

⭐ **MEASURED 2026-08-31 on one adapter (`hci0`), against the 23,430-row
watchlist above, 350 seconds per arm, run as an A/B with the suppression as the
only variable:**

    suppress_pattern_categories OFF ->  22 hits / 22 observations   100%
    suppress_pattern_categories ON  ->   0 hits / 19 observations     0%

**The storm is real, and it is total.** Every single observation of the
manufacturer-ID field matched the rule. In that airspace and window that is
roughly 4,200 alerts a day, all of them `device_category=unknown`, and it is
why the rule ships commented out.

**The shipped remedy removes it completely.** With
`suppress_pattern_categories: {ble_manufacturer_id: [unknown]}` the rule
produced zero hits while the field was still seen 19 times: the honest `quiet`,
not the `inert` that would mean the capture path is broken.

⚠️ **Both arms had a non-zero denominator.** That is what makes the zero in arm
B evidence rather than an absence of data, and it is the whole reason #248
publishes the denominator.

⇒ **This gate's question is answered.** Enabling `argus_ble_manufacturer_id`
requires the suppression alongside it; enabling it bare would storm. The
remaining step is an operator decision, not a measurement: take the rule out of
`shadow: true` with the suppression in place, on a site that has run its own
measurement. **Rates are per-site and per-window; re-measure, do not inherit
this number.**

Reproduce it: uncomment the rule with `shadow: true`, restart, leave it running.
`config/rules.yaml` carries the instructions inline; the `/settings` card
renders the result, and `docs/RULES.md` documents the field.

⛔ **Read the denominator, not just the count**, because zero means two
opposite things. Zero hits with the field seen is a quiet site. Zero hits with
the field never seen is broken plumbing, and enabling the rule would buy
nothing while hiding the gap. The `/settings` card is three-valued for exactly
this reason (`fired` / `quiet` / `inert`).

⚠️ **This entry used to point at "phase 3 of the UI configuration design", the
replay dry-run. That route cannot answer THIS question, and the reason is
circular:** `ble_manufacturer_id` is never persisted, the raw record is kept
only when an alert fires, and a commented-out rule never fires. Not having the
rule enabled is exactly why the history needed to evaluate it does not exist.
The dry-run remains the right design for rules whose inputs *are* stored; it
was never going to work here. ⇒ [docs/UI_CONFIGURATION_DESIGN.md](docs/UI_CONFIGURATION_DESIGN.md) §4.3.

⚠️ Re-measured 2026-08-26 and the figures below are unchanged and still
correct: `ble_manufacturer_id` 3,969 rows / 2 actionable, `ble_company_id`
715 / 2. Counting every `ble_*` type instead gives 4,880 / 167 / 3.42%, which
is a different and also-correct answer, so quote the universe with the number.

**The gate is applied to three rules and describes only one.** The alert-storm
argument is about company ids. It is currently blocking two rules it does not
describe:

Counted at the watchlist `pattern_type` level, which is what a delegation rule
actually sees, across the whole shipped corpus:

    pattern_type          rows  actionable        rule state
    mac_range            17806    28 (0.16%)      commented
    ble_manufacturer_id   4684     4 (0.09%)      commented  <- this gate
    oui                    444   144 (32.4%)      commented
    drone_id_prefix        427   427 (100%)       commented, capture-path caveat
    ble_uuid               140   130 (92.9%)      commented, NO STATED REASON
    ssid_pattern            24    18 (75.0%)      LIVE
    ble_local_name          21    21 (100%)       commented
    ssid                     6     6 (100%)       LIVE
    mac                      4     4 (100%)       LIVE

⭐ **34 of the 23,556 imported rows can fire an alert today.** Everything else is
inert, because the only live delegation rules are `argus_mac`, `argus_ssid` and
`apple_find_my`.

> ⚠️ **Both numbers above are pre-2026-08-22 and the table above them is too.**
> The corpus is now **23,566** admitted rows (the S1 re-cut added 10), and the
> `ssid_pattern` row of that table is wrong in a way that mattered: it reads
> "24 rows, 18 categorised, LIVE", but **19 of those 24 were Python regexes in
> a column matched as a literal substring, so they could not fire at all** --
> the LIVE grading was the defect, not the summary. `ble_local_name` is worse:
> it was matched by strict SQL equality, so all 21 rows were dead including
> the 8 that were already literal. Both columns are re-cut and
> `ble_local_name` is now a substring match.
> ⇒ ~~**The "34 that can fire" figure needs re-measuring against the new data
> and the current rule set before it is quoted again.** It is left here rather
> than guessed at.~~ ✅ **RE-MEASURED 2026-09-02 at `d86c2b1`. The answer is 29,
> not 34, and the table above is superseded by the one below.**

⭐ **MEASURED, not estimated: the shipped `default_watchlist.csv` imported into a
fresh database and queried.** 45,713 CSV lines → **23,430 admitted rows**
(18,088 dropped: 17,952 `unknown_type` with no Lynceus matcher, 113
in-import-dup, 19 peer-collision, 4 normalization-failed). Actionable means the
row carries a `device_category` that is present and is not `unknown`.

    pattern_type          rows  actionable          rule state
    mac_range            17796    21 ( 0.1%)         commented
    ble_manufacturer_id   4674     4 ( 0.1%)         commented  <- this gate
    drone_id_prefix        427   427 (100.0%)        commented, capture-path caveat
    oui                    417   117 ( 28.1%)        commented
    ble_uuid                75    66 ( 88.0%)        commented, NO STATED REASON
    ssid_pattern            21    16 ( 76.2%)        LIVE
    ble_local_name          12    12 (100.0%)        commented
    mac                      4     4 (100.0%)        LIVE
    ssid                     4     4 (100.0%)        LIVE
    TOTAL                23430   671 (  2.9%)

⭐ **29 of the 23,430 admitted rows can fire an alert today** — `mac` 4 + `ssid` 4
+ `ssid_pattern` 21. The live delegation rules are `argus_mac` and `argus_ssid`,
and `watchlist_ssid` dispatches **both** `ssid` and `ssid_pattern`, so all 21
substring rows count. ⚠️ `apple_find_my` is also LIVE and contributes **zero**
corpus rows: it matches `ble_device_class`, which is decoded from an advert
rather than read from the watchlist, and nothing but the passive BLE bridge
populates it.

🪤 **The old figure was 34 and the difference is not corpus churn.** It counted
`ssid_pattern` at 24 rows. Three of those are gone because the S1 re-cut and the
importer's `regex_shaped_needle` gate removed the regex-shaped ones — the rows
that were being counted as live while being structurally unable to match.
⇒ **A row is not a detection.** Quote the universe beside the number:
*29 reachable, of 23,430 admitted, of 45,713 shipped.*

⚠️ **Re-measure this before quoting it again.** It has now been wrong twice, in
the same direction both times: rows counted as firable that could not fire.
The command is `lynceus-import-argus --db <tmp> --input
src/lynceus/data/default_watchlist.csv`, then group `watchlist` by
`pattern_type` LEFT JOIN `watchlist_metadata`.

> That is the context this gate sits in: the argument for keeping
a rule off has to be better than "its corpus is mostly noise", because by that
measure `oui`, `drone_id_prefix`, `ble_uuid` and `ble_local_name` are all being
held back by a gate written about company ids.

`argus_drone_id_prefix` is the one with a different and legitimate reason: it
shares the Kismet-surface caveat printed above it in `rules.yaml`, so it is a
capture-path question rather than a curation one. `argus_ble_uuid` is not.

`argus_ble_uuid` is commented out with **no stated reason at all**, sitting in a
block beside `argus_mac` and `argus_oui`. Its rule type is implemented end to
end, delegation included (`rules.py:1128`, `db.resolve_matched_ble_uuid_for_eval`),
and it does not need the BLE bridge, because Kismet surfaces
`kismet.device.base.service_uuids` directly (`kismet.py:566`) and the bridge
supplies the same field. Its 130 categorised rows are Hikvision and Dahua
cameras, Motorola police radio, and SoundThinking gunshot detection. For
comparison, `argus_ssid` was switched on in rc6+ on the strength of **10** Flock
rows.

🪤 **Do not read that 87% as permission to enable it.** The 10 uncategorised
`ble_uuid` rows are consumer platforms, all at confidence 65:

    fd44 / 0000fd44                        Apple Find My
    7dfc9000 .. 7dfc9003                   Apple (AirTag sound service)
    fd5a / 0x0075                          Samsung
    fe9f                                   Google
    74278bda-b644-4520-8f0c-720eaf059935   Xiaomi

Enabling `argus_ble_uuid` as it ships storms on every Apple device in range. It
is the same defect as the company ids at 1/400th the scale, hiding inside the
type that otherwise looks clean. ⇒ **the same eligibility mechanism is needed
either way**, which is the argument for building it rather than curating a CSV.

✅ **Corrected 2026-12-21.** `7dfc9000` was listed here as Tile's. It is the
AirTag's sound service, `7DFC9000-7D1C-4951-86AA-8D9728F8D66C`, seen only after
connecting (AirGuard 3.1.4, `AppleFindMy.kt` lines 494-498), and Argus says so
too. The four corpus rows are that UUID's first group on its own, which our
normaliser expands onto the Bluetooth base, so they cannot match the real one.
Tile's own are `feed`, `feec` and `fd84`.

🪤 **Two of those consumer UUIDs are harmless today only because they are
malformed.** Four rows in the shipped corpus are rejected by lynceus's own
normaliser, so they never reach the watchlist at all:

    fd5a / 0x0075                            two identifiers in one field
    fdcd / 0x02d0                            two identifiers in one field
    0002AB8-0000-1000-8000-00805f9b34fb      7 hex digits in the first group
    0x3080                                   0x prefix on a UUID

The first two are Samsung and Xiaomi. If Argus corrects the formatting, two more
consumer platforms land in the corpus uncategorised and the storm surface grows
with no change on this side. ⇒ a data-quality defect upstream is currently doing
a safety job, which is not a thing to rely on.

**This gate is now ENFORCED, not just described.** `tests/test_watchlist_rule_safety.py`
fails if any delegation rule ships enabled while its corpus still holds an
uncategorised consumer-platform identifier. It is keyed on the identifiers rather
than on a ratio, because `ble_uuid` is 92.9% categorised and still storms. It is
a take-effect pair, not a blocklist: the same rule against a corpus where Argus
has categorised `004c` passes, so curating the data is what unblocks the gate.

🪤 **MEASURED 2026-09-02 at `d86c2b1`: the guard is keyed on PRESENCE, not on
enablement, and its own name says otherwise.** The filter is
`enabled_delegation_rules`, the file's title sentence is *"A delegation rule
must not ship **enabled** while its corpus matches bystanders"*, and the
function checks neither `enabled` nor `shadow`:

```python
return [r for r in rules
        if not r.patterns and r.rule_type not in NON_DELEGATING_RULE_TYPES]
```

`load_ruleset` returns disabled rules too — `temporarily_disabled` comes back
with `enabled=False` — so every rendering of "present but cannot alert" trips
the guard identically to shipping it live. Measured by loading the shipped
config with the rule appended three ways:

    rule commented out       guard sees [argus_mac, argus_ssid]      0 exposures  PASS
    present, shadow: true    guard sees [..., argus_ble_manufacturer_id]  4 exposures  FAIL
    present, enabled: false  guard sees [..., argus_ble_manufacturer_id]  4 exposures  FAIL

⇒ **This is why the rule can only ship commented out**, and it means the file's
own complaint — *"a commented YAML line is not a safety boundary"* — is
currently the only available boundary for this rule. The guard that replaced
the comment reproduced the comment's granularity.

⛔ **`shadow: true` is the case that matters, and exempting it would be sound.**
A shadow rule cannot alert structurally rather than by convention: `evaluate()`
routes shadow hits to a separate `_shadow` list and returns only `_real`
(`rules.py:1060`), and the code says the alternative was rejected because *"the
default path LEAKS"*. So the shipped rule set cannot express the one state
BLE-G1's own remedy asks for — *uncomment it with `shadow: true` and measure
your own site* — without the safety guard going red.

⚠️ **Not fixed here, deliberately.** Widening a safety guard is not patch-release
work, and the widening has a direction to get wrong: exempting `enabled: false`
is defensible (flipping it back to `true` re-trips the guard), exempting
`shadow` rests entirely on that structural claim above, and exempting both by
reading a rule's flags means the guard now trusts the same file it is policing.
⇒ Decide the predicate before writing it. [[widening-a-guard-removes-a-guarantee]]

- **Trigger**: before any attempt to ship `argus_ble_manufacturer_id` in the
  config file at all, in any state. It is the blocker for "make it a
  configurable setting".

⛔ **RED-TEAMED AGAIN 2026-09-03, in detail, and the mechanism below DOES NOT
HOLD as a safety boundary. Do not build it as specified.** The three numbered
items are a noise control for delegated matches against an uncurated corpus,
which is worth having and is honest — but they do not deliver the guarantee this
gate asks for, and shipping them under that name would be worse than shipping
nothing, because the next person would stop looking.

Four findings, the first two verified against the code rather than argued:

**1. ⭐ `rules.py` already contains the bypass, and it is in every storm-prone
type.** Each `watchlist_*` branch has an `if rule.patterns:` in-memory path that
builds a `RuleHit` *without ever resolving a watchlist row*, so an eligibility
test on the matched row cannot run there. Verified by line:

    watchlist_mac 1063 · watchlist_oui 1123 · watchlist_ssid 1201
    ble_uuid 1344 · watchlist_ble_manufacturer_id 1417
    watchlist_drone_id_prefix 1484 · watchlist_ble_local_name 1560

⇒ `patterns: ["004c"]` re-creates the storm with no eligibility check at all.
`test_watchlist_rule_safety.py` deliberately exempts explicit-pattern rules too
("a rule with explicit patterns can only match what an author wrote down"),
which is defensible for corpus drift and is *not* an alert-safety boundary.
**Say which one it is.**

**2. ⭐ A row's category is not the observed device's category, and for the
broad types that is the whole problem.** A `ble_manufacturer_id` row is a 16-bit
*company namespace*; an `oui` row is a vendor. A row reading
"0x004C / persistent_surveillance" does not make an observed iPhone
surveillance equipment — it authorises alerts on every Apple device in range.
⇒ This is **the same argument this gate already closes with**: "a company id
names a payload namespace, not a device that is following someone… A filter
built to stop a storm is one edit away from hiding the tracker it was looking
for." The eligibility filter *is* that filter.

**3. Per-rule opt-in has an unsafe default.** Omission, a copied older example,
a typo'd field name, or a loader that ignores unknown keys all mean "unfiltered",
which is the ~4,200/day state. A boundary whose default is off is a feature.
⇒ If it is built, the schema must REFUSE an empty-pattern delegation rule that
states no eligibility policy, and the storm-prone types must not be allowed to
select "unfiltered" at all.

**4. Upstream category churn fails in both directions, and they are different
conditions.** `body_cam` renamed to `body_camera` silently suppresses every
affected detection; an empty category from a parse regression turns malformed
rows into authorised ones. A *missing* category is invalid row data; a *new*
one is an ontology-version mismatch, and silently suppressing it looks exactly
like a valid negative. Neither per-row default is harmless.

⚠️ **And the measurement that killed the first version, kept because it is the
counter-example to the whole approach.** Applying eligibility globally would
silence **5 of the 29 rows the live rules can match** — `airlink`,
`cradlepoint`, `es450`, `mp70`, `rv50`: Sierra Wireless and Cradlepoint
cellular routers, matched by specific product SSID, firing today, and
`unknown` only because Argus has not categorised them. Keying on category
conflates "not yet categorised" with "not worth alerting", and those five rows
are the proof.

⇒ **What the shape probably is, if someone picks this up:** the discriminating
axis is the match's own specificity — `pattern_type`, operator, identifier
width, observed fan-out — not an upstream label. A vendor-level identifier is
insufficient evidence *on its own* and needs conjunction with an independent
feature (service UUID, local name, persistence, co-movement). That is the
"decoded role plus persistence plus co-movement" this gate already names.

⚠️ **Shadow accounting, if it is built:** a suppressed match must be counted in
the RAW-match denominator and a suppression counter, never folded into the hit
numerator. Otherwise a shadow rule reads `0/22` and looks harmless while
carrying 22 latent matches that one upstream re-categorisation turns live.

The original specification follows unchanged, because it is still the best
description of what was intended:

**What to build**, red-teamed with `gpt-5.6-sol` before writing any of it:

1. A **positive eligibility test on the matched row**, enforced in the rule, not
   in config. It protects databases that are already imported, needs no
   re-import, and cannot be defeated by import and runtime configuration
   disagreeing. ⛔ Do NOT express it as `device_category != 'unknown'`: that
   conflates taxonomy completeness with alert eligibility and assumes every
   named category is worth an alert. Name the eligible categories.
2. An **exact company-id allow override that outranks it**, so an operator can
   enable one known tracker vendor without enabling its category or its
   manufacturer.
3. Curating the shipped CSV is worth doing and **cannot be the gate**: it does
   nothing for installed databases, for a deployed config with the rule on, or
   for an operator importing a raw Argus export.

⛔ **The deeper point, and the reason not to just widen the allowlist later.** A
company id names a payload namespace, not a device that is following someone.
Apple was solved by DECODING the Continuity payload into `find_my_separated`,
not by listing `004c`. Alert-worthy evidence is a decoded role plus persistence
plus co-movement, and company id belongs upstream of that as a decoder hint. A
filter built to stop a storm is one edit away from hiding the tracker it was
looking for.

- **Trigger**: blocking for `argus_ble_manufacturer_id`. Must be resolved before
  `ble_bridge.enabled` is ever set in a real deployment.
- **Notes**: ⚠️ **CORRECTED 2026-08-20.** This said BOTH rules were commented out
  "so the repo default is safe", and #182 made half of that false. `apple_find_my`
  now ships **LIVE** (`config/rules.yaml:206`); only `argus_ble_manufacturer_id`
  is still commented out (`:148`). The repo default is still safe, but for a
  narrower reason than this note gave: `apple_find_my` matches `ble_device_class`,
  which **nothing but the passive BLE bridge populates**, so with the bridge off
  it cannot fire by construction. That is an argument from the capture path, not
  from the rule being disabled. ⇒ A note that is right for the wrong reason
  survives the change that falsifies it. **Verify the deployed rig config
  separately.** If `argus_ble_manufacturer_id` is uncommented there, enabling the
  bridge storms immediately, and the Continuity decoder does not help because that
  rule matches company id, not class.

### ✅ DECIDED 2026-08-25 — BLE-G2: kismet_sources source-gate vs bridge provenance
Latent silent failure. The bridge stamps its observations with
`seen_by_sources=(f"ble:{adapter}",)`. E.g. `ble:hci1`. The poller's step-1
source gate admits an observation only when one of its `seen_by_sources` is a
member of the `kismet_sources` allowlist. If an operator's `kismet_sources`
lists the bare adapter name (`hci1`), the membership test against `ble:hci1`
fails and **every** bridge observation is dropped. The bridge would run,
scan, and buffer correctly while contributing nothing, with only DEBUG-level
drop logging to show for it. The alias-map expansion does not rescue this:
aliases come from Kismet's own `list_sources()`, which has no knowledge of the
bridge's synthetic source name.
⭐ **MEASURED 2026-08-21. This entry OVERSTATES the severity, and the gate is
already built.** The read-only verification it asks for was done; here is what
is actually true:

1. **The check exists and is wired.** `ble_bridge_checks.py:339` warns
   *"kismet_sources is set but does not list 'ble:<adapter>' … it will scan and
   buffer correctly while contributing nothing"*, with the remedy *"Add
   'ble:<adapter>' to kismet_sources, or clear kismet_sources entirely."* It
   runs from `collect_bridge_warnings`, which is called by **both setup wizards**
   (`cli/setup.py:1188`, `setup/web/steps_capture.py:96`) **and `/settings`**
   (`webui/app.py:1287`).
2. ⛔ **"only DEBUG-level drop logging" is FALSE.** `poller.py:2033` emits an
   operator-facing **INFO** line per tick naming both sides:
   *"source_allowlist mismatch on tick: N records seen by sources=[…] not in
   allowlist=[…]"*, bounded to one line per tick.
3. **It reaches the UI too**: `/healthz` renders `dropped (allowlist mismatch)`
   (`healthz.html:54`) and the home page branches on it (`index.html:97`).

⇒ **The MECHANISM is real.** `ble:hci1` fails an exact-membership test against
`hci1` at `poller.py:1963` and every bridge observation is dropped. **The
"silent failure" framing is not.** Left here rather than deleted because the
mechanism still bites an operator who does not read logs or check `/settings`.

⚠️ **BLE-G6 and BLE-G8 are likewise already implemented:**
`CHECK_ADAPTER_CONTENTION` and `check_bluez_advertisement_monitor`, both wired
into `collect_bridge_warnings`, and correctly **ordered** (G8 upstream of G6,
because contention presumes an adapter the monitor interface could open).
⇒ ⭐ **Grep the shipped code before scoping a gate from this file.** Three gates
were scoped as work here and all three were already done.

- ✅ **DECIDED 2026-08-25 by Kev: keep the gate explicit. NO LONGER BLOCKING.**
  The open question was whether the gate should *exempt* bridge-stamped provenance
  rather than make the operator hand-write `ble:<adapter>`. It should not.
  ⛔ Auto-exempting would widen what a `kismet_sources` ENTRY MEANS: an operator
  who listed `hci1` to mean "only Kismet's HCI source" would silently start
  admitting a second, differently-sourced stream. That is a semantics change to a
  filter whose entire job is to be explicit, traded for removing a footgun that is
  already announced in four places.
  ⭐ **Four independent operator-facing surfaces, each re-verified 2026-08-25:**
  the readiness warning from `collect_bridge_warnings`, wired into the CLI wizard
  (`cli/setup.py:1188`), the web wizard (`setup/web/steps_capture.py:96`) **and**
  `/settings` (`webui/app.py:1309`); a per-tick **INFO** line naming both sides
  (`poller.py:2068` — `logger.info`, not DEBUG); `dropped (allowlist mismatch)` on
  `/healthz` (`healthz.html:54`); and the home-page branch (`index.html:98`).
  ⚠️ The mechanism is unchanged and still real — `ble:hci1` fails exact membership
  against `hci1` and every bridge observation is dropped. It is now a documented
  configuration requirement rather than an open gate. An operator whose
  `kismet_sources` is unset has no gate at all and is unaffected.
  🪤 **This entry was mis-scoped as work TWICE**, both times by reading its opening
  paragraph and stopping before the ⭐ MEASURED section that says the gate is
  already built. It is the fourth gate scoped from this file that was already done.
- **Notes**: an operator whose `kismet_sources` is unset has no gate at all
  (`None` means no filter) and is unaffected.

### BLE-G3: startup health check blocks the bridge when Kismet is down
`Poller.__init__` runs `_startup_health_check()` when
`kismet_health_check_on_startup` is set, and that raises before `run_forever`
is ever reached, so with Kismet down the daemon never starts, and the BLE
bridge never starts either. The bridge is adapter-independent and does not need
Kismet to do useful work, so coupling its availability to Kismet's is arguably
wrong once the bridge is a real capture path rather than an experiment.
- **Trigger**: after the bridge is enabled, if a Kismet outage is observed to
  take BLE capture down with it.
- **Estimated**: small, but it is a policy decision before it is code. Should
  `ble_bridge.enabled` relax or bypass the Kismet startup health check, and
  does a Kismet-less daemon still deserve the startup banner and health
  semantics it currently gets? Decide the semantics, then implement + test.
- **Notes**: do NOT make this change speculatively. Today the coupling is
  harmless because the bridge is off by default.

### BLE-G4: bleak 3.x `adapter=` / BlueZScannerArgs deprecation
`bridges/ble.py::_make_scanner` passes `adapter=self.adapter` alongside
`bluez=BlueZScannerArgs(or_patterns=...)`. bleak is folding adapter selection
into the backend-args kwarg and will drop the standalone `adapter=` parameter,
at which point the scanner construction breaks on upgrade.
- ✅ **DONE — verified 2026-08-25.** `bridges/ble.py::_make_scanner` no longer passes a top-level
  `adapter=`; it constructs `bluez=BlueZScannerArgs(or_patterns=..., adapter=self.adapter)`, which
  is exactly the fix this entry proposes, with an inline note verifying against bleak 3.0.2 that
  the old form warns and this one does not.
- ~~**Trigger**: before any bleak major-version bump, or on the first deprecation
  warning observed on the rig.~~
- **Estimated**: a few lines. Fold the adapter into the `bluez=` kwarg. The
  module already carries an import-layout fallback for older/newer bleak module
  paths, so the compatibility pattern to follow is in place.
- **Notes**: the scan path is rig-only (`# pragma: no cover`), so this cannot
  be caught by the dev-box suite. It will surface as a runtime failure on the
  rig, not a test failure.

### BLE-G5: rig provenance, /opt/lynceus is not a git clone
The deployed tree at `/opt/lynceus` was installed from an unzipped `~/Downloads`
tree rather than a git clone, and no clone containing the bridge commits
(`07c561a`, `bb3d51c`, `ecfbf89`) exists on the rig. There is therefore no way
to confirm from the rig which revision is actually running, and no clean path to
deploy the bridge or roll it back.
- **Trigger**: before deploying the bridge to the rig.
- **Notes**: deployment hygiene, not a code defect, but it blocks trustworthy
  enablement, since "is the running code the code we reviewed?" is currently
  unanswerable. Land a real clone first.

### BLE-G6: adapter contention, Kismet claims the adapter the bridge needs
Confirmed on the rig 2026-08-01. `/etc/kismet/kismet_site.conf` declares both
Bluetooth adapters as Kismet sources (`hci0` and `hci1`), and
`BleBridgeConfig.adapter` defaults to `hci1`. Kismet holds the adapter for the
lifetime of the daemon, so with Kismet running there is no free BT adapter and
the bridge cannot scan. The 2026-08-01 capture only succeeded because Kismet
was stopped for it, which is not a state the daemon can ship in.
- **Trigger**: blocking, before enabling the bridge on the rig. Same gate class
  as BLE-G1/BLE-G2.
- **Estimated**: config only, no code. Drop the `source=hci1` line from
  `kismet_site.conf` so Kismet keeps `hci0`, and make the matching edit to
  `kismet_sources` in `/etc/lynceus/lynceus.yaml`, which currently lists both.
- **Notes**: adapter identity is easy to invert and worth stating once.
  `hci1` is the Intel, HCI 5.3; `hci0` is the Realtek, HCI 5.1. ⛔ Their MACs
  were written here and are now withheld — this file is published, and an
  adapter address is broadcast on air and indexed by public wardriving
  datasets, so it is a locatable identifier for the rig. Read them with
  `hciconfig -a` on the rig itself. Also on that rig config, and harmless but
  worth tidying in the same pass: `kismet_sources` lists the Wi-Fi adapter
  twice, and the file carries no `ble_bridge` key at all, so the
  `BleBridgeConfig` defaults govern (`enabled: False`). Note too that
  `~/.config/lynceus/lynceus.yaml` has diverged from the daemon's `/etc` copy
 . The unit runs `User=lynceus` with `ProtectHome=true` and cannot read
  `/home` at all, so the home copy is dev-only and must not be used to reason
  about production behaviour.

### BLE-G7: bleak absent from the interpreter
`bleak` is an optional extra (`lynceus-warden[ble]`), so a stock install does not have
it. An enabled bridge in that state logs one warning at daemon start and then
behaves exactly like a working bridge that has heard nothing. The only gate an
operator reaches without misconfiguring anything.
- **Trigger**: covered. `check_bleak_available()` reports it, and
  `collect_bridge_warnings()` puts it first.
- **Notes**: recorded here because the code cites "BLE-G7" and this file had no
  such entry. Verified present and importable on the dev box with bleak 3.0.2,
  including the modern `bleak.args.bluez` path.

### BLE-G8: BlueZ does not publish AdvertisementMonitorManager1
The failure mode that actually bit, and the one no other gate could see.
bleak's passive scan needs `org.bluez.AdvertisementMonitorManager1`, which
BlueZ publishes only when `bluetoothd` runs with experimental features on.
Measured on the Linux dev box with **BlueZ 5.72 and kernel 7.0.0, both
comfortably above the minimums the bridge's own error text quotes**, with
bleak installed, the adapter free and the config clean: all four other gates
returned green and the bridge captured nothing, looping `BLE scan failed
(passive scanning on Linux requires BlueZ >= 5.56 with --experimental
enabled...)`. Root cause proven by D-Bus introspection, not inferred: the
interface was absent while `Experimental` was commented out in
`/etc/bluetooth/main.conf`.
- **Trigger**: covered in code. `check_bluez_advertisement_monitor(adapter)`
  reports it, and `collect_bridge_warnings()` orders it directly below G7.
  **Still open on the rig**: whether the rig has experimental enabled is
  unverified. Its 2026-08-01 capture succeeding with Kismet stopped suggests
  yes, but that is an inference.
- **Estimated**: done for detection. The remedy is config plus a restart:
  set `Experimental = true` in `/etc/bluetooth/main.conf`, restart
  `bluetooth`, confirm with
  `busctl --system introspect org.bluez /org/bluez/<adapter> | grep
  AdvertisementMonitor`.
- **Notes**: this gate sits **upstream of BLE-G6**. Contention presumes the
  bridge could otherwise open an adapter; without the monitor interface it
  cannot, so check G8 before spending effort on G6. Detection is deliberately
  one-directional and stays silent on every ambiguous outcome (not Linux, no
  `busctl`, bluetoothd down, D-Bus refusal). It also requires positive proof
  the object is a real adapter (`org.bluez.Adapter1` present), because
  `busctl introspect` **exits 0 and prints only its header** for a path that
  does not exist. Without that check a typo'd adapter name would draw a
  confident "enable experimental features" remedy.
  Status on the dev box as of 2026-08-02: `Experimental = true` is now set and
  both adapters publish the interface, so this box can finally test whether
  the bridge captures anything.

### ✅ RESOLVED — Migration 014 replay drops every devices column added after it

⭐ **CLOSED, and it was closed before this entry was re-read. Verified
2026-09-03 at `1c16e2c`.** The runner refuses to stamp a forward migration that
dropped a column: `db._apply_migrations` snapshots `_table_column_sets()` before
each migration and calls `_assert_no_columns_lost` after it. Driven through the
real replay path — delete 014's stamp, reopen the database so the runner
replays it:

    RuntimeError: migration 14 (014_devices_remote_id.sql) removed columns that
    existed before it ran: {'devices': ['ble_device_class']}. A forward
    migration must never drop a column from a surviving table.

⇒ Silent data loss became a loud refusal. Landed as audit item **B4**, covered
by `tests/test_migration_column_loss_guard.py` (5 tests, including
`test_every_rebuild_migration_is_covered_by_the_guard` and
`test_the_data_is_still_there_after_the_refusal`).

⛔ **B4 also settled the "make the rebuild list dynamic" option this entry
proposes, by measuring it: it is IMPOSSIBLE.** Adding `ble_device_class` to
014's list breaks a fresh migrate-to-head with `OperationalError: no such
column: ble_device_class`, because 023 has not run when 014 executes. A
historical migration cannot reference a later migration's schema. The SQL must
stay frozen and the check has to live in the runner, which is where it is.

🪤 **Two hours were spent rebuilding this guard before finding it.** The entry
read as open, its trigger ("the next time a `devices` column is added") read as
unfired, and `tests/` was never grepped for an existing guard. The file was
named `test_migration_column_loss_guard.py` — one `grep -rl` away.
⇒ [[handoff-job-lists-go-stale]]

⚠️ **Reachability, measured while re-deriving this, and worth keeping:** the
lossy state is not reachable through any supported path anyway.
`rollback_to(13)` leaves 014 unstamped AND the column already gone (consistent);
an aborted rollback leaves 014 stamped and the column already dropped by 023's
down (consistent); a crash cannot do it because `commit()` is inside the
per-migration loop. It exists only if `schema_migrations` is edited by hand —
and the runner now refuses that too.

The original entry follows, for provenance.

### ~~Migration 014 replay drops every devices column added after it~~
`014_devices_remote_id.sql` is a full table rebuild with a hardcoded column
list, so replaying it (the "narrow recovery path" its own test docstring
describes, for a DB whose 014 row is missing but whose table was already
rebuilt), recreates `devices` at the 014-era shape and silently drops every
column added since. That is currently **`ble_device_class` alone**.
⚠️ This entry also named `ble_name` until 2026-08-14. Measured: `ble_name`
**survives.** It predates 014 and appears in 014's own `INSERT` list, so the
rebuild carries it. Only columns added *after* 014 are dropped, which is the
whole point of the defect; naming a survivor beside the casualty made this read
as a broader data loss than it is. Verified: 11 columns before the replay, 10
after, `ble_device_class` the only one missing.
- **Pinned**: `tests/test_db.py::test_migration_014_sql_replay_is_safe_rebuild`
  now asserts the drop in both directions (#54), so fixing this will fail that
  test and bring you to its docstring. Delete that assertion as part of the fix.
Surfaced while adding migration 023, which is the first migration to add a
`devices` column after 014; nothing had exercised the interaction before.
- **Trigger**: before anyone actually uses the 014 replay recovery path, or
  the next time a `devices` column is added.
- **Estimated**: investigation-first. Options include making the rebuild
  column list dynamic (`PRAGMA table_info`), or documenting the replay as
  "re-run migrations to head afterwards" and making the runner do so.
  Editing an already-applied migration in place is NOT an option.
- **Notes**: normal operation is unaffected. Migrations run in order, once,
  and 023 adds the column after 014 has run. This only bites on replay. The
  local `test_migration_014_sql_replay_is_safe_rebuild` was reworked to
  assert the CHECK constraint via a raw INSERT rather than `upsert_device`,
  so it tests the constraint instead of tripping on the dropped column.

### Find My / Apple Continuity payload decoder
**Status: landed (unreleased), and now actually reachable.**
`lynceus.ble_continuity` decodes the Continuity message type and resolves an
Apple advert to `find_my_separated` / `find_my` / `find_my_paired` /
`airpods` / `nearby` / `apple_unknown`; the class is persisted on the device
row (migration 023), shown on `/devices`, and matchable via the
`ble_device_class` rule type. Payload bytes are read in the bleak callback
and discarded there. Only the derived label survives, pinned by a
regression test. See the CHANGELOG `[Unreleased]` entries.

**Both gates this entry was waiting on are closed by the 2026-08-01 rig
capture** (~490 Apple TLVs, 3 message types, 0 structure failures):
- The bridge's BlueZ monitor was Flags-only and matched no Apple advert at
  all, so the decoder was unreachable in the field regardless of its
  correctness. Fixed. The Apple manufacturer-data pattern now leads the set.
- Separated state no longer rides a status bit. `_FIND_MY_SEPARATED_MASK`
  is deleted: `0x04` was never set across 204 Find My frames, so it reported
  "not separated" universally. Separation is read from advert length instead,
  three-valued, with unknown kept distinct from near-owner.

**What is still open is the part hardware cannot settle.** Passive
re-identification of a given tracker across time is cryptographically
foreclosed: the BLE address rotates and the Find My key rotates roughly
every 15 minutes, by design, specifically to defeat observers outside the
trust system. Apple's own stalking alerts work because an iPhone holds owner
keys and can query Apple's servers; no third-party passive listener can
replicate that on any adapter. An AirTag and an AirPods case also emit
identically-shaped `0x12` adverts, so they cannot be told apart.
- ⚠️ **Corrected 2026-12-21: the 15 minutes above is the NEAR-OWNER figure.** A
  separated tag changes its address and key once a day, around 04:00 local (the
  AirGuard paper, arXiv 2202.11813, section 4.1; adamcatley.com/AirTag.html).
  The shared standard requires 24 hours for the same reason, in as many words:
  so that others can tell the same tag has stayed near them (draft-01, 3.5.1).
  ⇒ The rotation window the next bullets are bounded by is about a day, not
  about 15 minutes. Within it a separated tag IS one MAC, one device row and one
  history. Nothing re-identifies it across that boundary, so the ceiling below
  stands.
- **Honest capability ceiling**: "an unfamiliar separated Find My emitter is
  in range, correlated within one rotation window", not "this specific
  AirTag is following you". Do not build heuristics that imply the latter,
  and do not describe the feature that way in the README.
- **Next arc**: follow-detection, a tracker that persists across locations
  versus an incidental one, bounded by that rotation window. Still wants the
  real-world capture corpus the stalking-heuristics entry describes.
- **Optional, low value**: a clean separated/paired ground-truth experiment
  (AirPods in a closed case, iPhone Bluetooth off via Settings rather than
  Control Centre, undisturbed 30 minutes). Two attempts on 2026-08-01 failed
 . The AirPods slept, and the phone's Bluetooth re-enabled itself 12 minutes
  in. The length-based rule does not depend on it; this would only raise
  confidence.

### ⭐ ble_odid is PROVEN ON AIR — measured 2026-09-13, no drone required

The bridge's ODID path was decoded end to end from a real over-the-air advert
on this hardware. Not a fixture, not a unit test: a spec-conformant ASTM F3411
legacy advert transmitted by one adapter and received by another.

    21:35:46  <hci0 adapter MAC, withheld>  rssi=-26  len=27  serial='LYNCEUSLOOPBACK01'
    service data 0000fffa-... = 0d0002124c594e434555534c...

⇒ Independently witnessed before the receive was trusted: nRF Connect on a
phone across the room showed `Service Data UUID: 0xFFFA`, `Adv. Interval
104 ms`, `Advertising type: Legacy`, payload `0x0D0002124C594E434555534C4F4F50
4241434B3031…` — the ASCII being `LYNCEUSLOOPBACK01`.

**What this closes.** The whole chain below Kismet: transmitter → BlueZ passive
AdvertisementMonitor with the SHIPPED 7-pattern set → `ble_odid.decode_serial`.
The CHANGELOG's *"`ble_odid` is tested against the ASTM spec, but no real drone
has been captured"* is now narrower — the decoder and the monitor pattern are
proven; only the drone itself is synthetic.

⛔ **What this does NOT close: D2.** D2 is about `kismet._DRONE_ID_PATHS`, and
Kismet is not installed on this box. This proves the BRIDGE path only.

⚠️ **It is a valid stand-in, and that is worth stating precisely**, because the
equivalent trick does NOT work for Find My. ODID is an open published standard,
so the question is "does our decoder parse a spec-conformant advert" — a
question about our code, which a conformant synthetic transmitter answers. The
Find My rotation question is about *Apple's proprietary rotation behaviour*, and
an emulator there only measures the emulator's firmware. ⇒ Do not generalise
this result into "we can emulate the AirTag too".

## 🪤 The capture characteristic this exposed — ONE callback per discovery

Measured, reproducibly:

    scan  40s, device uncached  -> 1 ODID advert decoded
    scan 130s, device cached    -> 0, while 73 other adverts arrived
    evict from BlueZ cache, scan 45s -> 1 again, immediately

The phone saw ~55 adverts in 8 seconds at 104 ms. The bridge saw one per
*discovery event*, not one per advert. Once BlueZ has the device cached it
emits `PropertiesChanged` only when something actually changes, and a fixed
transmitter at rock-steady RSSI changes nothing.

⇒ Other devices in the same scans produced 73 adverts from 3 devices, because
real phones move and their RSSI varies. **A perfectly static emitter is reported
once.** For a drone flying past — moving, varying RSSI, uncached — this is
likely fine, and that is a prediction rather than a measurement.

⛔ **Do not read advert COUNTS off this path as a rate.** Anything that counts
`ble_*` field sightings as a per-advert denominator is counting discovery
events. That includes shadow-mode denominators if they are ever fed from the
bridge.

## The rig defect this found, and it had corrupted three prior runs

`internal/tools/tx_odid_raw.py` powered adapters with `btmgmt --index N`,
deriving N from the `hciN` name. Measured: `--index 1` took down **hci0** while
transmitting from hci1 — reproducibly, three runs, with the index resolved
correctly from btmgmt's own output (`mgmt index : 1 (matches the name)`). The
receiving adapter was switched off for the whole measurement window and the
result read as "the advert is not radiating".

Fixed: power control now goes through `bluetoothctl select <BD address>`, which
has no index to be wrong about. Verified on hardware — only the target changes
state. The script also snapshots every adapter around each step and ABORTS
rather than transmitting blind if a controller it is not driving goes down.

⇒ [[a-never-successful-measurement-indicts-the-instrument]] three times in one
session. The control that finally separated "radio broken" from "filter wrong"
was an ACTIVE scan: 678 adverts where passive saw 0, on the same adapter.

### D2 — how to actually close it, written 2026-09-14 while the method was fresh

⭐ **No drone needed.** The bridge half was proven on air 2026-09-13 with a
synthetic transmitter; the same rig closes D2, which is the Kismet half. This is
the procedure, recorded because reconstructing it cost ~6 runs and a tool fix.

**Where:** the Parrot rig, NOT Pioneer. Pioneer has never had Kismet
(measured 2026-08-02 and again 2026-09-13: no binary, no `/etc/kismet`, zero
apt history). The rig is a Dell with an internal Intel controller; the TP-Link
UB500 is USB and moves between machines.

🪤 **FIRST, and this one will bite: `internal/` is gitignored.** The fixed
`internal/tools/tx_odid_raw.py` exists ONLY on Pioneer and will NOT arrive via
`git pull`. Copy it across by hand. Without the fix the transmitter powers off
the wrong controller and the capture window is silently wasted — that is exactly
what happened three times on 2026-09-13.

**Adapters:** two are needed. Kismet captures on one, the transmitter drives the
other. Internal Intel + TP-Link is exactly enough.

⛔ **Map by ADDRESS, never by `hciN`.** The numbering reshuffles on any USB
re-plug, and the index namespace does not agree with the name — `btmgmt
--index 1` was measured driving `hci0`. The tool now powers via
`bluetoothctl select <BD address>`, which has no index to be wrong about.

**The sequence:**

1. Transmit, and confirm it RADIATES before trusting any receiver:

       sudo python3 internal/tools/tx_odid_raw.py --tx <hci of the TP-Link> --hold 600

   The advert is `0x0D0002124C594E434555534C4F4F504241434B3031…`, serial
   `LYNCEUSLOOPBACK01`, service data UUID `0xFFFA`, ~104 ms, non-connectable.

2. ⛔ **Witness on a phone across the room** (nRF Connect / LightBlue) before
   believing a negative. Two co-located adapters saturate each other, and a
   dead receiver is indistinguishable from an advert that never went out. On
   2026-09-13 the phone is what made the result interpretable.

3. With Kismet running and a Bluetooth datasource configured, check what its
   record actually contains:

       KISMET_TOKEN=xxxx /path/to/venv/bin/python internal/tools/validate_kismet_ingest.py

4. The question D2 asks: does `uav.serialnumber` resolve on that record?
   `_DRONE_ID_PATHS` reads `("uav.device", "uav.serialnumber")` with a
   flattened fallback, verified against `phy_uav_drone.cc:128` /
   `phy_uav_drone.h:323` — but against Kismet's SOURCE, never against the wire.
   This step is the wire.

⚠️ **Kismet's UAV phy is a DECORATOR, not a device type** — it attaches
`uav.device` to a device already tracked by the Wi-Fi *or BTLE* phy. So BLE
Remote ID should surface, and that is the premise this test checks rather than
assumes.

⭐ **A side benefit worth having:** Kismet reads the HCI socket directly, below
BlueZ's D-Bus device layer. The bridge's one-callback-per-discovery behaviour
(measured 2026-09-13: 1 advert captured while a phone saw ~55 in 8s) does not
apply there. If Kismet reports every advert, that is a real difference between
the two capture paths and worth recording.

⚠️ **Wi-Fi Remote ID is a separate question.** Drones broadcast over both radios.
This procedure covers BLE only; the Wi-Fi half needs the Alfa adapter back in.

### D2 drone Remote-ID live field-path confirmation
The `drone_id_prefix` leading-substring matcher (v0.9.2) is correct but inert:
the live Kismet Remote-ID JSON field path (`kismet._DRONE_ID_PATHS`) is still an
unverified guess. No drone has been captured, so which path carries the serial
is unknown. `_DRONE_ID_PATHS` is unchanged until a live capture proves it.
- ⚠️ **HALF STALE — verified 2026-08-25.** The premise "still an unverified guess" is no longer
  true: `kismet.py:467` records the paths as **VERIFIED against Kismet's source, 2026-08-02**
  (`phy_uav_drone.cc:128`, `phy_uav_drone.h:323`), and the five paths it replaced do not exist in
  Kismet at all — so the matcher could never have fired before. ⇒ The SECOND of this entry's own
  two trigger conditions is already met.
  ⛔ What remains is only the first: no drone has been captured, so the mapping is confirmed
  against source rather than against the wire. That is a smaller claim than the entry made.
- **Trigger**: ~~a live drone Remote-ID capture on the rig, or~~ a confirmed Kismet
  field-path reference ✅ — a live capture would now only raise confidence.
- **Notes**: blocks nothing else. The matcher, capture coercion, and allowlist
  mirror are all in place and tested; this is the one runtime fact that can only
  come from real hardware. Likely confirmed alongside the BLE advertisement-
  payload bridge above.

## Case files name co-observers matched by generic watchlist prefixes (2026-12-12)

Found by a blind review (glm-5.4 finding 2, part 2) and confirmed in code:
`casefile/query.py:_resolve_co_observers` names a co-observed device in full when
`db.resolve_matched_watchlist_id(mac=...)` finds any row. That includes the ~17.8k generic
`mac_range` and `oui` rows that have `device_category=unknown` and whose rules ship commented
out. So with `co_observation.enabled: true`, a bystander's phone that matches a generic
manufacturer prefix can be named in a document meant for a third party. The bundle README
already says a named device is "one the watchlist SELECTED, not one individually verified",
so this is a design call, not a silent bug: name only matches reachable by an enabled rule, or
exclude `unknown`-category prefix rows. Needs Kev's decision. The capability is off by
default, and since 2026-12-12 a case file respects that.

## Blind review 2026-12-12: confirmed, not fixed in the first batch

Six blind reviews (claude-opus, claude-sonnet, codex, gemini-cli, glm-5.4, glm-5.4-skeptical) of v1.5.1.
Each item below was checked against main a15e503 and holds. The first batch fixed the crash,
the leaks, the bypasses, the lost-alert retry and the other higher items; these remain.

- **A second writer can send an in-flight alert again** (codex). The claim CAS increments
  attempts before the send, so the BLE bridge and the poller can each win a claim on the same
  row within one send window. Worst case: a duplicate push. Needs a claim lease (a column, so a
  migration).
- **ntfy sends are synchronous in the poll tick** (codex). With a 10 s timeout, a batch of new
  hits during an ntfy outage delays the tick by N × 10 s. The retry sweep stops at its first
  failure; the first-send path does not.
- **Unauthenticated `/healthz.json` names suppressed vendors and categories and inert or snoozed
  pattern types** (glm 11.1), which maps detection blind spots. `app.py` around line 2250.
- **The soft-allowlist override path re-runs every rule** (opus), so `new_non_randomized_device`
  also fires for a device whose soft match was overridden. `poller.py` around line 830.
- **The web wizard's `POST /apply` builds the config without `previous_heartbeat`** (glm 9.2),
  unlike review and preview: `setup/web/review.py:204`. On `--web --reconfigure` it can write
  `heartbeat_enabled: false` over `true`. Items 9.1, 9.3 and 9.4 are not checked.
- **The Argus import commits twice per row** (glm 13.1), watchlist then metadata, so it is slow
  on SD cards and not atomic per row.
- **`import fcntl` at the top level of `allowlist.py`** (glm 14) breaks Windows dev, which
  `docs/WINDOWS_DEV.md` documents.
- **`--purge` leaves `/var/log/lynceus` and the `/opt/lynceus` directory** (glm 12.3).
- **`systemd/lynceus.service` has no `SupplementaryGroups=bluetooth`** (glm 12.5). Plausible
  D-Bus denial for the BLE bridge under system scope. Not run. Matters for home presence.
- **Migrations:** the column-loss check runs after `executescript` has committed, and the two
  daemons can migrate concurrently on upgrade (glm 5.3, 5.4).
- **The CSRF cookie parser doesn't strip quotes like the session parser does** (opus). It
  fails closed.
- **Doc drift:** ~~the README badge and status say v1.2.0 (the package is 1.5.1)~~ Done
  2026-12-15, main a8bde2b (#309); ~~the `auth.py`
  docstring says 42 routes (there are 45); the `rules.yaml` header omits `ble_device_class`;
  `rules.yaml` still says "63 rows"~~ Done 2026-12-17 (docs/backlog-1609-drift; the header also
  lacked `watchful_recurrence`); placeholder rules (`DE:AD:BE:EF:00:01`, rogue SSIDs) ship
  enabled (opus, sonnet).

Not checked, so not claimed either way: glm 5.1, 9.1, 9.3, 9.4, 11.2, 12.2, 12.4, 13.2, 13.3 and the
"minutiae" in 14; glm-skeptical 10, 13, 15, 16 and 17 to 20.

## Cold review 2026-12-12 (main a15e503): confirmed or checked, not fixed

Two reviews (opus-brief, glm-brief). Fixed in the same branch: the setup token in the URL, the
split CSRF comment, BLE `is_randomized`, `/watchlist.csv` formula cells, non-http `source_url`
links, the RSSI history order and the co-observer `over_cap` count.

- **The BLE bridge skips `min_rssi` and the `kismet_sources` filter** (glm 7). Both run only in
  `poll_once` (`poller.py` around line 2243); the bridge calls `process_observation` directly
  (`bridges/ble.py` around line 448). `ble_bridge_checks.py` warns that `kismet_sources` will drop
  bridge observations, which it does not. Turning the source gate on changes live BLE behaviour
  for anyone relying on the skip, and home presence needs an RSSI floor on this same path, so
  design them together.
- **Checked, no change:** the poller's 52 `except Exception` blocks all log or fall back on
  purpose (display-only suffixes, the banner flush); the setup wizard's `_is_exempt` has no
  dot-segment guard, but a client resolves `..` before sending and an encoded `%2e%2e` reaches only
  `StaticFiles`, which returns 404.

Not checked, so not claimed either way: glm 2 (`redact.py:199` skips non-`lynceus.yaml` names),
glm 10 (unlocked reads on the shared connection; blocking calls in async handlers and the BLE
loop), glm 11 (connection state after a failed migration rollback), glm 12 (shadow-counter
read-modify-write, `allowlist_ui.yaml` re-parse per tick, case-file N+1, missing composite
indexes), and the `deploy/` versus `systemd/` unit drift.

## Cold review 2026-12-12, third pass (glm-cold): not fixed

Fixed in the same branch: the DB chown following symlinks, the `--from-github` size limit and
ref check, scrypt on the event loop, and `lynceus-ui-passwd` on `--system`. Already fixed by
#300: `/opt/lynceus` ownership, URL fields in redaction, the CSV guard, hyphenated MACs.

- **`bootstrap_kismet` installs Kismet's apt key without a pinned fingerprint**
  (`cli/bootstrap_kismet.py`, `_download_kismet_gpg_key`). It fetches over HTTPS from
  kismetwireless.net, the method Kismet documents. Pinning needs the fingerprint from a source
  independent of that URL; a wrong pin breaks every install.
- **Checked, no change:** `_atomic_write` has no `O_NOFOLLOW`. On `--system` its targets
  sit in the root-owned `/etc/lynceus`; in user scope they are the invoking user's own files, and
  `--output` writes where the operator points it; `redact_yaml_config` skips names other than `lynceus.yaml`, but its
  only caller passes the archive's fixed key, so a renamed config is still redacted.

## Audit 2026-12-12 (audit-2): not fixed

Fixed in the same branch: the BLE address buffer cap, `nosniff` and `Referrer-Policy` on the web
UI, literal matching in the search boxes, no redirects for Kismet and ntfy, and `GET /cancel`.
Already fixed: the DB chown and `--from-github` limits (this branch), `/opt/lynceus` ownership and
the ntfy non-ASCII crash (#300), `?token=` in the Referer (#301).

- **Most reads on the shared sqlite3 connection take no lock** (`db.py`, e.g. `iter_watchlist_filtered`).
  Writes and a few reads (`_count_matching`, `list_retryable_alerts`) take `self._lock`. Python's sqlite3 here is serialized (`threadsafety` 3), so no crash;
  a read can see another thread's uncommitted unit. Fix with thread-local connections in WAL mode.
- **`KismetClient.get_devices_since` has no payload or record ceiling.** A broken or hostile Kismet
  can make the daemon parse an unbounded response.
- **`sightings_retention_days` defaults to `None`** (`config.py`): sightings grow forever unless
  the operator sets it. A default changes what existing installs keep. Kev's call.
- **`systemd/lynceus.service` has no `MemoryMax`/`CPUQuota`**; `deploy/lynceus.service` has them.
  Part of the `systemd/` versus `deploy/` drift above. Kev's call on the values.
- **The Argus import does not verify a checksum or signature.** The size cap and ref check landed;
  Argus publishes no checksum to verify against yet.
- **GitHub Actions are pinned by tag (`@v4`, `@v7`), not by commit SHA.** Kev's call.
- **Checked, no change:** `/static/../<route>` matches the wizard's static exemption, but
  the router then answers 404; no wizard route is reached without the token.

## Codex cold review 2026-12-13: not fixed

Fixed in the same branch: a total deadline on each ntfy send.

- **Alert delivery still runs on the poll path.** Each send now stops at its 10 s deadline, but a
  tick with many alerts against a dead ntfy server waits up to 10 s per alert. Moving delivery to
  its own worker is a design change. Kev's call.
- **Two operator notices ignore a failed send** (`poller.py`): the allowlist-failed-to-load notice
  and the "Kismet reachable again" notice. The recovery path logs "sent recovery notification"
  whatever `send` returned, then clears its state, so a failed recovery notice is never retried.
  Predates this branch.
- **`--reconfigure` repoints a relocated DB or allowlist at the defaults.** Already registered:
  Finding 36, decision 8 under "Reserved for Kev" in `docs/AUDIT_REGISTER.md`.
- **Checked, already handled:** the plain-HTTP remote UI warns at start and is documented in
  `docs/DEPLOYMENT.md`; the narrow default rule coverage is stated in the README and flagged
  on `/settings`.

## OpenSSF Scorecard, 2026-12-13: not fixed

Scorecard itself has not been run on this repo yet: the container run needs a GitHub token, and
the public API has no entry for it. These come from checking the repo against Scorecard's checks.
Done on this branch: every action pinned to a commit SHA, and CodeQL's write scope moved to its job.
Already in place: `SECURITY.md`, Dependabot for pip and Actions, CodeQL, read-only default
`permissions:` in every workflow, no `pull_request_target`, no tracked binaries.

- ~~**`pip install` steps in CI are not hash-pinned.**~~ Done 2026-12-14: hashed lock files in
  `.github/requirements/`. The weekly drift and audit installs stay fresh on purpose
  (`# pin-exempt:`), so Scorecard will still count those two.
- ~~**Releases are not signed.**~~ Done 2026-12-14: the release job attests build provenance and
  attaches the in-toto bundle; PyPI uploads carry PEP 740 attestations.
- ~~**No fuzzing.**~~ Done 2026-12-14: atheris targets in `fuzz/` for the Kismet, BLE and Argus
  parsers, run on every PR by ClusterFuzzLite (`cflite_pr.yml`). First local runs (2-3 minutes
  each, 9.6M / 2.2M / 0.4M inputs) found nothing.
- **CII Best Practices badge**: a self-assessment form on bestpractices.dev. Kev's call.
- **GitHub settings, Kev's to change, not code:** branch protection on `main` (require PRs, status
  checks, no force-push), which also feeds Scorecard's Code-Review check. With one maintainer,
  Code-Review stays low unless PRs get a second approver.

## Settings page overflows on a phone (2026-12-21)

- **`/settings` is 157 px wider than a 390 px screen**, so it scrolls sideways. The Kismet
  connection card causes it (`dd` and `code` that do not wrap). Measured the same on `main` at
  `57d03dd`, so it predates GPS with every sighting.

## Full export and GPS with every sighting (2026-12-21)

- **Does Kismet ever put the device's own position in `kismet.common.location.last`?** A drone that
  broadcasts its position might. If so, that position would be stored and labelled as the
  scanner's. Unmeasured; check on a rig with a Remote ID drone before relying on one of those rows.
- **`/export.zip` holds the web UI's database lock while it builds.** 4 to 9 seconds at the row cap on
  a desktop, unmeasured on a Pi. Other pages wait; the daemon does not.
- **`lynceus-export-case` on a database it cannot write ends in a traceback**, and its `--force` still
  replaces any folder of the same name that holds a `manifest.json`. `lynceus-export-all` handles both.
- **The settings page shows a future-dated position as the newest** without the clock warning that the
  exports give.

## Home presence (2026-12-20): measured on hardware, not yet

- **Kismet `dot11.device.last_bssid` is unconfirmed on a live capture.** Home networks on
  `/presence` depend on it. The page says whether Kismet has ever reported it
  (`poller_state.presence_bssid_last_ts`). Check on a rig: if it never fills, drop the home
  networks field or find the right path.
- **BLE door-distance separation is unmeasured** (design task 1b: house quiet, phone at front
  door, phone at back door, 10 minutes each, Pi 5 rig). BLE stays off by default until it is.
- **The presence page has no wireframe sign-off.** Built straight into the existing Pico layout;
  Kev to look at it and say what to change.
- **The walk test ignores home networks.** A device connected to one of your listed home
  networks still shows "would alert" there, though the live rule skips it. The devices table
  does not store the joined network, so the walk test cannot tell. Fix if home networks prove
  useful on a rig (the item above): store the last joined network per device, or drop the label
  for such devices.

## Item trackers beyond Apple (2026-12-21): what still needs a radio

`lynceus.ble_trackers` decodes Samsung SmartTag, Google Find Hub, the shared Apple and Google
standard (DULT), Tile and Chipolo from published formats. The SmartTag decoder reads frames
captured from a real tag (arXiv 2210.14702, appendix C.5.1) and the shared-standard one reads two
real second-generation AirTags (FindMy.py issue 272). **None of it has been received by this
project's own scanner.**

- **Hold a real tag near the scanner and watch the class.** A SmartTag should read
  `smarttag_connected`, then `smarttag` when its phone leaves, then `smarttag_separated` 15 minutes
  later, each on a new address and so a new device row. A Google tag (Moto Tag, or Chipolo or Pebblebee on Google's network) reads `find_hub`, and
  `find_hub_separated` only once Google's network asks it to. Do the SmartTag first: the scan
  delivers it only if its Flags byte is one the monitor holds, and the `0x04` we rely on comes from
  one drawn figure (arXiv 2602.07656, figure 8c), not a capture. The next panel of that figure
  labels Tile's frame `FD5A`, which is wrong, so it deserves the doubt.
- **A shared-standard tag that leaves out Flags is not heard.** The standard makes Flags optional and
  the second-generation AirTag omits it. That tag should still be caught when separated, because one
  was recorded sending Apple's own frame too (FindMy.py pull request 287, one tag, not merged). A tag
  from another maker that sent only the standard's frame, without Flags, would be missed, and all
  seven scan patterns are taken. We know of none on sale. Pinned by
  `test_a_shared_standard_advert_without_flags_is_not_delivered`.
- **An AirTag 2 at home can read as separated.** Near its owner it alternates between the standard's
  near-owner frame and Apple's 25-byte form (FindMy.py issue 272: two tags, firmware 3.0.49, 15
  minutes to over an hour at a time). `ble_continuity` reads that form as separated, so
  `apple_find_my` can alert on a tag whose owner is in the room. The address changes between the two,
  so nothing in the advert links them. A later report on one tag disagrees and says the near-owner
  frame is all it sends there (FindMy.py pull request 287). Neither has been reproduced here.
  Recording an AirTag 2 beside its owner's phone with `btmon` for several hours would settle it. The
  scanner cannot: it does not hear the near-owner frame, which carries no Flags.
- **A Google tag at home can be flagged as separated.** GoogleFindMy-HA issue 210 logs two Moto Tags
  at home with the owner's phone going into the mode eight times in three days, for 38 seconds to 3.5
  hours. The alert says "flagged as away from its owner" for that reason. If it proves noisy on a
  rig, asking for two sightings some minutes apart would drop the short ones.
- **A SmartTag alerts again about every 15 minutes.** Dedup is per `(rule_name, mac)` and a lost
  SmartTag keeps changing address. The privacy id could join the repeats up once a tag has been lost
  for more than a day, because it then holds for a day. Before that only the aging counter is left,
  and it is a clock every SmartTag shares (arXiv 2210.14702, section 3.3), so a match is a guess, as
  it is in AirGuard. Either means keeping something derived from the payload, which the bridge
  promises not to do, so it is a decision before it is a patch.
- **A snooze cannot cover one tracker rule.** `rule_type_snoozes` is keyed on the rule type, and the
  four tracker rules share `ble_device_class`, so quietening a SmartTag that keeps alerting silences
  AirTags for as long as it lasts. `/settings` and the snooze form now say so. The fix is a snooze keyed
  on the rule's name, which needs a migration.
- **Do not use Find My's device-type bits to quieten `apple_find_my`.** Bits 4 and 5 of the status
  byte say Apple device, AirTag, accessory or AirPods, and Kismet drops the first group because
  switched-off iPhones send the same frame. OpenHaystack's firmware sends `0x00` there
  (`openhaystack_main.c` line 32), so a home-made tag calls itself an Apple device. Useful in an
  alert's wording. Never a reason to suppress one.
- **Google's 32-byte form needs extended advertising and BlueZ 5.76.** A receiver that hears only
  legacy adverts never gets it, and older BlueZ drops service data longer than 27 bytes for a 16-bit
  UUID (raised in commit `f40c5857d`), so the tag arrives with no class. The one product found
  documented as using it is a pair of headphones.
- **About 70 lines of tests still call `fd5a` an AirTag** in constant and rule names
  (`_AIRTAG_UUID` in `test_rules.py` and `test_db.py`, `airtag_detected` in the integration fixture).
  They use it as a sample value and pass either way. Left alone to keep the correction readable;
  worth a rename on its own, so the tests stop repeating the mistake.
- **Kismet decodes trackers itself now.** Release 2026-10-R1 (2026-10-29, PRs 679 and 681) puts them
  under `btle.device.tracker`, from its Linux Bluetooth source as well as from a BTLE sniffer, so a
  Kismet-only install could alert on trackers without the bridge. Needs the same live field-path check
  as D2. That source now sends service UUIDs, service data and manufacturer data too, so the places
  here that say Kismet hands over no advertisement payload are true of older releases only.

## Found while reviewing the tracker change (2026-12-22), older than it, not fixed

Each was reproduced on `main` at `b6ddcc1` as well.

- ⛔ **The browser wizard can turn the bridge on and leave no rule that alerts.** Answer Yes to the
  bridge and leave Argus-backed alerting unticked, which is its default, and no `rules.yaml` is written
  (`setup/web/review.py` sets `rules_path` only when a delegated rule type was picked). The terminal
  wizard writes the tracker rules for the same answers. Setting `rules_path` whenever the bridge is on
  would do it, but only where the config has none: on `--reconfigure` it would swap the operator's own
  file for a new one, as ticking an Argus type there already does.
- **`lynceus-setup --reconfigure` can announce rules the daemon does not load.** With a `rules_path` of
  the operator's own in `lynceus.yaml`, it writes the default `rules.yaml`, lists its rules as active,
  and leaves `rules_path` pointing at the other file. It should check that file instead.
- **A rules file that is a bare list ends in a traceback**, from the daemon and from
  `lynceus-validate`: `Ruleset(**list)`. So does one that is not UTF-8. Both should be reported as
  errors in the file.
- **The alert-storm warning ignores `shadow: true`.** An `argus_ble_manufacturer_id` rule kept in
  shadow mode to measure it cannot alert, and `/settings` says to disable it.
- **Cancelling the terminal wizard at the alerting question prints "no changes written"** after
  `lynceus.yaml` has been written with the bridge on.
- **A rule whose description holds a JSON-style emoji escape can never alert.** `"\ud83d\udea8"` in YAML
  loads as two halves that cannot be written to the database. The rule validates, and every hit fails
  with a log line. Join the pair at load, and refuse half of one.

## BlueZ, read at the source (2026-12-21)

- ⭐ **Why eight scan patterns capture nothing.** BlueZ before 5.88 holds the length of the command
  that installs them in one byte: `uint8_t cp_len`, in `merged_pattern_send_add_pattern`,
  `src/adv_monitor.c`. Seven patterns make 239 bytes. Eight make 273, which wraps to 17, the kernel
  refuses a command that short, no monitor is installed, and bleak only logs BlueZ's `Release()` call
  at debug level. Fixed upstream in commit `5cf94aca` (2026-08-13), first released in 5.88. Public as GHSA-hhgc-hfgf-8m4x. ⇒ The
  2026-08-03 measurement was right, and the ceiling belongs to the installed BlueZ, not to the radio.
  - ⛔ **Below 5.88 the eighth pattern also writes past the end of that 17-byte buffer inside
    `bluetoothd`.** Arm B of `scripts/measure_ble_patterns.py` does exactly that, on purpose. The
    script now refuses unless told otherwise.
  - Two ways to get an eighth slot. Require BlueZ 5.88, where the kernel's own figure is 16. Or run a
    second monitor: bleak gives every scanner its own monitor path, so two scanners on one adapter
    should each get seven. That is read from source and has not been run. bleak also calls every
    callback for every advert, so only one of the two should have one.
- ⛔ **Drone Remote ID may be unheard on an adapter without hardware filtering.** The pattern is
  `fa ff 0d` at position 0 of the service data. An adapter that filters in hardware compares the raw
  element, UUID first, and it matches. Without that, BlueZ compares in software against service data it
  has already taken the UUID off (`match_service`, `src/shared/ad.c`, the same in 5.72 and 5.88), so
  the data starts at `0d` and the pattern can never match. The 2026-09-13 on-air proof shows it works
  on that rig's adapter and says nothing about others. Read from source, not measured.
  - To check a host: `bluetoothd` logs `Adv Monitor Manager created with supported features:..., enabled
    features:...` when it starts.
  - `0d` at position 0 is the pattern the software matcher needs. It is an eighth, so it waits on the
    item above.
