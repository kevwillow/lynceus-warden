# lw1222 plan

**Status: DONE**

| Task | Verdict | Wave |
|---|---|---|
| T1 crash-safe alerts | open | 1 |
| T4 web UI input limits (PRIVATE) | open, one part PARKED | 1 |
| T6a build requirement | open | 1 |
| T2 Bluetooth bridge keeps what it heard | open | 2 |
| T7 Kismet bootstrap (key part PRIVATE) | open | 2 |
| T9 `lynceus-export-case` | open | 2 |
| T3 two upgraders at once | open | 3 |
| T5 settings page on a phone | open, wider than the brief says | 3 |
| T8 uninstall and manual install (ownership part PRIVATE) | open | 3 |
| T11 Kismet reply size | open, one part PARKED | 3 (was 4) |
| T6b seed rows | open | 4 (was 1) |
| T10 poller fixes (part c PRIVATE) | open | 4 |

## Setup

- Model: `claude-opus-5-6`
- Base commit: `0b0594fc994980d16927add1d4b05cb72ca53035`. `origin/main` was the same commit when the run started.
- Run branch: `claude/lw1222-main` created at that commit, with no commits added.
- Skills in `~/.claude/skills`: audit-for-gaps, bug-hunt, debug-this, dispatch-a-role, kev-voice, kiss, kiss-debug, kiss-plan, kiss-review, prove-a-guard, red-team-a-subsystem, session-start-hook, synced, turn-economy, verify-work-landed
- Python: 3.11.18, 3.12.3, 3.13.18 (`python3` is 3.13.18)
- Browser: Chromium and Playwright are pre-installed on the machine (`/opt/pw-browsers`, build 1243).
- Runs as root: yes (uid 0). 4 CPUs.

## Baseline at `0b0594f`

Python 3.12.3, venv outside the repo, installed from the hashed lock file. The suite ran from the repo root as four file groups in parallel, each with its own `--basetemp`. The longest took 3 min 21 s.

| Check | Result |
|---|---|
| `pytest -q`, all 277 test files | **2 failed, 5900 passed, 6 skipped, 64 deselected** |
| `ruff check .` | All checks passed |
| `python scripts/check_identifier_hygiene.py` | OK. It refuses a shallow clone: run `git fetch --unshallow origin` first |

Failures, both because the machine runs as root (expected):

- `tests/test_setup_wizard.py::test_main_refuses_existing_config_without_reconfigure`
- `tests/test_setup_wizard.py::test_main_returns_zero_on_full_skip_probes_run`

Skips:

- `tests/test_install_sh.py:232` and `:283`: the runner is root
- `tests/test_forms_submit_their_own_defaults.py:204`, twice: `/watchful` and `/probes` have no select box to probe
- `tests/test_watchlist_literal_stems.py:131`: no system dictionary
- `tests/test_import_argus.py:3472`: no live Argus CSV

Nothing new. `test_apply_stream_reports_a_cancelled_apply_instead_of_going_silent` passed. The 64 deselected are the `diagnostic`, `browser` and `install` markers.

## Specs

Every task's done-when also includes: the test was written first and seen failing; the full suite shows no failures beyond the baseline above; `ruff check .` and `python scripts/check_identifier_hygiene.py` pass. New test names below are suggestions.

### T1. Alerts are not lost after a crash or a long lock

**Verdict: open.** All three parts reproduce at `0b0594f` with the review's own scripts: 16 of 40 kills left a first-seen device stored with no alert (`r1b.py`), and 9 of 25 kills left an alert that is never pushed (`r3.py`). Part (c) was confirmed by reading: `capture_evidence` runs in its own transaction after the alert, and the retry arm in `process_observation` skips it.

**Goal.** A process that dies or loses a lock between two writes ends, after a restart, with one alert, its evidence and a push.

**Files.** `src/lynceus/poller.py` (`process_observation`, `retry_undelivered_alerts`), `src/lynceus/db.py` (`upsert_device`, `add_alert`, `add_alert_if_none_since`, `list_retryable_alerts`), `src/lynceus/evidence.py` (`capture_evidence`), `docs/NTFY_SETUP.md` if the retry wording changes, new `tests/test_alert_survives_a_crash.py`.

**Recommended design.** (a) and (b) were tried in a throwaway copy. Lost first-seen alerts went from 16 of 40 to 0 of 80, and never-pushed alerts from 9 of 25 to 0 of 25. The 40 closest test files stayed green, apart from one signature check that the rough prototype broke.

- (a) When `upsert_device` inserts a NEW device, write a `poller_state` row `first_seen_owed:<mac>` in the same transaction. A device counts as new when it has no row or is still owed. Remove the marker when `process_observation` returns normally, on every return path (allowlist, watchful snooze, end), and keep it when it raises. No migration.
- For a device that is only new because of the marker, look for an earlier alert since the device's `first_seen`, not just the dedup window. Without that, a restart after more than `alert_dedup_window_seconds`, or a window of 0, alerts twice.
- Don't move the device write behind rule evaluation. A record that always fails evaluation is stored today, and would then be lost once the watermark gives up.
- (b) Alert rows at 0 attempts that already existed when the poller process started have no living owner, because only the poller process writes alerts. Record the highest alert id at start-up and let the sweep take 0-attempt rows up to it. This is safer than an age: `ts` is the START of the tick or flush, so a row written seconds ago can look minutes old.
- If the attempt counter could not be written (lock) and the send then fails, count the attempt again after the send. Otherwise the row stays at 0 until the next restart.
- (c) Build the evidence row first (pure Python, may fail, never costs the alert), then insert it in the same transaction as the alert. A failed evidence insert must still leave the alert saved. Keep `capture_evidence` working for its existing callers in tests.

**Shared behaviour.**

- `process_observation` is called by the poll loop and the BLE bridge. Its signature stays as it is: `clock_trusted` is required and a test checks that.
- `record_alert_notify_attempt` stays the only claim to send. The order stays: row, attempt, send, stamp.
- New: the `first_seen_owed:` prefix in `poller_state`. It holds a MAC, so check the redaction, config export and reset code, and mention it if any of them lists `poller_state`.
- T2 relies on (b): a row saved with 0 attempts is pushed after a restart.
- T3 and T10 edit other functions in `db.py`.

**Limits to state, not to fix.**

- A kill after ntfy accepted the message but before the row is stamped still pushes twice. This was seen once in 25 kills. "Exactly one push" holds only for a kill between database writes.
- The sweep ignores alerts older than an hour (`_RETRY_SWEEP_MAX_AGE_SECONDS`), so after a longer outage they stay visible as undelivered but aren't pushed. See Parked.

**Out of scope.** The claim lease, watchful escalations, the shadow counters, a new migration.

**Done when.**

1. A process killed after the device write, after the alert write, and after the evidence write, then restarted with Kismet reporting the same device, has exactly one alert, one push and one evidence row. Kill at fixed points (a patched method that exits the child), not at random times.
2. The same with an exception instead of a kill, and with a second process holding the lock for 6 s.
3. (1) also holds with the restart two hours later (one alert row) and with `alert_dedup_window_seconds: 0`.
4. A live 0-attempt row in the running process is not picked up by the sweep, even when its `ts` is 10 minutes old.
5. Two rules of type `new_non_randomized_device` each still fire once.
6. No `first_seen_owed:` rows are left after a clean tick, including for allowlisted and snoozed devices.

**Tests to run.** The new file; `tests/test_*notify*.py`, `test_poller*.py`, `test_poller_retry_sweep.py`, `test_alert_dedup_two_writers.py`, `test_escalation_two_writers.py`, `test_evidence.py`, `test_clock_jumps.py`, `test_db_cross_process_locking.py`, `test_ble_bridge_*.py`; then the full suite.

**Risk.** Medium: the main alert path. A mistake here means missed or doubled alerts.

### T4. Web UI input limits (PRIVATE)

**Verdict: open, one part PARKED.** Details are in the owner's message only.

**Files.** `src/lynceus/webui/app.py`, `src/lynceus/webui/csrf.py`, new `tests/test_webui_input_limits.py`. `src/lynceus/webui/server.py` only if the owner settles the parked part.

**Tests to run.** The new file; `tests/test_csrf.py`, `test_webui.py`, `test_webui_auth.py`, `test_allowlist*.py`, `test_webui_allowlist_silences_row.py`; then the full suite.

**Risk.** HIGH: it touches the sign-in page. Commit messages and test names stay neutral.

### T6. Small build and seed fixes

**Verdict: open.** `pyproject.toml` still says `setuptools>=84.0.0`. With metadata saving forced to fail, `seed_from_yaml` left 1 watchlist row and 0 metadata rows.

**Split it.** T6a is ready now. T6b should wait for T3, because both need `add_watchlist` to work inside a caller's transaction.

**T6a (wave 1).** Files: `pyproject.toml`. Change the build requirement to `setuptools>=84.1.0`. A wheel builds with it (checked in a clone). The lock files under `.github/requirements/` don't change: none of the three contains `setuptools`, because pip reads the build requirement in its own isolated environment. There is no unit test worth writing for one version number; the wheel build and `tests/test_packaging.py` are the check.

**T6b (wave 4, after T3).** Files: `src/lynceus/cli/seed_watchlist.py`, `tests/test_seed_watchlist.py`, `tests/test_seed_metadata.py` if needed.

- Goal: a seeded row and its metadata are saved together or not at all.
- Use one `db.unit()` per entry, with the connection-taking insert that T3 adds and a metadata write on the same connection, as `_save_metadata` in `cli/import_argus.py` does. `Database.add_watchlist` and `Database.upsert_metadata` can't be called inside `unit()`: they commit by themselves and it refuses them.
- Don't write a second watchlist INSERT in this file. Two earlier copies drifted and stored rows that could never match; the comments there say so.
- Keep: a reseed with unchanged metadata doesn't touch `updated_at`; an existing row keeps its severity; an entry `add_watchlist` refuses is skipped, not fatal.
- Done when: a forced metadata failure leaves no row for a new entry and leaves an existing row unchanged; the next seed run then saves both.

**Shared behaviour.** T6a: none. T6b: relies on T3's new helper and on `_save_metadata`.

**Tests to run.** `tests/test_packaging.py`, `test_seed*.py`, `test_import_argus.py`; `python -m build --wheel`; then the full suite.

**Risk.** Low.

### Wave 1 overlaps

T1, T4 and T6a share no file and no function. All three can start now.

### T2. The Bluetooth bridge keeps what it heard

**Verdict: open.** Reproduced at `0b0594f`: a 6 s lock stored 0 of 1 heard device (`r2.py`), and stopping with a hanging ntfy stored 2 of 6 (`r12.py`).

**Goal.** A locked database or a hanging ntfy at stop time doesn't lose a device the bridge already heard.

**Files.** `src/lynceus/bridges/ble.py` (`_flush`, `_BufferEntry`), `src/lynceus/poller.py` (only `BLE_BRIDGE_JOIN_TIMEOUT_SECONDS` and its comment), new `tests/test_ble_bridge_keeps_failed_entries.py`.

**Recommended design.** A throwaway version of this stored the device after the 6 s lock, and 6 of 6 at stop.

- (a) When `process_observation` raises, put the entry back in `self._buffer` with a try count, and give up after 3 windows with an ERROR naming how many devices were lost. `_flush` runs on the event loop, so no advert arrives while it works. Entries put back count towards `MAX_BUFFERED_ADDRESSES`. A new advert for the same address merges into the entry as usual, and the count goes away when the entry is stored.
- After a "database is locked" failure, put the rest of the window back untried. Each try waits up to 5 s, so 100 devices could otherwise block the loop for minutes.
- The final flush has no next window. If an entry fails there, log how many were lost.
- (b) Give `process_observation` a small notifier wrapper whose `send` returns False without calling ntfy once `_stop_requested` is set. The alert is then stored with one attempt used, and the retry sweep that exists today pushes it after a restart. `process_observation` doesn't change, and it also covers a device with several alerts that is halfway through.
- Raise `BLE_BRIDGE_JOIN_TIMEOUT_SECONDS` from 10 to 20. A send already in progress can take ntfy's full 10 s, and the tests finished at 9.5 s, which leaves almost no margin. The units set no `TimeoutStopSec`, so systemd's default applies; check that 20 s fits within it.

**Shared behaviour.** Relies on `process_observation` raising when a write fails, and on `retry_undelivered_alerts`. A retried entry may store a second sighting, which the poll loop already accepts. With T1 in place, a first-seen alert survives the retry too.

**Limit to state.** If the service is started again more than an hour later, the alert stays undelivered (see Parked).

**Out of scope.** The poll loop's own stop path, scanner restarts, `process_observation`.

**Done when.** A 6 s lock loses no device; stopping with a hanging ntfy stores 6 of 6 and the alerts are pushed after a restart; the buffer never passes the cap with entries put back; an entry that always fails is dropped after 3 windows with an ERROR; a normal stop still sends nothing twice.

**Tests to run.** The new file; `tests/test_ble_bridge_*.py`, `test_poller_ble_bridge.py`, `test_heartbeat_sees_ble_bridge.py`, `test_poller_retry_sweep.py`; then the full suite.

**Risk.** Medium.

### T3. Two services can upgrade the database at once

**Verdict: open.** 10 simultaneous starts from each schema on `0b0594f` lost an index or column in 5 (v10), 5 (v13), 4 (v19), 4 (v20) and 0 (v28). A NEW install lost `idx_watchlist_pattern_type_pattern` once in 10, which the review didn't see. `add_watchlist` stored 5 of 300 patterns twice (`r8.py`).

**Goal.** One process upgrades, the other waits, and the schema is whole. `add_watchlist` checks and inserts in one step.

**Files.** `src/lynceus/db.py` (`__init__`, `_apply_migrations`, `add_watchlist`), new `tests/test_two_upgraders.py`.

**Recommended design.** A throwaway version gave 20 of 20 whole databases from each of schemas 10, 13, 19, 20, 28 and from no database at all.

- Read the applied list. If nothing is pending, return without a lock, so a normal start doesn't change. Otherwise take an exclusive `fcntl.flock` on the FOLDER that holds the database (`os.open(dir, O_RDONLY)`, real path), read the applied list AGAIN, run the migrations, and close the descriptor in `finally`.
- Locking the folder leaves no lock file and no ownership problem between root and `lynceus`. The kernel drops the lock when a process dies, so a crashed upgrader can't leave it stuck.
- Never open and close the database file itself to lock it. Closing any descriptor of that file drops SQLite's own locks in the process.
- While waiting, log one line that says another Lynceus process is upgrading the database. Don't give up after a few seconds: a table rebuild on an SD card can take minutes.
- `:memory:` takes no lock. Without `fcntl` (Windows), carry on as today, as `allowlist.py` does for its import.
- With only this change, 5 of 20 new installs still had one process fail with "database is locked" and start fine on the next try. `__init__` sets `busy_timeout` AFTER `journal_mode = WAL`. Set it first, then measure again.
- `add_watchlist`: move the check and the INSERT into a helper that takes a connection, and call it inside `self.unit()`. Validation stays before it. Correct the docstring sentence that says concurrent writes don't matter.

**Shared behaviour.**

- Every program that opens a database runs this code: daemon, bridge, web UI, all CLIs.
- `add_watchlist` keeps its return value `(id, inserted)`, its errors, and its rule that an existing severity is left alone. It can no longer be called inside an open `transaction()` or `unit()`; check the callers.
- T6b uses the new helper.
- `_assert_no_columns_lost` and the migration files don't change.

**Out of scope.** New migrations, a UNIQUE constraint, `rollback_to`, repairing databases that are already damaged.

**Done when.** `r7.py` from the review, extended with a new install, loses nothing in 20 of 20 for each of 10, 13, 19, 20 and 28; a process killed while it holds the lock doesn't block the next one; opening an up-to-date database works while another process holds the folder lock; two processes adding the same 300 patterns store 300 rows. Keep the test in the suite to a few runs with a forced overlap (a slow migration step), so it neither flakes nor takes minutes.

**Tests to run.** The new file; `tests/test_db*.py`, `test_migration_*.py`, `test_fresh_install.py`, `test_packaging.py`, `test_seed*.py`, `test_ui_watchlist*.py`, `test_import_argus.py`; then the full suite.

**Risk.** HIGH: migrations. A mistake can stop every program from starting.

### T5. Settings page fits a phone

**Verdict: open, and wider than described.** Measured in Chromium at 390 px. With Kismet unreachable the page is 622 px wide, because of the long error text in the Kismet card. With Kismet reachable it's still 521 px, because of the file paths in the "system info" and "severity overrides" cards. All of them use `.metadata-grid`.

**Goal.** `/settings` doesn't scroll sideways at 390 px.

**Files.** `src/lynceus/webui/static/lynceus.css`, `tests/test_browser_ui.py`. `settings.html` doesn't need to change, which also stays clear of #314.

**Recommended design.** In `.metadata-grid`, use `grid-template-columns: max-content minmax(0, 1fr)`, and add `overflow-wrap: anywhere` to `.metadata-grid dd`. Injected into the live page, those two rules took the worst case from 622 to 390 px. Don't hide the overflow on `body`; a comment in that file says why.

**Shared behaviour.** `.metadata-grid` is also used on `watchlist_detail.html`. Check that page too.

**Out of scope.** Other pages, new breakpoints, wording.

**Done when.** `document.documentElement.scrollWidth` is at most 390 on `/settings` with Kismet unreachable, with it reachable, and with a long database path; `/watchlist/<id>` is no wider than before; nothing changes at 1280 px; the report describes a screenshot.

**Browser tests on this kind of machine.** `pytest -m browser` doesn't run as set up: 15 errors in `tests/test_browser_ui.py`, because the Python `playwright` package isn't installed. Only the Node one (1.63.0) is. Measure with a short Node script against a local `lynceus-ui`, and say in the report that the new pytest browser test itself was not run, unless the Python package is available.

**Risk.** Low.

### T7. Kismet bootstrap: honest preview, no cut-off key (the key part is PRIVATE)

**Verdict: open, both parts.** On a file that already lists the interface, `--dry-run --reset-config` printed "no changes needed", and the real run then wrote the file. The key part was reproduced; details are in the owner's message only.

**Goal (public part).** The preview describes what the real run would do.

**Files.** `src/lynceus/cli/bootstrap_kismet.py` (`run`, `patch_kismet_site_conf`), `tests/test_bootstrap_kismet_flows.py`, `tests/test_bootstrap_kismet_subprocess.py`. Never `tests/test_bootstrap_kismet.py`: it's git-ignored, so a test there is lost.

**Recommended design.** In a dry run the old file is still in place, so `patch_kismet_site_conf` compares against it. When `--reset-config` applies, tell the function to start from an empty file. The preview then lists every line of the fresh file. A dry run still renames and writes nothing. In a dry run, the "backed up existing" line should say "would back up".

**Shared behaviour.** The new argument defaults to today's behaviour. The message texts are checked by existing tests.

**Out of scope.** Pinning the key's fingerprint, the interface choice, the apt package step.

**Done when.** For the same file and choices, the lines a dry run says it would add are the lines the real run adds, with and without `--reset-config`, and with and without an existing file; the dry run leaves the folder unchanged.

**Tests to run.** `tests/test_bootstrap_kismet_*.py`; then the full suite.

**Risk.** HIGH: it runs as root. Commit messages and test names for the private part stay neutral.

### T8. Uninstall and manual install (the ownership part is PRIVATE)

**Verdict: open, both parts.** The removal code is in `install.sh` (`uninstall_system`); `uninstall.sh` only calls it. Run in a throwaway mount namespace, `uninstall.sh --system --purge` removed `/etc/lynceus` and `/var/lib/lynceus` and left `/var/log/lynceus` and an empty `/opt/lynceus`. `README.md` already promises that `--purge` deletes the logs.

**Goal (public part).** `--system --purge` removes everything the installer created, and nothing else.

**Files.** `install.sh` (`uninstall_system`, `usage`), `uninstall.sh` (help text only), `README.md` if its sentence changes, `deploy/README.md` (private part), `tests/test_install_sh.py`.

**Recommended design.**

- With `--purge`, also run `rm -rf /var/log/lynceus`. For `/opt/lynceus`, remove the venv as today, then `rmdir` the folder. If it isn't empty, leave it and name what is left: BACKLOG "BLE-G5" describes a machine with other files there.
- Test for a symlink before every removal, including the venv step. Today, when `/opt/lynceus` is a link, `rm -rf /opt/lynceus/.venv` goes through it and deletes the venv in the target folder. This was reproduced. Remove the link, leave the target, and print the target's path.
- Update both help texts and the "Purging" and "Leaving" lines. They name only two folders.

**Shared behaviour.** `--dry-run` must print the same removals. `--user` doesn't change.

**Out of scope.** Removing the `lynceus` user, the `--user` paths, anything under `systemd/`.

**Done when.** In a throwaway root: purge removes all four folders and leaves neighbours such as `/var/log/other` alone; without `--purge` all but the venv stay; with either folder as a symlink, the target and its files are untouched; a foreign file in `/opt/lynceus` survives and is named. Test with a copy of the script whose absolute paths point into `tmp_path` and a fake `systemctl`, because CI isn't root. Never run the real script against `/` in a test. `unshare -m` with tmpfs mounts works here for a check by hand.

**Tests to run.** `tests/test_install_sh.py`, `test_service_files_match.py`, `test_install_console_scripts_parity.py`; then the full suite. Two tests in `test_install_sh.py` skip as root.

**Risk.** HIGH: it deletes data as root.

### T9. `lynceus-export-case` fails cleanly

**Verdict: open, both parts.** With another process holding the lock on a database that needs an upgrade, the command died with `sqlite3.OperationalError: database is locked`; `lynceus-export-all` printed a clear error and returned 1. A folder with an unrelated `manifest.json` and someone's own file was emptied by `--force`, exit code 0. Part of the first point is already handled: a database this user can't read at all gives a clear error today.

**Goal.** Every database failure gives one clear line and exit code 1. `--force` replaces only an unedited case bundle.

**Files.** `src/lynceus/cli/export_case.py` (`main`), `src/lynceus/casefile/bundle.py` (`write_directory`, `BundleExists`), `tests/test_casefile_redteam.py`, `tests/test_casefile_cli.py`. Optionally `src/lynceus/casefile/manifest.py` for a shared check.

**Recommended design.**

- `Database(db_path)` sits outside the `try`. Catch `sqlite3.Error` around opening, reading and building, with the wording `cli/export_all.py` uses. Close the database on every path.
- Follow `export_all._is_our_bundle` and `export_all.write_directory`: refuse a symlink, a missing or extra file, a changed file or a manifest that doesn't add up. Build the new bundle beside the old one, then swap them.
- A case bundle's file list varies (`evidence/<alert id>.json`), so compare the files on disk with the manifest's own list, plus the fixed names every case bundle has.
- Today the old bundle is deleted BEFORE the new one is built, so a full disk loses both. The swap fixes that.

**Shared behaviour.** `write_directory` still returns the folder path, and an existing EMPTY folder is still accepted. The web route uses `build_zip_bytes`, which doesn't change. A bundle the operator has edited will now be refused even with `--force`, as `lynceus-export-all` does; the error and the `--force` help text must say so. New folders become mode 0700, like the full export.

**Out of scope.** The bundle's contents, `export_all.py` behaviour, the zip.

**Done when.** A locked, read-only or damaged database gives one line and exit code 1, with no traceback; `--force` leaves a folder alone when it has a foreign manifest, an extra file, an edited file or is a symlink; a write that fails halfway leaves the old bundle whole; `--force` over an unedited bundle still works.

**Tests to run.** `tests/test_casefile_*.py`, `test_export_all.py`; then the full suite. A read-only file doesn't stop root, so force that failure with a patched open or a held lock.

**Risk.** Medium: `--force` deletes files.

### T10. Three small poller fixes (part c is PRIVATE)

**Verdict: open, all three.** With ntfy down, five good ticks made one attempt at "Kismet reachable again" and logged "sent". Shadow counts stored 1,000 of 2,000 (`r6.py`). Part (c) was reproduced; details are in the owner's message only.

**Files.** `src/lynceus/poller.py` (`_note_kismet_poll_result`, `Poller.__init__`, `run_forever`, `_record_shadow_hits`, `_record_shadow_field_presence`), `src/lynceus/db.py` (`insert_sighting`), new `tests/test_poller_small_fixes.py`, `tests/test_sighting_gps.py`.

**(a) Notices.**

- "Reachable again": use the result of `send`, as the "unreachable" notice does. One attempt per good tick, at most `NOTIFY_MAX_ATTEMPTS`, then an ERROR that says the operator wasn't told. Log "sent" only when it was.
- A new outage while the recovery notice is still waiting must raise its own "unreachable" notice, and drops the waiting one.
- "Allowlist failed to load" is sent in `Poller.__init__`. If it fails, try again once per tick with the same bound, and stop as soon as `_maybe_reload_allowlist` loads the file, because the text would then be false.
- `NullNotifier` returns True, so an install without ntfy never retries.

**(b) Shadow counts.** Use `db.increment_state` in both functions. Read the total afterwards for the log line. It treats a broken stored value as 0, as today.

**From T11.** When a poll fails because Kismet's reply was too large, Kismet still answers its health check, so `_note_kismet_poll_result` returns without telling anyone. Send a notice for that error with its own text, once per episode, with the same retry bound.

**Shared behaviour.** `poll_once` and the bridge both call the shadow functions. `poller_state` keys keep their names and format. Only `run_forever` calls the notice code; `run_once` doesn't.

**Out of scope.** The heartbeat, watchful escalations, new settings.

**Done when.** Each part has a test that failed first; a dead ntfy gets at most one attempt per tick and 4 in all per notice; a notice that is delivered late is sent once; two processes adding 1,000 hits each store 2,000.

**Tests to run.** The new file; `tests/test_poller*.py`, `test_shadow_rules.py`, `test_settings_shadow_card.py`, `test_diag_a2_allowlist_failopen.py`, `test_sighting_gps.py`, `test_webui_sighting_gps.py`, `test_notify*.py`; then the full suite.

**Risk.** Medium.

### T11. A limit on Kismet's reply size

**Verdict: open, one part PARKED.** `get_devices_since` calls `self._session.get(url)` and then `response.json()`, with no limit on bytes or records.

**Goal.** An oversized reply can't exhaust memory, and is counted as a failed poll.

**Files.** `src/lynceus/kismet.py` (`KismetClient.get_devices_since`), `tests/test_kismet_client_http.py`.

**Recommended design.** Ask with `stream=True`, read with `iter_content`, and count DECODED bytes, so a small compressed reply can't expand past the limit. Over the limit, close the response and raise a named exception with the limit and what was read. Don't trust `Content-Length`, but refuse early when it's already too big. Keep `raise_for_status`, the retry policy, the no-redirect rule and the "expected list" error. No setting for the limit.

**Suggested limit: 64 MiB.** How it was reached:

- The one real capture in the fixtures is trimmed: 4 records, 1.5 KB on average, 1.9 KB at most. CHANGELOG says real records can be "tens of KB".
- An ESTIMATED full record (the fixture plus five packet histories) is 6 KB. 5,000 of those make 30 MB and 10,000 make 60 MB. At 20 KB each, 64 MiB still holds about 3,300.
- Reading and parsing 60 MB took the process from 39 to 408 MB of memory. A higher limit would not protect a 1 GB Pi.
- No full-size reply from a real scanner was available. Measure one before the release if possible.

**Shared behaviour.** An exception from `get_devices_since` already makes `poll_once` fail and keeps the watermark. The heartbeat is sent from inside `poll_once`, after the fetch, so it goes quiet as well. The operator's notice is in T10, because it's in the same function that T10(a) changes. `FakeKismetClient` isn't affected.

**PARKED: what happens after the limit is hit.** The watermark stays put, so the next request covers a longer time and is at least as large. The first poll of a new install asks for everything Kismet has. An install over the limit would therefore stay blind until someone acts. Options:

1. Keep failing, with the notice from T10, until the operator restarts Kismet or clears its device list. This is what the brief describes.
2. After a few oversized replies, ask only for the last poll interval and log the gap as lost, as `POLL_WATERMARK_MAX_HOLDS` does for failed writes.
3. Ask Kismet for only the fields Lynceus uses, which makes every reply smaller. This is a bigger change, and it alters the stored evidence.

The builder can do the limit without this decision, but shouldn't pick 2 or 3 alone.

**Out of scope.** `health_check`, `list_sources`, a time limit for slow replies.

**Done when.** A local server that streams without end is cut off at the limit with bounded memory; the same holds for a compressed reply; 5,000 full-size records parse; the error names the limit; two oversized polls in a row leave `last_poll_ts` unchanged.

**Tests to run.** `tests/test_kismet_*.py`, `test_poller*.py`; then the full suite.

**Risk.** Medium: too low a limit blinds the detector.

## Waves

Three changes to the order in the brief:

- **T6b moves to wave 4**, because it needs the helper T3 adds. T6a stays in wave 1.
- **T11 moves to wave 3.** Only T11 edits `kismet.py`, and T10 needs its exception for the notice.
- The rest holds.

| Wave | Tasks | Shared files or behaviour |
|---|---|---|
| 1 | T1, T4, T6a | none |
| 2 | T2, T7, T9 | none. T2 needs T1 merged (`poller.py`) |
| 3 | T3, T5, T8, T11 | none. T3 needs T1 merged (`db.py`) |
| 4 | T10, T6b | no shared file. T10 needs T2, T3 and T11; T6b needs T3 |

T4 and T5 both concern the web UI but share no file. T8 and T7 both run as root but share no code. #314 touches files that T1, T2, T3, T4, T6b, T10 and T11 also edit; its changes there are small, but whichever merges second must run the full suite again.

## Parked

- **How old may a delayed push be?** Alerts more than an hour old are never pushed (`_RETRY_SWEEP_MAX_AGE_SECONDS`). After a long power cut or stop, the alerts T1 and T2 rescue are visible in the web UI but not pushed. Options: keep the hour; allow longer for alerts left over from before the restart; send one summary notice at start-up.
- **T11**, what happens after the limit is hit. See its spec.
- **T4**, one part. Options are in the owner's message.
- `deploy/lynceus.service` sets `MemoryMax=256M`. By the estimate above, a Kismet reply of about 35 MB would already pass that.
- `deploy/README.md` says the web UI has no login. It has had one for some time.
- `get_devices_since` has no total time limit: a server that sends one byte at a time can hold a poll open.
- `lynceus-validate rollback` (`rollback_to`) takes no upgrade lock either.
