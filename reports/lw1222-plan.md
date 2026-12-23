# lw1222 plan

**Status: WORKING**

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

**Out of scope.** Sign-in lockout by rotating addresses, the hostname check when a password is set, `allowlist.py`.

**Tests to run.** The new file; `tests/test_csrf.py`, `test_webui.py`, `test_webui_auth.py`, `test_allowlist*.py`, `test_webui_allowlist_silences_row.py`; then the full suite.

**Risk.** HIGH: it touches the sign-in page. Commit messages, test names and comments stay neutral until the fix is released.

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
