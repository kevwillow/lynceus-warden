# lw1222 T12: LoRa link, small reliability fixes

Status: DONE

Model: claude-sonnet-5-6. Base: `9ecd446`. Last code commit: `b91d204`. Last commit before this report: `940e507` (docs only). Branch: `claude/lw1222-lora`.

## What changed

1. **Given-up alerts** are counted from when they were given up. The time goes into `last_attempt_ts`; a row without one is counted by `created_ts`. No migration.
2. **Outpost clock changes.** The time limit now needs both: the alert is older than `ttl_s` by the wall clock, and this process has had it waiting for `ttl_s` on the monotonic clock, counted from when it first saw it waiting. A restart starts that count again. `max_attempts` still ends it.
3. **Unreachable** now means 3.5 heartbeat intervals without one (1 h 45 min at the default).
4. **An outpost never heard** is reported once, as a `mesh_nodes` row with `last_hb_ts = 0`. A first heartbeat clears it.
5. **Collector clock changes** do not move the report. It counts listening time on the monotonic clock. The doctor no longer says "on time" for a stored time more than 60 s in the future, or for an outpost the collector holds as unreachable.
6. **`--list`** prints a time out of range as a number and says it is not a valid time.

## Done when

| Line | Evidence |
|---|---|
| Each item has tests that fail on the base | Each item's tests were run and seen failing before its code. Cases that describe what must not change (a jump back in item 2, jumps before or after a silence and the restart in item 5) already passed. |
| Item 3: 5 s late, two missed, three missed | `test_two_missed_heartbeats_are_not_reported_and_three_are`, at 60 s and 1800 s. |
| Item 2: day forward and back, before, during, after | `test_a_clock_jump_does_not_end_the_retries_early` (before and during), `test_a_clock_jump_after_the_silence_changes_nothing`. |
| Item 5: the same | `test_a_clock_jump_on_the_collector_does_not_move_the_report` (before and during), `test_a_clock_jump_after_the_report_does_not_repeat_it`. |
| Item 4: restart before and after, first heard days later | `test_never_heard_is_not_reported_again_after_a_restart` (new store and collector each time), `test_a_first_heartbeat_days_later_clears_never_heard`. |
| A collector file from the base opens and works | Run by hand: the base code wrote a file with one outpost; the new code opened it, listed it, added a never-heard one and built its push. The schema is unchanged. |

## Notices, exact text

- New push: `o2: unknown / unreachable, no heartbeat has arrived yet. This does not mean nothing was detected there.`
- New log: `mesh: o2: no heartbeat has arrived yet, after listening for 105 minutes`
- New `--list` line: `  o2: never heard, no heartbeat has arrived`
- New in `--list`: `4611686018427387904 (not a valid time)` in place of a date.
- New doctor details: `never heard: o2` and `last heartbeat dated ahead of this clock, cannot tell: o1`. Several findings are joined with `; `.
- Unchanged text, new timing: the "heartbeats stopped" push and `mesh: o1: no heartbeat for 105 minutes`.
- Docs: the `ttl_s` and `hb_interval_s` rows in `CONFIGURATION.md`; the unreachable row and the "keeps trying for 24 hours" sentence in `MESH.md`. One comment in `config.py`.

## Tests

| | passed | failed | skipped |
|---|---|---|---|
| Base `9ecd446` | 6038 | 2 | 6 |
| `b91d204` | 6087 | 2 | 6 |

Both failures, both times, are the two `test_setup_wizard.py` tests that fail as root. `ruff check .` passes. `scripts/check_identifier_hygiene.py` is OK.

## Planted defects

In a separate copy, mesh tests green before and after. Each was caught:

- 1: count by age again; no fallback for an empty time; time not written.
- 2: wall clock only; monotonic clock only; counted from process start.
- 3: three intervals; four and a half.
- 4: never listed; same text as stopped; reported again at each start; logged as a return; doctor ignores it; `--list` shows 1970.
- 5: heard time not kept; listening start ignored; nothing kept across a radio loss; everything kept; a heartbeat keeps the old total; doctor calls a future time on time; doctor ignores the stored state.
- 6: the list raises again.

The first pass left four uncaught (monotonic clock only, listening start ignored, everything kept, heartbeat keeps the total). Tests were added or made stricter for them. My first "reported again" plant could never run, so it showed nothing; the replacement showed the restart test reused one store, which is fixed.

## Existing tests changed

- `test_mesh_outbox.py` and the `_alert` helper in `test_mesh_doctor.py`: the expire call now takes the time.
- `test_collector_side`: heartbeat age 5400 to 6300 s, for 3.5 intervals.
- `test_a_collector_that_was_off_does_not_blame_the_nodes`: 200 to 220 s, the same reason.
- `test_a_silent_node_is_reported_once_as_unreachable_then_as_back`: one key only, or the second outpost is now reported too. The `_collector` helper takes `keys`.
- `test_a_failed_unreachable_notice_is_tried_again`: new `mark_quiet` signature.

## Choices made

- **A radio that comes and goes.** When it is lost, the collector keeps, per outpost, the silent listening time in whole thirds of 3.5 intervals. A third is a little over one interval, so each held a heartbeat. The rest is dropped. A heartbeat clears the total. A radio that never stays for a third (35 min at the default) still puts the report off for ever; so does a service that restarts more often than every 3.5 intervals, as the total is in memory.
- A first heartbeat after "never heard" pushes `reachable again`, as suggested. The log says `first heartbeat from`.
- A never-heard row stays if its key file is removed, as a silent outpost's row does today.
- The doctor treats a stored time more than 60 s in the future as "cannot tell".
- The doctor does not read key files, so it names a never-heard outpost only after the collector has reported it.
- Item 2: after a restart or a jump the outpost can try longer than before. The wait between tries and `max_attempts` are unchanged. Heartbeats and confirmations are sent as before.
- A jump back on the outpost can still delay the end of the time limit by the size of the jump; `max_attempts` bounds it.
- A give-up stamped while the outpost clock is wrong is counted by that wrong time.

## After the first review

- **Time limit with several alerts waiting.** Each now starts when the process first sees it waiting, not when it is first taken up. With 100 alerts, the collector off and default settings, the base and `b91d204` both end after 25.42 h with 1525 sends.
- **`hb_interval_s` and `ack_timeout_s`.** `CONFIGURATION.md` says to keep the interval at 6 times the timeout or more, and the comment in `_stop_listening` has the same condition. No code change.
- **Doctor.** A stored time counts as ahead only beyond 60 s. Tested at 60 and 61 s; the earlier 1 s case moved to 61 s.
- **Docs.** The `ttl_s` and `hb_interval_s` rows in `CONFIGURATION.md`. The times in `MESH.md` are right with this code.
- **Tests added.** For the backlog, for a clock jump on an alert raised at once or after three days, for the 60 s limit, and the seven the review listed. Each of the seven failed with its defect planted, as did the backlog test with the new loop removed and the doctor tests with a limit of 0 or 120 s.

## After the second look

`MESH.md` now says the 24 hours are counted again from each restart of the bridge, and that `mesh.max_attempts` tries end it in any case. The `ttl_s` row in `CONFIGURATION.md` already agrees. On `940e507`: the tests that read the docs and all the mesh test files gave 1395 passed, 3 skipped. `ruff check .` and `check_identifier_hygiene.py` pass. The full suite was not run again.

## Not checked

- No radio hardware, systemd units or real ntfy.
- How soon the radio library notices a lost radio. A radio that is deaf but still counts as connected is counted as listening.
- A packet still waiting in the radio's inbox when it is lost is not read, and that time counts as silent.

No permission check refused anything.
