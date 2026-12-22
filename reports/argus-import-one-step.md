# Argus import: save a row and its metadata in one step

Base: `main` at 3e4bd2a. Branch: `claude/argus-import-one-step`.

## Result

The bug was real and is fixed. Each Argus row and its metadata are now saved in
one transaction. If either write fails, or the process dies between them,
neither is kept and the next import handles the row normally.

- Risk: **low to medium**. The change is small, but it is on the write path of
  every import.
- Lines: `src/lynceus/cli/import_argus.py` +38 / -13. New test file
  `tests/test_import_argus_one_step.py`, 266 lines, 7 tests.

## The bug, reproduced

Three rows; SQLite was told to refuse the metadata for `argus-2` on the first
import only. Columns: watchlist id, pattern, Argus record id.

Before:

```
import 1, metadata write for argus-2 refused: new=2 unchanged=0 operator_preserved=0 errors=1
    (1, '02:00:00:00:00:01', 'argus-1')
    (2, '02:00:00:00:00:02', None)          <- half saved
    (3, '02:00:00:00:00:03', 'argus-3')
import 2, fault gone: new=0 unchanged=2 operator_preserved=1 errors=0
import 3: new=0 unchanged=2 operator_preserved=1 errors=0      <- still stuck
```

After:

```
import 1, metadata write for argus-2 refused: new=2 unchanged=0 operator_preserved=0 errors=1
    (1, '02:00:00:00:00:01', 'argus-1')
    (2, '02:00:00:00:00:03', 'argus-3')
import 2, fault gone: new=1 unchanged=2 operator_preserved=0 errors=0
import 3: new=0 unchanged=3 operator_preserved=0 errors=0
```

Two more things found while reproducing it:

- **No crash is needed.** A CSV row with an empty `device_category` passes the
  row checks, then its metadata is refused because a category is required. The
  old code left a half-saved row every time. Not checked: whether any published
  Argus export contains such a row.
- **The update path was milder.** The new severity and description were kept
  while the row was reported as an error. The next import repaired it.

## What changed

- New rows and updates each use one `db.unit()`.
- `db.upsert_metadata` commits by itself, and `unit()` refuses that. A small
  helper, `_save_metadata`, writes the metadata on the unit's own connection
  instead. It keeps `created_at` on updates, as before.
- Each row is still its own transaction, so one bad row does not undo others.
- Rows are counted only after their transaction has committed.
- An empty `device_category` now shows SQLite's own message in the error log
  (`NOT NULL constraint failed: watchlist_metadata.device_category`) instead of
  `fields['device_category'] is required`.

## Tests

Against the old source: 6 failed, 1 passed. With the fix: 7 passed. The one that
passed before checks that timestamps still behave the same.

They cover a refused metadata write on a new row and on an update, the next
import after each, the empty category, and a child process that is really
killed between the two writes (new row and update).

## Speed

4000 made-up rows, 5 runs of each version, alternating, on the cloud machine.
Median seconds:

| Import | Before | After |
| --- | --- | --- |
| all rows new | 1.609 | 1.211 |
| nothing changed | 0.117 | 0.120 |
| all rows changed | 1.347 | 0.993 |

About a quarter faster when writing, because each row commits once instead of
twice. The "nothing changed" difference is within run-to-run noise. Not measured
on a Raspberry Pi or an SD card.

## Checks

| Command | Result |
| --- | --- |
| `pytest -q`, whole suite | 5759 passed, 6 skipped, **2 failed** (5767 total) |
| `pytest -q -m diagnostic` on the diagnostic files that use the importer | 13 passed |
| `ruff check .` | `All checks passed!` (exit 0) |
| `python scripts/check_identifier_hygiene.py` | OK (exit 0), after fetching full git history |

The suite was run as four parts at the same time, split by test file. The parts
add up to the 5767 tests that pytest collects.

**The two failures are caused by running as root, not by this change:**

- `test_setup_wizard.py::test_main_refuses_existing_config_without_reconfigure`
- `test_setup_wizard.py::test_main_returns_zero_on_full_skip_probes_run`

The setup wizard refuses to run as root without `--system`, and the cloud
machine runs as root. Both fail the same way on the original source. Run as an
ordinary user, `test_setup_wizard.py` and `test_install_sh.py` together give
291 passed, 0 failed, 0 skipped.
`test_install_sh_system_dry_run_mentions_venv_path` passes here, as expected.

Skips: 2 in `test_install_sh.py` because of root (they pass as an ordinary user,
above); 1 needs a system dictionary; 1 needs a live Argus CSV; 2 in
`test_forms_submit_their_own_defaults.py` because the page has no select box to
check.

## Finding rows the old code left half saved

This change does not repair them. To list watchlist rows with no metadata:

```sql
SELECT w.id, w.pattern_type, w.pattern, w.severity, w.description
FROM watchlist w
LEFT JOIN watchlist_metadata m ON m.watchlist_id = w.id
WHERE m.id IS NULL;
```

**Rows added by hand look the same**, so this is a list to review, not a list to
delete. Two hints that a row was half saved:

- Every import logs `operator-seeded ... kept operator severity` for it, and you
  do not remember adding it.
- Its description is identical to the one in the Argus CSV. The old import
  copied it from there.

## Open questions

1. `src/lynceus/cli/seed_watchlist.py` (line 255) also saves the watchlist row
   and its metadata separately. From reading the code, running the seed again
   repairs it, so it should not get stuck unless an Argus import or a changed
   seed file comes first. Not tested, not changed: not my file.
2. The docstring of `Database.unit()` in `db.py` says "nothing is migrated onto
   it yet". That was already out of date (`Database.run` uses it) and is more so
   now. `db.py` was off limits.
3. The importer still looks up existing rows just before the transaction, not
   inside it, as it did before. A row added by hand in that instant could be
   duplicated. Moving the lookups inside would take the write lock for every
   row, even unchanged ones, so I left it.
