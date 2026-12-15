# Testing

## The suite IS in this repository

⚠️ **This section said the exact opposite until 2026-09-01, and had been wrong
since 2026-08-02**, when the tests were tracked. It talked readers out of the
one thing this project most wants them to do: check the claims by running them.
The `Makefile` was corrected at the time and this file was not.

`tests/` is tracked. A clone gets **254 test files** and `make test` runs them:

```bash
pip install -e ".[dev]"
make test          # about 18 minutes
```

**Ten files stay out**, listed by name in `.gitignore` rather than hidden behind
a glob, because they embed the rig's own capture-adapter MAC or account name.
Publishing those would publish exactly what this tool exists to keep private.
They are disproportionately the capture-path tests, so a clone gets the least
coverage where the product's value is. `git check-ignore -v tests/<name>` tells
you whether a given file is one of them.

What this means in practice:

- **Every behavioural change ships with a test**, and almost all of them are
  in your clone where you can read and run them.
- **Test-count and pass-rate claims are checkable, and your number should match
  ours exactly.** Measured 2026-09-01 at `3dfa7b6`: a local `make test` and all
  five CI legs each report **5303 passed, 4 skipped, 64 deselected**. The ten
  withheld files are not present in this checkout either, so a clone is not
  missing anything the maintainer's tree has.
- **Two gates need a real machine** and are deselected by default:
  `make release-gates` needs a capture interface for the install gate and
  Chromium for the browser one. See the `Makefile` for the playwright setup.
- The shipped artifact is checkable too: `ruff check .` and `python -m build`
  both run from a clean checkout.

### Reproducing the README's corpus table

```bash
lynceus-import-argus --from-bundled       # or your own export
sqlite3 ~/.local/share/lynceus/lynceus.db \
  "SELECT COALESCE(m.device_category,'unknown'), COUNT(*)
     FROM watchlist w LEFT JOIN watchlist_metadata m ON m.watchlist_id=w.id
    GROUP BY 1 ORDER BY 2 DESC;"
```

## Historical audit: pre-0.5.0

Everything below is a snapshot of the suite captured **2026-05-19**,
before tag 0.5.0. It is preserved for the shape of the suite (the slow
profile, the marker conventions, the caveats that gate a tag), not for
its numbers, which are long superseded. Sister doc to
[PROJECT_STATUS.md](PROJECT_STATUS.md).

Read-only audit. No test logic, fixture, or marker changes landed
alongside this document.

## Suite summary

- **Audit date.** 2026-05-19
- **Result.** 2412 passed, 16 skipped, 0 failed.
- **Wall clock.** 326.55s (5:26) on the audit host (Windows 11, Python
  3.14.3, pytest 9.0.2, repo `.venv`).
- **Command.** `pytest --tb=short -q` from the repo root with the
  project's `addopts = "-ra --strict-markers --strict-config"` (per
  [pyproject.toml](../pyproject.toml)).

## Count breakdown

- **Collected items.** 2428 (via `pytest --collect-only -q`).
- **Unique test functions.** 2334 (collected items with `[…]`
  parametrize suffixes folded out).
- **Parametrize-expanded delta.** 94, items minus functions. The two
  largest contributors are
  `tests/test_migration_rollback.py::test_per_migration_up_down_up`
  (18 IDs, one per reversible migration) and
  `tests/test_migration_rollback.py::test_conditional_rollback_aborts_with_disallowed_row`
  (5 IDs, one per CHECK-relaxation migration that admits a new
  pattern_type or device_type).
- **Suite reconciliation.** 2412 passed + 16 skipped = 2428,
  matching `--collect-only` exactly. No collection-vs-execution gap.

The "items vs functions" distinction matters for narration: prior
sessions surfaced a recurring narration-vs-delta flag where a
parametrized test that adds 18 items reads in commit messages as "+1
test." Both numbers belong on the audit; the headline is the item
count because that's the number pytest reports.

## Slow tests

`pytest --durations=20` from the audit run. Anything over 5s
individually:

| Duration | Test |
| --- | --- |
| 64.59s | `tests/test_bundled_watchlist.py::test_bundled_csv_ssid_rows_land_in_watchlist_db` |
| 64.52s | `tests/test_bundled_watchlist.py::test_bundled_csv_end_to_end_flock_observation_fires_argus_ssid_alert` |
| 16.76s | `tests/test_packaging.py::test_wheel_install_finds_migrations` |

Everything else is sub-2.5s. The next-fastest entries cluster around
the Jinja-template-rendering tests in `test_webui.py` /
`test_webui_theme.py` / `test_ui_watchlist.py`, each at ~2.1-2.3s.

**Rationale per slow test:**

- The two **`test_bundled_csv_*`** tests in `test_bundled_watchlist.py`
  drive the full bundled-Argus-CSV → importer → DB → poller → rule →
  alert chain end-to-end against the shipped `data/argus_export.csv`
  bundle. The cost is dominated by importer normalization +
  per-row writes for a multi-thousand-row CSV. They're the
  load-bearing E2E gates against import-path regressions and the
  rule-firing surface for ssid_pattern (migration 019). Worth their
  cost; not currently a candidate for optimization.
- **`test_wheel_install_finds_migrations`** is `@pytest.mark.slow` and
  builds a real wheel via `python -m build`, installs it into a fresh
  venv, and asserts the packaged data ships the migrations directory.
  Slow setup is intrinsic. The slow marker is on this test (and only
  this test) so `pytest -m "not slow"` removes ~17s from a fast
  iteration loop.

## Test organization

43 test files across `tests/`. By area:

- **Database / migrations / persistence (3).** `test_db.py`,
  `test_migration_rollback.py`, `test_paths.py`.
- **Web UI rendering + routes (10).** `test_webui.py`,
  `test_webui_evidence.py`, `test_webui_theme.py`,
  `test_ui_alert_metadata.py`, `test_ui_settings.py`,
  `test_ui_watchful.py`, `test_ui_watchlist.py`,
  `test_ui_watchlist_filtered.py`, `test_static_assets.py`,
  `test_csrf.py`.
- **Rules / matching / allowlist (4).** `test_rules.py`,
  `test_patterns.py`, `test_alert_linkage.py`,
  `test_severity_overrides.py`. (`test_allowlist.py` straddles this
  area and the daemon side.)
- **Daemon / poller / Kismet (7).** `test_poller.py`, `test_kismet.py`,
  `test_integration.py`, `test_tier1_capture.py`, `test_evidence.py`,
  `test_healthz_json.py`, `test_smoke.py`.
- **Notifier (1).** `test_notify.py`.
- **Watchlist + Argus import (5).** `test_watchlist_metadata.py`,
  `test_bundled_watchlist.py`, `test_import_argus.py`,
  `test_seed_watchlist.py`, `test_seed_metadata.py`, `test_seeds.py`.
- **CLI surfaces (6).** `test_validate.py`, `test_setup_wizard.py`,
  `test_quickstart.py`, `test_bootstrap_kismet.py`,
  `test_export_config.py`, `test_audit_residuals.py`.
- **Other (6).** `test_allowlist.py`, `test_config.py`,
  `test_pagination.py`, `test_redact.py`, `test_install_sh.py`,
  `test_packaging.py`.

The counts above are coarse. Several files cross-cut more than one
area. The accurate count is "43 test files." The area labels exist
for operator-facing "where does X coverage live" navigation.

## Fuzzing

`fuzz/` holds atheris targets for the three parsers that read outside input. Each states its
contract in its docstring: the Kismet and BLE parsers never raise, and the Argus reader raises only
`ValueError`. ClusterFuzzLite runs them for about two minutes each on every pull request
(`.github/workflows/cflite_pr.yml`, image in `.clusterfuzzlite/`). To run one locally:

```
python -m venv /tmp/fuzzvenv && /tmp/fuzzvenv/bin/pip install atheris -e .
/tmp/fuzzvenv/bin/python fuzz/make_seeds.py . /tmp/seeds
/tmp/fuzzvenv/bin/python fuzz/fuzz_kismet_device.py -max_total_time=120 /tmp/seeds/fuzz_kismet_device
```

A crash writes `crash-<hash>`; replay it with `python fuzz/<target>.py crash-<hash>`, then turn it
into a regular test before fixing.

## Known caveats

- **16 platform-skipped tests on Windows.** Twelve are `install.sh`
  bash-driver tests; the remaining four are POSIX-only file-mode
  assertions (two in `test_db.py`, two in `test_setup_wizard.py`).
  All are environment-conditioned skips, not flakes. The same suite
  on Linux runs every one of those tests.
- **`test_wheel_install_finds_migrations` is environment-sensitive.**
  A prior session in this chain surfaced a `FileNotFoundError` looking
  up `lynceus.exe` inside the freshly-built test venv on Windows; the
  audit re-run passes the test cleanly (16.76s). The test is
  `@pytest.mark.slow`-gated, so it's only exercised in full-suite
  runs, not the fast `-m "not slow"` loop. If a future regression
  re-surfaces the FileNotFoundError, the test catches it, but the
  failure may be a Windows venv/symlink quirk rather than a
  packaging-data regression.
- **No flake-prone tests surfaced.** The audit run was a single
  invocation; flake hunting via repeated runs is out of scope. None
  of the slow tests showed signs of duration variance worth tracking.

## Release-readiness note

The suite is **green at 2412 passed / 16 platform-skipped / 0 failed**
as of 2026-05-19, on top of the run-chain's three v0.5.0 prep
commits (H1 migration rollback + H2 deployment runbook, plus CHANGELOG
tidy). The parametrize expansion in the new
`test_migration_rollback.py` lifts the item count by 23 over the
pre-chain baseline; the function count moves by less. No skipped
tests are project-state-conditional. They're all platform-mode skips
that come back in on Linux. Tagging 0.5.0 against this commit is
safe from a test-suite perspective; remaining release work is
operator-side (CHANGELOG section rename, tag, push).

## Diagnostic tests (dump-not-assert)

A small sibling layer of tests deliberately diverges from the rest of
the suite. **They observe and dump production behavior; they do not
assert content.** A diagnostic test "passes" when the production code
under exercise didn't crash. The artifact is the per-test `.log`
file, which a reviewer reads offline against design intent.

Why this exists: unit tests pin what we expect, but the v0.4.0rc6
pre-smoke dry-exercise surfaced operator-visible divergences (version
drift, import-argus counter lies) that every existing unit test
missed because they assert on the expected-good shape. Diagnostic
tests are the unit-level equivalent of that dry-exercise. Small
synthetic fixtures, real production code, and a structured dump of
what actually happened.

### Running them

```
pytest -m diagnostic
```

The default suite **excludes** them via
`addopts = "... -m 'not diagnostic'"` in `pyproject.toml`. They are
not part of CI's pass/fail signal; they are an operator-driven
pre-push step.

Output lands in `tests/diagnostic_output/<test_name>.log` (one file
per test, gitignored). Each file follows the structure:

```
==================== <test_name>
FIXTURE:
  * <what the test set up>
EXERCISE:
  * <what was triggered>
OBSERVED:
  * <what the production code did: emitted SQL, return shapes,
    counters, table state, HTTP status, ...>
NOTES:
  * <what the test author wants the reviewer to weigh against intent>
```

### Surfaces covered (as of 2026-05-19)

| File | Surface |
| --- | --- |
| `test_diag_watchful.py` | watchful tracking gate + snooze interaction |
| `test_diag_filters.py` | `/alerts?has_action=` SQL + mac_range parity |
| `test_diag_csv.py` | `/alerts.csv` export NULLs, parity, datetime |
| `test_diag_rollback.py` | migration rollback chain (incl. v010 irreversible) |
| `test_diag_import.py` | import-argus accounting + metadata thrash |
| `test_diag_rules.py` | rules engine eval order + severity resolution |

### Authoring conventions

- Module-level `pytestmark = pytest.mark.diagnostic`.
- Use the `diag` fixture (`tests/conftest.py:DiagnosticDump`) and
  the four labeled methods `.fixture()`, `.exercise()`,
  `.observed()`, `.notes()`. Multi-scenario tests can open
  sub-sections via `diag.section(name)`.
- Catch and dump exceptions from production code under exercise; do
  not let them abort the test. The reviewer reads "GET raised:
  OperationalError" as a finding, not a test bug.
- Deterministic fixtures only: fixed seeds, fixed timestamps,
  synthetic small inputs. The reproducibility of the dump across
  runs is the contract.

### Reviewing

Findings flagged in diagnostic output are surfaced for **separate
fix prompts**. Diagnostic tests intentionally do not fix what they
find. The current pass turned up at least one issue worth filing:
`mac_in_mac_range(None, ...)` raises `AttributeError` when an alert
with NULL mac is in the table and `has_action=with_action` is in
the query string. See
`tests/diagnostic_output/test_diag_has_action_null_mac_invocation.log`.
