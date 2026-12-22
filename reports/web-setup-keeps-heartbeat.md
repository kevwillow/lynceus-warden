# Web setup: Apply keeps the heartbeat setting the review page shows

Branch `claude/web-setup-keeps-heartbeat`, based on `main` at 3e4bd2a.

## Result

The bug was real and easy to reach. With `heartbeat_enabled: true` in the
existing config, running web setup with `--reconfigure` and leaving the ntfy
address empty made Apply write `heartbeat_enabled: false`. It is fixed.

Two normal ways to reach Apply without a heartbeat answer (both verified by
driving the real pages from step 1 and running the real `apply_config`):

1. Decline ntfy on step 7. Step 7 goes straight to step 10, so step 9, which
   holds the heartbeat question, is never shown.
2. Set up ntfy, then open `/step/10` by its address instead of using step 9.

What each place said in case 1, with the old value `true`:

| Place | Before | After |
| --- | --- | --- |
| `/apply-preview.json` | true | true |
| Review page (HTML) | **OFF** | ON |
| File written by Apply | **false** | true |

The brief expected the review page to say "on". It did not: the page takes its
heartbeat row from `_summarize`, which also ignored the old value. Fixing only
Apply would have left the page saying OFF while Apply wrote `true`, so both are
fixed.

## What changed

`src/lynceus/setup/web/review.py`, 33 lines added and 8 removed:

- `_resolve_apply_args` takes `previous_heartbeat` and passes it on. It has no
  default, so a future caller cannot forget it without an error.
- `apply_post` reads the old value from the same file as the review page.
- `_summarize` takes the same value for the heartbeat row.

`tests/test_web_setup_apply_heartbeat.py`, new, 188 lines, 10 tests. They cover
both routes above, the review page, and every mix of old value and given answer.
An answer the operator gives always wins.

## Risk

Low. Only the case where the question was never answered behaves differently.
A new install has no old file, so it still gets `false`.

One effect to know about: declining ntfy now keeps `heartbeat_enabled: true` in
a config with no ntfy address. The existing comment in
`_build_config_from_session` asks for exactly this. `Config` accepts it (the
tests write such a file), but I did not test what the running daemon does then.

## Tests seen failing first

Before the fix: `4 failed, 6 passed`. After: all 10 pass.

Each half of the fix was then removed on its own to prove the tests notice:

- Apply half removed: `2 failed, 8 passed` (the two Apply tests).
- Review page half removed: `2 failed, 8 passed` (the two review page tests).

## Checks

| Command | Exit code | Output |
| --- | --- | --- |
| `ruff check .` | 0 | `All checks passed!` |
| `python scripts/check_identifier_hygiene.py` | 0 | `identifier hygiene: OK (70 MACs, 14 SSIDs, 3 exempted commit(s), all accounted for)` |
| `pytest -q`, full suite in four parts | 0, **1**, 0, 0 | see below |

The hygiene check first exited 1 because the clone was shallow. The result above
is after fetching the full history, and before this report was written; it was
run again with the report included before pushing.

The full suite ran as four parts at the same time, each in its own copy of the
repo, as a normal user (not root). Together they covered all 270 test files once:

```
1427 passed, 1 skipped, 8 deselected
1 failed, 1357 passed, 8 deselected
1519 passed, 2 skipped, 34 deselected
1462 passed, 1 skipped, 14 deselected
```

Total: 5765 passed, 4 skipped, 1 failed, which is all 5770 collected tests.

- The failure was `test_packaging.py::test_wheel_install_finds_migrations`. Its
  `pip install` hit the test's 120 second limit while the four parts ran
  together. Run again alone it passed: `1 passed in 15.18s`, exit code 0.
- `test_install_sh_system_dry_run_mentions_venv_path` passed here, as expected.
- Skips: `/watchful` and `/probes` have no select box to test (2), no system
  dictionary (1), no live Argus CSV (1).

An earlier full attempt had six failures from my own test setup: a leftover
root-owned file in `/tmp`, a certificate file the test user could not read, and
pytest's temporary folder placed inside that user's home. They did not happen
once the setup was corrected. As root, two tests in `test_setup_wizard.py` fail
because the command-line wizard refuses to run as root; they pass as a normal
user.

## Not fixed: files this task does not own

1. **Step 9 can still switch the heartbeat off (verified).** On a
   `--reconfigure` run with the old value `true`, the step 9 box is shown
   **unticked**. An operator who sets up ntfy and presses Continue without
   noticing it saves `false`. That counts as a given answer, so this fix
   rightly does not override it. The cause is in `web/steps_capture.py`: both
   `ntfy_probe_get` branches (lines 229 and 252) fall back to `False`. They
   should fall back to `_previous_heartbeat_enabled(state.target_path)`, which
   the command-line wizard already uses for its question. This may be the more
   common way to lose the setting.
2. The comment in `setup/core.py` near line 645 says `web/steps_capture.py`
   seeds the session with the old value. It does not.
3. The comment in `web/steps_capture.py` near line 275 says an operator who
   skips ntfy gets the off default. With this fix they keep their old value.

## Open questions

- Should item 1 be fixed next? It is about two lines plus a test, low risk.
- Should setup warn when the heartbeat is on but ntfy is declined, since the
  heartbeat is sent over ntfy?
