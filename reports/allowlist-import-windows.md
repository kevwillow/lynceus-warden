# Let the allowlist module import on Windows

Branch `claude/allowlist-import-windows`, started from `main` at 3e4bd2a.

## What changed

- `src/lynceus/allowlist.py` imports without `fcntl`. Reading an allowlist works there.
- Without `fcntl`, every save (add, remove, bulk remove, the poller's repair)
  raises `RuntimeError` before it touches the disk:
  "allowlist change not saved: this system has no fcntl module, so the file
  cannot be locked against other processes. Saving needs Linux."
- With `fcntl` (Linux) the lock code is the same as before: same lock file,
  same open flags, same `flock` call.
- The `_ui_write_lock` docstring now describes the refusal.

**Why refuse instead of using `msvcrt.locking`:** it is smaller, and it can be
tested here for real. An `msvcrt` lock could only have been tested against a
fake. It would also need different open flags, because `os.O_CLOEXEC` does not
exist on Windows, and its own handling for the lock giving up after about ten
seconds. Those two points come from the Python docs from memory, not a test.

## Risk and size

Risk: **low**. On Linux the only new step is one `if fcntl is None` check.
`src/lynceus/allowlist.py`: 17 lines added, 4 removed. One new test file.

## What callers do with the refusal

From reading the code, not from running it on Windows:

- Web UI saves: the error is not caught, so the request fails with a 500 and
  the message is in the server log. The "promote" route on the watchful list
  shows the message as a 400, and the entry goes back on the list.
- Poller: logs "UI allowlist snooze repair failed: ..." as a warning on every
  poll, once `allowlist_path` is set and the UI allowlist file exists. It keeps
  running. This can be noisy on a Windows development machine.

## Other modules with the same problem

No other module in `src/lynceus` has it. I imported each of the 73 modules in a
fresh process with `fcntl`, `pwd`, `grp`, `termios`, `resource`, `syslog`,
`readline` and `curses` blocked, and all 73 imported.

Imports inside functions, which only matter when the function runs:

| Place | Module | Without it |
| --- | --- | --- |
| `cli/setup.py:344` | `pwd` | handled: `ImportError` is caught |
| `setup/core.py:257`, `:288`, `:289` | `grp`, `pwd` | handled: returns early on Windows |
| `setup/core.py:320`, `:321` (`_chown_db_files`) | `grp`, `pwd` | **not handled**: no Windows check, so a `--system` setup that reaches this step would fail with an import error |

`termios` and `resource` are not used in `src`, `tests`, `scripts` or `fuzz`.

Test files that import one at the top, so they cannot be collected on Windows:

- `tests/test_allowlist_concurrent_writes.py` (`fcntl`)
- `tests/test_setup_db_chown_symlink.py` (`grp`, `pwd`)
- `tests/test_browser_ui.py` (`pwd`)
- `tests/test_fresh_install.py` (`pwd`)

pytest stops the whole run on a collection error, so on Windows pass
`--ignore=<file>` for these four, or `--continue-on-collection-errors`.
None were changed.

## Commands and output

Python 3.11 in a venv, installed from `.github/requirements/dev.txt`.

New tests before the fix:

```
$ pytest -q tests/test_allowlist_without_fcntl.py
E         ModuleNotFoundError: import of fcntl halted; None in sys.modules
6 failed in 0.28s        (exit 1)
```

After the fix, with the unchanged concurrency tests:

```
$ pytest -q tests/test_allowlist_without_fcntl.py tests/test_allowlist_concurrent_writes.py
16 passed in 2.42s       (exit 0)
```

Check that the tests catch the dangerous mistake: I temporarily made the lock
do nothing when `fcntl` is missing. The four save tests failed (4 failed,
2 passed). I then restored the code.

```
$ ruff check .
All checks passed!       (exit 0)
$ python scripts/check_identifier_hygiene.py
identifier hygiene: OK (70 MACs, 14 SSIDs, 3 exempted commit(s), all accounted for)   (exit 0)
```

The hygiene script refused to run at first because the clone was shallow. It
ran after `git fetch --unshallow`.

Full suite:

I split the 270 test files into four groups and ran them at the same time, each
in its own process, with `pytest -q -p no:cacheprovider <files>`.

```
3 failed, 1475 passed, 2 skipped, 29 deselected   (exit 1)
984 passed, 3 skipped, 11 deselected              (exit 0)
1997 passed, 1 skipped, 18 deselected             (exit 0)
1301 passed, 6 deselected                         (exit 0)
```

Total: **5757 passed, 3 failed, 6 skipped** (5766, which is the owner's 5760
plus these 6 new tests). **The full run was not clean.** The three failures:

| Test | Cause | Check |
| --- | --- | --- |
| `test_setup_wizard.py::test_main_refuses_existing_config_without_reconfigure` | this machine runs tests as root, and the wizard refuses root | also fails on unchanged `main` as root; passes on this branch as a normal user |
| `test_setup_wizard.py::test_main_returns_zero_on_full_skip_probes_run` | same | same |
| `test_packaging.py::test_wheel_install_finds_migrations` | its `pip install` hit a 120 second timeout during the four-way run | passes alone in 15 seconds; the timeout's exact cause was not found |

Skip reasons:

- 2 in `test_forms_submit_their_own_defaults.py`: `/watchful` and `/probes` have
  no select box to probe.
- 2 in `test_install_sh.py`: the test runner is root. Both ran and passed as a
  normal user.
- 1 in `test_watchlist_literal_stems.py`: no system dictionary here.
- 1 in `test_import_argus.py`: the live Argus CSV is not here.

As a normal user, the two wizard tests, `test_install_sh.py`, the new tests and
the concurrency tests gave `70 passed`.

## Not tested

- Nothing ran on Windows. The tests block `fcntl` on Linux and imitate nothing
  else about Windows, so another Windows-only problem could still appear.
- The web UI and poller behavior described above was not run without `fcntl`.

## Open questions

1. Do you need to save allowlist changes on Windows? If so, an `msvcrt` lock
   should be written and tested on a Windows machine. Until then, existing
   tests that save UI allowlist entries will fail there with the new message.
2. Should `_chown_db_files` get the same Windows check as its neighbors?
