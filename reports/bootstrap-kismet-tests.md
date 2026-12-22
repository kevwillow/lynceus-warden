# Tests for the failure flows `bootstrap_kismet` still missed

Branch `claude/bootstrap-kismet-tests`, from `main` at 3e4bd2a.

The gaps were worth testing: the new tests found five bugs, all fixed here.
Coverage of the module went from 87% (83 statements missed) to 95% (31 missed).

## What changed

| File | Lines | Change |
| --- | --- | --- |
| `src/lynceus/cli/bootstrap_kismet.py` | +26 -5 | five fixes, listed below |
| `tests/test_bootstrap_kismet_flows.py` | new, 471 | 18 test functions, 23 cases |
| `reports/bootstrap-kismet-tests.md` | new | this report |

**Risk: low.** Every source change is on a path that used to end in a traceback,
a leftover file or a lost backup. A run that succeeds behaves as before, except
that a second reset in the same second picks a different backup name.

The tests run the real `main()` and fake only apt, gpg, usermod, the network,
`/etc/group` and stdin. Nothing was installed on or written to a real system path.

## Bugs found and fixed

Each test failed on the old code for the reason shown, then passed after the fix.

| Bug | Failure on the old code | Fix |
| --- | --- | --- |
| A key download that dies partway ended in a traceback. Only errors from opening the connection were handled. | `IncompleteRead`, `TimeoutError`, `ConnectionResetError` escaped `main()` | Handle errors from `read()` too |
| A write or rename refused by the system (no permission, read-only mount, full disk) ended in a traceback. | `PermissionError`, `OSError` escaped `main()` | `main()` prints the error and exits 1 |
| A `kismet_site.conf` that is not UTF-8 ended in a traceback. | `UnicodeDecodeError` escaped `main()` | Exit 1, naming the file; the file is not changed |
| Ctrl+C during a write left a hidden temporary copy of the file behind. | `['.kismet_site.conf.ayhi5n_t'] == []` | Clean up on any interruption |
| Two `--reset-config` runs in the same second destroyed the operator's original config: the second backup replaced the first. | 1 backup found, 2 expected | Use the next free second |

## Flows now covered

- **Download and install:** the key download is cut short, stalls or is reset; gpg
  rejects the key, then a second run recovers; `apt-get update` fails, `apt-get
  install` fails, or Ctrl+C lands during install, then a second run finishes the job;
  apt succeeds but there is no `kismet` binary.
- **Config:** cannot be written, cannot be read, or is not UTF-8; Ctrl+C at the second
  prompt; Ctrl+C during the write.
- **`--reset-config`:** the old file cannot be moved; the write fails after the backup,
  then a second run; two runs in one second.
- **Group:** `usermod` fails, then a second and a third run; `/etc/group` is unreadable.
- **After a crashed Kismet:** the warnings for stale lockfiles and leftover monitor
  interfaces give the right cleanup command; a lockfile disappears during the scan.

Wrong answers at a prompt already had tests, so none were added.

## Break-it-on-purpose checks

Each break was applied to a separate copy of the source, the new test file was run,
and the copy was restored. **28 of 28 were caught, and every one of the 23 cases
failed at least once.**

On the first round one break survived: ignoring a failed `apt-get install`. A later
check also exits 1, which hid it. The test now also requires apt's own error message,
and the full round was repeated.

| Break | Caught by (test name shortened) |
| --- | --- |
| Download: handle `URLError` only | key download dies partway (all 3) |
| Download: handle `OSError` only | key download dies partway (cut short) |
| Ignore gpg's exit code | rejected key |
| Create the apt source before the key step | key download dies partway, rejected key |
| Always fetch the key again | run that stops in apt (all 3) |
| Ignore a failed `apt-get update` | run that stops in apt (update) |
| Ignore a failed `apt-get install` | run that stops in apt (install) |
| Ctrl+C exits 1 instead of 130 | run that stops in apt (Ctrl+C), both other Ctrl+C tests |
| Skip the binary-on-PATH check | install leaves no binary |
| Remove the new `OSError` handler | config cannot be written (all 3), reset cannot move, reset fails after backup |
| Write straight to the config file | config cannot be written (all 3) |
| Never remove the temporary file | config cannot be written (all 3), Ctrl+C during write, reset fails after backup |
| Remove the temporary file on `OSError` only | Ctrl+C during write |
| Treat an unreadable config as empty | config cannot be read |
| Decode a non-UTF-8 config leniently | config is not UTF-8 |
| Remove the UTF-8 handler | config is not UTF-8 |
| Write each interface as soon as it is accepted | Ctrl+C at a later prompt, and the 3 reset tests |
| Continue when the backup rename fails | reset cannot move |
| Do not print the backup name | reset fails after backup |
| Reuse a taken backup name | two resets in one second |
| Ignore a failed `usermod` | failed usermod |
| Never see the operator as a group member | failed usermod (third run) |
| Always add the source lines | failed usermod |
| Unreadable `/etc/group` counts as "group exists" | unreadable group file |
| Drop the lockfile cleanup command | stale lockfiles |
| Crash when a lockfile disappears | lockfile vanishes |
| List every network interface for removal | lingering monitor interfaces |
| Drop the monitor interface cleanup command | lingering monitor interfaces |

## Gaps left on purpose

The 31 statements still missed are mostly "this could not be read, so say nothing"
fallbacks for `/sys` and `/etc/group`, plus the adapter description text and a few
one-line parser branches. A test for them would mostly repeat the code.

## Commands and results

Python 3.11.18, in a venv built from the hash-pinned `dev.txt`.

```
pytest -q --cov=lynceus.cli.bootstrap_kismet ... tests/test_bootstrap_kismet_*.py
  before:  169 passed, 643 statements, 83 missed, 87%
  after:   192 passed, 651 statements, 31 missed, 95%

pytest -q tests/test_bootstrap_kismet_flows.py    (before the fixes)
  11 failed, 12 passed

pytest -q    (full suite, run as 4 parallel slices covering all 270 test files)
  1399 passed, 4 skipped, 12 deselected              exit 0
  1 failed, 1718 passed, 9 deselected                exit 1
  2 failed, 1288 passed, 2 skipped, 9 deselected     exit 1
  1369 passed, 34 deselected                         exit 0
  total: 5774 passed, 6 skipped, 3 failed  (5783 = 5760 on main + 23 new)

ruff check .                                         exit 0, All checks passed!
python scripts/check_identifier_hygiene.py           exit 0, OK
```

### The 3 failures

None is in this task's files. All three come from the environment of this run, which
was a container running as root:

- `test_setup_wizard.py::test_main_refuses_existing_config_without_reconfigure` and
  `::test_main_returns_zero_on_full_skip_probes_run` fail because the wizard refuses to
  run as root. They fail the same way on unchanged `main`. With the user id faked as
  non-root, all of `test_setup_wizard.py` passes on this branch.
- `test_packaging.py::test_wheel_install_finds_migrations` hit its 120-second limit
  while pip was downloading packages. Run alone on this branch, it passes.

The test named in the task, `test_install_sh_system_dry_run_mentions_venv_path`, passed.

### The 6 skips

- 2 in `test_install_sh.py` (lines 232 and 283): they need a non-root user, so **they
  did not run here**.
- 1 in `test_import_argus.py`: needs the Argus export from another repository.
- 1 in `test_watchlist_literal_stems.py`: no system dictionary here.
- 2 in `test_forms_submit_their_own_defaults.py`: `/watchful` and `/probes` have no
  form field for that test to check.

The new test file also passes with all of root's special permissions removed.
`ruff format --check` was not run: it fails by design.

## Open questions and follow-ups

Found but not fixed, because they are not failure flows or need a file outside this task:

1. **`--dry-run --reset-config` gives a wrong preview (verified).** With `wlan0` already
   in the config, the preview says "no changes needed", while the real run writes a fresh
   file and adds the line. The preview reads the old file, which a real run has moved away.
2. **A truncated key could be accepted.** Verified: `gpg --dearmor` exits 0 on a key cut
   off partway. Python raises an error when the server states the length, and that case is
   now handled. Assumed, not tested: a server or proxy that states no length could deliver
   a short key unnoticed. The apt source would then exist, so later runs would skip the key
   step and not repair it. Checking for the key's END line would close this, but existing
   tests use fake keys without one, and those files were outside this task.
3. **Docs to update:** `BACKLOG.md` still says 59%, and lists eight functions as uncovered
   that now have tests. `CHANGELOG.md` needs an entry for the five fixes.
