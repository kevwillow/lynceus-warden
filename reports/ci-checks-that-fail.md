# CI checks that must be able to fail

Branch `claude/ci-checks-that-fail`, from `main` at 3e4bd2a.

| File | Lines | Risk |
| --- | --- | --- |
| `.github/workflows/weekly.yml` | +86 -6 | Low. Only the audit job changes. It can now go red, which is the point. |
| `.github/workflows/codeql.yml` | +18 | Medium. Results now reach GitHub through a separate upload step. Watch the first run. |
| `.github/codeql/drop_test_style_results.py` | new, 52 | Low |
| `tests/test_ci_audit_gate.py` | new, 168 | None |

No product code changed. CI needs no new tool.

## 1. The dependency audit can fail

`pip-audit ... || true` always passed. `pip-audit`'s exit code is not enough
either (2.10.1, checked by running it): it exits 1 for a vulnerable package and
also 1 when it cannot reach the service, and exits 0 when given nothing to
audit. The step now reads the JSON report, which exists only if the audit
finished:

| Result | Exit | Message |
| --- | --- | --- |
| Known vulnerability | 1 | `Vulnerable dependency`: package, version, advisory, fixed version |
| No answer after 3 tries, nothing audited, or a package skipped | 2 | `Audit did not finish`: not a finding, re-run |
| Clean | 0 | |

It audits a fresh install of the project with the `ble` extra, in its own empty
environment, plus every lock file in `.github/requirements/`. Before, it audited
the runner's own Python with the project and the tools installed into it.

**Pull requests:** yes, but only those that change `pyproject.toml`,
`.github/requirements/` or `weekly.yml`. Those are the ones that can bring in a
vulnerable package. On every pull request, a newly published advisory would turn
unrelated work red. The Monday run covers that case. The slow `latest-deps` jobs
do not run on pull requests.

Proof: the committed step, extracted from the YAML and run with the real
`pip-audit`. The vulnerable file was kept outside the repo.

```
### this repo's dependencies
fresh install: 30 packages
.github/requirements/dev.txt: 43 packages
.github/requirements/runtime.txt: 27 packages
.github/requirements/tools.txt: 33 packages
No known vulnerabilities.
exit=0

### jinja2==2.11.2 (first of 10 lines)
::error title=Vulnerable dependency::jinja2 2.11.2 (fresh install): PYSEC-2021-66, fixed in 2.11.3
exit=1

### the old command on the same file
Found 10 known vulnerabilities in 1 package
exit=0

### service unreachable (proxy pointed at a closed port)
::error title=Audit did not finish::fresh install: no report after 3 attempts. This is not a vulnerability finding; re-run the job.
exit=2
```

## 2. Secret scan in CI: not added

- A CI scan runs after the push. This repo is public, so by then the secret is
  already out. Push protection acts before that.
- What GitHub's default patterns miss is generic secrets such as private keys.
  GitHub covers those with a setting, not a workflow: Settings, code security
  page, "Generic patterns", Enable. Its docs say push protection can block them too.
- A second scanner would be one more third-party binary to pin and trust.

Not verified: whether that setting is already on, or offered for this repo. The
token here cannot read it. If it is not offered, a CI scan would add something
and this answer should be revisited.

## 3. CodeQL failure on 57d03dd: GitHub's rate limit, not the code

The same commit passed on push (run 50207918922) and failed on the Monday
schedule (run 50727938097). In both failed jobs the analysis finished and the
upload was refused:

```
Uploading results
##[error]API rate limit exceeded for installation.
```

The upload gave up after about 14 seconds. What used up the limit is not in the
logs; only five other workflow runs started in the two hours before it.

It can happen again, but I did not add a retry:

- The pinned action refuses a second upload for the same category in one job. It
  marks the category as used before it uploads (`validateUniqueCategory`).
- A failed run is red, and the next push or Monday run uploads a full result.

If it happens, use "Re-run failed jobs" later.

## 4. `py/should-use-with` no longer reported for `tests/`

GitHub's docs describe two settings, and neither does this. `query-filters`
drops a rule everywhere. `paths-ignore` drops files from analysis, so every rule,
security included, would stop looking at `tests/`.

Instead, `analyze` uses `upload: failure-only`, which the action documents for
"users post-processing the SARIF file before uploading it". A short script then
removes this one rule's results in `tests/`, and `upload-sarif` (same action, same
commit) uploads the rest under the same category. The rule is tagged quality,
maintainability and readability, not security.

Proof: CodeQL 2.27.7, the version CI used, run on this branch with the same query
suite:

```
python.sarif: kept 188, dropped 1107 (py/should-use-with in tests/)
py/should-use-with in src/: 6 before, 6 after
every other result identical and in the same order: True
```

docs.github.com was not reachable from here, so I read the same pages from the
public `github/docs` repository (c65064d), and the action's source at its pinned
commit.

## Checks

| Command | Result |
| --- | --- |
| `pytest -q`, split into 4 parallel parts | 5762 passed, 6 skipped, **2 failed** |
| `ruff check .` | exit 0 |
| `python scripts/check_identifier_hygiene.py` | exit 0 |
| `actionlint` 1.7.7 (checksum verified), all workflows, no shellcheck installed | exit 0 |
| `actionlint` with shellcheck 0.12.0, the two changed workflows | exit 0 |

**The 2 failures** are `test_main_refuses_existing_config_without_reconfigure` and
`test_main_returns_zero_on_full_skip_probes_run` in `tests/test_setup_wizard.py`.
This container runs as root and the wizard refuses `--user` as root. They fail the
same way with main's copy of the tests. Run as a normal user, `test_setup_wizard.py`
and `test_install_sh.py` give 291 passed.

**The 6 skips:** 2 in `test_install_sh.py` (running as root; they ran in the
normal-user run), 1 no system dictionary, 1 no live Argus CSV, 2 pages with no
select to probe.

**Planted defects:** making the audit always exit 0, merging its two failure
codes, dropping other rules in `tests/`, and uploading before the filter each made
the new tests fail.

**Not verified:** the workflows have not run on GitHub. The upload step is checked
only against the action's source.

## Open questions

1. Start `codeql` by hand on this branch before merging? It is the only real test
   of the new upload step.
2. `actionlint` with shellcheck 0.12.0 reports `SC2337` warnings in
   `integrity.yml`, `packaging.yml` and `shellcheck.yml`, which I did not change.
   CI passes today, so its shellcheck is probably older. When the runner image
   updates, `integrity / workflows` will likely turn red.
3. `CONTRIBUTING.md` and `.claude/gates.md` list the CI gates and do not mention
   the audit. I do not own those files. Suggested row: `weekly / audit`, no known
   vulnerability in what an install or CI resolves.
