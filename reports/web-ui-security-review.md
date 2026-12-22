# Web UI security review

- Reviewed commit: `3e4bd2a`
- Type: review only. No code, test or configuration was changed.
- Results: given to the repository owner privately, in the review session. This
  file deliberately says nothing about them, in either direction.

## In scope

`src/lynceus/webui/`, including its templates and static files, and the code it
calls where that was needed to follow a request:

- sign-in, passwords and sign-in throttling
- sessions and cookies
- CSRF on every state-changing route
- access checks on every route
- redirects
- logging of request data
- HTML escaping in the Jinja templates
- file downloads
- limits on input size and resource use

Two setups were considered: the default one that listens on this machine only,
and one exposed to a home network.

GitHub code scanning alerts could not be read from the review session (HTTP
403), so the matching code was located by hand.

## Not in scope

The setup wizard's own web server, the poller, the capture code, dependencies,
and the owner's real installation. Only local copies with made-up data were run.
Nothing was transmitted on Wi-Fi or Bluetooth.

## Commands run

Python 3.11 in a virtual environment, installed from the hash-pinned lock file.

| Command | Result |
| --- | --- |
| `pytest -q` | exit 1. Final run: 5751 passed, 6 skipped, 3 failed. Earlier run: 5752 passed, 6 skipped, 2 failed |
| `ruff check .` | exit 0 |
| `python scripts/check_identifier_hygiene.py` | exit 0, on full history |
| `lynceus-ui --config <temporary config>` | local copies for the review, since stopped |

The suite ran as four parallel `pytest -q` processes that together cover every
test file once.

Failures seen in both runs: `test_main_refuses_existing_config_without_reconfigure` and
`test_main_returns_zero_on_full_skip_probes_run` in `tests/test_setup_wizard.py`.
The review container runs as root, and the wizard refuses to run that way
without `--system`. Run as an ordinary user, `tests/test_setup_wizard.py` and
`tests/test_install_sh.py` gave 291 passed, exit 0, no skips.

The third failure, final run only:
`test_apply_stream_reports_a_cancelled_apply_instead_of_going_silent` in
`tests/test_setup_web_apply.py`. It passed in the earlier run and in 17 reruns
afterwards. It is a timing race in the test: the setup wizard job can finish
before the test cancels it. The wizard is outside this review's scope.

Skip reasons: two tests need a non-root user (they passed in the run above), two
pages have no constrained select to test, the optional Argus CSV is absent, and
the container has no system dictionary.
