# LoRa alert link review

Review only. No code was changed.

## In scope

- Branch `feat/mesh-alerts` at `13f615e02f8b5e89186f2831ce3d9ff17f660552`.
- The diff `c7b2ea669f904e8efcb7f9e1702942ea6511494e..13f615e`: the LoRa link's code, its settings,
  migration 030, the two systemd units, the `--with-mesh` part of `install.sh`, and the docs.
- Not in scope: anything before `c7b2ea6`, and anything that needs a real radio.

## Commands run

Python 3.11 in a venv, installed as `CONTRIBUTING.md` describes.

- `pytest -q`, the full suite, split by file into four parts that ran side by side
- `ruff check .`
- `python scripts/check_identifier_hygiene.py`
- `./install.sh --system --with-mesh --dry-run`
- Small local scripts that use the fake radio from the tests. They are not committed. Nothing was
  transmitted.

## Check results

- `ruff check .` and the identifier check passed.
- The full suite passed when run as a normal user. Two tests that build a wheel failed on the first
  try, because that user could not read the review machine's certificate file. With a readable copy,
  that part was run again in full and passed.
- When run as root, two tests in `tests/test_setup_wizard.py` failed, because the setup wizard
  refuses to run as root without `--system`. They fail the same way at `c7b2ea6`.

## Results

The results are in the review session, for the owner to read there.
