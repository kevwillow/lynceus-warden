"""Drop CodeQL's `py/should-use-with` results that are in tests/.

Usage: python3 drop_test_style_results.py <folder of .sarif files>

codeql.yml runs this between the analysis and the upload. The rule is a
readability suggestion with no security tag. Every other rule, and this rule
anywhere outside tests/, is left exactly as CodeQL reported it.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

RULE = "py/should-use-with"
FOLDER = "tests/"


def is_dropped(result: dict) -> bool:
    if result.get("ruleId") != RULE:
        return False
    uris = [
        loc.get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "")
        for loc in result.get("locations", [])
    ]
    # No location, or any location outside tests/, means keep it.
    return bool(uris) and all(uri.startswith(FOLDER) for uri in uris)


def main(folder: str) -> int:
    files = sorted(Path(folder).glob("*.sarif"))
    if not files:
        print(f"::error::no .sarif file in {folder}; there is nothing to upload")
        return 1
    for path in files:
        sarif = json.loads(path.read_text(encoding="utf-8"))
        kept = dropped = 0
        for run in sarif["runs"]:
            results = run.get("results")
            if results is None:
                continue
            run["results"] = [r for r in results if not is_dropped(r)]
            kept += len(run["results"])
            dropped += len(results) - len(run["results"])
        path.write_text(json.dumps(sarif), encoding="utf-8")
        print(f"{path.name}: kept {kept}, dropped {dropped} ({RULE} in {FOLDER})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
