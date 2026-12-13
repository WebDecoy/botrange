#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
binary=${BOTRANGE_BINARY:-$root/bin/botrange}
output=${1:-$root/.botrange/offline-first-success}
if [[ ! -x "$binary" ]]; then printf 'BotRange binary not found at %s. Run `make build` for CLI-only use or `make ui` for the viewer-enabled binary.\n' "$binary" >&2; exit 1; fi
if [[ -e "$output" ]]; then printf 'Refusing to overwrite %s. Choose a new output directory.\n' "$output" >&2; exit 1; fi
mkdir -p "$output"
set +e
"$binary" assess --ci --ci-min-coverage 50 --investigation "$root/testdata/assessment/domains/commerce-regression-observations.json" --workflows "$root/testdata/assessment/domains/commerce-workflows.yaml" --output-dir "$output/failing" >"$output/failing.txt" 2>&1
failure_code=$?
set -e
if [[ "$failure_code" != 2 ]]; then printf 'Expected the frozen synthetic regression to return code 2, got %s.\n' "$failure_code" >&2; exit 1; fi
baseline_sha=$(shasum -a 256 "$output/failing/assessment.json" | awk '{print $1}')
"$binary" assess --investigation "$root/testdata/assessment/domains/commerce-observations.json" --workflows "$root/testdata/assessment/domains/commerce-workflows.yaml" --baseline "$output/failing/assessment.json" --baseline-sha256 "$baseline_sha" --output-dir "$output/repaired" >"$output/repaired.txt"
python3 - "$output/repaired/assessment.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1], encoding="utf-8"))
entries = {x["workflow_id"]: x["state"] for x in r["comparison"]["entries"]}
workflows = {x["id"]: x["state"] for x in r["workflows"]}
if entries.get("place-order") != "resolved" or workflows.get("view-catalog") != "untested":
    raise SystemExit("the comparable repair or preserved unknown was not retained")
PY
for state in failing repaired; do
  "$binary" bundle create --source "$output/$state" --output "$output/$state.brbundle" >/dev/null
  "$binary" bundle verify --bundle "$output/$state.brbundle" >/dev/null
done
printf 'offline_demo=complete\nfailing_code=2\nrepair=resolved\nunknown=view-catalog\nauthentication=unsigned\n'
printf 'Open both saved results with: %q ui --read-only --report %q --report %q\n' "$binary" "$output/failing.brbundle" "$output/repaired.brbundle"
