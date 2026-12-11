#!/usr/bin/env bash
set -euo pipefail

repository=$(cd "$(dirname "$0")/.." && pwd)
fixture=$(mktemp -d "${TMPDIR:-/tmp}/botrange-stage-ci.XXXXXX")
trap 'rm -r "$fixture"' EXIT

run="$fixture/run"
destination="$fixture/staged"
cell=aaaaaaaaaaaaaaaaaaaaaaaa
mkdir -p "$run/cells/$cell/evidence" "$run/keys"
for file in manifest.json manifest.jws report.json report.html events.jsonl; do
  printf 'fixture\n' > "$run/$file"
done
printf '{"schema":"finding.v1"}\n' > "$run/cells/$cell/evidence/shareable.json"
printf '{"schema":"model-action-transcript.v1"}\n' > "$run/cells/$cell/evidence/model-action-transcript.json"
printf 'private\n' > "$run/cells/$cell/evidence/private.enc.json"
printf 'secret\n' > "$run/cells/$cell/input.json"
printf 'key\n' > "$run/keys/evidence.key"

"$repository/scripts/stage-ci-artifacts.sh" "$run" "$destination" >/dev/null
[[ $(find "$destination" -type f | wc -l | tr -d ' ') == 7 ]]
[[ -f "$destination/cells/$cell/evidence/shareable.json" ]]
[[ -f "$destination/cells/$cell/evidence/model-action-transcript.json" ]]
[[ ! -e "$destination/cells/$cell/evidence/private.enc.json" ]]
[[ ! -e "$destination/cells/$cell/input.json" ]]
[[ ! -e "$destination/keys/evidence.key" ]]

rm -r "$destination"
rm "$run/report.json"
ln -s "$run/manifest.json" "$run/report.json"
set +e
"$repository/scripts/stage-ci-artifacts.sh" "$run" "$destination" >/dev/null 2>&1
status=$?
set -e
[[ $status -ne 0 ]]

echo "stage_ci_artifacts_tests=passed"
