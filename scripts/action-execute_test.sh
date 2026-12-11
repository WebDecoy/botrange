#!/usr/bin/env bash
set -euo pipefail

repository=$(cd "$(dirname "$0")/.." && pwd)
fixture=$(mktemp -d "$repository/.tmp-action-execute.XXXXXX")
runtime=$(mktemp -d "${TMPDIR:-/tmp}/botrange-action-execute.XXXXXX")
trap 'rm -r "$fixture" "$runtime"' EXIT

printf '{}\n' > "$fixture/baseline-manifest.json"
printf '{}\n' > "$fixture/baseline-report.json"
printf '{}\n' > "$fixture/current-manifest.json"
printf '{}\n' > "$fixture/current-report.json"
chmod 0640 "$fixture"/*.json

printf '%s\n' \
  '#!/usr/bin/env bash' \
  'set -euo pipefail' \
  'for value in "$@"; do' \
  '  case "$value" in *.json) [[ -r "$value" ]] || exit 9 ;; esac' \
  'done' \
  'printf '\''{"schema":"regression-gate.v1","comparable":true,"failed":true}\n'\''' \
  'echo "botrange: fixture regression" >&2' \
  'exit 1' > "$runtime/botrange"
chmod 0700 "$runtime/botrange"

relative=${fixture#"$repository"/}
set +e
GITHUB_WORKSPACE="$repository" \
RUNNER_TEMP="$runtime" \
GITHUB_STEP_SUMMARY="$runtime/summary.md" \
GITHUB_OUTPUT="$runtime/output" \
BOTRANGE_ACTION_BINARY="$runtime/botrange" \
BOTRANGE_ACTION_MODE=compare \
BOTRANGE_BASELINE_MANIFEST="$relative/baseline-manifest.json" \
BOTRANGE_BASELINE_REPORT="$relative/baseline-report.json" \
BOTRANGE_BASELINE_SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
BOTRANGE_CURRENT_MANIFEST="$relative/current-manifest.json" \
BOTRANGE_CURRENT_REPORT="$relative/current-report.json" \
"$repository/scripts/action-execute.sh" >/dev/null 2>&1
exit_code=$?
set -e

[[ $exit_code -eq 1 ]]
grep -q '"failed":true' "$runtime/summary.md"
grep -q 'botrange: fixture regression' "$runtime/summary.md"
grep -q "current-manifest=$relative/current-manifest.json" "$runtime/output"
grep -q "current-report=$relative/current-report.json" "$runtime/output"
echo "action_execute_tests=passed"
