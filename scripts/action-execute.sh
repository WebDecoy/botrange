#!/usr/bin/env bash
set -euo pipefail

mode=${BOTRANGE_ACTION_MODE:-compare}
binary=${BOTRANGE_ACTION_BINARY:?BOTRANGE_ACTION_BINARY is required}
repository=${GITHUB_WORKSPACE:?GITHUB_WORKSPACE is required}
summary=${GITHUB_STEP_SUMMARY:?GITHUB_STEP_SUMMARY is required}
outputs=${GITHUB_OUTPUT:?GITHUB_OUTPUT is required}
temporary=${RUNNER_TEMP:?RUNNER_TEMP is required}

case "$mode" in
  compare|run|run-and-compare) ;;
  *) echo "mode must be compare, run, or run-and-compare" >&2; exit 2 ;;
esac

safe_relative() {
  local value=$1
  [[ -n "$value" && "$value" != /* && "$value" != "." && ! "$value" =~ (^|/)\.\.(/|$) ]]
}

existing_repository_path() {
  local value=$1
  if ! safe_relative "$value"; then
    echo "artifact paths must be nonempty repository-relative paths without parent traversal" >&2
    return 1
  fi
  local resolved
  resolved=$(realpath "$repository/$value")
  case "$resolved" in
    "$repository"/*) printf '%s\n' "$resolved" ;;
    *) echo "artifact path escapes GITHUB_WORKSPACE" >&2; return 1 ;;
  esac
}

repository_relative() {
  local resolved
  resolved=$(realpath "$1")
  case "$resolved" in
    "$repository"/*) printf '%s\n' "${resolved#"$repository"/}" ;;
    *) echo "generated artifact escaped GITHUB_WORKSPACE" >&2; return 1 ;;
  esac
}

append_summary() {
  local heading=$1
  local file=$2
  {
    printf '### %s\n\n' "$heading"
    echo '```text'
    cat "$file"
    echo '```'
  } >> "$summary"
}

run_log=$(mktemp "$temporary/botrange-action-run.XXXXXX")
compare_log=$(mktemp "$temporary/botrange-action-compare.XXXXXX")
trap 'rm -f "$run_log" "$compare_log"' EXIT

current_manifest=${BOTRANGE_CURRENT_MANIFEST:-}
current_report=${BOTRANGE_CURRENT_REPORT:-}
current_html=
run_directory=

if [[ "$mode" == "run" || "$mode" == "run-and-compare" ]]; then
  workspace=${BOTRANGE_ACTION_WORKSPACE:-.botrange-action}
  if ! safe_relative "$workspace"; then
    echo "workspace must be a nonempty repository-relative path without parent traversal" >&2
    exit 2
  fi
  workspace_path="$repository/$workspace"
  if [[ -e "$workspace_path" || -L "$workspace_path" ]]; then
    echo "run workspace already exists; refusing to overwrite $workspace" >&2
    exit 2
  fi
  cd "$repository"
  set +e
  "$binary" init --workspace "$workspace_path" 2>&1 | tee "$run_log"
  init_status=${PIPESTATUS[0]}
  set -e
  if [[ $init_status -ne 0 ]]; then
    append_summary "BotRange local initialization failed" "$run_log"
    exit "$init_status"
  fi
  set +e
  "$binary" run --ci --config "$workspace_path/config.yaml" 2>&1 | tee -a "$run_log"
  run_status=${PIPESTATUS[0]}
  set -e
  append_summary "BotRange local reference run" "$run_log"
  if [[ $run_status -ne 0 ]]; then
    exit "$run_status"
  fi
  generated_manifest=$(sed -n 's/^manifest=//p' "$run_log" | tail -n 1)
  generated_report=$(sed -n 's/^report_json=//p' "$run_log" | tail -n 1)
  generated_html=$(sed -n 's/^report_html=//p' "$run_log" | tail -n 1)
  if [[ -z "$generated_manifest" || -z "$generated_report" || -z "$generated_html" ]]; then
    echo "run completed without reporting its artifact paths" >&2
    exit 1
  fi
  current_manifest=$(repository_relative "$generated_manifest")
  current_report=$(repository_relative "$generated_report")
  current_html=$(repository_relative "$generated_html")
  run_directory=$(dirname "$current_manifest")
fi

if [[ "$mode" == "compare" || "$mode" == "run-and-compare" ]]; then
  baseline_manifest=$(existing_repository_path "${BOTRANGE_BASELINE_MANIFEST:-}")
  baseline_report=$(existing_repository_path "${BOTRANGE_BASELINE_REPORT:-}")
  baseline_sha=${BOTRANGE_BASELINE_SHA256:-}
  if [[ ! "$baseline_sha" =~ ^[a-f0-9]{64}$ ]]; then
    echo "baseline-sha256 must be exactly 64 lowercase hexadecimal characters" >&2
    exit 2
  fi
  current_manifest_path=$(existing_repository_path "$current_manifest")
  current_report_path=$(existing_repository_path "$current_report")
  set +e
  "$binary" ci compare \
    --baseline-manifest "$baseline_manifest" \
    --baseline-report "$baseline_report" \
    --baseline-sha256 "$baseline_sha" \
    --current-manifest "$current_manifest_path" \
    --current-report "$current_report_path" \
    --classification-drop "${BOTRANGE_CLASSIFICATION_DROP:-0.10}" \
    --mitigation-drop "${BOTRANGE_MITIGATION_DROP:-0.10}" \
    --false-positive-rise "${BOTRANGE_FALSE_POSITIVE_RISE:-0.05}" \
    --new-finding-severity "${BOTRANGE_NEW_FINDING_SEVERITY:-none}" \
    --change-axis "${BOTRANGE_CHANGE_AXIS:-none}" \
    --baseline-change-value "${BOTRANGE_BASELINE_CHANGE_VALUE:-}" \
    --current-change-value "${BOTRANGE_CURRENT_CHANGE_VALUE:-}" 2>&1 | tee "$compare_log"
  compare_status=${PIPESTATUS[0]}
  set -e
  append_summary "BotRange regression gate" "$compare_log"
else
  compare_status=0
fi

if [[ -n "$current_manifest" ]]; then echo "current-manifest=$current_manifest" >> "$outputs"; fi
if [[ -n "$current_report" ]]; then echo "current-report=$current_report" >> "$outputs"; fi
if [[ -n "$current_html" ]]; then echo "current-html=$current_html" >> "$outputs"; fi
if [[ -n "$run_directory" ]]; then echo "run-directory=$run_directory" >> "$outputs"; fi

exit "$compare_status"
