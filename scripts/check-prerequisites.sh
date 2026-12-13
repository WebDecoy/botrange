#!/usr/bin/env bash
set -euo pipefail
mode=${1:---cli-only}
case "$mode" in --cli-only|--viewer) ;; *) printf 'usage: %s [--cli-only|--viewer]\n' "$0" >&2; exit 2 ;; esac
missing=0
require() { if ! command -v "$1" >/dev/null 2>&1; then printf 'missing: %s. %s\n' "$1" "$2" >&2; missing=1; fi; }
require go 'Install Go 1.27 or newer, or use a prebuilt BotRange binary.'
if command -v go >/dev/null 2>&1; then
  go_version=$(go env GOVERSION 2>/dev/null || true)
  case "$go_version" in go1.2[7-9]*|go1.[3-9][0-9]*|go[2-9].*) ;; *) printf 'unsupported: %s. BotRange source builds require Go 1.27 or newer.\n' "${go_version:-unknown Go}" >&2; missing=1 ;; esac
fi
if [[ "$mode" == --viewer ]]; then
  require node 'Use Node 24.16 or newer in the 24.x line, or Node 26 or newer.'
  require npm 'Install npm with the supported Node runtime.'
  if command -v node >/dev/null 2>&1; then
    node_version=$(node -p 'process.versions.node' 2>/dev/null || true)
    node_major=${node_version%%.*}; node_rest=${node_version#*.}; node_minor=${node_rest%%.*}
    if ! { [[ "$node_major" == 24 && "$node_minor" -ge 16 ]] || [[ "$node_major" -ge 26 ]]; }; then
      printf 'unsupported: Node %s. Node 24.14 and older 24.x releases cannot build the Angular workbench. Use the cached Node 24.16 command in docs/workbench.md or Node 26+.\n' "${node_version:-unknown}" >&2
      missing=1
    fi
  fi
fi
if (( missing )); then exit 1; fi
printf 'prerequisites=ready mode=%s\n' "${mode#--}"
