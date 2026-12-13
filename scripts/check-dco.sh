#!/usr/bin/env bash
set -euo pipefail
range=${1:?usage: check-dco.sh <base..head>}
# Process substitution can hide a failed rev-list (e.g. an unfetched PR head).
# Certify only a nonempty range, using Git's trailer parser, never body text.
if [[ "$range" != *..* || "$range" = *...* || "$range" = -* || "$range" = ..* || "$range" = *.. ]]; then
  echo 'dco=failed invalid range' >&2
  exit 2
fi
commits=$(git rev-list --reverse --end-of-options "$range" --)
if [[ -z "$commits" ]]; then
  echo 'dco=failed empty range' >&2
  exit 2
fi
missing=0
while IFS= read -r commit; do
  trailers=$(git show -s --format='%(trailers:key=Signed-off-by,valueonly)' "$commit")
  if ! grep -Eq '^[^<>[:cntrl:]]+ <[^<>[:space:]]+@[^<>[:space:]]+>$' <<< "$trailers"; then
    printf 'missing_dco=%s\n' "$commit" >&2
    missing=$((missing + 1))
  fi
done <<< "$commits"
if (( missing )); then
  printf 'dco=failed missing=%d\n' "$missing" >&2
  exit 1
fi
printf 'dco=passed range=%s\n' "$range"
