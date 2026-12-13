#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
stage=$(mktemp -d "${TMPDIR:-/tmp}/botrange-prereq.XXXXXXXX")
trap 'find "$stage" -depth -delete' EXIT
mkdir "$stage/bin"
cat >"$stage/bin/go" <<'EOF'
#!/bin/sh
printf 'go1.27.0\n'
EOF
cat >"$stage/bin/node" <<'EOF'
#!/bin/sh
printf '24.14.0\n'
EOF
cat >"$stage/bin/npm" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 0700 "$stage/bin/"*
PATH="$stage/bin:/usr/bin:/bin" "$root/scripts/check-prerequisites.sh" --cli-only | grep -q 'prerequisites=ready'
if PATH="$stage/bin:/usr/bin:/bin" "$root/scripts/check-prerequisites.sh" --viewer 2>"$stage/error"; then echo 'Node 24.14 was accepted' >&2; exit 1; fi
grep -q 'Node 24.14.0' "$stage/error"
sed -i.bak 's/24\.14\.0/24.16.0/' "$stage/bin/node"
PATH="$stage/bin:/usr/bin:/bin" "$root/scripts/check-prerequisites.sh" --viewer | grep -q 'prerequisites=ready'
