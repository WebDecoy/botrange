#!/usr/bin/env bash
set -euo pipefail

distribution=${1:-dist}
version=0.0.0-snapshot

[[ -f "$distribution/artifacts.json" ]]
[[ -f "$distribution/checksums.txt" ]]

for platform in darwin_amd64 darwin_arm64 linux_amd64 linux_arm64; do
  archive="$distribution/botrange_${version}_${platform}.tar.gz"
  [[ -f "$archive" ]]
  members=$(tar -tzf "$archive")
  for member in botrange LICENSE NOTICE README.md SUPPORT.md THIRD-PARTY.md; do
    grep -Fxq "$member" <<< "$members"
  done
done

archive_count=$(jq '[.[] | select(.type == "Archive")] | length' "$distribution/artifacts.json")
binary_count=$(jq '[.[] | select(.type == "Binary")] | length' "$distribution/artifacts.json")
sbom_count=$(jq '[.[] | select(.type == "SBOM")] | length' "$distribution/artifacts.json")
[[ $archive_count -eq 4 ]]
[[ $binary_count -eq 4 ]]
[[ $sbom_count -eq 4 ]]

for expected in darwin/amd64 darwin/arm64 linux/amd64 linux/arm64; do
  os=${expected%/*}
  arch=${expected#*/}
  jq -e --arg os "$os" --arg arch "$arch" \
    'any(.[]; .type == "Archive" and .goos == $os and .goarch == $arch)' \
    "$distribution/artifacts.json" >/dev/null
done

while IFS= read -r sbom; do
  jq -e '.spdxVersion == "SPDX-2.3"' "$sbom" >/dev/null
done < <(find "$distribution" -maxdepth 1 -type f -name '*.sbom.json' | sort)

echo "release_snapshot_platforms=4 archives=4 binaries=4 sboms=4"
