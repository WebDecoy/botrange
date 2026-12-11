#!/usr/bin/env bash
set -euo pipefail

repository=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
fixture=$(mktemp -d /tmp/botrange-release-artifacts.XXXXXX)
cleanup() {
  find "$fixture" -depth -delete
}
trap cleanup EXIT

source_directory="$fixture/source"
destination_directory="$fixture/upload"
mkdir -p "$source_directory"

for platform in darwin_amd64 darwin_arm64 linux_amd64 linux_arm64; do
  archive="botrange_0.0.0-snapshot_${platform}.tar.gz"
  printf 'archive:%s\n' "$platform" > "$source_directory/$archive"
  printf '{"spdxVersion":"SPDX-2.3"}\n' > "$source_directory/$archive.sbom.json"
done
printf 'fixture checksums\n' > "$source_directory/checksums.txt"
printf 'must not be uploaded\n' > "$source_directory/artifacts.json"
mkdir "$source_directory/botrange_linux_amd64_v1"
printf 'must not be uploaded\n' > "$source_directory/botrange_linux_amd64_v1/botrange"

"$repository/scripts/stage-release-artifacts.sh" "$source_directory" "$destination_directory"

[[ $(find "$destination_directory" -mindepth 1 -maxdepth 1 -type f | wc -l | tr -d ' ') = 9 ]]
[[ ! -e "$destination_directory/artifacts.json" ]]
[[ ! -e "$destination_directory/botrange_linux_amd64_v1" ]]

missing_source="$fixture/missing-source"
mkdir "$missing_source"
if "$repository/scripts/stage-release-artifacts.sh" "$missing_source" "$fixture/missing-upload" >/dev/null 2>&1; then
  echo 'release artifact staging accepted missing required files' >&2
  exit 1
fi

symlink_source="$fixture/symlink-source"
cp -R "$source_directory" "$symlink_source"
rm "$symlink_source/checksums.txt"
ln -s "$source_directory/checksums.txt" "$symlink_source/checksums.txt"
if "$repository/scripts/stage-release-artifacts.sh" "$symlink_source" "$fixture/symlink-upload" >/dev/null 2>&1; then
  echo 'release artifact staging accepted a symlink' >&2
  exit 1
fi

echo 'stage_release_artifact_tests=passed'
