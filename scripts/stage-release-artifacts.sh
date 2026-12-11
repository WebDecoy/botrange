#!/usr/bin/env bash
set -euo pipefail

source_directory=${1:?usage: stage-release-artifacts.sh <source-directory> <destination-directory>}
destination_directory=${2:?usage: stage-release-artifacts.sh <source-directory> <destination-directory>}
version=0.0.0-snapshot

if [[ ! -d "$source_directory" ]]; then
  echo "release artifact source is not a directory: $source_directory" >&2
  exit 1
fi
if [[ -e "$destination_directory" ]]; then
  echo "release artifact destination already exists: $destination_directory" >&2
  exit 1
fi

files=(
  "botrange_${version}_darwin_amd64.tar.gz"
  "botrange_${version}_darwin_amd64.tar.gz.sbom.json"
  "botrange_${version}_darwin_arm64.tar.gz"
  "botrange_${version}_darwin_arm64.tar.gz.sbom.json"
  "botrange_${version}_linux_amd64.tar.gz"
  "botrange_${version}_linux_amd64.tar.gz.sbom.json"
  "botrange_${version}_linux_arm64.tar.gz"
  "botrange_${version}_linux_arm64.tar.gz.sbom.json"
  "checksums.txt"
)

install -d -m 0750 "$destination_directory"
for relative_path in "${files[@]}"; do
  source_path="$source_directory/$relative_path"
  if [[ ! -f "$source_path" || -L "$source_path" ]]; then
    echo "required release artifact is missing, not regular, or a symlink: $relative_path" >&2
    exit 1
  fi
  install -m 0640 "$source_path" "$destination_directory/$relative_path"
done

staged_count=$(find "$destination_directory" -mindepth 1 -maxdepth 1 -type f | wc -l | tr -d ' ')
if [[ "$staged_count" != "${#files[@]}" ]]; then
  echo "unexpected staged release artifact count: $staged_count" >&2
  exit 1
fi

printf 'release_artifact_files=%s\n' "$staged_count"
