#!/usr/bin/env bash
set -euo pipefail

amd64_layout=${1:?usage: merge-image-snapshots.sh <amd64-layout-dir> <amd64-metadata> <arm64-layout-dir> <arm64-metadata> <output-tar> <output-metadata>}
amd64_metadata=${2:?usage: merge-image-snapshots.sh <amd64-layout-dir> <amd64-metadata> <arm64-layout-dir> <arm64-metadata> <output-tar> <output-metadata>}
arm64_layout=${3:?usage: merge-image-snapshots.sh <amd64-layout-dir> <amd64-metadata> <arm64-layout-dir> <arm64-metadata> <output-tar> <output-metadata>}
arm64_metadata=${4:?usage: merge-image-snapshots.sh <amd64-layout-dir> <amd64-metadata> <arm64-layout-dir> <arm64-metadata> <output-tar> <output-metadata>}
output_tar=${5:?usage: merge-image-snapshots.sh <amd64-layout-dir> <amd64-metadata> <arm64-layout-dir> <arm64-metadata> <output-tar> <output-metadata>}
output_metadata=${6:?usage: merge-image-snapshots.sh <amd64-layout-dir> <amd64-metadata> <arm64-layout-dir> <arm64-metadata> <output-tar> <output-metadata>}

[[ ! -e "$output_tar" && ! -e "$output_metadata" ]]
[[ -d "$amd64_layout" && ! -L "$amd64_layout" ]]
[[ -d "$arm64_layout" && ! -L "$arm64_layout" ]]
[[ -f "$amd64_metadata" && ! -L "$amd64_metadata" ]]
[[ -f "$arm64_metadata" && ! -L "$arm64_metadata" ]]

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

validate_layout() {
  local layout=$1
  local metadata=$2
  local architecture=$3

  if [[ -n $(find "$layout" -type l -print -quit) ]]; then
    printf 'OCI layout contains a symbolic link: %s\n' "$layout" >&2
    return 1
  fi
  while IFS= read -r entry; do
    relative=${entry#"$layout"/}
    case "$relative" in
      oci-layout|index.json|blobs|blobs/sha256|ingest) ;;
      blobs/sha256/[0-9a-f][0-9a-f]*)
        digest=${relative#blobs/sha256/}
        [[ $digest =~ ^[0-9a-f]{64}$ ]] || {
          printf 'invalid OCI blob name: %s\n' "$digest" >&2
          return 1
        }
        ;;
      *)
        printf 'unexpected OCI layout entry: %s\n' "$relative" >&2
        return 1
        ;;
    esac
  done < <(find "$layout" -mindepth 1 -print | LC_ALL=C sort)

  jq -e '.imageLayoutVersion == "1.0.0"' "$layout/oci-layout" >/dev/null || return 1
  jq -e '.schemaVersion == 2 and .mediaType == "application/vnd.oci.image.index.v1+json" and (.manifests | length) == 1' "$layout/index.json" >/dev/null || return 1
  jq -e 'type == "object"' "$metadata" >/dev/null || return 1

  while IFS= read -r -d '' blob; do
    expected=${blob##*/}
    actual=$(sha256_file "$blob")
    [[ $actual == "$expected" ]] || {
      printf 'OCI blob digest mismatch: expected %s, got %s\n' "$expected" "$actual" >&2
      return 1
    }
  done < <(find "$layout/blobs/sha256" -type f -print0)

  local index_digest
  index_digest=$(jq -r '.manifests[0].digest' "$layout/index.json")
  [[ $index_digest =~ ^sha256:[0-9a-f]{64}$ ]] || {
    printf 'invalid platform index digest: %s\n' "$index_digest" >&2
    return 1
  }
  [[ $(jq -r '."containerimage.digest"' "$metadata") == "$index_digest" ]] || {
    printf 'platform metadata digest does not match index: %s\n' "$architecture" >&2
    return 1
  }
  local index_file="$layout/blobs/sha256/${index_digest#sha256:}"
  [[ -f "$index_file" && ! -L "$index_file" ]] || {
    printf 'platform index blob is missing: %s\n' "$index_file" >&2
    return 1
  }
  jq -e --arg architecture "$architecture" '
    .schemaVersion == 2 and
    .mediaType == "application/vnd.oci.image.index.v1+json" and
    ([.manifests[] | select(.platform.os == "linux" and .platform.architecture == $architecture)] | length) == 1 and
    ([.manifests[] | select(.platform.os == "unknown" and .platform.architecture == "unknown" and .annotations."vnd.docker.reference.type" == "attestation-manifest")] | length) == 1 and
    (.manifests | length) == 2
  ' "$index_file" >/dev/null || {
    printf 'OCI source layout is not an exact linux/%s image plus attestation index\n' "$architecture" >&2
    return 1
  }
  printf '%s\n' "$index_digest"
}

amd64_digest=$(validate_layout "$amd64_layout" "$amd64_metadata" amd64)
arm64_digest=$(validate_layout "$arm64_layout" "$arm64_metadata" arm64)

work_dir=$(mktemp -d "${TMPDIR:-/tmp}/botrange-image-merge.XXXXXX")
cleanup() {
  find "$work_dir" -depth -delete
}
trap cleanup EXIT
merged="$work_dir/layout"
mkdir -p "$merged/blobs/sha256"

for layout in "$amd64_layout" "$arm64_layout"; do
  while IFS= read -r -d '' blob; do
    destination="$merged/blobs/sha256/${blob##*/}"
    if [[ -e "$destination" ]]; then
      cmp -s "$blob" "$destination" || {
        printf 'different content shares OCI digest name %s\n' "${blob##*/}" >&2
        exit 1
      }
      continue
    fi
    ln "$blob" "$destination" 2>/dev/null || cp -p "$blob" "$destination"
  done < <(find "$layout/blobs/sha256" -type f -print0)
done

amd64_index="$amd64_layout/blobs/sha256/${amd64_digest#sha256:}"
arm64_index="$arm64_layout/blobs/sha256/${arm64_digest#sha256:}"
combined_index="$work_dir/combined-index.json"
jq -c -S -s '
  {
    schemaVersion: 2,
    mediaType: "application/vnd.oci.image.index.v1+json",
    manifests: (
      [.[].manifests[]] |
      sort_by(
        (if .platform.os == "linux" then 0 else 1 end),
        .platform.architecture,
        (.annotations."vnd.docker.reference.digest" // "")
      )
    )
  }
' "$amd64_index" "$arm64_index" > "$combined_index"

jq -e '
  ([.manifests[] | select(.platform.os == "linux" and (.platform.architecture == "amd64" or .platform.architecture == "arm64"))] | length) == 2 and
  ([.manifests[] | select(.platform.os == "unknown" and .platform.architecture == "unknown" and .annotations."vnd.docker.reference.type" == "attestation-manifest")] | length) == 2 and
  (.manifests | length) == 4
' "$combined_index" >/dev/null

combined_digest=$(sha256_file "$combined_index")
combined_size=$(wc -c < "$combined_index" | tr -d ' ')
mv "$combined_index" "$merged/blobs/sha256/$combined_digest"
jq -c -S -n \
  --arg digest "sha256:$combined_digest" \
  --argjson size "$combined_size" \
  '{
    schemaVersion: 2,
    mediaType: "application/vnd.oci.image.index.v1+json",
    manifests: [{
      mediaType: "application/vnd.oci.image.index.v1+json",
      digest: $digest,
      size: $size
    }]
  }' > "$merged/index.json"
printf '{"imageLayoutVersion":"1.0.0"}\n' > "$merged/oci-layout"

jq -c -S -n \
  --arg digest "sha256:$combined_digest" \
  --arg amd64 "$amd64_digest" \
  --arg arm64 "$arm64_digest" \
  '{
    "containerimage.digest": $digest,
    "botrange.platform_indexes": {
      "linux/amd64": $amd64,
      "linux/arm64": $arm64
    }
  }' > "$output_metadata"

tar -C "$merged" -cf "$output_tar" oci-layout index.json blobs
printf 'merged_image_snapshot_platforms=2 digest=sha256:%s\n' "$combined_digest"
