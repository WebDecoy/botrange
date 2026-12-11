#!/usr/bin/env bash
set -euo pipefail

layout=${1:?usage: verify-image-snapshot.sh <oci-layout.tar> <metadata.json>}
metadata=${2:?usage: verify-image-snapshot.sh <oci-layout.tar> <metadata.json>}

[[ -f "$layout" && ! -L "$layout" ]]
[[ -f "$metadata" && ! -L "$metadata" ]]
jq -e 'type == "object"' "$metadata" >/dev/null

work_dir=$(mktemp -d "${TMPDIR:-/tmp}/botrange-image-verify.XXXXXX")
cleanup() {
  find "$work_dir" -depth -delete
}
trap cleanup EXIT

while IFS= read -r member; do
  case "$member" in
    oci-layout|index.json|blobs|blobs/|blobs/sha256|blobs/sha256/) ;;
    blobs/sha256/[0-9a-f][0-9a-f]*)
      digest=${member#blobs/sha256/}
      [[ $digest =~ ^[0-9a-f]{64}$ ]]
      ;;
    *)
      printf 'unexpected OCI archive member: %s\n' "$member" >&2
      exit 1
      ;;
  esac
done < <(tar -tf "$layout")

duplicate_member=$(tar -tf "$layout" | sort | uniq -d | head -n 1)
[[ -z $duplicate_member ]] || {
  printf 'duplicate OCI archive member: %s\n' "$duplicate_member" >&2
  exit 1
}

tar -xf "$layout" -C "$work_dir"
if find "$work_dir" -type l -print -quit | grep -q .; then
  printf 'OCI archive contains a symbolic link\n' >&2
  exit 1
fi
jq -e '.imageLayoutVersion == "1.0.0"' "$work_dir/oci-layout" >/dev/null
jq -e '.schemaVersion == 2 and .mediaType == "application/vnd.oci.image.index.v1+json" and (.manifests | length) == 1' "$work_dir/index.json" >/dev/null

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

while IFS= read -r -d '' blob; do
  expected=${blob##*/}
  actual=$(sha256_file "$blob")
  [[ $actual == "$expected" ]] || {
    printf 'OCI blob digest mismatch: expected %s, got %s\n' "$expected" "$actual" >&2
    exit 1
  }
done < <(find "$work_dir/blobs/sha256" -type f -print0)

index_digest=$(jq -r '.manifests[0].digest' "$work_dir/index.json")
[[ $index_digest =~ ^sha256:[0-9a-f]{64}$ ]]
metadata_digest=$(jq -r '."containerimage.digest"' "$metadata")
[[ $metadata_digest == "$index_digest" ]]
index_file="$work_dir/blobs/sha256/${index_digest#sha256:}"

jq -e '
  .schemaVersion == 2 and
  .mediaType == "application/vnd.oci.image.index.v1+json" and
  ([.manifests[] | select(.platform.os == "linux" and (.platform.architecture == "amd64" or .platform.architecture == "arm64"))] | length) == 2 and
  ([.manifests[] | select(.platform.os == "unknown" and .platform.architecture == "unknown" and .annotations."vnd.docker.reference.type" == "attestation-manifest")] | length) == 2 and
  (.manifests | length) == 4
' "$index_file" >/dev/null

platforms=$(jq -r '[.manifests[] | select(.platform.os == "linux") | (.platform.os + "/" + .platform.architecture)] | sort | join(",")' "$index_file")
[[ $platforms == "linux/amd64,linux/arm64" ]]

for platform in linux/amd64 linux/arm64; do
  os=${platform%/*}
  architecture=${platform#*/}
  image_digest=$(jq -r --arg os "$os" --arg architecture "$architecture" '.manifests[] | select(.platform.os == $os and .platform.architecture == $architecture) | .digest' "$index_file")
  [[ $image_digest =~ ^sha256:[0-9a-f]{64}$ ]]
  image_file="$work_dir/blobs/sha256/${image_digest#sha256:}"
  jq -e '.schemaVersion == 2 and .mediaType == "application/vnd.oci.image.manifest.v1+json" and .config.mediaType == "application/vnd.oci.image.config.v1+json" and (.layers | length) > 0' "$image_file" >/dev/null

  attestation_digest=$(jq -r --arg image_digest "$image_digest" '.manifests[] | select(.annotations."vnd.docker.reference.digest" == $image_digest and .annotations."vnd.docker.reference.type" == "attestation-manifest") | .digest' "$index_file")
  [[ $attestation_digest =~ ^sha256:[0-9a-f]{64}$ ]]
  attestation_file="$work_dir/blobs/sha256/${attestation_digest#sha256:}"
  jq -e --arg image_digest "$image_digest" '
    .schemaVersion == 2 and
    .mediaType == "application/vnd.oci.image.manifest.v1+json" and
    .artifactType == "application/vnd.docker.attestation.manifest.v1+json" and
    .subject.digest == $image_digest and
    ([.layers[].annotations."in-toto.io/predicate-type"] | sort) == ["https://slsa.dev/provenance/v1", "https://spdx.dev/Document"]
  ' "$attestation_file" >/dev/null

  while IFS= read -r predicate_digest; do
    predicate_file="$work_dir/blobs/sha256/${predicate_digest#sha256:}"
    jq -e '._type == "https://in-toto.io/Statement/v1" and (.predicateType == "https://spdx.dev/Document" or .predicateType == "https://slsa.dev/provenance/v1")' "$predicate_file" >/dev/null
  done < <(jq -r '.layers[].digest' "$attestation_file")
done

printf 'image_snapshot_platforms=2 sbom_attestations=2 provenance_attestations=2 digest=%s\n' "$index_digest"
