#!/usr/bin/env bash
set -euo pipefail

repository=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
fixture=$(mktemp -d "${TMPDIR:-/tmp}/botrange-image-merge-test.XXXXXX")
cleanup() {
  find "$fixture" -depth -delete
}
trap cleanup EXIT

sha256_text() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | awk '{print $1}'
  else
    shasum -a 256 | awk '{print $1}'
  fi
}

store_blob() {
  local layout=$1
  local content=$2
  local digest
  digest=$(printf '%s' "$content" | sha256_text)
  printf '%s' "$content" > "$layout/blobs/sha256/$digest"
  printf 'sha256:%s\n' "$digest"
}

blob_size() {
  local layout=$1
  local digest=$2
  wc -c < "$layout/blobs/sha256/${digest#sha256:}" | tr -d ' '
}

make_layout() {
  local architecture=$1
  local layout=$2
  local metadata=$3
  mkdir -p "$layout/blobs/sha256"
  printf '{"imageLayoutVersion":"1.0.0"}\n' > "$layout/oci-layout"

  local config_digest layer_digest spdx_digest provenance_digest empty_config_digest
  config_digest=$(store_blob "$layout" "$(jq -cn --arg architecture "$architecture" '{architecture:$architecture,os:"linux"}')")
  layer_digest=$(store_blob "$layout" "fixture-layer-$architecture")
  spdx_digest=$(store_blob "$layout" '{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://spdx.dev/Document","subject":[],"predicate":{}}')
  provenance_digest=$(store_blob "$layout" '{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1","subject":[],"predicate":{}}')
  empty_config_digest=$(store_blob "$layout" '{}')

  local image_manifest image_digest
  image_manifest=$(jq -cn \
    --arg config "$config_digest" \
    --argjson config_size "$(blob_size "$layout" "$config_digest")" \
    --arg layer "$layer_digest" \
    --argjson layer_size "$(blob_size "$layout" "$layer_digest")" \
    '{
      schemaVersion:2,
      mediaType:"application/vnd.oci.image.manifest.v1+json",
      config:{mediaType:"application/vnd.oci.image.config.v1+json",digest:$config,size:$config_size},
      layers:[{mediaType:"application/vnd.oci.image.layer.v1.tar+gzip",digest:$layer,size:$layer_size}]
    }')
  image_digest=$(store_blob "$layout" "$image_manifest")

  local attestation_manifest attestation_digest
  attestation_manifest=$(jq -cn \
    --arg subject "$image_digest" \
    --argjson subject_size "$(blob_size "$layout" "$image_digest")" \
    --arg config "$empty_config_digest" \
    --argjson config_size "$(blob_size "$layout" "$empty_config_digest")" \
    --arg spdx "$spdx_digest" \
    --argjson spdx_size "$(blob_size "$layout" "$spdx_digest")" \
    --arg provenance "$provenance_digest" \
    --argjson provenance_size "$(blob_size "$layout" "$provenance_digest")" \
    '{
      schemaVersion:2,
      mediaType:"application/vnd.oci.image.manifest.v1+json",
      artifactType:"application/vnd.docker.attestation.manifest.v1+json",
      subject:{mediaType:"application/vnd.oci.image.manifest.v1+json",digest:$subject,size:$subject_size},
      config:{mediaType:"application/vnd.oci.empty.v1+json",digest:$config,size:$config_size},
      layers:[
        {mediaType:"application/vnd.in-toto+json",digest:$spdx,size:$spdx_size,annotations:{"in-toto.io/predicate-type":"https://spdx.dev/Document"}},
        {mediaType:"application/vnd.in-toto+json",digest:$provenance,size:$provenance_size,annotations:{"in-toto.io/predicate-type":"https://slsa.dev/provenance/v1"}}
      ]
    }')
  attestation_digest=$(store_blob "$layout" "$attestation_manifest")

  local nested_index nested_digest
  nested_index=$(jq -cn \
    --arg architecture "$architecture" \
    --arg image "$image_digest" \
    --argjson image_size "$(blob_size "$layout" "$image_digest")" \
    --arg attestation "$attestation_digest" \
    --argjson attestation_size "$(blob_size "$layout" "$attestation_digest")" \
    '{
      schemaVersion:2,
      mediaType:"application/vnd.oci.image.index.v1+json",
      manifests:[
        {mediaType:"application/vnd.oci.image.manifest.v1+json",digest:$image,size:$image_size,platform:{os:"linux",architecture:$architecture}},
        {mediaType:"application/vnd.oci.image.manifest.v1+json",digest:$attestation,size:$attestation_size,platform:{os:"unknown",architecture:"unknown"},annotations:{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":$image}}
      ]
    }')
  nested_digest=$(store_blob "$layout" "$nested_index")
  jq -cn \
    --arg digest "$nested_digest" \
    --argjson size "$(blob_size "$layout" "$nested_digest")" \
    '{schemaVersion:2,mediaType:"application/vnd.oci.image.index.v1+json",manifests:[{mediaType:"application/vnd.oci.image.index.v1+json",digest:$digest,size:$size}]}' \
    > "$layout/index.json"
  jq -cn --arg digest "$nested_digest" '{"containerimage.digest":$digest}' > "$metadata"
}

make_layout amd64 "$fixture/amd64" "$fixture/amd64-metadata.json"
make_layout arm64 "$fixture/arm64" "$fixture/arm64-metadata.json"

"$repository/scripts/merge-image-snapshots.sh" \
  "$fixture/amd64" "$fixture/amd64-metadata.json" \
  "$fixture/arm64" "$fixture/arm64-metadata.json" \
  "$fixture/merged.tar" "$fixture/merged-metadata.json"
verification=$("$repository/scripts/verify-image-snapshot.sh" "$fixture/merged.tar" "$fixture/merged-metadata.json")
[[ $verification == image_snapshot_platforms=2* ]]

if "$repository/scripts/merge-image-snapshots.sh" \
  "$fixture/arm64" "$fixture/arm64-metadata.json" \
  "$fixture/amd64" "$fixture/amd64-metadata.json" \
  "$fixture/swapped.tar" "$fixture/swapped-metadata.json" >/dev/null 2>&1; then
  printf 'merge accepted layouts assigned to the wrong platforms\n' >&2
  exit 1
fi

mkdir "$fixture/arm64/ingest"
printf 'partial' > "$fixture/arm64/ingest/partial"
if "$repository/scripts/merge-image-snapshots.sh" \
  "$fixture/amd64" "$fixture/amd64-metadata.json" \
  "$fixture/arm64" "$fixture/arm64-metadata.json" \
  "$fixture/ingest.tar" "$fixture/ingest-metadata.json" >/dev/null 2>&1; then
  printf 'merge accepted content in the OCI ingest directory\n' >&2
  exit 1
fi
find "$fixture/arm64/ingest" -depth -delete

ln -s /etc/passwd "$fixture/arm64/untrusted-link"
if "$repository/scripts/merge-image-snapshots.sh" \
  "$fixture/amd64" "$fixture/amd64-metadata.json" \
  "$fixture/arm64" "$fixture/arm64-metadata.json" \
  "$fixture/symlink.tar" "$fixture/symlink-metadata.json" >/dev/null 2>&1; then
  printf 'merge accepted a symbolic link\n' >&2
  exit 1
fi
unlink "$fixture/arm64/untrusted-link"

amd64_blobs=("$fixture/amd64/blobs/sha256/"*)
printf 'tampered' >> "${amd64_blobs[0]}"
if "$repository/scripts/merge-image-snapshots.sh" \
  "$fixture/amd64" "$fixture/amd64-metadata.json" \
  "$fixture/arm64" "$fixture/arm64-metadata.json" \
  "$fixture/tampered.tar" "$fixture/tampered-metadata.json" >/dev/null 2>&1; then
  printf 'merge accepted a blob whose content did not match its digest\n' >&2
  exit 1
fi

printf 'merge_image_snapshot_tests=passed\n'
