#!/bin/sh
set -eu

image=${1:-botrange:dev}
syft_bin=${SYFT_BIN:-syft}
output_dir=docs/sbom

if ! command -v "$syft_bin" >/dev/null 2>&1; then
  echo "syft is required; validated version is v1.57.2" >&2
  exit 1
fi

mkdir -p "$output_dir"
"$syft_bin" scan "docker:$image" --quiet --output "spdx-json=$output_dir/botrange-image.spdx.json"
go list -m -json all | python3 scripts/sanitize-go-modules.py > "$output_dir/core-go-modules.json"
(
  cd tools/caddy
  go list -m -json all | python3 ../../scripts/sanitize-go-modules.py > ../../docs/sbom/caddy-go-modules.json
)
(
  cd tools/quicprobe
  go list -m -json all | python3 ../../scripts/sanitize-go-modules.py > ../../docs/sbom/quic-probe-go-modules.json
)
(
  cd reference-app
  npm sbom --package-lock-only --omit dev --sbom-format cyclonedx --sbom-type application > ../docs/sbom/reference-app.cdx.json
)

(
  cd ui
  npm sbom --package-lock-only --sbom-format cyclonedx --sbom-type application > ../docs/sbom/workbench.cdx.json
)

echo "generated image, core, Caddy, QUIC probe, workbench and reference application inventories in $output_dir"
