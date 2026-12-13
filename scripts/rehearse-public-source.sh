#!/usr/bin/env bash
set -euo pipefail

repository=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
archive=${1:?usage: rehearse-public-source.sh <source-export.zip>}
case "$archive" in
  /*) ;;
  *) archive=$(cd "$(dirname "$archive")" && pwd)/$(basename "$archive") ;;
esac

python3 "$repository/scripts/verify-public-source.py" "$archive" >/dev/null
stage=$(mktemp -d "${TMPDIR:-/tmp}/botrange-public-source.XXXXXXXX")
cleanup() {
  find "$stage" -depth -delete
}
trap cleanup EXIT

unzip -q "$archive" -d "$stage/source"
cd "$stage/source"
scripts/check-prerequisites.sh --cli-only >/dev/null
python3 scripts/check-adapter-contract.py >/dev/null
export GOCACHE="$stage/go-cache"
go build -buildvcs=false -mod=readonly -trimpath -o "$stage/botrange" ./cmd/botrange
go test -mod=readonly ./internal/evidencebundle ./internal/exporter ./internal/signing ./internal/uiserver
go test -mod=readonly ./internal/assessment -skip '^TestLocalModelContract$'
go test -mod=readonly ./internal/cli -run 'TestBundleCLISeparatesIntegrityFromTrustedAuthentication|TestAssessCLIReportsWorkflowPolicyDecision|TestExportAssessmentSARIFCLIUsesLogicalLocationsOnly'
BOTRANGE_BINARY="$stage/botrange" scripts/offline-first-success.sh "$stage/first-success" >/dev/null
printf 'public_source_rehearsal=passed\nauthentication=unsigned\n'
