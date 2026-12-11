.PHONY: build test ci image sbom release-check image-snapshot quickstart clean-local

build:
	mkdir -p bin
	go build -trimpath -o bin/botrange ./cmd/botrange

test:
	go test ./...
	scripts/action-execute_test.sh
	scripts/stage-ci-artifacts_test.sh

ci:
	go vet ./...
	go test -race ./...
	scripts/action-execute_test.sh
	scripts/stage-ci-artifacts_test.sh
	cd reference-app && npm ci --ignore-scripts && npm test
	cd sdk/typescript && npm ci --ignore-scripts && npm run build && npm test
	cd sdk/python && uv run --frozen python test_sdk.py

image:
	docker build --pull=false -t botrange:dev .

sbom:
	scripts/generate-sbom.sh botrange:dev

release-check:
	goreleaser check

image-snapshot:
	@snapshot_dir=$$(mktemp -d "$${TMPDIR:-/tmp}/botrange-image-snapshot.XXXXXX"); \
	cleanup() { find "$$snapshot_dir" -depth -delete; }; \
	trap cleanup EXIT; \
	docker buildx build --platform linux/amd64,linux/arm64 \
		--sbom=generator=docker.io/docker/buildkit-syft-scanner@sha256:a190379321cf51fba8c284a1834555b55e7bf58d577d574db23370461defc430 \
		--provenance=mode=max,version=v1 \
		--output "type=oci,dest=$$snapshot_dir/botrange.oci.tar" \
		--metadata-file "$$snapshot_dir/metadata.json" .; \
	scripts/verify-image-snapshot.sh "$$snapshot_dir/botrange.oci.tar" "$$snapshot_dir/metadata.json"

quickstart: build image
	bin/botrange init
	bin/botrange run

clean-local:
	-bin/botrange stop
