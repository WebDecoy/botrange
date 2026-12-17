.PHONY: build test ci docs-check image sbom release-check image-snapshot quickstart clean-local prerequisites offline-demo check-actions coverage-demo workbench-package

build:
	mkdir -p bin
	go build -trimpath -o bin/botrange ./cmd/botrange

coverage-demo: build
	@set -eu; evidence=$$(mktemp); trap 'rm -f "$$evidence"' EXIT; \
		python3 examples/coverage/demo.py > "$$evidence"; \
		bin/botrange coverage examples/coverage/policy.json "$$evidence" --strict

test:
	go test ./...
	scripts/check-prerequisites_test.sh
	python3 scripts/check-adapter-contract.py
	python3 -m unittest scripts/audit-provenance_test.py
	python3 -m unittest scripts/check-public-privacy_test.py
	python3 -m unittest scripts/verify-public-source_test.py
	python3 -m unittest scripts/verify-workbench-package_test.py
	scripts/action-execute_test.sh
	scripts/stage-ci-artifacts_test.sh
	scripts/stage-release-artifacts_test.sh
	scripts/merge-image-snapshots_test.sh

ci:
	go vet ./...
	go test -race ./...
	scripts/action-execute_test.sh
	scripts/stage-ci-artifacts_test.sh
	scripts/stage-release-artifacts_test.sh
	scripts/merge-image-snapshots_test.sh
	cd reference-app && npm ci --ignore-scripts && npm test
	cd sdk/typescript && npm ci --ignore-scripts && npm run build && npm test
	cd sdk/python && uv run --frozen python test_sdk.py
	cd docs-site && npm ci --ignore-scripts && npm audit --audit-level=moderate && npm run build

docs-check:
	cd docs-site && npm ci --ignore-scripts && npm audit --audit-level=moderate && npm run build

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
	for architecture in amd64 arm64; do \
		docker buildx build --platform "linux/$$architecture" \
			--sbom=generator=docker.io/docker/buildkit-syft-scanner@sha256:a190379321cf51fba8c284a1834555b55e7bf58d577d574db23370461defc430 \
			--provenance=mode=max,version=v1 \
			--output "type=oci,dest=$$snapshot_dir/$$architecture,tar=false" \
			--metadata-file "$$snapshot_dir/$$architecture-metadata.json" .; \
	done; \
	scripts/merge-image-snapshots.sh \
		"$$snapshot_dir/amd64" "$$snapshot_dir/amd64-metadata.json" \
		"$$snapshot_dir/arm64" "$$snapshot_dir/arm64-metadata.json" \
		"$$snapshot_dir/botrange.oci.tar" "$$snapshot_dir/metadata.json"; \
	scripts/verify-image-snapshot.sh "$$snapshot_dir/botrange.oci.tar" "$$snapshot_dir/metadata.json"

quickstart: build image
	bin/botrange init
	bin/botrange run

clean-local:
	-bin/botrange stop

prerequisites:
	scripts/check-prerequisites.sh --cli-only

check-actions: build
	cd reference-app && npm ci --ignore-scripts && npm run build
	node examples/action-check/run.mjs

offline-demo: build
	scripts/offline-first-success.sh

workbench-package: ui
	python3 scripts/package-workbench.py botrange-workbench.zip
	python3 scripts/verify-workbench-package.py botrange-workbench.zip

.PHONY: ui ui-test
ui:
	cd ui && npm ci --ignore-scripts --no-fund && npm run build
	go build -mod=readonly -o bin/botrange ./cmd/botrange

ui-test: ui
	go test ./internal/uiserver ./internal/assessment
	cd ui && npm test
