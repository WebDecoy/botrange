.PHONY: build test ci image sbom release-check quickstart clean-local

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

quickstart: build image
	bin/botrange init
	bin/botrange run

clean-local:
	-bin/botrange stop
