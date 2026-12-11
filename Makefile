.PHONY: build test image sbom quickstart clean-local

build:
	mkdir -p bin
	go build -trimpath -o bin/botrange ./cmd/botrange

test:
	go test ./...
	scripts/action-execute_test.sh

image:
	docker build --pull=false -t botrange:dev .

sbom:
	scripts/generate-sbom.sh botrange:dev

quickstart: build image
	bin/botrange init
	bin/botrange run

clean-local:
	-bin/botrange stop
