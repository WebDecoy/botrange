.PHONY: build test image quickstart clean-local

build:
	mkdir -p bin
	go build -trimpath -o bin/botrange ./cmd/botrange

test:
	go test ./...

image:
	docker build --pull=false -t botrange:dev .

quickstart: build image
	bin/botrange init
	bin/botrange run

clean-local:
	-bin/botrange stop
