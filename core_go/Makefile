.PHONY: sync-static build build-static vet test clean

sync-static:
	@mkdir -p internal/web/static
	@cp -f ../modules/hexstrike/static/index.html internal/web/static/index.html

build: sync-static
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ../bin/fixpraja-core ./cmd/fixpraja-core

build-static: build

vet: sync-static
	go vet ./...

test: sync-static
	go test -v ./...

clean:
	rm -f ../bin/fixpraja-core
