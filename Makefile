VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test vet install
build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/stakeout .

install:
	go install -trimpath -ldflags "$(LDFLAGS)" .

vet:
	go vet ./...

test: vet
	go test ./...
