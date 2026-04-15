BINARY := keymode
PKG := github.com/brandondkong/keymode
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS := -ldflags "-s -w -X main.version=$(VERSION)"

.PHONY: build run test lint clean migrate

build:
	go build $(LDFLAGS) -o bin/$(BINARY) ./cmd/keymode

run: build
	./bin/$(BINARY) serve

test:
	go test ./... -race -cover

lint:
	golangci-lint run ./...

clean:
	rm -rf bin/

migrate: build
	./bin/$(BINARY) migrate
