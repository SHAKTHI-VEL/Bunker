VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -X github.com/YOUR_ORG/bunker/internal/cli.Version=$(VERSION)

.PHONY: build test test-int lint fmt docker

build:
	go build -ldflags "$(LDFLAGS)" -o bin/bunker ./cmd/bunker

docker:
	docker build --build-arg VERSION=$(VERSION) -t bunker:$(VERSION) .

test:
	go test ./... -race

test-int:
	go test -tags=integration ./...

lint:
	golangci-lint run

fmt:
	gofmt -s -w .
	goimports -w .
