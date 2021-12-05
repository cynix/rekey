all: build

build: build-darwin-amd64 build-freebsd-amd64 build-freebsd-arm64

clean: clean-darwin-amd64 clean-freebsd-amd64 build-freebsd-arm64

.PHONY: all build clean

VERSION ?= $(shell [ -d .git ] && git describe --tags --always --dirty=-dev)
VERSION := $(shell echo $(VERSION) | sed 's/^v//')

LDFLAGS=-ldflags "-X=main.Version=$(VERSION)"

build-%:
	env OSARCH=$* sh -c 'env GOOS=$${OSARCH%-*} GOARCH=$${OSARCH#*-} $(GOFLAGS) go build -o bin/$*/rekey $(LDFLAGS) .'

clean-%:
	rm bin/$*/rekey
