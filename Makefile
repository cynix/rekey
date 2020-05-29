all: build

build: build-darwin build-freebsd

clean: clean-darwin clean-freebsd

.PHONY: all build clean

VERSION ?= $(shell [ -d .git ] && git describe --tags --always --dirty=-dev)
VERSION := $(shell echo $(VERSION) | sed 's/^v//')

LDFLAGS=-ldflags "-X=main.Version=$(VERSION)"

build-%:
	GOOS=$* $(GOFLAGS) go build -o bin/$*/rekey $(LDFLAGS) .

clean-%:
	rm bin/$*/rekey
