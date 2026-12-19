DOCKER ?= docker
IMAGE_NAME ?= linode-dyndns
IMAGE_TAG ?= latest
IMAGE := $(IMAGE_NAME):$(IMAGE_TAG)

.PHONY: build test
build:
	$(DOCKER) build -t $(IMAGE) .

test:
	CGO_ENABLED=0 go test ./...
