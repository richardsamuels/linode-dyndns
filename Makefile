IMAGE_NAME := linode-dyndns
IMAGE_TAG := latest

.PHONY: build
build:
	docker build -t $(IMAGE_NAME):$(IMAGE_TAG) .
