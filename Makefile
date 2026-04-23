APP=vibescan

.PHONY: build tidy test

build:
	go build -o bin/$(APP) ./cmd/vibescan

tidy:
	go mod tidy

test:
	go test ./...
