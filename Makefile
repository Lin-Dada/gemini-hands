.PHONY: build build-bundled linux linux-amd64 linux-arm64 darwin-arm64 release test clean

build:
	mkdir -p bin
	CGO_ENABLED=0 go build -o bin/gemini-hands ./cmd/gemini-hands

build-bundled:
	./scripts/fetch-cloudflared.sh
	mkdir -p bin
	go build -tags embed_cloudflared -o bin/gemini-hands ./cmd/gemini-hands

linux: linux-amd64

linux-amd64:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/gemini-hands-linux-amd64 ./cmd/gemini-hands

linux-arm64:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o bin/gemini-hands-linux-arm64 ./cmd/gemini-hands

darwin-arm64:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o bin/gemini-hands-darwin-arm64 ./cmd/gemini-hands

release: build linux-amd64 linux-arm64 darwin-arm64

test:
	go test ./...

clean:
	rm -f bin/gemini-hands bin/gemini-hands-linux-amd64 bin/gemini-hands-linux-arm64 bin/gemini-hands-darwin-arm64 internal/tunnel/embedded/cloudflared.gz
