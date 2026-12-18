VERSION ?= $(shell git describe --tags --dirty 2>/dev/null || echo 0.2.1)
LDFLAGS := -s -w -X github.com/theLabXHQ/jsift/cli.Version=$(VERSION)

.PHONY: build wasm test vet selfcheck release-snapshot
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/jsift ./cmd/jsift

# scanning engine as a browser-callable WebAssembly module, plus Go's loader
wasm:
	GOOS=js GOARCH=wasm go build -trimpath -ldflags "$(LDFLAGS)" -o examples/wasm/jsift.wasm ./cmd/jsift-wasm
	cp "$$(go env GOROOT)/lib/wasm/wasm_exec.js" examples/wasm/wasm_exec.js 2>/dev/null || \
	 cp "$$(go env GOROOT)/misc/wasm/wasm_exec.js" examples/wasm/wasm_exec.js

test: selfcheck
	go test ./...

# every detector must find the secret its own example declares
selfcheck:
	go run ./internal/selfcheck

vet:
	go vet ./...

# local cross-build of every release target (needs goreleaser)
release-snapshot:
	goreleaser release --snapshot --clean
