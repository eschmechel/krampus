GO ?= go
BIN := bin

.PHONY: test build server proto clean

test:
	$(GO) vet ./...
	$(GO) test ./...

build:
	mkdir -p $(BIN)
	CGO_ENABLED=0 $(GO) build -trimpath -o $(BIN)/krampus-server ./server
	CGO_ENABLED=0 $(GO) build -trimpath -o $(BIN)/krampus-ctl ./ctl
	CGO_ENABLED=0 $(GO) build -trimpath -o $(BIN)/krampus-gate ./gate

# Regenerates internal/interceptorpb from proto/ (needs buf, protoc-gen-go, protoc-gen-go-grpc).
proto:
	buf generate

# Runs the game server against data/cases with state under state/server.
# Needs an admin token file: head -c 32 /dev/urandom | base64 > state/admin.token; chmod 600 state/admin.token
server: build
	$(BIN)/krampus-server -cases data/cases -state state/server -token-file state/admin.token

clean:
	rm -rf $(BIN)
