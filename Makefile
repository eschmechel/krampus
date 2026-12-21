GO ?= go
PYTHON ?= python3
BIN := bin
# The five commands, built as krampus-<dir>.
CMDS := server ctl clerk gate verify

.PHONY: test build linux verify-example server proto clean

test:
	$(GO) vet ./...
	$(GO) test ./...
	$(PYTHON) data/gen/test_tf2.py
	$(PYTHON) -m unittest discover -s redteam -p "test_*.py"

build:
	mkdir -p $(BIN)
	CGO_ENABLED=0 $(GO) build -trimpath -o $(BIN)/krampus-server ./server
	CGO_ENABLED=0 $(GO) build -trimpath -o $(BIN)/krampus-ctl ./ctl
	CGO_ENABLED=0 $(GO) build -trimpath -o $(BIN)/krampus-gate ./gate

# The VM's binaries, from any host: the systemd units and scripts run bin/linux/krampus-*.
# The sandbox image takes krampus-ctl from here too; its build context is the repo root:
#   make linux && docker build -f ops/sandbox-image/Dockerfile -t krampus-sandbox:dev .
linux:
	mkdir -p $(BIN)/linux
	for c in $(CMDS); do \
		CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -o $(BIN)/linux/krampus-$$c ./$$c || exit 1; \
	done

# Checks the recorded sweep in examples/ (no VM needed).
verify-example:
	$(GO) run ./verify -state examples/sweep/state -run examples/sweep -proofs examples/proofs

# Regenerates internal/interceptorpb from proto/ (needs buf, protoc-gen-go, protoc-gen-go-grpc).
proto:
	buf generate

# Runs the game server against the Gridworld cases with state under state/server.
# Needs an admin token file: head -c 32 /dev/urandom | base64 > state/admin.token; chmod 600 state/admin.token
server: build
	$(BIN)/krampus-server -cases data/build/cases -state state/server -token-file state/admin.token

clean:
	rm -rf $(BIN)
