.PHONY: all build backend cli frontend ebpf clean run dev lint test fmt help

PROJECT_NAME := netpolicy-sandbox
CARGO := cargo
NPM := npm

EBPF_DIR := ebpf
BACKEND_DIR := backend
CLI_DIR := cli
FRONTEND_DIR := frontend
COMMON_DIR := common

all: build

help:
	@echo "Network Policy Sandbox Build System"
	@echo "===================================="
	@echo ""
	@echo "Targets:"
	@echo "  all        - Build everything (default)"
	@echo "  build      - Build backend and CLI"
	@echo "  backend    - Build backend service"
	@echo "  cli        - Build CLI tool"
	@echo "  frontend   - Install frontend dependencies"
	@echo "  ebpf       - Build eBPF kernel module (Linux only)"
	@echo "  run        - Run backend in simulation mode"
	@echo "  run-ebpf   - Run backend with eBPF (Linux, requires root)"
	@echo "  dev        - Run frontend dev server"
	@echo "  lint       - Run cargo clippy and fmt checks"
	@echo "  fmt        - Format all Rust code"
	@echo "  test       - Run tests"
	@echo "  clean      - Clean all build artifacts"
	@echo ""
	@echo "Environment Variables:"
	@echo "  BIND_ADDR  - Backend bind address (default: 0.0.0.0:8080)"
	@echo "  RUST_LOG   - Log level (default: info)"

build: backend cli

common:
	@echo "Building common library..."
	@$(CARGO) build --package netpolicy-common --release

backend: common
	@echo "Building backend service..."
	@$(CARGO) build --package netpolicy-backend --release

backend-ebpf: common
	@echo "Building backend service with eBPF support..."
	@$(CARGO) build --package netpolicy-backend --release --features ebpf

cli: common
	@echo "Building CLI tool..."
	@$(CARGO) build --package netpolicy-cli --release

frontend:
	@echo "Installing frontend dependencies..."
	@cd $(FRONTEND_DIR) && $(NPM) install

ebpf:
	@echo "Building eBPF kernel module..."
	@cd $(EBPF_DIR) && $(MAKE) all

run:
	@echo "Starting backend in simulation mode..."
	@RUST_LOG=info $(CARGO) run --package netpolicy-backend

run-ebpf: ebpf backend-ebpf
	@echo "Starting backend with eBPF support (requires root)..."
	@sudo RUST_LOG=info ./target/release/netpolicy-backend

dev:
	@echo "Starting frontend dev server..."
	@cd $(FRONTEND_DIR) && $(NPM) run dev

lint:
	@echo "Running clippy..."
	@$(CARGO) clippy --all-targets --all-features -- -D warnings
	@echo "Running fmt check..."
	@$(CARGO) fmt --all --check

fmt:
	@echo "Formatting Rust code..."
	@$(CARGO) fmt --all

test:
	@echo "Running tests..."
	@$(CARGO) test --all

clean:
	@echo "Cleaning build artifacts..."
	@$(CARGO) clean
	@cd $(EBPF_DIR) && $(MAKE) clean 2>/dev/null || true
	@rm -rf $(FRONTEND_DIR)/node_modules
	@rm -rf $(FRONTEND_DIR)/dist
	@echo "Clean complete"

install: build
	@echo "Installing binaries..."
	@install -m 755 target/release/netpolicy-backend /usr/local/bin/
	@install -m 755 target/release/netpolicy /usr/local/bin/
	@echo "Installation complete"

uninstall:
	@echo "Uninstalling binaries..."
	@rm -f /usr/local/bin/netpolicy-backend
	@rm -f /usr/local/bin/netpolicy
	@echo "Uninstallation complete"
