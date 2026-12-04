.PHONY: all rust python test clean

RUST_DIR := rust-tools/flaghunt
PY_DIR := python-tools
VENV_DIR := $(PY_DIR)/.venv
FLAGHUNT_BIN := $(RUST_DIR)/target/release/flaghunt

all: rust python

rust:
	@echo "==> Building flaghunt (release)..."
	cd $(RUST_DIR) && cargo build --release
	@echo "==> Binary ready: $(FLAGHUNT_BIN)"

python:
	@echo "==> Setting up Python virtual environment..."
	python3 -m venv $(VENV_DIR)
	@echo "==> Python venv ready at $(VENV_DIR)"
	@echo "==> Activate with: source $(VENV_DIR)/bin/activate"

test:
	@echo "==> Running Rust unit tests..."
	cd $(RUST_DIR) && cargo test
	@echo "==> Smoke-testing Python tools..."
	python3 $(PY_DIR)/autodecode.py "Q1RGe2F1dG9kZWNvZGVfb2t9"

clean:
	cd $(RUST_DIR) && cargo clean
	rm -rf $(VENV_DIR)
