# The one gate. CI runs exactly `just check`; run it before every push.

default:
    @just --list

# Everything a PR must pass, cheapest first.
check: fmt-check lint deny build test vm-check

fmt-check:
    cargo fmt --all -- --check

# `-D warnings` also catches unfulfilled `#[expect]`s, so stale exceptions fail too.
lint:
    cargo clippy --all-targets --locked -- -D warnings

deny:
    cargo deny --locked check

# TS lint + strict typecheck (tools, SDK, scripts) + bundles.
build:
    npm run build

test: build
    cargo test --locked

# Load every bundle in the real VM.
vm-check: build
    cargo run --quiet --locked -- check dist/tools

fmt:
    cargo fmt --all

# Regenerate the TS capability wrappers from src/caps.rs. `cargo test` fails while they're stale.
codegen:
    cargo run --quiet --locked -- codegen tools/services/capabilities.ts
