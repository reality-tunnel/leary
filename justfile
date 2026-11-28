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
    @# Clippy's type bans don't see through aliases; the owning modules' aliases must stay private.
    @# grep exits 1 for "no match"; 0 (found) and 2 (couldn't read) both fail.
    @grep -rEn 'pub(\([^)]*\))?[[:space:]]+type[[:space:]]+(Vm|Cipher)\b' src; [ $? -eq 1 ] || { echo "the Vm/Cipher aliases must stay private"; exit 1; }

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
