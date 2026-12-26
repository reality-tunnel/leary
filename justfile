default:
    @just --list

check: fmt-check lint wasm-build test ts-check

fmt-check:
    cargo fmt --all -- --check
    npm run fmt:check

lint: oxc-dedupe
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo clippy -p leary-wasm --target wasm32-wasip1 --locked -- -D warnings
    npm run lint

oxc-dedupe:
    @out=$(cargo tree -d -e normal --workspace --target all --locked) && if printf '%s\n' "$out" | grep -E '^oxc_'; then echo "duplicate oxc_* crates: pin leary's oxc deps to psychoscript's exact version" >&2; exit 1; fi

wasm-build:
    cargo build -p leary-wasm --target wasm32-wasip1 --release --locked

test:
    cargo test --workspace --locked

ts-check: wasm-build
    npm run build:ts
    npx tsc -p tsconfig.test.json
    npm test
    npm run build:examples
    npm run lint:examples
    npm run test:examples

fmt:
    cargo fmt --all
    npm run fmt
