default:
    @just --list

check: fmt-check lint wasm-build test ts-check

fmt-check:
    cargo fmt --all -- --check
    npm run fmt:check

lint:
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo clippy -p leary-wasm --target wasm32-wasip1 --locked -- -D warnings
    npm run lint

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
