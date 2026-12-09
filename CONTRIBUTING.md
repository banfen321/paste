# Contributing

Thanks for helping. paste is small on purpose; please open an issue before a large change so the design can be discussed.

## Ground rules

- **Security problems: do not open a public issue.** See [SECURITY.md](SECURITY.md).
- Licence: contributions are accepted under the project's terms (MIT OR Apache-2.0). Sign off every commit
  (`git commit -s`, DCO). Dependencies must be permissive (MIT, Apache, BSD); CI rejects copyleft ones.
- Cryptography is not improvised: new primitives or formats start as a change to [docs/PROTOCOL.md](docs/PROTOCOL.md)
  with test vectors, and the Rust core and the Go verifier must agree on them.

## Build and test

```sh
go vet ./... && go test -race -count=1 -coverprofile=cover.out ./...   # server (SQLite; set PASTE_TEST_POSTGRES_URL for PostgreSQL too)
sh scripts/covercheck.sh                                               # coverage ratchet
node --test web-test/hl.test.js web-test/media.test.js web-test/passkey.test.js web-test/devices.test.js
cd core && cargo test --locked && cargo clippy --all-targets -- -D warnings && cargo fmt --check   # Rust core
```

The WASM module in `cmd/paste/static/wasm/` is built from `core/wasm` (`TARGET=web sh scripts/build-wasm.sh`) and checked
in; CI fails when it differs from a fresh build.

## What a change needs

1. **Tests in the same change.** A new behaviour or endpoint ships with tests; a bug fix starts with a test that fails
   without the fix. Offline and deterministic: inject clocks, no real network, no sleeps. See [TESTING.md](TESTING.md).
2. The coverage ratchet stays green (`scripts/covercheck.sh`); never edit `.coverage-baseline` by hand, use `--update`
   after writing the test.
3. `staticcheck`, `gofmt`, `go vet`, `cargo clippy` and `cargo fmt` are clean; the race detector passes.
4. User-facing text and docs are updated (README, `docs/`); security-relevant behaviour is described in
   `docs/SECURITY-ASSESSMENT-*.md` or the protocol document.

## Style

Match the surrounding code. Keep changes focused: a diff should trace to the issue it closes.
