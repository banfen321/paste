# Testing guide

## Run
```
go vet ./... && go test -race -count=1 -coverprofile=cover.out ./... && sh scripts/covercheck.sh
```
Run `-race` three times in a row before calling a change done.

PostgreSQL backend: set `PASTE_TEST_POSTGRES_URL` (e.g. a throw-away `docker run --rm -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:18-alpine`)
and the whole app suite runs against it, one fresh schema per test (`pgTestURL` in `internal/app/db_test.go`);
without it the suite uses SQLite and the PostgreSQL-only tests skip. CI: `test` (PostgreSQL service, coverage ratchet)
and `test-sqlite`. The ratchet total is measured with PostgreSQL on.

## Coverage ratchet (CI enforces it)
Total >= `.coverage-floor`; a function with 0% coverage must be in `.coverage-baseline` (it only shrinks);
a newly covered one is removed with `scripts/covercheck.sh --update`. A new function without a test fails the build.

## Rules for new code
Offline, deterministic (fake clock `Config.Now`),
assert behaviour, no secrets in logs/errors.

## Harnesses
- `internal/app/app_test.go`: `newEnv` (httptest server, temp data dir, fake clock), `client` (cookie jar, X-Paste header),
  `loginOK` (valid TOTP from the next 30 s step, no replay).
- `internal/blob`, `internal/totp`: pure unit tests (RFC 6238 vectors, tamper/truncate/reorder detection).

## State (2026-11-09)
Total 90%+, floor 90. Baseline: `main` (process entrypoint). Remaining uncovered lines are crypto/rand and SQLite error branches.
The browser JS (E2E crypto, zip builder) has no automated tests; the zip writer was checked once with Python `zipfile`.

## Bugs found by tests
Added with tests: recovery codes (`recovery_test.go`: two-factor rule, indistinguishable failures, a wrong code does not burn a TOTP step, limits, atomic claim, keyed hashes, migration backup; browser-checked once on localhost) and `internal/policy` (100% covered, table-driven) and `POST /api/password` (mutation-checked: removing the policy check, the current-password check, the TOTP check or the session revocation each fails a test). Browser UI form not verified in a real browser.
Fixed: F2 per-address lockout, F3 bounded Argon2 queue, F4 burn read released on abort, F5 trusted proxy hops, F7 MCP burn read released on unreadable blob (tests in fixes_test.go). F1 (blob.Seal reused the AES-GCM key and nonce for a given context; now a random per-seal salt, legacy values still open, tests in blob_test.go and app_test.go). Test defect fixed: 1-byte random plaintext matched ciphertext by chance (flaky).
Open: F6 Argon2 cost left on purpose, see docs/SECURITY-ASSESSMENT-2026-12-06.md.
Open (found by fuzzing 2026-12-07, by design, not a crash): a password-protected link or a `.paste` archive carries its own
Argon2id parameters, accepted up to `MAX_M_KIB` = 1 GiB and `MAX_T` = 16 (`core/src/link.rs`). Whoever creates a link can make
the recipient's tab spend minutes (or fail to allocate) before "wrong password". Lowering the bounds is a protocol change.

## Fuzzing
Go: `FuzzOpen`, `FuzzSealOpenRoundTrip`, `FuzzReader` (internal/blob), `FuzzCleanName` (+ export path), `FuzzCheckLinkEnvelope`,
`FuzzMCP` (any body to /mcp: JSON answer, never 5xx) in internal/app. Seeds run in every `go test`; real fuzzing:
`go test -run='^$' -fuzz='^FuzzMCP$' -fuzztime=60s ./internal/app`. A crasher lands in `testdata/fuzz/<Target>/`: commit it, it
becomes a regression test.
Rust: `core/fuzz` (cargo-fuzz, nightly): envelope_parse, envelope_open, link_open, stream_open, archive_open -
`cd core && cargo +nightly fuzz run link_open -- -max_total_time=60`.
CI job `fuzz` (120 s per target) runs in the daily scheduled pipeline and on demand. First local run (40-45 s each): no crashes.

## Front-end (syntax highlighter)

`cmd/paste/static/hl.js` is plain JS with no dependencies and is tested from node: `node --test web-test/hl.test.js`
(CI runs it in the `test` job). The tests pin the invariants that matter: tokens always concatenate back to the input
(lossless, fuzzed), nothing is built with innerHTML, prose is never mis-detected as code, input over 150 KB stays plain.
The DOM wiring in `app.js` (copy feedback, highlighted previews) has no automated test; it was exercised against a real
server in jsdom when it was written.
