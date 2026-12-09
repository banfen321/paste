# Security assessment of the current server (2026-12-06)

Scope: a read-through of the current Go server (`internal/app/{server,users,config,limiter}.go`, `internal/blob/blob.go`,
the session/token/claim parts of `store.go`, the browser sinks in `app.js`/`hl.js`) plus `govulncheck`. This is an
internal review by the author of the change, not an independent audit, and it covers the code as it is today, not the
post-quantum design (which is not implemented).

**Reviewed in a second pass:** `mcp.go` (F7), `internal/totp`, `cmd/paste/main.go` (no findings).
**Not reviewed:** the browser E2E and zip code beyond XSS sinks,
`sw.js`, deployment manifests, third-party dependencies beyond `govulncheck`. Treat them as unreviewed.

## Findings

| # | Severity | Where | Summary |
|---|---|---|---|
| F1 FIXED | High (crypto), Medium (practical) | `internal/blob/blob.go` `Seal` (l.179), `users.go:129` | AES-GCM key and nonce reuse for sealed TOTP secrets |
| F2 FIXED | Medium | `server.go:328,349` | Anyone can lock out any username for 15 minutes |
| F3 FIXED | Low-Medium | `server.go:332` | Unbounded wait on the Argon2 semaphore for unauthenticated logins |
| F4 FIXED | Low | `store.go:224`, `server.go:627` | Burn-after-read item is consumed even when the download is interrupted |
| F5 FIXED | Low (config) | `server.go:301` | Client IP is the last `X-Forwarded-For` entry only |
| F7 FIXED | Low | `mcp.go` `mcpGet` | A burn item whose blob is unreadable lost its single read over MCP |
| F6 | Low | `users.go:19` | Argon2id parameters below the RFC 9106 second recommendation |
| F7 | Info | design | One master key, no key id, no rotation |
| F8 | Info | `app.js` | Browser E2E v1 is offline-guessable if the passphrase is weak |
| F9 | Info | `server.go:428` | Non-E2E text is decrypted on the server (search); E2E is opt-in |

### F1: GCM key and nonce reuse (verified, FIXED)
`Seal` derives the key from `(master, context)` and the STREAM writer starts its nonce counter at 0. Sealing twice under
the same context therefore reuses the same key **and** nonce. `ResetUser` re-seals a new TOTP secret under `totp:<name>`
(`users.go:129`), and deleting then re-creating a user with the same name does the same. A throwaway probe (removed
afterwards) sealed two 16-byte plaintexts under one context: the ciphertext XOR was `03 03 ... 03`, equal to the plaintext
XOR (`'A' ^ 'B'`), which proves keystream reuse.
Impact: someone who holds two versions of the `users` table (a backup plus the live database, for example) learns the XOR of
the old and new TOTP secrets, and GCM nonce reuse also exposes the authentication subkey, enabling forged tags for that
context. It does not expose the master key. Item blobs are not affected (each item has a unique random id as context).
Fixed: `Seal` now writes `"PSS2" | salt16 | STREAM` with a key derived from (master, context, salt); `Open` still reads
the legacy form. Remaining exposure: legacy blobs from before the fix still exist in old backups, and a user who was
reset before the fix has two legacy versions in history. Operators should run `paste resetuser` for accounts whose old
backups may have leaked (it re-seals in the new format). Original proposal: add a random per-seal salt to the HKDF input stored in the blob prefix, keep opening
the legacy form, and re-seal on the next login or via `paste rekey`. Plan: PROTOCOL.md section 5 (key id and versioned
sealed blobs). A regression test must fail before the fix (same context, two seals, no shared keystream).

### F2: username lockout (FIXED)
`byUser.fail(name)` runs for every failed login whether or not the account exists, and 10 failures lock the name for
15 minutes. An unauthenticated attacker can keep any account unable to log in. Fixed: failures are counted per (username, IP)
and, across all addresses, per username at 10x the limit (100 by default). A single address can no longer lock an account
for everyone; a coordinated attack from five or more addresses still can, which is the price of stopping distributed
guessing. Restarting the process clears the counters.

### F3: Argon2 semaphore (FIXED)
`a.hashSem <- struct{}{}` blocks without a timeout. Parallel logins queue up as goroutines holding connections.
The IP limiter only counts failures and only for IPs it has seen. Fixed: a login waits at most `LoginQueueWait` (3 s) and then gets
503; the refusal does not count as a failed attempt.

### F4: burn read counted before delivery (FIXED)
`claimRead` increments `reads` before streaming. If the client disconnects midway, a burn item stays with `reads=1` and
can never be read again (not deleted until it expires). Safe for confidentiality, bad for availability. Fixed: the read is
released when the copy to the client fails.

### F5: client IP behind proxies (FIXED)
With `PASTE_TRUST_PROXY=1` the last `X-Forwarded-For` entry is used. Behind two proxies (CDN then ingress) all users share
one address and share one login bucket; if the port is exposed directly with the flag on, the header is spoofable.
Fixed: `PASTE_TRUST_PROXY=N` names the number of trusted
proxies in front (1-8); the client is the Nth entry from the right, and a header shorter than N is ignored.

### F6: Argon2id parameters
32 MiB, t=3, p=2 is above the OWASP minimum (19 MiB, t=2) but below RFC 9106's second option (64 MiB, t=3). Passwords are
server-generated (144 bits), so the practical risk is negligible today. Revisit when users choose their own passwords;
store the parameters per hash (already done) so they can be raised without a migration.

### F7-F9
F7: planned in PROTOCOL.md section 5. F8: PBKDF2-SHA-256 600k is fine for strong passphrases only; envelope v2 replaces it.
F9: items without E2E are readable by the server operator by design (search needs it). For public instances the UI and
README must say so, and E2E should become the default for new items in v0.1.

## What is done well
Strict CSP (`default-src 'none'`), `__Host-` cookie with `HttpOnly`, `Secure`, `SameSite=Strict`; CSRF defence by header
plus Origin check; sessions and API tokens stored only as SHA-256 hashes; constant-time password compare and a dummy hash
that equalises timing for unknown users; the TOTP step is consumed only after the password matched, with replay
protection; step-up TOTP for token creation, and tokens cannot manage tokens; atomic burn claim in SQL; `O_EXCL` blob files
with mode 0600; filenames stripped of control characters and downloads served as `application/octet-stream` with
`nosniff`; request body size limits and per-user upload and search limits; Markdown rendered to DOM nodes without
`innerHTML` and links limited to `http`, `https` and `mailto`; the stored Argon2 parameters are capped when verifying;
the access log omits query strings, headers and bodies.

## Dependencies
Before the upgrade, `govulncheck` on Go 1.26.0 reported 24 reachable standard-library vulnerabilities. The project now
builds with Go 1.27.4 and updated modules (x/crypto 0.60, modernc sqlite 1.64): `govulncheck` reports none. The Dockerfile and
CI use `golang:1.27-alpine`.

## Status
F1-F5 are fixed, each with a regression test that fails without the fix. F6 (Argon2 cost) is left on purpose: raising
it to 64 MiB doubles per-login memory and passwords are 144-bit server-generated. F7-F9 are tracked in the roadmap.

## Next
1. Review the unreviewed files above (browser E2E and zip code).
3. An independent audit of the protocol and implementation before 1.0.
