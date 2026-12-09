# Security assessment of v0.2 (2026-12-09)

Scope: what v0.2 added to the server and the web client since [the 2026-12-06 assessment](SECURITY-ASSESSMENT-2026-12-06.md):
signed device manifests, sending to users and own devices, the inbox, encryption of everything saved from the browser,
administrators and invitations, and the client-IP chain behind proxies. This is the project's own review, **not an
independent audit**.

## How it was checked

- Unit and HTTP tests for every refusal rule (manifest chain: gaps, forks, replays, key reuse, revocation undone,
  wrong signer, bad lengths; inbox: foreign recipients, quota, corrupt blobs; invitations: expiry, reuse, guessing).
- Cross-implementation vectors: the Go verifier of manifests is run against bytes produced by the Rust core.
- Mutation checks: nine deliberate weakenings of the verifier were each caught by a test.
- An end-to-end run over HTTP with the real WASM core: send, safety numbers match on both sides, pairing by device
  code, two devices open the same item, revocation stops a device, a forged chain is refused.
- Race detector three runs in a row (SQLite and PostgreSQL), `staticcheck`, `govulncheck`, `cargo audit`, fuzzing of
  the manifest parser.

## Findings

| # | Finding | Status |
|---|---|---|
| G1 | Behind edge Traefik and the in-cluster Traefik every client looked like one address (the in-cluster proxy replaced `X-Forwarded-For`), so per-IP login limits had to be off and per-account lockout could be triggered by anyone. | Fixed: the in-cluster proxy trusts the header only from the edge; the app counts proxy hops; a forged header is ignored (checked against the public endpoint). Per-IP limits are on again. |
| G2 | A dependency release was yanked on the registry; `cargo audit --deny warnings` correctly stopped the pipeline. | Fixed by updating the lock file. |
| G3 | First device of an account could only be created with a fresh authenticator code. | By design relaxed: right after a sign-in (5 minutes) the sign-in itself stands in for the code. Later device additions need approval by an existing device; replacing all devices still needs a code and a recovery code. |

## Accepted limits (stated, not hidden)

- The server cannot search or preview items sealed to devices; previews and names are decrypted in the browser. Items
  saved before a device was added cannot be opened by that device (no re-wrapping yet).
- The web client is delivered by the server: an actively malicious server could serve altered code. Native clients
  and an independent decoder are the planned answer.
- An administrator can create accounts but never sees passwords or authenticator secrets (the invited person chooses
  and enrolls them); an administrator can still delete accounts through the CLI on the host.
- Metadata (sizes, times, who sends to whom) is visible to the server.
- Per-IP limits depend on a correct proxy chain; with a different chain `PASTE_TRUST_PROXY` must be set to its length.

## Next

1. Independent audit of the protocol and implementation before 1.0.
2. Native clients, so that code delivery no longer depends on the server.
3. Re-wrapping of own items when a device is added.
