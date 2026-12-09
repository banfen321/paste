# paste: design (draft, v0)

Status: working draft on branch `dev`. Nothing here is implemented yet. This file is the single source of truth for
decisions; `SECURITY.md` and `docs/PROTOCOL.md` are split out of it once agreed.

## 1. Product

Free (MIT OR Apache-2.0), self-hosted service for sending documents and text between people and devices with
post-quantum end-to-end encryption, so people stop pouring documents into opaque messengers. The server only ever
stores ciphertext. One-command install for anyone.

Non-goals: anonymity (metadata is visible to the server), scanning user content (impossible under E2E),
protecting a compromised endpoint device, iOS in v0.x (architecture must not block it).

## 2. Hard constraints

- Keep the current database and the current design (`app.css` tokens, layout, highlighting). Schema changes are
  append-only migrations (`migrations` slice, `PRAGMA user_version`). Existing users, items, tokens, sessions and
  MCP clients keep working unchanged.
- Existing browser E2E items (v1: `"PE1" | salt16 | iv12 | ct`, PBKDF2-SHA256 600k, AES-256-GCM) stay readable forever.
- Existing API paths stay. New behaviour goes under new paths (`/api/v2/...`).
- The server makes no outbound calls by default (OIDC and update checks are opt-in).
- Every dependency is permissive (MIT/Apache/BSD). CI fails on copyleft (cargo-deny, go-licenses).
- No home-lab specifics in the public repo (Vault, Traefik, k8s manifests live in a private `paste-home` repo).

## 3. Architecture

- Server: Go (current code), SQLite. Does auth, storage, at-rest encryption, limits. Never decrypts E2E data.
- `paste-core`: Rust library. X-Wing KEM, STREAM payload encryption, envelope format, key derivation, signatures.
  Built natively and to WASM. Single implementation of all client-side crypto.
- Clients: existing web UI (+ WASM core), Rust CLI, Rust egui desktop and Android (same design tokens).
  Fallback if egui text input/IME is unusable on Android: Flutter UI over the same Rust core.
- iOS later: same core via UniFFI, SwiftUI shell. Needs macOS runner and Apple Developer account.

## 4. Cryptography (proposed, to be validated)

| Purpose | Choice | Note |
|---|---|---|
| Key wrap to a device/user | X-Wing (ML-KEM-768 + X25519) | CFRG draft, not a final RFC; envelope carries version + algorithm id |
| Payload | age-style STREAM, 64 KiB chunks, ChaCha20-Poly1305 or AES-256-GCM | nonce = 11-byte BE counter + last-chunk flag; per-chunk auth; resumable |
| Link without account | random 256-bit key in URL fragment `#k=` | symmetric, already PQ-safe at 256 bits |
| Optional link password | HKDF(fragment_key, Argon2id(password, salt)) | short passwords are brute-forceable offline by anyone holding link + ciphertext; generate passphrases (5-6 words) by default |
| Sender authenticity, device keys, device manifests | signature over envelope header | hybrid Ed25519 + ML-DSA-65 from v0.1 (both must verify); format is algorithm-agile; consider SLH-DSA for long-lived identity keys |
| Trust between users | TOFU pinning + safety numbers (QR/short code) | server-substituted key triggers a hard warning |
| At rest (server) | AES-256-GCM, HKDF per item from master key | unchanged |
| Transport | TLS 1.3 with X25519MLKEM768 | Go default; optional built-in TLS/ACME |

Not doing: custom PAKE composition (SPAKE2 + ML-KEM) and OPAQUE (classical curves; weaker against a recording
quantum adversary than a password sent inside hybrid TLS). Password login stays password over X25519MLKEM768 TLS with
argon2id at rest. Revisit when a vetted PQ PAKE exists.
Downgrade protection: the envelope version/algorithm cannot be lowered by the server.

### 4a. Post-quantum coverage

Principle: confidentiality is fully PQ (harvest-now-decrypt-later closed); authentication is PQ wherever we own the
protocol; where it depends on an external standard it is a documented exception.

| Area | Status |
|---|---|
| Key agreement / key wrap | PQ hybrid (X-Wing) |
| Transport key exchange | PQ hybrid (X25519MLKEM768) |
| Symmetric (payload, at rest, links) | 256-bit keys |
| Our signatures (sender, devices, manifests) | PQ hybrid (Ed25519 + ML-DSA-65) |
| Release artifacts | dual signature: cosign + ML-DSA |
| Server identity for native clients | key pinning with hybrid signature, independent of WebPKI |
| WebPKI certificates | classical (no ML-DSA certs in browsers yet): exception |
| WebAuthn/passkeys, OIDC JWT | classical, platform/provider-defined: exception (needs a live quantum attacker, not recording) |
| Short voice-code PAKE | not shipped until a vetted PQ PAKE exists |

## 5. Authentication and devices

- Password (argon2id) + TOTP stays.
- Password policy hard-coded server-side (also CLI adduser/resetuser): min 12 code points after NFKC, max 256,
  zxcvbn-style score >= 3, embedded blocklist (no network), no username/service name inside. Operators may tighten,
  never loosen. Existing passwords are checked at next login/change, not broken.
- Optional generic OIDC (Google is one provider). Off by default. Code flow + PKCE, state/nonce, JWKS verification,
  bind by `iss+sub` (never email), no autocreate (accounts come from the CLI), link only from an authenticated session. Implemented in v0.1.
- Passkeys (WebAuthn) as a full login: discoverable credential, user verification required, RP ID from
  `PASTE_PUBLIC_URL`; adding one (or linking an OIDC identity) needs the TOTP code again. Implemented in v0.1.
- Device-bound sessions (strict mode): each device has a key pair (OS keystore, or non-extractable WebCrypto key);
  requests are signed (DPoP-like), stolen cookies/tokens are useless. New device needs approval from an existing
  device or a recovery code. Revocation is immediate. Login never yields E2E keys by itself.
- API/MCP tokens stay bearer secrets: read-only option, optional IP allowlist, cannot read E2E items, can be
  disabled entirely in strict mode.
- Anonymous share links are the deliberate exception: TTL, download count, optional password, revocable.

## 6. Threat model (summary)

Protects against: honest-but-curious server, stolen disk/backups, network capture (harvest-now-decrypt-later),
stolen password+TOTP (with device-bound mode), leaked link (with password), reordering/truncation of files.

Does not protect against: compromised endpoint device, actively malicious server serving a modified web client
(only native clients and an independent static decoder on another origin help), traffic/metadata analysis
(size, time, IP, download count), a recipient who leaks the plaintext.

Web client caveat is stated in `SECURITY.md` verbatim. SRI/signed bundles do not help when the same server serves
the page.

## 7. Security checklist (v0.1 gate unless marked)

- [ ] Receiver safety: no auto-open, no HTML/SVG rendering of foreign documents, warning for executable types.
- [ ] Abuse controls on public instances: per-IP/account rate limits, quotas, link counts, admin deletes ciphertext
      without a key, abuse policy.
- [ ] Key handling: OS keystores, `zeroize`, no keys in logs/dumps/swap, fallback without hardware store.
- [ ] Recovery: recovery code format, loss of all devices, loss of `PASTE_MASTER_KEY` (back it up; auto-generate at first start with a loud warning).
- [ ] Web hardening: strict CSP, Trusted Types, HSTS, SameSite cookies, CSRF, `Referrer-Policy: no-referrer`, no third-party requests on link pages.
- [ ] Supply chain: pinned deps, govulncheck, cargo-audit/deny, OSV-Scanner, Trivy/Grype on the image, gitleaks,
      CodeQL/gosec/clippy, Dependabot/Renovate, daily scheduled scan, SBOM (CycloneDX), cosign signatures,
      CI fails on High with a known fix (exceptions need a reason and expiry), 2FA on repo accounts.
- [ ] Fuzzing of envelope/STREAM parsers, Wycheproof and spec test vectors, property tests, Rust<->Go<->WASM vectors.
- [ ] Signed client updates, no protocol downgrade, migration plan if a primitive breaks.
- [ ] `SECURITY.md` with contact and timelines, GitHub Security Advisories.
- [ ] Backups encrypted, deletion guarantees (burn/TTL, SQLite secure delete/VACUUM, WAL, NFS).
- [ ] Privacy: IP-less logs by default, no telemetry, GDPR notes for public instances.
- [ ] Optional update check only (never default).
- [ ] External audit of protocol and implementation before 1.0 and before any "most secure" claim.

## 8. Release slicing

- v0.1: Rust core in WASM inside the existing web UI. `#k=` links, STREAM for big files, link password, TTL/burn,
  server password policy, scanners/SBOM/signing in CI, licences, SECURITY.md.
- v0.2: user-to-user sending (TOFU, safety numbers, sender signatures; implemented for the web client), device-bound strict mode, OIDC, passkeys (implemented).
- v0.3: Rust CLI and desktop (egui).
- v0.4: Android, Helm chart, Nix flake + NixOS module, GitHub Actions release builds, docker-compose.
- Audit, then 1.0.

## 9. Repository and distribution

GitLab stays the source; GitHub mirror for public release and Actions (multi-arch images, deb/rpm/AppImage/MSI/dmg/APK,
checksums, SBOM, cosign). Private `paste-home` pulls the public image/tag.

## 10. Open questions

1. Link password vs offline brute force: generated passphrase only, or also server-side attempt gate?
2. STREAM cipher: ChaCha20-Poly1305 (age-compatible) vs AES-256-GCM?
3. egui on Android: is IME/selection acceptable? Prototype gate before committing; fallback Flutter.
4. Independent static decoder on a separate origin: decided, v0.2 (PROTOCOL.md section 11).
5. Strict device-bound mode: default on for native clients?
6. Hybrid signature encoding (composite vs separate): which format? (decided: hybrid from v0.1)
7. Who can send to whom on a multi-user server (open directory, invites only, contacts)? (decided: any account on the same server; accounts come from the operator)
8. Password policy: length + strength score (default) vs mandatory character classes (optional switch)?
9. Public instance abuse policy and legal text.

## 11. Architecture review: readiness for future updates

Reviewed against the current code (2026-12-06). Each line: what is fine, what must change before it hurts.

Fine already
- Migrations are append-only, one transaction each, and a binary refuses a database written by a newer version.
- `sw.js` is served through a handler (version-tied cache busting, see global PWA standard); browsers pick up new builds.
- Tokens and sessions are stored hashed; per-item keys come from HKDF with a context string.
- Tests, coverage ratchet and an offline, injectable-clock harness exist, so refactors are safe.

Gaps (ordered by cost of fixing late)
1. **No master-key rotation.** One `PASTE_MASTER_KEY`, HKDF context fixed to `paste/v1/`, no key id stored with an item.
   Add a key id to every sealed blob, a keyring (current + previous), and an online re-encrypt job. Without it a key
   leak or an algorithm change means downtime or data loss.
2. **`items.e2e` is a boolean.** Add `format` (envelope version) and `alg` columns via migration; v1 browser E2E stays
   `format=1`. Clients choose by `format`, never by guessing.
3. **No API/protocol versioning.** Add `GET /api/capabilities` (server version, supported envelope versions, enabled
   features). Protocol version is separate from server semver. Publish a client/server compatibility matrix and a
   deprecation window (at least two minor releases). New behaviour only under `/api/v2`.
4. **Crypto agility and break playbook.** Algorithm ids in every envelope, downgrade refused, re-wrap path for keys
   (cheap) and re-encrypt path for payloads (expensive, on demand). Write the "a primitive is broken" runbook now.
5. **`internal/app` is one 4 k-line package** (store, auth, handlers, MCP, limits). Split into `api`, `auth`, `store`,
   `blob`, `mcp` before adding sharing, devices and OIDC, or every feature touches everything. Do it as a
   behaviour-preserving refactor with the existing tests as the safety net, in its own commits.
6. **Storage is SQLite with `journal_mode=DELETE` on one node.** Fine for self-hosting; document it as single-instance.
   Put blob storage behind an interface (filesystem now, S3-compatible later) and keep SQL in `store`, so Postgres or
   object storage is a later adapter, not a rewrite. Do not build the adapters now.
7. **Auth is hard-wired to password+TOTP.** Introduce an auth-provider interface (password, OIDC, passkey) and a
   device registry before v0.2, not after.
8. **Upgrade and rollback story.** There are no down migrations. Policy: automatic backup of the database before a
   migration that changes schema, rollback = restore that backup, documented in the upgrade notes.
9. **Config.** Env-only today. Add `*_FILE` variants for secrets, startup validation with clear errors, and a
   documented minimum for every limit. No weakening below the hard-coded security floors.
10. **Observability.** Access log exists. Add a metrics endpoint (opt-in, no per-user labels) and a health/ready split.
11. **Toolchain hygiene.** `govulncheck` on the local Go 1.26.0 reports 24 standard-library vulnerabilities fixed in later
    patch releases. CI and the Dockerfile use the floating `golang:1.26-alpine` tag, so builds pick up fixes, but local
    builds do not. Pin images by digest, let Renovate bump them, and set `toolchain` in `go.mod` to a patched release.
12. **Repository layout** for the polyglot project: `server/` (Go), `core/` (Rust), `clients/{web,cli,desktop,android}`,
    `deploy/{docker,helm,nix}`, `testvectors/` (shared by Go, Rust and WASM), `docs/`. Move only when `core/` lands;
    until then the Go tree stays where it is.

Decisions needed from the owner: 1-4 and 7 should be settled in `PROTOCOL.md` before any v0.1 code; 5 is a
prerequisite for v0.2; the rest can follow the roadmap.

## 12. CI (GitLab)

CI stages (GitHub Actions and the maintainers' GitLab pipeline): test, security, build, scan-image, deploy.
- security: govulncheck, gitleaks (full history), trivy fs (HIGH/CRITICAL with a fix fails), go-licenses allow-list
  (permissive only; `allow_failure` until the first run confirms it), SBOM (CycloneDX artifact).
- scan-image: trivy on the pushed image gates `deploy`.
- A daily scheduled pipeline re-runs the scanners; scheduled pipelines never build or deploy.
- Exceptions go in `.trivyignore` with a reason and an expiry date.
- Not yet: Rust jobs (no Rust code yet), cosign/ML-DSA release signing (needs signing keys), fuzzing, GitHub Actions
  mirror. Tool versions marked TODO are pinned after the first green run.
- The deploy job is home-specific and moves to the private `paste-home` repository at split time.

## 13. Decisions log

2026-12-06
- Spec first: `SECURITY.md` and `docs/PROTOCOL.md` are written before any server code. The architecture gaps 1, 2, 3, 4
  and 7 from section 11 are resolved on paper in PROTOCOL.md (sections 1, 2, 5, 6, 7).
- STREAM cipher: ChaCha20-Poly1305 default, AES-256-GCM reserved (open question 2).
- Link password: generated passphrase by default (open question 1).
- Account recovery: 10 single-use recovery codes plus the admin CLI. A reset needs a code and TOTP (or two codes).
  It does not recover end-to-end data. A key backup wrapped by a recovery-derived key is a later option.
- Data export: both an encrypted ZIP (WinZip AES-256, for compatibility, weak KDF, passphrase must be generated) and a
  `.paste` container (Argon2id + STREAM, recommended).
