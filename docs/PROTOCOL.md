# paste protocol (draft v0.1 of the spec)

Status: draft for review, no code implements it yet. Companion to [DESIGN.md](DESIGN.md) (decisions) and
[../SECURITY.md](../SECURITY.md) (threat model, reporting). Words MUST / SHOULD / MAY are used as in RFC 2119.
Integers are big-endian. `||` is concatenation. Everything marked **TBD** is not decided and must not be implemented yet.

This document settles the architecture gaps 1, 2, 3, 4 and 7 from DESIGN.md section 11 before any code is written.

## 1. Versioning and negotiation (gap 3)

- Three independent version numbers: server semver, **protocol version `pv`** (integer, this document), and per-object
  **envelope format** `fmt` (integer). Only `pv` and `fmt` matter for compatibility.
- `GET /api/capabilities` (no auth) returns: `server` (semver), `pv` (highest), `pv_min`, `fmt` (list of supported
  envelope formats, e.g. `[1,2]`), `features` (list of strings, e.g. `links`, `devices`, `oidc`, `recovery`, `export`).
- Clients MUST read capabilities first and refuse to use a feature the server does not list. Unknown feature strings are ignored.
- New behaviour lives under `/api/v2`. `/api/*` v1 paths keep their current behaviour until a deprecation window
  of at least two minor releases has passed and is announced in release notes.
- A compatibility matrix (client version x server version) is published with every release.

## 2. Algorithm registry and agility (gap 4)

Every envelope and signature carries numeric algorithm ids. A verifier MUST reject an id it does not know.

| Class | Id | Algorithm |
|---|---|---|
| KEM | 0x01 | X-Wing (ML-KEM-768 + X25519), CFRG draft; pk 1216 B, ct 1120 B, ss 32 B |
| AEAD | 0x01 | ChaCha20-Poly1305 (**default**) |
| AEAD | 0x02 | AES-256-GCM (reserved, MAY be used by clients with hardware AES) |
| KDF | 0x01 | HKDF-SHA-256 |
| Password KDF | 0x01 | Argon2id (64 MiB <= m <= 1 GiB, 3 <= t <= 16, p = 1; parameters stored with the object, bounds enforced on read so a hostile header cannot demand unbounded memory) |
| Signature | 0x01 | Ed25519 |
| Signature | 0x02 | ML-DSA-65 (pk 1952 B, sig 3309 B) |
| Signature | 0x03 | composite: Ed25519 **and** ML-DSA-65; both MUST verify. **Default for everything we sign.** |

Rules:
- Downgrade protection: the algorithm ids are inside the authenticated header (section 4.3). A server cannot lower
  them without breaking the header MAC. A client MUST remember, per contact, the strongest signature id it has seen
  and MUST warn before accepting a weaker one.
- Break playbook (to be written as `docs/RUNBOOK-CRYPTO-BREAK.md` before 1.0): (a) new default id is shipped,
  (b) clients re-wrap DEKs for existing items to the new KEM on next open (cheap: 32 bytes per recipient),
  (c) payload re-encryption is on demand only (expensive), (d) the old id is refused after a published date.

## 3. Keys

- **Device key** (per device): one X-Wing key pair and one composite signature key pair. Private halves live in the OS
  keystore (Keychain, Secret Service, DPAPI, Android Keystore) or, in a browser, a non-extractable WebCrypto key wrapping
  the real keys in IndexedDB (best effort; documented as weaker). Private keys never leave the device and never appear in logs.
- `key_id` = first 16 bytes of SHA-256(KEM public key || signature public key).
- **Account manifest**: list of the account's devices (key_id, public keys, label, created, revoked) signed by one of
  its own non-revoked devices. Clients verify the chain back to the first device they pinned (TOFU).
  Revocation is a new signed manifest version with a higher counter; servers and clients MUST reject a lower counter.
- **Safety number** between two accounts: `h = SHA-256("paste/v2/safety" || min(A,B) || max(A,B))` where A and B are the
  concatenated KEM and signature public keys of each account's **root device** (the first device in its verified manifest
  chain). It is shown as 30 decimal digits (`h` as a big integer mod 10^30, groups of 5) and as a QR code carrying the full
  32-byte `h`. The number does not change when devices are added or revoked, only when the root changes, which is a
  hard warning.

## 4. Envelope v2 (`fmt = 2`)

### 4.1 Layout

```
header:
  magic        4   "PST2"
  fmt          1   2
  flags        1   bit0 link-mode, bit1 password-wrapped, bit2 signed
  aead         1   id
  chunk_log2   1   16  (64 KiB chunks)
  file_nonce  16   random, per object
  n_recipients 2
  recipient[ n ]:
      kind     1   1 = device key, 2 = reserved
      key_id  16
      kem_id   1
      kem_ct 1120  (X-Wing ciphertext)
      wrapped 48   (AEAD of the 32-byte DEK, see 4.2)
  [ password block, if flags.bit1: argon2_params (12), salt (16) ]
header_mac     32   HMAC-SHA-256 over all header bytes, key = HKDF(DEK, info="paste/v2/header")
meta_len        4   big-endian length of the meta stream in bytes (at most 65536 + 16)
meta stream      sealed metadata (name, media type, size, created, sender key_id), STREAM,
                 key = HKDF(DEK, salt=file_nonce, info="paste/v2/meta")
payload stream   STREAM, key = HKDF(DEK, salt=file_nonce, info="paste/v2/payload"); runs to the end of the object
                 (or to the signature trailer)
[ signature trailer, if flags.bit2: sig || sig_id (1) || sig_len (2, BE) ]   the reader takes sig_len and sig_id from the last 3 bytes;
                 the signature covers SHA-256(header || header_mac || meta_len || meta stream || payload stream)
```

The server stores the envelope as an opaque blob. The only fields it parses are `magic`, `fmt` and `n_recipients`
(for size limits). Names and media types are inside the sealed metadata, never in clear text.

### 4.2 Key wrap
For each recipient: `(ct, ss) = Encaps(recipient KEM pk)`; `wk = HKDF(ss, info = "paste/v2/wrap" || key_id)`;
`wrapped = AEAD(wk, nonce = 0^12, aad = file_nonce, DEK)`. The key is unique per recipient and per object, so the fixed nonce is safe.

### 4.3 Header authentication
A recipient decapsulates, recovers the DEK, then MUST verify `header_mac` before decrypting anything.
A header that fails the MAC is rejected, which also protects the algorithm ids against downgrade.

### 4.4 STREAM
age-style: plaintext cut into 64 KiB chunks, each sealed with the stream key; nonce (12 bytes) = 11-byte big-endian
chunk counter || 1 flag byte (0x00 normal, 0x01 final). The last chunk MUST carry the final flag and may be shorter,
but never empty unless the whole stream is empty. A reader that reaches end of input without a final chunk MUST fail
(truncation). Out-of-order or dropped chunks fail authentication. Chunk `i` starts at ciphertext offset `i * (65536 + 16)`,
which allows resumable upload/download and random access.

### 4.5 Link mode (no account on the recipient side)
`flags.bit0` set, `n_recipients = 0`. The DEK is 32 random bytes held by the sender and placed in the URL fragment
as `#k=<base64url>`; it is never sent to the server. With a password (`flags.bit1`):
`DEK_eff = HKDF(DEK || Argon2id(password, salt, params), info="paste/v2/link")`.
Default is a **generated passphrase** of 6 words from a 7776-word list (about 77 bits); a user-chosen password is allowed
only if it passes the same policy as login passwords plus a minimum of 16 characters.
Honest limit: anyone holding link, fragment and ciphertext can brute-force the password offline. The server cannot
help with that because it never sees the password; Argon2id cost and passphrase length are the only defence.
Link pages MUST send `Referrer-Policy: no-referrer` and load no third-party resources.

### 4.6 Legacy v1
`fmt = 1` is the current browser format `"PE1" | salt16 | iv12 | ct` (PBKDF2-SHA-256 600k, AES-256-GCM, whole object in memory).
It remains readable forever and is never produced by new clients except when explicitly requested for compatibility.
It is not post-quantum for confidentiality only to the extent that the password is guessable; the cipher is 256-bit.

## 5. Server at-rest layer and master-key rotation (gap 1)

**Status (implemented, simpler than the design below):** no key id is stored. `PASTE_MASTER_KEYS=<current>,<old>,...`
(64 hex each); the first key seals everything new, all of them open. A stored object is opened by trying the keys in order
on its first authenticated chunk. `paste rekey` re-seals item files (write beside, read back with the current key only,
rename) and TOTP secrets, is resumable and safe next to a running server, and reports what it could not read. Recovery
codes are one-way hashes and cannot be re-keyed: they keep working through the old key until the user issues new codes
(`paste newcodes <user>`), so drop the old key only after that. Procedure: set `PASTE_MASTER_KEYS=<new>,<old>`, restart,
`paste rekey`, issue new recovery codes, remove `<old>`. The original design follows.

The at-rest AES-256-GCM layer stays and wraps whatever the client uploaded (E2E ciphertext or plain items).
- New sealed-blob prefix carries a **key id** (1 byte). Blobs without the prefix are treated as key id 0 with the
  current HKDF context `paste/v1/` (no change for existing data).
- `PASTE_MASTER_KEYS` = `id:hex[,id:hex...]`; the first entry is used to seal, all entries can open.
  `PASTE_MASTER_KEY` (single key) keeps working and means id 0.
- `paste rekey` re-seals items with the current key in the background (resumable, throttled, one transaction per item).
- Missing key id at read time is a clear error naming the id, never a silent failure.

## 6. Database additions (gap 2), append-only migrations

All columns have defaults so existing rows stay valid.
- `items`: `fmt INTEGER NOT NULL DEFAULT 1`, `alg INTEGER NOT NULL DEFAULT 0`, `key_id INTEGER NOT NULL DEFAULT 0`,
  `upload_state TEXT NOT NULL DEFAULT 'complete'`. (`e2e` stays for compatibility; `fmt >= 1 AND e2e = 1` means E2E.)
- `devices(id, user_id, key_id, kem_pk, sig_pk, label, created, revoked, last_seen)`.
- `manifests(user_id, counter, body, sig, created)`.
- `recovery_codes(id, user_id, hash, used_at)`.
- `shares(id, item_id, token_hash, expires, max_reads, reads, password_hint INTEGER, revoked)`.
- `identities(user_id, issuer, subject, created)` for OIDC, unique on (issuer, subject).
- `sessions`: add `device_id` (nullable).
Each migration is its own entry in the `migrations` slice. Before a schema-changing migration the binary copies the
database file to `<data>/backup-pre-v<N>.db`. There are no down migrations; rollback = restore that copy.

## 7. Authentication providers and devices (gap 7)

- Internal interface (Go): `Provider{ ID() string; Begin(ctx, req) (Challenge, error); Complete(ctx, resp) (UserID, error) }`.
  Implementations: `password+totp` (today), `oidc`, `passkey`. The session layer does not know which one was used.
- A login never yields E2E keys. A new device is enrolled by: new device shows a QR with its public keys and a one-time
  pairing secret; an existing device scans it, verifies the displayed fingerprint, signs a new manifest; the server
  accepts the manifest only if the signer is a non-revoked device. With no existing device, a recovery code (section 8)
  authorises enrolment but cannot decrypt v2 items (those keys died with the devices). **TBD:** optional key-backup
  wrapped by a recovery-derived key (post-v0.2).
- Strict mode (opt-in, default for native clients): every request carries
  `Paste-Sig: v=1; kid=<key_id hex>; ts=<unix seconds>; nonce=<base64url 16 B>; sig=<base64url composite signature>`
  over the canonical string `"PASTE-REQ-V1\n" METHOD "\n" path "\n" sorted-query "\n" ts "\n" nonce "\n" hex(SHA-256(body))`.
  The server accepts a clock skew of 60 s, remembers nonces for 120 s, and rejects unsigned, stale, replayed or revoked-key
  requests. Upload bodies are sent in chunk requests of 4-8 MiB, so each body is hashed whole.
- API/MCP tokens stay bearer secrets; they cannot read `fmt >= 2` objects (they have no keys) and are refused in strict mode.

## 7a. Device manifests and user-to-user objects (implemented in v0.2)

Manifest body (big-endian, no padding, nothing after `signer`):

```
magic    4   "PSM1"
counter  8   1 for the first version, +1 for every later one
name     1+n account name, UTF-8, 1..64 bytes
n        1   number of entries, 1..32
entry[n]:
  key_id   16  first 16 bytes of SHA-256(kem_pk || sig_pk)
  created   8  unix seconds
  revoked   8  0 = active, otherwise unix seconds
  label   1+n  UTF-8, 0..60 bytes, chosen by the user (visible to other users)
  kem_pk 1216  X-Wing public key
  sig_pk 1984  composite public key (Ed25519 || ML-DSA-65)
signer  16   key_id of the signing entry
```

The signature is the composite signature (id 0x03) over the body with context `"manifest"`; it travels next to the body.
Entry 0 is the **root device** of the account (the safety number is computed from it).

A manifest is valid on its own when it parses exactly, every `key_id` matches its keys, key ids are unique, `name` is
the account, `signer` is an active entry and the signature verifies with that entry's `sig_pk`.
A version `M` follows `P` when `M.counter = P.counter + 1`, every entry of `P` is in `M` with the same keys and `created`,
a revocation is never undone or changed, entry 0 is unchanged and `signer` is active in `P`.
The first version (counter 1) holds only the root, signed by itself, and needs a fresh TOTP code.
A **reset** (all devices lost) is a version whose entry 0 differs: signed by its own new root, counter `P.counter + 1`,
accepted by the server only with a fresh TOTP code and an unused recovery code (the code is consumed). Items addressed to
the old devices stay unreadable.

The server checks all of the above (Go standard library ML-DSA), stores every version and serves the chain. Clients check
it again and never trust the server's verdict: they pin per contact the root key and the highest counter seen (TOFU),
verify every version after the pinned one, and show a hard warning when the root changes (the safety number changes).

Pairing: a new device posts its public keys and label as a request; the account's other devices list the requests with a
**device code** (the first 8 bytes of `key_id` as an unsigned integer, 20 decimal digits in groups of 5) that is also shown
on the new device. The user compares the two codes, and only then does the existing device sign a manifest that adds it.

User-to-user object: an envelope v2 with `flags.bit2` (signed) set, one recipient entry per active device of the recipient
(and optionally of the sender, for the sender's own copy), signed by the sending device. The sealed metadata is JSON:
`{"v":1,"kind":"text"|"file","name":..,"type":..,"from":<account>,"from_key":<hex key_id>,"to":<account>,"created":<unix>}`.
The recipient checks: the claimed sender's manifest chain, that `from_key` is a device in it (active when the object was
received), the signature with that device's key, and that `from`, `from_key` and `to` inside the metadata match.

Server API (session only, never API tokens):
- `GET /api/v2/manifest/{user}?since=N` returns `{"name":..,"chain":[{"counter","body","sig"}]}` (base64url), versions > N.
- `PUT /api/v2/manifest` with `{"body","sig","code","recovery"}` publishes the next version of the caller's manifest.
- `POST /api/v2/devices/requests` with `{"kem_pk","sig_pk","label"}`; `GET` and `DELETE /api/v2/devices/requests/{id}`.
  Requests expire after 15 minutes; at most 5 per account. Adding the key to the manifest removes the request.
- `POST /api/v2/send?to=<user>&from_key=<hex>&ttl=<s>` with the envelope as the body. The server checks magic, `fmt = 2`,
  the signed flag, no link flag, and that every recipient `key_id` is an active device of the recipient or the sender,
  with at least one of the recipient. Size counts against the recipient's quota.
- `GET /api/v2/inbox`, `GET /api/v2/inbox/{id}` (the envelope as stored), `DELETE /api/v2/inbox/{id}`.

Who may send to whom (DESIGN.md question 7): every account on the same server. Accounts are created by the operator.

## 8. Account recovery (decided)

- At account creation (and on `paste newcodes <user>`) the server generates **10 recovery codes**, each 20 base32
  characters (100 bits) shown as `XXXXX-XXXXX-XXXXX-XXXXX`, displayed once. Only a keyed hash is stored:
  HMAC-SHA-256 under a key derived from the server master key (changed from the first draft's Argon2id: with 100 random
  bits a slow hash adds nothing, verification stays cheap, and a stolen database alone cannot be used to test guesses).
  Generating a new set invalidates the old set.
- `POST /api/recover` (the path becomes `/api/v2/recover` when `/api/v2` exists) with `{name, code, new_password, second}`: `second` is a current TOTP **or** a second, different
  unused recovery code. Both factors are required, so one leaked sheet of codes alone cannot take over an account.
  Each code works once. Success: password replaced (policy enforced), all sessions and API tokens revoked, the used
  codes consumed, and the user is told how many codes remain.
- Rate limit: 5 attempts per account per hour and per IP; failures are indistinguishable (same response, same timing
  class) whether the account exists or not.
- Admin path stays: `paste resetuser <name>` inside the deployment (it also issues a new set of codes). `paste newcodes <name>`
  replaces a set from the CLI; a signed-in user can do it with `POST /api/recovery-codes` (password + fresh TOTP code).
- Known trade-off: the per-account limit lets anyone who knows a user name block that account's recovery for an hour.
  Login and the admin CLI are unaffected.
- The UI states plainly: recovery restores access to the account, **not** to end-to-end encrypted data whose
  password or device keys are lost.

## 9. Data export (decided: two formats)

**Status:** the `zip` format is implemented as `POST /api/export` (body `{"code": "<fresh TOTP>"}`, browser session only,
not API tokens). The server builds it, streaming, and **generates** the passphrase (100 bits, `XXXXX-XXXXX-XXXXX-XXXXX`
base32) instead of accepting a user-chosen one or a 6-word list: this keeps the "generated, strong" rule without a
word list. The passphrase is returned once in the `X-Paste-Passphrase` header. Entries are stored (not compressed);
`items/<id8>-<name>` plus `manifest.json`. Link objects are not exported. A read error mid-stream aborts the connection
so a truncated archive is never mistaken for a complete one. Verified against real 7-Zip (p7zip 17.06). The `.paste`
format (`core/src/archive.rs`; key = HKDF(Argon2id(pass, salt), info = label || header), header bound into the key) is
implemented and checked by an independent Go reader against `docs/vectors/core-v1.json`. The web UI builds it **locally**
("Build .paste here": items are read and decrypted in the browser, a generated 100-bit passphrase never leaves it).
Delete-after-reading items are skipped in the local build because reading them would consume them.

`GET /api/v2/export?format=zip|paste` (browser session only, fresh TOTP required, rate limited, counted in the access log without contents).
Content: `manifest.json` (id, kind, name, size, created, expires, fmt per item) plus one file per item.
- Items stored without E2E: decrypted from the at-rest layer by the server (it can already read them).
- E2E items: included as the original ciphertext (`<id>.pe1` / `<id>.pst2`) plus a note in the manifest. The web client
  and CLI can alternatively build the archive **locally**, decrypting E2E items with the user's keys, so plaintext never
  leaves the device; that is the recommended mode.
- **`paste` format** (`.paste`, recommended): `"PSX1" | argon2_params | salt16 | STREAM(plain ZIP)` using the same STREAM
  as 4.4, key = Argon2id(passphrase). Strong KDF, chunk-authenticated.
- **`zip` format** (compatibility): ZIP with WinZip AES-256 (AE-2) per file. Opens in 7-Zip and most archivers.
  **Weakness to state in the UI:** AE-2 derives its key with PBKDF2-HMAC-SHA1 at 1000 iterations, so the passphrase is
  cheap to brute-force. The export therefore requires a generated passphrase of at least 6 words (about 77 bits) and refuses
  weaker input. File names are not encrypted in ZIP (limitation of the format); `.paste` hides them.
- The passphrase is chosen on the device. In server-built exports it is sent to the server over TLS to encrypt the
  archive; the UI says so. Local build avoids this.
- Audit: each export writes one log line (user, format, item count, bytes), never names or contents.

## 10. Test vectors and fuzzing

- `testvectors/` (shared by Go, Rust and WASM): X-Wing encaps/decaps (from the draft), HKDF steps, STREAM (empty, one
  byte, exactly one chunk, one chunk + 1 byte, truncated, reordered, bit-flipped), header MAC, composite signature,
  link-mode with and without password, v1 compatibility object, recovery-code hashing, export containers.
- Fuzz targets: envelope header parser, STREAM reader, manifest parser, export container reader, base64/QR payloads.
- A change to any format requires new vectors in the same commit.
- Status: `docs/vectors/core-v1.json` (the directory is `docs/vectors/`, not `testvectors/`) already covers HKDF, STREAM
  (lengths 0, 1, 65535, 65536, 65537, 131072, 140000; large cases store length and SHA-256) and link-mode keys. Also: X-Wing
  (the three official draft-06 KATs in `xwing-draft06-kat.json`, checked by Rust and by an independent Go implementation on the
  standard library), DEK wrapping, and complete device and link envelopes opened by an independent Go decoder
  (`internal/vectors`). It is
  generated by `core/examples/gen_vectors.rs` (CI fails if the committed file differs) and verified by an independent Go
  implementation in `internal/vectors`. The composite signature (Ed25519 + ML-DSA-65, deterministic signing) and a signed envelope are covered too and verified by Go (`crypto/ed25519`, `crypto/mldsa`). Rust has deterministic mutation tests; cargo-fuzz targets are still to do. Still missing: v1, recovery, export.

## 11. Composite signature and passphrases (decided defaults)

- Composite signature (id 0x03) = `len(ed25519_sig):u16 || ed25519_sig || len(mldsa65_sig):u16 || mldsa65_sig`. Both sign
  `M' = "paste-sig-v2" || 0x03 || message`; ML-DSA additionally uses the context string `"paste/v2"`. A verifier fails
  unless both pass. If a registered IETF composite format is finalised before 1.0, a new id is added; the old one is kept
  readable.
- Generated passphrases use the EFF large wordlist (7776 words, CC-BY 3.0, attribution in `THIRD_PARTY_NOTICES`), words
  picked with the OS CSPRNG using rejection sampling, 6 words by default (about 77 bits).
- The independent static decoder (DESIGN.md question 4) is **not** part of v0.1; it ships as a build artifact in v0.2.

## 12. Open items

None blocking v0.1 at spec level. Any of the above may still change after the first interoperability tests between the
Rust core, the WASM build and the Go server; such changes require new test vectors in the same commit.
