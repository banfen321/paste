# paste: full reference

Short intro and quick start: [README.md](README.md). This file keeps the detailed description, API, limits and comparisons.

**Send documents and text to other people and your own devices without handing them to a messenger.**
paste is a free, self-hosted service. You run it on your own server; the server is designed to hold only data it
cannot read. It is meant as an open alternative to sending documents through chat apps and to the discontinued
Firefox Send, with end-to-end encryption and a hybrid **post-quantum** design (ML-KEM-768 + X25519 key exchange,
ML-DSA-65 signatures).

> **Status: early development (v0.2), not independently audited.** What runs today is described in
> [Current version](#current-version-reference). Everything you save from the browser is sealed on your own devices
> with a hybrid post-quantum envelope (X-Wing = ML-KEM-768 + X25519, signed with Ed25519 + ML-DSA-65); public links
> are end-to-end encrypted in the browser with 256-bit symmetric keys; the cryptography lives in a Rust core
> (`core/`) that is cross-checked against independent implementations. Native desktop and Android apps are not
> built yet. Plan and decisions: [docs/DESIGN.md](docs/DESIGN.md).

## What works today and what is planned

| | Today (current server) | Planned (see [docs/PROTOCOL.md](docs/PROTOCOL.md)) |
|---|---|---|
| Text, images, files, folders between your devices | yes | yes |
| Expiry (10 min to 30 days) and burn-after-read | yes | yes |
| Password + TOTP login, API tokens, MCP endpoint | yes | yes |
| Encryption at rest on the server (AES-256-GCM) | yes | yes |
| Items saved from the browser are sealed to your own devices by default (no passphrase); older passphrase items (PBKDF2 + AES-256-GCM) still open | yes | native clients |
| **Post-quantum E2E (X-Wing: ML-KEM-768 + X25519)** | **yes** (sending to users) | **yes** |
| Share by link, no account for the recipient (key only in the URL fragment, optional password, expiry, read limit; streamed: up to the server's file limit, encrypted and decrypted in slices in the browser by the Rust core compiled to WASM; pictures, audio and video up to 64 MiB play inline) | yes | yes |
| Send to other users and own devices: per-device keys, signed device lists, hybrid signatures (Ed25519 + ML-DSA-65), safety numbers | yes (web) | native clients |
| Account recovery codes, password change, hard-coded password policy | yes | yes |
| Administrator role: accounts are created only by an admin, through one-time invitation links (the new user picks their own password and enrolls their authenticator) | yes | yes |
| Picture gallery (masonry view of your images), inline audio and video | yes | yes |
| Encrypted export: `.paste` built in the browser (Argon2id + ChaCha20-Poly1305), or AES-256 ZIP from the server (opens in 7-Zip) | yes | |
| OIDC sign-in (any OpenID Connect provider: Google, Keycloak, Authentik, ...) | yes | |
| Passkeys sign-in (WebAuthn, user verification required, replaces password + code) | yes | |
| Offline CLI (`core/cli`): open `.paste` exports, make and open link objects | yes | network client |
| Desktop apps, Android | no (web only) | yes |

## Quick start (current version)

Needs Docker. The master key encrypts everything on the server: **back it up**, losing it makes stored data unreadable.
Run behind a TLS reverse proxy for real use; `PASTE_INSECURE_HTTP=1` is for trying it on localhost only.

```sh
docker build -t paste .
docker run -d --name paste -p 8080:8080 -v paste-data:/data \
  -e PASTE_MASTER_KEY="$(openssl rand -hex 32)" -e PASTE_INSECURE_HTTP=1 paste
docker exec paste paste adduser alice     # prints the generated password and a TOTP otpauth:// URI once
# The first account is the administrator. Further accounts are created by an admin in the web UI
# (Settings > Users): a one-time invitation link; the new user picks their own password and enrolls their authenticator.
# `paste admin <user> [off]` grants or removes the admin flag.
```

Other ways to run it (all in `deploy/`, `flake.nix`):

- **docker compose:** `deploy/docker-compose.yml` (read-only root, all capabilities dropped; the header explains the `.env`).
- **Helm:** `helm install paste deploy/helm/paste --set existingSecret=paste-key` (a Secret with `PASTE_MASTER_KEY`);
  one replica, SQLite on a PVC, optional ingress. `helm lint` and `kubeconform` are clean.
- **Nix:** `nix build .#paste` (flake; `nix develop` gives a dev shell).

Then open http://localhost:8080 and sign in with the password and an authenticator code; the browser creates its device key
on first sign-in. All settings are listed under [Current version](#current-version-reference).

## Why

People send contracts, scans and passwords through chat apps whose servers they do not control and whose
encryption they cannot check. paste is a small alternative you can host yourself: upload a file or text, share a
link or send it to a user on your server, and it expires or burns after reading.

## What it is meant to do

- Send text, images, files and folders to yourself, to another user of your server, or to anyone with a link
  (no account needed for the recipient).
- Encrypt in the sender's device, decrypt only in the recipient's device. The server stores ciphertext.
- Expire automatically (10 minutes to 30 days), optionally delete after the first read.
- Work from a browser, a command line tool, desktop apps (Windows, Linux, macOS) and Android.
  Not planned for now: iOS (the design does not rule it out).
- Be installable by anyone with one command (Docker, docker-compose, Helm, Nix).
- Offer an API and an MCP endpoint so scripts and AI agents can use it.

## Post-quantum encryption, in plain words

Someone can record encrypted traffic today and decrypt it years later with a quantum computer ("harvest now,
decrypt later"). paste is designed so that recorded data stays unreadable:

- Keys are exchanged with a **hybrid of ML-KEM-768 and X25519** (X-Wing). An attacker must break both.
- Files are encrypted with 256-bit symmetric keys (AES-256 or ChaCha20-Poly1305), which quantum computers do not
  meaningfully weaken.
- Connections use TLS 1.3 with the **X25519MLKEM768** hybrid.
- Our own signatures (device lists and sent items) are **hybrid Ed25519 + ML-DSA-65**; signing releases the same way is planned.

What stays classical, and why, is written down openly: web certificates (browsers do not accept post-quantum
ones yet), passkeys and OIDC logins (defined by platforms and providers). These only matter to an attacker who
has a quantum computer at the moment of the attack, not to someone who merely recorded traffic earlier.
Details: [docs/DESIGN.md](docs/DESIGN.md#4a-post-quantum-coverage).

## What it does not do

- It does not hide metadata from the server: size, time, IP address and download counts are visible.
- It does not protect a device that is already compromised, or a recipient who leaks the file.
- The web page is delivered by the server, so a server that is actively malicious could serve altered code.
  Native clients and an optional independent decoder are the answer to that; the web client protects against an
  honest-but-curious server, stolen disks and recorded traffic.
- It cannot scan files for malware (the server cannot read them). Treat received files like any download.
- "Secure" here means modern, well-reviewed primitives and an open design, not a guarantee. An independent
  audit is planned before 1.0, and no claims of being "the most secure" will be made before it.

## How it compares

Typical alternatives, as far as we know: clipboard-sync tools (for example ClipCascade) sync a clipboard between your own
devices; PairDrop and LocalSend move files on a local network; Magic Wormhole needs both people online at once;
PrivateBin shares encrypted text pastes. paste aims at the gap: asynchronous document transfer between people on a server
you control, with a post-quantum design. We are not aware of another self-hosted tool in this niche that documents a
post-quantum design, but we have not audited others, and paste itself has not been independently audited yet.

## Free software

Licensed under either of

- Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option. Copyright holder: CD-Linux.club. Contributions are accepted under the same terms (sign off your commits, DCO).
All dependencies must be permissive (MIT, Apache, BSD); CI is meant to reject copyleft ones.

## Current version (reference)

Private clipboard for moving text, images, files and folders (zipped in the browser) between your devices.
Login = password + TOTP. Items expire (10 min .. 30 days), optional burn-after-read, items saved from the browser are sealed to your own devices (post-quantum envelope, no passphrase); an option stores them readable by the server for API/MCP use. Passphrase items from before stay readable.

Env: `PASTE_MASTER_KEY` (64 hex, required; losing it makes stored items unreadable) or `PASTE_MASTER_KEYS=<new>,<old>` for rotation (then `paste rekey`, see docs/PROTOCOL.md section 5), `PASTE_DATA_DIR`, `PASTE_LISTEN`,
`PASTE_TRUST_PROXY=N` (N trusted proxies in front, e.g. 1 behind one reverse proxy; 0 or unset = off), `PASTE_INSECURE_HTTP=1` (dev only).
Limits (all optional): `PASTE_MAX_FILE_MB` (default 2048), `PASTE_MAX_TEXT_KB` (1024), `PASTE_USER_QUOTA_MB` (20480), `PASTE_MAX_TTL_DAYS` (30), `PASTE_SESSION_DAYS` (30), `PASTE_SESSION_IDLE_DAYS` (7), `PASTE_LOGIN_IP_LIMIT` (20 failures / 15 min per IP, -1 off), `PASTE_LOGIN_USER_LIMIT` (10 per account). Uploads above 90 MB are sent in parts of 48 MB and assembled by the server (`/api/uploads`), so a CDN or proxy that caps one request body (Cloudflare free: 100 MB) does not limit file size; the limit is `PASTE_MAX_FILE_MB`. Browser-side sealing holds a whole file in memory, so sealed files are capped at 512 MB in the web client (use the option to store without encryption for larger ones). Links and sends to users are single requests and still follow the proxy's cap.

Database: SQLite in `PASTE_DATA_DIR` by default (nothing to set up). Set `PASTE_DATABASE_URL=postgres://user:pass@host:5432/db`
to keep users, sessions, items and links in PostgreSQL instead; encrypted blobs always stay in `PASTE_DATA_DIR/blobs`,
so that directory and the master key still need backing up (plus `pg_dump` of the database).
The schema is created and migrated on start. To move an existing instance: stop it, set `PASTE_DATABASE_URL` and run
`paste copydb` once (copies `PASTE_DATA_DIR/paste.db` into the empty PostgreSQL database; the SQLite file is left as is).
Keep SQLite on a local disk: on NFS it is slow and other processes may not see fresh writes.

Passkeys (optional): set `PASTE_PUBLIC_URL=https://<your host>` (exactly the address users open; passkeys are bound
to that host name). Users add them under Settings → Passkeys after logging in (the authenticator code is asked
again), then use "Sign in with a passkey". The device checks a PIN or biometric, so a passkey replaces password + code.

Sending to users needs no configuration. Each user opens Settings → Devices once per browser: the first one is set up
with the authenticator code; further browsers are approved from an existing one after comparing a 20-digit device code.
Keys are made and kept in the browser (IndexedDB, wrapped by a non-extractable WebCrypto key); the server stores only
signed public device lists and opaque objects, and checks signatures so a stolen session cannot add a device. Compare
the 30-digit safety number with a contact once (in person or by phone) to rule out a server that substitutes keys.
Losing every device needs a recovery code to start over, and items sent to the old devices stay unreadable.
Protocol: docs/PROTOCOL.md section 7a.

Single sign-on (optional, off by default): register a client at your OpenID Connect provider with the redirect URL
`https://<your host>/oidc/callback`, then set `PASTE_OIDC_ISSUER` (e.g. `https://accounts.google.com`),
`PASTE_OIDC_CLIENT_ID`, `PASTE_OIDC_REDIRECT_URL`, `PASTE_OIDC_CLIENT_SECRET` (empty for a public client) and
`PASTE_OIDC_NAME` (button label). Accounts are still created from the CLI; a user links an identity from
Settings → Single sign-on after logging in (the authenticator code is asked again). Identities are matched by issuer + subject, never by
e-mail, and the provider's own login (and its second factor) replaces the paste TOTP code for that account.

    kubectl -n web exec deploy/paste -- paste adduser nikita

## API and MCP

Tokens are created in the web UI (left column, "API & MCP tokens": label, optional read-only, copy-ready MCP command;
creating one asks for a fresh authenticator code, i.e. one not used for login or earlier in the same 30 s step)
or from the CLI, and shown once; only a hash is stored. `ro` makes a token read-only
(GET only; it can still consume burn-after-read items). At most 20 tokens per user. Tokens cannot manage tokens:
`/api/tokens` accepts browser sessions only.

    kubectl -n web exec deploy/paste -- paste addtoken nikita laptop        # read+write
    kubectl -n web exec deploy/paste -- paste addtoken nikita agent ro      # read-only
    kubectl -n web exec deploy/paste -- paste listtokens nikita
    kubectl -n web exec deploy/paste -- paste deltoken nikita laptop        # revoke

REST (`Authorization: Bearer pst_...`; no cookie or `X-Paste` header needed):

    curl -H "Authorization: Bearer $T" https://paste.example.com/api/items?q=foo           # list/search (JSON)
    curl -H "Authorization: Bearer $T" --data-binary @note.txt \
         "https://paste.example.com/api/items?kind=text&ttl=0"                              # ttl=0 forever, else 60..2592000
    curl -H "Authorization: Bearer $T" --data-binary @a.zip \
         "https://paste.example.com/api/items?kind=file&name=a.zip&ttl=0"
    curl -H "Authorization: Bearer $T" https://paste.example.com/api/items/<id> -o out      # raw bytes
    curl -H "Authorization: Bearer $T" -X DELETE https://paste.example.com/api/items/<id>

Create accepts `burn=1` and `e2e=1` (E2E items are ciphertext produced by the web UI; the server cannot read them).

MCP: Streamable HTTP, stateless, JSON replies, at `POST /mcp` with the same bearer token (cookies are not accepted).
Tools: `paste_list` (query, limit), `paste_get` (id, allow_burn; UTF-8 text up to 256 KiB, no E2E/binary),
`paste_create` (text, ttl_seconds, burn), `paste_delete` (id).

    claude mcp add --transport http paste https://paste.example.com/mcp --header "Authorization: Bearer $T"

## Sessions, limits, schema

- "Sessions" card: lists browsers logged in to the account, revoke one or all others (`/api/sessions`, browser session only).
- Per user at most 2 uploads in flight (429 otherwise), at most 2 full-history searches running at once (429 / MCP tool error "search busy").
- Schema is versioned with `PRAGMA user_version`; migrations are the `migrations` slice in `internal/app/store.go`
  (append only, one transaction each). A database written by a newer binary makes startup fail instead of being downgraded.

## Highlighting

Logs (stderr): API/MCP calls, any status >= 400 and any request slower than 1 s (method, path without query, status, bytes, duration, ip); never headers, cookies or bodies.
Opening a text item shows it raw (highlighted); the Markdown button renders it on demand.
Text items are highlighted in previews, in the expanded view and inside markdown code fences (shell, Python, JS/TS, Go,
JSON, YAML, SQL, Dockerfile, HTML/XML, diff, markdown). The language comes from the fence label or is guessed
conservatively (shebang, structure); when unsure the text stays plain. Code blocks in rendered markdown have their own Copy button.

## Author

Created and maintained by [cd-linux.club](https://cd-linux.club/). Licensed under MIT OR Apache-2.0.
