# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/). Versions follow the protocol generations in `docs/PROTOCOL.md`.

## [Unreleased]

### Added
- Web addresses in saved text are clickable (preview, full view and code blocks); they open in a new tab.

### Changed
- Opening a picture, song or video shows a placeholder with download progress; sending shows the encrypting, uploading and saving steps.

## [0.2] - 2026-12-09

### Added
- Devices: every browser makes its own keys (ML-KEM-768 + X25519, Ed25519 + ML-DSA-65); signed, versioned device lists
  verified by the server and by clients; pairing by a 20-digit device code with one-click approval; revocation.
- Sending to other users and between own devices; inbox that opens automatically; safety numbers; warnings when a
  contact replaces all of their devices.
- Everything saved from the browser is sealed to your own devices by default (no passphrase). An option stores items
  readable by the server for API and MCP use.
- Administrator role and one-time invitation links: only an admin creates accounts; the new user chooses the password
  and enrolls the authenticator. `paste admin <user> [off]`.
- Settings dialog with one section at a time; save / share link / send to user switch; masonry picture gallery.
- Passkeys and OIDC sign-in (configured by the operator).
- Files above 90 MB are uploaded in parts, so a CDN request-size cap no longer limits file size; limits default to 2 GB per file and 20 GB per user.
- Every limit, session lifetime and login rate limit can be set with `PASTE_*` environment variables.
- Release artifacts: static binaries for Linux, macOS and Windows (amd64, arm64), a multi-arch container image and the Helm chart.

### Changed
- The first device of an account is created automatically right after sign-in; further devices need approval from an
  existing one.
- The in-cluster proxy chain delivers the real client IP; per-IP login limits work behind Cloudflare and two proxies.

### Security
- Documented in `docs/SECURITY-ASSESSMENT-2026-12-09.md`. Not independently audited.

## [0.1]

- First public design: self-hosted clipboard with password + TOTP login, items encrypted at rest, expiry and
  burn-after-read, public links encrypted in the browser, API tokens and an MCP endpoint, encrypted exports.
