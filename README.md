# paste

**Send files and text to your own devices, to other people, or to anyone with a link. Self-hosted, end-to-end encrypted, post-quantum.**

**English** · [Русский](README.ru.md) · [中文](README.zh-CN.md) · [Español](README.es.md)

| Text with highlighting | Device keys |
|---|---|
| ![](docs/img/feed-code.png) | ![](docs/img/settings-devices.png) |

**Audio and video play in the browser**

![Audio and video play in the browser](docs/img/player.png)

## What it does

- Save text, files, folders and pictures from any browser (Ctrl+V anywhere). Everything is encrypted on your device before it is uploaded: the server stores ciphertext it cannot read (hybrid post-quantum: ML-KEM-768 + X25519, signatures Ed25519 + ML-DSA-65).
- Send to another user or to your own devices, or share a **link** that works without an account (the key stays in the URL; optional password, expiry and read limit).
- Open in the browser: picture gallery, audio and video player, Markdown, syntax-highlighted code.
- Items expire (10 minutes to 30 days) or burn after reading.
- Sign in with password + authenticator, passkeys or OIDC. The admin creates accounts with one-time invitation links.
- API and MCP endpoint for scripts and AI agents; encrypted export; large files go up in parts (2 GB by default).

## Run it

Needs Docker. The master key encrypts everything on the server: **back it up**, losing it makes the data unreadable.

```sh
docker build -t paste .
docker run -d --name paste -p 8080:8080 -v paste-data:/data \
  -e PASTE_MASTER_KEY="$(openssl rand -hex 32)" -e PASTE_INSECURE_HTTP=1 paste
docker exec paste paste adduser alice    # prints the password and a TOTP URI once
```

Open <http://localhost:8080> and sign in with the password and an authenticator code. The first account is the administrator; add more in **Settings > Users**.

For real use put a TLS reverse proxy in front, drop `PASTE_INSECURE_HTTP`, and set `PASTE_PUBLIC_URL=https://your.host` and `PASTE_TRUST_PROXY=<number of proxies>`.
Other ways: `deploy/docker-compose.yml`, Helm chart `deploy/helm/paste`, Nix flake `flake.nix`.

## Settings (environment)

| Variable | Meaning |
|---|---|
| `PASTE_MASTER_KEY` | required, 64 hex characters |
| `PASTE_DATA_DIR` | where data lives (default `./data`) |
| `PASTE_PUBLIC_URL` | address users open; needed for passkeys |
| `PASTE_TRUST_PROXY` | number of reverse proxies in front |
| `PASTE_DATABASE_URL` | PostgreSQL instead of SQLite |
| `PASTE_MAX_FILE_MB`, `PASTE_USER_QUOTA_MB`, `PASTE_MAX_TTL_DAYS` | limits (2048, 20480, 30) |

Every option, the API and the details: [REFERENCE.md](REFERENCE.md).

## Status

Version 0.2, early software, **not independently audited**. The web client is delivered by the server, so a compromised server could serve altered code; native apps are planned. Details: [SECURITY.md](SECURITY.md), [docs/](docs/).

## License and author

MIT OR Apache-2.0. Created and maintained by [cd-linux.club](https://cd-linux.club/).
