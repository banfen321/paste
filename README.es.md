# paste

**Envía archivos y texto a tus propios dispositivos, a otras personas o a cualquiera con un enlace. Autoalojado, cifrado de extremo a extremo, poscuántico.**

[English](README.md) · [Русский](README.ru.md) · [中文](README.zh-CN.md) · **Español**

| Texto con resaltado | Claves de dispositivos |
|---|---|
| ![](docs/img/feed-code.png) | ![](docs/img/settings-devices.png) |

**Audio y vídeo en el navegador**

![Audio y vídeo en el navegador](docs/img/player.png)

## Qué hace

- Guarda texto, archivos, carpetas e imágenes desde cualquier navegador (Ctrl+V en cualquier lugar). Todo se cifra en tu dispositivo antes de subirse: el servidor guarda texto cifrado que no puede leer (híbrido ML-KEM-768 + X25519, firmas Ed25519 + ML-DSA-65).
- Envía a otro usuario o a tus propios dispositivos, o comparte un **enlace** que funciona sin cuenta (la clave queda en la URL; contraseña, caducidad y límite de lecturas opcionales).
- Se abre en el navegador: galería de imágenes, reproductor de audio y vídeo, Markdown, código resaltado.
- Los elementos caducan (de 10 minutos a 30 días) o se destruyen tras leerse.
- Acceso con contraseña y autenticador, passkeys u OIDC. El administrador crea las cuentas con enlaces de invitación de un solo uso.
- API y MCP para scripts y agentes de IA; exportación cifrada; los archivos grandes se suben por partes (2 GB por defecto).

## Ejecutar

Requiere Docker. La clave maestra cifra todo en el servidor: **haz una copia**, sin ella los datos no se pueden leer.

```sh
docker build -t paste .
docker run -d --name paste -p 8080:8080 -v paste-data:/data \
  -e PASTE_MASTER_KEY="$(openssl rand -hex 32)" -e PASTE_INSECURE_HTTP=1 paste
docker exec paste paste adduser alice    # prints the password and a TOTP URI once
```

Abre <http://localhost:8080> e inicia sesión con la contraseña y un código del autenticador. La primera cuenta es la del administrador; añade más en **Settings > Users**.

Para uso real pon delante un proxy inverso TLS, quita `PASTE_INSECURE_HTTP` y define `PASTE_PUBLIC_URL=https://tu.host` y `PASTE_TRUST_PROXY=<número de proxies>`.
Otras formas: `deploy/docker-compose.yml`, chart de Helm `deploy/helm/paste`, flake de Nix `flake.nix`.

## Ajustes (variables de entorno)

| Variable | Significado |
|---|---|
| `PASTE_MASTER_KEY` | obligatoria, 64 caracteres hexadecimales |
| `PASTE_DATA_DIR` | dónde se guardan los datos (por defecto `./data`) |
| `PASTE_PUBLIC_URL` | dirección que abren los usuarios; necesaria para passkeys |
| `PASTE_TRUST_PROXY` | número de proxies inversos delante |
| `PASTE_DATABASE_URL` | PostgreSQL en lugar de SQLite |
| `PASTE_MAX_FILE_MB`, `PASTE_USER_QUOTA_MB`, `PASTE_MAX_TTL_DAYS` | límites (2048, 20480, 30) |

Todas las opciones, la API y los detalles: [REFERENCE.md](REFERENCE.md) (en inglés).

## Estado

Versión 0.2, software temprano, **sin auditoría independiente**. El cliente web lo entrega el servidor, así que un servidor comprometido podría servir código alterado; las apps nativas están previstas. Detalles: [SECURITY.md](SECURITY.md), [docs/](docs/).

## Licencia y autor

MIT OR Apache-2.0. Creado y mantenido por [cd-linux.club](https://cd-linux.club/).
