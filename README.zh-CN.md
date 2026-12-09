# paste

**把文件和文本发送到你自己的设备、其他人，或任何拿到链接的人。自托管、端到端加密、后量子。**

[English](README.md) · [Русский](README.ru.md) · **中文** · [Español](README.es.md)

| 带高亮的文本 | 设备密钥 |
|---|---|
| ![](docs/img/feed-code.png) | ![](docs/img/settings-devices.png) |

**在浏览器中播放音频和视频**

![在浏览器中播放音频和视频](docs/img/player.png)

## 功能

- 在任意浏览器中保存文本、文件、文件夹和图片（随处 Ctrl+V）。内容在上传前就在你的设备上加密：服务器只保存它无法读取的密文（混合方案 ML-KEM-768 + X25519，签名 Ed25519 + ML-DSA-65）。
- 发送给其他用户或自己的设备，或生成无需账号即可打开的**链接**（密钥只在网址中；可选密码、有效期和读取次数限制）。
- 在浏览器中打开：图片画廊、音频和视频播放器、Markdown、代码高亮。
- 内容 10 分钟到 30 天后过期，或阅后即焚。
- 密码加验证器、通行密钥（passkeys）或 OIDC 登录。管理员通过一次性邀请链接创建账号。
- 提供 API 与 MCP，供脚本和 AI 代理使用；加密导出；大文件分块上传（默认 2 GB）。

## 运行

需要 Docker。主密钥加密服务器上的一切：**请备份**，丢失后数据无法读取。

```sh
docker build -t paste .
docker run -d --name paste -p 8080:8080 -v paste-data:/data \
  -e PASTE_MASTER_KEY="$(openssl rand -hex 32)" -e PASTE_INSECURE_HTTP=1 paste
docker exec paste paste adduser alice    # prints the password and a TOTP URI once
```

打开 <http://localhost:8080>，用密码和验证器代码登录。第一个账号是管理员，其他账号在 **Settings > Users** 中添加。

正式使用时请在前面放置 TLS 反向代理，去掉 `PASTE_INSECURE_HTTP`，并设置 `PASTE_PUBLIC_URL=https://你的域名` 和 `PASTE_TRUST_PROXY=<代理数量>`。
其他方式：`deploy/docker-compose.yml`、Helm chart `deploy/helm/paste`、Nix flake `flake.nix`。

## 设置（环境变量）

| 变量 | 含义 |
|---|---|
| `PASTE_MASTER_KEY` | 必填，64 个十六进制字符 |
| `PASTE_DATA_DIR` | 数据目录（默认 `./data`） |
| `PASTE_PUBLIC_URL` | 用户访问的地址；passkeys 需要 |
| `PASTE_TRUST_PROXY` | 前面的反向代理数量 |
| `PASTE_DATABASE_URL` | 使用 PostgreSQL 代替 SQLite |
| `PASTE_MAX_FILE_MB`、`PASTE_USER_QUOTA_MB`、`PASTE_MAX_TTL_DAYS` | 限制（2048、20480、30） |

全部选项、API 与细节：[REFERENCE.md](REFERENCE.md)（英文）。

## 状态

版本 0.2，早期软件，**尚未经过独立审计**。网页客户端由服务器提供，被攻陷的服务器可能提供被篡改的代码；原生应用在计划中。详情：[SECURITY.md](SECURITY.md)、[docs/](docs/)。

## 许可证与作者

MIT OR Apache-2.0。由 [cd-linux.club](https://cd-linux.club/) 创建并维护。
