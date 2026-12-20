<div align="center">
  <img src="web/public/logo.webp" alt="Apadana logo" width="100">
  <h1>Apadana</h1>
  <p>Self-hosted, multi-protocol VPN management for Linux.</p>
  <p><a href="README.fa.md">فارسی</a> · <a href="README.ru.md">Русский</a> · <a href="https://github.com/Karrari-Dev/apadana/releases/tag/v1.0.3">Release v1.0.3</a></p>
</div>

Apadana brings VPN users, access policies and remote nodes into one web panel. The panel and agent are separate Go binaries; PostgreSQL stores the panel data. Choose the protocols you need without setting up a separate dashboard for each.

| | |
| --- | --- |
| **Protocols** | OpenVPN, WireGuard, AnyConnect-compatible (ocserv), L2TP/IPsec |
| **Administration** | Users, traffic and quota tracking, live sessions, scoped reseller access |
| **Deployment** | Local and remote nodes, SSH-assisted or manual enrollment, customer subscription pages |
| **Platforms** | Ubuntu 22.04/24.04 or Debian 12/13; Linux amd64 and arm64 |

![Apadana admin sign-in screen](docs/apadana-sign-in.webp)

## Quick start

Use a supported server with systemd, root or sudo access, and `/dev/net/tun`. Review the version-pinned installer before running it.

```bash
curl -fsSLo install-apadana.sh https://raw.githubusercontent.com/Karrari-Dev/apadana/v1.0.3/install.sh
sudo bash install-apadana.sh
```

Open the one-time setup link printed by the installer. The admin panel starts on HTTP port **8443**, subscriptions default to **2099**, and remote agents use **TCP 8000** on the panel. Keep initial HTTP setup on a trusted network; configure HTTPS from the panel before exposing it publicly. Restrict agent access to the addresses of your nodes wherever possible.

For remote nodes, open **Nodes** in the panel. Use SSH-assisted installation or generate a one-time registration token for manual enrollment. See the [installation and build guide](docs/installation.md) for firewalls, TLS, local builds and the CLI.

## Release files

| Platform | Download |
| --- | --- |
| Linux x86-64 | [apadana_linux_amd64.tar.gz](https://github.com/Karrari-Dev/apadana/releases/download/v1.0.3/apadana_linux_amd64.tar.gz) |
| Linux AArch64 | [apadana_linux_arm64.tar.gz](https://github.com/Karrari-Dev/apadana/releases/download/v1.0.3/apadana_linux_arm64.tar.gz) |
| SHA-256 manifest | [SHA256SUMS](https://github.com/Karrari-Dev/apadana/releases/download/v1.0.3/SHA256SUMS) |

## Support and license

Report bugs in [GitHub Issues](https://github.com/Karrari-Dev/apadana/issues) with your version, operating system, architecture and steps to reproduce. Remove passwords, tokens, private keys and server addresses before sharing logs. Report suspected security issues privately where possible.
## Community and support

- [Official Telegram channel](https://t.me/panel_Apadana) — release announcements and guides
- [Telegram support group](https://t.me/ApadanaGap) — questions and help

Apadana is licensed under [AGPL-3.0-only](LICENSE). See [third-party notices](THIRD-PARTY-NOTICES).
