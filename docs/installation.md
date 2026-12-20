# Apadana

Panel and node for OpenVPN, WireGuard, AnyConnect, and L2TP.

## Requirements

Ubuntu 22.04 or 24.04, or Debian 12 or 13. amd64 or arm64. systemd, root, and `/dev/net/tun`.

The panel listens on HTTP port 8443 and the customer subscription listener on TCP 2099 by default. Its WireGuard port defaults to 51821. A node uses OpenVPN UDP 1194, WireGuard 51821, AnyConnect TCP/UDP 4443, and L2TP UDP 1701 inside IPsec on UDP 500 and 4500. The first visit uses a one-time setup link. Certificates are added later from the panel.

## Install

```bash
bash <(curl -Ls https://raw.githubusercontent.com/Karrari-Dev/apadana/v1.0.3/install.sh)
```

```bash
bash <(curl -Ls https://raw.githubusercontent.com/Karrari-Dev/apadana/v1.0.3/install.sh) node
```

Panel with an explicit port:

```bash
bash install.sh --port 8443 --sub-port 2099
```

Non-interactive node:

```bash
bash install.sh node --yes --panel-url http://PANEL:8000 --token TOKEN
```

The browser panel still uses TCP 8443 by default. TCP 8000 is reserved for communication from remote nodes to the panel, so do not select it as the browser UI port. Changing the browser UI port does not change the node API port.

The panel, subscription page, and reseller web ports must be distinct. If TCP 2099 is occupied, choose a free port with `--sub-port`. Allow that TCP port in any custom or provider firewall if customers should reach it.

Allow inbound TCP 8000 **on the panel**, preferably only from the remote nodes' addresses, in any provider security group, network ACL, or custom host firewall. The panel installer and updater add the port to active UFW or to the default firewalld zone without disabling the firewall. If firewalld uses a different zone on the receiving interface, add the port there too. With standard native nftables input chains, the installer and updater add a runtime rule; put the allowance in your persisted nftables ruleset so a reload or reboot keeps it. For custom policies, confirm access from the remote nodes before enrollment. Once the panel has an active certificate, new nodes enroll at `https://PANEL:8000` using the certificate's hostname. Before a certificate is configured, use plain HTTP only on a trusted network. The node API listener does not move with the browser UI port or path.

The installer defaults to its own release tag. `--version vX.Y.Z` selects a different release, including its runtime helper. `--from-source` builds the selected tag. For `--local DIR`, use a release directory from `scripts/build-panel-release.sh` and keep `install.sh` with the matching `scripts/` directory.

### Panel certificates

Automatic certificates require DNS pointing to the panel and inbound TCP 80
for the ACME HTTP challenge. A failed request does not interrupt the current
panel listener. For Manual SSL, sign in as an administrator and enter two
absolute paths to regular certificate and key files on the panel server,
such as `/root/cert.crt` and `/root/private.key`. Use the real files rather
than symlinks. The server validates the pair and hostname before activation;
the private key is not entered in or sent to the browser. The browser SSL
setting does not alter the node API on TCP 8000.

## Build from source

Needs Linux, Go 1.27.5 exactly, Node.js 22 or newer with npm, python3 and git.

```bash
git clone https://github.com/Karrari-Dev/apadana.git
cd apadana
git archive --format=tar HEAD > /tmp/apadana-source.tar
sum=$(sha256sum /tmp/apadana-source.tar | cut -d' ' -f1)
bash scripts/build-panel-release.sh /tmp/apadana-source.tar "$sum" /tmp/apadana-release
```

`/tmp/apadana-release` then holds `apadana-panel`, `apadana-agent`, `release.json` and `SHA256SUMS`. Copy `scripts/apadana` into it and run `bash install.sh --local /tmp/apadana-release` from the source checkout.

For a manual node using a local build, copy the release directory and retain the following layout on the node. Keeping the runtime script beside the installer avoids a download from the public repository; Ubuntu or Debian package repositories must still be reachable.

```text
install.sh
scripts/apadana
scripts/provision-ubuntu-runtime.sh
release/apadana-panel
release/apadana-agent
release/release.json
release/SHA256SUMS
```

Generate a one-time registration token in **Nodes → Add node → Manual**. Use the same protocols, ports, and WireGuard pool that you selected in the panel. Keep registration tokens out of command history and logs; enter the token at the hidden prompt:

```bash
read -rsp 'Enrollment token: ' token
printf '\n'
bash install.sh node --yes --local "$PWD/release" \
  --panel-url http://PANEL:8000 --token "$token"
unset token
```

## Commands

```text
apadana start
apadana stop
apadana restart
apadana status
apadana logs [-f]
apadana update [--version vX | --local DIR]
apadana backup
apadana restore <archive>
apadana reset-admin [--username NAME] --password SECRET
apadana port <1024-65535>
apadana ssl-disable [panel|subscription|reseller|all]
apadana domain-lock-reset
apadana mfa-disable
apadana info
apadana uninstall [--purge] [--yes]
apadana setup-link
apadana version
apadana help
```

Running `apadana` with no arguments on a terminal opens the server menu. The same actions are the commands above. A pipe or `apadana help` prints the command list.

`apadana setup-link` prints a new one-time setup link while no administrator exists.

`apadana uninstall` keeps `/etc/apadana` and `/var/lib/apadana`. `--purge` removes them too. It does not remove PostgreSQL packages that were already on the server.

## Layout

`/opt/apadana/bin`, `/etc/apadana`, `/var/lib/apadana`, `/run/apadana`.

## License

Apadana is free software under the GNU Affero General Public License v3.0 (`AGPL-3.0-only`). See [LICENSE](../LICENSE). If you run a modified version for users over a network, you must offer them its source code. Third-party components keep their own licenses, listed in `THIRD-PARTY-NOTICES` in each release.
