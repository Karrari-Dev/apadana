package nodeagent

import "strings"

func renderNodeUnits(cfg Config) map[string]string {
	units := map[string]string{
		"apadana-agent.service": nodeUnit(
			"Apadana node agent",
			"After=network-online.target\nWants=network-online.target\n",
			"ExecStart=/opt/apadana/bin/apadana-agent run\nRestart=always\nRestartSec=2\n",
			"/var/lib/apadana/node /etc/apadana /etc/ppp /etc/strongswan.d/charon /etc/apparmor.d/local /etc/sysctl.d /etc/systemd/system",
			"CAP_NET_ADMIN",
			"AF_UNIX AF_NETLINK AF_INET AF_INET6",
			"no",
			"512",
			"768M",
		),
	}
	if cfg.selected("wireguard") {
		units["apadana-node-wg.service"] = nodeUnit(
			"Apadana node listener",
			"After=network-online.target\n",
			"Type=oneshot\nRemainAfterExit=yes\nExecStart=/var/lib/apadana/node/wg-up.sh\nExecStop=/var/lib/apadana/node/wg-down.sh\n",
			"/var/lib/apadana/node",
			"CAP_NET_ADMIN",
			"AF_UNIX AF_NETLINK AF_INET AF_INET6",
			"yes",
			"64",
			"256M",
		)
	}
	if cfg.selected("openvpn") {
		units["apadana-node-openvpn.service"] = nodeUnit(
			"Apadana node listener",
			"After=network-online.target\n",
			"ExecStart=/var/lib/apadana/node/openvpn-start.sh\nRestart=on-failure\nRestartSec=2\n",
			"/var/lib/apadana/node",
			"CAP_NET_ADMIN CAP_NET_BIND_SERVICE",
			"AF_UNIX AF_NETLINK AF_INET AF_INET6",
			"yes",
			"256",
			"512M",
		)
		if cfg.OpenVPNTransport == "both" {
			units["apadana-node-openvpn-tcp.service"] = nodeUnit(
				"Apadana node listener (TCP)",
				"After=network-online.target\n",
				"ExecStart=/var/lib/apadana/node/openvpn-tcp-start.sh\nRestart=on-failure\nRestartSec=2\n",
				"/var/lib/apadana/node",
				"CAP_NET_ADMIN CAP_NET_BIND_SERVICE",
				"AF_UNIX AF_NETLINK AF_INET AF_INET6",
				"yes",
				"256",
				"512M",
			)
		}
	}
	if cfg.selected("anyconnect") {
		units["apadana-node-ocserv.service"] = nodeUnit(
			"Apadana node listener",
			"After=network-online.target\n",
			"ExecStart=/var/lib/apadana/node/ocserv-start.sh\nRestart=on-failure\nRestartSec=2\n",
			"/var/lib/apadana/node",
			"CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_SETGID CAP_SETUID",
			"AF_UNIX AF_NETLINK AF_INET AF_INET6",
			"yes",
			"256",
			"512M",
		)
	}
	if cfg.selected("l2tp") {
		units["apadana-node-ipsec.service"] = nodeUnit(
			"Apadana node listener",
			"After=network-online.target\nBefore=apadana-node-l2tp.service\n",
			"ExecStart=/usr/lib/ipsec/starter --nofork --daemon charon --conf /var/lib/apadana/node/l2tp/ipsec.conf\nEnvironment=PATH=/usr/lib/ipsec:/usr/sbin:/usr/bin:/sbin:/bin\nRestart=on-failure\nRestartSec=2\n",
			"/var/lib/apadana/node/l2tp /run /var/run",
			"CAP_NET_ADMIN CAP_NET_BIND_SERVICE",
			"AF_UNIX AF_NETLINK AF_INET AF_INET6",
			"yes",
			"64",
			"512M",
		)
		units["apadana-node-l2tp.service"] = nodeUnit(
			"Apadana node listener",
			"After=network-online.target apadana-node-ipsec.service\n",
			"RuntimeDirectory=xl2tpd\nRuntimeDirectoryMode=0755\nExecStart=/var/lib/apadana/node/l2tp-start.sh\nRestart=on-failure\nRestartSec=2\n",
			"/var/lib/apadana/node /run /var/run",
			"CAP_NET_ADMIN CAP_NET_BIND_SERVICE",
			"AF_UNIX AF_NETLINK AF_INET AF_INET6",
			"yes",
			"512",
			"512M",
		)
	}
	return units
}

func nodeUnit(description, after, service, readWrite, caps, families, kernel, tasks, memory string) string {
	var b strings.Builder
	b.WriteString("[Unit]\nDescription=")
	b.WriteString(description)
	b.WriteByte('\n')
	b.WriteString(after)
	b.WriteString("StartLimitIntervalSec=60\nStartLimitBurst=5\n[Service]\n")
	b.WriteString(service)
	b.WriteString("NoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=strict\nProtectHome=yes\nProtectKernelTunables=")
	b.WriteString(kernel)
	b.WriteString("\nProtectControlGroups=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\nUMask=0077\nTasksMax=")
	b.WriteString(tasks)
	b.WriteString("\nReadWritePaths=")
	b.WriteString(readWrite)
	b.WriteString("\nRestrictAddressFamilies=")
	b.WriteString(families)
	b.WriteString("\nCapabilityBoundingSet=")
	b.WriteString(caps)
	b.WriteString("\nMemoryMax=")
	b.WriteString(memory)
	b.WriteString("\n[Install]\nWantedBy=multi-user.target\n")
	return b.String()
}
