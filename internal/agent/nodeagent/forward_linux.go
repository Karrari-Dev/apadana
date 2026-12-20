//go:build linux

package nodeagent

import (
	"apadana.local/apadana/internal/domain/vpnpool"
	"context"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
)

func reconcile(ctx context.Context, cfg Config, address string) error {
	if err := ensureForward(ctx, cfg); err != nil {
		return err
	}
	if cfg.selected("wireguard") {
		before := fileDigest(stateDir + "/wg-up.sh")
		if err := writeWireGuard(ctx, cfg); err != nil {
			return err
		}
		if fileDigest(stateDir+"/wg-up.sh") != before {
			_ = restartUnit(ctx, "apadana-node-wg")
		}
	}
	if cfg.selected("openvpn") {
		dir := stateDir + "/openvpn"
		before := fileDigest(dir+"/server.conf") + fileDigest(dir+"/server.crt")
		beforeTCP := fileDigest(dir+"/server-tcp.conf") + fileDigest(dir+"/server.crt")
		if err := writeOpenVPN(cfg); err != nil {
			return err
		}
		if _, err := refreshServerCert(dir, address); err != nil {
			return err
		}
		if fileDigest(dir+"/server.conf")+fileDigest(dir+"/server.crt") != before {
			_ = restartUnit(ctx, "apadana-node-openvpn")
		}
		const tcpUnitPath = "/etc/systemd/system/apadana-node-openvpn-tcp.service"
		tcpStartPath := stateDir + "/openvpn-tcp-start.sh"
		if cfg.OpenVPNTransport == "both" {
			if err := os.WriteFile(tcpStartPath, []byte("#!/bin/sh\nset -eu\nexec \"$(command -v openvpn)\" --config /var/lib/apadana/node/openvpn/server-tcp.conf\n"), 0700); err != nil {
				return err
			}
			units := renderNodeUnits(cfg)
			if body, ok := units["apadana-node-openvpn-tcp.service"]; ok {
				unitBefore := fileDigest(tcpUnitPath)
				if err := os.WriteFile(tcpUnitPath, []byte(body), 0600); err != nil {
					return err
				}
				if fileDigest(tcpUnitPath) != unitBefore {
					_ = exec.CommandContext(ctx, "systemctl", "daemon-reload").Run()
				}
			}
			tcpActive := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "apadana-node-openvpn-tcp.service").Run() == nil
			if !tcpActive {
				_ = exec.CommandContext(ctx, "systemctl", "enable", "--now", "apadana-node-openvpn-tcp.service").Run()
			} else if fileDigest(dir+"/server-tcp.conf")+fileDigest(dir+"/server.crt") != beforeTCP {
				_ = restartUnit(ctx, "apadana-node-openvpn-tcp")
			}
		} else {
			if _, err := os.Stat(tcpUnitPath); err == nil {
				_ = exec.CommandContext(ctx, "systemctl", "disable", "--now", "apadana-node-openvpn-tcp.service").Run()
				_ = os.Remove(tcpUnitPath)
				_ = os.Remove(tcpStartPath)
				_ = exec.CommandContext(ctx, "ip", "link", "delete", "dev", "apnodeov1").Run()
				_ = exec.CommandContext(ctx, "systemctl", "daemon-reload").Run()
			}
		}
	}
	if cfg.selected("anyconnect") {
		dir := stateDir + "/ocserv"
		before := fileDigest(dir+"/ocserv.conf") + fileDigest(dir+"/server.crt")
		if err := writeOcserv(cfg); err != nil {
			return err
		}
		if _, err := refreshServerCert(dir, address); err != nil {
			return err
		}
		if fileDigest(dir+"/ocserv.conf")+fileDigest(dir+"/server.crt") != before {
			_ = restartUnit(ctx, "apadana-node-ocserv")
		}
	}
	if cfg.selected("l2tp") {
		dir := stateDir + "/l2tp"
		before := fileDigest(dir+"/ipsec.secret") + fileDigest(dir+"/xl2tpd.conf") + fileDigest(dir+"/options.xl2tpd") + fileDigest(dir+"/ipsec.conf")
		if err := writeL2TP(cfg); err != nil {
			return err
		}
		if fileDigest(dir+"/ipsec.secret")+fileDigest(dir+"/xl2tpd.conf")+fileDigest(dir+"/options.xl2tpd")+fileDigest(dir+"/ipsec.conf") != before {
			if err := restartUnit(ctx, "apadana-node-l2tp"); err != nil {
				return err
			}
			if err := restartUnit(ctx, "apadana-node-ipsec"); err != nil {
				return err
			}
		}
	}
	return nil
}

func restartUnit(ctx context.Context, unit string) error {
	return exec.CommandContext(ctx, "systemctl", "restart", unit).Run()
}

func reloadIPsecSecrets(ctx context.Context) error {
	if exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "apadana-node-ipsec").Run() == nil {
		if exec.CommandContext(ctx, "ipsec", "rereadsecrets").Run() == nil {
			return nil
		}
	}
	return restartUnit(ctx, "apadana-node-ipsec")
}

func fileDigest(path string) string {
	body, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(body)
	return fmt.Sprintf("%x", sum[:])
}

func ensureForward(ctx context.Context, cfg Config) error {
	if err := os.WriteFile("/etc/sysctl.d/99-apadana-node.conf", []byte("net.ipv4.ip_forward=1\n"), 0644); err != nil {
		return err
	}
	if err := exec.CommandContext(ctx, "sysctl", "-w", "net.ipv4.ip_forward=1").Run(); err != nil {
		return err
	}
	egress := defaultRoute(ctx)
	if egress == "" {
		return nil
	}
	loose := []string{egress, "apnode0", "apnodeov0", "apnodeov1", "apnodecs0"}
	for _, iface := range loose {
		_ = exec.CommandContext(ctx, "sysctl", "-w", "net.ipv4.conf."+iface+".rp_filter=2").Run()
	}
	pools := []string{vpnpool.NodeOpenVPN.String(), vpnpool.NodeOpenVPNTCP.String(), vpnpool.NodeAnyConnect.String(), vpnpool.NodeL2TP.String()}
	if cfg.WireGuardPool != "" {
		if prefix, err := netip.ParsePrefix(cfg.WireGuardPool); err == nil {
			pools = append(pools, prefix.Masked().String())
		}
	}
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(nodeForwardRules(egress, pools))
	return cmd.Run()
}

func nodeForwardRules(egress string, pools []string) string {
	var rules strings.Builder
	rules.WriteString("table inet apadana_node\nflush table inet apadana_node\n")
	rules.WriteString("table inet apadana_node {\n chain postrouting {\n type nat hook postrouting priority srcnat; policy accept;\n")
	for _, pool := range pools {
		fmt.Fprintf(&rules, " ip saddr %s oifname \"%s\" masquerade\n", pool, egress)
	}
	rules.WriteString(" }\n chain forward {\n type filter hook forward priority mangle; policy accept;\n tcp flags syn / syn,rst tcp option maxseg size set rt mtu\n }\n}\n")
	return rules.String()
}

func defaultRoute(ctx context.Context) string {
	out, err := exec.CommandContext(ctx, "ip", "route", "show", "default").Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(out))
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "dev" {
			name := fields[i+1]
			if name != "" && name != "apnode0" && name != "apnodeov0" && name != "apnodeov1" && name != "apnodecs0" && !strings.HasPrefix(name, "ppp") {
				return name
			}
		}
	}
	return ""
}
