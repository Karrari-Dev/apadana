//go:build linux

package nodeagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/vpnpool"
	"apadana.local/apadana/internal/protocols/l2tp"
	"apadana.local/apadana/internal/protocols/openvpn"
)

func panelHost() bool {
	info, err := os.Stat("/etc/apadana/panel-api.json")
	return err == nil && info.Mode().IsRegular()
}

func apply(ctx context.Context, cfg Config) error {
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return err
	}
	if err := packages(ctx, cfg); err != nil {
		return err
	}
	if cfg.selected("wireguard") {
		if err := writeWireGuard(ctx, cfg); err != nil {
			return err
		}
	}
	if cfg.selected("openvpn") {
		if err := writeOpenVPN(cfg); err != nil {
			return err
		}
	}
	if cfg.selected("anyconnect") {
		if err := writeOcserv(cfg); err != nil {
			return err
		}
	}
	if cfg.selected("l2tp") {
		if err := writeL2TP(cfg); err != nil {
			return err
		}
	}
	if err := writeUnits(cfg); err != nil {
		return err
	}
	if err := run(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	for _, unit := range listenerUnits(cfg) {
		if err := run(ctx, "systemctl", "enable", "--now", unit); err != nil {
			return err
		}
		if err := run(ctx, "systemctl", "restart", unit); err != nil {
			return err
		}
	}
	return waitListeners(cfg)
}

func packages(ctx context.Context, cfg Config) error {
	names := []string{}
	if cfg.selected("wireguard") {
		names = append(names, "wireguard-tools")
	}
	if cfg.selected("openvpn") {
		names = append(names, "openvpn")
	}
	if cfg.selected("anyconnect") {
		names = append(names, "ocserv")
	}
	if cfg.selected("l2tp") {
		names = append(names, "xl2tpd", "strongswan-starter", "libstrongswan-standard-plugins", "libcharon-extra-plugins")
	}
	if len(names) == 0 {
		return errString("a protocol is required")
	}
	if err := apt(ctx, "update", "-y"); err != nil {
		return err
	}
	if err := apt(ctx, append([]string{"install", "-y"}, names...)...); err != nil {
		return err
	}
	_ = run(ctx, "systemctl", "stop", "ocserv")
	_ = run(ctx, "systemctl", "disable", "ocserv")
	_ = run(ctx, "systemctl", "mask", "ocserv")
	if cfg.selected("l2tp") {
		for _, unit := range []string{"xl2tpd", "strongswan", "strongswan-starter"} {
			_ = run(ctx, "systemctl", "stop", unit)
			_ = run(ctx, "systemctl", "disable", unit)
			_ = run(ctx, "systemctl", "mask", unit)
		}
		for _, module := range []string{"ppp_generic", "l2tp_ppp", "esp4", "af_key"} {
			_ = run(ctx, "modprobe", module)
		}
	}
	return nil
}

func apt(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "/usr/bin/apt-get", append([]string{"-o", "DPkg::Lock::Timeout=600"}, args...)...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	reason := "package install failed"
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "E:") && len(line) < 100 && !strings.Contains(line, "://") {
			reason = line
		}
	}
	return errString(reason)
}

func writeWireGuard(ctx context.Context, cfg Config) error {
	pool, err := parseNodePool(cfg.WireGuardPool)
	if err != nil {
		return err
	}
	server := pool.Addr().Next()
	if !server.IsValid() || !pool.Contains(server) {
		return errString("wireguard pool is invalid")
	}
	keyPath := filepath.Join(stateDir, "wg.key")
	if _, err = os.Stat(keyPath); err != nil {
		out, err := exec.CommandContext(ctx, "wg", "genkey").Output()
		if err != nil {
			return errString("wireguard key failed")
		}
		if err = os.WriteFile(keyPath, out, 0600); err != nil {
			return err
		}
	}
	script := fmt.Sprintf("#!/bin/sh\nset -eu\nip link add apnode0 type wireguard 2>/dev/null || true\nip addr replace %s/%d dev apnode0\nwg set apnode0 listen-port %d private-key %s\nip link set apnode0 up\n", server, pool.Bits(), cfg.WireGuardPort, keyPath)
	down := "#!/bin/sh\nip link del apnode0 2>/dev/null || true\n"
	if err := os.WriteFile(filepath.Join(stateDir, "wg-down.sh"), []byte(down), 0700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(stateDir, "wg-up.sh"), []byte(script), 0700)
}

func upgradeOpenVPNTimers(ctx context.Context) error {
	return openvpn.UpgradeManagedSessionTimers(filepath.Join(stateDir, "openvpn", "server.conf"), func() error {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		return restartUnit(ctx, "apadana-node-openvpn.service")
	})
}

func writeOpenVPN(cfg Config) error {
	dir := filepath.Join(stateDir, "openvpn")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := ensureCerts(dir); err != nil {
		return err
	}
	proto := "udp"
	if cfg.OpenVPNTransport == "tcp" {
		proto = "tcp-server"
	}
	authPath := filepath.Join(dir, "auth.sh")
	if _, err := os.Stat(authPath); err != nil {
		if err = os.WriteFile(authPath, []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "connect.sh"), []byte(nodeOpenVPNConnect), 0700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "disconnect.sh"), []byte(nodeOpenVPNDisconnect), 0700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "server.conf"), []byte(openVPNServerConfig(cfg.OpenVPNPort, proto, dir)), 0600); err != nil {
		return err
	}
	tcpPath := filepath.Join(dir, "server-tcp.conf")
	if cfg.OpenVPNTransport == "both" {
		tcpPort := cfg.OpenVPNTCPPort
		if tcpPort < 1 {
			tcpPort = 1195
		}
		return os.WriteFile(tcpPath, []byte(openVPNTCPServerConfig(tcpPort, dir)), 0600)
	}
	_ = os.Remove(tcpPath)
	_ = os.Remove(filepath.Join(dir, "status-tcp.log"))
	_ = os.Remove(filepath.Join(dir, "mgmt-tcp"))
	return nil
}

func writeOcserv(cfg Config) error {
	dir := filepath.Join(stateDir, "ocserv")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := ensureCerts(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, "users"), 0700); err != nil {
		return err
	}
	if err := writeNodeSessionScripts(); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "passwd")); err != nil {
		if err = os.WriteFile(filepath.Join(dir, "passwd"), []byte{}, 0600); err != nil {
			return err
		}
	}
	conf := fmt.Sprintf("auth = \"plain[passwd=%s]\"\ntcp-port = %d\nudp-port = %d\nserver-cert = %s\nserver-key = %s\nipv4-network = %s\nipv4-netmask = %s\nmax-clients = 0\nmax-same-clients = 0\ndevice = apnodecs\nsocket-file = %s\nocctl-socket-file = %s\nuse-occtl = true\nisolate-workers = false\nroute = default\ntunnel-all-dns = true\ncisco-client-compat = true\nipv4-dns = 1.1.1.1\nconfig-per-user = %s\nconnect-script = %s\ndisconnect-script = %s\n", filepath.Join(dir, "passwd"), cfg.AnyConnectPort, cfg.AnyConnectUDP, filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"), vpnpool.Network(vpnpool.NodeAnyConnect), vpnpool.Mask(vpnpool.NodeAnyConnect), filepath.Join(dir, "ocserv.sock"), filepath.Join(dir, "occtl.sock"), filepath.Join(dir, "users"), filepath.Join(dir, "connect"), filepath.Join(dir, "disconnect"))
	return os.WriteFile(filepath.Join(dir, "ocserv.conf"), []byte(conf), 0600)
}

func writeL2TP(cfg Config) error {
	dir := filepath.Join(stateDir, "l2tp")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	conf := "[global]\nport = 1701\nlisten-addr = 0.0.0.0\nforce userspace = yes\naccess control = no\n\n[lns default]\nip range = " + vpnpool.FirstClient(vpnpool.NodeL2TP).String() + "-" + vpnpool.LastClient(vpnpool.NodeL2TP).String() + "\nlocal ip = " + vpnpool.Gateway(vpnpool.NodeL2TP).String() + "\nrefuse pap = yes\nrequire authentication = yes\nname = apadana\npppoptfile = " + filepath.Join(dir, "options.xl2tpd") + "\nlength bit = yes\n"
	if err := writeNodeSessionScripts(); err != nil {
		return err
	}
	options := "require-mschap-v2\nauth\nrefuse-pap\nrefuse-eap\nrefuse-mschap\nms-dns 8.8.8.8\nms-dns 1.1.1.1\nnoipv6\nmtu 1280\nmru 1280\nnodefaultroute\nnoipdefault\nnobsdcomp\nnovj\nnovjccomp\nnopcomp\nnoaccomp\nnoccp\nlcp-echo-interval 30\nlcp-echo-failure 5\nip-up-script " + filepath.Join(dir, "session-up") + "\nip-down-script " + filepath.Join(dir, "session-down") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "xl2tpd.conf"), []byte(conf), 0600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "options.xl2tpd"), []byte(options), 0600); err != nil {
		return err
	}
	var typed []byte
	if strings.TrimSpace(cfg.L2TPPSK) != "" {
		typed = []byte(strings.TrimSpace(cfg.L2TPPSK))
	}
	secret, err := loadNodePSK(typed)
	if err != nil {
		return err
	}
	if len(secret) == 0 {
		secret, err = hostSecret()
		if err != nil {
			return err
		}
	}
	return writeNodeIPsec(secret)
}

func hostSecret() ([]byte, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	out := make([]byte, 32)
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	for i := range out {
		out[i] = alphabet[int(raw[i])%len(alphabet)]
	}
	return out, nil
}

func ensureCerts(dir string) error {
	certPath := filepath.Join(dir, "server.crt")
	if _, err := os.Stat(certPath); err == nil {
		return nil
	}
	if _, _, err := loadCA(dir); err != nil {
		if _, err = newCA(dir); err != nil {
			return err
		}
	}
	_, err := issueServer(dir, "")
	return err
}

func refreshServerCert(dir, address string) (bool, error) {
	certPath := filepath.Join(dir, "server.crt")
	if _, err := os.Stat(certPath); err != nil {
		if err = ensureCerts(dir); err != nil {
			return false, err
		}
	}
	address = strings.TrimSpace(address)
	if address == "" || (certHasName(certPath, address) && certHasAgreement(certPath) && !serverSubjectCollides(dir)) {
		return false, nil
	}
	if _, _, err := loadCA(dir); err != nil {
		return false, nil
	}
	return issueServer(dir, address)
}

func certHasName(path, address string) bool {
	body, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(body)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	if ip := net.ParseIP(address); ip != nil {
		for _, item := range cert.IPAddresses {
			if item.Equal(ip) {
				return true
			}
		}
		return false
	}
	for _, name := range cert.DNSNames {
		if strings.EqualFold(name, address) {
			return true
		}
	}
	return false
}

func certHasAgreement(path string) bool {
	body, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(body)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	return cert.KeyUsage&x509.KeyUsageKeyAgreement == x509.KeyUsageKeyAgreement
}

func serverSubjectCollides(dir string) bool {
	ca, _, err := loadCA(dir)
	if err != nil {
		return false
	}
	body, err := os.ReadFile(filepath.Join(dir, "server.crt"))
	if err != nil {
		return false
	}
	block, _ := pem.Decode(body)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	return sameRawSubject(cert, ca)
}

func loadCA(dir string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	body, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, nil, err
	}
	block, _ := pem.Decode(body)
	if block == nil {
		return nil, nil, errString("node certificate failed")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	keyBody, err := os.ReadFile(filepath.Join(dir, "ca.key"))
	if err != nil {
		return nil, nil, err
	}
	keyBlock, _ := pem.Decode(keyBody)
	if keyBlock == nil {
		return nil, nil, errString("node certificate failed")
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func newCA(dir string) (*ecdsa.PrivateKey, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "apadana-node"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(3650 * 24 * time.Hour), IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, MaxPathLenZero: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		return nil, err
	}
	if err = os.WriteFile(filepath.Join(dir, "ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0644); err != nil {
		return nil, err
	}
	if err = os.WriteFile(filepath.Join(dir, "ca.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		return nil, err
	}
	return caKey, nil
}

func issueServer(dir, address string) (bool, error) {
	ca, caKey, err := loadCA(dir)
	if err != nil {
		return false, err
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return false, err
	}
	now := time.Now().UTC()
	name := serverCommonName
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return false, err
	}
	if serial.Sign() == 0 {
		serial = big.NewInt(1)
	}
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(3650 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	if ip := net.ParseIP(strings.TrimSpace(address)); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else if strings.TrimSpace(address) != "" {
		tpl.DNSNames = []string{strings.TrimSpace(address)}
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, tpl, ca, &serverKey.PublicKey, caKey)
	if err != nil {
		return false, err
	}
	keyDER, err := x509.MarshalECPrivateKey(serverKey)
	if err != nil {
		return false, err
	}
	if err = os.WriteFile(filepath.Join(dir, "server.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER}), 0644); err != nil {
		return false, err
	}
	if err = os.WriteFile(filepath.Join(dir, "server.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		return false, err
	}
	return true, nil
}

func writeUnits(cfg Config) error {
	if cfg.selected("openvpn") {
		if err := os.WriteFile(filepath.Join(stateDir, "openvpn-start.sh"), []byte("#!/bin/sh\nset -eu\nexec \"$(command -v openvpn)\" --config /var/lib/apadana/node/openvpn/server.conf\n"), 0700); err != nil {
			return err
		}
		if cfg.OpenVPNTransport == "both" {
			if err := os.WriteFile(filepath.Join(stateDir, "openvpn-tcp-start.sh"), []byte("#!/bin/sh\nset -eu\nexec \"$(command -v openvpn)\" --config /var/lib/apadana/node/openvpn/server-tcp.conf\n"), 0700); err != nil {
				return err
			}
		} else {
			_ = exec.Command("systemctl", "disable", "--now", "apadana-node-openvpn-tcp.service").Run()
			_ = os.Remove("/etc/systemd/system/apadana-node-openvpn-tcp.service")
			_ = os.Remove(filepath.Join(stateDir, "openvpn-tcp-start.sh"))
			_ = exec.Command("ip", "link", "delete", "dev", "apnodeov1").Run()
		}
	}
	if cfg.selected("anyconnect") {
		if err := os.WriteFile(filepath.Join(stateDir, "ocserv-start.sh"), []byte("#!/bin/sh\nset -eu\nexec \"$(command -v ocserv)\" --foreground --config /var/lib/apadana/node/ocserv/ocserv.conf\n"), 0700); err != nil {
			return err
		}
	}
	if cfg.selected("l2tp") {
		if err := os.WriteFile(filepath.Join(stateDir, "l2tp-start.sh"), []byte("#!/bin/sh\nset -eu\nmkdir -p /var/run/xl2tpd\nexec \"$(command -v xl2tpd)\" -D -c /var/lib/apadana/node/l2tp/xl2tpd.conf -p /var/lib/apadana/node/l2tp/xl2tpd.pid\n"), 0700); err != nil {
			return err
		}
	}
	for name, body := range renderNodeUnits(cfg) {
		if err := os.WriteFile("/etc/systemd/system/"+name, []byte(body), 0644); err != nil {
			return err
		}
	}
	return nil
}

func listenerUnits(cfg Config) []string {
	var out []string
	if cfg.selected("wireguard") {
		out = append(out, "apadana-node-wg.service")
	}
	if cfg.selected("openvpn") {
		out = append(out, "apadana-node-openvpn.service")
		if cfg.OpenVPNTransport == "both" {
			out = append(out, "apadana-node-openvpn-tcp.service")
		}
	}
	if cfg.selected("anyconnect") {
		out = append(out, "apadana-node-ocserv.service")
	}
	if cfg.selected("l2tp") {
		out = append(out, "apadana-node-ipsec.service", "apadana-node-l2tp.service")
	}
	return out
}

func installService() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err = os.MkdirAll("/opt/apadana/bin", 0755); err != nil {
		return err
	}
	if exe != "/opt/apadana/bin/apadana-agent" {
		body, err := os.ReadFile(exe)
		if err != nil {
			return err
		}
		if err = os.WriteFile("/opt/apadana/bin/apadana-agent", body, 0755); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err = run(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	return run(ctx, "systemctl", "enable", "--now", "apadana-agent.service")
}

func restartAgent() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return run(ctx, "systemctl", "restart", "apadana-agent.service")
}

func setListeners(ctx context.Context, up bool) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	action := "start"
	if !up {
		action = "stop"
	}
	var failed error
	for _, unit := range listenerUnits(cfg) {
		if err := run(ctx, "systemctl", action, unit); err != nil && failed == nil {
			failed = err
		}
	}
	return failed
}

func reviveListeners(ctx context.Context) {
	if runtimeClosed() {
		return
	}
	cfg, err := loadConfig()
	if err != nil {
		return
	}
	for _, unit := range listenerUnits(cfg) {
		if run(ctx, "systemctl", "is-failed", "--quiet", unit) != nil {
			continue
		}
		_ = run(ctx, "systemctl", "reset-failed", unit)
		err := run(ctx, "systemctl", "start", unit)
		fmt.Fprintf(os.Stderr, "listener %s was failed, restarted: %v\n", unit, err)
	}
}

func Remove(ctx context.Context) error {
	if panelHost() {
		return errString("this server is the panel")
	}
	units := []string{"apadana-agent.service", "apadana-node-wg.service", "apadana-node-openvpn.service", "apadana-node-openvpn-tcp.service", "apadana-node-ocserv.service", "apadana-node-l2tp.service", "apadana-node-ipsec.service"}
	for _, unit := range units {
		_ = run(ctx, "systemctl", "disable", "--now", unit)
		_ = os.Remove("/etc/systemd/system/" + unit)
	}
	_ = run(ctx, "systemctl", "daemon-reload")
	_ = run(ctx, "systemctl", append([]string{"reset-failed"}, units...)...)
	for _, command := range nodeWipeCommands() {
		_ = run(ctx, command[0], command[1:]...)
	}
	releaseNodeHostFiles()
	for _, path := range nodeWipeFiles() {
		_ = os.Remove(path)
	}
	_ = os.RemoveAll(stateDir)
	for _, dir := range []string{"/opt/apadana/bin", "/opt/apadana", "/var/lib/apadana", "/etc/apadana"} {
		_ = os.Remove(dir)
	}
	for _, unit := range []string{"ocserv", "xl2tpd", "strongswan", "strongswan-starter"} {
		_ = run(ctx, "systemctl", "unmask", unit)
	}
	return nil
}

func l2tpReady() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if run(ctx, "systemctl", "is-active", "--quiet", "apadana-node-l2tp.service") != nil {
		return false
	}
	if run(ctx, "systemctl", "is-active", "--quiet", "apadana-node-ipsec.service") != nil {
		return false
	}
	body, err := os.ReadFile(nodeIPsecConfPath)
	if err != nil || !l2tp.IPsecConfigAccepted(body) {
		return false
	}
	stroke, err := os.ReadFile(nodeStrokePath)
	if err != nil || strokeNeedsWrite(stroke) {
		return false
	}
	return listening("udp", 1701)
}

func waitListeners(cfg Config) error {
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		ok := true
		if cfg.selected("wireguard") && !listening("udp", cfg.WireGuardPort) {
			ok = false
		}
		if cfg.selected("openvpn") {
			if cfg.OpenVPNTransport == "both" {
				if !listening("udp", cfg.OpenVPNPort) || !listening("tcp", cfg.OpenVPNTCPPort) {
					ok = false
				}
			} else if !listening(cfg.OpenVPNTransport, cfg.OpenVPNPort) {
				ok = false
			}
		}
		if cfg.selected("anyconnect") && (!listening("tcp", cfg.AnyConnectPort) || !listening("udp", cfg.AnyConnectUDP)) {
			ok = false
		}
		if cfg.selected("l2tp") && !l2tpReady() {
			ok = false
		}
		if ok {
			return nil
		}
		time.Sleep(time.Second)
	}
	return errString("a selected listener did not start")
}

func listening(proto string, port int) bool {
	name := "/proc/net/udp"
	state := "07"
	if proto == "tcp" {
		name = "/proc/net/tcp"
		state = "0A"
	}
	body, err := os.ReadFile(name)
	if err != nil {
		return false
	}
	want := strings.ToUpper(fmt.Sprintf("%04X", port))
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		local := fields[1]
		if strings.HasSuffix(local, ":"+want) && strings.EqualFold(fields[3], state) {
			return true
		}
	}
	return false
}

func run(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	if err := cmd.Run(); err != nil {
		return errString(name + " failed")
	}
	return nil
}
