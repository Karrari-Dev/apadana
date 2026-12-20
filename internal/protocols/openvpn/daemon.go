package openvpn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"apadana.local/apadana/internal/domain/vpnpool"
	"apadana.local/apadana/internal/platform/atomicfile"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/protocols/sessioncount"
)

var ErrDaemon = errors.New("openvpn daemon did not start")

type Login struct {
	Name     string
	Username string
	Password []byte
	Serial   string
}

func (Login) String() string                 { return redacted }
func (Login) GoString() string               { return redacted }
func (Login) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redacted) }

type Settings struct {
	Address, Device, Network, Mask string
	Port                           int
}

func WriteService(dir string, server Leaf, logins []Login, settings Settings) error {
	abs, err := filepath.Abs(dir)
	if err != nil || !validLeaf(server) || !validSettings(settings) || !validLogins(logins) || !safePath(abs) {
		return ErrInvalid
	}
	entries, err := os.ReadDir(abs)
	if err != nil && !os.IsNotExist(err) {
		return ErrInvalid
	}
	if len(entries) != 0 {
		return ErrInvalid
	}
	if err = os.MkdirAll(abs, 0700); err != nil || os.Chmod(abs, 0700) != nil {
		return ErrInvalid
	}
	created := make([]string, 0, 6)
	defer func() {
		if err != nil {
			for _, path := range created {
				_ = os.Remove(path)
			}
		}
	}()
	write := func(name string, body []byte, mode os.FileMode) error {
		path := filepath.Join(abs, name)
		if err := writePrivate(path, body, mode); err != nil {
			return err
		}
		created = append(created, path)
		return nil
	}
	if err = write("ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.CA.Raw}), 0600); err != nil {
		return ErrInvalid
	}
	if err = write("server.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Cert.Raw}), 0600); err != nil {
		return ErrInvalid
	}
	var keyBody []byte
	keyBody, err = pemKey(server.Key)
	if err != nil {
		return ErrInvalid
	}
	defer clear(keyBody)
	if err = write("server.key", keyBody, 0600); err != nil {
		return ErrInvalid
	}
	passwords := encodeLogins(logins)
	defer clear(passwords)
	if err = write("passwords", passwords, 0600); err != nil {
		return ErrInvalid
	}
	if err = write("names", encodeNames(logins), 0600); err != nil {
		return ErrInvalid
	}
	if err = write("serials", encodeSerials(logins), 0600); err != nil {
		return ErrInvalid
	}
	scriptPath := filepath.Join(abs, "auth.sh")
	var script []byte
	script, err = authScript(filepath.Join(abs, "passwords"), filepath.Join(abs, "auth-result"))
	if err != nil {
		return ErrInvalid
	}
	if err = write("auth.sh", script, 0700); err != nil {
		return ErrInvalid
	}
	config := serviceConfig(settings, abs, scriptPath)
	if productOpenVPN(settings) {
		if !strings.Contains(config, internetLines()) {
			err = ErrInvalid
			return ErrInvalid
		}
	} else if strings.Contains(config, "redirect-gateway") {
		err = ErrInvalid
		return ErrInvalid
	}
	if !canonicalManagedServerConfig(abs, config) {
		err = ErrInvalid
		return ErrInvalid
	}
	if err = write("server.conf", []byte(config), 0600); err != nil {
		return ErrInvalid
	}
	return nil
}

func SetListen(dir string, settings Settings) error {
	abs, err := filepath.Abs(dir)
	if err != nil || !validSettings(settings) || !safePath(abs) {
		return ErrInvalid
	}
	path := filepath.Join(abs, "server.conf")
	body, err := os.ReadFile(path)
	if err != nil || len(body) == 0 || len(body) > 8192 || !utf8.Valid(body) {
		return ErrInvalid
	}
	text := string(body)
	productFile := strings.Contains(text, "dev apovpn0\n") && strings.Contains(text, ProductServerLine())
	if !strings.Contains(text, "dev "+settings.Device+"\n") || !strings.Contains(text, "server "+settings.Network+" "+settings.Mask+"\n") || (strings.Contains(text, "redirect-gateway") && (!productFile || !strings.Contains(text, internetLines()))) {
		return ErrInvalid
	}
	lines := strings.Split(text, "\n")
	localLines, portLines := 0, 0
	for _, line := range lines {
		if strings.HasPrefix(line, "local ") {
			localLines++
		}
		if strings.HasPrefix(line, "port ") {
			portLines++
		}
	}
	if localLines != 1 || portLines != 1 {
		return ErrInvalid
	}
	var next strings.Builder
	for i, line := range lines {
		if strings.HasPrefix(line, "local ") {
			line = "local " + settings.Address
		} else if strings.HasPrefix(line, "port ") {
			line = fmt.Sprintf("port %d", settings.Port)
		}
		if i > 0 {
			next.WriteByte('\n')
		}
		next.WriteString(line)
	}
	temporary := path + ".listen"
	if err = writePrivate(temporary, []byte(next.String()), 0600); err != nil {
		return ErrInvalid
	}
	if err = os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return ErrInvalid
	}
	return os.Chmod(path, 0600)
}

func ReplaceTrust(dir string, server Leaf, logins []Login) error {
	abs, err := filepath.Abs(dir)
	if err != nil || !validLeaf(server) || !validLogins(logins) || !safePath(abs) {
		return ErrInvalid
	}
	confPath := filepath.Join(abs, "server.conf")
	conf, err := os.ReadFile(confPath)
	if err != nil || len(conf) == 0 || len(conf) > 8192 || !utf8.Valid(conf) || !trustConfig(abs, string(conf)) || (!canonicalManagedServerConfig(abs, string(conf)) && containsSecret(conf, logins)) {
		return ErrInvalid
	}
	next, err := trustFiles(server, logins)
	if err != nil || !trustedServerMaterial(server, next) {
		clearTrust(next[:])
		return ErrInvalid
	}
	names := append(append([]string(nil), trustNames[:]...), "names", "serials")
	pending := append(next[:], encodeNames(logins), encodeSerials(logins))
	previous := make([][]byte, len(names))
	defer clearTrust(previous, pending)
	for i, name := range names {
		if len(pending[i]) > trustSizeLimit(name) {
			return ErrInvalid
		}
	}
	for i, name := range names {
		body, readErr := readTrustFile(filepath.Join(abs, name), trustSizeLimit(name))
		if readErr != nil {
			clearTrust(previous[:], next[:])
			return ErrInvalid
		}
		previous[i] = body
	}
	replaced := 0
	for i, name := range names {
		if err = replacePrivate(filepath.Join(abs, name), pending[i], 0600); err != nil {
			break
		}
		replaced++
	}
	after, readErr := os.ReadFile(confPath)
	if replaced != len(names) || readErr != nil || !bytes.Equal(after, conf) {
		for i := 0; i < replaced; i++ {
			_ = replacePrivate(filepath.Join(abs, names[i]), previous[i], 0600)
		}
		clearTrust(previous[:], next[:])
		return ErrInvalid
	}
	clearTrust(previous[:], next[:])
	return nil
}

func SameTrust(dir string, server Leaf, logins []Login) (bool, error) {
	abs, err := filepath.Abs(dir)
	if err != nil || !validLeaf(server) || !validLogins(logins) || !safePath(abs) {
		return false, ErrInvalid
	}
	expected, err := trustFiles(server, logins)
	if err != nil {
		return false, ErrInvalid
	}
	defer clearTrust(expected[:])
	for i, name := range trustNames {
		body, readErr := readTrustFile(filepath.Join(abs, name), trustSizeLimit(name))
		if readErr != nil || !bytes.Equal(body, expected[i]) {
			clear(body)
			return false, nil
		}
		clear(body)
	}
	for name, encoded := range map[string][]byte{"names": encodeNames(logins), "serials": encodeSerials(logins)} {
		stored, err := readTrustFile(filepath.Join(abs, name), trustSizeLimit(name))
		if err != nil || !bytes.Equal(stored, encoded) {
			return false, nil
		}
	}
	return true, nil
}

func sameCertificate(dir string, server Leaf) (bool, error) {
	abs, err := filepath.Abs(dir)
	if err != nil || !validLeaf(server) || !safePath(abs) {
		return false, ErrInvalid
	}
	expected, err := trustFiles(server, nil)
	if err != nil {
		return false, ErrInvalid
	}
	defer clearTrust(expected[:])
	for i, name := range trustNames[:3] {
		body, readErr := readTrustFile(filepath.Join(abs, name), trustSizeLimit(name))
		if readErr != nil || !bytes.Equal(body, expected[i]) {
			clear(body)
			return false, nil
		}
		clear(body)
	}
	return true, nil
}

func trustSizeLimit(name string) int {
	switch name {
	case "passwords":
		return vpnpool.MaxClients * (256*4 + 96 + 36 + 40 + 10)
	case "names", "serials":
		return vpnpool.MaxClients * (96 + 36 + 2)
	default:
		return 65536
	}
}

func readTrustFile(path string, limit int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(body) > limit {
		clear(body)
		return nil, ErrInvalid
	}
	return body, nil
}

var trustNames = [4]string{"ca.crt", "server.crt", "server.key", "passwords"}

func trustFiles(server Leaf, logins []Login) ([4][]byte, error) {
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.CA.Raw})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Cert.Raw})
	keyPEM, err := pemKey(server.Key)
	if err != nil || len(caPEM) == 0 || len(certPEM) == 0 {
		clear(keyPEM)
		return [4][]byte{}, ErrInvalid
	}
	return [4][]byte{caPEM, certPEM, keyPEM, encodeLogins(logins)}, nil
}

func validLeaf(server Leaf) bool {
	if server.CA == nil || server.Cert == nil || server.Key == nil || len(server.CA.Raw) == 0 || len(server.Cert.Raw) == 0 || !server.CA.IsCA || server.Cert.IsCA {
		return false
	}
	if server.Cert.CheckSignatureFrom(server.CA) != nil || !server.Key.PublicKey.Equal(server.Cert.PublicKey) {
		return false
	}
	return hasUse(server.Cert, x509.ExtKeyUsageServerAuth) && !hasUse(server.Cert, x509.ExtKeyUsageClientAuth)
}

func validSettings(s Settings) bool {
	address := net.ParseIP(s.Address).To4()
	network := net.ParseIP(s.Network).To4()
	maskIP := net.ParseIP(s.Mask).To4()
	if address == nil || network == nil || maskIP == nil || s.Port < 1 || s.Port > 65535 || !validDevice(s.Device) {
		return false
	}
	mask := net.IPMask(maskIP)
	ones, bits := mask.Size()
	if bits != 32 || ones < 16 || ones > 28 || !network.Mask(mask).Equal(network) {
		return false
	}
	tunnel := net.IPNet{IP: network, Mask: mask}
	if network.IsLoopback() || network.IsMulticast() || network.IsUnspecified() || tunnel.Contains(address) {
		return false
	}
	return true
}

func validDevice(name string) bool {
	if len(name) < 3 || len(name) > 15 {
		return false
	}
	if name == "lo" || strings.HasPrefix(name, "apd") || strings.HasPrefix(name, "eth") || strings.HasPrefix(name, "ens") || strings.HasPrefix(name, "wg") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 && (c < 'a' || c > 'z') {
			return false
		}
		if i > 0 && !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func validLogins(logins []Login) bool {
	seen := map[string]bool{}
	for _, login := range logins {
		if !command.ValidID(login.Name) || seen[login.Name] || !passwordAccepted(login.Password) {
			return false
		}
		if login.Username != "" && (!command.ValidLoginName(login.Username) || seen[login.Username]) {
			return false
		}
		if login.Serial != "" && !decimalSerial(login.Serial) {
			return false
		}
		seen[login.Name] = true
		if login.Username != "" {
			seen[login.Username] = true
		}
	}
	return true
}

func safePath(path string) bool {
	return path != "" && filepath.IsAbs(path) && !strings.ContainsAny(path, " \t\r\n#\"'")
}

func productOpenVPN(s Settings) bool {
	return s.Address == "0.0.0.0" && s.Port == 41194 && s.Device == "apovpn0" && s.Network == vpnpool.Network(vpnpool.PanelOpenVPN) && s.Mask == vpnpool.Mask(vpnpool.PanelOpenVPN)
}

func ProductServerLine() string {
	return "server " + vpnpool.Network(vpnpool.PanelOpenVPN) + " " + vpnpool.Mask(vpnpool.PanelOpenVPN) + "\n"
}

func internetLines() string {
	return "push \"redirect-gateway def1 bypass-dhcp\"\npush \"dhcp-option DNS 1.1.1.1\"\npush \"dhcp-option DNS 9.9.9.9\"\npush \"block-ipv6\"\ntun-mtu 1400\nmssfix 1360\n"
}

func serviceConfig(s Settings, dir, script string) string {
	body := fmt.Sprintf("local %s\nport %d\nproto udp\ndev %s\ndev-type tun\ntopology subnet\nserver %s %s\nca %s\ncert %s\nkey %s\ndh none\necdh-curve prime256v1\ndata-ciphers AES-256-GCM\ndata-ciphers-fallback AES-256-GCM\nauth SHA256\ntls-version-min 1.2\nscript-security 2\nverify-client-cert require\nremote-cert-tls client\nauth-user-pass-verify %s via-file\ntmp-dir %s\nmanagement %s unix\n"+ManagedSessionTimers+"persist-key\npersist-tun\nexplicit-exit-notify 1\nmax-clients %d\nverb 3\n",
		s.Address, s.Port, s.Device, s.Network, s.Mask, filepath.Join(dir, "ca.crt"), filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"), script, dir, filepath.Join(dir, "mgmt.sock"), vpnpool.MaxClients)
	if productOpenVPN(s) {
		body += internetLines()
		body += "duplicate-cn\nreneg-sec 0\n"
		body += "client-connect " + filepath.Join(dir, "connect") + "\n"
		body += "client-disconnect " + filepath.Join(dir, "disconnect") + "\n"
	}
	return body
}

const (
	TCPServerConfigFile = "server-tcp.conf"
	TCPManagementSocket = "mgmt-tcp.sock"
	TCPDevice           = "apovpn1"
)

func TCPSettings(port int) Settings {
	return Settings{
		Address: "0.0.0.0",
		Port:    port,
		Device:  TCPDevice,
		Network: vpnpool.Network(vpnpool.PanelOpenVPNTCP),
		Mask:    vpnpool.Mask(vpnpool.PanelOpenVPNTCP),
	}
}

func ProductTCPServerLine() string {
	return "server " + vpnpool.Network(vpnpool.PanelOpenVPNTCP) + " " + vpnpool.Mask(vpnpool.PanelOpenVPNTCP) + "\n"
}

func DisplayTCPConfig(port int) string {
	if port < 1 || port > 65535 {
		port = 41195
	}
	dir := "/var/lib/apadana/openvpn"
	s := TCPSettings(port)
	body := fmt.Sprintf("local %s\nport %d\nproto tcp\ndev %s\ndev-type tun\ntopology subnet\nserver %s %s\nca %s\ncert %s\nkey %s\ndh none\necdh-curve prime256v1\ndata-ciphers AES-256-GCM\ndata-ciphers-fallback AES-256-GCM\nauth SHA256\ntls-version-min 1.2\nscript-security 2\nverify-client-cert require\nremote-cert-tls client\nauth-user-pass-verify %s via-file\ntmp-dir %s\nmanagement %s unix\n"+ManagedSessionTimers+"persist-key\npersist-tun\nmax-clients %d\nverb 3\n",
		s.Address, s.Port, s.Device, s.Network, s.Mask, filepath.Join(dir, "ca.crt"), filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"), filepath.Join(dir, "auth.sh"), dir, filepath.Join(dir, TCPManagementSocket), vpnpool.MaxClients)
	body += internetLines()
	body += "duplicate-cn\nreneg-sec 0\n"
	body += "client-connect " + filepath.Join(dir, "connect") + "\n"
	body += "client-disconnect " + filepath.Join(dir, "disconnect") + "\n"
	return body
}

func HasTCPConfig(dir string) bool {
	info, err := os.Stat(filepath.Join(dir, TCPServerConfigFile))
	return err == nil && info.Mode().IsRegular() && info.Size() > 0
}

func WriteTCPConfig(dir string, port int) error {
	abs, err := filepath.Abs(dir)
	if err != nil || !safePath(abs) || port < 1 || port > 65535 {
		return ErrInvalid
	}
	body := DisplayTCPConfig(port)
	if abs != "/var/lib/apadana/openvpn" {
		body = strings.ReplaceAll(body, "/var/lib/apadana/openvpn", abs)
	}
	return replacePrivate(filepath.Join(abs, TCPServerConfigFile), []byte(body), 0600)
}

func RemoveTCPConfig(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil || !safePath(abs) {
		return ErrInvalid
	}
	err = os.Remove(filepath.Join(abs, TCPServerConfigFile))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	_ = os.Remove(filepath.Join(abs, TCPManagementSocket))
	return nil
}

func DisplayConfig(port int, transport string) string {
	if port < 1 || port > 65535 {
		port = 41194
	}
	if transport != "tcp" {
		transport = "udp"
	}
	dir := "/var/lib/apadana/openvpn"
	body := serviceConfig(Settings{Address: "0.0.0.0", Port: 41194, Device: "apovpn0", Network: vpnpool.Network(vpnpool.PanelOpenVPN), Mask: vpnpool.Mask(vpnpool.PanelOpenVPN)}, dir, filepath.Join(dir, "auth.sh"))
	body = strings.Replace(body, "port 41194\n", "port "+strconv.Itoa(port)+"\n", 1)
	return SetTransport(body, transport)
}

func EnsureClientInternet(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil || filepath.Clean(abs) != "/var/lib/apadana/openvpn" {
		return ErrInvalid
	}
	path := filepath.Join(abs, "server.conf")
	body, err := os.ReadFile(path)
	if err != nil || len(body) == 0 || len(body) > 8192 || !utf8.Valid(body) {
		return ErrInvalid
	}
	if err = writeDoorScripts(abs); err != nil {
		return err
	}
	next, err := addInternetRoutes(string(body))
	if err != nil || next == string(body) {
		return err
	}
	temporary := path + ".internet"
	if err = writePrivate(temporary, []byte(next), 0600); err != nil {
		return ErrInvalid
	}
	if err = os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return ErrInvalid
	}
	return os.Chmod(path, 0600)
}

func addInternetRoutes(text string) (string, error) {
	if !strings.Contains(text, "dev apovpn0\n") || !strings.Contains(text, "port 41194\n") || !strings.Contains(text, ProductServerLine()) {
		return "", ErrInvalid
	}
	if !strings.HasSuffix(text, "\n") {
		return "", ErrInvalid
	}
	next := text
	if !strings.Contains(next, internetLines()) {
		if strings.Contains(next, "redirect-gateway") {
			return "", ErrInvalid
		}
		next += internetLines()
	}
	if !strings.Contains(next, "\nduplicate-cn\n") && !strings.HasPrefix(next, "duplicate-cn\n") {
		next += "duplicate-cn\n"
	}
	if !strings.Contains(next, "\nreneg-sec 0\n") && !strings.HasPrefix(next, "reneg-sec 0\n") {
		next += "reneg-sec 0\n"
	}
	next = strings.ReplaceAll(next, "auth-gen-token 28800\n", "")
	connectLine := "client-connect /var/lib/apadana/openvpn/connect\n"
	disconnectLine := "client-disconnect /var/lib/apadana/openvpn/disconnect\n"
	if !strings.Contains(next, "\n"+connectLine) && !strings.HasPrefix(next, connectLine) {
		next += connectLine
	}
	if !strings.Contains(next, "\n"+disconnectLine) && !strings.HasPrefix(next, disconnectLine) {
		next += disconnectLine
	}
	if len(next) > 8192 {
		return "", ErrInvalid
	}
	return next, nil
}

func authScript(db, mark string) ([]byte, error) {
	quotedDB, ok := shellQuote(db)
	if !ok {
		return nil, ErrInvalid
	}
	quotedMark, ok := shellQuote(mark)
	if !ok {
		return nil, ErrInvalid
	}
	return []byte("#!/bin/sh\nset -eu\nPATH=/usr/bin:/bin\nexport PATH\ndb=" + quotedDB + "\nmark=" + quotedMark + "\nawk -v db=\"$db\" -v mark=\"$mark\" '\nBEGIN { cn = ENVIRON[\"common_name\"]; if (cn == \"\") cn = ENVIRON[\"X509_0_CN\"] }\nNR == 1 { name = $0 }\nNR == 2 { secret = $0 }\nEND {\n  reason = \"reject\"\n  detail = \"empty-credentials\"\n  if (cn == \"\") { reason = \"no-cn\"; detail = \"missing-client-certificate-name\" }\n  else if (name == \"\" || secret == \"\") reason = \"reject\"\n  else {\n    matched = 0\n    foundName = 0\n    foundCN = 0\n    inlineSerial = 0\n    want = \"\"\n    escaped = secret\n    gsub(/%/, \"%25\", escaped)\n    gsub(/\\t/, \"%09\", escaped)\n    while ((readStatus = (getline line < db)) > 0) {\n      nt = split(line, t, \"\\t\")\n      if (nt == 5 && t[5] == \"apv2\") {\n        if (t[1] == name) foundName = 1\n        if (t[3] == cn) foundCN = 1\n        if (t[1] == name && t[3] == cn && (\"x\" t[2]) == (\"x\" escaped)) {\n          matched = 1\n          inlineSerial = 1\n          want = t[4]\n        }\n        continue\n      }\n      if (nt > 3) continue\n      if ((nt == 2 || nt == 3) && t[1] == name) foundName = 1\n      if ((nt == 2 && t[1] == cn) || (nt == 3 && t[3] == cn)) foundCN = 1\n      if (nt == 2 && t[1] == name && t[2] == secret && name == cn) matched = 1\n      else if (nt == 3 && t[1] == name && t[2] == secret && t[3] == cn) matched = 1\n      else {\n        n = split(line, f, \" \")\n        if ((n == 2 || n == 3) && f[1] == name) foundName = 1\n        if ((n == 2 && f[1] == cn) || (n == 3 && f[3] == cn)) foundCN = 1\n        if (n == 2 && f[1] == name && f[2] == secret && name == cn) matched = 1\n        else if (n == 3 && f[2] == secret && f[3] == cn && (f[1] == name || name == cn)) matched = 1\n      }\n    }\n    close(db)\n    if (readStatus < 0) detail = \"credential-store-read-error\"\n    else if (!foundName) detail = \"login-not-in-store\"\n    else if (!foundCN) detail = \"certificate-name-not-in-store\"\n    else detail = \"credential-mismatch\"\n    if (matched == 0 && name != cn) reason = \"cn-mismatch\"\n    else if (matched == 0) reason = \"reject\"\n    else {\n      serialfile = db\n      sub(/passwords$/, \"serials\", serialfile)\n      if (!inlineSerial) {\n        while ((getline sline < serialfile) > 0) {\n          sn = split(sline, sf, \" \")\n          if (sn == 2 && sf[1] == cn) want = sf[2]\n        }\n        close(serialfile)\n      }\n      got = ENVIRON[\"tls_serial_0\"]\n      gsub(/[^0-9]/, \"\", got)\n      if (want != \"\" && got != want) { reason = \"reject\"; detail = \"certificate-serial-mismatch\" }\n      else {\n        heldfile = db\n        sub(/passwords$/, \"held\", heldfile)\n        denied = 0\n        while ((getline heldline < heldfile) > 0) {\n          if (heldline == cn) denied = 1\n        }\n        close(heldfile)\n        reason = denied ? \"held\" : \"ok\"\n        detail = denied ? \"policy-held\" : \"accepted\"\n      }\n    }\n  }\n  printf \"%s\\n\", reason > mark\n  close(mark)\n  if (ENVIRON[\"APADANA_OPENVPN_AUTH_TRACE\"] == \"1\") printf \"apadana-openvpn auth-stage=%s\\n\", detail\n  exit reason == \"ok\" ? 0 : 1\n}\n' \"$1\"\n"), nil
}

func connectScript(dir string) string {
	script := `#!/bin/sh
set -eu
cn=${common_name:-${X509_0_CN:-}}
case "$cn" in
[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
*) exit 0 ;;
esac
fresh() {
case "${ifconfig_pool_remote_ip:-}" in
*[!0-9.]*|.*|*.|*.*.*.*.*|"") return 0 ;;
*.*.*.*) ;;
*) return 0 ;;
esac
mkdir -p '` + dir + `/fresh'
printf '%s\n' "$cn" > '` + dir + `/fresh/.'"$ifconfig_pool_remote_ip"
mv -f '` + dir + `/fresh/.'"$ifconfig_pool_remote_ip" '` + dir + `/fresh/'"$ifconfig_pool_remote_ip"
}
capfile='` + dir + `/caps/'"$cn"
cap=""
if [ -f "$capfile" ]; then
cap=$(tr -cd 0123456789 < "$capfile")
case "$cap" in
''|*[!0-9]*|0*) cap="" ;;
esac
fi
ip=${ifconfig_pool_remote_ip:-}
case "$ip" in
*.*.*.*) ;;
*) exit 1 ;;
esac
case "$ip" in
*[!0-9.]*|.*|*.|*.*.*.*.*) exit 1 ;;
esac
live='` + dir + `/live/'"$cn"
mkdir -p "$live" /var/lib/apadana/local-node
exec 8>/var/lib/apadana/local-node/session.lock
flock -w 3 8
exec 9>'` + dir + `/cap.lock'
flock -w 3 9
name=$(awk -v cn="$cn" '$1==cn {print $2; exit}' '` + dir + `/names' 2>/dev/null || true)
case "$name" in
*[!A-Za-z0-9_-]*|"") name="" ;;
esac
if [ -z "$name" ]; then
exit 1
fi
if [ -n "$cap" ]; then
n=0
for slot in "$live"/*; do
[ -f "$slot" ] || continue
slotip=$(basename -- "$slot")
if [ "$slotip" = "$ip" ]; then
continue
fi
n=$((n+1))
done
` + sessioncount.ExtraShell("openvpn") + `if [ "$n" -ge "$cap" ]; then
exit 1
fi
fi
token=$(printf '%s' "$ip" | tr '.' 'x')
panel=/opt/apadana/bin/apadana-panel
cfg=/etc/apadana/panel-api.json
if [ ! -x "$panel" ] || [ ! -f "$cfg" ]; then
exit 1
fi
status=0
runuser -u apadana -- "$panel" seat hold --config "$cfg" "$name" openvpn "$token" || status=$?
if [ "$status" -ne 0 ]; then
exit 1
fi
printf '%s\n' "$ip" > "$live/$ip"
chmod 0600 "$live/$ip"
fresh
exit 0
`
	if dir == "/var/lib/apadana/openvpn" {
		script = strings.Replace(script, "cfg=/etc/apadana/panel-api.json\nif [ ! -x \"$panel\" ] || [ ! -f \"$cfg\" ]; then", "if [ ! -x \"$panel\" ]; then", 1)
		script = strings.Replace(script, `runuser -u apadana -- "$panel" seat hold --config "$cfg" "$name" openvpn "$token"`, `"$panel" openvpn-seat hold "$name" "$token"`, 1)
	}
	return script
}

func disconnectScript(dir string) string {
	script := "#!/bin/sh\nset -eu\ncn=${common_name:-${X509_0_CN:-}}\nip=${ifconfig_pool_remote_ip:-}\ncase \"$cn\" in\n[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;\n*) exit 0 ;;\nesac\ncase \"$ip\" in\n*.*.*.*) ;;\n*) exit 0 ;;\nesac\ncase \"$ip\" in\n*[!0-9.]*|.*|*.|*.*.*.*.*) exit 0 ;;\nesac\nup=${bytes_received:-}\ndown=${bytes_sent:-}\ncase \"$up\" in ''|*[!0-9]*) up= ;; esac\ncase \"$down\" in ''|*[!0-9]*) down= ;; esac\ntoken=$(printf '%s' \"$ip\" | tr '.' 'x')\nwhen=${time_unix:-}\ncase \"$when\" in ''|*[!0-9]*) when= ;; esac\nif [ -n \"$up\" ] && [ -n \"$down\" ] && [ -n \"$when\" ]; then\nmkdir -p '" + dir + "/final/'\"$cn\"\nprintf '%s %s\\n' \"$up\" \"$down\" > '" + dir + "/final/'\"$cn/.$when-$token\"\nchmod 0600 '" + dir + "/final/'\"$cn/.$when-$token\"\nmv -f '" + dir + "/final/'\"$cn/.$when-$token\" '" + dir + "/final/'\"$cn/$when-$token\"\nfi\nrm -f '" + dir + "/live/'\"$cn/$ip\"\nrm -f '" + dir + "/fresh/'\"$ip\"\nname=$(awk -v cn=\"$cn\" '$1==cn {print $2; exit}' '" + dir + "/names' 2>/dev/null || true)\ncase \"$name\" in\n*[!A-Za-z0-9_-]*|\"\") name=\"\" ;;\nesac\nif [ -n \"$name\" ] && [ -x /opt/apadana/bin/apadana-panel ] && [ -f /etc/apadana/panel-api.json ]; then\nrunuser -u apadana -- /opt/apadana/bin/apadana-panel seat drop --config /etc/apadana/panel-api.json \"$name\" openvpn \"$token\" || true\nfi\nexit 0\n"
	if dir == "/var/lib/apadana/openvpn" {
		script = strings.Replace(script, ` && [ -f /etc/apadana/panel-api.json ]`, "", 1)
		script = strings.Replace(script, `runuser -u apadana -- /opt/apadana/bin/apadana-panel seat drop --config /etc/apadana/panel-api.json "$name" openvpn "$token"`, `/opt/apadana/bin/apadana-panel openvpn-seat drop "$name" "$token"`, 1)
	}
	return script
}

func writeConnectionCap(dir, name string, cap *int64) error {
	if !command.ValidID(name) || cap != nil && *cap < 1 {
		return ErrInvalid
	}
	path := filepath.Join(dir, "caps", name)
	if cap == nil {
		err := os.Remove(path)
		if err == nil || os.IsNotExist(err) {
			return nil
		}
		return ErrInvalid
	}
	body := []byte(strconv.FormatInt(*cap, 10) + "\n")
	if current, err := os.ReadFile(path); err == nil && bytes.Equal(current, body) {
		return nil
	}
	if err := os.MkdirAll(filepath.Join(dir, "caps"), 0700); err != nil {
		return ErrInvalid
	}
	return writePrivate(path, body, 0600)
}

func holdClient(dir, name string) error {
	if !command.ValidID(name) {
		return ErrInvalid
	}
	path := filepath.Join(dir, "held")
	body, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return ErrInvalid
	}
	if lineHeld(body, name) {
		return nil
	}
	if len(body) > 0 && body[len(body)-1] != '\n' {
		body = append(body, '\n')
	}
	body = append(body, name...)
	body = append(body, '\n')
	return writePrivate(path, body, 0600)
}

func releaseClient(dir, name string) error {
	if !command.ValidID(name) {
		return ErrInvalid
	}
	path := filepath.Join(dir, "held")
	body, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return ErrInvalid
	}
	kept := make([]byte, 0, len(body))
	for _, line := range strings.Split(string(body), "\n") {
		if line == "" || line == name {
			continue
		}
		if !command.ValidID(line) {
			return ErrInvalid
		}
		kept = append(kept, line...)
		kept = append(kept, '\n')
	}
	return writePrivate(path, kept, 0600)
}

func lineHeld(body []byte, name string) bool {
	for _, line := range strings.Split(string(body), "\n") {
		if line == name {
			return true
		}
	}
	return false
}

func shellQuote(path string) (string, bool) {
	if !safePath(path) {
		return "", false
	}
	return "'" + path + "'", true
}

func pemKey(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(der)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func writePrivate(path string, body []byte, mode os.FileMode) error {
	if err := atomicfile.Write(path, body, mode); err != nil {
		return ErrInvalid
	}
	return nil
}

func installAuthScript(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil || !safePath(abs) {
		return ErrInvalid
	}
	script, err := authScript(filepath.Join(abs, "passwords"), filepath.Join(abs, "auth-result"))
	if err != nil {
		return ErrInvalid
	}
	if err = writeDoorScripts(abs); err != nil {
		return err
	}
	path := filepath.Join(abs, "auth.sh")
	current, readErr := os.ReadFile(path)
	if readErr == nil && bytes.Equal(current, script) {
		return nil
	}
	if readErr != nil && !os.IsNotExist(readErr) {
		return ErrInvalid
	}
	return replacePrivate(path, script, 0700)
}

func writeDoorScripts(dir string) error {
	if err := replacePrivate(filepath.Join(dir, "connect"), []byte(connectScript(dir)), 0700); err != nil {
		return err
	}
	return replacePrivate(filepath.Join(dir, "disconnect"), []byte(disconnectScript(dir)), 0700)
}

func replacePrivate(path string, body []byte, mode os.FileMode) error {
	return writePrivate(path, body, mode)
}

func trustedServerMaterial(server Leaf, next [4][]byte) bool {
	for i, cert := range []*x509.Certificate{server.CA, server.Cert} {
		block := profileBlock(next[i])
		if block == nil || block.Type != "CERTIFICATE" || !bytes.Equal(block.Bytes, cert.Raw) {
			return false
		}
	}
	block := profileBlock(next[2])
	if block == nil || block.Type != "PRIVATE KEY" {
		return false
	}
	defer clear(block.Bytes)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	ec, ok := key.(*ecdsa.PrivateKey)
	return err == nil && ok && ec.Equal(server.Key)
}

func canonicalManagedServerConfig(dir, text string) bool {
	if !safePath(dir) || len(text) > 8192 {
		return false
	}
	values := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		k, v, _ := strings.Cut(line, " ")
		switch k {
		case "local", "port", "proto", "dev", "server":
			if _, exists := values[k]; exists {
				return false
			}
			values[k] = v
		}
	}
	port, err := strconv.Atoi(values["port"])
	network, mask, ok := strings.Cut(values["server"], " ")
	if err != nil || !ok {
		return false
	}
	settings := Settings{Address: values["local"], Port: port, Device: values["dev"], Network: network, Mask: mask}
	if !validSettings(settings) {
		return false
	}
	proto := values["proto"]
	if proto != "udp" && proto != "tcp" && proto != "tcp-server" {
		return false
	}
	script := filepath.Join(dir, "auth.sh")
	text = migrateSessionTimers(text)
	if SetTransport(serviceConfig(settings, dir, script), proto) == text {
		return true
	}
	if settings.Device != "apovpn0" || settings.Network != vpnpool.Network(vpnpool.PanelOpenVPN) || settings.Mask != vpnpool.Mask(vpnpool.PanelOpenVPN) {
		return false
	}
	initial := settings
	initial.Address, initial.Port = "0.0.0.0", 41194
	base := serviceConfig(initial, dir, script)
	base = strings.Replace(base, "local 0.0.0.0\n", "local "+settings.Address+"\n", 1)
	base = strings.Replace(base, "port 41194\n", "port "+strconv.Itoa(settings.Port)+"\n", 1)
	return SetTransport(base, proto) == text
}

func trustConfig(abs, text string) bool {
	if (strings.Contains(text, "redirect-gateway") && !strings.Contains(text, internetLines())) || !strings.Contains(text, "auth-user-pass-verify ") {
		return false
	}
	checks := []struct{ prefix, name string }{
		{"ca ", "ca.crt"},
		{"cert ", "server.crt"},
		{"key ", "server.key"},
	}
	found := 0
	for _, line := range strings.Split(text, "\n") {
		for _, item := range checks {
			if !strings.HasPrefix(line, item.prefix) {
				continue
			}
			if filepath.Clean(strings.TrimPrefix(line, item.prefix)) != filepath.Join(abs, item.name) {
				return false
			}
			found++
		}
	}
	return found == len(checks)
}

func encodeNames(logins []Login) []byte {
	var body []byte
	for _, login := range logins {
		if !command.ValidID(login.Name) || !command.ValidLoginName(login.Username) {
			continue
		}
		body = append(body, login.Name...)
		body = append(body, ' ')
		body = append(body, login.Username...)
		body = append(body, '\n')
	}
	return body
}

func encodeLogins(logins []Login) []byte {
	var body []byte
	for _, login := range logins {
		name := login.Username
		if name == "" {
			name = login.Name
		}
		body = append(body, name...)
		body = append(body, '\t')
		for _, c := range login.Password {
			switch c {
			case '%':
				body = append(body, "%25"...)
			case '\t':
				body = append(body, "%09"...)
			default:
				body = append(body, c)
			}
		}
		body = append(body, '\t')
		body = append(body, login.Name...)
		body = append(body, '\t')
		body = append(body, login.Serial...)
		body = append(body, "\tapv2\n"...)
	}
	return body
}

func encodeSerials(logins []Login) []byte {
	var body []byte
	for _, login := range logins {
		if !command.ValidID(login.Name) || !decimalSerial(login.Serial) {
			continue
		}
		body = append(body, login.Name...)
		body = append(body, ' ')
		body = append(body, login.Serial...)
		body = append(body, '\n')
	}
	return body
}

func decimalSerial(value string) bool {
	if value == "" || len(value) > 40 {
		return false
	}
	for _, c := range value {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func writeSerialFile(dir string, logins []Login) error {
	return writePrivate(filepath.Join(dir, "serials"), encodeSerials(logins), 0600)
}

func containsSecret(body []byte, logins []Login) bool {
	for _, login := range logins {
		if len(login.Password) > 0 && bytes.Contains(body, login.Password) {
			return true
		}
	}
	return false
}

func clearTrust(groups ...[][]byte) {
	for _, group := range groups {
		for _, body := range group {
			clear(body)
		}
	}
}
