package wgipc

import (
	"bytes"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"apadana.local/apadana/internal/protocols/openvpn"
)

var ErrPortBusy = errors.New("port is already in use")

var ErrPortReserved = errors.New("port is reserved")

var listenerRoot = "/var/lib/apadana"

var applyListener func(id string, port, udp int) error

var storeSharedKey func(key string) error

func SetListenerApply(fn func(id string, port, udp int) error) { applyListener = fn }

var reserveListener func(id string, port, udp int) error

func SetListenerReserve(fn func(id string, port, udp int) error) { reserveListener = fn }

func SetSharedKey(fn func(key string) error) { storeSharedKey = fn }

var restartListener func(id string) error

func SetListenerRestart(fn func(id string) error) { restartListener = fn }

func serveListener(id string, port, udp int, body string) (string, error) {
	if id == "certificate" {
		return serveCertificate(body)
	}
	if text, err, ok := hostControl(id, port, udp, body); ok {
		return text, err
	}
	if body == "alive\n" && port == 0 && udp == 0 {
		return listenerAlive(id), nil
	}
	path, marker := listenerPath(id)
	if path == "" {
		return "", ErrProtocol
	}
	if body == "present\n" {
		info, err := os.Stat(path)
		if err != nil || info.Size() == 0 || !info.Mode().IsRegular() {
			return "", missingListener(id)
		}
		return "yes", nil
	}
	if body == "journal\n" {
		return listenerJournal(id)
	}
	if id == "l2tp" && (body == "secondary\n" || strings.HasPrefix(body, "secondary:")) {
		return readListenerSlice(filepath.Join(listenerRoot, "l2tp", "ipsec.conf"), "", sliceOffset(body))
	}
	if id == "openvpn" && (body == "secondary\n" || strings.HasPrefix(body, "secondary:")) {
		return readListenerSlice(filepath.Join(listenerRoot, "openvpn", openvpn.TCPServerConfigFile), "dev apovpn1\n", sliceOffset(body))
	}
	if id == "openvpn" && strings.HasPrefix(body, "secondary-write\n") {
		secBody := strings.TrimPrefix(body, "secondary-write\n")
		if !strings.Contains(secBody, "dev apovpn1\n") {
			return "", ErrProtocol
		}
		secBody = openvpn.FitExitNotify(secBody)
		tcpPort, _ := prefixedInt(secBody, "port ")
		if reserveListener != nil && tcpPort > 0 {
			if err := reserveListener("openvpn", 0, tcpPort); err != nil {
				return "", err
			}
		}
		if err := writeListenerFile(filepath.Join(listenerRoot, "openvpn", openvpn.TCPServerConfigFile), secBody); err != nil {
			return "", err
		}
		if err := refreshListener("openvpn", -1, tcpPort); err != nil {
			return "", err
		}
		return secBody, nil
	}
	if strings.HasPrefix(body, "slice:") {
		return readListenerSlice(path, marker, sliceOffset(body))
	}
	if body == "restart" {
		if restartListener == nil {
			return "", ErrProtocol
		}
		if err := restartListener(id); err != nil {
			return "", err
		}
		text, err := readListenerFile(path, marker)
		if errors.Is(err, errWide) {
			return readListenerSlice(path, marker, 0)
		}
		if err != nil {
			return "", err
		}
		return text, nil
	}

	if id == "l2tp" && (port > 0 || udp > 0 || strings.Contains(body, "\n")) {
		return "", ErrProtocol
	}
	if id == "l2tp" && body != "" {
		if !sharedKeyAccepted(body) {
			return "", ErrProtocol
		}
		if storeSharedKey != nil {
			if err := storeSharedKey(body); err != nil {
				return "", err
			}
		} else if err := writeListenerFile(filepath.Join(listenerRoot, "l2tp", "ipsec.psk"), body); err != nil {
			return "", err
		}
		text, err := readListenerFile(path, marker)
		if errors.Is(err, errWide) {
			return readListenerSlice(path, marker, 0)
		}
		if err != nil {
			return "port = 1701\n", nil
		}
		return text, nil
	}
	if strings.Contains(body, "\n") {
		if !strings.Contains(body, marker) {
			return "", ErrProtocol
		}
		if id == "wireguard" {
			body = presentWireGuard(body)
		}
		if id == "openvpn" {
			body = openvpn.FitExitNotify(body)
		}
		nextPort := portFrom(id, body, port)
		if id == "wireguard" {
			if err := refreshListener(id, nextPort, udp); err != nil {
				return "", err
			}
		}
		if id == "anyconnect" {
			tcp, udpPort := anyConnectPorts(body, port, udp)
			if err := reserveAnyConnect(tcp, udpPort); err != nil {
				return "", err
			}
		}
		if err := writeListenerFile(path, body); err != nil {
			return "", err
		}
		if id != "wireguard" {
			if err := refreshListener(id, nextPort, udp); err != nil {
				return "", err
			}
		}
		return body, nil
	}
	text, err := readListenerFile(path, marker)
	if errors.Is(err, errWide) && port < 1 && udp < 1 && body == "" {
		return readListenerSlice(path, marker, 0)
	}
	if err != nil && id == "wireguard" && port < 1 && udp < 1 && body == "" {
		if live := liveWireGuardPort(); live > 0 {
			text = presentWireGuard("[Interface]\nListenPort = " + strconv.Itoa(live) + "\n")
			_ = writeListenerFile(path, text)
			return text, nil
		}
	}
	if err != nil && id == "wireguard" && port > 0 {
		text = presentWireGuard("[Interface]\nListenPort = " + strconv.Itoa(port) + "\n")
		if err = refreshListener(id, port, 0); err != nil {
			return "", err
		}
		if err = writeListenerFile(path, text); err != nil {
			return "", err
		}
		return text, nil
	}
	if err != nil {
		return "", err
	}
	if id == "wireguard" {
		if next := presentWireGuard(text); next != text {
			_ = writeListenerFile(path, next)
			text = next
		}
	}
	if port < 1 && udp < 1 {
		return text, nil
	}
	switch id {
	case "openvpn":
		if body == "both" {
			tcpPort := udp
			if tcpPort < 1 {
				tcpPort = 41195
			}
			if reserveListener != nil {
				if err := reserveListener("openvpn", 0, tcpPort); err != nil {
					return "", err
				}
			}
			nextPrimary := openvpn.SetTransport(replaceListenerLine(text, "port ", "port "+strconv.Itoa(port)), "udp")
			tcpPath := filepath.Join(listenerRoot, "openvpn", openvpn.TCPServerConfigFile)
			var tcpText string
			if existing, readErr := readListenerFile(tcpPath, "dev apovpn1\n"); readErr == nil {
				tcpText = openvpn.SetTransport(replaceListenerLine(existing, "port ", "port "+strconv.Itoa(tcpPort)), "tcp")
			} else {
				tcpText = openvpn.DisplayTCPConfig(tcpPort)
				if listenerRoot != "/var/lib/apadana" {
					tcpText = strings.ReplaceAll(tcpText, "/var/lib/apadana/openvpn", filepath.Join(listenerRoot, "openvpn"))
				}
			}
			if err = writeListenerFile(tcpPath, tcpText); err != nil {
				return "", err
			}
			if nextPrimary == text {
				if err = refreshListener(id, -1, tcpPort); err != nil {
					return "", err
				}
				return text, nil
			}
			if err = writeListenerFile(path, nextPrimary); err != nil {
				return "", err
			}
			if err = refreshListener(id, port, tcpPort); err != nil {
				return "", err
			}
			return nextPrimary, nil
		}
		nextPrimary := replaceListenerLine(text, "port ", "port "+strconv.Itoa(port))
		if body == "tcp" || body == "udp" {
			nextPrimary = openvpn.SetTransport(nextPrimary, body)
		}
		tcpPath := filepath.Join(listenerRoot, "openvpn", openvpn.TCPServerConfigFile)
		hadTCP := openvpn.HasTCPConfig(filepath.Join(listenerRoot, "openvpn"))
		if hadTCP {
			_ = os.Remove(tcpPath)
		}
		if nextPrimary == text && hadTCP {
			if err = refreshListener(id, -1, 0); err != nil {
				return "", err
			}
			return text, nil
		}
		text = nextPrimary
	case "wireguard":
		text = replaceListenerLine(text, "ListenPort = ", "ListenPort = "+strconv.Itoa(port))
	case "anyconnect":
		if port > 0 {
			text = replaceListenerLine(text, "tcp-port = ", "tcp-port = "+strconv.Itoa(port))
		}
		if udp > 0 {
			text = replaceListenerLine(text, "udp-port = ", "udp-port = "+strconv.Itoa(udp))
		}
	default:
		return "", ErrProtocol
	}
	if id == "wireguard" {
		if err = refreshListener(id, port, udp); err != nil {
			return "", err
		}
	}
	if id == "anyconnect" {
		if err = reserveAnyConnect(port, udp); err != nil {
			return "", err
		}
	}
	if err = writeListenerFile(path, text); err != nil {
		return "", err
	}
	if id != "wireguard" {
		if err = refreshListener(id, port, udp); err != nil {
			return "", err
		}
	}
	return text, nil
}

func refreshListener(id string, port, udp int) error {
	if applyListener == nil {
		return nil
	}
	return applyListener(id, port, udp)
}

func reserveAnyConnect(port, udp int) error {
	if reserveListener == nil || (port < 1 && udp < 1) {
		return nil
	}
	return reserveListener("anyconnect", port, udp)
}

func anyConnectPorts(text string, port, udp int) (int, int) {
	if port < 1 {
		if parsed, ok := prefixedInt(text, "tcp-port = "); ok {
			port = parsed
		}
	}
	if udp < 1 {
		if parsed, ok := prefixedInt(text, "udp-port = "); ok {
			udp = parsed
		}
	}
	return port, udp
}

func portFrom(id, body string, port int) int {
	if id != "wireguard" || port > 0 {
		return port
	}
	parsed, ok := prefixedInt(body, "ListenPort = ")
	if !ok {
		return 0
	}
	return parsed
}

func prefixedInt(text, prefix string) (int, bool) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, prefix)))
			if err != nil || n < 1 || n > 65535 {
				return 0, false
			}
			return n, true
		}
	}
	return 0, false
}

func sharedKeyAccepted(value string) bool {
	if len(value) < 4 || len(value) > 128 || strings.ContainsAny(value, "\"\\\n\r\x00") {
		return false
	}
	return true
}

func listenerPath(id string) (string, string) {
	switch id {
	case "openvpn":
		return listenerRoot + "/openvpn/server.conf", "dev apovpn0\n"
	case "wireguard":
		return listenerRoot + "/wireguard/wg0.conf", "[Interface]"
	case "anyconnect":
		return listenerRoot + "/ocserv/ocserv.conf", "tcp-port = "
	case "l2tp":
		return listenerRoot + "/l2tp/xl2tpd.conf", "port = 1701\n"
	default:
		return "", ""
	}
}

func presentWireGuard(text string) string {
	if listenerRoot != "/var/lib/apadana" || strings.Contains(text, "PrivateKey = ") {
		return text
	}
	key, ok := serverWireGuardKey()
	if !ok {
		return text
	}
	return composeWireGuard(text, key, serverWireGuardAddress())
}

func composeWireGuard(text, key, address string) string {
	if key == "" || strings.Contains(text, "PrivateKey = ") {
		return text
	}
	var b strings.Builder
	b.WriteString("[Interface]\nPrivateKey = ")
	b.WriteString(key)
	b.WriteString("\n")
	if address != "" {
		b.WriteString("Address = ")
		b.WriteString(address)
		b.WriteString("\n")
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line == "[Interface]" || strings.HasPrefix(line, "PrivateKey") {
			continue
		}
		if address != "" && strings.HasPrefix(line, "Address") {
			continue
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String()
}

func serverWireGuardKey() (string, bool) {
	raw, err := os.ReadFile("/etc/apadana/wireguard-server.key")
	if err != nil {
		return "", false
	}
	text := strings.TrimSpace(string(raw))
	if len(text) != 44 {
		return "", false
	}
	for _, c := range text {
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '+' && c != '/' && c != '=' {
			return "", false
		}
	}
	return text, true
}

func serverWireGuardAddress() string {
	for _, bin := range []string{"/usr/sbin/ip", "/usr/bin/ip", "ip"} {
		out, err := exec.Command(bin, "-4", "-o", "addr", "show", "dev", "apdwg0").Output()
		if err != nil || len(out) == 0 {
			continue
		}
		if addr := parseIPv4CIDR(string(out)); addr != "" {
			return addr
		}
	}
	return ""
}

func liveWireGuardPort() int {
	if listenerRoot != "/var/lib/apadana" {
		return 0
	}
	for _, bin := range []string{"/usr/bin/wg", "/usr/sbin/wg", "wg"} {
		out, err := exec.Command(bin, "show", "apdwg0", "listen-port").Output()
		if err != nil {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(string(out)))
		if err == nil && n > 0 && n < 65536 {
			return n
		}
	}
	return 0
}

func parseIPv4CIDR(raw string) string {
	fields := strings.Fields(raw)
	for i, field := range fields {
		if field != "inet" || i+1 >= len(fields) {
			continue
		}
		ip, network, err := net.ParseCIDR(fields[i+1])
		if err != nil || ip.To4() == nil || network == nil {
			continue
		}
		return fields[i+1]
	}
	return ""
}

var errWide = errors.New("wide listener")

func readListenerFile(path, marker string) (string, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", missingListener(listenerID(path))
		}
		return "", ErrProtocol
	}
	if len(body) == 0 || len(body) > 512000 || !utf8.Valid(body) || (marker != "" && !strings.Contains(string(body), marker)) {
		return "", ErrProtocol
	}
	if len(body) > 48000 {
		return "", errWide
	}
	return string(body), nil
}

func sliceOffset(body string) int {
	raw := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(body, "secondary:"), "slice:"))
	if raw == "" || raw == "secondary" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return -1
	}
	return n
}

func readListenerSlice(path, marker string, offset int) (string, error) {
	body, err := os.ReadFile(path)
	if err != nil || len(body) == 0 || len(body) > 512000 || !utf8.Valid(body) || (marker != "" && !strings.Contains(string(body), marker)) || offset < 0 || offset > len(body) {
		return "", ErrProtocol
	}
	end := offset + 20000
	if end > len(body) {
		end = len(body)
	}
	if end < len(body) {
		if i := bytes.LastIndexByte(body[offset:end], '\n'); i > 0 {
			end = offset + i + 1
		}
	}
	next := "end"
	if end < len(body) {
		next = strconv.Itoa(end)
	}
	return "\x1e" + next + "\n" + string(body[offset:end]), nil
}

func listenerJournal(id string) (string, error) {
	path := ""
	switch id {
	case "openvpn":
		path = listenerRoot + "/openvpn/service.log"
	case "anyconnect":
		path = listenerRoot + "/ocserv/ocserv.log"
	case "l2tp":
		path = listenerRoot + "/l2tp/xl2tpd.log"
	case "wireguard":
		return unitJournal("apadana-local-node")
	default:
		return "", ErrProtocol
	}
	text := tailFile(path)
	if text != "" {
		return text, nil
	}
	return unitJournal("apadana-local-node")
}

func tailFile(path string) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() == 0 || !info.Mode().IsRegular() {
		return ""
	}
	start := int64(0)
	if info.Size() > 24000 {
		start = info.Size() - 24000
	}
	if _, err = file.Seek(start, 0); err != nil {
		return ""
	}
	body := make([]byte, info.Size()-start)
	n, err := file.Read(body)
	if err != nil || n == 0 || !utf8.Valid(body[:n]) {
		return ""
	}
	text := string(body[:n])
	if start > 0 {
		if _, rest, ok := strings.Cut(text, "\n"); ok {
			text = rest
		}
	}
	return tailText(text)
}

func hostControl(id string, port, udp int, body string) (string, error, bool) {
	unit, ok := coreUnit(id)
	if !ok {
		return "", nil, false
	}
	if port != 0 || udp != 0 {
		return "", ErrProtocol, true
	}
	switch body {
	case "journal\n":
		text, err := readUnitJournal(unit)
		if err != nil {
			return "", err, true
		}
		return scrubJournal(text), nil, true
	case "restart":
		return "", restartCore(unit), true
	default:
		return "", ErrProtocol, true
	}
}

func coreUnit(id string) (string, bool) {
	switch id {
	case "panel":
		return "apadana-panel", true
	case "local-node":
		return "apadana-local-node", true
	case "postgresql":
		return "apadana-postgresql", true
	case "network":
		return "apadana-network", true
	default:
		return "", false
	}
}

var readUnitJournal = unitJournal

var runHost = func(name string, args ...string) error {
	return exec.Command(name, args...).Run()
}

func restartCore(unit string) error {
	switch unit {
	case "apadana-panel", "apadana-local-node", "apadana-postgresql", "apadana-network":
		return runHost("/usr/bin/systemd-run", "--quiet", "--no-block", "--collect", "/usr/bin/systemctl", "restart", unit)
	default:
		return ErrProtocol
	}
}

func scrubJournal(text string) string {
	lines := strings.Split(text, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.Contains(line, "BEGIN ") || strings.Contains(line, "PrivateKey = ") {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

var probeListener func(id string) (string, bool)

func SetListenerProbe(fn func(id string) (string, bool)) { probeListener = fn }

func listenerAlive(id string) string {
	if probeListener != nil {
		if state, ok := probeListener(id); ok {
			return state
		}
	}
	switch id {
	case "wireguard":
		if _, err := os.Stat("/sys/class/net/apdwg0"); err != nil {
			return "no"
		}
		return "yes"
	case "openvpn":
		return pidAlive(listenerRoot + "/openvpn/service.pid")
	case "anyconnect":
		return pidAlive(listenerRoot + "/ocserv/ocserv.pid")
	case "l2tp":
		return pidAlive(listenerRoot + "/l2tp/xl2tpd.pid")
	default:
		return "absent"
	}
}

func pidAlive(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "no"
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 1 {
		return "no"
	}
	if _, err = os.Stat("/proc/" + strconv.Itoa(pid)); err != nil {
		return "no"
	}
	return "yes"
}

func unitJournal(unit string) (string, error) {
	out, err := exec.Command("journalctl", "-u", unit, "-n", "200", "--no-pager", "-o", "short-iso", "-q").Output()
	if err != nil && len(out) == 0 {
		return "", ErrProtocol
	}
	text := tailText(string(out))
	if text == "" {
		return "", ErrProtocol
	}
	return text, nil
}

func tailText(raw string) string {
	parts := strings.Split(raw, "\n")
	kept := make([]string, 0, 200)
	total := 0
	for i := len(parts) - 1; i >= 0; i-- {
		line := strings.TrimRight(parts[i], "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(line) > 2000 {
			line = line[:2000]
		}
		if total+len(line)+1 > 18000 && len(kept) > 0 {
			break
		}
		kept = append(kept, line)
		total += len(line) + 1
		if len(kept) == 200 {
			break
		}
	}
	for i, j := 0, len(kept)-1; i < j; i, j = i+1, j-1 {
		kept[i], kept[j] = kept[j], kept[i]
	}
	return strings.Join(kept, "\n")
}

func listenerID(path string) string {
	switch {
	case strings.Contains(path, "/openvpn/"):
		return "openvpn"
	case strings.Contains(path, "/ocserv/"):
		return "anyconnect"
	case strings.Contains(path, "/l2tp/"):
		return "l2tp"
	default:
		return "wireguard"
	}
}

func missingListener(id string) error {
	switch id {
	case "openvpn":
		return ErrOpenVPNAbsent
	case "anyconnect":
		return ErrOcservAbsent
	case "l2tp":
		return ErrL2TPAbsent
	default:
		return ErrProtocol
	}
}

func replaceListenerLine(text, prefix, next string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			lines[i] = next
			break
		}
	}
	return strings.Join(lines, "\n")
}

func writeListenerFile(path, text string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	temporary := path + ".next"
	if err := os.WriteFile(temporary, []byte(text), 0600); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	return nil
}
