package ocserv

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func ProductPort(dir string) (int, error) {
	body, err := readConfig(dir)
	if err != nil {
		return 0, err
	}
	host, err := oneLine(body, "listen-host")
	device, devErr := oneLine(body, "device")
	network, netErr := oneLine(body, "ipv4-network")
	mask, maskErr := oneLine(body, "ipv4-netmask")
	tcpText, tcpErr := oneLine(body, "tcp-port")
	udpText, udpErr := oneLine(body, "udp-port")
	tcp, tcpConv := strconv.Atoi(tcpText)
	udp, udpConv := strconv.Atoi(udpText)
	want := ProductSettings()
	if err != nil || devErr != nil || netErr != nil || maskErr != nil || tcpErr != nil || udpErr != nil || tcpConv != nil || udpConv != nil || host != want.Address || device != want.Device || network != want.Network || mask != want.Mask || !ListenerPort(tcp) || !ListenerPort(udp) {
		return 0, ErrInvalid
	}
	return tcp, nil
}

func LoopbackPort(dir string) (int, error) {
	body, err := readConfig(dir)
	if err != nil {
		return 0, err
	}
	host, err := oneLine(body, "listen-host")
	device, devErr := oneLine(body, "device")
	network, netErr := oneLine(body, "ipv4-network")
	portText, portErr := oneLine(body, "tcp-port")
	if err != nil || devErr != nil || netErr != nil || portErr != nil || host != "127.0.0.1" || device != "ocstmp0" || network != "10.77.41.0" {
		return 0, ErrInvalid
	}
	port, conv := strconv.Atoi(portText)
	if conv != nil || port < 1024 || port > 65534 || forbiddenPort(port) || forbiddenPort(port+1) || strconv.Itoa(port) != portText {
		return 0, ErrInvalid
	}
	return port, nil
}

func readConfig(dir string) ([]byte, error) {
	if !serviceDir(dir) {
		return nil, ErrInvalid
	}
	path := filepath.Join(dir, "ocserv.conf")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 1 || info.Size() > 8192 {
		return nil, ErrInvalid
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, ErrInvalid
	}
	return body, nil
}

func serviceDir(dir string) bool {
	if dir == "" || !filepath.IsAbs(dir) || strings.ContainsAny(dir, " \t\r\n\"'") {
		return false
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	slash := strings.TrimRight(strings.ReplaceAll(filepath.Clean(dir), "\\", "/"), "/")
	for _, banned := range []string{"/var/lib/apadana/openvpn", "/etc/ocserv", "/etc/openvpn"} {
		if slash == banned || strings.HasPrefix(slash, banned+"/") {
			return false
		}
	}
	return true
}

func oneLine(body []byte, key string) (string, error) {
	prefix := key + " = "
	found := ""
	count := 0
	for _, line := range strings.Split(string(body), "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		count++
		found = strings.TrimPrefix(line, prefix)
	}
	if count != 1 || found == "" || strings.ContainsAny(found, " \t\r\n\"'") {
		return "", ErrInvalid
	}
	return found, nil
}
