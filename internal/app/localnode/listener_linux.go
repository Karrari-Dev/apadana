//go:build linux

package localnode

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"apadana.local/apadana/internal/agent/wgipc"
	"apadana.local/apadana/internal/protocols/l2tp"
	"apadana.local/apadana/internal/protocols/ocserv"
)

var wireGuardInterface string

func installListenerHooks(iface string) {
	wireGuardInterface = iface
	wgipc.SetListenerApply(applyInstalledListener)
	wgipc.SetListenerRestart(restartInstalledListener)
	wgipc.SetSharedKey(storeInstalledSharedKey)
	wgipc.SetListenerReserve(reserveInstalledListener)
	wgipc.SetListenerProbe(probeInstalledListener)
}

func probeInstalledListener(id string) (string, bool) {
	switch id {
	case "openvpn":
		return openVPNState.get(), true
	case "anyconnect":
		return ocservState.get(), true
	case "l2tp":
		state := l2tpState.get()
		if state == "yes" && !charonActive() {
			return "no", true
		}
		return state, true
	case "wireguard":
		if wireGuardInterface == "" {
			return "", false
		}
		if _, err := os.Stat("/sys/class/net/" + wireGuardInterface); err != nil {
			return "no", true
		}
		return "yes", true
	default:
		return "", false
	}
}

func reserveInstalledListener(id string, port, udp int) error {
	if id == "openvpn" && udp > 0 {
		body, err := os.ReadFile("/var/lib/apadana/openvpn/server-tcp.conf")
		currentTCP := 0
		if err == nil {
			currentTCP = listenerPort(body, "port ")
		}
		if udp != currentTCP {
			if !ocserv.ListenerPort(udp) || udp == 2099 {
				return wgipc.ErrPortReserved
			}
			ln, listenErr := net.Listen("tcp", ":"+strconv.Itoa(udp))
			if listenErr != nil {
				return wgipc.ErrPortBusy
			}
			_ = ln.Close()
		}
		return nil
	}
	if id != "anyconnect" {
		return nil
	}
	body, err := os.ReadFile("/var/lib/apadana/ocserv/ocserv.conf")
	currentTCP, currentUDP := 0, 0
	if err == nil {
		currentTCP = listenerPort(body, "tcp-port = ")
		currentUDP = listenerPort(body, "udp-port = ")
	}
	if port > 0 && port != currentTCP {
		if !ocserv.ListenerPort(port) {
			return wgipc.ErrPortReserved
		}
		ln, listenErr := net.Listen("tcp", ":"+strconv.Itoa(port))
		if listenErr != nil {
			return wgipc.ErrPortBusy
		}
		_ = ln.Close()
	}
	if udp > 0 && udp != currentUDP {
		if !ocserv.ListenerPort(udp) {
			return wgipc.ErrPortReserved
		}
		conn, listenErr := net.ListenPacket("udp4", ":"+strconv.Itoa(udp))
		if listenErr != nil {
			return wgipc.ErrPortBusy
		}
		_ = conn.Close()
	}
	return nil
}

func listenerPort(body []byte, prefix string) int {
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			n, conv := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, prefix)))
			if conv != nil {
				return 0
			}
			return n
		}
	}
	return 0
}

func applyInstalledListener(id string, port, udp int) error {
	switch id {
	case "wireguard":
		return applyWireGuardPort(port)
	case "openvpn":
		if port == -1 {
			return signalOpenVPNSecondarySync()
		}
		return signalOpenVPNRestart()
	case "anyconnect":
		return signalOcservRestart()
	default:
		return nil
	}
}

func storeInstalledSharedKey(key string) error {
	dir := l2tp.ProductDirectory
	previous, _ := l2tp.HostPSK(dir)
	defer clear(previous)
	if err := l2tp.StoreHostPSK(dir, key); err != nil {
		return err
	}
	err := reloadL2TPKey()
	if err == nil {
		return nil
	}
	if len(previous) > 0 && l2tp.StoreHostPSK(dir, string(previous)) == nil {
		_ = reloadL2TPKey()
	}
	return err
}

func restartInstalledListener(id string) error {
	switch id {
	case "wireguard":
		return restartInstalledWireGuard()
	case "openvpn":
		return runningOrAbsent(signalOpenVPNRestartStrict(), wgipc.ErrOpenVPNAbsent)
	case "anyconnect":
		return runningOrAbsent(signalOcservRestartStrict(), wgipc.ErrOcservAbsent)
	case "l2tp":
		return runningOrAbsent(signalL2TPRestart(), wgipc.ErrL2TPAbsent)
	default:
		return wgipc.ErrProtocol
	}
}

func runningOrAbsent(err, absent error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, wgipc.ErrProtocol) {
		return absent
	}
	return err
}

func restartInstalledWireGuard() error {
	iface := wireGuardInterface
	port := currentWireGuardPort()
	if iface == "" || port < 1 {
		return wgipc.ErrProtocol
	}
	ip, err := exec.LookPath("ip")
	if err != nil {
		return err
	}
	_ = exec.Command(ip, "link", "set", "dev", iface, "down").Run()
	if err = exec.Command(ip, "link", "set", "dev", iface, "up").Run(); err != nil {
		return err
	}
	return exec.Command("/usr/bin/wg", "set", iface, "listen-port", strconv.Itoa(port)).Run()
}

func applyWireGuardPort(port int) error {
	if port < 1 || port > 65535 || wireGuardInterface == "" {
		return wgipc.ErrProtocol
	}
	if port != currentWireGuardPort() {
		conn, err := net.ListenPacket("udp4", ":"+strconv.Itoa(port))
		if err != nil {
			return wgipc.ErrPortBusy
		}
		_ = conn.Close()
	}
	if err := exec.Command("/usr/bin/wg", "set", wireGuardInterface, "listen-port", strconv.Itoa(port)).Run(); err != nil {
		return err
	}
	if err := os.MkdirAll("/var/lib/apadana/wireguard", 0700); err != nil {
		return err
	}
	return os.WriteFile("/var/lib/apadana/wireguard/listen-port", []byte(strconv.Itoa(port)+"\n"), 0600)
}

func currentWireGuardPort() int {
	if wireGuardInterface == "" {
		return 0
	}
	raw, err := exec.Command("/usr/bin/wg", "show", wireGuardInterface, "listen-port").Output()
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}
