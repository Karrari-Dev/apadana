//go:build linux

package l2tp

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"apadana.local/apadana/internal/domain/command"
)

type Call struct {
	Iface    string
	Peer     string
	Received int64
	Sent     int64
}

func RecordedCall(name, pid string) (Call, bool) {
	if !command.ValidLoginName(name) || !canonicalID(pid) {
		return Call{}, false
	}
	n, err := strconv.Atoi(pid)
	if err != nil {
		return Call{}, false
	}
	if args, argErr := commandArgs(n); argErr != nil || !pppdCommandAccepted(args) {
		return Call{}, false
	}
	body, err := os.ReadFile(filepath.Join(ProductDirectory, "calls", name, pid))
	if err != nil {
		return Call{}, true
	}
	iface, ok := callIface(body)
	if !ok || !livePPP(iface) {
		return Call{}, true
	}
	call := Call{Iface: iface, Peer: PeerAddress(iface)}
	call.Received, _ = ifaceCounter(iface, "rx_bytes")
	call.Sent, _ = ifaceCounter(iface, "tx_bytes")
	return call, true
}

func PeerAddress(iface string) string {
	if !pppIface(iface) {
		return ""
	}
	cmd := exec.Command("ip", "-o", "-4", "addr", "show", "dev", iface)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(out))
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] != "peer" {
			continue
		}
		host, _, _ := strings.Cut(fields[i+1], "/")
		ip := net.ParseIP(host).To4()
		if ip != nil && ip.String() == host {
			return host
		}
	}
	return ""
}

func ifaceCounter(iface, name string) (int64, bool) {
	body, err := os.ReadFile(filepath.Join("/sys/class/net", iface, "statistics", name))
	if err != nil {
		return 0, false
	}
	value, err := strconv.ParseInt(strings.TrimSpace(string(body)), 10, 64)
	if err != nil || value < 0 {
		return 0, false
	}
	return value, true
}
