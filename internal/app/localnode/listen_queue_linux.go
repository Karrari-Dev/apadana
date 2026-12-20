//go:build linux

package localnode

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/protocols/openvpn"
)

const listenQueuePath = "/var/lib/apadana/api/protocol-listen.json"

func applyListenQueue(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			applyListenQueueOnce()
		}
	}
}

func applyListenQueueOnce() {
	body, err := os.ReadFile(listenQueuePath)
	if err != nil || len(body) == 0 || len(body) > 4096 {
		return
	}
	var doc map[string]map[string]any
	if json.Unmarshal(body, &doc) != nil || len(doc) == 0 {
		return
	}
	if item, ok := doc["openvpn"]; ok && applyOpenVPNQueue(item) {
		delete(doc, "openvpn")
	}
	if item, ok := doc["wireguard"]; ok && applyPrefixedQueue("/var/lib/apadana/wireguard/wg0.conf", "ListenPort = ", intField(item, "port"), "[Interface]") {
		delete(doc, "wireguard")
	}
	if item, ok := doc["anyconnect"]; ok && applyAnyConnectQueue(item) {
		delete(doc, "anyconnect")
	}
	if len(doc) == 0 {
		_ = os.Remove(listenQueuePath)
		return
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return
	}
	_ = os.WriteFile(listenQueuePath, append(raw, '\n'), 0600)
}

func applyOpenVPNQueue(item map[string]any) bool {
	port := intField(item, "port")
	if port < 1 || port > 65535 {
		return true
	}
	transport, _ := item["transport"].(string)
	if transport == "both" {
		tcpPort := intField(item, "port_tcp")
		if tcpPort < 1 || tcpPort > 65535 {
			tcpPort = 41195
		}
		ok := applyPrefixedQueue("/var/lib/apadana/openvpn/server.conf", "port ", port, "dev apovpn0\n") && rewriteProto("udp")
		if !ok {
			return false
		}
		return writePrivateFile("/var/lib/apadana/openvpn/server-tcp.conf", openvpnDisplayTCP(tcpPort))
	}
	if transport != "tcp" {
		transport = "udp"
	}
	_ = os.Remove("/var/lib/apadana/openvpn/server-tcp.conf")
	return applyPrefixedQueue("/var/lib/apadana/openvpn/server.conf", "port ", port, "dev apovpn0\n") && applyPrefixedQueue("/var/lib/apadana/openvpn/server.conf", "proto ", 0, "dev apovpn0\n") && rewriteProto(transport)
}

func openvpnDisplayTCP(port int) string {
	return openvpn.DisplayTCPConfig(port)
}

func rewriteProto(transport string) bool {
	path := "/var/lib/apadana/openvpn/server.conf"
	body, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(body), "dev apovpn0\n") {
		return false
	}
	lines := strings.Split(string(body), "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "proto ") {
			lines[i] = "proto " + transport
			break
		}
	}
	next := strings.Join(lines, "\n")
	if next == string(body) {
		return true
	}
	return writePrivateFile(path, next)
}

func applyAnyConnectQueue(item map[string]any) bool {
	tcp := intField(item, "tcp")
	udp := intField(item, "udp")
	if tcp < 1 || udp < 1 {
		return true
	}
	path := "/var/lib/apadana/ocserv/ocserv.conf"
	return applyPrefixedQueue(path, "tcp-port = ", tcp, "tcp-port = ") && applyPrefixedQueue(path, "udp-port = ", udp, "udp-port = ")
}

func applyPrefixedQueue(path, prefix string, port int, marker string) bool {
	body, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(body), marker) {
		return false
	}
	if port == 0 {
		return true
	}
	lines := strings.Split(string(body), "\n")
	found := false
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			lines[i] = prefix + strconv.Itoa(port)
			found = true
			break
		}
	}
	if !found {
		return false
	}
	next := strings.Join(lines, "\n")
	if next == string(body) {
		return true
	}
	return writePrivateFile(path, next)
}

func writePrivateFile(path, text string) bool {
	temporary := path + ".next"
	if err := os.WriteFile(temporary, []byte(text), 0600); err != nil {
		return false
	}
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return false
	}
	return true
}

func intField(item map[string]any, key string) int {
	switch value := item[key].(type) {
	case float64:
		return int(value)
	case int:
		return value
	default:
		return 0
	}
}
