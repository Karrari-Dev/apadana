package panellog

import "strings"

type Fact struct {
	ID, Status, Detail string
}

type NodeFact struct {
	ID           int64
	Name, Status string
	Services     []Fact
}

type ApplyFact struct {
	NodeID             int64
	NodeName, Username string
	Detail             string
}

type Picture struct {
	Host    []Fact
	Nodes   []NodeFact
	Applies []ApplyFact
}

type Problem struct {
	Key, Source, Message string
}

func Collect(picture Picture) []Problem {
	out := make([]Problem, 0)
	localDown := false
	for _, item := range picture.Host {
		if item.ID == "local-node" && broken(item.Status) {
			localDown = true
		}
	}
	for _, item := range picture.Host {
		if protocol(item.ID) && localDown {
			continue
		}
		if !broken(item.Status) {
			continue
		}
		switch item.ID {
		case "panel", "local-node", "postgresql", "network":
			out = append(out, Problem{Key: "host:" + item.ID, Source: "panel", Message: hostMessage(item)})
		default:
			if protocol(item.ID) {
				out = append(out, Problem{Key: "host:" + item.ID, Source: item.ID, Message: protocolMessage(item.ID, "this server", item.Detail)})
			}
		}
	}
	offline := map[int64]bool{}
	for _, node := range picture.Nodes {
		if node.Status != "offline" {
			continue
		}
		offline[node.ID] = true
		out = append(out, Problem{Key: nodeKey(node.ID), Source: "agent", Message: "Node " + clean(node.Name, 64) + " is offline"})
	}
	for _, node := range picture.Nodes {
		if offline[node.ID] {
			continue
		}
		for _, item := range node.Services {
			if !protocol(item.ID) || !broken(item.Status) {
				continue
			}
			out = append(out, Problem{
				Key: nodeKey(node.ID) + ":" + item.ID, Source: item.ID,
				Message: protocolMessage(item.ID, clean(node.Name, 64), item.Detail),
			})
		}
	}
	for _, item := range picture.Applies {
		if offline[item.NodeID] || item.Username == "" {
			continue
		}
		text := "Apply for " + clean(item.Username, 64) + " on " + clean(item.NodeName, 64) + " failed"
		if detail := oneLine(item.Detail); detail != "" {
			text += ": " + detail
		}
		out = append(out, Problem{Key: "apply:" + problemNumber(item.NodeID) + ":" + clean(item.Username, 64), Source: "sync", Message: text})
	}
	return out
}

func broken(status string) bool {
	return status == "failed" || status == "inactive"
}

func protocol(id string) bool {
	switch id {
	case "openvpn", "wireguard", "anyconnect", "l2tp":
		return true
	default:
		return false
	}
}

func hostMessage(item Fact) string {
	switch item.ID {
	case "local-node":
		return withDetail("Local node is not running", item.Detail)
	case "postgresql":
		return withDetail("Database is not running", item.Detail)
	case "network":
		return withDetail("Network exit is not active", item.Detail)
	default:
		return withDetail("Panel is not running", item.Detail)
	}
}

func protocolMessage(id, place, detail string) string {
	name := id
	switch id {
	case "openvpn":
		name = "OpenVPN"
	case "wireguard":
		name = "WireGuard"
	case "anyconnect":
		name = "AnyConnect"
	case "l2tp":
		name = "L2TP"
	}
	return withDetail(name+" on "+place+" is not running", detail)
}

func withDetail(text, detail string) string {
	if line := oneLine(detail); line != "" {
		return text + ": " + line
	}
	return text
}

func oneLine(detail string) string {
	parts := strings.Split(detail, "\n")
	for i := len(parts) - 1; i >= 0; i-- {
		line := strings.TrimSpace(parts[i])
		if line == "" || strings.Contains(line, "BEGIN ") || strings.Contains(line, "PrivateKey = ") {
			continue
		}
		if len(line) > 180 {
			line = line[:180]
		}
		return line
	}
	return ""
}

func OpenName(key string) string {
	return "open:" + clip(key, 110)
}

func nodeKey(id int64) string {
	return "node:" + problemNumber(id)
}

func problemNumber(id int64) string {
	if id == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	n := id
	if n < 0 {
		n = -n
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if id < 0 {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
