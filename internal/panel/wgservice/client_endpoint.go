package wgservice

import (
	"net"
	"strconv"
	"strings"

	"apadana.local/apadana/internal/domain/clientprofile"
)

var ExportListener func(protocol string) (text string, ok bool)

func localClientEndpoint(protocol string) (host string, port int, transport string, err error) {
	if ExportListener == nil {
		return "", 0, "", nil
	}
	text, ok := ExportListener(protocol)
	if !ok || strings.TrimSpace(text) == "" {
		return "", 0, "", ErrNotReady
	}
	prefix := ""
	switch protocol {
	case "openvpn":
		prefix = "port "
	case "wireguard":
		prefix = "ListenPort = "
	case "anyconnect":
		prefix = "tcp-port = "
	default:
		return "", 0, "", ErrNotReady
	}
	port, ok = listenerPort(text, prefix)
	if !ok {
		return "", 0, "", ErrNotReady
	}
	if protocol == "openvpn" {
		transport, ok = listenerTransport(text)
		if !ok {
			return "", 0, "", ErrNotReady
		}
	}
	return exportHost(), port, transport, nil
}

func exportHost() string {
	if ExportHost == nil {
		return ""
	}
	host, ok := plainAddress(ExportHost())
	if !ok {
		return ""
	}
	return host
}

func localOpenVPNTCPPort() (int, bool) {
	if ExportListener == nil {
		return 0, false
	}
	text, ok := ExportListener("openvpn_tcp")
	if !ok || !strings.Contains(text, "dev apovpn1") {
		return 0, false
	}
	return listenerPort(text, "port ")
}

func localOpenVPNTransport() string {
	if _, ok := localOpenVPNTCPPort(); ok {
		return "both"
	}
	_, _, transport, err := localClientEndpoint("openvpn")
	if err == nil && (transport == "udp" || transport == "tcp") {
		return transport
	}
	return "udp"
}

func applyLocalOpenVPN(content string) (string, error) {
	next, _, err := applyLocalOpenVPNTransport(content, "", "")
	return next, err
}

func applyLocalOpenVPNTransport(content, filename, requested string) (string, string, error) {
	req := strings.ToLower(strings.TrimSpace(requested))
	if req != "" && req != "udp" && req != "tcp" {
		return "", "", ErrInvalid
	}
	host, port, transport, err := localClientEndpoint("openvpn")
	if err != nil {
		return "", "", err
	}
	tcpPort, dual := localOpenVPNTCPPort()
	if dual {
		if req == "tcp" {
			next, stampErr := stampOpenVPN(content, host, tcpPort, "tcp")
			if stampErr != nil {
				return "", "", stampErr
			}
			return next, clientprofile.AppendOpenVPNTransport(filename, "tcp"), nil
		}
		usePort := port
		next, stampErr := stampOpenVPN(content, host, usePort, "udp")
		if stampErr != nil {
			return "", "", stampErr
		}
		return next, clientprofile.AppendOpenVPNTransport(filename, "udp"), nil
	}
	if port == 0 {
		if req == "tcp" {
			return "", "", ErrInvalid
		}
		return content, filename, nil
	}
	if req != "" && transport != "" && req != transport {
		return "", "", ErrInvalid
	}
	next, stampErr := stampOpenVPN(content, host, port, transport)
	return next, filename, stampErr
}

func applyLocalWireGuard(result ExportResult) (ExportResult, error) {
	host, port, _, err := localClientEndpoint("wireguard")
	if err != nil || port == 0 {
		return result, err
	}
	return stampWireGuardExport(result, host, port)
}

func applyLocalAnyConnect(file, server string) (string, string, error) {
	host, port, _, err := localClientEndpoint("anyconnect")
	if err != nil || port == 0 {
		return file, server, err
	}
	return stampAnyConnect(file, host, port)
}

func applyLocalL2TP(content, server string) (string, string, error) {
	host := exportHost()
	if host == "" {
		return content, server, nil
	}
	next, err := stampL2TP(content, host)
	if err != nil {
		return "", "", err
	}
	return next, host, nil
}

func applyRemoteOpenVPN(row storedConfig) (string, error) {
	next, _, err := applyRemoteOpenVPNTransport(row, "", "")
	return next, err
}

func applyRemoteOpenVPNTransport(row storedConfig, filename, requested string) (string, string, error) {
	req := strings.ToLower(strings.TrimSpace(requested))
	if req != "" && req != "udp" && req != "tcp" {
		return "", "", ErrInvalid
	}
	host, ok := plainAddress(row.address)
	if !ok {
		return "", "", ErrNotReady
	}
	transport := strings.ToLower(strings.TrimSpace(row.openvpnTransport))
	if transport == "both" {
		if req == "tcp" {
			tcpPort := row.openvpnTCPPort
			if tcpPort < 1 {
				tcpPort = 1195
			}
			next, err := stampOpenVPN(row.content, host, tcpPort, "tcp")
			if err != nil {
				return "", "", err
			}
			return next, clientprofile.AppendOpenVPNTransport(filename, "tcp"), nil
		}
		next, err := stampOpenVPN(row.content, host, row.openvpnPort, "udp")
		if err != nil {
			return "", "", err
		}
		return next, clientprofile.AppendOpenVPNTransport(filename, "udp"), nil
	}
	if transport != "" && transport != "udp" && transport != "tcp" {
		return "", "", ErrNotReady
	}
	if req != "" && transport != "" && req != transport {
		return "", "", ErrInvalid
	}
	next, err := stampOpenVPN(row.content, host, row.openvpnPort, transport)
	return next, filename, err
}

func applyRemoteWireGuard(result ExportResult, address string, port int) (ExportResult, error) {
	host, ok := plainAddress(address)
	if !ok {
		return ExportResult{}, ErrNotReady
	}
	return stampWireGuardExport(result, host, port)
}

func applyRemoteAnyConnect(file, address string, port int) (string, string, error) {
	host, ok := plainAddress(address)
	if !ok {
		return "", "", ErrNotReady
	}
	return stampAnyConnect(file, host, port)
}

func applyRemoteL2TP(content, address string) (string, string, error) {
	host, ok := plainAddress(address)
	if !ok {
		return "", "", ErrNotReady
	}
	next, err := stampL2TP(content, host)
	if err != nil {
		return "", "", err
	}
	return next, host, nil
}

func stampOpenVPN(content, host string, port int, transport string) (string, error) {
	if host != "" && !plainHost(host) {
		return "", ErrNotReady
	}
	if port < 0 || port > 65535 || (transport != "" && transport != "udp" && transport != "tcp") {
		return "", ErrNotReady
	}
	if host == "" && port == 0 && transport == "" {
		return content, nil
	}
	next, ok := mapLine(content, func(line string) (string, bool) {
		currentHost, currentPort, parsed := remoteFields(line)
		if !parsed {
			return "", false
		}
		useHost, usePort := currentHost, currentPort
		if host != "" {
			useHost = host
		}
		if port > 0 {
			usePort = port
		}
		return "remote " + useHost + " " + strconv.Itoa(usePort), true
	})
	if !ok {
		return "", ErrNotReady
	}
	if transport != "" {
		next, ok = mapLine(next, func(line string) (string, bool) {
			if _, parsed := protoName(line); !parsed {
				return "", false
			}
			return "proto " + transport, true
		})
		if !ok {
			return "", ErrNotReady
		}
	}
	return exitNotify(next), nil
}

func exitNotify(content string) string {
	lines := strings.Split(content, "\n")
	out := make([]string, 0, len(lines)+1)
	placed := false
	for _, line := range lines {
		raw := strings.TrimRight(line, "\r")
		if fields := strings.Fields(raw); len(fields) > 0 && fields[0] == "explicit-exit-notify" {
			continue
		}
		out = append(out, line)
		if name, ok := protoName(raw); ok && !placed {
			placed = true
			if name == "udp" {
				out = append(out, "explicit-exit-notify 1"+strings.TrimPrefix(line, raw))
			}
		}
	}
	return strings.Join(out, "\n")
}

func stampWireGuard(content, host string, port int) (string, error) {
	if host != "" && !plainHost(host) {
		return "", ErrNotReady
	}
	if port < 0 || port > 65535 {
		return "", ErrNotReady
	}
	if host == "" && port == 0 {
		return content, nil
	}
	next, ok := mapLine(content, func(line string) (string, bool) {
		currentHost, currentPort, parsed := endpointValue(line)
		if !parsed {
			return "", false
		}
		useHost, usePort := currentHost, currentPort
		if host != "" {
			useHost = host
		}
		if port > 0 {
			usePort = port
		}
		return "Endpoint = " + net.JoinHostPort(useHost, strconv.Itoa(usePort)), true
	})
	if !ok {
		return "", ErrNotReady
	}
	return next, nil
}

func stampWireGuardExport(result ExportResult, host string, port int) (ExportResult, error) {
	if len(result.Profiles) == 0 {
		content, err := stampWireGuard(result.Content, host, port)
		if err != nil {
			return ExportResult{}, err
		}
		qr := result.QRPayload
		if qr == "" || qr == result.Content {
			qr = content
		} else {
			qr, err = stampWireGuard(qr, host, port)
			if err != nil {
				return ExportResult{}, err
			}
		}
		result.Content = content
		result.QRPayload = qr
		return result, nil
	}
	for i := range result.Profiles {
		content, err := stampWireGuard(result.Profiles[i].Content, host, port)
		if err != nil {
			return ExportResult{}, err
		}
		qr := result.Profiles[i].QRPayload
		if qr == "" || qr == result.Profiles[i].Content {
			qr = content
		} else {
			qr, err = stampWireGuard(qr, host, port)
			if err != nil {
				return ExportResult{}, err
			}
		}
		result.Profiles[i].Content = content
		result.Profiles[i].QRPayload = qr
	}
	result.Content = result.Profiles[0].Content
	result.QRPayload = result.Profiles[0].QRPayload
	return result, nil
}

func stampAnyConnect(content, host string, port int) (string, string, error) {
	if host != "" && !plainHost(host) {
		return "", "", ErrNotReady
	}
	if port < 0 || port > 65535 {
		return "", "", ErrNotReady
	}
	gotHost := ""
	next, ok := mapLine(content, func(line string) (string, bool) {
		value, equals, parsed := assignment(line, "host")
		if !parsed || !plainHost(value) {
			return "", false
		}
		gotHost = value
		if host != "" {
			gotHost = host
		}
		if equals {
			return "host = " + gotHost, true
		}
		return "host " + gotHost, true
	})
	if !ok {
		return "", "", ErrNotReady
	}
	gotPort := 0
	next, ok = mapLine(next, func(line string) (string, bool) {
		value, equals, parsed := assignment(line, "port")
		if !parsed {
			return "", false
		}
		n, conv := strconv.Atoi(value)
		if conv != nil || n < 1 || n > 65535 {
			return "", false
		}
		gotPort = n
		if port > 0 {
			gotPort = port
		}
		written := strconv.Itoa(gotPort)
		if equals {
			return "port = " + written, true
		}
		return "port " + written, true
	})
	if !ok || gotHost == "" || gotPort < 1 {
		return "", "", ErrNotReady
	}
	return next, net.JoinHostPort(gotHost, strconv.Itoa(gotPort)), nil
}

func stampL2TP(content, host string) (string, error) {
	if host == "" {
		return content, nil
	}
	if !plainHost(host) {
		return "", ErrNotReady
	}
	next, ok := mapLine(content, func(line string) (string, bool) {
		if _, equals, parsed := assignment(line, "server"); parsed {
			if equals {
				return "server = " + host, true
			}
			return "server " + host, true
		}
		return "", false
	})
	if !ok {
		return "", ErrNotReady
	}
	return next, nil
}

func listenerPort(text, prefix string) (int, bool) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, prefix)))
		if err != nil || n < 1 || n > 65535 {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

func listenerTransport(text string) (string, bool) {
	for _, line := range strings.Split(text, "\n") {
		if name, ok := protoName(strings.TrimSpace(strings.TrimRight(line, "\r"))); ok {
			return name, true
		}
	}
	return "", false
}

func remoteFields(line string) (string, int, bool) {
	parts := strings.Fields(line)
	if len(parts) < 3 || parts[0] != "remote" {
		return "", 0, false
	}
	n, err := strconv.Atoi(parts[2])
	if err != nil || n < 1 || n > 65535 || !plainHost(parts[1]) {
		return "", 0, false
	}
	return parts[1], n, true
}

func protoName(line string) (string, bool) {
	parts := strings.Fields(line)
	if len(parts) != 2 || parts[0] != "proto" {
		return "", false
	}
	if parts[1] != "udp" && parts[1] != "tcp" {
		return "", false
	}
	return parts[1], true
}

func endpointValue(line string) (string, int, bool) {
	parts := strings.SplitN(line, "=", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) != "Endpoint" {
		return "", 0, false
	}
	host, portText, err := net.SplitHostPort(strings.TrimSpace(parts[1]))
	if err != nil {
		return "", 0, false
	}
	n, err := strconv.Atoi(portText)
	if err != nil || n < 1 || n > 65535 || !plainHost(host) {
		return "", 0, false
	}
	return host, n, true
}

func assignment(line, key string) (string, bool, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, key) {
		return "", false, false
	}
	rest := trimmed[len(key):]
	if rest == "" || (rest[0] != ' ' && rest[0] != '\t' && rest[0] != '=') {
		return "", false, false
	}
	rest = strings.TrimSpace(rest)
	equals := false
	if strings.HasPrefix(rest, "=") {
		equals = true
		rest = strings.TrimSpace(strings.TrimPrefix(rest, "="))
	}
	if rest == "" || strings.ContainsAny(rest, " \t") {
		return "", false, false
	}
	return rest, equals, true
}

func plainHost(host string) bool {
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " \t\r\n#\"'\\/%:") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil && (ip.To4() == nil || ip.String() != host) {
		return false
	}
	return true
}

func plainAddress(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if host, port, err := net.SplitHostPort(value); err == nil {
		n, conv := strconv.Atoi(port)
		if conv == nil && n > 0 && n < 65536 && plainHost(host) {
			return host, true
		}
	}
	if plainHost(value) {
		return value, true
	}
	return "", false
}

func mapLine(content string, match func(string) (string, bool)) (string, bool) {
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		raw := strings.TrimRight(line, "\r")
		next, ok := match(raw)
		if !ok {
			continue
		}
		if strings.HasSuffix(line, "\r") {
			next += "\r"
		}
		lines[i] = next
		return strings.Join(lines, "\n"), true
	}
	return content, false
}
