package openvpn

import (
	"strings"
	"testing"
)

func exitLines(text string) int {
	n := 0
	for _, line := range strings.Split(text, "\n") {
		if directive(line) == "explicit-exit-notify" {
			n++
		}
	}
	return n
}

func protoLine(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if directive(line) == "proto" {
			return line
		}
	}
	return ""
}

func TestSetTransportUDPToTCPToUDP(t *testing.T) {
	udp := DisplayConfig(41194, "udp")
	if protoLine(udp) != "proto udp" || exitLines(udp) != 1 || !strings.Contains(udp, "explicit-exit-notify 1\n") {
		t.Fatalf("udp config: %q", udp)
	}
	tcp := SetTransport(udp, "tcp")
	if protoLine(tcp) != "proto tcp" || exitLines(tcp) != 0 {
		t.Fatalf("tcp config: %q", tcp)
	}
	if !strings.Contains(tcp, "port 41194\n") || !strings.Contains(tcp, "dev apovpn0\n") || !strings.HasSuffix(tcp, "\n") {
		t.Fatalf("tcp config lost lines: %q", tcp)
	}
	again := SetTransport(tcp, "udp")
	if protoLine(again) != "proto udp" || exitLines(again) != 1 || !strings.Contains(again, "proto udp\nexplicit-exit-notify 1\n") {
		t.Fatalf("udp again: %q", again)
	}
	if SetTransport(again, "udp") != again {
		t.Fatal("udp to udp changed the config")
	}
	if twice := SetTransport(SetTransport(again, "tcp"), "tcp"); exitLines(twice) != 0 || protoLine(twice) != "proto tcp" {
		t.Fatalf("tcp twice: %q", twice)
	}
}

func TestSetTransportTCPServerAndDuplicates(t *testing.T) {
	text := "port 1194\nproto udp\nexplicit-exit-notify 1\ndev tun\nexplicit-exit-notify 2\nproto udp\n"
	got := SetTransport(text, "tcp-server")
	if got != "port 1194\nproto tcp-server\ndev tun\n" {
		t.Fatalf("tcp-server: %q", got)
	}
	kept := SetTransport("port 1194\nproto tcp\nexplicit-exit-notify 2\n", "udp")
	if kept != "port 1194\nproto udp\nexplicit-exit-notify 2\n" {
		t.Fatalf("existing notify was not kept: %q", kept)
	}
	missing := SetTransport("port 1194\ndev tun\n", "udp")
	if missing != "port 1194\nproto udp\nexplicit-exit-notify 1\ndev tun\n" {
		t.Fatalf("missing proto: %q", missing)
	}
	commented := SetTransport("proto udp\n# explicit-exit-notify 1\n", "tcp")
	if commented != "proto tcp\n# explicit-exit-notify 1\n" {
		t.Fatalf("commented line: %q", commented)
	}
}

func TestFitExitNotify(t *testing.T) {
	if got := FitExitNotify("proto tcp\nexplicit-exit-notify 1\nverb 3\n"); got != "proto tcp\nverb 3\n" {
		t.Fatalf("tcp: %q", got)
	}
	if got := FitExitNotify("proto tcp6-server\nexplicit-exit-notify\n"); got != "proto tcp6-server\n" {
		t.Fatalf("tcp6-server: %q", got)
	}
	udp := "proto udp\nexplicit-exit-notify 1\n"
	if FitExitNotify(udp) != udp {
		t.Fatal("udp changed")
	}
	if !StreamTransport("proto tcp\n") || StreamTransport(udp) || StreamTransport("dev tun\n") {
		t.Fatal("stream transport")
	}
}

func TestDisplayConfigTransport(t *testing.T) {
	tcp := DisplayConfig(443, "tcp")
	if protoLine(tcp) != "proto tcp" || exitLines(tcp) != 0 || !strings.Contains(tcp, "port 443\n") {
		t.Fatalf("display tcp: %q", tcp)
	}
	udp := DisplayConfig(443, "udp")
	if protoLine(udp) != "proto udp" || exitLines(udp) != 1 {
		t.Fatalf("display udp: %q", udp)
	}
}
