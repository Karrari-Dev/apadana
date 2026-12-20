package clientprofile

import (
	"strings"
	"testing"
)

func TestValidateTemplate(t *testing.T) {
	if err := ValidateTemplate(""); err != nil {
		t.Fatalf("empty template failed: %v", err)
	}
	if err := ValidateTemplate("Apadana-{node}-{username}"); err != nil {
		t.Fatalf("valid template failed: %v", err)
	}
	if err := ValidateTemplate(strings.Repeat("a", MaxTemplateLength)); err != nil {
		t.Fatalf("max length template failed: %v", err)
	}
	if err := ValidateTemplate(strings.Repeat("a", MaxTemplateLength+1)); err == nil {
		t.Fatal("expected error for over-length template")
	}
	for _, bad := range []string{"a\nb", "a\rb", "a\x00b", "a\tb"} {
		if err := ValidateTemplate(bad); err == nil {
			t.Fatalf("expected error for control char in %q", bad)
		}
	}
}

func TestRenderOpenVPN(t *testing.T) {
	cases := []struct {
		tpl, user, node, want string
	}{
		{"", "ali", "Germany", "ali.ovpn"},
		{"   ", "ali", "Germany", "ali.ovpn"},
		{"Apadana-VIP", "ali", "Germany", "Apadana-VIP.ovpn"},
		{"Apadana-{node}-{username}", "ali", "Germany", "Apadana-Germany-ali.ovpn"},
		{"Apadana-{NODE}-{USERNAME}", "ali", "Germany", "Apadana-Germany-ali.ovpn"},
		{"Apadana-{node}-{username}", "ali", "", "Apadana-ali.ovpn"},
		{"Apadana-{username}.ovpn", "ali", "Main", "Apadana-ali.ovpn"},
		{"Apadana-{username}.OVPN.ovpn", "ali", "Main", "Apadana-ali.ovpn"},
		{"../evil/path:name*?<>|", "ali", "Main", "evil-path-name.ovpn"},
		{"///:::***", "ali", "Main", "ali.ovpn"},
		{"///:::***", "", "", "apadana.ovpn"},
		{strings.Repeat("x", 90), "ali", "Main", strings.Repeat("x", MaxTemplateLength) + ".ovpn"},
	}
	for _, tc := range cases {
		if got := RenderOpenVPN(tc.tpl, tc.user, tc.node); got != tc.want {
			t.Errorf("RenderOpenVPN(%q, %q, %q) = %q, want %q", tc.tpl, tc.user, tc.node, got, tc.want)
		}
	}
}

func TestRenderWireGuard(t *testing.T) {
	cases := []struct {
		tpl, user, node string
		index, total    int
		want            string
	}{
		{"", "ali", "Germany", 1, 1, "ali.conf"},
		{"", "ali", "Germany", 1, 3, "ali.conf"},
		{"", "ali", "Germany", 2, 3, "ali-2.conf"},
		{"", "ali", "Germany", 3, 3, "ali-3.conf"},
		{"Apadana-VIP", "ali", "Germany", 1, 1, "Apadana-VIP.conf"},
		{"Apadana-{username}", "ali", "Germany", 1, 1, "Apadana-ali.conf"},
		{"Apadana-{node}-{username}", "ali", "Germany 1", 1, 1, "Apadana-Germany-1-ali.conf"},
		{"Apadana-{node}-{username}", "ali", "", 1, 1, "Apadana-ali.conf"},
		{"Apadana-{username}.conf", "ali", "Main", 1, 1, "Apadana-ali.conf"},
		{"Apadana-{username}.CONF", "ali", "Main", 2, 3, "Apadana-ali-2.conf"},
		{"Apadana-{username}", "ali", "Main", 1, 3, "Apadana-ali-1.conf"},
		{"Apadana-{username}", "ali", "Main", 2, 3, "Apadana-ali-2.conf"},
		{"سرور آلمان {username}", "ali", "Main", 1, 1, "ali.conf"},
		{"!!!@@@", "ali", "Main", 1, 1, "ali.conf"},
		{"!!!@@@", "!!!", "Main", 1, 1, "apadana.conf"},
		{strings.Repeat("a", 50), "ali", "Main", 1, 1, strings.Repeat("a", wireGuardMaxBase) + ".conf"},
		{strings.Repeat("a", 50), "ali", "Main", 2, 4, strings.Repeat("a", wireGuardMaxBase) + "-2.conf"},
	}
	for _, tc := range cases {
		if got := RenderWireGuard(tc.tpl, tc.user, tc.node, tc.index, tc.total); got != tc.want {
			t.Errorf("RenderWireGuard(%q, %q, %q, %d, %d) = %q, want %q", tc.tpl, tc.user, tc.node, tc.index, tc.total, got, tc.want)
		}
	}
}

func TestAppendOpenVPNTransport(t *testing.T) {
	if got := AppendOpenVPNTransport("ali-de.ovpn", "udp"); got != "ali-de-udp.ovpn" {
		t.Fatalf("got %q", got)
	}
	if got := AppendOpenVPNTransport("ali-de.ovpn", "tcp"); got != "ali-de-tcp.ovpn" {
		t.Fatalf("got %q", got)
	}
	if got := AppendOpenVPNTransport("ali-de.ovpn", ""); got != "ali-de.ovpn" {
		t.Fatalf("got %q", got)
	}
}
