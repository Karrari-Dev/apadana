package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const testNode = "11111111-1111-4111-8111-111111111111"
const testInterface = "22222222-2222-4222-8222-222222222222"

func configFixture() map[string]any {
	return map[string]any{
		"schema_version": 2, "node_id": testNode, "interface_id": testInterface,
		"origin": "https://api.example.test:8443", "listen_address": "127.0.0.1:8443",
		"tls_certificate_file": "/var/lib/apadana-api/cert.pem", "tls_private_key_file": "/var/lib/apadana-api/tls-key.pem",
		"postgres":          map[string]any{"socket_directory": "/run/postgresql", "database": "apadana_go_test", "user": "apadana_test", "max_conns": 0},
		"local_node_socket": "/run/apadana/local.sock", "runtime_directory": "/var/lib/apadana-api/runtime",
		"secret_keyring_file": "/var/lib/apadana-api/protocol-keys.json",
	}
}
func configBytes(t *testing.T, object map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(object)
	if err != nil {
		t.Fatal("cannot encode synthetic config")
	}
	return raw
}

func TestPanelConfigStrictShapeAndBudgets(t *testing.T) {
	base := configFixture()
	raw := configBytes(t, base)
	c, err := parseConfig(raw)
	if err != nil || c.Postgres.MaxConns != 8 || c.NodeID != testNode || c.InterfaceID != testInterface {
		t.Fatal("valid config/default sole pool budget rejected")
	}
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"unknown", func(m map[string]any) { m["password"] = "unused" }},
		{"wrong-case", func(m map[string]any) { m["Node_id"] = m["node_id"]; delete(m, "node_id") }},
		{"missing", func(m map[string]any) { delete(m, "origin") }},
		{"null", func(m map[string]any) { m["postgres"] = nil }},
		{"schema", func(m map[string]any) { m["schema_version"] = 1 }},
		{"node", func(m map[string]any) { m["node_id"] = "00000000-0000-0000-0000-000000000000" }},
		{"iface", func(m map[string]any) { m["interface_id"] = "" }},
		{"plain-http", func(m map[string]any) { m["origin"] = "http://api.example.test" }},
		{"origin-query", func(m map[string]any) { m["origin"] = "https://api.example.test?x=1" }},
		{"origin-uppercase", func(m map[string]any) { m["origin"] = "https://API.example.test" }},
		{"listen-dns", func(m map[string]any) { m["listen_address"] = "api.example.test:8443" }},
		{"listen-root-port", func(m map[string]any) { m["listen_address"] = "127.0.0.1:443" }},
		{"listen-zone", func(m map[string]any) { m["listen_address"] = "[fe80::1%eth0]:8443" }},
		{"relative-file", func(m map[string]any) { m["tls_private_key_file"] = "keys.pem" }},
		{"dot-path", func(m map[string]any) { m["tls_private_key_file"] = "/var/lib/../tls.pem" }},
		{"socket-overlong", func(m map[string]any) { m["local_node_socket"] = "/" + strings.Repeat("s", 101) }},
		{"same-tls-files", func(m map[string]any) { m["tls_private_key_file"] = m["tls_certificate_file"] }},
		{"pg-tcp", func(m map[string]any) { m["postgres"].(map[string]any)["socket_directory"] = "127.0.0.1" }},
		{"pg-dsn-injection", func(m map[string]any) { m["postgres"].(map[string]any)["socket_directory"] = "/run/pg user=foreign" }},
		{"pg-password", func(m map[string]any) { m["postgres"].(map[string]any)["password"] = "unused" }},
		{"pool-limit", func(m map[string]any) { m["postgres"].(map[string]any)["max_conns"] = 17 }},
		{"pool-negative", func(m map[string]any) { m["postgres"].(map[string]any)["max_conns"] = -1 }},
		{"pg-user-injection", func(m map[string]any) {
			m["postgres"].(map[string]any)["user"] = "apadana options=-csearch_path=foreign"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := configFixture()
			tc.edit(m)
			if got, err := parseConfig(configBytes(t, m)); err != ErrConfig || got.NodeID != "" {
				t.Fatal("invalid config accepted or returned partial state")
			}
		})
	}
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"duplicate-root", bytes.Replace(raw, []byte(`"schema_version":2`), []byte(`"schema_version":2,"schema_version":2`), 1)},
		{"duplicate-nested", bytes.Replace(raw, []byte(`"max_conns":0`), []byte(`"max_conns":0,"max_conns":0`), 1)},
		{"trailing-object", append(append([]byte(nil), raw...), []byte(` {}`)...)},
		{"too-large", bytes.Repeat([]byte(" "), maxConfigBytes+1)},
		{"invalid-utf8", []byte{0xff}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseConfig(tc.raw); err != ErrConfig {
				t.Fatal("ambiguous/bounded JSON accepted")
			}
		})
	}
	for _, value := range []any{c, &c} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
			if strings.Contains(fmt.Sprintf(verb, value), "SYNTHETIC") {
				t.Fatal("configuration fmt exposed private configuration")
			}
		}
		b, err := json.Marshal(value)
		if err != nil || string(b) != `"[redacted]"` {
			t.Fatal("implicit config JSON exposed private configuration")
		}
	}
}

func TestPanelRunRejectsBeforeAnyIO(t *testing.T) {
	if err := Run(nil, Config{}); err != ErrConfig {
		t.Fatal("nil context accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Run(ctx, Config{}); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled run reached platform/files/database")
	}
}

func TestPanelConfigFreshHTTPInstallWithDedicatedSubscriptionPort(t *testing.T) {
	fixture := configFixture()
	fixture["origin"] = "http://192.0.2.1:8443"
	fixture["tls_certificate_file"] = ""
	fixture["tls_private_key_file"] = ""
	fixture["subscription_port"] = 2099
	got, err := parseConfig(configBytes(t, fixture))
	if err != nil || got.SubscriptionPort != 2099 {
		t.Fatal("installer's dedicated subscription port was rejected")
	}
	for _, invalid := range []any{nil, "2099", 8443, 8000, 65536} {
		fixture["subscription_port"] = invalid
		if _, err := parseConfig(configBytes(t, fixture)); !errors.Is(err, ErrConfig) {
			t.Errorf("invalid subscription port accepted: %v", invalid)
		}
	}
}
