package localnode

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"apadana.local/apadana"
)

func configFixture(t *testing.T) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"schema_version": 2, "node_id": "22222222-2222-4222-8222-222222222222", "api_uid": 12345, "api_gid": 12345, "socket_path": "/run/apadana/local-node.sock", "journal_directory": "/var/lib/apadana/local-node", "namespace_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "interfaces": []any{map[string]any{"id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "name": "apdt0", "public_key": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), "pool": "10.41.0.0/24", "server_address": "10.41.0.1"}}})
	if err != nil {
		t.Fatal("synthetic config encoding")
	}
	return b
}
func TestConfigStrictRoundTripAndDetachedCopies(t *testing.T) {
	raw := configFixture(t)
	cfg, err := parseConfig(raw)
	if err != nil {
		t.Fatal("valid pretty/config field order rejected")
	}
	if Version != apadana.ReleaseVersion() || cfg.SchemaVersion != 2 || len(cfg.Interfaces) != 1 {
		t.Fatal("config metadata mismatch")
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal("public config schema encode")
	}
	if decoded, err := parseConfig(encoded); err != nil || decoded.NodeID != cfg.NodeID || decoded.APIUID != cfg.APIUID || decoded.APIGID != cfg.APIGID || decoded.SocketPath != cfg.SocketPath || decoded.JournalDirectory != cfg.JournalDirectory || decoded.NamespaceID != cfg.NamespaceID || len(decoded.Interfaces) != 1 || decoded.Interfaces[0] != cfg.Interfaces[0] {
		t.Fatal("public config schema roundtrip")
	}
	copy, err := validated(cfg)
	if err != nil {
		t.Fatal("validated config")
	}
	cfg.Interfaces[0].Name = "changed"
	if copy.config.Interfaces[0].Name != "apdt0" {
		t.Fatal("trusted config retains mutable input slices")
	}
	clear(raw)
	if copy.config.NodeID == "" {
		t.Fatal("trusted config retained input bytes")
	}
}
func TestConfigRejectsMalformedAndPrivateInputs(t *testing.T) {
	valid := configFixture(t)
	for _, replacement := range [][]byte{[]byte(`"api_gid":null`), []byte(`"api_gid":-1`), []byte(`"api_gid":1.0`)} {
		raw := bytes.Replace(valid, []byte(`"api_gid":12345`), replacement, 1)
		if _, err := parseConfig(raw); err != ErrConfig {
			t.Fatal("noninteger/null required UID metadata admitted")
		}
	}
	if _, err := parseConfig(bytes.Replace(valid, []byte("apdt0"), []byte{0xff}, 1)); err != ErrConfig {
		t.Fatal("invalid UTF8 config admitted")
	}
	for name, raw := range map[string][]byte{"nil": nil, "null": []byte("null"), "array": []byte("[]"), "oversize": bytes.Repeat([]byte(" "), 65537), "trailing": append(bytes.Clone(valid), []byte("{}")...), "duplicate-root": append([]byte(`{"schema_version":2,`), valid[1:]...), "unknown": append([]byte(`{"private_key":"DO-NOT-ECHO",`), valid[1:]...), "case-fold": bytes.Replace(valid, []byte(`"api_uid"`), []byte(`"API_UID"`), 1), "duplicate-nested": bytes.Replace(valid, []byte(`"name":"apdt0"`), []byte(`"name":"apdt0","name":"apdt0"`), 1), "private-interface": bytes.Replace(valid, []byte(`"name":"apdt0"`), []byte(`"name":"apdt0","private_key":"DO-NOT-ECHO"`), 1), "missing-gid": bytes.Replace(valid, []byte(`"api_gid":12345,`), nil, 1)} {
		t.Run(name, func(t *testing.T) {
			cfg, err := parseConfig(raw)
			if err != ErrConfig || cfg.NodeID != "" || strings.Contains(err.Error(), "DO-NOT-ECHO") {
				t.Fatal("invalid config accepted or leaked")
			}
		})
	}
}
func TestConfigRejectsInvalidSemanticFields(t *testing.T) {
	for _, name := range []string{"schema", "node", "uid-zero", "uid-max", "gid-max", "socket-relative", "socket-clean", "socket-long", "journal-relative", "interface-zero", "interface-many", "interface-name", "interface-key", "interface-key-base64", "interface-pool", "interface-server", "interface-id", "namespace", "duplicate-name", "overlap-pool"} {
		t.Run(name, func(t *testing.T) {
			cfg, err := parseConfig(configFixture(t))
			if err != nil {
				t.Fatal("fixture")
			}
			switch name {
			case "schema":
				cfg.SchemaVersion = 1
			case "node":
				cfg.NodeID = "invalid"
			case "uid-zero":
				cfg.APIUID = 0
			case "uid-max":
				cfg.APIUID = ^uint32(0)
			case "gid-max":
				cfg.APIGID = ^uint32(0)
			case "socket-relative":
				cfg.SocketPath = "relative"
			case "socket-clean":
				cfg.SocketPath = "/run/../run/socket"
			case "socket-long":
				cfg.SocketPath = "/run/" + strings.Repeat("a", 100)
			case "journal-relative":
				cfg.JournalDirectory = "relative"
			case "interface-zero":
				cfg.Interfaces = nil
			case "interface-many":
				for len(cfg.Interfaces) < 65 {
					cfg.Interfaces = append(cfg.Interfaces, cfg.Interfaces[0])
				}
			case "interface-name":
				cfg.Interfaces[0].Name = "../wg0"
			case "interface-key":
				cfg.Interfaces[0].PublicKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
			case "interface-key-base64":
				cfg.Interfaces[0].PublicKey = "invalid"
			case "interface-pool":
				cfg.Interfaces[0].Pool = "10.41.0.2/31"
			case "interface-server":
				cfg.Interfaces[0].ServerAddress = "10.42.0.1"
			case "interface-id":
				cfg.Interfaces[0].ID = "invalid"
			case "namespace":
				cfg.NamespaceID = "invalid"
			case "duplicate-name":
				next := cfg.Interfaces[0]
				next.ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
				next.Pool = "10.42.0.0/24"
				next.ServerAddress = "10.42.0.1"
				cfg.Interfaces = append(cfg.Interfaces, next)
			case "overlap-pool":
				next := cfg.Interfaces[0]
				next.ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
				next.Name = "apdt1"
				cfg.Interfaces = append(cfg.Interfaces, next)
			}
			if _, err := validated(cfg); err != ErrConfig {
				t.Fatal("unsafe config semantics accepted")
			}
		})
	}
}
func TestConfigRedactedFormattingAndRunContext(t *testing.T) {
	cfg, err := parseConfig(configFixture(t))
	if err != nil {
		t.Fatal("config")
	}
	for _, v := range []any{cfg, &cfg, cfg.Interfaces[0], &cfg.Interfaces[0]} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
			if out := fmt.Sprintf(verb, v); !strings.Contains(out, "[redacted]") || strings.Contains(out, "apdt0") || strings.Contains(out, cfg.NodeID) {
				t.Fatal("config formatter leaks")
			}
		}
	}
	if err := Run(nil, cfg); err != ErrConfig {
		t.Fatal("nil Run context")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Run(ctx, cfg); !errors.Is(err, context.Canceled) {
		t.Fatal("Run lost canceled context")
	}
	if err := Run(context.Background(), Config{}); err != ErrConfig {
		t.Fatal("invalid Run config")
	}
	if runtime.GOOS != "linux" {
		if _, err := Load("/private/config.json"); err != ErrUnsupported {
			t.Fatal("unsupported loader admitted")
		}
		if err := Run(context.Background(), cfg); err != ErrUnsupported {
			t.Fatal("unsupported role admitted")
		}
	}
}
