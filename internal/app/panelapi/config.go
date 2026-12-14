package panelapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/nodeendpoint"
	"apadana.local/apadana/internal/panel/panelsettings"
)

const maxConfigBytes = 64 << 10

var (
	ErrConfig      = errors.New("invalid panel API configuration")
	ErrDenied      = errors.New("panel API role requires a non-root account")
	ErrUnsupported = errors.New("panel API platform is unsupported")
	ErrStorage     = errors.New("panel API database is unavailable or unprepared")
	ErrRuntime     = errors.New("panel API runtime unavailable")
)

type Config struct {
	SubscriptionPort   int      `json:"subscription_port,omitempty"`
	SchemaVersion      int      `json:"schema_version"`
	NodeID             string   `json:"node_id"`
	InterfaceID        string   `json:"interface_id"`
	Origin             string   `json:"origin"`
	ListenAddress      string   `json:"listen_address"`
	TLSCertificateFile string   `json:"tls_certificate_file"`
	TLSPrivateKeyFile  string   `json:"tls_private_key_file"`
	Postgres           PGConfig `json:"postgres"`
	LocalNodeSocket    string   `json:"local_node_socket"`
	RuntimeDirectory   string   `json:"runtime_directory"`
	SecretKeyringFile  string   `json:"secret_keyring_file"`
}
type PGConfig struct {
	SocketDirectory string `json:"socket_directory"`
	Database        string `json:"database"`
	User            string `json:"user"`
	MaxConns        int32  `json:"max_conns"`
}

func (Config) Format(s fmt.State, _ rune)   { _, _ = io.WriteString(s, "panelapi.Config[redacted]") }
func (Config) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }
func ascii(s string, max int) bool {
	if len(s) < 1 || len(s) > max {
		return false
	}
	for i := range len(s) {
		if s[i] < 33 || s[i] > 126 {
			return false
		}
	}
	return true
}
func absolute(s string, max int) bool {
	return ascii(s, max) && len(s) > 1 && path.IsAbs(s) && path.Clean(s) == s && !strings.Contains(s, "\\")
}
func pgName(s string) bool {
	if len(s) < 1 || len(s) > 63 {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-') {
			return false
		}
	}
	return true
}
func pgSocket(s string) bool {
	if !absolute(s, 4096) {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-' || b == '.' || b == '/') {
			return false
		}
	}
	return true
}
func originHost(s string) (string, bool) {
	if !ascii(s, 320) {
		return "", false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.String() != s {
		return "", false
	}
	h := u.Hostname()
	if h == "" || strings.ContainsAny(h, "%\\") || strings.HasSuffix(u.Host, ":") {
		return "", false
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if ip.Zone() != "" || ip.String() != h || ip.Is6() != strings.HasPrefix(u.Host, "[") {
			return "", false
		}
	} else {
		if len(h) > 253 {
			return "", false
		}
		for _, label := range strings.Split(h, ".") {
			if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return "", false
			}
			for i := range len(label) {
				b := label[i]
				if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-') {
					return "", false
				}
			}
		}
	}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 || u.Scheme == "https" && n == 443 || u.Scheme == "http" && n == 80 || strconv.FormatUint(n, 10) != p {
			return "", false
		}
	}
	return h, true
}
func validated(in Config) (Config, error) {
	c := in
	if c.Postgres.MaxConns == 0 {
		c.Postgres.MaxConns = 8
	}
	if c.SchemaVersion != 2 || !command.ValidID(c.NodeID) || !command.ValidID(c.InterfaceID) || c.Postgres.MaxConns < 1 || c.Postgres.MaxConns > 16 || !pgSocket(c.Postgres.SocketDirectory) || !pgName(c.Postgres.Database) || !pgName(c.Postgres.User) {
		return Config{}, ErrConfig
	}
	if _, ok := originHost(c.Origin); !ok {
		return Config{}, ErrConfig
	}
	addr, err := netip.ParseAddrPort(c.ListenAddress)
	if err != nil || addr.String() != c.ListenAddress || addr.Addr().Zone() != "" || addr.Port() < 1024 || addr.Port() == nodeendpoint.Port || addr.Addr().IsMulticast() {
		return Config{}, ErrConfig
	}
	if c.SubscriptionPort != 0 && !panelsettings.ValidDedicatedSubscriptionPort(c.SubscriptionPort, int(addr.Port()), 0) {
		return Config{}, ErrConfig
	}
	for _, p := range []string{c.RuntimeDirectory, c.SecretKeyringFile} {
		if !absolute(p, 4096) {
			return Config{}, ErrConfig
		}
	}
	if !absolute(c.LocalNodeSocket, 100) {
		return Config{}, ErrConfig
	}
	if strings.HasPrefix(c.Origin, "https://") {
		if !absolute(c.TLSCertificateFile, 4096) || !absolute(c.TLSPrivateKeyFile, 4096) || c.TLSCertificateFile == c.TLSPrivateKeyFile {
			return Config{}, ErrConfig
		}
	} else if c.TLSCertificateFile != "" || c.TLSPrivateKeyFile != "" {
		return Config{}, ErrConfig
	}
	return c, nil
}

func strictJSON(raw []byte, max int) bool {
	if len(raw) < 1 || len(raw) > max || !utf8.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	budget := 4096
	var value func(int) bool
	value = func(depth int) bool {
		budget--
		if budget < 0 || depth > 12 {
			return false
		}
		t, err := d.Token()
		if err != nil || t == nil {
			return false
		}
		if delim, ok := t.(json.Delim); ok {
			switch delim {
			case '{':
				seen := map[string]bool{}
				for d.More() {
					k, e := d.Token()
					s, ok := k.(string)
					if e != nil || !ok || seen[s] {
						return false
					}
					seen[s] = true
					if !value(depth + 1) {
						return false
					}
				}
				end, e := d.Token()
				return e == nil && end == json.Delim('}')
			case '[':
				for d.More() {
					if !value(depth + 1) {
						return false
					}
				}
				end, e := d.Token()
				return e == nil && end == json.Delim(']')
			default:
				return false
			}
		}
		return true
	}
	if !value(0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}
func exactKeys(raw []byte, names ...string) bool {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || len(m) != len(names) {
		return false
	}
	for _, n := range names {
		v, ok := m[n]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return false
		}
	}
	return true
}
func parseConfig(raw []byte) (Config, error) {
	if !strictJSON(raw, maxConfigBytes) {
		return Config{}, ErrConfig
	}
	var object map[string]json.RawMessage
	_ = json.Unmarshal(raw, &object)
	fields := []string{"schema_version", "node_id", "interface_id", "origin", "listen_address", "postgres", "local_node_socket", "runtime_directory", "secret_keyring_file"}
	if _, ok := object["subscription_port"]; ok {
		fields = append(fields, "subscription_port")
	}
	_, hasCert := object["tls_certificate_file"]
	_, hasKey := object["tls_private_key_file"]
	if hasCert != hasKey {
		return Config{}, ErrConfig
	}
	if hasCert {
		fields = append(fields, "tls_certificate_file", "tls_private_key_file")
	}

	if !exactKeys(raw, fields...) && !(exactKeys(raw, append(fields, "managed_policies")...) && string(object["managed_policies"]) == "true") {
		return Config{}, ErrConfig
	}
	if !exactKeys(object["postgres"], "socket_directory", "database", "user", "max_conns") {
		return Config{}, ErrConfig
	}

	type plain struct {
		Config
		ManagedPolicies *bool `json:"managed_policies,omitempty"`
	}
	var c plain
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil {
		return Config{}, ErrConfig
	}
	return validated(c.Config)
}
