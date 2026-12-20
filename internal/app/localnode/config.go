package localnode

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path"
	"strings"
	"unicode/utf8"

	"apadana.local/apadana"
	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/platform/wgnative"
)

var Version = apadana.ReleaseVersion()
const maxConfigBytes = 64 << 10

var (
	ErrConfig      = errors.New("invalid local-node configuration")
	ErrDenied      = errors.New("local-node role requires root")
	ErrUnsupported = errors.New("local-node platform is unsupported")
	ErrInterface   = errors.New("local-node requires a provisioned WireGuard interface")
	ErrRuntime     = errors.New("local-node runtime unavailable")
)

type Config struct {
	SchemaVersion                int
	NodeID                       string
	APIUID, APIGID               uint32
	SocketPath, JournalDirectory string
	PolicyDirectory              string
	NamespaceID                  string
	Interfaces                   []InterfaceConfig
}
type InterfaceConfig struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	PublicKey     string `json:"public_key"`
	Pool          string `json:"pool"`
	ServerAddress string `json:"server_address"`
}
type configWire struct {
	SchemaVersion    int               `json:"schema_version"`
	NodeID           string            `json:"node_id"`
	APIUID           uint32            `json:"api_uid"`
	APIGID           uint32            `json:"api_gid"`
	SocketPath       string            `json:"socket_path"`
	JournalDirectory string            `json:"journal_directory"`
	NamespaceID      string            `json:"namespace_id"`
	Interfaces       []InterfaceConfig `json:"interfaces"`
	PolicyDirectory  string            `json:"policy_directory,omitempty"`
}
type validatedConfig struct {
	config     Config
	interfaces []wireguardexec.OwnedInterface
}

func (Config) String() string                        { return "localnode.Config[redacted]" }
func (v Config) GoString() string                    { return v.String() }
func (v Config) Format(s fmt.State, _ rune)          { _, _ = io.WriteString(s, v.String()) }
func (InterfaceConfig) String() string               { return "localnode.InterfaceConfig[redacted]" }
func (v InterfaceConfig) GoString() string           { return v.String() }
func (v InterfaceConfig) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, v.String()) }

func (c Config) MarshalJSON() ([]byte, error) {
	return json.Marshal(configWire{c.SchemaVersion, c.NodeID, c.APIUID, c.APIGID, c.SocketPath, c.JournalDirectory, c.NamespaceID, c.Interfaces, c.PolicyDirectory})
}

func cleanAbsolutePath(p string, limit int) bool {
	return len(p) > 1 && len(p) <= limit && path.IsAbs(p) && path.Clean(p) == p && strings.IndexByte(p, 0) < 0 && !strings.Contains(p, "\\")
}
func publicKey(raw string) ([32]byte, bool) {
	var key [32]byte
	if len(raw) != 44 {
		return key, false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != raw {
		return key, false
	}
	copy(key[:], b)
	return key, key != ([32]byte{})
}
func validated(in Config) (validatedConfig, error) {
	c := in
	c.Interfaces = append([]InterfaceConfig(nil), in.Interfaces...)
	if c.SchemaVersion != 2 || c.APIUID == 0 || c.APIUID == ^uint32(0) || c.APIGID == ^uint32(0) || !cleanAbsolutePath(c.SocketPath, 100) || !cleanAbsolutePath(c.JournalDirectory, 4096) || c.SocketPath == c.JournalDirectory || len(c.Interfaces) < 1 || len(c.Interfaces) > 64 {
		return validatedConfig{}, ErrConfig
	}
	if c.PolicyDirectory != "" && (!cleanAbsolutePath(c.PolicyDirectory, 4000) || c.PolicyDirectory == c.JournalDirectory || c.PolicyDirectory == path.Dir(c.SocketPath) || strings.HasPrefix(c.PolicyDirectory, c.JournalDirectory+"/") || strings.HasPrefix(c.JournalDirectory, c.PolicyDirectory+"/")) {
		return validatedConfig{}, ErrConfig
	}
	owned := make([]wireguardexec.OwnedInterface, len(c.Interfaces))
	for i, v := range c.Interfaces {
		key, ok := publicKey(v.PublicKey)
		if !ok {
			return validatedConfig{}, ErrConfig
		}
		pool, err := netip.ParsePrefix(v.Pool)
		if err != nil || pool.String() != v.Pool {
			return validatedConfig{}, ErrConfig
		}
		server, err := netip.ParseAddr(v.ServerAddress)
		if err != nil || server.String() != v.ServerAddress {
			return validatedConfig{}, ErrConfig
		}
		owned[i] = wireguardexec.OwnedInterface{ID: v.ID, NamespaceID: c.NamespaceID, Native: wgnative.Interface{Name: v.Name, Index: i + 1, PublicKey: key}, Pool: pool, ServerAddress: server}
	}

	if _, err := wireguardexec.NewStaticResolver(c.NodeID, c.NamespaceID, owned); err != nil {
		return validatedConfig{}, ErrConfig
	}
	return validatedConfig{config: c, interfaces: owned}, nil
}

func exactConfigObject(raw []byte, fields []string) bool {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || len(object) != len(fields) {
		return false
	}
	for _, f := range fields {
		v, ok := object[f]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return false
		}
	}
	return true
}
func parseConfig(raw []byte) (Config, error) {
	if len(raw) == 0 || len(raw) > maxConfigBytes || !utf8.Valid(raw) {
		return Config{}, ErrConfig
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	remaining := 4096
	if !uniqueJSONValue(d, 0, &remaining) {
		return Config{}, ErrConfig
	}
	if _, err := d.Token(); err != io.EOF {
		return Config{}, ErrConfig
	}
	fields := []string{"schema_version", "node_id", "api_uid", "api_gid", "socket_path", "journal_directory", "namespace_id", "interfaces"}
	if !exactConfigObject(raw, fields) && !exactConfigObject(raw, append(fields, "policy_directory")) {
		return Config{}, ErrConfig
	}
	var outer map[string]json.RawMessage
	_ = json.Unmarshal(raw, &outer)
	var interfaces []json.RawMessage
	if json.Unmarshal(outer["interfaces"], &interfaces) != nil || len(interfaces) < 1 || len(interfaces) > 64 {
		return Config{}, ErrConfig
	}
	for _, v := range interfaces {
		if !exactConfigObject(v, []string{"id", "name", "public_key", "pool", "server_address"}) {
			return Config{}, ErrConfig
		}
	}
	var w configWire
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&w) != nil {
		return Config{}, ErrConfig
	}
	c := Config{SchemaVersion: w.SchemaVersion, NodeID: w.NodeID, APIUID: w.APIUID, APIGID: w.APIGID, SocketPath: w.SocketPath, JournalDirectory: w.JournalDirectory, PolicyDirectory: w.PolicyDirectory, NamespaceID: w.NamespaceID, Interfaces: w.Interfaces}
	v, err := validated(c)
	if err != nil {
		return Config{}, ErrConfig
	}
	return v.config, nil
}

func uniqueJSONValue(d *json.Decoder, depth int, remaining *int) bool {
	*remaining--
	if depth > 8 || *remaining < 0 {
		return false
	}
	token, err := d.Token()
	if err != nil {
		return false
	}
	delim, complex := token.(json.Delim)
	if !complex {
		return true
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return false
			}
			name, ok := key.(string)
			if !ok || seen[name] || len(seen) >= 128 {
				return false
			}
			seen[name] = true
			if !uniqueJSONValue(d, depth+1, remaining) {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim('}')
	case '[':
		count := 0
		for d.More() {
			count++
			if count > 128 || !uniqueJSONValue(d, depth+1, remaining) {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim(']')
	default:
		return false
	}
}
