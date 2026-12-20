package install

import (
	"bytes"
	"context"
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

	"apadana.local/apadana"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/nodeendpoint"
	"apadana.local/apadana/internal/panel/panelsettings"
	"apadana.local/apadana/internal/protocols/wireguard"
)

var Version = apadana.ReleaseVersion()
const maxInputBytes = 96 << 10

var (
	ErrInvalid     = errors.New("install: invalid input")
	ErrDenied      = errors.New("install: denied")
	ErrUnsupported = errors.New("install: unsupported platform or operation")
	ErrDependency  = errors.New("install: required dependency unavailable")
	ErrConflict    = errors.New("install: unknown existing resource")
	ErrDrift       = errors.New("install: owned resource changed")
	ErrStorage     = errors.New("install: storage failure")
	ErrNetwork     = errors.New("install: network provisioning unavailable")
	ErrPartial     = errors.New("install: incomplete operation requires recovery")
	ErrBusy        = errors.New("install: another operation is active")
)

type RoutingMode string

const (
	RoutingRouted     RoutingMode = "routed"
	RoutingMasquerade RoutingMode = "masquerade"
)

type WireGuardSpec struct {
	Pool            netip.Prefix `json:"pool"`
	ServerAddress   netip.Addr   `json:"server_address"`
	ListenPort      uint16       `json:"listen_port"`
	Endpoint        string       `json:"endpoint"`
	DNS             []netip.Addr `json:"dns"`
	EgressInterface string       `json:"egress_interface"`
	Routing         RoutingMode  `json:"routing"`
}
type Request struct {
	SubscriptionPort   uint16         `json:"subscription_port,omitempty"`
	OperationID        string         `json:"operation_id"`
	Origin             string         `json:"origin"`
	ListenAddress      netip.AddrPort `json:"listen_address"`
	SetupTokenHash     string         `json:"setup_token_hash"`
	TLSCertificateFile string         `json:"tls_certificate_file"`
	TLSPrivateKeyFile  string         `json:"tls_private_key_file"`
	ReleaseProofFile   string         `json:"release_proof_file"`
	WireGuard          WireGuardSpec  `json:"wireguard"`
}
type Result struct {
	State                         string
	ReceiptRevision               int64
	Completed, Unchanged, Blocked int
}
type Plan struct {
	request Request
	digest  [32]byte
	files   []inputFile
}
type inputFile struct {
	path string
	data []byte
	hash [32]byte
}

func (Request) Format(s fmt.State, _ rune)   { _, _ = io.WriteString(s, "install.Request[redacted]") }
func (Request) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }
func (Plan) Format(s fmt.State, _ rune)      { _, _ = io.WriteString(s, "install.Plan[redacted]") }
func (Plan) MarshalJSON() ([]byte, error)    { return []byte(`"[redacted]"`), nil }
func (Result) Format(s fmt.State, _ rune)    { _, _ = io.WriteString(s, "install.Result[redacted]") }
func (Result) MarshalJSON() ([]byte, error)  { return []byte(`"[redacted]"`), nil }

type requestWire Request

func validPath(p string) bool {
	if len(p) < 2 || len(p) > 4096 || !path.IsAbs(p) || path.Clean(p) != p {
		return false
	}
	for _, r := range p {
		if r < 33 || r > 126 || r == '\\' {
			return false
		}
	}
	return true
}
func interfaceName(s string) bool {
	if len(s) < 1 || len(s) > 15 || s == "lo" || s[0] == '-' {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return s != "." && s != ".."
}
func canonicalOrigin(s string) bool {
	u, e := url.Parse(s)
	if e != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.String() != s || len(s) > 320 {
		return false
	}
	h := u.Hostname()
	if h == "" || strings.ContainsAny(h, "%\\") || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if ip, e := netip.ParseAddr(h); e == nil {
		if ip.String() != h || ip.Zone() != "" || ip.Is6() != strings.HasPrefix(u.Host, "[") {
			return false
		}
	} else {
		if len(h) > 253 {
			return false
		}
		for _, label := range strings.Split(h, ".") {
			if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return false
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return false
				}
			}
		}
	}
	if p := u.Port(); p != "" {
		n, e := strconv.ParseUint(p, 10, 16)
		if e != nil || n == 0 || (u.Scheme == "https" && n == 443) || (u.Scheme == "http" && n == 80) || strconv.FormatUint(n, 10) != p {
			return false
		}
	}
	return true
}
func validateRequest(in Request) (Request, error) {
	r := in
	r.WireGuard.DNS = append([]netip.Addr(nil), in.WireGuard.DNS...)
	if !command.ValidID(r.OperationID) || !canonicalOrigin(r.Origin) || !r.ListenAddress.IsValid() || r.ListenAddress.Addr().Zone() != "" || r.ListenAddress.Addr().IsMulticast() || r.ListenAddress.Port() < 1024 || r.ListenAddress.Port() == nodeendpoint.Port {
		return Request{}, ErrInvalid
	}
	if r.SubscriptionPort == 0 {
		r.SubscriptionPort = panelsettings.DefaultSubscriptionPort
	}
	if !panelsettings.ValidDedicatedSubscriptionPort(int(r.SubscriptionPort), int(r.ListenAddress.Port()), int(r.WireGuard.ListenPort)) {
		return Request{}, ErrInvalid
	}
	if len(r.SetupTokenHash) != 64 {
		return Request{}, ErrInvalid
	}
	for _, c := range r.SetupTokenHash {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return Request{}, ErrInvalid
		}
	}
	var paths []string
	if panelHTTPS(r) {
		paths = append(paths, r.TLSCertificateFile, r.TLSPrivateKeyFile)
	} else if r.TLSCertificateFile != "" || r.TLSPrivateKeyFile != "" {
		return Request{}, ErrInvalid
	}
	paths = append(paths, r.ReleaseProofFile)
	seen := map[string]bool{}
	for _, p := range paths {
		if !validPath(p) || seen[p] {
			return Request{}, ErrInvalid
		}
		seen[p] = true
	}
	w := r.WireGuard
	if !w.Pool.IsValid() || !w.Pool.Addr().Is4() || w.Pool.Masked() != w.Pool || w.Pool.Bits() < 16 || w.Pool.Bits() > 30 || !w.ServerAddress.Is4() || !w.ServerAddress.IsGlobalUnicast() || !w.Pool.Contains(w.ServerAddress) || w.ServerAddress == w.Pool.Addr() || w.ServerAddress == lastAddress(w.Pool) || w.ListenPort == 0 || !interfaceName(w.EgressInterface) || (w.Routing != RoutingRouted && w.Routing != RoutingMasquerade) || wireguard.ValidateEndpointDNS(w.Endpoint, w.DNS) != nil {
		return Request{}, ErrInvalid
	}
	return r, nil
}
func lastAddress(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	bits := 32 - p.Bits()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= (1 << bits) - 1
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func decodeStrict(raw []byte, limit int, dst any) error {
	return decodeStrictBudget(raw, limit, 4096, dst)
}

func decodeStrictBudget(raw []byte, limit, budget int, dst any) error {
	if len(raw) == 0 || len(raw) > limit || budget < 1 || !utf8.Valid(raw) {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value func(int) bool
	value = func(depth int) bool {
		budget--
		if depth > 12 || budget < 0 {
			return false
		}
		t, e := d.Token()
		if e != nil {
			return false
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return true
		}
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
			t, e = d.Token()
			return e == nil && t == json.Delim('}')
		case '[':
			for d.More() {
				if !value(depth + 1) {
					return false
				}
			}
			t, e = d.Token()
			return e == nil && t == json.Delim(']')
		}
		return false
	}
	if !value(0) {
		return ErrInvalid
	}
	if _, e := d.Token(); e != io.EOF {
		return ErrInvalid
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil {
		return ErrInvalid
	}
	return nil
}
func requiredObject(raw []byte, names ...string) bool {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || len(obj) != len(names) {
		return false
	}
	for _, name := range names {
		v, ok := obj[name]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return false
		}
	}
	return true
}
func parseRequest(raw []byte) (Request, error) {
	var outer map[string]json.RawMessage
	if len(raw) == 0 || len(raw) > maxInputBytes || json.Unmarshal(raw, &outer) != nil {
		return Request{}, ErrInvalid
	}
	names := []string{"operation_id", "origin", "listen_address", "setup_token_hash", "release_proof_file", "wireguard"}
	if _, supplied := outer["subscription_port"]; supplied {
		names = append(names, "subscription_port")
	}
	_, cert := outer["tls_certificate_file"]
	_, key := outer["tls_private_key_file"]
	if cert != key {
		return Request{}, ErrInvalid
	}
	if cert {
		names = append(names, "tls_certificate_file", "tls_private_key_file")
	}
	if !requiredObject(raw, names...) {
		return Request{}, ErrInvalid
	}
	if !requiredObject(outer["wireguard"], "pool", "server_address", "listen_port", "endpoint", "dns", "egress_interface", "routing") {
		return Request{}, ErrInvalid
	}
	var w requestWire
	if decodeStrict(raw, maxInputBytes, &w) != nil {
		return Request{}, ErrInvalid
	}
	return validateRequest(Request(w))
}

func panelHTTPS(r Request) bool { return strings.HasPrefix(r.Origin, "https://") }

type adminInput struct {
	Username string `json:"username"`
	Password string `json:"password"`
}
type releaseInput struct {
	SchemaVersion int    `json:"schema_version"`
	Version       string `json:"version"`
	BuildID       string `json:"build_id"`
	Commit        string `json:"commit"`
	SHA256        string `json:"sha256"`
}

func (adminInput) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "install.Admin[redacted]") }
func (releaseInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "install.Release[redacted]")
}
func checkContext(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalid
	}
	return ctx.Err()
}
