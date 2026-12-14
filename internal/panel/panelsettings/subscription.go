package panelsettings

import (
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"apadana.local/apadana/internal/domain/nodeendpoint"
)

func (s *Store) SetSubscription(port *int, path, address *string) (Values, error) {
	current := s.Read()
	nextPort, nextPath, nextAddress := current.SubPort, current.SubPath, current.SubAddress
	if port == nil && path == nil && address == nil {
		return Values{}, ErrInvalid
	}
	if port != nil {
		if *port == nodeendpoint.Port {
			return Values{}, detail(ErrInvalid, "TCP port 8000 is reserved for the node API")
		}
		if !validUIPort(*port) {
			return Values{}, detail(ErrInvalid, "subscription port is not allowed")
		}
		if *port == current.UIPort || *port == s.PendingPort() {
			return Values{}, PortUnavailable(*port, "is already in use by the panel")
		}
		if s.portRejected(*port) && *port != current.SubPort {
			return Values{}, portInUse(*port)
		}
		nextPort = *port
	}
	if path != nil {
		normalized, err := subscriptionPath(*path, current.PathPrefix)
		if err != nil {
			return Values{}, err
		}
		nextPath = normalized
	}
	if address != nil {
		normalized := normalizeHost(*address)
		if !validServerAddress(normalized) {
			return Values{}, ErrInvalid
		}
		nextAddress = normalized
	}
	if current.PathPrefix != "" && nextPath == current.PathPrefix {
		return Values{}, ErrInvalid
	}
	open := port != nil && (nextPort != current.SubPort || !current.SubReady)
	if open {
		s.mu.Lock()
		bind := s.subBind
		s.mu.Unlock()
		if bind == nil {
			return Values{}, PortUnavailable(nextPort, "cannot be checked before the listener is ready")
		}
		if err := bind(nextPort); err != nil {
			if errors.Is(err, ErrFixed) {
				return Values{}, err
			}
			return Values{}, portInUse(nextPort)
		}
	}
	return s.update(func(v *Values) {
		v.SubPort = nextPort
		v.SubPath = nextPath
		v.SubAddress = nextAddress
		if open {
			v.SubReady = true
			v.SubFailure = ""
		}
	})
}

func (s *Store) EnsureSubscription() error {
	current := s.Read()
	if current.SubPort == current.UIPort || current.SubPort == s.ListenPort() {
		s.mu.Lock()
		s.values.SubReady = true
		s.values.SubFailure = ""
		s.mu.Unlock()
		return nil
	}
	s.mu.Lock()
	bind := s.subBind
	s.mu.Unlock()
	err := PortUnavailable(current.SubPort, "cannot be opened before the listener is ready")
	if bind != nil {
		err = bind(current.SubPort)
	}
	s.mu.Lock()
	s.values.SubReady = err == nil
	s.values.SubFailure = ""
	var failure Detail
	if errors.As(err, &failure) {
		s.values.SubFailure = failure.Text
	}
	s.mu.Unlock()
	return err
}

func (s *Store) ExampleLink() string {
	_, raw := s.PublicLink("<token>")
	return raw
}

func (s *Store) PublicLink(token string) (string, string) {
	return s.ownerLink("/" + s.Read().SubPath + "/" + token)
}

func (s *Store) ResellerLink(token string, reseller int64, host, prefix string, port int, fallback string) (string, string) {
	prefix = NormalizeResellerPrefix(prefix)
	if prefix == "" {
		prefix = "sub"
	}
	path := "/" + prefix + "/" + token
	if port <= 0 {
		return path, ""
	}
	return path, resellerOrigin(s.ResellerSurface("subscription", reseller, host, fallback), port) + path
}

func (s *Store) ResellerPanelLink(reseller int64, host, prefix string, port int, fallback string) string {
	if port <= 0 {
		return ""
	}
	prefix = NormalizeResellerPrefix(prefix)
	if prefix != "" {
		prefix = "/" + prefix
	}
	return resellerOrigin(s.ResellerSurface("panel", reseller, host, fallback), port) + prefix + "/login/"
}

type ResellerSurface struct {
	Host string
	TLS  bool
}

func (s *Store) ResellerSurface(surface string, id int64, host, fallback string) ResellerSurface {
	if name := s.primaryHost(surface, id); name != "" {
		return ResellerSurface{Host: name, TLS: true}
	}
	host = strings.Trim(strings.TrimRight(strings.TrimSpace(host), "."), "[]")
	if host == "" {
		host = strings.Trim(strings.TrimRight(strings.TrimSpace(fallback), "."), "[]")
	}
	return ResellerSurface{Host: strings.ToLower(host)}
}

func resellerOrigin(surface ResellerSurface, port int) string {
	scheme := "http"
	portDefault := 80
	if surface.TLS {
		scheme = "https"
		portDefault = 443
	}
	host := net.JoinHostPort(surface.Host, strconv.Itoa(port))
	if port == portDefault {
		host = surface.Host
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
	}
	return (&url.URL{Scheme: scheme, Host: host}).String()
}

func NormalizeResellerPrefix(prefix string) string {
	prefix = strings.ToLower(strings.Trim(strings.TrimSpace(prefix), "/"))
	if len(prefix) > 64 || strings.Contains(prefix, "//") || strings.Contains(prefix, "..") {
		return ""
	}
	for _, c := range prefix {
		if c < 'a' || c > 'z' {
			if (c < '0' || c > '9') && c != '/' && c != '-' && c != '_' {
				return ""
			}
		}
	}
	return prefix
}

func AcceptResellerLink(token, path, raw string) bool {
	if !subToken.MatchString(token) || !strings.HasPrefix(path, "/") || !strings.HasSuffix(path, "/"+token) || strings.Contains(path, "..") || strings.Contains(path, "//") || strings.ContainsAny(path, " \t?#") || strings.Count(path, "/") < 2 || strings.Contains(path, token+token) {
		return false
	}
	if raw == "" {
		return true
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	return parsed.Path == path
}

func (s *Store) ownerLink(path string) (string, string) {
	v := s.Read()
	if host := s.primaryHost("subscription", 0); host != "" {
		return path, "https://" + host + ":" + strconv.Itoa(v.SubPort) + path
	}
	if v.SubAddress == "" && v.UIPort == v.SubPort {
		if host := s.primaryHost("panel", 0); host != "" {
			return path, "https://" + host + ":" + strconv.Itoa(v.UIPort) + path
		}
	}
	host := v.SubAddress
	if host == "" {
		host = v.DetectedAddress
	}
	if host == "" {
		host = "server"
	}
	return path, (&url.URL{Scheme: "http", Host: net.JoinHostPort(host, strconv.Itoa(v.SubPort))}).String() + path
}

func (s *Store) ExportHost() string {
	v := s.Read()
	if v.ServerAddress != "" {
		return v.ServerAddress
	}
	return v.DetectedAddress
}

func ClosedWithoutPrefix(path string) bool {
	if path == "" || strings.Contains(path, ".") || strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/_next/") {
		return false
	}
	switch strings.TrimSuffix(path, "/") {
	case "", "/login", "/setup", "/users", "/sessions", "/nodes", "/resellers", "/settings", "/dashboard", "/traffic", "/logs", "/audit", "/api-docs", "/api-keys":
		return true
	default:
		return strings.HasPrefix(path, "/users/") || strings.HasPrefix(path, "/api-docs/") || strings.HasPrefix(path, "/api-keys/")
	}
}

func ClosedSubscription(path, prefix string) bool {
	prefix = strings.Trim(strings.TrimSpace(prefix), "/")
	if prefix == "" || prefix == "sub" {
		return false
	}
	return path == "/sub" || strings.HasPrefix(path, "/sub/")
}

func subscriptionPath(value, panel string) (string, error) {
	value = strings.ToLower(strings.Trim(strings.TrimSpace(value), "/"))
	if value == "" {
		value = "sub"
	}
	if !prefixPattern.MatchString(value) || subscriptionReserved(value) || (panel != "" && value == panel) {
		return "", ErrInvalid
	}
	return value, nil
}

func subscriptionReserved(prefix string) bool {
	switch prefix {
	case "api", "login", "setup", "dashboard", "users", "sessions", "nodes", "traffic", "audit", "settings", "logs", "resellers", "api-docs", "api-keys", "_next", "favicon", "static":
		return true
	default:
		return false
	}
}

func normalizeHost(value string) string {
	text := strings.TrimSpace(value)
	lower := strings.ToLower(text)
	for _, prefix := range []string{"https://", "http://"} {
		if strings.HasPrefix(lower, prefix) {
			text = text[len(prefix):]
			break
		}
	}
	text = strings.Trim(text, "/")
	if slash := strings.IndexByte(text, '/'); slash >= 0 {
		text = text[:slash]
	}
	if host, _, err := net.SplitHostPort(text); err == nil && !strings.Contains(text, "]") {
		text = host
	} else if strings.Count(text, ":") == 1 && !strings.HasPrefix(text, "[") {
		text = strings.SplitN(text, ":", 2)[0]
	}
	return strings.TrimSpace(text)
}

var subToken = regexp.MustCompile(`^[0-9a-f]{64}$`)

func PublicAlias(path, prefix string) (string, bool) {
	prefix = strings.Trim(prefix, "/")
	if prefix == "" || prefix == "sub" || strings.Contains(prefix, "..") || strings.Contains(prefix, "//") {
		return "", false
	}
	base := "/" + prefix + "/"
	if !strings.HasPrefix(path, base) {
		return "", false
	}
	rest := strings.Trim(strings.TrimPrefix(path, base), "/")
	token, suffix, _ := strings.Cut(rest, "/")
	if !subToken.MatchString(token) || strings.Contains(suffix, "/") && suffix != "brand/logo" {
		return "", false
	}
	switch suffix {
	case "":
		return "/sub/" + token, true
	case "openvpn", "wireguard", "anyconnect", "l2tp":
		return "/api/v1/sub/" + token + "/" + suffix, true
	case "brand/logo":
		return "/api/v1/sub/" + token + "/brand/logo", true
	default:
		return "", false
	}
}

func AcceptPublicLink(token, path, raw string) bool {
	if !subToken.MatchString(token) || strings.Contains(raw, token+token) {
		return false
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	if strings.Contains(parsed.Path, "..") {
		return false
	}
	return parsed.Path == path && strings.HasSuffix(path, "/"+token) && strings.Count(path, "/") == 2
}
