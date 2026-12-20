package panelapi

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

func configuredTransport(r *http.Request, origin string) bool {
	_, valid := originHost(origin)
	if !valid || r == nil {
		return false
	}
	if lp := localPort(r); lp > 0 {
		if _, port, err := net.SplitHostPort(r.Host); err == nil && port != "" && port != strconv.Itoa(lp) {
			return false
		}
	}
	if sslAccess != nil {
		switch sslAccess(r.Host) {
		case "panel-tls", "subscription-tls":
			return r.TLS != nil
		case "reseller-tls", "reseller-subscription-tls":
			return r.TLS != nil && resellerRequestPort(r, true)
		case "reseller-http", "reseller-subscription-http":
			return r.TLS == nil && resellerRequestPort(r, false)
		case "deny":
			return false
		}
	}

	if extraAuthority != nil && extraAuthority(r.Host) {
		return r.TLS == nil
	}
	if (r.TLS != nil) != strings.HasPrefix(origin, "https://") {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if sameHostSubscriptionPort(r.Host, u.Hostname()) {
		return true
	}
	return r.Host == u.Host || sameHostCurrentPort(r.Host, u.Hostname())
}

func AcceptPanelOrigin(configured, candidate string) bool {
	if candidate == "" || candidate == configured || panelListen == nil {
		return false
	}
	base, err := url.Parse(configured)
	if err != nil {
		return false
	}
	parsed, err := url.Parse(candidate)
	if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" {
		return false
	}
	listen := panelListen()
	if listen == "" {
		return false
	}
	return parsed.Scheme == base.Scheme && strings.EqualFold(parsed.Hostname(), base.Hostname()) && parsed.Port() == listen
}

var panelListen func() string

func SetPanelListen(fn func() string) { panelListen = fn }

func sameHostCurrentPort(requestHost, name string) bool {
	return sameHostNamedPort(requestHost, name, panelListen)
}

var subscriptionListen func() string

func SetSubscriptionListen(fn func() string) { subscriptionListen = fn }

func sameHostSubscriptionPort(requestHost, name string) bool {
	return sameHostNamedPort(requestHost, name, subscriptionListen)
}

func sameHostNamedPort(requestHost, name string, listen func() string) bool {
	if listen == nil || name == "" {
		return false
	}
	want := listen()
	if want == "" {
		return false
	}
	host, port, err := net.SplitHostPort(requestHost)
	if err != nil || port == "" || port != want {
		return false
	}
	return strings.EqualFold(host, name)
}

var extraAuthority func(string) bool

func SetExtraAuthority(fn func(string) bool) { extraAuthority = fn }

func localPort(r *http.Request) int {
	addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return 0
	}
	_, text, err := net.SplitHostPort(addr.String())
	if err != nil {
		return 0
	}
	port, _ := strconv.Atoi(text)
	return port
}

func subscriptionRoute(path, prefix string) bool {
	for _, base := range []string{"/sub", "/" + strings.Trim(prefix, "/"), "/api/v1/sub"} {
		if base != "/" && (path == base || strings.HasPrefix(path, base+"/")) {
			return true
		}
	}
	return false
}

func subscriptionDoor(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r != nil && strings.HasPrefix(r.URL.Path, "/api/") {
			allowed := r.URL.Path == "/api/v1/sub" ||
				strings.HasPrefix(r.URL.Path, "/api/v1/sub/") ||
				(r.Method == http.MethodGet && r.URL.Path == "/api/v1/settings/panel/subscription/public")
			if !allowed {
				jsonFailure(w, http.StatusNotFound, "not found")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

var sslAccess func(string) string

func SetSSLAccess(fn func(string) string) { sslAccess = fn }

func guardConfiguredTransport(origin string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		privateHeaders(w)
		if !configuredTransport(r, origin) {
			if sslAccess != nil && sslAccess(r.Host) == "deny" && strings.HasSuffix(r.URL.Path, "/auth/login") {
				jsonFailure(w, http.StatusUnauthorized, "invalid username or password")
				return
			}
			jsonFailure(w, http.StatusBadRequest, "configured transport or authority required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func configuredListener(origin string, listener net.Listener, cfg *tls.Config) (net.Listener, error) {
	if _, valid := originHost(origin); !valid || listener == nil {
		return nil, ErrConfig
	}
	if strings.HasPrefix(origin, "https://") {
		if cfg == nil || cfg.MinVersion < tls.VersionTLS12 {
			return nil, ErrConfig
		}
		return tls.NewListener(listener, cfg), nil
	}
	if cfg != nil {
		return nil, ErrConfig
	}
	return listener, nil
}

func panelLoginOrigin(origin string, access func(string) string, extra func(string) bool) func(string) bool {
	return func(value string) bool {
		parsed, err := url.Parse(value)
		if err != nil || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
			return false
		}
		mode := access(parsed.Host)
		if parsed.Scheme == "https" && (mode == "panel-tls" || mode == "reseller-tls" || mode == "subscription-tls" || mode == "reseller-subscription-tls") {
			return true
		}
		if parsed.Scheme == "http" && (mode == "reseller-http" || mode == "reseller-subscription-http") {
			return true
		}
		if mode == "" && parsed.Scheme == "http" && extra != nil && extra(parsed.Host) {
			return true
		}
		return AcceptPanelOrigin(origin, value)
	}
}

func panelLoginAdmit(access func(string) string, fallback func(string, string, int64) bool) func(string, string, int64) bool {
	return func(host, role string, id int64) bool {
		switch access(host) {
		case "panel-tls":
			return role == "admin"
		case "deny", "subscription-tls", "reseller-subscription-tls", "reseller-subscription-http":
			return false
		default:
			return fallback(host, role, id)
		}
	}
}
