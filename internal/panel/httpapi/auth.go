package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"apadana.local/apadana/internal/panel/apikey"
	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/platform/password"
)

var ErrInvalid = errors.New("invalid auth handler configuration")
var errRequest = errors.New("invalid auth request")
var errSession = errors.New("invalid auth session")
var errInitialization = errors.New("auth handler initialization unavailable")

type AuthConfig struct {
	Origin      string
	MaxInFlight int
}

const sessionHashDomain = "apadana.identity.session.v1\x00"
const csrfDomain = "domaincsrf-v1"
const sessionTTL = 12 * time.Hour

type authHandler struct {
	store     *identity.Store
	origin    string
	slots     chan struct{}
	dummyHash string
}

func (*authHandler) String() string   { return "httpapi.AuthHandler{[REDACTED]}" }
func (*authHandler) GoString() string { return "httpapi.AuthHandler{[REDACTED]}" }
func (*authHandler) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "httpapi.AuthHandler{[REDACTED]}")
}

func NewAuthHandler(store *identity.Store, cfg AuthConfig) (http.Handler, error) {
	if store == nil {
		return nil, ErrInvalid
	}
	origin, err := canonicalOrigin(cfg.Origin)
	if err != nil {
		return nil, ErrInvalid
	}
	if cfg.MaxInFlight == 0 {
		cfg.MaxInFlight = 32
	}
	if cfg.MaxInFlight < 1 || cfg.MaxInFlight > 128 {
		return nil, ErrInvalid
	}
	var dummy [32]byte
	if _, err = rand.Read(dummy[:]); err != nil {
		return nil, errInitialization
	}
	defer clear(dummy[:])
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hash, err := password.Hash(ctx, dummy[:])
	if err != nil {
		return nil, errInitialization
	}
	return &authHandler{store: store, origin: origin, slots: make(chan struct{}, cfg.MaxInFlight), dummyHash: hash}, nil
}

func canonicalOrigin(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > 320 {
		return "", ErrInvalid
	}
	for i := range len(raw) {
		if raw[i] <= ' ' || raw[i] >= 127 {
			return "", ErrInvalid
		}
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || !strings.HasPrefix(raw, u.Scheme+"://") || u.Host == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || u.RawPath != "" || u.Path != "" && u.Path != "/" {
		return "", ErrInvalid
	}
	host := u.Hostname()
	if host == "" || strings.Contains(u.Host, "%") || strings.HasSuffix(u.Host, ":") {
		return "", ErrInvalid
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" || ip.String() != host || ip.Is6() != strings.HasPrefix(u.Host, "[") {
			return "", ErrInvalid
		}
	} else {
		if len(host) > 253 || strings.ContainsAny(host, ":[]") {
			return "", ErrInvalid
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return "", ErrInvalid
			}
			for i := range len(label) {
				ch := label[i]
				if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
					return "", ErrInvalid
				}
			}
		}
	}
	if port := u.Port(); port != "" {
		for i := range len(port) {
			if port[i] < '0' || port[i] > '9' {
				return "", ErrInvalid
			}
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || port != strconv.FormatUint(n, 10) || u.Scheme == "https" && n == 443 || u.Scheme == "http" && n == 80 {
			return "", ErrInvalid
		}
	}
	return u.Scheme + "://" + u.Host, nil
}

var managedTLSAccess func(string) string

func SetManagedTLSAccess(fn func(string) string) { managedTLSAccess = fn }

func transportPermitted(r *http.Request, origin string) bool {
	if r == nil {
		return false
	}
	if managedTLSAccess != nil && !strings.HasPrefix(r.URL.Path, "/api/v1/agent/") {
		switch managedTLSAccess(r.Host) {
		case "panel-tls", "subscription-tls", "reseller-tls", "reseller-subscription-tls":
			return r.TLS != nil
		case "reseller-http", "reseller-subscription-http":
			return r.TLS == nil
		case "deny":
			return false
		}
	}
	if extraLoginOrigin != nil && extraLoginOrigin("http://"+r.Host) {
		return r.TLS == nil
	}
	if strings.HasPrefix(origin, "http://") {
		return r.TLS == nil
	}
	return strings.HasPrefix(origin, "https://") && r.TLS != nil
}
func secureOrigin(origin string) bool { return !strings.HasPrefix(origin, "http://") }
func transportRequired(origin string) string {
	if !secureOrigin(origin) {
		return "HTTP required"
	}
	return "HTTPS required"
}

var extraLoginOrigin func(string) bool

func SetExtraLoginOrigin(fn func(string) bool) { extraLoginOrigin = fn }

var loginAdmit func(host, role string, id int64) bool

func SetLoginAdmit(fn func(string, string, int64) bool) { loginAdmit = fn }

func allowedOrigin(r *http.Request, origin string, cookie bool) bool {
	values := r.Header.Values("Origin")
	if len(values) != 0 {
		return len(values) == 1 && (values[0] == origin || extraLoginOrigin != nil && extraLoginOrigin(values[0]))
	}
	return !cookie && len(r.Header.Values("Sec-Fetch-Site")) == 0
}

func strictUnicodeJSON(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	parseHex := func(b []byte) (uint16, bool) {
		if len(b) != 4 {
			return 0, false
		}
		n, err := strconv.ParseUint(string(b), 16, 16)
		return uint16(n), err == nil
	}
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		i++
		if i >= len(data) {
			return false
		}
		if data[i] != 'u' {
			continue
		}
		if i+4 >= len(data) {
			return false
		}
		code, ok := parseHex(data[i+1 : i+5])
		if !ok {
			return false
		}
		i += 4
		if code >= 0xd800 && code <= 0xdbff {
			if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
				return false
			}
			low, ok := parseHex(data[i+3 : i+7])
			if !ok || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		} else if code >= 0xdc00 && code <= 0xdfff {
			return false
		}
	}
	return true
}

func readObject(r *http.Request, allowed map[string]bool, required []string) (map[string]string, error) {
	types := r.Header.Values("Content-Type")
	if len(types) != 1 {
		return nil, errRequest
	}
	media, params, err := mime.ParseMediaType(types[0])
	if err != nil || media != "application/json" {
		return nil, errRequest
	}
	for k, v := range params {
		if k != "charset" || !strings.EqualFold(v, "utf-8") {
			return nil, errRequest
		}
	}
	if encoding := r.Header.Get("Content-Encoding"); encoding != "" && encoding != "identity" {
		return nil, errRequest
	}
	if r.Body == nil {
		return nil, errRequest
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 8193))
	defer clear(data)
	if err != nil || len(data) > 8192 || !strictUnicodeJSON(data) {
		return nil, errRequest
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, errRequest
	}
	result := make(map[string]string)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, errRequest
		}
		key, ok := token.(string)
		if !ok || !allowed[key] {
			return nil, errRequest
		}
		if _, exists := result[key]; exists {
			return nil, errRequest
		}
		value, err := decoder.Token()
		if err != nil {
			return nil, errRequest
		}
		text, ok := value.(string)
		if !ok {
			return nil, errRequest
		}
		result[key] = text
	}
	if token, err = decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, errRequest
	}
	if _, err = decoder.Token(); err != io.EOF {
		return nil, errRequest
	}
	for _, key := range required {
		if _, ok := result[key]; !ok {
			return nil, errRequest
		}
	}
	return result, nil
}

func validAuthUsername(name string) bool {
	if len(name) < 3 || len(name) > 64 {
		return false
	}
	for i := range len(name) {
		ch := name[i]
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' {
			continue
		}
		if i > 0 && (ch == '_' || ch == '-') {
			continue
		}
		return false
	}
	return true
}
func validPassword(text string, fresh bool) bool {
	if fresh {
		return identity.FreshPassword(text)
	}
	return len(text) != 0 && len(text) <= 1024 && utf8.ValidString(text)
}

func freshAdminPassword(text string) bool {
	return identity.FreshPassword(text)
}

type sessionProof struct {
	raw, hash [32]byte
	cookie    bool
}

func hashSession(raw [32]byte) (hash [32]byte) {
	defer clear(raw[:])
	h := sha256.New()
	_, _ = h.Write([]byte(sessionHashDomain))
	_, _ = h.Write(raw[:])
	copy(hash[:], h.Sum(nil))
	return
}
func csrfFor(raw [32]byte) string {
	defer clear(raw[:])
	mac := hmac.New(sha256.New, raw[:])
	_, _ = mac.Write([]byte(csrfDomain))
	sum := mac.Sum(nil)
	defer clear(sum)
	return base64.RawURLEncoding.EncodeToString(sum)
}
func decodeSession(text string) (raw [32]byte, err error) {
	if len(text) != 43 {
		return raw, errSession
	}
	n, err := base64.RawURLEncoding.Strict().Decode(raw[:], []byte(text))
	if err != nil || n != 32 || base64.RawURLEncoding.EncodeToString(raw[:]) != text {
		clear(raw[:])
		return raw, errSession
	}
	return raw, nil
}
func uniqueCookie(r *http.Request, name string) (string, bool, error) {
	value := ""
	found := false
	for _, header := range r.Header.Values("Cookie") {
		for _, part := range strings.Split(header, ";") {
			part = strings.TrimSpace(part)
			key, val, ok := strings.Cut(part, "=")
			if strings.TrimSpace(key) != name {
				continue
			}
			if !ok || key != name || val == "" || val != strings.TrimSpace(val) || found {
				return "", false, errSession
			}
			value, found = val, true
		}
	}
	return value, found, nil
}
func authCookieNames(host string) (sessionName, csrfName string) {
	if managedTLSAccess != nil {
		switch managedTLSAccess(host) {
		case "reseller-tls", "reseller-http":
			return "apadana_reseller_session", "apadana_reseller_csrf"
		case "panel-tls":
			return "apadana_session", "apadana_csrf"
		}
	}
	if extraLoginOrigin != nil && extraLoginOrigin("http://"+host) && (loginAdmit == nil || !loginAdmit(host, "admin", 0)) {
		return "apadana_reseller_session", "apadana_reseller_csrf"
	}
	return "apadana_session", "apadana_csrf"
}

func sessionAdmitted(host, role string, id int64) bool {
	if loginAdmit == nil {
		return true
	}
	return loginAdmit(host, role, id)
}

func parseAuthToken(r *http.Request) (sessionProof, error) {
	sessionName, _ := authCookieNames(r.Host)
	value, found, err := uniqueCookie(r, sessionName)
	if err != nil {
		return sessionProof{}, err
	}
	var cookieRaw [32]byte
	defer clear(cookieRaw[:])
	if found {
		cookieRaw, err = decodeSession(value)
		if err != nil {
			return sessionProof{}, err
		}
	}
	auth := r.Header.Values("Authorization")
	if len(auth) > 0 {
		if len(auth) != 1 {
			return sessionProof{}, errSession
		}
		scheme, text, ok := strings.Cut(auth[0], " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") {
			return sessionProof{}, errSession
		}
		raw, err := decodeSession(text)
		if err != nil {
			return sessionProof{}, err
		}
		return sessionProof{raw: raw, hash: hashSession(raw)}, nil
	}
	if !found {
		return sessionProof{}, errSession
	}
	return sessionProof{raw: cookieRaw, hash: hashSession(cookieRaw), cookie: true}, nil
}
func validCSRF(r *http.Request, raw [32]byte) bool {
	defer clear(raw[:])
	values := r.Header.Values("X-CSRF-Token")
	_, csrfName := authCookieNames(r.Host)
	cookie, found, err := uniqueCookie(r, csrfName)
	if len(values) != 1 || !found || err != nil {
		return false
	}
	expected := csrfFor(raw)
	return subtle.ConstantTimeCompare([]byte(values[0]), []byte(expected)) == 1 && subtle.ConstantTimeCompare([]byte(cookie), []byte(expected)) == 1
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func writeError(w http.ResponseWriter, status int, detail string) {
	writeJSON(w, status, map[string]string{"detail": detail})
}
func writeAuthFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, identity.ErrUnauthorized), errors.Is(err, identity.ErrNotFound):
		writeError(w, 401, "invalid username or password")
	case errors.Is(err, identity.ErrConflict), errors.Is(err, identity.ErrSetupComplete):
		writeError(w, 409, "identity conflict")
	case errors.Is(err, identity.ErrMFARequired):
		writeError(w, 503, "two-factor verification unavailable")
	case errors.Is(err, password.ErrBusy):
		w.Header().Set("Retry-After", "1")
		writeError(w, 429, "authentication temporarily busy")
	default:
		w.Header().Set("Retry-After", "1")
		writeError(w, 503, "authentication unavailable")
	}
}
func alive(w http.ResponseWriter, ctx context.Context) bool {
	if ctx.Err() != nil {
		writeAuthFailure(w, ctx.Err())
		return false
	}
	return true
}
func requestIP(r *http.Request) (netip.Addr, error) {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || peer.Addr().Zone() != "" {
		return netip.Addr{}, errRequest
	}
	return peer.Addr().Unmap(), nil
}
func (h *authHandler) attempt(w http.ResponseWriter, r *http.Request, route, username string) bool {
	ip, err := requestIP(r)
	if err != nil {
		writeError(w, 400, "invalid request")
		return false
	}
	wait, err := h.store.CheckAttempt(r.Context(), route, ip, username)
	if errors.Is(err, identity.ErrRateLimited) {
		seconds := int64(wait / time.Second)
		if wait%time.Second > 0 {
			seconds++
		}
		if seconds < 1 {
			seconds = 1
		}
		w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
		if route == "login" && OnLoginLock != nil {
			ipText := ""
			if addr, ipErr := requestIP(r); ipErr == nil {
				ipText = addr.String()
			}
			OnLoginLock(username, ipText, seconds)
		}
		writeError(w, 429, "too many login attempts; retry in "+strconv.FormatInt(seconds, 10)+"s")
		return false
	}
	if err != nil {
		writeAuthFailure(w, err)
		return false
	}
	return alive(w, r.Context())
}

func (h *authHandler) failed(r *http.Request, route, username string) {
	if ip, err := requestIP(r); err == nil {
		_ = h.store.RecordFailure(context.WithoutCancel(r.Context()), route, ip, username)
	}
}

func (h *authHandler) succeeded(r *http.Request, route, username string) {
	if ip, err := requestIP(r); err == nil {
		_ = h.store.ClearFailures(context.WithoutCancel(r.Context()), route, ip, username)
	}
}

type adminProfile struct {
	ID          int64    `json:"id"`
	Username    string   `json:"username"`
	Role        string   `json:"role"`
	Permissions []string `json:"permissions"`
	MFAEnabled  bool     `json:"mfa_enabled"`
}

func profile(admin identity.Admin) adminProfile {
	return adminProfile{admin.ID, admin.Username, admin.Role, apikey.Permissions(admin.Role), admin.MFAEnabled}
}
func newSession() (sessionProof, string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return sessionProof{}, "", errInitialization
	}
	return sessionProof{raw: raw, hash: hashSession(raw)}, base64.RawURLEncoding.EncodeToString(raw[:]), nil
}
func setAuthCookies(w http.ResponseWriter, token, csrf string, expiry time.Time, secure bool, host string) {
	sessionName, csrfName := authCookieNames(host)
	for _, c := range []*http.Cookie{{Name: sessionName, Value: token, HttpOnly: true}, {Name: csrfName, Value: csrf}} {
		c.Secure = secure
		c.SameSite = http.SameSiteStrictMode
		c.Path = "/"
		c.MaxAge = int(sessionTTL / time.Second)
		c.Expires = expiry
		http.SetCookie(w, c)
	}
}
func clearAuthCookies(w http.ResponseWriter, secure bool, host string) {
	sessionName, csrfName := authCookieNames(host)
	for _, c := range []*http.Cookie{{Name: sessionName, HttpOnly: true}, {Name: csrfName}} {
		c.Secure = secure
		c.SameSite = http.SameSiteStrictMode
		c.Path = "/"
		c.MaxAge = -1
		c.Expires = time.Unix(1, 0).UTC()
		http.SetCookie(w, c)
	}
}
func respondSession(w http.ResponseWriter, status int, admin identity.Admin, proof sessionProof, text string, expiry time.Time, secure bool, host string) {
	defer clear(proof.raw[:])
	csrf := csrfFor(proof.raw)
	setAuthCookies(w, text, csrf, expiry, secure, host)
	writeJSON(w, status, struct {
		AccessToken string       `json:"access_token"`
		TokenType   string       `json:"token_type"`
		ExpiresIn   int          `json:"expires_in"`
		Admin       adminProfile `json:"admin"`
		CSRF        string       `json:"csrf_token"`
	}{text, "Bearer", int(sessionTTL / time.Second), profile(admin), csrf})
}

func (h *authHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	method := ""
	switch r.URL.Path {
	case "/api/v1/auth/status":
		method = "GET"
	case "/api/v1/auth/setup", "/api/v1/auth/login", "/api/v1/auth/logout":
		method = "POST"
	case "/api/v1/auth/me":
		method = "GET, PATCH"
	case "/api/v1/auth/mfa/status":
		method = "GET"
	case "/api/v1/auth/mfa/setup", "/api/v1/auth/mfa/enable", "/api/v1/auth/mfa/disable":
		method = "POST"
	default:
		writeError(w, 404, "not found")
		return
	}
	if r.Method != method && !(method == "GET, PATCH" && (r.Method == "GET" || r.Method == "PATCH")) {
		w.Header().Set("Allow", method)
		writeError(w, 405, "method not allowed")
		return
	}
	if !transportPermitted(r, h.origin) {
		writeError(w, 400, transportRequired(h.origin))
		return
	}
	if (r.Method == "POST" || r.Method == "PATCH") && len(r.Header.Values("Origin")) > 0 && !allowedOrigin(r, h.origin, false) {
		writeError(w, 403, "origin rejected")
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.Header().Set("Retry-After", "1")
		writeError(w, 503, "authentication temporarily busy")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	if !alive(w, ctx) {
		return
	}
	switch r.URL.Path {
	case "/api/v1/auth/status":
		needed, err := h.store.Status(ctx)
		if err != nil {
			writeAuthFailure(w, err)
			return
		}
		if alive(w, ctx) {
			writeJSON(w, 200, map[string]bool{"setup_required": needed})
		}
	case "/api/v1/auth/setup":
		h.setup(w, r)
	case "/api/v1/auth/login":
		h.login(w, r)
	default:
		h.authenticated(w, r)
	}
}

func (h *authHandler) setup(w http.ResponseWriter, r *http.Request) {
	if !allowedOrigin(r, h.origin, false) {
		writeError(w, 403, "origin rejected")
		return
	}
	body, err := readObject(r, map[string]bool{"username": true, "password": true, "token": true}, []string{"username", "password", "token"})
	if err != nil || !validAuthUsername(body["username"]) || !validPassword(body["password"], true) || len(body["token"]) != 64 {
		writeError(w, 400, "invalid request")
		return
	}
	if !h.attempt(w, r, "setup", body["username"]) {
		return
	}
	needed, err := h.store.Status(r.Context())
	if err != nil {
		writeAuthFailure(w, err)
		return
	}
	if !needed {
		writeError(w, 404, "not found")
		return
	}
	input := []byte(body["password"])
	defer clear(input)
	hash, err := password.Hash(r.Context(), input)
	if err != nil {
		writeAuthFailure(w, err)
		return
	}
	proof, text, err := newSession()
	defer clear(proof.raw[:])
	if err != nil {
		writeAuthFailure(w, err)
		return
	}
	if !alive(w, r.Context()) {
		return
	}
	expiry := time.Now().UTC().Add(sessionTTL)
	admin, err := h.store.ConsumeSetup(r.Context(), body["token"], body["username"], hash, proof.hash, expiry)
	if errors.Is(err, identity.ErrUnauthorized) {
		h.failed(r, "setup", body["username"])
		writeError(w, 401, "setup link required")
		return
	}
	if errors.Is(err, identity.ErrSetupComplete) {
		writeError(w, 404, "not found")
		return
	}
	if err != nil {
		writeAuthFailure(w, err)
		return
	}
	if alive(w, r.Context()) {
		respondSession(w, 201, admin, proof, text, expiry, r.TLS != nil, r.Host)
	}
}

func (h *authHandler) login(w http.ResponseWriter, r *http.Request) {
	if !allowedOrigin(r, h.origin, false) {
		writeError(w, 403, "origin rejected")
		return
	}
	body, err := readObject(r, map[string]bool{"username": true, "password": true, "totp_code": true}, []string{"username", "password"})
	if err != nil || !validAuthUsername(body["username"]) || !validPassword(body["password"], false) || len(body["totp_code"]) > 64 {
		writeError(w, 400, "invalid request")
		return
	}
	if !h.attempt(w, r, "login", body["username"]) {
		return
	}
	needed, err := h.store.Status(r.Context())
	if err != nil {
		writeAuthFailure(w, err)
		return
	}
	if needed {
		writeError(w, 403, "initial setup required")
		return
	}
	credential, err := h.store.Credential(r.Context(), body["username"])
	missing := errors.Is(err, identity.ErrNotFound)
	if err != nil && !missing {
		writeAuthFailure(w, err)
		return
	}
	record := credential.PasswordHash
	if missing {
		record = h.dummyHash
	}
	input := []byte(body["password"])
	defer clear(input)
	valid, err := password.Verify(r.Context(), input, record)
	if err != nil {
		writeAuthFailure(w, err)
		return
	}
	if missing || !credential.Enabled || !valid {
		h.failed(r, "login", body["username"])
		ipText := clientIP(r)
		if OnLoginFail != nil {
			OnLoginFail(body["username"], ipText, "wrong username or password")
		}
		auditGuest(r, "auth.login.failed", body["username"], map[string]any{"username": body["username"]})
		writeAuthFailure(w, identity.ErrUnauthorized)
		return
	}
	if loginAdmit != nil && !loginAdmit(r.Host, credential.Role, credential.ID) {
		ipText := clientIP(r)
		if OnLoginWrong != nil {
			OnLoginWrong(credential.Username, r.Host, ipText)
		}
		auditGuest(r, "auth.login.failed", strconv.FormatInt(credential.ID, 10), map[string]any{"username": credential.Username, "reason": "wrong_ssl_surface"})
		writeAuthFailure(w, identity.ErrUnauthorized)
		return
	}
	if credential.MFAEnabled {
		writeAuthFailure(w, identity.ErrMFARequired)
		return
	}
	if err = h.store.AcceptMFA(r.Context(), credential.ID, body["totp_code"], time.Now()); err != nil {
		if identity.MFANeeded(err) {
			h.failed(r, "login", body["username"])
			writeError(w, 401, "two-factor code required")
			return
		}
		if identity.MFARejected(err) {
			h.failed(r, "login", body["username"])
			ipText := clientIP(r)
			if OnLoginFail != nil {
				OnLoginFail(credential.Username, ipText, "wrong two-factor code")
			}
			auditGuest(r, "auth.login.failed", strconv.FormatInt(credential.ID, 10), map[string]any{"username": credential.Username, "reason": "invalid_totp"})
			writeError(w, 401, "invalid two-factor code")
			return
		}
		writeAuthFailure(w, err)
		return
	}
	proof, text, err := newSession()
	defer clear(proof.raw[:])
	if err != nil {
		writeAuthFailure(w, err)
		return
	}
	if !alive(w, r.Context()) {
		return
	}
	expiry := time.Now().UTC().Add(sessionTTL)
	admin, err := h.store.Login(r.Context(), credential, proof.hash, expiry)
	if err != nil {
		writeAuthFailure(w, err)
		return
	}
	if alive(w, r.Context()) {
		h.succeeded(r, "login", body["username"])
		noteAuditMeta(r, admin, "auth.login", "admin", strconv.FormatInt(admin.ID, 10), map[string]any{"username": admin.Username})
		if OnLoginOK != nil {
			OnLoginOK(admin.Username, clientIP(r))
		}
		respondSession(w, 200, admin, proof, text, expiry, r.TLS != nil, r.Host)
	}
}

func clientIP(r *http.Request) string {
	addr, err := requestIP(r)
	if err != nil {
		return ""
	}
	return addr.String()
}

func (h *authHandler) authenticated(w http.ResponseWriter, r *http.Request) {
	if rejectSessionOnlyKey(w, r) {
		return
	}
	proof, err := parseAuthToken(r)
	defer clear(proof.raw[:])
	if err != nil {
		writeAuthFailure(w, identity.ErrUnauthorized)
		return
	}
	if r.Method != "GET" && (!allowedOrigin(r, h.origin, proof.cookie) || proof.cookie && !validCSRF(r, proof.raw)) {
		writeError(w, 403, "origin or CSRF rejected")
		return
	}
	if r.URL.Path == "/api/v1/auth/logout" {
		if r.Body != nil {
			unexpected, err := io.ReadAll(io.LimitReader(r.Body, 1))
			defer clear(unexpected)
			if err != nil || len(unexpected) != 0 {
				writeError(w, 400, "invalid request")
				return
			}
		}
		if err := h.store.Logout(r.Context(), proof.hash); err != nil {
			writeAuthFailure(w, err)
			return
		}
		if alive(w, r.Context()) {
			clearAuthCookies(w, r.TLS != nil, r.Host)
			w.WriteHeader(204)
		}
		return
	}
	admin, err := h.store.Authenticate(r.Context(), proof.hash)
	if err != nil {
		writeAuthFailure(w, err)
		return
	}
	if !sessionAdmitted(r.Host, admin.Role, admin.ID) {
		writeAuthFailure(w, identity.ErrUnauthorized)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/v1/auth/mfa/") {
		h.mfa(w, r, admin)
		return
	}
	if r.Method == "GET" {
		if alive(w, r.Context()) {
			csrf := csrfFor(proof.raw)
			_, csrfName := authCookieNames(r.Host)
			http.SetCookie(w, &http.Cookie{Name: csrfName, Value: csrf, Secure: r.TLS != nil, Path: "/", SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL / time.Second)})
			writeJSON(w, 200, struct {
				adminProfile
				CSRF string `json:"csrf_token"`
			}{profile(admin), csrf})
		}
		return
	}
	h.change(w, r, admin, proof)
}

func (h *authHandler) mfa(w http.ResponseWriter, r *http.Request, admin identity.Admin) {
	switch r.URL.Path {
	case "/api/v1/auth/mfa/status":
		enabled, err := h.store.MFAEnabled(r.Context(), admin.ID)
		if err != nil {
			writeAuthFailure(w, err)
			return
		}
		writeJSON(w, 200, map[string]bool{"enabled": enabled})
	case "/api/v1/auth/mfa/setup":
		secret, uri, qr, err := h.store.BeginMFA(r.Context(), admin.ID, admin.Username)
		if errors.Is(err, identity.ErrConflict) {
			writeError(w, 409, "two-factor authentication is already enabled")
			return
		}
		if err != nil {
			writeAuthFailure(w, err)
			return
		}
		writeJSON(w, 200, map[string]string{"secret": secret, "provisioning_uri": uri, "qr_data_url": qr})
	case "/api/v1/auth/mfa/enable":
		body, err := readObject(r, map[string]bool{"current_password": true, "code": true}, []string{"current_password", "code"})
		if err != nil || !validPassword(body["current_password"], false) || len(strings.TrimSpace(body["code"])) < 6 || len(body["code"]) > 32 {
			writeError(w, 400, "enter the current password and the authenticator code")
			return
		}
		if !h.confirmPassword(w, r, admin, body["current_password"]) {
			return
		}
		codes, err := h.store.EnableMFA(r.Context(), admin.ID, body["code"], time.Now())
		if err != nil {
			h.writeMFAError(w, err, false)
			return
		}
		writeJSON(w, 200, map[string]any{"backup_codes": codes})
	case "/api/v1/auth/mfa/disable":
		body, err := readObject(r, map[string]bool{"current_password": true, "code": true}, []string{"current_password", "code"})
		if err != nil || !validPassword(body["current_password"], false) || len(strings.TrimSpace(body["code"])) < 6 || len(body["code"]) > 32 {
			writeError(w, 400, "enter the current password and the authenticator code")
			return
		}
		if !h.confirmPassword(w, r, admin, body["current_password"]) {
			return
		}
		if err = h.store.DisableMFA(r.Context(), admin.ID, body["code"], time.Now()); err != nil {
			h.writeMFAError(w, err, true)
			return
		}
		w.WriteHeader(204)
	default:
		writeError(w, 404, "not found")
	}
}

func (h *authHandler) confirmPassword(w http.ResponseWriter, r *http.Request, admin identity.Admin, current string) bool {
	if !h.attempt(w, r, "credentials", admin.Username) {
		return false
	}
	credential, err := h.store.Credential(r.Context(), admin.Username)
	if err != nil {
		writeAuthFailure(w, err)
		return false
	}
	if credential.ID != admin.ID || credential.Epoch != admin.Epoch {
		writeAuthFailure(w, identity.ErrUnauthorized)
		return false
	}
	input := []byte(current)
	defer clear(input)
	valid, err := password.Verify(r.Context(), input, credential.PasswordHash)
	if err != nil {
		writeAuthFailure(w, err)
		return false
	}
	if !valid {
		h.failed(r, "credentials", admin.Username)
		writeError(w, 400, "current password is incorrect")
		return false
	}
	h.succeeded(r, "credentials", admin.Username)
	return true
}

func (h *authHandler) writeMFAError(w http.ResponseWriter, err error, disable bool) {
	switch {
	case errors.Is(err, identity.ErrConflict):
		writeError(w, 409, "two-factor authentication is already enabled")
	case errors.Is(err, identity.ErrInvalid):
		if disable {
			writeError(w, 400, "two-factor authentication is not enabled")
			return
		}
		writeError(w, 400, "start two-factor setup before enabling")
	case errors.Is(err, identity.ErrUnauthorized):
		writeError(w, 400, "invalid authenticator code")
	default:
		writeAuthFailure(w, err)
	}
}

func (h *authHandler) change(w http.ResponseWriter, r *http.Request, admin identity.Admin, current sessionProof) {
	defer clear(current.raw[:])
	body, err := readObject(r, map[string]bool{"current_password": true, "username": true, "new_password": true}, []string{"current_password", "username", "new_password"})
	if err != nil || !validAuthUsername(body["username"]) || body["current_password"] == "" {
		writeError(w, 400, "invalid request")
		return
	}
	if body["new_password"] != "" && !freshAdminPassword(body["new_password"]) {
		writeError(w, 400, "new password must be at least 4 characters and include a letter and a number")
		return
	}
	if !h.attempt(w, r, "credentials", admin.Username) {
		return
	}
	credential, err := h.store.Credential(r.Context(), admin.Username)
	if err != nil {
		writeAuthFailure(w, err)
		return
	}
	if credential.ID != admin.ID || credential.Epoch != admin.Epoch {
		writeAuthFailure(w, identity.ErrUnauthorized)
		return
	}
	input := []byte(body["current_password"])
	defer clear(input)
	valid, err := password.Verify(r.Context(), input, credential.PasswordHash)
	if err != nil {
		writeAuthFailure(w, err)
		return
	}
	if !valid {
		h.failed(r, "credentials", admin.Username)
		writeAuthFailure(w, identity.ErrUnauthorized)
		return
	}
	h.succeeded(r, "credentials", admin.Username)
	hash := credential.PasswordHash
	if body["new_password"] != "" {
		fresh := []byte(body["new_password"])
		defer clear(fresh)
		hash, err = password.Hash(r.Context(), fresh)
		if err != nil {
			writeAuthFailure(w, err)
			return
		}
	}
	proof, text, err := newSession()
	defer clear(proof.raw[:])
	if err != nil {
		writeAuthFailure(w, err)
		return
	}
	if !alive(w, r.Context()) {
		return
	}
	expiry := time.Now().UTC().Add(sessionTTL)
	updated, err := h.store.ChangeCredential(r.Context(), current.hash, credential, body["username"], hash, proof.hash, expiry)
	if err != nil {
		writeAuthFailure(w, err)
		return
	}
	if alive(w, r.Context()) {
		respondSession(w, 200, updated, proof, text, expiry, r.TLS != nil, r.Host)
	}
}
