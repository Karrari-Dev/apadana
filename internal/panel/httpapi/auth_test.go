package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/setupgate"
	"apadana.local/apadana/internal/platform/password"
	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func authTestRequest(method, path, body string) *http.Request {
	r := httptest.NewRequest(method, "https://panel.example.test"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://panel.example.test")
	r.RemoteAddr = "192.0.2.1:12345"
	r.TLS = &tls.ConnectionState{}
	return r
}

func TestAuthConstructorRejectsInvalidBoundary(t *testing.T) {
	for name, call := range map[string]func() error{
		"store": func() error {
			_, err := NewAuthHandler(nil, AuthConfig{Origin: "https://panel.example.test"})
			return err
		},
		"origin": func() error {
			_, err := NewAuthHandler(&identity.Store{}, AuthConfig{Origin: "ftp://panel.example.test"})
			return err
		},
		"capacity": func() error {
			_, err := NewAuthHandler(&identity.Store{}, AuthConfig{Origin: "https://panel.example.test", MaxInFlight: 129})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := call(); err != ErrInvalid {
				t.Fatal("unsafe handler boundary accepted")
			}
		})
	}
}

func TestAuthStrictJSONObject(t *testing.T) {
	allowed := map[string]bool{"username": true, "password": true}
	for name, body := range map[string]string{
		"valid":                `{"username":"SyntheticAdmin","password":"synthetic password 7"}`,
		"valid-surrogate-pair": `{"username":"SyntheticAdmin","password":"val` + `id\ud83d\ude00password7"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := readObject(authTestRequest("POST", "/api/v1/auth/setup", body), allowed, []string{"username", "password"}); err != nil {
				t.Fatal("valid strict JSON rejected")
			}
		})
	}
	for name, body := range map[string]string{
		"empty": "", "array": `[]`, "null": `null`, "string": `"hello"`, "nested": `{"username":{},"password":"x"}`,
		"number": `{"username":1,"password":"x"}`, "boolean": `{"username":true,"password":"x"}`, "unknown": `{"username":"a","password":"x","role":"admin"}`,
		"duplicate": `{"username":"a","username":"b","password":"x"}`, "escaped-duplicate": `{"username":"a","user\u006eame":"b","password":"x"}`,
		"trailing": `{"username":"a","password":"x"}{}`, "missing": `{"username":"a"}`, "oversize": strings.Repeat(" ", 8193),
		"high-surrogate": `{"username":"a","password":"\ud800"}`, "low-surrogate": `{"username":"a","password":"\udc00"}`,
		"wrong-low": `{"username":"a","password":"\ud` + `800\u0041"}`, "double-high": `{"username":"a","password":"\ud` + `800\ud800"}`,
		"invalid-utf8": "{\"username\":\"a\",\"password\":\"\xff\"}",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := readObject(authTestRequest("POST", "/api/v1/auth/setup", body), allowed, []string{"username", "password"}); err == nil {
				t.Fatal("ambiguous or malformed JSON accepted")
			}
		})
	}
	for _, typ := range []string{"", "text/plain", "application/json; charset=latin1"} {
		r := authTestRequest("POST", "/api/v1/auth/setup", `{"username":"a","password":"x"}`)
		r.Header.Set("Content-Type", typ)
		if _, err := readObject(r, allowed, []string{"username", "password"}); err == nil {
			t.Fatal("non-JSON content type accepted")
		}
	}
}

func TestAuthOriginPolicy(t *testing.T) {
	const origin = "https://panel.example.test"
	for name, mutate := range map[string]func(*http.Request){
		"foreign": func(r *http.Request) { r.Header.Set("Origin", "https://foreign.example.test") }, "null": func(r *http.Request) { r.Header.Set("Origin", "null") },
		"duplicate": func(r *http.Request) { r.Header.Add("Origin", origin) }, "path": func(r *http.Request) { r.Header.Set("Origin", origin+"/") },
		"browser-missing": func(r *http.Request) { r.Header.Del("Origin"); r.Header.Set("Sec-Fetch-Site", "same-origin") },
	} {
		t.Run(name, func(t *testing.T) {
			r := authTestRequest("POST", "/api/v1/auth/login", "")
			mutate(r)
			if allowedOrigin(r, origin, false) {
				t.Fatal("foreign or ambiguous origin accepted")
			}
		})
	}
	r := authTestRequest("POST", "/api/v1/auth/login", "")
	if !allowedOrigin(r, origin, false) {
		t.Fatal("same origin rejected")
	}
	r.Header.Del("Origin")
	if !allowedOrigin(r, origin, false) || allowedOrigin(r, origin, true) {
		t.Fatal("CLI/cookie missing-origin policy incorrect")
	}
}

func TestAuthCanonicalOrigin(t *testing.T) {
	for _, raw := range []string{"https://panel.example.test", "https://127.0.0.1:8443/", "https://[2001:db8::1]:8443"} {
		if _, err := canonicalOrigin(raw); err != nil {
			t.Fatal("canonical HTTPS origin rejected")
		}
	}
	for _, raw := range []string{"", "ftp://panel.example.test", "https://user@panel.example.test", "https://panel.example.test/path", "https://panel.example.test?x", "https://panel.example.test#x", "https://panel.example.test:0", "https://panel.example.test:65536", "https://[fe80::1%25eth0]", "https://وی.test", "https://panel.example.test ", "https://panel.example.test:"} {
		if _, err := canonicalOrigin(raw); err == nil {
			t.Fatal("unsafe configured origin accepted")
		}
	}
}

func TestAuthTokenParsingPrecedenceAndCSRF(t *testing.T) {
	var raw [32]byte
	raw[0] = 7
	text := base64.RawURLEncoding.EncodeToString(raw[:])
	for _, bearer := range []bool{false, true} {
		r := authTestRequest("GET", "/api/v1/auth/me", "")
		r.AddCookie(&http.Cookie{Name: "apadana_session", Value: text})
		if bearer {
			r.Header.Set("Authorization", "Bearer "+text)
		}
		proof, err := parseAuthToken(r)
		if err != nil || proof.raw != raw || proof.cookie == bearer {
			t.Fatal("valid opaque session rejected or wrong credential selected")
		}
	}
	for name, mutate := range map[string]func(*http.Request){
		"bad-bearer": func(r *http.Request) { r.Header.Set("Authorization", "Bearer invalid") }, "basic": func(r *http.Request) { r.Header.Set("Authorization", "Basic invalid") },
		"duplicate-header": func(r *http.Request) {
			r.Header.Add("Authorization", "Bearer "+text)
			r.Header.Add("Authorization", "Bearer "+text)
		},
		"comma-header": func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+text+", Bearer "+text) }, "duplicate-cookie": func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "apadana_session", Value: text}) },
		"quoted-cookie": func(r *http.Request) { r.Header.Set("Cookie", `apadana_session="`+text+`"`) }, "empty-header": func(r *http.Request) { r.Header["Authorization"] = []string{""} },
	} {
		t.Run(name, func(t *testing.T) {
			r := authTestRequest("GET", "/api/v1/auth/me", "")
			r.AddCookie(&http.Cookie{Name: "apadana_session", Value: text})
			mutate(r)
			if _, err := parseAuthToken(r); err == nil {
				t.Fatal("ambiguous credential accepted or fell back to cookie")
			}
		})
	}
	csrf := csrfFor(raw)
	mac := hmac.New(sha256.New, raw[:])
	_, _ = mac.Write([]byte("domaincsrf-v1"))
	if csrf != base64.RawURLEncoding.EncodeToString(mac.Sum(nil)) || hashSession(raw) != sha256.Sum256(append([]byte("apadana.identity.session.v1\x00"), raw[:]...)) {
		t.Fatal("session/CSRF domain contract changed")
	}
	r := authTestRequest("POST", "/api/v1/auth/logout", "")
	r.AddCookie(&http.Cookie{Name: "apadana_csrf", Value: csrf})
	r.Header.Set("X-CSRF-Token", csrf)
	if !validCSRF(r, raw) {
		t.Fatal("derived session-bound CSRF rejected")
	}
	r.Header.Set("X-CSRF-Token", "forged")
	if validCSRF(r, raw) {
		t.Fatal("forged CSRF accepted")
	}
}

func TestAuthSafeErrorsAndNoStore(t *testing.T) {
	for _, err := range []error{identity.ErrStorage, identity.ErrUnauthorized, identity.ErrConflict, identity.ErrMFARequired, context.Canceled} {
		w := httptest.NewRecorder()
		writeAuthFailure(w, err)
		if strings.Contains(w.Body.String(), "PHC") || strings.Contains(w.Body.String(), "synthetic-sensitive") {
			t.Fatal("failure detail exposed sensitive input")
		}
	}
	h := &authHandler{store: &identity.Store{}, origin: "https://panel.example.test", slots: make(chan struct{}, 1)}
	for _, path := range []string{"/api/v1/unknown", "/api/v1/auth/not-real"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, authTestRequest("GET", path, ""))
		if w.Code != 404 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("handler fabricated an unrelated route or omitted no-store")
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, authTestRequest("DELETE", "/api/v1/auth/me", ""))
	if w.Code != 405 || w.Header().Get("Allow") != "GET, PATCH" {
		t.Fatal("unsupported method was not explicit")
	}
}

func TestAuthPasswordPolicyAndErrorClasses(t *testing.T) {
	for name, input := range map[string]string{"too-short": "Ab7", "no-digit": "abcdefghijkl", "no-letter": "123456789012", "oversize": strings.Repeat("a1", 65), "invalid-utf8": "abcdefghijk7\xff"} {
		t.Run(name, func(t *testing.T) {
			if validPassword(input, true) {
				t.Fatal("weak or invalid new password accepted")
			}
		})
	}
	if !validPassword("رمزآزمایشی۱۲۳۴۵", true) || !validPassword("  SecretNew7  ", true) || !validPassword("abc1", true) || !validPassword(strings.Repeat("a1", 64), true) || !validPassword("x", false) {
		t.Fatal("valid byte-preserving password rejected")
	}
	w := httptest.NewRecorder()
	writeAuthFailure(w, password.ErrBusy)
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatal("KDF saturation was not explicit")
	}
	for _, peer := range []string{"host.example:1234", "192.0.2.1:invalid", "192.0.2.1", "[fe80::1%eth0]:1234"} {
		r := authTestRequest("POST", "/api/v1/auth/login", "")
		r.RemoteAddr = peer
		r.Header.Set("X-Forwarded-For", "192.0.2.1")
		if _, err := requestIP(r); err == nil {
			t.Fatal("untrusted remote/header address accepted")
		}
	}
}

func TestAuthTLSAndBoundedAdmission(t *testing.T) {
	h := &authHandler{store: &identity.Store{}, origin: "https://panel.example.test", slots: make(chan struct{}, 1)}
	h.slots <- struct{}{}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, authTestRequest("GET", "/api/v1/auth/status", ""))
	if w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Fatal("admission queued or bypassed capacity")
	}
	<-h.slots
	r := authTestRequest("POST", "/api/v1/auth/setup", `{"username":"SyntheticAdmin","password":"SyntheticPassword7"}`)
	ctx, cancel := context.WithCancel(r.Context())
	cancel()
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r.WithContext(ctx))
	if w.Code != 503 || len(w.Result().Cookies()) != 0 {
		t.Fatal("canceled request succeeded or issued cookies")
	}
	r = authTestRequest("POST", "/api/v1/auth/login", `{}`)
	r.TLS = nil
	r.Header.Set("X-Forwarded-Proto", "https")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 400 || len(w.Result().Cookies()) != 0 {
		t.Fatal("Forwarded header replaced actual TLS")
	}
}

type authPGEnv struct {
	store  *identity.Store
	pool   *pgxpool.Pool
	ctx    context.Context
	server *httptest.Server
	client *http.Client
}

func authDatabase(t *testing.T, plaintext ...bool) *authPGEnv {
	t.Helper()
	file := os.Getenv("APADANA_TEST_DATABASE_URL_FILE")
	if file == "" {
		t.Skip("private PostgreSQL DSN file absent; HTTP/PG NOT_RUN")
	}
	if !filepath.IsAbs(file) || filepath.Clean(file) != file {
		t.Fatal("unsafe private DSN path")
	}
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > 4096 {
		t.Fatal("invalid private DSN file")
	}
	if runtime.GOOS == "linux" && info.Mode().Perm() != 0600 {
		t.Fatal("private DSN file permissions invalid")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal("cannot read private DSN file")
	}
	defer clear(data)
	cfg, err := pgxpool.ParseConfig(strings.TrimSpace(string(data)))
	if err != nil || !regexp.MustCompile(`^apadana_go_test[A-Za-z0-9_]*$`).MatchString(cfg.ConnConfig.Database) {
		t.Fatal("HTTP fixture database is not isolated")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	cfg.MaxConns = 8
	control, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		cancel()
		t.Fatal("cannot open private test DB")
	}
	var entropy [16]byte
	if _, err = rand.Read(entropy[:]); err != nil {
		control.Close()
		cancel()
		t.Fatal("cannot name private schema")
	}
	schema := "auth_http_test_" + hex.EncodeToString(entropy[:])
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err = control.Exec(ctx, `CREATE SCHEMA `+quoted); err != nil {
		control.Close()
		cancel()
		t.Fatal("cannot create private HTTP schema")
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		cleanup, done := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = control.Exec(cleanup, `DROP SCHEMA `+quoted+` CASCADE`)
		done()
		control.Close()
		cancel()
		t.Fatal("cannot open HTTP schema pool")
	}
	t.Cleanup(func() {
		pool.Close()
		cleanup, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		if regexp.MustCompile(`^auth_http_test_[0-9a-f]{32}$`).MatchString(schema) {
			if _, err := control.Exec(cleanup, `DROP SCHEMA `+quoted+` CASCADE`); err != nil {
				t.Error("private HTTP schema cleanup failed")
			}
		} else {
			t.Error("refused unknown HTTP schema cleanup")
		}
		control.Close()
		cancel()
	})
	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatal("HTTP fixture migration failed")
	}
	store, err := identity.NewStore(pool)
	if err != nil {
		t.Fatal("cannot create HTTP identity store")
	}
	var delegate atomic.Value
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := delegate.Load()
		if v == nil {
			http.Error(w, "initializing", 503)
			return
		}
		v.(http.Handler).ServeHTTP(w, r)
	}))
	if len(plaintext) == 1 && plaintext[0] {
		server.Start()
	} else {
		server.StartTLS()
	}
	t.Cleanup(server.Close)
	handler, err := NewAuthHandler(store, AuthConfig{Origin: server.URL, MaxInFlight: 4})
	if err != nil {
		t.Fatal("cannot initialize real HTTP auth handler")
	}
	delegate.Store(handler)
	client := server.Client()
	client.Timeout = 10 * time.Second
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create cookie jar")
	}
	client.Jar = jar
	return &authPGEnv{store, pool, ctx, server, client}
}

func authCall(t *testing.T, e *authPGEnv, client *http.Client, method, path string, payload map[string]string, headers map[string]string) (*http.Response, map[string]json.RawMessage) {
	t.Helper()
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal("cannot encode synthetic request")
		}
		body = strings.NewReader(string(data))
		defer clear(data)
	}
	r, err := http.NewRequestWithContext(e.ctx, method, e.server.URL+path, body)
	if err != nil {
		t.Fatal("cannot construct synthetic HTTP request")
	}
	if payload != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if method == "POST" || method == "PATCH" {
		r.Header.Set("Origin", e.server.URL)
	}
	for name, value := range headers {
		if value == "" {
			r.Header.Del(name)
		} else {
			r.Header.Set(name, value)
		}
	}
	response, err := client.Do(r)
	if err != nil {
		t.Fatal("synthetic TLS auth request failed")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 8193))
	response.Body.Close()
	defer clear(data)
	if err != nil || len(data) > 8192 {
		t.Fatal("invalid bounded HTTP response")
	}
	result := map[string]json.RawMessage{}
	if len(data) != 0 {
		if err := json.Unmarshal(data, &result); err != nil {
			t.Fatal("response was not safe JSON")
		}
	}
	if response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("auth response omitted no-store")
	}
	return response, result
}

func authField(t *testing.T, value json.RawMessage) string {
	t.Helper()
	var text string
	if json.Unmarshal(value, &text) != nil {
		t.Fatal("missing string field")
	}
	return text
}
func seedSetupToken(t *testing.T, e *authPGEnv) string {
	t.Helper()
	text, hash, err := setupgate.Token()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.pool.Exec(e.ctx, `INSERT INTO panel_setup(id, token_hash) VALUES(1,$1) ON CONFLICT (id) DO UPDATE SET token_hash=EXCLUDED.token_hash`, hash[:]); err != nil {
		t.Fatal(err)
	}
	return text
}

func authSetup(t *testing.T, e *authPGEnv) (string, string) {
	t.Helper()
	response, data := authCall(t, e, e.client, "POST", "/api/v1/auth/setup", map[string]string{"username": "SyntheticAdmin", "password": "SyntheticPassword7", "token": seedSetupToken(t, e)}, nil)
	if response.StatusCode != 201 {
		t.Fatal("real setup over TLS failed")
	}
	for _, cookie := range response.Cookies() {
		if !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" || cookie.Domain != "" || cookie.MaxAge != 43200 || cookie.Name == "apadana_session" && !cookie.HttpOnly || cookie.Name == "apadana_csrf" && cookie.HttpOnly {
			t.Fatal("session/CSRF cookie attributes are not strict")
		}
	}
	if len(response.Cookies()) != 2 || authField(t, data["token_type"]) != "Bearer" {
		t.Fatal("auth token wire shape incorrect")
	}
	var admin adminProfile
	if json.Unmarshal(data["admin"], &admin) != nil || admin.ID < 1 || admin.ID > 9007199254740991 || admin.Role != "admin" || len(admin.Permissions) != 1 || admin.Permissions[0] != "admin.full" || admin.MFAEnabled {
		t.Fatal("admin profile wire shape incorrect")
	}
	return authField(t, data["access_token"]), authField(t, data["csrf_token"])
}

func TestAuthPGSetupTokenRequired(t *testing.T) {
	e := authDatabase(t)
	bad := strings.Repeat("ab", 32)
	response, data := authCall(t, e, e.client, "POST", "/api/v1/auth/setup", map[string]string{"username": "SyntheticAdmin", "password": "SyntheticPassword7", "token": bad}, nil)
	if response.StatusCode != 401 || authField(t, data["detail"]) != "setup link required" {
		t.Fatal("missing setup link was not rejected")
	}
	token := seedSetupToken(t, e)
	response, _ = authCall(t, e, e.client, "POST", "/api/v1/auth/setup", map[string]string{"username": "SyntheticAdmin", "password": "SyntheticPassword7", "token": token}, nil)
	if response.StatusCode != 201 {
		t.Fatal("valid setup link was rejected")
	}
	response, data = authCall(t, e, e.client, "POST", "/api/v1/auth/setup", map[string]string{"username": "SyntheticAdmin", "password": "SyntheticPassword7", "token": token}, nil)
	if response.StatusCode != 404 || authField(t, data["detail"]) != "not found" {
		t.Fatal("setup stayed open after the administrator existed")
	}
}

func TestAuthPGTLSSetupMeChangeLogout(t *testing.T) {
	e := authDatabase(t)
	response, data := authCall(t, e, e.client, "GET", "/api/v1/auth/status", nil, nil)
	if response.StatusCode != 200 || string(data["setup_required"]) != "true" {
		t.Fatal("bootstrap status not real")
	}
	oldToken, csrf := authSetup(t, e)
	response, data = authCall(t, e, e.client, "GET", "/api/v1/auth/me", nil, nil)
	if response.StatusCode != 200 || data["admin"] != nil || authField(t, data["username"]) != "SyntheticAdmin" || authField(t, data["csrf_token"]) != csrf {
		t.Fatal("me was not flat or rotated CSRF")
	}
	before, err := e.store.Credential(e.ctx, "SyntheticAdmin")
	if err != nil {
		t.Fatal("cannot read private credential before PATCH")
	}
	response, _ = authCall(t, e, e.client, "PATCH", "/api/v1/auth/me", map[string]string{"current_password": "wrong synthetic 7", "username": "NewAdmin", "new_password": ""}, map[string]string{"X-CSRF-Token": csrf})
	if response.StatusCode != 401 {
		t.Fatal("PATCH did not verify current password")
	}
	response, data = authCall(t, e, e.client, "PATCH", "/api/v1/auth/me", map[string]string{"current_password": "SyntheticPassword7", "username": "NewAdmin", "new_password": ""}, map[string]string{"X-CSRF-Token": csrf})
	if response.StatusCode != 200 {
		t.Fatal("credential PATCH failed")
	}
	newToken, newCSRF := authField(t, data["access_token"]), authField(t, data["csrf_token"])
	if newToken == oldToken || newCSRF == csrf {
		t.Fatal("credential PATCH did not rotate session")
	}
	after, err := e.store.Credential(e.ctx, "NewAdmin")
	if err != nil || after.PasswordHash != before.PasswordHash || after.Epoch != before.Epoch+1 {
		t.Fatal("empty new password changed hash or lost epoch")
	}
	bare := e.server.Client()
	bare.Timeout = 10 * time.Second
	response, _ = authCall(t, e, bare, "GET", "/api/v1/auth/me", nil, map[string]string{"Authorization": "Bearer " + oldToken})
	if response.StatusCode != 401 {
		t.Fatal("old epoch bearer remained valid")
	}
	response, _ = authCall(t, e, e.client, "POST", "/api/v1/auth/logout", nil, map[string]string{"X-CSRF-Token": newCSRF})
	if response.StatusCode != 204 || len(response.Cookies()) != 2 {
		t.Fatal("logout did not revoke and clear both cookies")
	}
	for _, cookie := range response.Cookies() {
		if cookie.MaxAge >= 0 || !cookie.Secure || cookie.Path != "/" || cookie.SameSite != http.SameSiteStrictMode {
			t.Fatal("logout cookie clearing attributes changed")
		}
	}
	response, _ = authCall(t, e, bare, "GET", "/api/v1/auth/me", nil, map[string]string{"Authorization": "Bearer " + newToken})
	if response.StatusCode != 401 {
		t.Fatal("logged-out bearer remained valid")
	}
	u, _ := url.Parse(e.server.URL)
	if len(e.client.Jar.Cookies(u)) != 0 {
		t.Fatal("browser jar retained auth cookies after revoke")
	}
}

func TestAuthPGLoginWrongUnknownAndMFAFailClosed(t *testing.T) {
	e := authDatabase(t)
	authSetup(t, e)
	for _, username := range []string{"SyntheticAdmin", "UnknownAdmin"} {
		response, data := authCall(t, e, e.client, "POST", "/api/v1/auth/login", map[string]string{"username": username, "password": "wrong synthetic 7"}, nil)
		if response.StatusCode != 401 || authField(t, data["detail"]) != "invalid username or password" || len(response.Cookies()) != 0 {
			t.Fatal("invalid/unknown username did not share safe mismatch response")
		}
	}
	response, data := authCall(t, e, e.client, "POST", "/api/v1/auth/login", map[string]string{"username": "syntheticadmin", "password": "SyntheticPassword7"}, nil)
	if response.StatusCode != 401 || authField(t, data["detail"]) != "invalid username or password" {
		t.Fatal("a username in another case logged in")
	}
	response, data = authCall(t, e, e.client, "POST", "/api/v1/auth/login", map[string]string{"username": "SyntheticAdmin", "password": "SyntheticPassword7"}, nil)
	if response.StatusCode != 200 || authField(t, data["access_token"]) == "" {
		t.Fatal("real login over TLS failed")
	}
	csrf := authField(t, data["csrf_token"])
	if _, err := e.pool.Exec(e.ctx, `UPDATE identity_admins SET mfa_enabled=true`); err != nil {
		t.Fatal("cannot create private MFA state")
	}
	response, data = authCall(t, e, e.client, "POST", "/api/v1/auth/login", map[string]string{"username": "SyntheticAdmin", "password": "SyntheticPassword7", "totp_code": "123456"}, nil)
	if response.StatusCode != 503 || authField(t, data["detail"]) != "two-factor verification unavailable" || len(response.Cookies()) != 0 {
		t.Fatal("MFA state was bypassed or fabricated")
	}
	response, _ = authCall(t, e, e.client, "POST", "/api/v1/auth/logout", nil, map[string]string{"X-CSRF-Token": csrf})
	if response.StatusCode != 204 {
		t.Fatal("MFA-unavailable state prevented authenticated revoke recovery")
	}
}

func TestAuthPGNonemptyNewPasswordReplacesProof(t *testing.T) {
	e := authDatabase(t)
	_, csrf := authSetup(t, e)
	before, err := e.store.Credential(e.ctx, "SyntheticAdmin")
	if err != nil {
		t.Fatal("cannot inspect private old credential")
	}
	response, _ := authCall(t, e, e.client, "PATCH", "/api/v1/auth/me", map[string]string{"current_password": "SyntheticPassword7", "username": "SyntheticAdmin", "new_password": "NewSyntheticPassword8"}, map[string]string{"X-CSRF-Token": csrf})
	if response.StatusCode != 200 {
		t.Fatal("nonempty password replacement failed")
	}
	after, err := e.store.Credential(e.ctx, "SyntheticAdmin")
	if err != nil || after.PasswordHash == before.PasswordHash || after.Epoch != before.Epoch+1 {
		t.Fatal("new password proof was not persisted")
	}
	response, _ = authCall(t, e, e.client, "POST", "/api/v1/auth/login", map[string]string{"username": "SyntheticAdmin", "password": "SyntheticPassword7"}, nil)
	if response.StatusCode != 401 {
		t.Fatal("old password remained valid")
	}
	response, _ = authCall(t, e, e.client, "POST", "/api/v1/auth/login", map[string]string{"username": "SyntheticAdmin", "password": "NewSyntheticPassword8"}, nil)
	if response.StatusCode != 200 {
		t.Fatal("replacement Argon2id password was not usable")
	}
}

func TestAuthPGCookieCSRFAndBearerPrecedence(t *testing.T) {
	e := authDatabase(t)
	token, csrf := authSetup(t, e)
	for name, headers := range map[string]map[string]string{
		"missing-csrf": {}, "forged-csrf": {"X-CSRF-Token": "forged"}, "foreign-origin": {"X-CSRF-Token": csrf, "Origin": "https://foreign.example.test"}, "missing-origin": {"X-CSRF-Token": csrf, "Origin": ""},
	} {
		t.Run(name, func(t *testing.T) {
			response, _ := authCall(t, e, e.client, "POST", "/api/v1/auth/logout", nil, headers)
			if response.StatusCode != 403 || len(response.Cookies()) != 0 {
				t.Fatal("cookie mutation passed without origin and derived CSRF")
			}
		})
	}
	response, _ := authCall(t, e, e.client, "GET", "/api/v1/auth/me", nil, map[string]string{"Authorization": "Bearer invalid"})
	if response.StatusCode != 401 {
		t.Fatal("invalid Bearer fell back to valid cookie")
	}
	bare := e.server.Client()
	bare.Timeout = 10 * time.Second
	response, _ = authCall(t, e, bare, "POST", "/api/v1/auth/logout", nil, map[string]string{"Authorization": "Bearer " + token, "Origin": ""})
	if response.StatusCode != 204 {
		t.Fatal("CLI bearer required a CSRF cookie or Origin")
	}
}

func TestAuthPGLogoutFailurePreservesCookiesAndSession(t *testing.T) {
	e := authDatabase(t)
	token, csrf := authSetup(t, e)
	if _, err := e.pool.Exec(e.ctx, `CREATE FUNCTION auth_http_test_revoke_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic-sensitive-database'; END $$; CREATE TRIGGER auth_http_test_revoke_fail BEFORE UPDATE ON identity_sessions FOR EACH ROW EXECUTE FUNCTION auth_http_test_revoke_fail()`); err != nil {
		t.Fatal("cannot install private revoke fault")
	}
	response, _ := authCall(t, e, e.client, "POST", "/api/v1/auth/logout", nil, map[string]string{"X-CSRF-Token": csrf})
	if response.StatusCode != 503 || len(response.Cookies()) != 0 {
		t.Fatal("DB failure became local-only logout success")
	}
	raw, err := decodeSession(token)
	if err != nil {
		t.Fatal("synthetic session encoding invalid")
	}
	defer clear(raw[:])
	if _, err := e.store.Authenticate(e.ctx, hashSession(raw)); err != nil {
		t.Fatal("failed revoke mutated persistent session")
	}
}

func TestAuthPGRateLimitConflictAndStoreFailure(t *testing.T) {
	e := authDatabase(t)
	_, csrf := authSetup(t, e)
	credential, err := e.store.Credential(e.ctx, "SyntheticAdmin")
	if err != nil {
		t.Fatal("cannot inspect private fixture credential")
	}
	if _, err := e.pool.Exec(e.ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled) VALUES('OtherAdmin',$1,'admin',1,true,false)`, credential.PasswordHash); err != nil {
		t.Fatal("cannot create conflict fixture")
	}
	response, _ := authCall(t, e, e.client, "PATCH", "/api/v1/auth/me", map[string]string{"current_password": "SyntheticPassword7", "username": "OtherAdmin", "new_password": ""}, map[string]string{"X-CSRF-Token": csrf})
	if response.StatusCode != 409 || len(response.Cookies()) != 0 {
		t.Fatal("exact conflict was hidden or rotated cookie")
	}
	for range 6 {
		response, _ = authCall(t, e, e.client, "POST", "/api/v1/auth/login", map[string]string{"username": "SyntheticAdmin", "password": "SyntheticPassword7"}, nil)
		if response.StatusCode != 200 {
			t.Fatal("successful logins were rate limited")
		}
	}
	for range 4 {
		response, _ = authCall(t, e, e.client, "POST", "/api/v1/auth/login", map[string]string{"username": "SyntheticAdmin", "password": "wrong synthetic 7"}, nil)
		if response.StatusCode != 401 {
			t.Fatal("cannot seed failure fixture")
		}
	}
	response, _ = authCall(t, e, e.client, "POST", "/api/v1/auth/login", map[string]string{"username": "SyntheticAdmin", "password": "SyntheticPassword7"}, nil)
	if response.StatusCode != 200 {
		t.Fatal("four failures blocked the right password")
	}
	for range 5 {
		response, _ = authCall(t, e, e.client, "POST", "/api/v1/auth/login", map[string]string{"username": "SyntheticAdmin", "password": "wrong synthetic 7"}, nil)
		if response.StatusCode != 401 {
			t.Fatal("a success did not reset the failures")
		}
	}
	response, _ = authCall(t, e, e.client, "POST", "/api/v1/auth/login", map[string]string{"username": "SyntheticAdmin", "password": "SyntheticPassword7"}, nil)
	if response.StatusCode != 429 || response.Header.Get("Retry-After") == "" || len(response.Cookies()) != 0 {
		t.Fatal("five failures did not lock before the KDF")
	}
	e.pool.Close()
	response, _ = authCall(t, e, e.client, "GET", "/api/v1/auth/me", nil, nil)
	if response.StatusCode != 503 || len(response.Cookies()) != 0 {
		t.Fatal("DB failure became invalid credential or cookie success")
	}
}
