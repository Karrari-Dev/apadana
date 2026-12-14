package httpapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"apadana.local/apadana/internal/panel/apikey"
	"apadana.local/apadana/internal/panel/identity"
)

type fakeAdmins struct {
	admin identity.Admin
}

func (f fakeAdmins) Authenticate(context.Context, [32]byte) (identity.Admin, error) {
	return f.admin, nil
}

type fakeKeys struct {
	items []apikey.Key
	next  int64
	known string
}

func (f *fakeKeys) List(context.Context, identity.Admin) (apikey.View, error) {
	items := append([]apikey.Key{}, f.items...)
	return apikey.View{Items: items, Grantable: apikey.Grantable("admin"), Active: len(items), Max: apikey.MaxActive}, nil
}

func (f *fakeKeys) Create(_ context.Context, _ identity.Admin, in apikey.Input, _ apikey.Note) (apikey.Issued, error) {
	if len(f.items) >= apikey.MaxActive {
		return apikey.Issued{}, apikey.ErrCap
	}
	f.next++
	item := apikey.Key{ID: f.next, Name: in.Name, Prefix: "apadana_preview", Scopes: in.Scopes, Limit: apikey.RateLimit, Expires: in.Expires}
	f.items = append(f.items, item)
	return apikey.Issued{Key: item, Secret: "apadana_secret-shown-once"}, nil
}

func (f *fakeKeys) Revoke(_ context.Context, _ identity.Admin, id int64, _ apikey.Note) (apikey.Key, error) {
	for i, item := range f.items {
		if item.ID == id {
			f.items = append(f.items[:i], f.items[i+1:]...)
			return item, nil
		}
	}
	return apikey.Key{}, apikey.ErrNotFound
}

func (f *fakeKeys) Rotate(_ context.Context, owner identity.Admin, id int64, note apikey.Note) (apikey.Issued, error) {
	current, err := f.Revoke(context.Background(), owner, id, note)
	if err != nil {
		return apikey.Issued{}, err
	}
	return f.Create(context.Background(), owner, apikey.Input{Name: current.Name, Scopes: current.Scopes}, note)
}

func (f *fakeKeys) Authenticate(_ context.Context, secret string) (apikey.Principal, error) {
	if secret != f.known {
		return apikey.Principal{}, apikey.ErrUnauthenticated
	}
	return apikey.Principal{ID: 9, Admin: identity.Admin{ID: 1, Username: "owner", Role: "admin", Epoch: 1}, Scopes: map[string]struct{}{"users.read": {}}}, nil
}

func TestAPIKeysAreIssuedOnceAndStayOffTheKeyItself(t *testing.T) {
	known := "apadana_" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	keys := &fakeKeys{known: known}
	handler, err := NewAPIKeysHandler(fakeAdmins{admin: identity.Admin{ID: 1, Username: "owner", Role: "admin", Epoch: 1}}, keys, "https://panel.example.invalid")
	if err != nil {
		t.Fatal("handler was not created")
	}
	previous := keyGate
	UseAPIKeys(keys)
	t.Cleanup(func() { UseAPIKeys(previous) })
	created := keyCall(t, handler, http.MethodPost, "/api/v1/api-keys", `{"name":" bot ","scopes":["users.write","users.read"]}`)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"key":"apadana_secret-shown-once"`) || strings.Count(created.Body.String(), "apadana_secret-shown-once") != 1 {
		t.Fatal("create did not return the secret once")
	}
	listed := keyCall(t, handler, http.MethodGet, "/api/v1/api-keys", "")
	if listed.Code != 200 || strings.Contains(listed.Body.String(), "apadana_secret-shown-once") || !strings.Contains(listed.Body.String(), `"active_count":1`) || !strings.Contains(listed.Body.String(), "users.read") {
		t.Fatal("list exposed the secret or dropped the key")
	}
	denied := keyCall(t, handler, http.MethodPost, "/api/v1/api-keys", `{"name":"other","scopes":["api_keys.write"]}`)
	if denied.Code != 400 {
		t.Fatal("session-only scope was issued")
	}
	var body struct {
		ID int64 `json:"id"`
	}
	if json.Unmarshal(created.Body.Bytes(), &body) != nil || body.ID < 1 {
		t.Fatal("created key had no id")
	}
	rotated := keyCall(t, handler, http.MethodPost, "/api/v1/api-keys/"+strconv.FormatInt(body.ID, 10)+"/rotate", "")
	if rotated.Code != 200 || !strings.Contains(rotated.Body.String(), `"key":`) {
		t.Fatal("rotation did not issue a replacement secret")
	}
	removed := keyCall(t, handler, http.MethodDelete, "/api/v1/api-keys/"+strconv.FormatInt(body.ID, 10), "")
	if removed.Code != 404 {
		t.Fatal("rotated key was still revocable")
	}
	withKey := httptest.NewRequest(http.MethodGet, "/api/v1/api-keys", nil)
	withKey.TLS = &tls.ConnectionState{}
	withKey.Header.Set("X-Api-Key", known)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, withKey)
	if response.Code != 403 || !strings.Contains(response.Body.String(), "insufficient scope") {
		t.Fatal("an API key was allowed to manage API keys")
	}
}

func TestPrivilegedNodeRoutesStayOffAnOrdinaryKey(t *testing.T) {
	granted := map[string]struct{}{"nodes.read": {}, "nodes.write": {}}
	cases := []struct {
		method, path, scope string
	}{
		{http.MethodDelete, "/api/v1/nodes/4", "nodes.provision"},
		{http.MethodPost, "/api/v1/nodes/4/sync-users", "nodes.placement"},
		{http.MethodPost, "/api/v1/nodes/4/users", "nodes.placement"},
		{http.MethodPost, "/api/v1/nodes/4/decommission", "nodes.provision"},
		{http.MethodPost, "/api/v1/nodes/4/protocol-settings/wireguard/restart", "nodes.restart"},
		{http.MethodPut, "/api/v1/nodes/4/protocol-settings/wireguard/config", "protocols.config"},
		{http.MethodPatch, "/api/v1/nodes/4", "nodes.write"},
		{http.MethodGet, "/api/v1/nodes/4", "nodes.read"},
	}
	for _, item := range cases {
		request := httptest.NewRequest(item.method, item.path, nil)
		if nodeScope(request) != item.scope {
			t.Fatalf("%s %s used the wrong scope", item.method, item.path)
		}
		if item.scope != "nodes.read" && item.scope != "nodes.write" && apikey.Allows("admin", granted, item.scope) {
			t.Fatalf("%s was open to an ordinary node key", item.path)
		}
	}
}

func TestSessionRoutesIgnoreTheBrowserCookieWhenAKeyIsPresent(t *testing.T) {
	known := "apadana_" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	previous := keyGate
	UseAPIKeys(&fakeKeys{known: known})
	t.Cleanup(func() { UseAPIKeys(previous) })
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	request.Header.Set("X-Api-Key", known)
	request.AddCookie(&http.Cookie{Name: "session", Value: "present"})
	response := httptest.NewRecorder()
	if !rejectSessionOnlyKey(response, request) || response.Code != 403 || !strings.Contains(response.Body.String(), "admin session required") {
		t.Fatal("a browser session was accepted beside an API key")
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/resellers/me", nil)
	request.Header.Set("X-Api-Key", "apadana_"+base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)))
	response = httptest.NewRecorder()
	if !rejectSessionOnlyKey(response, request) || response.Code != 401 {
		t.Fatal("an unknown API key fell through to the session")
	}
}

func keyCall(t *testing.T, handler http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request := httptest.NewRequest(method, path, reader)
	request.TLS = &tls.ConnectionState{}
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}
