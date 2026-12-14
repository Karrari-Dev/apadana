package httpapi

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/panel/wgservice"
)

const wgHTTPTestOrigin = "https://panel.example.invalid"
const wgHTTPTestOperation = "11111111-1111-4111-8111-111111111111"

func wgHTTPTestRequest(method, path, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	r.Header.Set("Content-Type", "application/json")
	return r
}

func TestWGUsersHTTPConstructor(t *testing.T) {
	if h, err := NewWireGuardUsersHandler(nil, wgHTTPTestOrigin); err != ErrInvalid || h != nil {
		t.Fatal("nil service accepted")
	}
	for _, origin := range []string{"", "http://panel.example.invalid:80", "https://PANEL.example.invalid", "https://panel.example.invalid/path", "https://panel.example.invalid:443"} {
		t.Run(origin, func(t *testing.T) {
			if h, err := NewWireGuardUsersHandler(new(wgservice.Service), origin); err != ErrInvalid || h != nil {
				t.Fatal("invalid origin accepted")
			}
		})
	}
}

func TestWGUsersHTTPRejectsBeforeDomain(t *testing.T) {
	h, err := NewWireGuardUsersHandler(new(wgservice.Service), wgHTTPTestOrigin)
	if err != nil {
		t.Fatal("constructor failed")
	}
	for _, tc := range []struct {
		name, method, path, body string
		edit                     func(*http.Request)
		want                     int
	}{
		{"TLS", "GET", "/api/v1/users", "", func(r *http.Request) { r.TLS = nil; r.Header.Set("Forwarded", "proto=https") }, 400},
		{"unknown", "GET", "/api/v1/users/1/wireguard/config", "", nil, 404},
		{"anyconnectExport", "GET", "/api/v1/users/1/anyconnect/export", "", nil, 404},
		{"l2tpExport", "GET", "/api/v1/users/1/l2tp/export", "", nil, 404},
		{"method", "PUT", "/api/v1/users/1", "", nil, 405},
		{"retryGet", "GET", "/api/v1/users/1/wireguard/retry", "", nil, 405},
		{"resetGet", "GET", "/api/v1/users/1/usage/reset", "", nil, 405},
		{"resetMissingOperation", "POST", "/api/v1/users/1/usage/reset", "", nil, 400},
		{"resetMissingCAS", "POST", "/api/v1/users/1/usage/reset", "", func(r *http.Request) { r.Header.Set("Idempotency-Key", wgHTTPTestOperation) }, 428},
		{"resetBody", "POST", "/api/v1/users/1/usage/reset", "{}", func(r *http.Request) {
			r.Header.Set("Idempotency-Key", wgHTTPTestOperation)
			r.Header.Set("If-Match", `"1"`)
		}, 400},
		{"retryMissingOperation", "POST", "/api/v1/users/1/wireguard/retry", "{}", nil, 400},
		{"retryMissingCAS", "POST", "/api/v1/users/1/wireguard/retry", "{}", func(r *http.Request) { r.Header.Set("Idempotency-Key", wgHTTPTestOperation) }, 428},
		{"retryUnexpectedCommand", "POST", "/api/v1/users/1/wireguard/retry", `{"command_id":"untrusted"}`, func(r *http.Request) {
			r.Header.Set("Idempotency-Key", wgHTTPTestOperation)
			r.Header.Set("If-Match", `"1"`)
		}, 400},
		{"zeroID", "GET", "/api/v1/users/0", "", nil, 400},
		{"unsafeID", "GET", "/api/v1/users/9007199254740992", "", nil, 400},
		{"aliasID", "GET", "/api/v1/users/01", "", nil, 400},
		{"rawPath", "GET", "/api/v1/users/%31", "", nil, 404},
		{"missingAuth", "GET", "/api/v1/users", "", func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"duplicateAuth", "GET", "/api/v1/users", "", func(r *http.Request) { r.Header.Add("Authorization", "Bearer DO-NOT-ECHO") }, 401},
		{"foreignOrigin", "GET", "/api/v1/users", "", func(r *http.Request) { r.Header.Set("Origin", "https://foreign.invalid") }, 403},
		{"duplicateOrigin", "POST", "/api/v1/users", "{}", func(r *http.Request) {
			r.Header.Add("Origin", wgHTTPTestOrigin)
			r.Header.Add("Origin", wgHTTPTestOrigin)
		}, 403},
		{"browserMissingOrigin", "POST", "/api/v1/users", "{}", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin") }, 403},
		{"missingOperation", "POST", "/api/v1/users", "{}", nil, 400},
		{"duplicateOperation", "POST", "/api/v1/users", "{}", func(r *http.Request) {
			r.Header.Add("Idempotency-Key", wgHTTPTestOperation)
			r.Header.Add("Idempotency-Key", wgHTTPTestOperation)
		}, 400},
		{"missingCAS", "DELETE", "/api/v1/users/1", "", func(r *http.Request) { r.Header.Set("Idempotency-Key", wgHTTPTestOperation) }, 428},
		{"weakCAS", "DELETE", "/api/v1/users/1", "", func(r *http.Request) {
			r.Header.Set("Idempotency-Key", wgHTTPTestOperation)
			r.Header.Set("If-Match", `W/"1"`)
		}, 400},
		{"getBody", "GET", "/api/v1/users/1", "DO-NOT-ECHO", nil, 400},
		{"unknownQuery", "GET", "/api/v1/users?unknown=true", "", nil, 422},
		{"duplicateQuery", "GET", "/api/v1/users?limit=1&limit=2", "", nil, 422},
		{"widePage", "GET", "/api/v1/users?limit=201", "", nil, 422},
		{"hugeOffset", "GET", "/api/v1/users?offset=1000001", "", nil, 422},
		{"queryOnUser", "GET", "/api/v1/users/1?online=true", "", nil, 400},
		{"unknownField", "POST", "/api/v1/users", `{"password":"DO-NOT-ECHO"}`, func(r *http.Request) { r.Header.Set("Idempotency-Key", wgHTTPTestOperation) }, 400},
		{"duplicateBody", "POST", "/api/v1/users", `{"username":"first","username":"second"}`, func(r *http.Request) { r.Header.Set("Idempotency-Key", wgHTTPTestOperation) }, 400},
		{"ambiguousVolume", "PATCH", "/api/v1/users/1", `{"data_limit_bytes":null,"data_limit_gb":1}`, func(r *http.Request) {
			r.Header.Set("Idempotency-Key", wgHTTPTestOperation)
			r.Header.Set("If-Match", `"1"`)
		}, 400},
		{"cancelled", "GET", "/api/v1/users", "", func(r *http.Request) {
			ctx, cancel := context.WithCancel(r.Context())
			cancel()
			*r = *r.WithContext(ctx)
		}, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := wgHTTPTestRequest(tc.method, tc.path, tc.body)
			if tc.edit != nil {
				tc.edit(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status %d want %d", w.Code, tc.want)
			}
			if strings.Contains(w.Body.String(), "DO-NOT-ECHO") {
				t.Fatal("request content reflected")
			}
			if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("response guards missing")
			}
		})
	}
}

func TestWGUsersHTTPCookieCSRF(t *testing.T) {
	h, _ := NewWireGuardUsersHandler(new(wgservice.Service), wgHTTPTestOrigin)
	var raw [32]byte
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	for _, tc := range []struct{ name, origin, header, cookie string }{
		{"missingOrigin", "", csrfFor(raw), csrfFor(raw)},
		{"missingHeader", wgHTTPTestOrigin, "", csrfFor(raw)},
		{"missingCookie", wgHTTPTestOrigin, csrfFor(raw), ""},
		{"wrongCSRF", wgHTTPTestOrigin, "DO-NOT-ECHO", csrfFor(raw)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := wgHTTPTestRequest("POST", "/api/v1/users", "{}")
			r.Header.Del("Authorization")
			r.AddCookie(&http.Cookie{Name: "apadana_session", Value: token})
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.header != "" {
				r.Header.Set("X-CSRF-Token", tc.header)
			}
			if tc.cookie != "" {
				r.AddCookie(&http.Cookie{Name: "apadana_csrf", Value: tc.cookie})
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 403 {
				t.Fatal("cookie mutation bypassed Origin/CSRF")
			}
		})
	}
}

func TestWGUsersHTTPSharedAdmission(t *testing.T) {
	base, _ := NewWireGuardUsersHandler(new(wgservice.Service), wgHTTPTestOrigin)
	h := base.(*wireGuardUsersHandler)
	copy := *h
	for range 16 {
		h.slots <- struct{}{}
	}
	w := httptest.NewRecorder()
	copy.ServeHTTP(w, wgHTTPTestRequest("GET", "/api/v1/users", ""))
	if w.Code != 503 || w.Header().Get("Retry-After") != "1" {
		t.Fatal("copy did not share bounded admission")
	}
	for range 16 {
		<-h.slots
	}
}

func TestWGUsersStrictBody(t *testing.T) {
	for _, tc := range []struct{ name, body, contentType string }{
		{"rootArray", `[]`, "application/json"},
		{"rootNull", `null`, "application/json"},
		{"rootNumber", `1`, "application/json"},
		{"trailing", `{} {}`, "application/json"},
		{"nestedDuplicate", `{"unknown":{"x":1,"x":2}}`, "application/json"},
		{"escapedDuplicate", `{"username":"one","user\u006eame":"two"}`, "application/json"},
		{"invalidSurrogate", `{"note":"\ud800"}`, "application/json"},
		{"oversize", `{"note":"` + strings.Repeat("a", 16384) + `"}`, "application/json"},
		{"deep", `{"x":[[[[[[[[[0]]]]]]]]]}`, "application/json"},
		{"wrongMedia", `{}`, "text/plain"},
		{"wrongCharset", `{}`, "application/json; charset=latin1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := wgHTTPTestRequest("POST", "/api/v1/users", tc.body)
			r.Header.Set("Content-Type", tc.contentType)
			if _, err := wgReadUserObject(r); err == nil {
				t.Fatal("invalid JSON/framing accepted")
			}
		})
	}
}

func wgHTTPParsePatch(t *testing.T, body string) (wgservice.ChangeInput, error) {
	t.Helper()
	r := wgHTTPTestRequest("PATCH", "/api/v1/users/1", body)
	object, err := wgReadUserObject(r)
	if err != nil {
		return wgservice.ChangeInput{}, err
	}
	return wgUserPatch(object)
}

func TestWGUsersPatchPresenceAndNull(t *testing.T) {
	p, err := wgHTTPParsePatch(t, `{"note":null,"data_limit_bytes":null,"speed_limit_kbps":null,"max_connections":null,"node_ids":null,"is_active":false}`)
	if err != nil || !p.Note.Present || p.Note.Value != nil || !p.Policy.VolumeBytes.Present || p.Policy.VolumeBytes.Value != nil || !p.Policy.SpeedKbps.Present || p.Policy.SpeedKbps.Value != nil || !p.Policy.MaxConnections.Present || p.Policy.MaxConnections.Value != nil || p.NodeIDs.Present || !p.Active.Present || p.Active.Value || p.Username.Present {
		t.Fatal("PATCH omitted/null/false semantics lost")
	}
	for _, body := range []string{`{}`, `{"node_ids":null}`, `{"username":null}`, `{"is_active":null}`, `{"tags":null}`, `{"tags":[null]}`, `{"node_ids":[]}`, `{"node_ids":[9007199254740992]}`, `{"max_connections":0}`, `{"wireguard_devices":null}`, `{"wireguard_devices":"2"}`, `{"speed_limit_kbps":-1}`, `{"wireguard_enabled":"true"}`, `{"data_limit_bytes":1,"data_limit_mb":1}`, `{"expiry_type":"unknown"}`, `{"role":"admin"}`} {
		t.Run(body, func(t *testing.T) {
			if _, err := wgHTTPParsePatch(t, body); err == nil {
				t.Fatal("invalid/empty partial request accepted")
			}
		})
	}
}

func TestWGUsersExactDecimalVolume(t *testing.T) {
	for _, tc := range []struct {
		body string
		want int64
	}{
		{`{"data_limit_mb":0.5}`, 500000},
		{`{"data_limit_gb":0.000000001}`, 1},
		{`{"data_limit_mb":1e-6}`, 1},
		{`{"data_limit_bytes":0}`, 0},
		{`{"data_limit_bytes":9223372036854775807}`, 9223372036854775807},
	} {
		t.Run(tc.body, func(t *testing.T) {
			p, err := wgHTTPParsePatch(t, tc.body)
			if err != nil || !p.Policy.VolumeBytes.Present || p.Policy.VolumeBytes.Value == nil || *p.Policy.VolumeBytes.Value != tc.want {
				t.Fatal("exact decimal bytes changed")
			}
		})
	}
	for _, body := range []string{`{"data_limit_mb":0.0000001}`, `{"data_limit_gb":9223372036854775807}`, `{"data_limit_gb":1e999999999}`, `{"data_limit_mb":"1"}`, `{"data_limit_bytes":1.0}`, `{"data_limit_bytes":-1}`} {
		t.Run(body, func(t *testing.T) {
			if _, err := wgHTTPParsePatch(t, body); err == nil {
				t.Fatal("lossy/invalid volume accepted")
			}
		})
	}
}

func TestWGUsersCreatePreservesPolicyAndExplicitNodes(t *testing.T) {
	empty, err := wgHTTPParsePatch(t, `{"username":"user_1","wireguard_enabled":true,"node_ids":[1],"data_limit_bytes":null,"data_limit_mb":null,"data_limit_gb":null}`)
	if err != nil || !empty.Policy.VolumeBytes.Present || empty.Policy.VolumeBytes.Value != nil {
		t.Fatal("empty volume aliases were not one unlimited value")
	}
	created, err := wgCreateInput(empty)
	if err != nil || created.Policy.VolumeBytes != nil {
		t.Fatal("empty volume did not create an unlimited account")
	}
	p, err := wgHTTPParsePatch(t, `{"username":"user_1","wireguard_enabled":true,"node_ids":[2,1],"max_connections":2,"expiry_type":"duration_days","expiry_days":30}`)
	if err != nil {
		t.Fatal("valid typed request rejected")
	}
	in, err := wgCreateInput(p)
	if err != nil || !in.Active || !in.Policy.WireGuardEnabled || in.Policy.ConnectionMode != "strict" || in.Policy.MaxConnections == nil || *in.Policy.MaxConnections != 2 || in.Policy.ExpiryType != "duration_days" || in.Policy.ExpiryDays == nil || *in.Policy.ExpiryDays != 30 || !reflect.DeepEqual(in.NodeIDs, []int64{2, 1}) {
		t.Fatal("input policy was silently dropped")
	}

	p, err = wgHTTPParsePatch(t, `{"username":"user_1","wireguard_enabled":true}`)
	if err != nil {
		t.Fatal("typed patch failed")
	}
	if _, err = wgCreateInput(p); err == nil {
		t.Fatal("implicit node assignment accepted")
	}
}

func TestWGUsersStrongRevision(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  int64
		code  int
	}{{`"1"`, 1, 0}, {`"9223372036854775807"`, 9223372036854775807, 0}, {"", 0, 428}, {`1`, 0, 400}, {`"01"`, 0, 400}, {`"0"`, 0, 400}, {`"-1"`, 0, 400}, {`*`, 0, 400}, {`W/"1"`, 0, 400}, {`"1","2"`, 0, 400}, {`"9223372036854775808"`, 0, 400}} {
		t.Run(tc.value, func(t *testing.T) {
			r := wgHTTPTestRequest("PATCH", "/api/v1/users/1", "")
			if tc.value != "" {
				r.Header.Set("If-Match", tc.value)
			}
			n, code := wgRevisionHeader(r)
			if n != tc.want || code != tc.code {
				t.Fatal("CAS precondition changed")
			}
		})
	}
}

func TestWGUsersRekeyAndOperationBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"typed", `{"node_id":1,"expected_generation":2,"expected_peer_revision":3}`, true},
		{"missing", `{"node_id":1,"expected_generation":2}`, false},
		{"extra", `{"node_id":1,"expected_generation":2,"expected_peer_revision":3,"role":"admin"}`, false},
		{"unsafeNode", `{"node_id":9007199254740992,"expected_generation":2,"expected_peer_revision":3}`, false},
		{"nullGeneration", `{"node_id":1,"expected_generation":null,"expected_peer_revision":3}`, false},
		{"zeroRevision", `{"node_id":1,"expected_generation":2,"expected_peer_revision":0}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := wgHTTPTestRequest("POST", "/api/v1/users/1/wireguard/rekey", tc.body)
			body, err := wgReadUserObject(r)
			if err != nil {
				t.Fatal("syntactic fixture rejected")
			}
			node, gen, rev, err := wgRekeyBody(body)
			if (err == nil) != tc.valid || tc.valid && (node != 1 || gen != 2 || rev != 3) {
				t.Fatal("rekey selector/CAS changed")
			}
		})
	}
	for _, key := range []string{"", "00000000-0000-0000-0000-000000000000", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", wgHTTPTestOperation + " "} {
		t.Run("operation_"+key, func(t *testing.T) {
			r := wgHTTPTestRequest("POST", "/api/v1/users", "")
			r.Header.Set("Idempotency-Key", key)
			if _, ok := wgOperationHeader(r); ok {
				t.Fatal("noncanonical operation key accepted")
			}
		})
	}
}

func TestWGUsersFilterBounds(t *testing.T) {
	f, err := wgUserFilter("limit=200&offset=1000000&username=arya&status=active,disabled,expired&protocol=wireguard&node_id=2,1&online=true")
	if err != nil || f.Limit != 200 || f.Offset != 1000000 || f.Search != "arya" || f.OnlineIDs == nil || !reflect.DeepEqual(f.Status, []string{"active", "disabled", "expired"}) || !reflect.DeepEqual(f.NodeIDs, []int64{2, 1}) {
		t.Fatal("valid bounded filter changed")
	}
	for _, query := range []string{"limit=0", "limit=201", "offset=-1", "limit=01", "status=unknown", "status=active,active", "protocol=unknown", "node_id=1,1", "node_id=01", "reseller_id=1", "online=false", "online=true&online=true", "limit=1&limit=1", "x=%zz", strings.Repeat("x", 2049)} {
		t.Run(query, func(t *testing.T) {
			if _, err := wgUserFilter(query); err == nil {
				t.Fatal("unbounded/unsupported filter accepted")
			}
		})
	}
}

func TestWGUsersSearchIsTrimmedLikeThePythonList(t *testing.T) {
	f, err := wgUserFilter("username=%20arya%20")
	if err != nil || f.Search != "arya" {
		t.Fatalf("padded search became %q %v", f.Search, err)
	}
	f, err = wgUserFilter("username=")
	if err != nil || f.Search != "" {
		t.Fatalf("empty search became %q %v", f.Search, err)
	}
	f, err = wgUserFilter("username=%20%20")
	if err != nil || f.Search != "" {
		t.Fatalf("blank search became %q %v", f.Search, err)
	}
}

func TestWGUsersPublicDTOExcludesInternalAndUnknownState(t *testing.T) {
	node := "22222222-2222-4222-8222-222222222222"
	a := users.Account{Intent: users.Intent{ResourceID: wgHTTPTestOperation, OwnerID: 987654, Username: "user_1", NodeIDs: []string{node}, Tags: []string{}, Policy: users.Policy{WireGuardEnabled: true, ConnectionMode: "strict", ExpiryType: "none"}, Active: true}, ID: 7, Revision: 2, CreatedAt: time.Unix(100, 0).UTC(), UpdatedAt: time.Unix(200, 0).UTC()}
	dtos, err := wgPublicUsers([]users.Account{a}, map[string]int64{node: 3})
	if err != nil || len(dtos) != 1 || !reflect.DeepEqual(dtos[0].NodeIDs, []int64{3}) {
		t.Fatal("public node mapping failed")
	}
	raw, err := json.Marshal(wgUserWriteDTO{wgUserDTO: dtos[0], Accepted: true, Replay: true, DesiredRevision: 2})
	if err != nil {
		t.Fatal("cannot encode explicit DTO")
	}
	for _, forbidden := range []string{node, wgHTTPTestOperation, "987654", "owner_id", "resource_id", "usage_", "native_status", "pending", "applied", "node_sync_state"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatal("internal identity or fabricated state escaped DTO")
		}
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object["id"] == nil || object["username"] == nil || string(object["replay"]) != "true" || string(object["accepted"]) != "true" {
		t.Fatal("write DTO was not flat/stable")
	}
	if _, err := wgPublicUsers([]users.Account{a}, nil); !errors.Is(err, wgservice.ErrStorage) {
		t.Fatal("missing public mapping fell back to UUID")
	}
	for _, value := range []any{dtos[0], &dtos[0], wgUserWriteDTO{wgUserDTO: dtos[0]}, wgUsersPageDTO{Items: dtos}} {
		if strings.Contains(fmt.Sprintf("%+v", value), "user_1") {
			t.Fatal("implicit DTO formatting exposed account")
		}
	}
}

func TestWGUsersFailureMappingNeverEchoesPrivateDetail(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status int
		detail string
	}{
		{"unsupported", wgservice.ErrUnsupportedPolicy, 422, "requested user policy is not implemented"},
		{"auth", wgservice.ErrUnauthorized, 401, "authentication required"},
		{"role", wgservice.ErrForbidden, 403, "role is not permitted"},
		{"missing", wgservice.ErrNotFound, 404, "user or node not found"},
		{"conflict", wgservice.ErrConflict, 409, "user operation conflicts; refresh current state"},
		{"exhausted", wgservice.ErrExhausted, 409, "address pool exhausted"},
		{"invalid", wgservice.ErrInvalid, 400, "invalid user request"},
		{"storage", errors.New("DO-NOT-ECHO SQL credential detail"), 503, "user storage failed"},
		{"known storage", wgservice.ErrStorage, 503, "user storage failed"},
		{"deadline", context.DeadlineExceeded, 503, "user request timed out; retry"},
		{"canceled", context.Canceled, 503, "user request canceled; retry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			writeWGUsersFailure(w, tc.err)
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.detail) || strings.Contains(w.Body.String(), "DO-NOT-ECHO") || strings.Contains(w.Body.String(), "users unavailable") {
				t.Fatal("error mapping leaked detail or claimed wrong state")
			}
		})
	}
}

func TestWGUsersReadBackNamesTheSavedAccount(t *testing.T) {
	w := httptest.NewRecorder()
	writeWGUsersReadBack(w, wgservice.ErrStorage)
	if w.Code != 503 || !strings.Contains(w.Body.String(), "saved user could not be read back; refresh") || strings.Contains(w.Body.String(), "users unavailable") {
		t.Fatal("a saved account was reported as unavailable")
	}
	w = httptest.NewRecorder()
	writeWGUsersReadBack(w, context.DeadlineExceeded)
	if w.Code != 503 || !strings.Contains(w.Body.String(), "user request timed out; retry") {
		t.Fatal("read-back deadline lost its own sentence")
	}
}

func TestWGUsersBudgetKeepsTheListApartFromAChange(t *testing.T) {
	if wgUsersBudget(http.MethodGet) != wgUsersReadBudget || wgUsersBudget(http.MethodPatch) != wgUsersChangeBudget || wgUsersBudget(http.MethodPost) != wgUsersChangeBudget || wgUsersChangeBudget <= wgUsersReadBudget {
		t.Fatal("a user change shares the list budget")
	}
}

func TestWGUsersWriteKeepsChangedSpeed(t *testing.T) {
	node := "22222222-2222-4222-8222-222222222222"
	speed := int64(2500)
	volume := int64(120000000)
	connections := int64(3)
	a := users.Account{Intent: users.Intent{ResourceID: wgHTTPTestOperation, OwnerID: 987654, Username: "user_1", NodeIDs: []string{node}, Tags: []string{}, Policy: users.Policy{WireGuardEnabled: true, VolumeBytes: &volume, SpeedKbps: &speed, MaxConnections: &connections, ConnectionMode: "strict", ExpiryType: "none"}, Active: true}, ID: 7, Revision: 3, CreatedAt: time.Unix(100, 0).UTC(), UpdatedAt: time.Unix(200, 0).UTC()}
	dtos, err := wgPublicUsers([]users.Account{a}, map[string]int64{node: 1})
	if err != nil || len(dtos) != 1 || dtos[0].WireGuardUsage.State != "unknown" {
		t.Fatal("saved account lost its public shape")
	}
	raw, err := json.Marshal(wgUserWriteDTO{wgUserDTO: dtos[0], Accepted: true, Replay: false, DesiredRevision: a.Revision})
	if err != nil {
		t.Fatal("cannot encode saved account")
	}
	var object map[string]any
	if json.Unmarshal(raw, &object) != nil || object["speed_limit_kbps"] != float64(speed) || object["data_limit_bytes"] != float64(volume) || object["max_connections"] != float64(connections) {
		t.Fatal("changed speed, volume, or connection cap was dropped")
	}
}

func TestWGUsersPasswordOnlyPatch(t *testing.T) {
	for body, want := range map[string]string{
		`{"openvpn_password":"abcd1234"}`: "openvpn",
		`{"l2tp_password":"abcd1234"}`:    "l2tp",
		`{"openvpn_password":"abcd1234","anyconnect_password":"efgh5678","l2tp_password":"ijkl9012"}`: "anyconnect,l2tp,openvpn",
	} {
		p, err := wgHTTPParsePatch(t, body)
		if err != nil || strings.Join(p.Credentials(), ",") != want {
			t.Fatal("password-only PATCH refused or lost a protocol", body, err)
		}
	}
	for _, body := range []string{`{"openvpn_password":""}`, `{"openvpn_password":null}`, `{"l2tp_password":"   "}`} {
		if _, err := wgHTTPParsePatch(t, body); err == nil {
			t.Fatal("empty password PATCH accepted", body)
		}
	}
}
