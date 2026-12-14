package httpapi

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"apadana.local/apadana/internal/panel/apikey"
	"apadana.local/apadana/internal/panel/identity"
)

type hostStatsKeyGate struct {
	fakeKeys
	role string
}

func (g hostStatsKeyGate) Authenticate(context.Context, string) (apikey.Principal, error) {
	return apikey.Principal{
		ID: 9, Admin: identity.Admin{ID: 8, Role: g.role},
		Scopes: map[string]struct{}{"stats.read": {}},
	}, nil
}

func TestHostResourcesRequireAdminEvenWithStatsKey(t *testing.T) {
	previous := keyGate
	t.Cleanup(func() { UseAPIKeys(previous) })
	const origin = "https://panel.example.invalid"
	handler := &panelSettingsHandler{origin: origin}
	for _, endpoint := range []struct {
		path  string
		serve func(http.Handler, http.ResponseWriter, *http.Request)
	}{
		{"/api/v1/system/host", HostStatus},
		{"/api/v1/system/services/openvpn/journal", HandleServiceJournal},
	} {
		for _, tc := range []struct {
			role string
			code int
		}{{"reseller", 403}, {"admin", 200}} {
			UseAPIKeys(&hostStatsKeyGate{role: tc.role})
			req := httptest.NewRequest(http.MethodGet, origin+endpoint.path, nil)
			req.TLS = &tls.ConnectionState{}
			req.Header.Set("Authorization", "Bearer apadana_fixture")
			w := httptest.NewRecorder()
			endpoint.serve(handler, w, req)
			if w.Code != tc.code {
				t.Fatalf("%s %s got %d, want %d", tc.role, endpoint.path, w.Code, tc.code)
			}
		}
	}
}
