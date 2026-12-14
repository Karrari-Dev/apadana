package panelapi

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"apadana.local/apadana/internal/panel/panelsettings"
	"apadana.local/apadana/internal/panel/resellersvc"
)

func TestResellerPortServesOnlyItsConfiguredSubscriptionPath(t *testing.T) {
	token := strings.Repeat("12", 32)
	cases := []struct {
		path, prefix, want string
		code               int
	}{
		{"/sub/" + token, "", "/sub/" + token, 204},
		{"/shop7/" + token, "shop7", "/sub/" + token, 204},
		{"/shop7/" + token + "/wireguard", "shop7", "/api/v1/sub/" + token + "/wireguard", 204},
		{"/shop/seven/" + token, "shop/seven", "/sub/" + token, 204},
		{"/api/v1/sub/" + token + "/brand/logo", "shop/seven", "/api/v1/sub/" + token + "/brand/logo", 204},
		{"/sub/" + token, "shop/seven", "", 404},
		{"/login/", "shop/seven", "", 404},
		{"/api/v1/auth/status", "shop/seven", "", 404},
	}
	for _, c := range cases {
		var got string
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = r.URL.Path
			w.WriteHeader(204)
		})
		h := subscriptionDoor(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			routeResellerDoor(w, r, resellersvc.DoorAddress{Owner: 7, Path: c.prefix, Subscription: true}, next)
		}))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", c.path, nil))
		if w.Code != c.code || got != c.want {
			t.Errorf("%s on door %q: got %d %q, want %d %q", c.path, c.prefix, w.Code, got, c.code, c.want)
		}
	}
}

func TestResellerPanelRetainsItsOwnLoginAndAPIRoutes(t *testing.T) {
	for _, c := range []struct {
		path, want string
		code       int
	}{
		{"/shop/seven/login/", "/login/", 204},
		{"/shop/seven/api/v1/auth/status", "/api/v1/auth/status", 204},
		{"/login/", "", 404},
	} {
		var got string
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = r.URL.Path
			w.WriteHeader(204)
		})
		w := httptest.NewRecorder()
		routeResellerDoor(w, httptest.NewRequest("GET", c.path, nil), resellersvc.DoorAddress{Owner: 7, Path: "shop/seven"}, next)
		if w.Code != c.code || got != c.want {
			t.Errorf("%s: got %d %q; want %d %q", c.path, w.Code, got, c.code, c.want)
		}
	}
}

func TestResellerSubscriptionAuthorityUsesItsOwnPortAndScheme(t *testing.T) {
	doors := func(port int) (resellersvc.DoorAddress, bool) {
		switch port {
		case 32001:
			return resellersvc.DoorAddress{Owner: 7, Host: "panel.shop.example"}, true
		case 32002:
			return resellersvc.DoorAddress{Owner: 7, Host: "plain.shop.example", Subscription: true}, true
		case 32004:
			return resellersvc.DoorAddress{Owner: 9, Host: "fallback.shop.example", Subscription: true}, true
		}
		return resellersvc.DoorAddress{}, false
	}
	surface := func(kind string, id int64, host string) panelsettings.ResellerSurface {
		if id == 7 && kind == "panel" {
			return panelsettings.ResellerSurface{Host: "secure.shop.example", TLS: true}
		}
		if id == 9 && kind == "subscription" {
			return panelsettings.ResellerSurface{Host: "sub.other-shop.example", TLS: true}
		}
		return panelsettings.ResellerSurface{Host: host}
	}
	previous := sslAccess
	SetSSLAccess(func(host string) string {
		mode, _, _ := resellerAuthority(host, doors, surface)
		return mode
	})
	t.Cleanup(func() { SetSSLAccess(previous) })
	h := guardResellerDoor(guardConfiguredTransport("https://panel.owner.example:8443", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(204)
	})), doors, surface)
	for _, c := range []struct {
		origin string
		local  int
		code   int
	}{
		{"https://secure.shop.example:32001", 32001, 204},
		{"http://plain.shop.example:32002", 32002, 204},
		{"https://sub.other-shop.example:32004", 32004, 204},
		{"http://sub.other-shop.example:32004", 32004, 400},
		{"https://panel.owner.example:8443", 32002, 400},
		{"https://secure.shop.example:32001", 32004, 400},
	} {
		r := httptest.NewRequest("GET", c.origin+"/", nil)
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: c.local}))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.code {
			t.Errorf("%s on %d: got %d; want %d", c.origin, c.local, w.Code, c.code)
		}
	}
}
