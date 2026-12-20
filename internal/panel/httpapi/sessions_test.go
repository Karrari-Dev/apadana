package httpapi

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/wgservice"
	"apadana.local/apadana/internal/protocols/sessionview"
)

type fixedSessions struct {
	rows []wgservice.ObservedSession
}

func (f fixedSessions) Current() []wgservice.ObservedSession { return f.rows }

func TestMergeKeepsFileRowsAndTheOpenVPNView(t *testing.T) {
	file := []sessionview.Row{{Protocol: "wireguard", ID: "ab", Subject: "device-user", Connected: 4}}
	extra := fixedSessions{rows: []wgservice.ObservedSession{
		{Name: "acct", ClientID: "7", RealHost: "198.51.100.9", Upload: 1, Download: 2, Connected: 8},
		{Name: "acct", ClientID: "7", RealHost: "198.51.100.9", Upload: 1, Download: 2, Connected: 8},
	}}
	got := mergeObserved(file, extra)
	if len(got) != 2 || got[0].Protocol != "wireguard" || got[1].Protocol != "openvpn" || got[1].ID != "7" || got[1].Subject != "acct" {
		t.Fatal("a live device was dropped")
	}
	again := mergeObserved([]sessionview.Row{{Protocol: "openvpn", ID: "7", Subject: "acct", Connected: 8}}, extra)
	if len(again) != 1 || again[0].Protocol != "openvpn" {
		t.Fatal("the view duplicated the file")
	}
}

func TestFreshEmptySnapshotDoesNotRestoreTheOpenVPNView(t *testing.T) {
	extra := fixedSessions{rows: []wgservice.ObservedSession{
		{Name: "acct", ClientID: "7", RealHost: "198.51.100.9", Upload: 1, Download: 2, Connected: 8},
	}}
	if got := projectObserved(nil, true, extra); len(got) != 0 {
		t.Fatal("an empty live list restored a disconnected session")
	}
	if got := projectObserved(nil, false, extra); len(got) != 1 || got[0].Protocol != "openvpn" || got[0].ID != "7" {
		t.Fatal("a missing list dropped the node view")
	}
}

func TestHiddenDisconnectStaysOutUntilTheSourceDropsIt(t *testing.T) {
	handler := &sessionsHandler{}
	handler.rememberDisconnect("openvpn:7")
	rows := []wgservice.PublicSession{{SessionID: "openvpn:7", UserID: 3}, {SessionID: "wireguard:ab", UserID: 4}}
	got := handler.withoutHidden(rows)
	if len(got) != 1 || got[0].SessionID != "wireguard:ab" {
		t.Fatal("a disconnected session stayed visible")
	}
	if again := handler.withoutHidden([]wgservice.PublicSession{{SessionID: "wireguard:ab", UserID: 4}}); len(again) != 1 {
		t.Fatal("another session was hidden")
	}
	if next := handler.withoutHidden([]wgservice.PublicSession{{SessionID: "openvpn:7", UserID: 3}}); len(next) != 1 || next[0].SessionID != "openvpn:7" {
		t.Fatal("a later connection stayed hidden")
	}
}

func TestSessionListKeepsEachDevice(t *testing.T) {
	rows := []wgservice.PublicSession{
		{SessionID: "openvpn:0", Username: "device-user", UserID: 7, Protocol: "openvpn", NodeID: 1, NodeName: "local", BytesUp: 3, BytesDown: 4, Active: true, ClientIP: "127.0.0.1"},
		{SessionID: "openvpn:1", Username: "device-user", UserID: 7, Protocol: "openvpn", NodeID: 1, NodeName: "local", BytesUp: 5, BytesDown: 6, Active: true, ClientIP: "127.0.0.2"},
	}
	page, total := selectSessions(rows, sessionQuery{limit: 1})
	if total != 2 || len(page) != 1 || page[0].SessionID != "openvpn:0" {
		t.Fatal("the page collapsed two devices")
	}
	filtered, total := selectSessions(rows, sessionQuery{username: "missing", limit: 50})
	if total != 0 || len(filtered) != 0 {
		t.Fatal("an unknown name matched")
	}
	wireguard, total := selectSessions(rows, sessionQuery{protocols: map[string]bool{"wireguard": true}, limit: 50})
	if total != 0 || len(wireguard) != 0 {
		t.Fatal("another protocol matched")
	}
	ids := onlineIDs(rows, nil)
	if len(ids) != 1 || ids[0] != 7 || onlineCounts(rows)["7"] != 2 {
		t.Fatal("online devices were not counted")
	}
	pageIDs, err := parseSessionQuery("/api/v1/sessions/online-user-ids", "ids=7,8")
	if err != nil || len(pageIDs.only) != 2 || !pageIDs.only[7] || onlineIDs(rows, pageIDs.only)[0] != 7 {
		t.Fatal("online ids were not limited to the page")
	}
	if _, err = parseSessionQuery("/api/v1/sessions/online-user-ids", "ids=7,7"); err == nil {
		t.Fatal("a repeated id was accepted")
	}
	query, err := parseSessionQuery("/api/v1/sessions", "active_only=true&limit=50&offset=0&protocol=openvpn")
	if err != nil || query.limit != 50 || !query.protocols["openvpn"] {
		t.Fatal("session filter")
	}
	if _, err = parseSessionQuery("/api/v1/sessions", "limit=0"); err == nil {
		t.Fatal("a zero page was accepted")
	}
	if _, err = parseSessionQuery("/api/v1/sessions/online-user-ids", "limit=1"); err == nil {
		t.Fatal("a filtered id list was accepted")
	}
	named, err := parseSessionQuery("/api/v1/sessions", "protocol=l2tp_ipsec&active_only=true")
	if err != nil || !named.protocols["l2tp_ipsec"] || !named.activeOnly {
		t.Fatal("l2tp filter")
	}
	alias, err := parseSessionQuery("/api/v1/sessions", "protocol=l2tp")
	if err != nil || !alias.protocols["l2tp_ipsec"] {
		t.Fatal("l2tp name")
	}
	quiet := append(rows, wgservice.PublicSession{SessionID: "wireguard:aa", Username: "device-user", UserID: 7, Protocol: "wireguard", Active: false})
	active, total := selectSessions(quiet, sessionQuery{activeOnly: true, limit: 50})
	if total != 2 || len(active) != 2 {
		t.Fatal("a quiet row stayed in the active list")
	}
}

func TestResellerLoginStaysPlaintext(t *testing.T) {
	SetExtraLoginOrigin(func(value string) bool { return value == "http://shop.example.test:9443" })
	t.Cleanup(func() { SetExtraLoginOrigin(nil) })
	request := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
	request.Host = "shop.example.test:9443"
	if !transportPermitted(request, "https://panel.example.test:8443") {
		t.Fatal("plain reseller login was rejected")
	}
	request.TLS = &tls.ConnectionState{}
	if transportPermitted(request, "https://panel.example.test:8443") {
		t.Fatal("reseller tls login was accepted")
	}
}

func TestResellerSessionCookieIsSeparate(t *testing.T) {
	SetExtraLoginOrigin(func(value string) bool { return value == "http://shop.example.test:9443" })
	SetLoginAdmit(func(host, role string, id int64) bool {
		if host == "shop.example.test:9443" {
			return role == "reseller" && id == 9
		}
		return role == "admin"
	})
	t.Cleanup(func() {
		SetExtraLoginOrigin(nil)
		SetLoginAdmit(nil)
	})
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	w := httptest.NewRecorder()
	setAuthCookies(w, token, "csrf-token", time.Now().Add(time.Hour), false, "shop.example.test:9443")
	names := map[string]bool{}
	for _, c := range w.Result().Cookies() {
		names[c.Name] = true
		if c.Secure {
			t.Fatal("reseller cookie was marked secure")
		}
	}
	if !names["apadana_reseller_session"] || !names["apadana_reseller_csrf"] || names["apadana_session"] {
		t.Fatal("reseller host reused the admin cookie")
	}
	adminCookie := &http.Cookie{Name: "apadana_session", Value: token}
	reseller := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	reseller.Host = "shop.example.test:9443"
	reseller.AddCookie(adminCookie)
	if _, err := parseAuthToken(reseller); err == nil {
		t.Fatal("admin cookie authorized the reseller host")
	}
	reseller.AddCookie(&http.Cookie{Name: "apadana_reseller_session", Value: token})
	proof, err := parseAuthToken(reseller)
	if err != nil || !proof.cookie {
		t.Fatal("reseller cookie was ignored on its own host")
	}
	main := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	main.Host = "panel.example.test:8443"
	main.AddCookie(&http.Cookie{Name: "apadana_reseller_session", Value: token})
	if _, err = parseAuthToken(main); err == nil {
		t.Fatal("reseller cookie authorized the admin host")
	}
	if !sessionAdmitted("panel.example.test:8443", "admin", 1) || sessionAdmitted("shop.example.test:9443", "admin", 1) || !sessionAdmitted("shop.example.test:9443", "reseller", 9) {
		t.Fatal("session admission ignored the host")
	}
}

func TestCustomAdminDomainKeepsAdminCookies(t *testing.T) {
	SetExtraLoginOrigin(func(value string) bool {
		return value == "http://ir-srv.example.com:8443" || value == "http://shop.example.test:9443"
	})
	SetLoginAdmit(func(host, role string, id int64) bool {
		if host == "ir-srv.example.com:8443" {
			return role == "admin"
		}
		if host == "shop.example.test:9443" {
			return role == "reseller" && id == 9
		}
		return false
	})
	t.Cleanup(func() {
		SetExtraLoginOrigin(nil)
		SetLoginAdmit(nil)
	})
	sName, cName := authCookieNames("ir-srv.example.com:8443")
	if sName != "apadana_session" || cName != "apadana_csrf" {
		t.Fatalf("admin custom domain got wrong cookies: %s, %s", sName, cName)
	}
	rsName, rcName := authCookieNames("shop.example.test:9443")
	if rsName != "apadana_reseller_session" || rcName != "apadana_reseller_csrf" {
		t.Fatalf("reseller domain got wrong cookies: %s, %s", rsName, rcName)
	}
}
