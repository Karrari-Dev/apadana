package panelsettings

import (
	"strings"
	"testing"

	"apadana.local/apadana/internal/app/sslhost"
)

func resellerCertificate(t *testing.T, store *Store, surface string, reseller int64, host string) {
	t.Helper()
	row := sslBinding{Surface: surface, ResellerID: reseller, Hostname: host, Primary: true, Mode: "manual", Status: "active"}
	cert, key := testCertificate(t, host)
	if err := sslhost.Write(store.materialDir(row), cert, key); err != nil {
		t.Fatal(err)
	}
	if err := store.upsertSSL(row); err != nil {
		t.Fatal(err)
	}
}

func TestResellerLinksKeepOwnCertificatePortAndRoute(t *testing.T) {
	token := strings.Repeat("12", 32)
	store := NewMemory(8443)
	store.SetSSLRoot(t.TempDir())
	store.values.SubPath = "portal"
	resellerCertificate(t, store, "subscription", 0, "sub.owner.example.com")
	resellerCertificate(t, store, "subscription", 7, "sub.shop7.example.com")
	resellerCertificate(t, store, "panel", 7, "login.shop7.example.com")
	resellerCertificate(t, store, "panel", 8, "panel.shop8.example.com")
	const host = "192.0.2.10"
	cases := []struct {
		id                int64
		host, prefix      string
		port              int
		wantPath, wantURL string
	}{
		{7, "fallback.example.com", "/shop/seven/", 30007, "/shop/seven/" + token, "https://sub.shop7.example.com:30007/shop/seven/" + token},
		{7, "", "shop7", 443, "/shop7/" + token, "https://sub.shop7.example.com/shop7/" + token},
		{7, "", "shop7", 80, "/shop7/" + token, "https://sub.shop7.example.com:80/shop7/" + token},
		{8, "", "/shop8", 30008, "/shop8/" + token, "http://" + host + ":30008/shop8/" + token},
		{10, "customer.example.com", "", 30010, "/sub/" + token, "http://customer.example.com:30010/sub/" + token},
		{10, "", "/shop10", 0, "/shop10/" + token, ""},
	}
	for _, c := range cases {
		path, raw := store.ResellerLink(token, c.id, c.host, c.prefix, c.port, host)
		if path != c.wantPath || raw != c.wantURL || !AcceptResellerLink(token, path, raw) {
			t.Errorf("reseller %d: got %q %q, want %q %q", c.id, path, raw, c.wantPath, c.wantURL)
		}
	}
	for _, c := range []struct {
		id           int64
		name, prefix string
		port         int
		want         string
	}{
		{7, "", "/shop/seven/", 30017, "https://login.shop7.example.com:30017/shop/seven/login/"},
		{10, "", "", 30020, "http://" + host + ":30020/login/"},
		{10, "custom.example.com", "/own/", 30021, "http://custom.example.com:30021/own/login/"},
		{7, "", "", 0, ""},
	} {
		if got := store.ResellerPanelLink(c.id, c.name, c.prefix, c.port, host); got != c.want {
			t.Errorf("reseller %d: got %q, want %q", c.id, got, c.want)
		}
	}
}
