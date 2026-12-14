package panelsettings

import (
	"errors"
	"strings"
	"testing"
)

func TestConfigExportHostDoesNotChangeSubscriptionOrNodeLinks(t *testing.T) {
	store := NewMemory(8443)
	store.values.DetectedAddress = "203.0.113.10"
	if _, err := store.SetServerAddress("vpn.example.test"); err != nil {
		t.Fatal(err)
	}
	if store.ExportHost() != "vpn.example.test" {
		t.Fatal("config host override ignored")
	}
	if store.NodeOrigin("http://panel.example.test:8443") != "http://panel.example.test:8000" {
		t.Fatal("config host changed node origin")
	}
	if got := store.ExampleLink(); got != "http://203.0.113.10:2099/sub/<token>" {
		t.Fatalf("config host changed subscription fallback: %s", got)
	}
	sub := "sub.example.test"
	if _, err := store.SetSubscription(nil, nil, &sub); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetServerAddress("198.51.100.12"); err != nil {
		t.Fatal(err)
	}
	if got := store.ExampleLink(); got != "http://sub.example.test:2099/sub/<token>" {
		t.Fatalf("config host changed explicit subscription link: %s", got)
	}
}

func TestSubscriptionPortalKeepsThePanelDoor(t *testing.T) {
	store := NewMemory(8443)
	store.values.DetectedAddress = "203.0.113.10"
	if _, err := store.SetSubscription(nil, nil, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("empty")
	}
	port := 443
	if _, err := store.SetSubscription(&port, nil, nil); !errors.Is(err, ErrInvalid) || store.Read().SubPort != 2099 {
		t.Fatal("443")
	}
	port = 9443
	if _, err := store.SetSubscription(&port, nil, nil); !errors.Is(err, ErrFixed) || store.Read().SubPort != 2099 {
		t.Fatal("unbound")
	}
	opened := 0
	store.SetSubscriptionBinder(func(value int) error {
		opened = value
		return nil
	})
	path := "Clients"
	address := "https://sub.example/ignored"
	if _, err := store.SetSubscription(&port, &path, &address); err != nil || opened != 9443 {
		t.Fatal(err)
	}
	got := store.Read()
	if got.SubPort != 9443 || got.SubPath != "clients" || got.SubAddress != "sub.example" || !strings.Contains(store.ExampleLink(), "http://sub.example:9443/clients/<token>") {
		t.Fatalf("stored %#v %s", got, store.ExampleLink())
	}
	if _, err := store.SetPath("clients"); !errors.Is(err, ErrInvalid) || store.Read().PathPrefix != "" {
		t.Fatal("panel path collided")
	}
	reserved := "settings"
	if _, err := store.SetSubscription(nil, &reserved, nil); !errors.Is(err, ErrInvalid) || store.Read().SubPath != "clients" {
		t.Fatal("reserved path")
	}
	alias, ok := PublicAlias("/clients/"+strings.Repeat("ab", 32), "clients")
	if !ok || alias != "/sub/"+strings.Repeat("ab", 32) {
		t.Fatal("alias")
	}
	if _, ok = PublicAlias("/clients/"+strings.Repeat("ab", 32)+"/openvpn", "clients"); !ok {
		t.Fatal("file alias")
	}
	if _, ok = PublicAlias("/sub/"+strings.Repeat("ab", 32), "sub"); ok {
		t.Fatal("default rewritten")
	}
	if !ClosedSubscription("/sub/"+strings.Repeat("ab", 32), "clients") || ClosedSubscription("/api/v1/sub/"+strings.Repeat("ab", 32)+"/openvpn", "clients") || ClosedSubscription("/clients/"+strings.Repeat("ab", 32), "clients") || ClosedSubscription("/sub/"+strings.Repeat("ab", 32), "sub") {
		t.Fatal("default subscription door")
	}
	home := 8443
	if _, err := store.SetSubscription(&home, nil, nil); !errors.Is(err, ErrFixed) || opened != 9443 || store.Read().SubPort != 9443 {
		t.Fatal("subscription accepted the panel port")
	}
}

func TestSubscriptionPageSavesBrandAndApps(t *testing.T) {
	store := NewMemory(8443)
	view, err := store.SetBrand("Shop", "welcome", "apadana", "https://t.me/apadana")
	if err != nil {
		t.Fatal(err)
	}
	brand := view["brand"].(map[string]any)
	if brand["name"] != "Shop" || brand["support_contact"] != "@apadana" || brand["channel_url"] != "https://t.me/apadana" || brand["has_logo"] != false {
		t.Fatal("brand")
	}
	if _, err = store.SetBrand("bad<name>", "", "", ""); !errors.Is(err, ErrInvalid) || store.Read().BrandName != "Shop" {
		t.Fatal("markup")
	}
	raw := []byte(`{"openvpn":{"ios":"https://apps.example/openvpn","android":"","windows":"","macos":"","linux":""},"wireguard":{},"anyconnect":{},"l2tp":{}}`)
	if _, err = store.SetApps(raw); err != nil {
		t.Fatal(err)
	}
	if _, err = store.SetApps([]byte(`{"openvpn":{"ios":"javascript:alert(1)"}}`)); !errors.Is(err, ErrInvalid) {
		t.Fatal("script url")
	}
	logo := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0}
	if view, err = store.SetLogo(logo); err != nil || view["brand"].(map[string]any)["has_logo"] != true {
		t.Fatal("logo")
	}
	if body, _, ok := store.LogoBytes(); !ok || len(body) != len(logo) {
		t.Fatal("logo bytes")
	}
	if view = store.ClearLogo(); view["brand"].(map[string]any)["has_logo"] != false {
		t.Fatal("clear")
	}
	if store.SetInherit(false)["inherit"] != false {
		t.Fatal("inherit")
	}
}

func TestSubscriptionAppVisibilityPreservesCustomURL(t *testing.T) {
	store := NewMemory(8443)
	view, err := store.SetApps([]byte(`{"l2tp":{"linux":"https://example.test/guide","hidden":{"linux":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	row := view["apps"].(map[string]any)["l2tp"].(map[string]any)
	hidden, ok := row["hidden"].(map[string]bool)
	if !ok || !hidden["linux"] || row["linux"] != "https://example.test/guide" {
		t.Fatal("custom link and visibility did not round-trip")
	}
	if _, err := store.SetApps([]byte(`{"l2tp":{"hidden":{"unknown":true}}}`)); !errors.Is(err, ErrInvalid) {
		t.Fatal("unknown platform")
	}
}

func TestSubscriptionRetryActuallyOpensTheConfiguredPort(t *testing.T) {
	store := NewMemory(8443)
	calls := 0
	store.SetSubscriptionBinder(func(port int) error {
		calls++
		if calls == 1 {
			return PortUnavailable(port, "is already in use")
		}
		return nil
	})
	if err := store.EnsureSubscription(); err == nil || store.Read().SubReady {
		t.Fatal("startup bind failure was not reflected")
	}
	host := "sub.example"
	if _, err := store.SetSubscription(nil, nil, &host); err != nil || store.Read().SubReady {
		t.Fatalf("editing hostname incorrectly made the listener ready: %v", err)
	}
	port := 2099
	if _, err := store.SetSubscription(&port, nil, nil); err != nil || calls != 2 || !store.Read().SubReady {
		t.Fatalf("configured port was not reopened: calls=%d, error=%v", calls, err)
	}
}
