package panelsettings

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestGeneralSettingsAcceptsPythonValues(t *testing.T) {
	store := NewMemory(8443)
	if _, err := store.SetLocale("fa"); err != nil || store.Read().Locale != "fa" {
		t.Fatal("locale")
	}
	if _, err := store.SetLocale("de"); err != ErrInvalid || store.Read().Locale != "fa" {
		t.Fatal("bad locale stored")
	}
	if _, err := store.SetDisplayTime("gregorian", "utc"); err != nil {
		t.Fatal("display time")
	}
	if _, err := store.SetDisplayTime("julian", "utc"); err != ErrInvalid || store.Read().Calendar != "gregorian" {
		t.Fatal("bad calendar stored")
	}
	if _, err := store.SetServerAddress("panel.example"); err != nil || store.Read().ServerAddress != "panel.example" {
		t.Fatal("address")
	}
	if _, err := store.SetServerAddress("not a host"); err != ErrInvalid {
		t.Fatal("bad address accepted")
	}
	if _, err := store.SetServerAddress(""); err != nil || store.Read().ServerAddress != "" {
		t.Fatal("empty address")
	}
	if _, err := store.SetPort(8443); err != nil {
		t.Fatal("same port")
	}
	if _, err := store.SetPort(9443); !errors.Is(err, ErrFixed) || store.Read().UIPort != 8443 {
		t.Fatal("unbound port opened")
	}
	opened, committed := 0, false
	store.SetBinder(func(port int) (func(), func(), error) {
		opened = port
		return func() { committed = true }, func() {}, nil
	})
	if _, err := store.SetPort(9443); err != nil || store.Read().UIPort != 8443 || opened != 9443 || store.PendingPort() != 9443 {
		t.Fatal("pending port")
	}
	if err := store.CommitPort(9443); err != nil || store.Read().UIPort != 9443 || !committed || store.PendingPort() != 0 {
		t.Fatal("commit")
	}
	if _, err := store.SetPort(443); !errors.Is(err, ErrFixed) || store.Read().UIPort != 9443 || store.PendingPort() != 0 {
		t.Fatal("443")
	}
	store.values.SubPort = 9555
	if _, err := store.SetPort(41194); !errors.Is(err, ErrFixed) || store.Read().UIPort != 9443 {
		t.Fatal("protocol port")
	}
	if _, err := store.SetPort(9555); !errors.Is(err, ErrFixed) || store.Read().UIPort != 9443 {
		t.Fatal("subscription port")
	}
	previousWait := pendingPortWait
	pendingPortWait = 20 * time.Millisecond
	t.Cleanup(func() { pendingPortWait = previousWait })
	expired := make(chan struct{})
	store.SetBinder(func(int) (func(), func(), error) {
		return func() {}, func() { close(expired) }, nil
	})
	if _, err := store.SetPort(9666); err != nil || store.PendingPort() != 9666 {
		t.Fatal("second pending")
	}
	select {
	case <-expired:
	case <-time.After(time.Second):
		t.Fatal("pending closed")
	}
	if store.PendingPort() != 0 || store.Read().UIPort != 9443 {
		t.Fatal("pending stayed")
	}
	if _, err := store.SetPath(""); err != nil {
		t.Fatal("empty path")
	}
	if _, err := store.SetPath("shop"); err != nil || store.Prefix() != "/shop" {
		t.Fatal("path prefix")
	}
	if _, err := store.SetPath("settings"); err != ErrInvalid || store.Read().PathPrefix != "shop" {
		t.Fatal("reserved path")
	}
	if _, err := store.SetPath("A"); err != ErrInvalid {
		t.Fatal("short path")
	}
	if !ClosedWithoutPrefix("/login") || !ClosedWithoutPrefix("/users/12") || !ClosedWithoutPrefix("/api-docs") || !ClosedWithoutPrefix("/api-keys/") || ClosedWithoutPrefix("/_next/static/app.js") || ClosedWithoutPrefix("/api/v1/settings/panel") {
		t.Fatal("bare panel pages")
	}
}

func TestDedicatedSubscriptionPortSurvivesPanelPortRoundTrip(t *testing.T) {
	store := NewMemory(8443)
	if got := store.Read(); got.SubPort != 2099 || got.SubPort == got.UIPort {
		t.Fatalf("fresh panel=%d subscription=%d", got.UIPort, got.SubPort)
	}
	store.SetSubscriptionBinder(func(int) error { return nil })
	store.EnsureSubscription()
	store.SetBinder(func(int) (func(), func(), error) {
		return func() {}, func() {}, nil
	})
	if _, err := store.SetPort(2099); !errors.Is(err, ErrFixed) {
		t.Fatalf("selected subscription port for panel: %v", err)
	}
	port := 8443
	if _, err := store.SetSubscription(&port, nil, nil); !errors.Is(err, ErrFixed) {
		t.Fatalf("selected panel port for subscription: %v", err)
	}
	for _, port := range []int{6501, 8443} {
		if _, err := store.SetPort(port); err != nil {
			t.Fatal(err)
		}
		if err := store.CommitPort(port); err != nil {
			t.Fatal(err)
		}
		got := store.Read()
		if got.UIPort != port || got.SubPort != 2099 || !got.SubReady {
			t.Fatalf("panel=%d subscription=%d ready=%v", got.UIPort, got.SubPort, got.SubReady)
		}
		_, link := store.PublicLink("<token>")
		if !strings.HasSuffix(link, ":2099/sub/<token>") {
			t.Fatalf("wrong subscription endpoint: %q", link)
		}
	}
}

func TestNodePortIsNotAnAdminOrSubscriptionPort(t *testing.T) {
	store := NewMemory(8443)
	reserved := 8000
	store.SetBinder(func(int) (func(), func(), error) { t.Fatal("admin tried to bind node port"); return nil, nil, nil })
	store.SetSubscriptionBinder(func(int) error { t.Fatal("subscription tried to bind node port"); return nil })
	if _, err := store.SetPort(reserved); !errors.Is(err, ErrFixed) {
		t.Fatalf("admin: %v", err)
	}
	if _, err := store.SetSubscription(&reserved, nil, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("subscription: %v", err)
	}
}
