package panelapi

import (
	"testing"
	"time"

	"apadana.local/apadana/internal/agent/wgipc"
)

func TestOpenVPNViewExpires(t *testing.T) {
	view := &openVPNView{}
	view.store([]wgipc.OpenVPNSession{{
		Name: "33333333-3333-4333-8333-333333333333", ClientID: "1", RealHost: "127.0.0.1", Upload: 3, Download: 4, Connected: 1700000000,
	}})
	if len(view.Current()) != 1 {
		t.Fatal("session")
	}
	view.mu.Lock()
	view.at = time.Now().Add(-openVPNViewTTL - time.Second)
	view.mu.Unlock()
	if view.Current() != nil {
		t.Fatal("stale session")
	}
	view.store(nil)
	if len(view.Current()) != 0 {
		t.Fatal("empty session")
	}
	view.clear()
	if view.Current() != nil {
		t.Fatal("cleared session")
	}
}
