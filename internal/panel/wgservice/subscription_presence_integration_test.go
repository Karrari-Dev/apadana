package wgservice

import (
	"testing"
	"time"

	"apadana.local/apadana/internal/protocols/sessionview"
)

func TestManagedPGSubscriptionKeepsLastObservedWhileOffline(t *testing.T) {
	f := managedPG(t)
	managedOpenVPNKey(f)
	input := managedFiniteInput()
	input.Username = "SeenInSubscription"
	input.Policy.OpenVPNEnabled = true
	account := f.create(t, input).Account
	link, err := f.service.SubscriptionLink(f.ctx, f.token, account.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Now().UTC().Truncate(time.Second)
	live := []sessionview.Row{{Protocol: "openvpn", Subject: account.ResourceID, Connected: observed.Unix()}}
	if err = f.service.RecordLocalPresence(f.ctx, live, observed); err != nil {
		t.Fatal(err)
	}
	if err = f.service.RecordLocalPresence(f.ctx, live, observed.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	wgObserved := observed.Add(15 * time.Second)
	wgLive := []sessionview.Row{{Protocol: "wireguard", Subject: account.Username, Connected: wgObserved.Unix()}}
	if err = f.service.RecordLocalPresence(f.ctx, wgLive, wgObserved); err != nil {
		t.Fatal(err)
	}
	page, err := f.service.SubscriptionPage(f.ctx, link.Token)
	if err != nil || page.Online || page.LastOnline == nil || !page.LastOnline.Equal(wgObserved) {
		t.Fatalf("presence was not retained: online=%t last=%v err=%v", page.Online, page.LastOnline, err)
	}
	want := map[string]time.Time{"openvpn": observed, "wireguard": wgObserved}
	for _, protocol := range page.Protocols {
		if expected, ok := want[protocol.Protocol]; ok {
			if protocol.Online || protocol.Connected != nil || protocol.Seen == nil || !protocol.Seen.Equal(expected) {
				t.Errorf("offline %s presence mismatch: online=%t connected=%v seen=%v want=%v", protocol.Protocol, protocol.Online, protocol.Connected, protocol.Seen, expected)
			}
			delete(want, protocol.Protocol)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing protocol presence: %v", want)
	}
}
