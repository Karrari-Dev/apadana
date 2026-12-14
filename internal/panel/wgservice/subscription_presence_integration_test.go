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
	page, err := f.service.SubscriptionPage(f.ctx, link.Token)
	if err != nil || page.Online || page.LastOnline == nil || !page.LastOnline.Equal(observed) {
		t.Fatalf("presence was not retained: online=%t last=%v err=%v", page.Online, page.LastOnline, err)
	}
}
