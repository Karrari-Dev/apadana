package httpapi

import (
	"context"
	"testing"

	"apadana.local/apadana/internal/panel/wgservice"
)

func TestSubscriptionLinkAsksForTheAccountOwnersDoor(t *testing.T) {
	token := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	link := wgservice.SubscriptionLink{Token: token, Path: "/sub/" + token, OwnerID: 7}
	var asked int64
	publish := func(_ context.Context, owner int64, got string) (string, string, error) {
		asked = owner
		if owner == 7 {
			return "/shop7/" + got, "", nil
		}
		return "/portal/" + got, "https://owner.example.com:2096/portal/" + got, nil
	}
	body, err := newSubscriptionLink(context.Background(), "https://panel.example.com", link, publish)
	if err != nil || asked != 7 || body.Path != "/shop7/"+token || body.URL != "" {
		t.Fatalf("reseller user: %+v asked=%d err=%v", body, asked, err)
	}
	link.OwnerID = 1
	body, err = newSubscriptionLink(context.Background(), "https://panel.example.com", link, publish)
	if err != nil || body.URL != "https://owner.example.com:2096/portal/"+token {
		t.Fatalf("admin user: %+v err=%v", body, err)
	}
}
