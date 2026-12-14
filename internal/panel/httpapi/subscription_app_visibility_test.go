package httpapi

import (
	"context"
	"testing"

	"apadana.local/apadana/internal/panel/wgservice"
)

func TestSubscriptionAppVisibilityFollowsVerifiedAccountWithoutChangingOtherPortals(t *testing.T) {
	h := &subscriptionHandler{
		look: func() map[string]any {
			return map[string]any{
				"brand": map[string]any{"name": "Panel"},
				"apps": map[string]any{
					"wireguard": map[string]any{
						"ios": "https://example.test/ios", "android": "https://example.test/android",
						"hidden": map[string]bool{"android": true},
					},
					"anyconnect": map[string]any{"linux": "https://example.test/linux"},
				},
			}
		},
		resellerLook: func(ctx context.Context) (map[string]any, bool) {
			id, ok := wgservice.SubscriptionOwner(ctx)
			if !ok || id == 1 {
				return nil, false
			}
			visibility := map[string]map[string]bool{}
			if id == 2 {
				visibility["wireguard"] = map[string]bool{"ios": true, "android": false}
				visibility["l2tp"] = map[string]bool{"windows": true}
			}
			return map[string]any{"brand": map[string]any{"name": "Reseller"}, "app_visibility": visibility}, true
		},
	}

	for _, test := range []struct {
		name    string
		ownerID int64
		doorID  int64
		brand   string
		hideIOS bool
	}{
		{"panel account", 1, 0, "Panel", false},
		{"first reseller's customer door", 2, 2, "Reseller", true},
		{"first reseller's own token resolved on a shared door", 2, 0, "Panel", true},
		{"other reseller", 3, 3, "Reseller", false},
		{"panel unaffected after reseller reads", 1, 0, "Panel", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			if test.doorID > 0 {
				ctx = wgservice.WithSubscriptionOwner(ctx, test.doorID)
			}
			var body subscriptionPortalDTO
			h.applyPortalAppearance(ctx, test.ownerID, &body)
			if body.Brand.Name != test.brand {
				t.Fatal("branding inheritance changed")
			}
			if !body.Apps.WireGuard.Hidden["android"] || body.Apps.WireGuard.Android != "" {
				t.Fatal("globally hidden app or saved URL was exposed")
			}
			if body.Apps.WireGuard.Hidden["ios"] != test.hideIOS || body.Apps.L2TP.Hidden["windows"] != test.hideIOS {
				t.Fatal("reseller mask not isolated or default fallback not hidden")
			}
			if (body.Apps.WireGuard.IOS == "") != test.hideIOS || body.Apps.AnyConnect.Linux != "https://example.test/linux" {
				t.Fatal("unhidden custom URL lost or hidden URL exposed")
			}
		})
	}
}
