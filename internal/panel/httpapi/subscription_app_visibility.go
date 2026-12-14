package httpapi

import (
	"context"

	"apadana.local/apadana/internal/panel/wgservice"
)

func (h *subscriptionHandler) applyPortalAppearance(ctx context.Context, ownerID int64, body *subscriptionPortalDTO) {
	var global map[string]any
	if h.look != nil {
		global = h.look()
	}
	look := global
	if h.resellerLook != nil && ownerID > 0 {
		if reseller, ok := h.resellerLook(wgservice.WithSubscriptionOwner(ctx, ownerID)); ok {
			if doorOwner, scoped := wgservice.SubscriptionOwner(ctx); scoped && doorOwner == ownerID {
				look = reseller
			}
			applyAppearance(body, func() map[string]any { return look })
			applyResellerAppVisibility(body, global, reseller)
			return
		}
	}
	applyAppearance(body, func() map[string]any { return look })
}

func applyResellerAppVisibility(body *subscriptionPortalDTO, global, reseller map[string]any) {
	apps, _ := global["apps"].(map[string]any)
	visibility, _ := reseller["app_visibility"].(map[string]map[string]bool)
	merge := func(protocol string) subscriptionPlatforms {
		row, _ := apps[protocol].(map[string]any)
		if len(visibility[protocol]) == 0 {
			return platformLinks(row)
		}
		combined := make(map[string]any, len(row)+1)
		for key, value := range row {
			combined[key] = value
		}
		hidden := make(map[string]bool)
		globalHidden, _ := row["hidden"].(map[string]bool)
		for platform, state := range globalHidden {
			if state {
				hidden[platform] = true
			}
		}
		for platform, state := range visibility[protocol] {
			if state {
				hidden[platform] = true
			}
		}
		combined["hidden"] = hidden
		return platformLinks(combined)
	}
	body.Apps = subscriptionAppsDTO{
		OpenVPN: merge("openvpn"), WireGuard: merge("wireguard"), AnyConnect: merge("anyconnect"), L2TP: merge("l2tp"),
	}
}
