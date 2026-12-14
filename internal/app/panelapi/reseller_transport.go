package panelapi

import (
	"net"
	"net/http"
	"strconv"
	"strings"

	"apadana.local/apadana/internal/app/panelui"
	"apadana.local/apadana/internal/panel/panelsettings"
	"apadana.local/apadana/internal/panel/resellersvc"
)

func resellerAuthority(authority string, doors func(int) (resellersvc.DoorAddress, bool), surface func(string, int64, string) panelsettings.ResellerSurface) (string, int64, int) {
	name, raw, err := net.SplitHostPort(authority)
	if err != nil {
		name = strings.Trim(authority, "[]")
		for _, candidate := range []int{443, 80} {
			door, ok := doors(candidate)
			if !ok {
				continue
			}
			key, value := resellerSurface(door, surface)
			if strings.EqualFold(name, value.Host) && (candidate == 443) == value.TLS {
				return resellerMode(key, value.TLS), door.Owner, candidate
			}
		}
		return "", 0, 0
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port <= 0 {
		return "", 0, 0
	}
	door, ok := doors(port)
	if !ok {
		return "", 0, 0
	}
	key, value := resellerSurface(door, surface)
	if !strings.EqualFold(name, value.Host) {
		return "deny", door.Owner, port
	}
	return resellerMode(key, value.TLS), door.Owner, port
}

func resellerSurface(door resellersvc.DoorAddress, surface func(string, int64, string) panelsettings.ResellerSurface) (string, panelsettings.ResellerSurface) {
	key := "panel"
	if door.Subscription {
		key = "subscription"
	}
	return key, surface(key, door.Owner, door.Host)
}

func resellerMode(surface string, secure bool) string {
	switch {
	case surface == "subscription" && secure:
		return "reseller-subscription-tls"
	case surface == "subscription":
		return "reseller-subscription-http"
	case secure:
		return "reseller-tls"
	default:
		return "reseller-http"
	}
}

func resellerRequestPort(r *http.Request, secure bool) bool {
	_, raw, err := net.SplitHostPort(r.Host)
	port := 80
	if secure {
		port = 443
	}
	if err == nil {
		port, err = strconv.Atoi(raw)
		if err != nil {
			return false
		}
	}
	return localPort(r) == port
}

func guardResellerDoor(next http.Handler, doors func(int) (resellersvc.DoorAddress, bool), surface func(string, int64, string) panelsettings.ResellerSurface) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		port := localPort(r)
		if expected, ok := doors(port); ok {
			mode, id, actualPort := resellerAuthority(r.Host, doors, surface)
			if id != expected.Owner || port != actualPort ||
				r.TLS != nil && mode != "reseller-tls" && mode != "reseller-subscription-tls" ||
				r.TLS == nil && mode != "reseller-http" && mode != "reseller-subscription-http" {
				privateHeaders(w)
				jsonFailure(w, http.StatusBadRequest, "configured transport or authority required")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func routeResellerDoor(w http.ResponseWriter, r *http.Request, door resellersvc.DoorAddress, next http.Handler) {
	if door.Subscription {
		prefix := door.Path
		if prefix == "" {
			prefix = "sub"
		}
		if panelsettings.ClosedSubscription(r.URL.Path, prefix) || panelsettings.ClosedWithoutPrefix(r.URL.Path) {
			panelui.Missing(w, r)
			return
		}
		if alias, ok := panelsettings.PublicAlias(r.URL.Path, prefix); ok {
			next.ServeHTTP(w, withRoutePath(r, alias))
			return
		}
	} else if door.Path != "" {
		if request, ok := stripPanelPrefix(r, "/"+door.Path); ok {
			next.ServeHTTP(w, panelui.WithPublicPrefix(request, door.Path))
			return
		}
		if panelsettings.ClosedWithoutPrefix(r.URL.Path) {
			panelui.Missing(w, r)
			return
		}
	}
	next.ServeHTTP(w, r)
}
