package httpapi

import (
	"net/http"
	"strings"

	"apadana.local/apadana/internal/hostmetrics"
	"apadana.local/apadana/internal/panel/protocolsettings"
)

func HostStatus(handler http.Handler, w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	if r.Method != http.MethodGet {
		writeError(w, 405, "method not allowed")
		return
	}
	settings, ok := handler.(*panelSettingsHandler)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	if !hostAdminAuthorized(settings, w, r) {
		return
	}
	snap := hostmetrics.Collect()
	writeJSON(w, 200, map[string]any{
		"cpu_percent": snap.CPUPercent, "memory_percent": snap.MemoryPercent, "disk_percent": snap.DiskPercent,
		"load_average": snap.LoadAverage, "uptime_seconds": snap.UptimeSeconds, "cpu_cores": snap.CPUCores,
		"memory_total_bytes": snap.MemoryTotalBytes, "memory_used_bytes": snap.MemoryUsedBytes,
		"memory_available_bytes": snap.MemoryAvailBytes, "disk_total_bytes": snap.DiskTotalBytes,
		"disk_used_bytes": snap.DiskUsedBytes, "swap_total_bytes": snap.SwapTotalBytes,
		"swap_used_bytes": snap.SwapUsedBytes, "swap_percent": snap.SwapPercent,
		"services": hostServices(),
	})
}

func hostAdminAuthorized(settings *panelSettingsHandler, w http.ResponseWriter, r *http.Request) bool {
	if !settings.authorized(w, r, "stats.read", false) {
		return false
	}
	if admin, ok := remembered(r.Context()); ok && admin.Role != "admin" {
		writeError(w, 403, "admin required")
		return false
	}
	return true
}

func hostServices() []hostmetrics.Service {
	listed := hostmetrics.PanelServices()
	services := make([]hostmetrics.Service, 0, len(listed)+4)
	local := "inactive"
	for _, item := range listed {
		switch item.ID {
		case "openvpn", "wireguard", "anyconnect", "l2tp":
			continue
		case "local-node":
			local = item.Status
		}
		services = append(services, item)
	}
	for _, id := range []string{"openvpn", "wireguard", "anyconnect", "l2tp"} {
		if !protocolsettings.ListenerPresent(id) {
			continue
		}
		status := "inactive"
		if local == "active" {
			status = protocolsettings.ServiceState(id)
		}
		services = append(services, hostmetrics.Service{ID: id, Unit: "apadana-local-node", Status: status})
	}
	return services
}

func HandleServiceJournal(handler http.Handler, w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	if r.Method != http.MethodGet {
		writeError(w, 405, "method not allowed")
		return
	}
	settings, ok := handler.(*panelSettingsHandler)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	if !hostAdminAuthorized(settings, w, r) {
		return
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/system/services/"), "/journal")
	unit, lines, code := protocolsettings.HostJournal(id)
	var message any
	if code != "" {
		message = code
	}
	if lines == nil {
		lines = []string{}
	}
	writeJSON(w, 200, map[string]any{
		"service_id": id, "unit": unit, "status": "active", "lines": lines, "truncated": false, "message": message,
	})
}
