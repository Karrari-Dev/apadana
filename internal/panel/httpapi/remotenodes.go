package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/nodeendpoint"
	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/nodesvc"
	"apadana.local/apadana/internal/panel/protocolsettings"
	"apadana.local/apadana/internal/panel/resellersvc"
)

type remoteHandler struct {
	nodes    *nodesvc.Service
	ids      *identity.Store
	origin   string
	accounts func(context.Context, int64, int64, int64, int64) (nodesvc.DesiredPage, error)
	limits   func(context.Context, int64) ([]nodesvc.DesiredAccount, bool, error)
}

var SetResellerNodes func(context.Context, int64) (map[int64]bool, error)

func SetNodeAccounts(handler http.Handler, accounts func(context.Context, int64, int64, int64, int64) (nodesvc.DesiredPage, error)) {
	if remote, ok := handler.(*remoteHandler); ok {
		remote.accounts = accounts
	}
}

func SetNodeLimits(handler http.Handler, limits func(context.Context, int64) ([]nodesvc.DesiredAccount, bool, error)) {
	if remote, ok := handler.(*remoteHandler); ok {
		remote.limits = limits
	}
}

func NewRemoteNodesHandler(nodes *nodesvc.Service, ids *identity.Store, origin string) (http.Handler, error) {
	canonical, err := canonicalOrigin(origin)
	if nodes == nil || ids == nil || err != nil {
		return nil, ErrInvalid
	}
	return &remoteHandler{nodes: nodes, ids: ids, origin: canonical}, nil
}

func (h *remoteHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	path := r.URL.Path
	if !(r.TLS != nil && strings.HasPrefix(path, nodeendpoint.RoutePrefix)) && !transportPermitted(r, h.origin) {
		writeError(w, 400, transportRequired(h.origin))
		return
	}
	switch {
	case path == "/api/v1/agent/enroll":
		h.enroll(w, r)
	case path == "/api/v1/agent/heartbeat":
		h.heartbeat(w, r)
	case path == "/api/v1/agent/configs":
		h.configs(w, r)
	case path == "/api/v1/agent/ports":
		h.agentPorts(w, r)
	case path == "/api/v1/agent/applied":
		h.applied(w, r)
	case path == "/api/v1/agent/commands":
		h.commands(w, r)
	case path == "/api/v1/agent/commands/ack":
		h.ackCommands(w, r)
	case path == "/api/v1/agent/seat":
		h.seat(w, r)
	case strings.HasPrefix(path, nodeendpoint.RoutePrefix):
		writeError(w, 404, "not found")
	default:
		h.adminRoute(w, r)
	}
}

func (h *remoteHandler) adminRoute(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.admin(w, r)
	if !ok {
		return
	}
	path := strings.Trim(r.URL.Path, "/")
	parts := strings.Split(path, "/")
	if len(parts) < 3 || parts[0] != "api" || parts[1] != "v1" || parts[2] != "nodes" {
		writeError(w, 404, "not found")
		return
	}
	rest := parts[3:]
	switch {
	case len(rest) == 0 && r.Method == http.MethodGet:
		h.list(w, r, admin)
	case len(rest) == 1 && rest[0] == "agent" && r.Method == http.MethodGet:
		h.agentFile(w, r)
	case len(rest) == 1 && rest[0] == "manual" && r.Method == http.MethodPost:
		h.manual(w, r)
	case len(rest) == 1 && rest[0] == "provision" && r.Method == http.MethodPost:
		h.provision(w, r)
	case len(rest) == 1 && rest[0] == "provision" && r.Method == http.MethodGet:
		h.jobs(w, r)
	case len(rest) == 2 && rest[0] == "provision" && rest[1] == "ssh-identity" && r.Method == http.MethodPost:
		h.fingerprint(w, r)
	case len(rest) == 2 && rest[0] == "provision" && r.Method == http.MethodGet:
		h.job(w, r, rest[1])
	case len(rest) == 3 && rest[0] == "provision" && rest[2] == "cancel" && r.Method == http.MethodPost:
		h.cancel(w, r, rest[1])
	case len(rest) == 1 && r.Method == http.MethodGet:
		h.get(w, r, rest[0])
	case len(rest) == 1 && r.Method == http.MethodDelete:
		h.remove(w, r, rest[0])
	case len(rest) == 1 && r.Method == http.MethodPatch:
		h.patch(w, r, rest[0])
	case len(rest) == 2 && rest[1] == "decommission" && r.Method == http.MethodPost:
		h.maintain(w, r, rest[0], "decommission")
	case len(rest) == 2 && rest[1] == "reconnect" && r.Method == http.MethodPost:
		h.maintain(w, r, rest[0], "reconnect")
	case len(rest) == 2 && rest[1] == "update-agent" && r.Method == http.MethodPost:
		h.maintain(w, r, rest[0], "update_agent")
	case len(rest) == 2 && rest[1] == "sync-users" && r.Method == http.MethodPost:
		h.sync(w, r, rest[0])
	case len(rest) == 2 && rest[1] == "users" && r.Method == http.MethodPost:
		h.assign(w, r, rest[0])
	case len(rest) >= 2 && rest[1] == "protocol-settings":
		h.protocolSettings(w, r, rest)
	case len(rest) == 4 && rest[1] == "protocols" && rest[3] == "journal" && r.Method == http.MethodGet:
		h.journal(w, r, rest[0], rest[2])
	case len(rest) == 3 && rest[1] == "protocols" && rest[2] == "status" && r.Method == http.MethodGet:
		h.protocolStatus(w, r, rest[0])
	default:
		writeError(w, 404, "not found")
	}
}

func nodeScope(r *http.Request) string {
	path := r.URL.Path
	switch {
	case strings.Contains(path, "/provision") || strings.Contains(path, "/decommission") || strings.Contains(path, "/reconnect") || strings.Contains(path, "/update-agent"):
		return "nodes.provision"
	case strings.HasSuffix(path, "/sync-users") && r.Method == http.MethodPost:
		return "nodes.placement"
	case strings.HasSuffix(path, "/users") && r.Method == http.MethodPost:
		return "nodes.placement"
	case strings.Contains(path, "/protocol-settings"):
		if r.Method == http.MethodGet {
			return "nodes.read"
		}
		if strings.HasSuffix(path, "/restart") {
			return "nodes.restart"
		}
		return "protocols.config"
	case r.Method == http.MethodDelete:
		return "nodes.provision"
	case strings.HasSuffix(path, "/journal") || strings.HasSuffix(path, "/status") || r.Method == http.MethodGet:
		return "nodes.read"
	default:
		return "nodes.write"
	}
}

func (h *remoteHandler) admin(w http.ResponseWriter, r *http.Request) (identity.Admin, bool) {
	access, err := takeCaller(r.Context(), r)
	if err != nil {
		writeAuthGate(w, err)
		return identity.Admin{}, false
	}
	defer clear(access.proof.raw[:])
	if r.Method != http.MethodGet && (!allowedOrigin(r, h.origin, access.proof.cookie) || access.proof.cookie && !validCSRF(r, access.proof.raw)) {
		writeError(w, 403, "origin or CSRF rejected")
		return identity.Admin{}, false
	}
	if access.keyID != 0 {
		if !access.allow(nodeScope(r)) {
			writeError(w, 403, "insufficient scope")
			return identity.Admin{}, false
		}
		carried := access.carry(r, nodeScope(r))
		*r = *carried
		return access.admin, true
	}
	admin, err := h.ids.Authenticate(r.Context(), access.proof.hash)
	if err != nil {
		writeError(w, 401, "authentication required")
		return identity.Admin{}, false
	}
	if admin.Role != "admin" {
		if !(admin.Role == "reseller" && r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes" && r.URL.RawQuery == "assignable=true") {
			writeError(w, 403, "admin required")
			return identity.Admin{}, false
		}
	}
	return admin, true
}

func BindResellerNodes(nodes http.Handler) {
	remote, ok := nodes.(*remoteHandler)
	if !ok {
		return
	}
	ResellerNodes = func(ctx context.Context, id int64) ([]any, error) {
		return remote.assignable(ctx, identity.Admin{ID: id, Role: "reseller"})
	}
}

func (h *remoteHandler) assignable(ctx context.Context, admin identity.Admin) ([]any, error) {
	nodes, err := h.nodes.List(ctx)
	if err != nil {
		return nil, err
	}
	allowed := map[int64]bool{}
	restrict := false
	if admin.Role == "reseller" {
		if SetResellerNodes == nil {
			return nil, errRequest
		}
		allowed, err = SetResellerNodes(ctx, admin.ID)
		if err != nil {
			return nil, err
		}
		restrict = len(allowed) > 0
	}
	out := make([]any, 0, len(nodes)+1)
	host, err := h.nodes.PanelHost(ctx)
	if err != nil {
		return nil, err
	}
	if !restrict || allowed[host.ID] {
		out = append(out, assignableNodeJSON(host, admin.Role, true))
	}
	for _, node := range nodes {
		if restrict && !allowed[node.ID] {
			continue
		}
		if admin.Role == "reseller" {
			out = append(out, assignableNodeJSON(node, admin.Role, false))
			continue
		}
		usage, _ := h.nodes.Usage(ctx, node.ID)
		out = append(out, nodeJSON(node, usage))
	}
	return out, nil
}

func (h *remoteHandler) list(w http.ResponseWriter, r *http.Request, admin identity.Admin) {
	assignable := false
	if r.URL.RawQuery != "" {
		if r.URL.RawQuery != "assignable=true" {
			writeError(w, 400, "invalid node request")
			return
		}
		assignable = true
	}
	nodes, err := h.nodes.List(r.Context())
	if err != nil {
		writeNodeError(w, err)
		return
	}
	allowed := map[int64]bool{}
	restrict := false
	if admin.Role == "reseller" {
		if SetResellerNodes == nil {
			writeError(w, 403, "admin required")
			return
		}
		allowed, err = SetResellerNodes(r.Context(), admin.ID)
		if errors.Is(err, resellersvc.ErrAbsent) {
			writeError(w, 403, "admin required")
			return
		}
		if err != nil {
			writeError(w, 503, "nodes unavailable")
			return
		}
		restrict = len(allowed) > 0
	}
	out := make([]any, 0, len(nodes)+1)
	if assignable {
		host, err := h.nodes.PanelHost(r.Context())
		if err != nil {
			writeNodeError(w, err)
			return
		}
		if !restrict || allowed[host.ID] {
			out = append(out, assignableNodeJSON(host, admin.Role, true))
		}
	}
	for _, node := range nodes {
		if restrict && !allowed[node.ID] {
			continue
		}
		if admin.Role == "reseller" {
			out = append(out, assignableNodeJSON(node, admin.Role, false))
			continue
		}
		usage, _ := h.nodes.Usage(r.Context(), node.ID)
		out = append(out, nodeJSON(node, usage))
	}
	writeJSON(w, 200, out)
}

func assignableNodeJSON(n nodesvc.Node, role string, local bool) map[string]any {
	if role != "reseller" && local {
		return panelJSON(n)
	}
	return map[string]any{
		"id": n.ID, "name": n.Name, "region": n.Region, "status": n.Status, "is_panel_host": local,
		"agent_endpoint": "", "public_endpoint": "", "hmac_key_id": "", "last_heartbeat_at": nil,
		"created_at": n.CreatedAt.UTC().Format(time.RFC3339), "updated_at": n.UpdatedAt.UTC().Format(time.RFC3339),
		"metrics": map[string]any{"details": map[string]any{"installed_protocols": n.Protocols}},
	}
}

func panelJSON(n nodesvc.Node) map[string]any {
	return map[string]any{
		"id": n.ID, "name": n.Name, "region": n.Region, "public_endpoint": "", "agent_endpoint": "",
		"status": "active", "hmac_key_id": "", "last_heartbeat_at": nil, "agent_version": "",
		"metrics":                 map[string]any{"details": map[string]any{"installed_protocols": n.Protocols}},
		"customer_server_address": "", "effective_customer_server_address": "",
		"created_at": n.CreatedAt.UTC().Format(time.RFC3339), "updated_at": n.UpdatedAt.UTC().Format(time.RFC3339),
		"is_panel_host": true,
	}
}

func (h *remoteHandler) get(w http.ResponseWriter, r *http.Request, raw string) {
	id, ok := nodeID(raw)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	node, err := h.nodes.Get(r.Context(), id)
	if err != nil {
		writeNodeError(w, err)
		return
	}
	usage, _ := h.nodes.Usage(r.Context(), id)
	writeJSON(w, 200, nodeJSON(node, usage))
}

func (h *remoteHandler) remove(w http.ResponseWriter, r *http.Request, raw string) {
	id, ok := nodeID(raw)
	if !ok {
		writeError(w, 404, "node_not_found")
		return
	}
	if err := h.nodes.RemoveFromPanel(r.Context(), id); err != nil {
		writeNodeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func nodeJSON(n nodesvc.Node, usage []nodesvc.Usage) map[string]any {
	rows := make([]map[string]any, 0, len(usage))
	var upload, download int64
	for _, item := range usage {
		rows = append(rows, map[string]any{"username": item.Username, "upload_bytes": item.Upload, "download_bytes": item.Download})
		upload += item.Upload
		download += item.Download
	}
	var heartbeat any
	if n.LastHeartbeat != nil {
		heartbeat = n.LastHeartbeat.UTC().Format(time.RFC3339)
	}
	metrics := map[string]any{"details": map[string]any{"installed_protocols": n.Protocols}, "usage": rows, "upload_bytes": upload, "download_bytes": download}
	var stored map[string]any
	if json.Unmarshal(n.Report, &stored) == nil {
		if host, ok := stored["host"].(map[string]any); ok {
			for _, key := range []string{"cpu_percent", "memory_percent", "load_average", "uptime_seconds"} {
				if value, ok := host[key]; ok {
					metrics[key] = value
				}
			}
		}
		details := metrics["details"].(map[string]any)
		if services, ok := stored["services"]; ok {
			details["services"] = services
		}
		if protocols, ok := stored["protocols"]; ok {
			details["protocols"] = protocols
		}
	}
	return map[string]any{
		"id": n.ID, "name": n.Name, "region": n.Region, "public_endpoint": n.Address, "agent_endpoint": "",
		"status": n.Status, "hmac_key_id": "", "last_heartbeat_at": heartbeat, "agent_version": n.AgentVersion,
		"metrics":      metrics,
		"openvpn_port": n.OpenVPNPort, "openvpn_tcp_port": n.OpenVPNTCPPort, "openvpn_transport": n.OpenVPNTransport, "wireguard_port": n.WireGuardPort, "wireguard_pool": n.WireGuardPool,
		"anyconnect_port": n.AnyConnectPort, "anyconnect_port_udp": n.AnyConnectUDP,
		"customer_server_address": n.Address, "effective_customer_server_address": n.Address,
		"created_at": n.CreatedAt.UTC().Format(time.RFC3339), "updated_at": n.UpdatedAt.UTC().Format(time.RFC3339),
		"is_panel_host": false,
	}
}

func (h *remoteHandler) fingerprint(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	if !decode(w, r, &body, 1024) {
		return
	}
	if body.Port == 0 {
		body.Port = 22
	}
	print, err := h.nodes.Fingerprint(r.Context(), body.Host, body.Port)
	if err != nil {
		writeNodeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"host": body.Host, "port": body.Port, "fingerprint": print, "previous_fingerprints": []string{}, "changed": false})
}

func (h *remoteHandler) provision(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name                string   `json:"name"`
		Region              string   `json:"region"`
		PublicEndpoint      string   `json:"public_endpoint"`
		Protocols           []string `json:"protocols"`
		OpenVPNPort         int      `json:"openvpn_port"`
		OpenVPNTCPPort      int      `json:"openvpn_tcp_port"`
		OpenVPNTransport    string   `json:"openvpn_transport"`
		WireGuardPort       int      `json:"wireguard_port"`
		AnyConnectPort      int      `json:"anyconnect_port"`
		AnyConnectUDP       int      `json:"anyconnect_port_udp"`
		PanelAPI            string   `json:"panel_api_address"`
		AssignExistingUsers bool     `json:"assign_existing_users"`
		SSH                 struct {
			Fingerprint string `json:"host_key_fingerprint"`
			Host        string `json:"host"`
			Port        int    `json:"port"`
			Username    string `json:"username"`
			AuthMethod  string `json:"auth_method"`
			Password    string `json:"password"`
			PrivateKey  string `json:"private_key"`
		} `json:"ssh"`
	}
	if !decode(w, r, &body, 8192) {
		return
	}
	defer func() { body.SSH.Password = ""; body.SSH.PrivateKey = "" }()
	job, id, err := h.nodes.StartProvision(r.Context(), nodesvc.Provision{
		Name: body.Name, Region: body.Region, Address: body.PublicEndpoint, Protocols: body.Protocols,
		OpenVPNPort: body.OpenVPNPort, OpenVPNTCPPort: body.OpenVPNTCPPort, OpenVPNTransport: body.OpenVPNTransport, WireGuardPort: body.WireGuardPort,
		AnyConnectPort: body.AnyConnectPort, AnyConnectUDP: body.AnyConnectUDP, PanelURL: body.PanelAPI,
		AssignExistingUsers: body.AssignExistingUsers,
		SSH:                 nodesvc.SSH{Host: body.SSH.Host, Port: body.SSH.Port, Username: body.SSH.Username, AuthMethod: body.SSH.AuthMethod, Password: body.SSH.Password, PrivateKey: body.SSH.PrivateKey, Fingerprint: body.SSH.Fingerprint},
	})
	if err != nil {
		writeNodeError(w, err)
		return
	}
	writeJSON(w, 202, map[string]any{"job_id": job, "node_id": id, "kind": "provision"})
}

func (h *remoteHandler) manual(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name             string   `json:"name"`
		Region           string   `json:"region"`
		Address          string   `json:"address"`
		PanelAPI         string   `json:"panel_api_address"`
		Protocols        []string `json:"protocols"`
		OpenVPNPort      int      `json:"openvpn_port"`
		OpenVPNTCPPort   int      `json:"openvpn_tcp_port"`
		OpenVPNTransport string   `json:"openvpn_transport"`
		WireGuardPort    int      `json:"wireguard_port"`
		AnyConnectPort   int      `json:"anyconnect_port"`
		AnyConnectUDP    int      `json:"anyconnect_port_udp"`
	}
	if !decode(w, r, &body, 4096) {
		return
	}
	id, token, err := h.nodes.CreateManual(r.Context(), body.Name, body.Region, body.Address, body.PanelAPI, body.Protocols, body.OpenVPNPort, body.OpenVPNTCPPort, body.OpenVPNTransport, body.WireGuardPort, body.AnyConnectPort, body.AnyConnectUDP)
	if err != nil {
		writeNodeError(w, err)
		return
	}
	node, err := h.nodes.Get(r.Context(), id)
	if err != nil {
		writeNodeError(w, err)
		return
	}
	command := nodesvc.ManualCommand(node.PanelURL, body.Protocols, body.OpenVPNTransport, body.OpenVPNPort, body.OpenVPNTCPPort, body.WireGuardPort, body.AnyConnectPort, body.AnyConnectUDP, node.WireGuardPool, token)
	writeJSON(w, 201, map[string]any{"node_id": id, "token": token, "pin": h.nodes.Pin(), "command": command})
}

func (h *remoteHandler) agentFile(w http.ResponseWriter, r *http.Request) {
	path, err := nodesvc.AgentBinary()
	if err != nil {
		writeError(w, 503, "agent file unavailable")
		return
	}
	file, err := os.Open(path)
	if err != nil {
		writeError(w, 503, "agent file unavailable")
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 {
		writeError(w, 503, "agent file unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=apadana-agent")
	http.ServeContent(w, r, "apadana-agent", info.ModTime(), file)
}

func (h *remoteHandler) jobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := h.nodes.RunningJobs(r.Context())
	if err != nil {
		writeNodeError(w, err)
		return
	}
	out := make([]any, 0, len(jobs))
	for _, job := range jobs {
		out = append(out, jobJSON(job, true))
	}
	writeJSON(w, 200, out)
}

func (h *remoteHandler) job(w http.ResponseWriter, r *http.Request, id string) {
	job, err := h.nodes.Job(r.Context(), id)
	if err != nil {
		writeNodeError(w, err)
		return
	}
	writeJSON(w, 200, jobJSON(job, false))
}

func jobJSON(job nodesvc.Job, summary bool) map[string]any {
	line := ""
	if parts := strings.Split(strings.TrimSpace(job.Log), "\n"); len(parts) > 0 {
		line = parts[len(parts)-1]
	}
	body := map[string]any{
		"job_id": job.ID, "node_id": job.NodeID, "kind": job.Kind, "status": job.Status,
		"error": job.Error, "created_at": job.CreatedAt.UTC().Format(time.RFC3339), "updated_at": job.UpdatedAt.UTC().Format(time.RFC3339),
	}
	if summary {
		body["last_line"] = line
	} else {
		body["log"] = job.Log
	}
	return body
}

func (h *remoteHandler) cancel(w http.ResponseWriter, r *http.Request, id string) {
	if err := h.nodes.Cancel(id); err != nil {
		writeNodeError(w, err)
		return
	}
	job, err := h.nodes.Job(r.Context(), id)
	if err != nil {
		writeNodeError(w, err)
		return
	}
	writeJSON(w, 200, jobJSON(job, true))
}

func (h *remoteHandler) maintain(w http.ResponseWriter, r *http.Request, raw, kind string) {
	id, ok := nodeID(raw)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	var body struct {
		PanelAPI string `json:"panel_api_address"`
		SSH      struct {
			Fingerprint string `json:"host_key_fingerprint"`
			Host        string `json:"host"`
			Port        int    `json:"port"`
			Username    string `json:"username"`
			AuthMethod  string `json:"auth_method"`
			Password    string `json:"password"`
			PrivateKey  string `json:"private_key"`
		} `json:"ssh"`
	}
	if !decode(w, r, &body, 8192) {
		return
	}
	defer func() { body.SSH.Password = ""; body.SSH.PrivateKey = "" }()
	job, err := h.nodes.StartMaintain(r.Context(), id, kind, nodesvc.SSH{
		Host: body.SSH.Host, Port: body.SSH.Port, Username: body.SSH.Username, AuthMethod: body.SSH.AuthMethod,
		Password: body.SSH.Password, PrivateKey: body.SSH.PrivateKey, Fingerprint: body.SSH.Fingerprint,
	}, body.PanelAPI)
	if err != nil {
		writeNodeError(w, err)
		return
	}
	writeJSON(w, 202, map[string]any{"job_id": job, "node_id": id, "kind": kind})
}

func (h *remoteHandler) patch(w http.ResponseWriter, r *http.Request, raw string) {
	id, ok := nodeID(raw)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	var body struct {
		Address          *string `json:"customer_server_address"`
		OpenVPNPort      *int    `json:"openvpn_port"`
		OpenVPNTCPPort   *int    `json:"openvpn_tcp_port"`
		OpenVPNTransport string  `json:"openvpn_transport"`
		WireGuardPort    *int    `json:"wireguard_port"`
		AnyConnectPort   *int    `json:"anyconnect_port"`
		AnyConnectUDP    *int    `json:"anyconnect_port_udp"`
	}
	if !decode(w, r, &body, 2048) {
		return
	}
	if err := h.nodes.UpdatePorts(r.Context(), id, body.OpenVPNPort, body.OpenVPNTCPPort, body.OpenVPNTransport, body.WireGuardPort, body.AnyConnectPort, body.AnyConnectUDP); err != nil {
		writeNodeError(w, err)
		return
	}
	if body.Address != nil {
		if err := h.nodes.UpdateAddress(r.Context(), id, *body.Address); err != nil {
			writeNodeError(w, err)
			return
		}
	}
	node, err := h.nodes.Get(r.Context(), id)
	if err != nil {
		writeNodeError(w, err)
		return
	}
	payload, err := json.Marshal(map[string]any{"address": node.Address})
	if err != nil || h.nodes.Enqueue(r.Context(), id, "listen", payload) != nil {
		h.nodes.NoteSyncError(r.Context(), id, "listen was not queued")
		writeError(w, 503, "listen was not queued")
		return
	}
	h.get(w, r, raw)
}

func (h *remoteHandler) sync(w http.ResponseWriter, r *http.Request, raw string) {
	id, ok := nodeID(raw)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	count, err := h.nodes.SyncUsers(r.Context(), id)
	if err != nil {
		writeNodeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"node_id": id, "users": count})
}

func (h *remoteHandler) assign(w http.ResponseWriter, r *http.Request, raw string) {
	id, ok := nodeID(raw)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	var body struct {
		Username string `json:"username"`
	}
	if !decode(w, r, &body, 512) {
		return
	}
	if err := h.nodes.AssignUser(r.Context(), id, body.Username); err != nil {
		writeNodeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"node_id": id, "username": body.Username})
}

func (h *remoteHandler) protocolSettings(w http.ResponseWriter, r *http.Request, rest []string) {
	id, ok := nodeID(rest[0])
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	node, err := h.nodes.Get(r.Context(), id)
	if err != nil {
		writeNodeError(w, err)
		return
	}
	ep := endpointFrom(node)
	tail := rest[2:]
	switch {
	case len(tail) == 0 && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"protocols": protocolsettings.Node(ep, false)})
	case len(tail) == 1 && r.Method == http.MethodGet:
		view, viewErr := protocolsettings.NodeOne(ep, tail[0], r.URL.Query().Get("status_only") == "true")
		if viewErr != nil {
			writeProtocolErr(w, viewErr)
			return
		}
		writeJSON(w, 200, view)
	case len(tail) == 1 && r.Method == http.MethodPatch:
		var body protocolsettings.Quick
		if !decode(w, r, &body, 8192) {
			return
		}
		h.applyProtocol(w, r, id, tail[0], ep, body)
	case len(tail) == 2 && tail[1] == "config" && r.Method == http.MethodPut:
		var body protocolsettings.ConfigText
		if !decode(w, r, &body, 520000) {
			return
		}
		result, change, saveErr := protocolsettings.NodeSave(ep, tail[0], body)
		if saveErr != nil {
			writeProtocolErr(w, saveErr)
			return
		}
		h.finishProtocol(w, r, id, tail[0], result, change)
	case len(tail) == 2 && tail[1] == "restart" && r.Method == http.MethodPost:
		h.queueRestart(w, r, id, tail[0], node)
	default:
		writeError(w, 404, "not found")
	}
}

func (h *remoteHandler) applyProtocol(w http.ResponseWriter, r *http.Request, id int64, protocol string, ep protocolsettings.Endpoint, body protocolsettings.Quick) {
	result, change, err := protocolsettings.NodeQuick(ep, protocol, body)
	if err != nil {
		writeProtocolErr(w, err)
		return
	}
	h.finishProtocol(w, r, id, protocol, result, change)
}

func (h *remoteHandler) finishProtocol(w http.ResponseWriter, r *http.Request, id int64, protocol string, result protocolsettings.Result, change protocolsettings.Change) {
	if change.Any() {
		if err := h.nodes.UpdatePorts(r.Context(), id, change.OpenVPN, change.OpenVPNTCP, change.Transport, change.WireGuard, change.AnyConnect, change.AnyConnectUDP); err != nil {
			writeNodeError(w, err)
			return
		}
		node, err := h.nodes.Get(r.Context(), id)
		if err != nil {
			writeNodeError(w, err)
			return
		}
		view, err := protocolsettings.NodeOne(endpointFrom(node), protocol, false)
		if err != nil {
			writeProtocolErr(w, err)
			return
		}
		result.Settings = view
		result.ServiceStatus = view.ServiceStatus
		payload, err := json.Marshal(map[string]any{"address": node.Address})
		if err != nil || h.nodes.Enqueue(r.Context(), id, "listen", payload) != nil {
			h.nodes.NoteSyncError(r.Context(), id, "listen was not queued")
			writeError(w, 503, "listen was not queued")
			return
		}
	}
	writeJSON(w, 200, result)
}

func (h *remoteHandler) queueRestart(w http.ResponseWriter, r *http.Request, id int64, protocol string, node nodesvc.Node) {
	payload, err := json.Marshal(map[string]any{"protocol": protocol})
	if err != nil || h.nodes.Enqueue(r.Context(), id, "restart", payload) != nil {
		writeError(w, 409, "restart could not be queued")
		return
	}
	status := "activating"
	message := "restart queued"
	if node.Status == "offline" {
		status = "offline"
		message = "node is offline"
	}
	writeJSON(w, 200, map[string]any{"protocol": protocol, "restarted": false, "service_status": status, "message": message, "failed_hosts": []string{}})
}

func endpointFrom(n nodesvc.Node) protocolsettings.Endpoint {
	ep := protocolsettings.Endpoint{Status: n.Status, Protocols: append([]string(nil), n.Protocols...), OpenVPNTransport: n.OpenVPNTransport, Services: serviceIndex(n.Report), Files: reportFiles(n.Report)}
	if n.OpenVPNPort != nil {
		ep.OpenVPNPort = *n.OpenVPNPort
	}
	if n.OpenVPNTCPPort != nil {
		ep.OpenVPNTCPPort = *n.OpenVPNTCPPort
	}
	if n.WireGuardPort != nil {
		ep.WireGuardPort = *n.WireGuardPort
	}
	if n.AnyConnectPort != nil {
		ep.AnyConnectPort = *n.AnyConnectPort
	}
	if n.AnyConnectUDP != nil {
		ep.AnyConnectUDPPort = *n.AnyConnectUDP
	}
	return ep
}

func (h *remoteHandler) journal(w http.ResponseWriter, r *http.Request, raw, protocol string) {
	id, ok := nodeID(raw)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	node, err := h.nodes.Get(r.Context(), id)
	if err != nil {
		writeNodeError(w, err)
		return
	}
	unit, lines := journalFrom(node.Report, protocol)
	writeJSON(w, 200, map[string]any{"node_id": id, "protocol": protocol, "unit": unit, "lines": lines})
}

func journalFrom(raw []byte, protocol string) (string, []string) {
	unit := protocolUnit(protocol)
	lines := []string{}
	var stored map[string]any
	if json.Unmarshal(raw, &stored) != nil {
		return unit, lines
	}
	journal, _ := stored["journal"].(map[string]any)
	item, _ := journal[protocol].(map[string]any)
	if name, ok := item["unit"].(string); ok && name != "" {
		unit = name
	}
	if rawLines, ok := item["lines"].([]any); ok {
		for _, line := range rawLines {
			if text, ok := line.(string); ok {
				lines = append(lines, text)
			}
		}
	}
	return unit, lines
}

func reportFiles(raw []byte) map[string]string {
	var stored struct {
		Files map[string]string `json:"files"`
	}
	if json.Unmarshal(raw, &stored) != nil {
		return nil
	}
	return stored.Files
}

func serviceIndex(raw []byte) map[string]string {
	out := map[string]string{}
	var stored map[string]any
	if json.Unmarshal(raw, &stored) != nil {
		return out
	}
	items, _ := stored["services"].([]any)
	for _, item := range items {
		row, _ := item.(map[string]any)
		id, _ := row["id"].(string)
		status, _ := row["status"].(string)
		if id != "" && status != "" {
			out[id] = status
		}
	}
	return out
}

func protocolSessions(raw []byte, protocol string) int {
	var stored map[string]any
	if json.Unmarshal(raw, &stored) != nil {
		return 0
	}
	protocols, _ := stored["protocols"].(map[string]any)
	item, _ := protocols[protocol].(map[string]any)
	switch n := item["sessions"].(type) {
	case float64:
		return int(n)
	default:
		return 0
	}
}

func (h *remoteHandler) commands(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var asked struct {
		WaitMS int64 `json:"wait_ms"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&asked)
	rows, err := h.nodes.WaitCommands(r.Context(), bearer(r), time.Duration(max(asked.WaitMS, 0))*time.Millisecond)
	if err != nil {
		writeNodeError(w, err)
		return
	}
	out := make([]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, map[string]any{"id": row.ID, "kind": row.Kind, "payload": json.RawMessage(row.Payload)})
	}
	writeJSON(w, 200, map[string]any{"commands": out})
}

func (h *remoteHandler) ackCommands(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var body struct {
		IDs    []int64 `json:"ids"`
		Failed []struct {
			ID       int64  `json:"id"`
			Error    string `json:"error"`
			Rotation string `json:"rotation_id"`
		} `json:"failed"`
		Noted []struct {
			ID    int64  `json:"id"`
			Error string `json:"error"`
		} `json:"noted"`
	}
	if !decode(w, r, &body, 1<<20) {
		return
	}
	if len(body.IDs) == 0 && len(body.Failed) == 0 {
		writeError(w, 400, "request was rejected")
		return
	}
	if len(body.IDs) > 0 {
		notes := map[int64]string{}
		for _, item := range body.Noted {
			notes[item.ID] = item.Error
		}
		if err := h.nodes.AckCommands(r.Context(), bearer(r), body.IDs, notes); err != nil {
			writeNodeError(w, err)
			return
		}
	}
	if len(body.Failed) > 0 {
		items := make([]nodesvc.CommandFailure, 0, len(body.Failed))
		for _, item := range body.Failed {
			items = append(items, nodesvc.CommandFailure{ID: item.ID, Error: item.Error, Rotation: item.Rotation})
		}
		if err := h.nodes.FailCommands(r.Context(), bearer(r), items); err != nil {
			writeNodeError(w, err)
			return
		}
	}
	writeJSON(w, 200, map[string]any{"acked": len(body.IDs), "failed": len(body.Failed)})
}

func protocolUnit(protocol string) string {
	switch protocol {
	case "wireguard":
		return "apadana-node-wg"
	case "openvpn":
		return "apadana-node-openvpn"
	case "anyconnect":
		return "apadana-node-ocserv"
	case "l2tp":
		return "apadana-node-l2tp"
	default:
		return protocol
	}
}

func (h *remoteHandler) protocolStatus(w http.ResponseWriter, r *http.Request, raw string) {
	id, ok := nodeID(raw)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	node, err := h.nodes.Get(r.Context(), id)
	if err != nil {
		writeNodeError(w, err)
		return
	}
	rows := make([]any, 0, len(node.Protocols))
	services := serviceIndex(node.Report)
	for _, protocol := range node.Protocols {
		status := services[protocol]
		if status == "" {
			status = node.Status
		}
		if protocol == "l2tp" {
			if services["l2tp"] != "" && services["ipsec"] != "" && (services["l2tp"] != "active" || services["ipsec"] != "active") {
				status = services["l2tp"]
				if services["ipsec"] == "failed" || services["l2tp"] == "failed" {
					status = "failed"
				}
			}
		}
		rows = append(rows, map[string]any{"id": protocol, "sessions": protocolSessions(node.Report, protocol), "collection_reliable": true, "unit": protocolUnit(protocol), "status": status, "installed": true})
	}
	writeJSON(w, 200, map[string]any{"node_id": id, "installed_protocols": node.Protocols, "protocols": rows, "observed_at": time.Now().UTC().Format(time.RFC3339)})
}

func (h *remoteHandler) seat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var body struct {
		Username string `json:"username"`
		Protocol string `json:"protocol"`
		Instance string `json:"instance"`
		Drop     bool   `json:"drop"`
	}
	if !decode(w, r, &body, 1024) {
		return
	}
	if body.Drop {
		err := h.nodes.ReleaseReserved(r.Context(), bearer(r), body.Username, body.Protocol, body.Instance)
		if err != nil {
			if errors.Is(err, nodesvc.ErrNotFound) {
				writeError(w, 404, "not found")
				return
			}
			writeNodeError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"held": false})
		return
	}
	held, err := h.nodes.ReserveSeat(r.Context(), bearer(r), body.Username, body.Protocol, body.Instance)
	if err != nil {
		if errors.Is(err, nodesvc.ErrNotFound) {
			writeError(w, 404, "not found")
			return
		}
		writeNodeError(w, err)
		return
	}
	if !held {
		writeJSON(w, 409, map[string]any{"held": false})
		return
	}
	writeJSON(w, 200, map[string]any{"held": true})
}

func (h *remoteHandler) enroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if !decode(w, r, &body, 256) {
		return
	}
	credential, err := h.nodes.Enroll(r.Context(), body.Token)
	body.Token = ""
	if err != nil {
		writeNodeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"credential": credential})
}

func (h *remoteHandler) heartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	credential := bearer(r)
	if err := h.nodes.KnownCredential(r.Context(), credential); err != nil {
		writeNodeError(w, err)
		return
	}
	var body struct {
		Version         string                        `json:"version"`
		Usage           map[string][2]int64           `json:"usage"`
		Sessions        map[string]int                `json:"sessions"`
		Transport       string                        `json:"openvpn_transport"`
		AppliedRevision int64                         `json:"applied_revision"`
		Cursor          int64                         `json:"cursor"`
		CursorRevision  int64                         `json:"cursor_revision"`
		Host            json.RawMessage               `json:"host"`
		Services        []nodesvc.UnitStatus          `json:"services"`
		Journal         json.RawMessage               `json:"journal"`
		Live            *[]nodesvc.LiveSession        `json:"live"`
		Files           map[string]string             `json:"files"`
		Reliable        []string                      `json:"live_protocols"`
		Light           bool                          `json:"light"`
		UsageOwners     map[string]string             `json:"usage_owners"`
		ProtocolUsage   nodesvc.ProtocolUsageSnapshot `json:"protocol_usage"`
	}
	if !decode(w, r, &body, 64<<20) {
		return
	}
	result, err := h.nodes.Heartbeat(r.Context(), credential, nodesvc.Heartbeat{
		Version: body.Version, Upload: body.Usage, Sessions: body.Sessions, Transport: body.Transport,
		Host: body.Host, Services: body.Services, Journal: body.Journal, Live: body.Live, Files: body.Files,
		Reliable: body.Reliable, Light: body.Light, UsageOwners: body.UsageOwners, ProtocolUsage: body.ProtocolUsage,
	})
	if err != nil {
		writeNodeError(w, err)
		return
	}
	page := nodesvc.DesiredPage{Unchanged: true}
	var limits []nodesvc.DesiredAccount
	limitsPartial := false
	if body.Light && h.limits != nil && result.NodeID > 1 {
		if rows, partial, limitErr := h.limits(r.Context(), result.NodeID); limitErr == nil {
			limits, limitsPartial = rows, partial
		}
	}
	if !body.Light && h.accounts != nil && result.NodeID > 1 {
		page, err = h.accounts(r.Context(), result.NodeID, body.AppliedRevision, body.Cursor, body.CursorRevision)
		if err != nil {
			h.nodes.NoteSyncError(r.Context(), result.NodeID, err.Error())
			page = nodesvc.DesiredPage{Unchanged: true}
		}
	}
	var accounts any
	if page.Unchanged {
		accounts = nil
	} else if page.Accounts == nil {
		accounts = []nodesvc.DesiredAccount{}
	} else {
		accounts = page.Accounts
	}
	fresh, _ := h.nodes.Get(r.Context(), result.NodeID)
	payload := map[string]any{
		"runtime_allowed": result.RuntimeAllowed, "users": result.Users, "accounts": accounts,
		"ports": result.Ports, "openvpn_transport": result.Transport, "address": fresh.Address, "wireguard_pool": fresh.WireGuardPool,
		"revision": page.Revision, "cursor": page.Cursor, "complete": page.Complete, "unchanged": page.Unchanged,
	}
	if body.Light {
		payload["limits"] = limits
		payload["limits_partial"] = limitsPartial
	}
	writeJSON(w, 200, payload)
}

func (h *remoteHandler) applied(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var body struct {
		Revision int64  `json:"revision"`
		Problem  string `json:"problem"`
	}
	if !decode(w, r, &body, 1024) {
		return
	}
	if err := h.nodes.MarkApplied(r.Context(), bearer(r), body.Revision, body.Problem); err != nil {
		writeNodeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *remoteHandler) configs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	if err := h.nodes.KnownCredential(r.Context(), bearer(r)); err != nil {
		writeNodeError(w, err)
		return
	}
	var body struct {
		Configs []struct {
			Username string `json:"username"`
			Protocol string `json:"protocol"`
			Filename string `json:"filename"`
			Content  string `json:"content"`
			Secret   string `json:"secret"`
			Extra    string `json:"extra"`
		} `json:"configs"`
	}
	if !decode(w, r, &body, 64<<20) {
		return
	}
	rows := make([]nodesvc.ClientConfig, 0, len(body.Configs))
	for _, item := range body.Configs {
		rows = append(rows, nodesvc.ClientConfig{Username: item.Username, Protocol: item.Protocol, Filename: item.Filename, Content: item.Content, Secret: item.Secret, Extra: item.Extra})
		item.Content, item.Secret, item.Extra = "", "", ""
	}
	if err := h.nodes.SaveConfigs(r.Context(), bearer(r), rows); err != nil {
		writeNodeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (h *remoteHandler) agentPorts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var body struct {
		Ports     map[string]int `json:"ports"`
		Transport string         `json:"openvpn_transport"`
	}
	if !decode(w, r, &body, 2048) {
		return
	}
	if err := h.nodes.SetAgentPorts(r.Context(), bearer(r), nodesvc.Heartbeat{Ports: body.Ports, Transport: body.Transport}); err != nil {
		writeNodeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func bearer(r *http.Request) string {
	value := r.Header.Get("Authorization")
	if strings.HasPrefix(value, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(value, "Bearer "))
	}
	return ""
}

func nodeID(raw string) (int64, bool) {
	id, err := strconv.ParseInt(raw, 10, 64)
	return id, err == nil && id > 1
}

func decode(w http.ResponseWriter, r *http.Request, dst any, limit int64) bool {
	if r.Body == nil {
		writeError(w, 400, "invalid request")
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	trimmed := bytes.TrimSpace(raw)
	if err != nil || int64(len(raw)) > limit || len(trimmed) == 0 || trimmed[0] != '{' || json.Unmarshal(trimmed, dst) != nil {
		writeError(w, 400, "invalid request")
		return false
	}
	return true
}

func writeNodeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, nodesvc.ErrKey):
		writeError(w, 400, "ssh private key is not accepted")
	case errors.Is(err, nodesvc.ErrPanel):
		writeError(w, 400, "panel address is required")
	case errors.Is(err, nodesvc.ErrInvalid):
		writeError(w, 400, "invalid node request")
	case errors.Is(err, nodesvc.ErrNotFound):
		writeError(w, 404, "node_not_found")
	case errors.Is(err, nodesvc.ErrConflict):
		writeError(w, 409, "node operation conflicts")
	case errors.Is(err, nodesvc.ErrUnreached):
		writeError(w, 502, "node server did not answer")
	case errors.Is(err, nodesvc.ErrLogin):
		writeError(w, 400, "the node server refused the SSH login")
	default:
		writeError(w, 503, "node storage unavailable")
	}
}
