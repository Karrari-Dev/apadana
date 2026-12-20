package nodeagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type desiredAccount struct {
	Username           string   `json:"username"`
	ResourceID         string   `json:"resource_id,omitempty"`
	Protocols          []string `json:"protocols"`
	OpenVPNPassword    string   `json:"openvpn_password"`
	AnyConnectPassword string   `json:"anyconnect_password"`
	L2TPPassword       string   `json:"l2tp_password"`
	WireGuardProfiles  int      `json:"wireguard_profiles"`
	SpeedKbps          int64    `json:"speed_kbps"`
	Open               bool     `json:"open"`
	MaxConnections     int      `json:"max_connections"`
	ConnectionMode     string   `json:"connection_mode"`
	SessionsElsewhere  int      `json:"sessions_elsewhere"`
	VolumeRemaining    int64    `json:"volume_remaining"`
	ExpiryUnix         int64    `json:"expiry_unix"`
	Unchanged          bool     `json:"unchanged,omitempty"`
}

type hostReport struct {
	CPU    float64 `json:"cpu_percent"`
	Memory float64 `json:"memory_percent"`
	Disk   float64 `json:"disk_percent"`
	Load   float64 `json:"load_average"`
	Uptime float64 `json:"uptime_seconds"`
}

type unitReport struct {
	ID     string `json:"id"`
	Unit   string `json:"unit"`
	Status string `json:"status"`
}

type liveReport struct {
	Protocol   string `json:"protocol"`
	SessionID  string `json:"session_id"`
	Username   string `json:"username"`
	ClientIP   string `json:"client_ip"`
	Device     string `json:"-"`
	ResourceID string `json:"resource_id,omitempty"`
	Connected  int64  `json:"connected_unix"`
	RX         int64  `json:"rx_bytes"`
	TX         int64  `json:"tx_bytes"`
}

type journalReport struct {
	Unit  string   `json:"unit"`
	Lines []string `json:"lines"`
}

type reportBody struct {
	Host     hostReport               `json:"host"`
	Services []unitReport             `json:"services"`
	Live     []liveReport             `json:"live"`
	Journal  map[string]journalReport `json:"journal"`
	Files    map[string]string        `json:"files,omitempty"`
	Reliable []string                 `json:"live_protocols,omitempty"`
}

type agentCommand struct {
	ID      int64           `json:"id"`
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload"`
}

type beatResult struct {
	RuntimeAllowed *bool            `json:"runtime_allowed"`
	Users          []string         `json:"users"`
	Accounts       []desiredAccount `json:"accounts"`
	Ports          map[string]int   `json:"ports"`
	Transport      string           `json:"openvpn_transport"`
	Address        string           `json:"address"`
	WireGuardPool  string           `json:"wireguard_pool"`
	Revision       int64            `json:"revision"`
	Cursor         int64            `json:"cursor"`
	Complete       bool             `json:"complete"`
	Unchanged      bool             `json:"unchanged"`
	Limits         []desiredAccount `json:"limits"`
	LimitsPartial  bool             `json:"limits_partial"`
}

func enroll(ctx context.Context, panel, token string) (string, error) {
	var response struct {
		Credential string `json:"credential"`
	}
	if err := post(ctx, panel+"/api/v1/agent/enroll", "", pin(), map[string]string{"token": token}, &response); err != nil {
		return "", err
	}
	if len(response.Credential) != 64 {
		return "", errPanel
	}
	return response.Credential, nil
}

func heartbeat(ctx context.Context, cfg Config, usage usageReport, sessions map[string]int, applied, cursor, cursorRevision int64, report reportBody) (beatResult, error) {
	var result beatResult
	if report.Live == nil {
		report.Live = []liveReport{}
	}
	report.Live = stampLive(report.Live)
	if report.Journal == nil {
		report.Journal = map[string]journalReport{}
	}
	body := map[string]any{
		"version": version, "usage": usage.Totals, "sessions": sessions, "openvpn_transport": cfg.OpenVPNTransport,
		"applied_revision": applied, "cursor": cursor, "cursor_revision": cursorRevision,
		"host": report.Host, "services": report.Services, "live": report.Live, "journal": report.Journal, "files": report.Files,
		"live_protocols": report.Reliable,
	}
	if len(usage.Owners) > 0 {
		body["usage_owners"] = usage.Owners
	}
	if usage.Protocols.Epoch != "" {
		body["protocol_usage"] = usage.Protocols
	}
	err := post(ctx, cfg.PanelURL+"/api/v1/agent/heartbeat", cfg.Credential, cfg.Pin, body, &result)
	return result, err
}

func heartbeatLight(ctx context.Context, cfg Config, usage usageReport, live []liveReport, reliable []string) (beatResult, error) {
	var result beatResult
	body := map[string]any{
		"version": version, "usage": usage.Totals, "light": true, "live_protocols": reliable,
	}
	if len(usage.Owners) > 0 {
		body["usage_owners"] = usage.Owners
	}
	if usage.Protocols.Epoch != "" {
		body["protocol_usage"] = usage.Protocols
	}
	if live != nil {
		body["live"] = stampLive(live)
	}
	err := post(ctx, cfg.PanelURL+"/api/v1/agent/heartbeat", cfg.Credential, cfg.Pin, body, &result)
	return result, err
}

var commandWait = 2 * time.Second

func commandPause(started time.Time) time.Duration {
	return max(commandWait-time.Since(started), 0)
}

func pullCommands(ctx context.Context, cfg Config) ([]agentCommand, error) {
	var result struct {
		Commands []agentCommand `json:"commands"`
	}
	if err := post(ctx, cfg.PanelURL+"/api/v1/agent/commands", cfg.Credential, cfg.Pin, map[string]any{"wait_ms": commandWait.Milliseconds()}, &result); err != nil {
		return nil, err
	}
	if result.Commands == nil {
		return []agentCommand{}, nil
	}
	return result.Commands, nil
}

type commandFailure struct {
	ID       int64  `json:"id"`
	Error    string `json:"error"`
	Rotation string `json:"rotation_id"`
}

type commandNote struct {
	ID    int64  `json:"id"`
	Error string `json:"error"`
}

type appliedNote struct {
	text string
}

func (n appliedNote) Error() string { return n.text }

func applyPSK(write, reload, publish func() error) error {
	if err := write(); err != nil {
		return err
	}
	if err := reload(); err != nil {
		return err
	}
	return publish()
}

func commandOutcome(command agentCommand, err error) (bool, *commandFailure, string) {
	var noted appliedNote
	if errors.As(err, &noted) {
		text := strings.TrimSpace(noted.text)
		if text == "" {
			text = "sync"
		}
		if len(text) > 200 {
			text = text[:200]
		}
		return true, nil, text
	}
	if err == nil {
		return true, nil, ""
	}
	if command.Kind != "psk" {
		return false, nil, ""
	}
	var body struct {
		Rotation string `json:"rotation_id"`
	}
	_ = json.Unmarshal(command.Payload, &body)
	text := strings.TrimSpace(err.Error())
	if text == "" {
		text = "node command failed"
	}
	if len(text) > 200 {
		text = text[:200]
	}
	return false, &commandFailure{ID: command.ID, Error: text, Rotation: body.Rotation}, ""
}

func ackCommands(ctx context.Context, cfg Config, ids []int64, notes []commandNote, failed []commandFailure) error {
	if len(ids) == 0 && len(failed) == 0 {
		return nil
	}
	body := map[string]any{}
	if len(ids) > 0 {
		body["ids"] = ids
	}
	if len(notes) > 0 {
		body["noted"] = notes
	}
	if len(failed) > 0 {
		body["failed"] = failed
	}
	return post(ctx, cfg.PanelURL+"/api/v1/agent/commands/ack", cfg.Credential, cfg.Pin, body, nil)
}

func reportApplied(ctx context.Context, cfg Config, revision int64, problem string) error {
	body := map[string]any{}
	if problem != "" {
		body["problem"] = problem
	} else {
		body["revision"] = revision
	}
	return post(ctx, cfg.PanelURL+"/api/v1/agent/applied", cfg.Credential, cfg.Pin, body, nil)
}

type postedConfig struct {
	Username string `json:"username"`
	Protocol string `json:"protocol"`
	Filename string `json:"filename"`
	Content  string `json:"content"`
	Secret   string `json:"secret"`
	Extra    string `json:"extra"`
}

const configBatch = 256

func postConfigs(ctx context.Context, cfg Config, configs []postedConfig) error {
	if len(configs) == 0 {
		return nil
	}
	order := make([]string, 0)
	groups := map[string][]postedConfig{}
	for _, item := range configs {
		if _, ok := groups[item.Username]; !ok {
			order = append(order, item.Username)
		}
		groups[item.Username] = append(groups[item.Username], item)
	}
	batch := make([]postedConfig, 0, configBatch)
	for i, name := range order {
		batch = append(batch, groups[name]...)
		last := i == len(order)-1
		if !last && len(batch)+len(groups[order[i+1]]) <= configBatch {
			continue
		}
		if err := post(ctx, cfg.PanelURL+"/api/v1/agent/configs", cfg.Credential, cfg.Pin, map[string]any{"configs": batch}, nil); err != nil {
			return err
		}
		batch = batch[:0]
	}
	return nil
}

func publishPorts(ctx context.Context, cfg Config) error {
	ports := map[string]int{}
	if cfg.selected("openvpn") {
		ports["openvpn"] = cfg.OpenVPNPort
		if cfg.OpenVPNTransport == "both" && cfg.OpenVPNTCPPort > 0 {
			ports["openvpn_tcp"] = cfg.OpenVPNTCPPort
		}
	}
	if cfg.selected("wireguard") {
		ports["wireguard"] = cfg.WireGuardPort
	}
	if cfg.selected("anyconnect") {
		ports["anyconnect"] = cfg.AnyConnectPort
		ports["anyconnect_udp"] = cfg.AnyConnectUDP
	}
	return post(ctx, cfg.PanelURL+"/api/v1/agent/ports", cfg.Credential, cfg.Pin, map[string]any{"ports": ports, "openvpn_transport": cfg.OpenVPNTransport}, nil)
}

var pinnedClients sync.Map

func pinnedClient(certPin string) *http.Client {
	certPin = strings.TrimSpace(certPin)
	if certPin == "" {
		return http.DefaultClient
	}
	if client, ok := pinnedClients.Load(certPin); ok {
		return client.(*http.Client)
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return errPanel
		}
		sum := sha256.Sum256(raw[0])
		if hex.EncodeToString(sum[:]) != certPin {
			return errPanel
		}
		return nil
	}}
	client, _ := pinnedClients.LoadOrStore(certPin, &http.Client{Transport: &http.Transport{TLSClientConfig: config, MaxIdleConnsPerHost: 8, IdleConnTimeout: 20 * time.Second}})
	return client.(*http.Client)
}

var errPanel = errString("panel rejected the node")

type errString string

func (e errString) Error() string { return string(e) }

func ReserveSeat(ctx context.Context, username, protocol, instance string) int {
	return seatCall(ctx, username, protocol, instance, false)
}

func ReleaseSeat(ctx context.Context, username, protocol, instance string) int {
	return seatCall(ctx, username, protocol, instance, true)
}

func seatCall(ctx context.Context, username, protocol, instance string, drop bool) int {
	code, err := seatRequest(ctx, username, protocol, instance, drop, 3*time.Second)
	if err != nil || code == 404 {
		return 2
	}
	if code == 409 {
		return 1
	}
	if code >= 200 && code < 300 {
		return 0
	}
	return 2
}

func pin() string { return strings.TrimSpace(os.Getenv("APADANA_PANEL_PIN")) }

var errSeatSetup = errString("seat request not possible on this node")

func seatRequest(ctx context.Context, username, protocol, instance string, drop bool, wait time.Duration) (int, error) {
	cfg, err := loadConfig()
	if err != nil || username == "" || protocol == "" || instance == "" {
		return 0, errSeatSetup
	}
	body := map[string]any{"username": username, "protocol": protocol, "instance": instance}
	if drop {
		body["drop"] = true
	}
	return postCodeWithin(ctx, wait, cfg.PanelURL+"/api/v1/agent/seat", cfg.Credential, cfg.Pin, body)
}

func postCodeWithin(ctx context.Context, wait time.Duration, url, credential, certPin string, body any) (int, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	call, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	req, err := http.NewRequestWithContext(call, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if credential != "" {
		req.Header.Set("Authorization", "Bearer "+credential)
	}
	response, err := pinnedClient(certPin).Do(req)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	return response.StatusCode, nil
}

func post(ctx context.Context, url, credential, certPin string, body any, dst any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	call, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(call, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if credential != "" {
		req.Header.Set("Authorization", "Bearer "+credential)
	}
	response, err := pinnedClient(certPin).Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	limited, err := io.ReadAll(io.LimitReader(response.Body, 64<<20))
	if err != nil {
		return err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return errPanel
	}
	if dst == nil || len(bytes.TrimSpace(limited)) == 0 {
		return nil
	}
	if strings.Contains(string(limited), "credential") && dst == nil {
		return nil
	}
	return json.Unmarshal(limited, dst)
}
