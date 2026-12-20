package protocolsettings

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"apadana.local/apadana/internal/protocols/l2tp"
	"apadana.local/apadana/internal/protocols/ocserv"
	"apadana.local/apadana/internal/protocols/openvpn"
)

const (
	openVPNPort    = 41194
	openVPNTCPPort = 41195
	wireGuardPort  = 51820
	anyConnectPort = 41143
	maxConfigBytes = 512000
	openVPNPath    = "/var/lib/apadana/openvpn/server.conf"
	openVPNTCPPath = "/var/lib/apadana/openvpn/server-tcp.conf"
	wireGuardPath  = "/var/lib/apadana/wireguard/wg0.conf"
	anyConnectPath = "/var/lib/apadana/ocserv/ocserv.conf"
	l2tpPath       = "/var/lib/apadana/l2tp/xl2tpd.conf"
	l2tpSecondary  = "/var/lib/apadana/l2tp/ipsec.conf"
)

var listenerDir = "/var/lib/apadana"

var errQueued = errors.New("queued")

var (
	ErrInvalid = errors.New("invalid protocol settings")
	ErrFixed   = errors.New("installed protocol listener cannot be moved")
	ErrMissing = errors.New("protocol not found")
)

type Error struct {
	Kind   error
	Detail string
}

func (e Error) Error() string { return e.Detail }
func (e Error) Unwrap() error { return e.Kind }

func invalid(detail string) error { return Error{Kind: ErrInvalid, Detail: detail} }
func fixed(detail string) error   { return Error{Kind: ErrFixed, Detail: detail} }
func missing(detail string) error { return Error{Kind: ErrMissing, Detail: detail} }

type Quick struct {
	Port       *int    `json:"port"`
	PortTCP    *int    `json:"port_tcp"`
	PortUDP    *int    `json:"port_udp"`
	Transport  *string `json:"transport"`
	IPsecPSK   *string `json:"ipsec_psk"`
	ConfigName *string `json:"config_name"`
	Restart    bool    `json:"restart"`
}

type ConfigText struct {
	Content   string  `json:"content"`
	Secondary *string `json:"secondary_content"`
	Restart   bool    `json:"restart"`
}

type View struct {
	Protocol               string   `json:"protocol"`
	Label                  string   `json:"label"`
	Installed              bool     `json:"installed"`
	ServiceStatus          string   `json:"service_status"`
	ConfigPath             string   `json:"config_path"`
	ConfigContent          string   `json:"config_content"`
	Port                   *int     `json:"port"`
	PortTCP                *int     `json:"port_tcp"`
	AppliedPort            *int     `json:"applied_port"`
	AppliedPortTCP         *int     `json:"applied_port_tcp"`
	AppliedPortUDP         *int     `json:"applied_port_udp"`
	AppliedTransport       *string  `json:"applied_transport"`
	PortUDP                *int     `json:"port_udp"`
	Transport              *string  `json:"transport"`
	PortsReadonly          []string `json:"ports_readonly"`
	SecondaryConfigPath    *string  `json:"secondary_config_path"`
	SecondaryConfigContent *string  `json:"secondary_config_content"`
	CanEditPort            bool     `json:"can_edit_port"`
	CanEditTransport       bool     `json:"can_edit_transport"`
	IPsecPSKConfigured     bool     `json:"ipsec_psk_configured"`
	CanEditIPsecPSK        bool     `json:"can_edit_ipsec_psk"`
	IPsecPSK               *string  `json:"ipsec_psk"`
	ConfigName             string   `json:"config_name"`
	CanEditConfigName      bool     `json:"can_edit_config_name"`
}

type Result struct {
	Protocol      string       `json:"protocol"`
	Restarted     bool         `json:"restarted"`
	ServiceStatus string       `json:"service_status"`
	Settings      View         `json:"settings"`
	Message       string       `json:"message"`
	FailedHosts   []string     `json:"failed_hosts"`
	PSKRotationID string       `json:"psk_rotation_id,omitempty"`
	PSKRotation   *PSKProgress `json:"psk_rotation,omitempty"`
}

type Change struct {
	OpenVPN       *int
	OpenVPNTCP    *int
	Transport     string
	WireGuard     *int
	AnyConnect    *int
	AnyConnectUDP *int
}

func (c Change) Any() bool {
	return c.OpenVPN != nil || c.OpenVPNTCP != nil || c.Transport != "" || c.WireGuard != nil || c.AnyConnect != nil || c.AnyConnectUDP != nil
}

type Endpoint struct {
	Status            string
	Protocols         []string
	OpenVPNPort       int
	OpenVPNTCPPort    int
	OpenVPNTransport  string
	WireGuardPort     int
	AnyConnectPort    int
	AnyConnectUDPPort int
	Services          map[string]string
	Files             map[string]string
}

var sharedKey func() (string, bool)

func Panel(statusOnly bool) []View {
	key, have := "", false
	if !statusOnly {
		key, have = currentSharedKey()
	}
	rows := make([]View, 0, 4)
	for _, id := range []string{"openvpn", "wireguard", "anyconnect", "l2tp"} {
		rows = append(rows, panelView(id, statusOnly, key, have))
	}
	return rows
}

func PanelOne(id string, statusOnly bool) (View, error) {
	if !known(id) {
		return View{}, missing("protocol not found")
	}
	key, have := "", false
	if !statusOnly && id == "l2tp" {
		key, have = currentSharedKey()
	}
	return panelView(id, statusOnly, key, have), nil
}

func PanelQuick(id string, q Quick) (Result, error) {
	view, err := PanelOne(id, false)
	if err != nil {
		return Result{}, err
	}
	changed := false
	nameChanged := false
	queued := false
	var progress *PSKProgress
	var rotationErr error
	switch id {
	case "openvpn":
		if q.Port == nil && q.PortTCP == nil && q.Transport == nil && q.ConfigName == nil {
			return Result{}, invalid("port, port_tcp, transport, or config_name is required for OpenVPN")
		}
		if q.ConfigName != nil {
			wrote, nameErr := SetConfigName("openvpn", *q.ConfigName)
			if nameErr != nil {
				return Result{}, nameErr
			}
			nameChanged = wrote
		}
		heard, heardTCP, heardTransport := openVPNPort, 0, "udp"
		if view.Port != nil {
			heard = *view.Port
		}
		if view.PortTCP != nil {
			heardTCP = *view.PortTCP
		}
		if view.Transport != nil && (*view.Transport == "udp" || *view.Transport == "tcp" || *view.Transport == "both") {
			heardTransport = *view.Transport
		}
		port, tcpPort, transport := heard, heardTCP, heardTransport
		if q.Port != nil {
			if err = checkPort(*q.Port); err != nil {
				return Result{}, err
			}
			port = *q.Port
		}
		if q.Transport != nil {
			transport, err = checkTransport(*q.Transport)
			if err != nil {
				return Result{}, err
			}
		}
		if q.PortTCP != nil {
			if err = checkPort(*q.PortTCP); err != nil {
				return Result{}, err
			}
			tcpPort = *q.PortTCP
		}
		if transport == "both" {
			if tcpPort < 1 {
				tcpPort = openVPNTCPPort
			}
			if err = checkPort(tcpPort); err != nil {
				return Result{}, err
			}
			if tcpPort == 2099 {
				return Result{}, invalid("port 2099 is reserved")
			}
			if acView, acErr := PanelOne("anyconnect", true); acErr == nil && acView.Port != nil && *acView.Port == tcpPort {
				return Result{}, invalid("port " + strconv.Itoa(tcpPort) + " is already used by Cisco AnyConnect")
			}
		} else {
			tcpPort = 0
		}
		if port != heard || transport != heardTransport || (transport == "both" && tcpPort != heardTCP) {
			if err = rewriteOpenVPN(port, tcpPort, transport); err != nil && !errors.Is(err, errQueued) {
				return Result{}, err
			}
			queued = errors.Is(err, errQueued)
			changed = true
		}
	case "wireguard":
		if q.ConfigName != nil {
			wrote, nameErr := SetConfigName("wireguard", *q.ConfigName)
			if nameErr != nil {
				return Result{}, nameErr
			}
			nameChanged = wrote
		}
		if q.Port != nil {
			if err = checkPort(*q.Port); err != nil {
				return Result{}, err
			}
			heard := wireGuardPort
			if view.Port != nil {
				heard = *view.Port
			}
			if *q.Port != heard {
				if err = rewritePortLine(filepath.Join(listenerDir, "wireguard", "wg0.conf"), "ListenPort", *q.Port); err != nil && !errors.Is(err, errQueued) {
					return Result{}, err
				}
				queued = errors.Is(err, errQueued)
				changed = true
			}
		}
	case "anyconnect":
		tcp, udp := anyConnectPort, anyConnectPort
		if view.Port != nil {
			tcp = *view.Port
		}
		if view.PortUDP != nil {
			udp = *view.PortUDP
		}
		heardTCP, heardUDP := tcp, udp
		if q.Port != nil {
			if err = checkPort(*q.Port); err != nil {
				return Result{}, err
			}
			tcp = *q.Port
		}
		if q.PortUDP != nil {
			if err = checkPort(*q.PortUDP); err != nil {
				return Result{}, err
			}
			udp = *q.PortUDP
		}
		if tcp != heardTCP || udp != heardUDP {
			if !ocserv.ListenerPort(tcp) || !ocserv.ListenerPort(udp) {
				return Result{}, invalid("port is reserved")
			}
			if err = rewriteAnyConnect(tcp, udp); err != nil && !errors.Is(err, errQueued) {
				return Result{}, err
			}
			queued = errors.Is(err, errQueued)
			changed = true
		}
	case "l2tp":
		if err = acceptSharedKey(q.IPsecPSK); err != nil {
			return Result{}, err
		}
		wrote, err := writeSharedKey(q.IPsecPSK)
		if err != nil {
			return Result{}, err
		}
		changed = wrote
		if wrote && q.IPsecPSK != nil {
			progress, rotationErr = PublishSharedKey(*q.IPsecPSK)
		}
	}
	if changed || nameChanged {
		view, err = PanelOne(id, false)
		if err != nil {
			return Result{}, err
		}
	}
	nameOnly := !changed && q.ConfigName != nil
	if nameOnly {
		result := done(view, false, false, false)
		if nameChanged {
			result.Message = "Config filename saved"
		}
		return result, nil
	}
	result := done(view, q.Restart, changed, false)
	if queued {
		result.Message = "Settings saved — the local node applies this listener"
	} else if changed {
		result.Message = "Settings saved — the listener file was updated"
	}
	again := q.Restart && !queued
	if changed && !queued && (id == "openvpn" || id == "anyconnect") {
		result = markRestarted(result)
		again = false
	}
	return finishRestart(noteRotation(result, progress, rotationErr), id, again), nil
}

func PanelSave(id string, body ConfigText) (Result, error) {
	view, err := PanelOne(id, false)
	if err != nil {
		return Result{}, err
	}
	if err = checkConfig(body); err != nil {
		return Result{}, err
	}
	changed := false
	primaryChanged := !sameText(body.Content, view.ConfigContent)
	secondaryChanged := !sameSecondary(body.Secondary, view.SecondaryConfigContent)
	if primaryChanged || secondaryChanged {
		if err = writeConfig(id, body, primaryChanged, secondaryChanged); err != nil {
			return Result{}, err
		}
		view, err = PanelOne(id, false)
		if err != nil {
			return Result{}, err
		}
		changed = true
	}
	result := done(view, body.Restart, changed, true)
	again := body.Restart
	if changed && (id == "openvpn" || id == "anyconnect") {
		result = markRestarted(result)
		again = false
	}
	return finishRestart(result, id, again), nil
}

func markRestarted(result Result) Result {
	result.Restarted = true
	result.ServiceStatus = "activating"
	result.Settings.ServiceStatus = "activating"
	result.Message = strings.Replace(result.Message, "restart could not be queued", "service restart started", 1)
	if !strings.Contains(result.Message, "restart") {
		result.Message = strings.TrimRight(result.Message, ". ") + " — service restart started"
	}
	return result
}

func finishRestart(result Result, id string, want bool) Result {
	if !want {
		return result
	}
	if err := restartListener(id); err != nil {
		return result
	}
	result.Restarted = true
	result.ServiceStatus = "activating"
	result.Settings.ServiceStatus = "activating"
	result.Message = strings.Replace(result.Message, "restart could not be queued", "service restart started", 1)
	if !strings.Contains(result.Message, "restart") {
		result.Message = strings.TrimRight(result.Message, ". ") + " — service restart started"
	}
	if text, _, ok := recall(id); ok {
		result.Settings.ConfigContent = text
	}
	return result
}

func Restart(id string) (Result, error) {
	if !known(id) {
		return Result{}, missing("protocol not found")
	}
	view, err := PanelOne(id, true)
	if err != nil {
		return Result{}, err
	}
	if !view.Installed {
		return Result{}, invalid(labelOf(id) + " is not installed on this server")
	}
	if err = restartListener(id); err != nil {
		return Result{}, err
	}
	view, err = PanelOne(id, true)
	if err != nil {
		return Result{}, err
	}
	view.ServiceStatus = "activating"
	return Result{
		Protocol: id, Restarted: true, ServiceStatus: "activating", Settings: view,
		Message: "Service restart started", FailedHosts: []string{},
	}, nil
}

func restartListener(id string) error {
	if Exchange == nil {
		return fixed("restart could not be queued")
	}
	text, err := Exchange(id, 0, 0, "", "restart")
	if err != nil {
		return fixed("restart could not be queued: " + listenerReason(err))
	}
	if full := expandFile(id, "slice:", text); full != "" {
		remember(id, full)
	}
	return nil
}

func ListenerPresent(id string) bool {
	if Exchange == nil || !known(id) {
		return false
	}
	text, err := Exchange(id, 0, 0, "", "present\n")
	return err == nil && text == "yes"
}

func coreUnit(id string) (string, bool) {
	switch id {
	case "panel":
		return "apadana-panel", true
	case "local-node":
		return "apadana-local-node", true
	case "postgresql":
		return "apadana-postgresql", true
	case "network":
		return "apadana-network", true
	default:
		return "", false
	}
}

func RestartCore(id string) (string, error) {
	unit, ok := coreUnit(id)
	if !ok || Exchange == nil {
		return "", fixed("restart could not be queued")
	}
	if _, err := Exchange(id, 0, 0, "", "restart"); err != nil {
		return unit, fixed("restart could not be queued")
	}
	return unit, nil
}

func ListenerAlive(id string) string {
	if Exchange == nil || !known(id) {
		return "absent"
	}
	text, err := Exchange(id, 0, 0, "", "alive\n")
	if err != nil {
		return "absent"
	}
	switch text {
	case "yes", "no", "failed", "absent":
		return text
	default:
		return "absent"
	}
}

func ServiceState(id string) string {
	switch ListenerAlive(id) {
	case "yes":
		return "active"
	case "failed":
		return "failed"
	default:
		return "inactive"
	}
}

func HostJournal(id string) (string, []string, string) {
	unit, core := coreUnit(id)
	if !core {
		unit = "apadana-local-node"
		if !known(id) {
			return "", nil, "not_installed"
		}
	}
	text, err := pullFile(id, "journal\n")
	if err != nil {
		return unit, nil, "journal_unavailable"
	}
	lines := splitLines(text)
	if len(lines) == 0 {
		return unit, []string{}, "journal_empty"
	}
	return unit, lines, ""
}

func pullFile(id, body string) (string, error) {
	return pullWith(Exchange, id, body)
}

func pullWith(exchange func(string, int, int, string, string) (string, error), id, body string) (string, error) {
	if exchange == nil {
		return "", errors.New("offline")
	}
	text, err := exchange(id, 0, 0, "", body)
	if err != nil {
		return "", err
	}
	if body == "journal\n" || body == "present\n" {
		return text, nil
	}
	prefix := "slice:"
	if body == "secondary\n" || strings.HasPrefix(body, "secondary:") {
		prefix = "secondary:"
	}
	full := expandWith(exchange, id, prefix, text)
	if strings.HasPrefix(text, "\x1e") && full == "" {
		return "", errors.New("short")
	}
	return full, nil
}

func expandFile(id, prefix, text string) string {
	return expandWith(Exchange, id, prefix, text)
}

func expandWith(exchange func(string, int, int, string, string) (string, error), id, prefix, text string) string {
	if exchange == nil || !strings.HasPrefix(text, "\x1e") {
		return text
	}
	var b strings.Builder
	for n := 0; n < 40; n++ {
		line, rest, ok := strings.Cut(text, "\n")
		if !ok {
			return ""
		}
		b.WriteString(rest)
		mark := strings.TrimPrefix(line, "\x1e")
		if mark == "end" {
			return b.String()
		}
		if mark == "" || strings.ContainsAny(mark, "\n\r") {
			return ""
		}
		next, err := exchange(id, 0, 0, "", prefix+mark+"\n")
		if err != nil {
			return ""
		}
		text = next
	}
	return ""
}

func splitLines(text string) []string {
	if text == "" {
		return []string{}
	}
	lines := make([]string, 0, 32)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

func Node(ep Endpoint, statusOnly bool) []View {
	rows := make([]View, 0, 4)
	for _, id := range []string{"openvpn", "wireguard", "anyconnect", "l2tp"} {
		rows = append(rows, nodeView(ep, id, statusOnly))
	}
	return rows
}

func NodeOne(ep Endpoint, id string, statusOnly bool) (View, error) {
	if !known(id) {
		return View{}, missing("protocol not found")
	}
	return nodeView(ep, id, statusOnly), nil
}

func NodeQuick(ep Endpoint, id string, q Quick) (Result, Change, error) {
	if !known(id) {
		return Result{}, Change{}, missing("protocol not found")
	}
	if !ep.has(id) {
		return Result{}, Change{}, invalid(labelOf(id) + " is not installed on this server")
	}
	var change Change
	switch id {
	case "openvpn":
		if q.Port == nil && q.PortTCP == nil && q.Transport == nil {
			return Result{}, Change{}, invalid("port, port_tcp, or transport is required for OpenVPN")
		}
		nextTransport := ep.transport()
		if q.Transport != nil {
			transport, err := checkTransport(*q.Transport)
			if err != nil {
				return Result{}, Change{}, err
			}
			nextTransport = transport
			if transport != ep.transport() {
				change.Transport = transport
			}
		}
		if q.Port != nil {
			if err := checkPort(*q.Port); err != nil {
				return Result{}, Change{}, err
			}
			if err := ep.free(id, *q.Port); err != nil {
				return Result{}, Change{}, err
			}
			if *q.Port != ep.openVPN() {
				change.OpenVPN = q.Port
			}
		}
		if nextTransport == "both" {
			tcpPort := ep.openVPNTCP()
			if q.PortTCP != nil {
				tcpPort = *q.PortTCP
			}
			if err := checkPort(tcpPort); err != nil {
				return Result{}, Change{}, err
			}
			if tcpPort == 2099 {
				return Result{}, Change{}, invalid("port 2099 is reserved")
			}
			if err := ep.free(id, tcpPort); err != nil {
				return Result{}, Change{}, err
			}
			if tcpPort != ep.OpenVPNTCPPort {
				change.OpenVPNTCP = pint(tcpPort)
			}
		} else if q.PortTCP != nil {
			if err := checkPort(*q.PortTCP); err != nil {
				return Result{}, Change{}, err
			}
		}
	case "wireguard":
		if q.Port != nil {
			if err := checkPort(*q.Port); err != nil {
				return Result{}, Change{}, err
			}
			if err := ep.free(id, *q.Port); err != nil {
				return Result{}, Change{}, err
			}
			if *q.Port != ep.wireGuard() {
				change.WireGuard = q.Port
			}
		}
	case "anyconnect":
		tcp, udp := ep.anyConnect()
		if q.Port != nil {
			tcp = *q.Port
		}
		if q.PortUDP != nil {
			udp = *q.PortUDP
		}
		if q.Port != nil || q.PortUDP != nil {
			if err := checkPort(tcp); err != nil {
				return Result{}, Change{}, err
			}
			if err := checkPort(udp); err != nil {
				return Result{}, Change{}, err
			}
			if err := ep.free(id, tcp, udp); err != nil {
				return Result{}, Change{}, err
			}
			currentTCP, currentUDP := ep.anyConnect()
			if tcp != currentTCP {
				change.AnyConnect = pint(tcp)
			}
			if udp != currentUDP {
				change.AnyConnectUDP = pint(udp)
			}
		}
	case "l2tp":
		if err := acceptSharedKey(q.IPsecPSK); err != nil {
			return Result{}, Change{}, err
		}
		wrote, err := writeSharedKey(q.IPsecPSK)
		if err != nil {
			return Result{}, Change{}, err
		}
		if wrote && q.IPsecPSK != nil {
			progress, rotationErr := PublishSharedKey(*q.IPsecPSK)
			next := ep.apply(change)
			view := nodeView(next, id, false)
			result := done(view, q.Restart, change.Any(), false)
			return noteRotation(result, progress, rotationErr), change, nil
		}
	}
	next := ep.apply(change)
	view := nodeView(next, id, false)
	return done(view, q.Restart, change.Any(), false), change, nil
}

func NodeSave(ep Endpoint, id string, body ConfigText) (Result, Change, error) {
	view, err := NodeOne(ep, id, false)
	if err != nil {
		return Result{}, Change{}, err
	}
	if !ep.has(id) {
		return Result{}, Change{}, invalid(labelOf(id) + " is not installed on this server")
	}
	if err = checkConfig(body); err != nil {
		return Result{}, Change{}, err
	}
	if sameText(body.Content, view.ConfigContent) && sameSecondary(body.Secondary, view.SecondaryConfigContent) {
		return done(view, body.Restart, false, true), Change{}, nil
	}
	quick, ok := nodeQuickFrom(id, body.Content)
	if !ok {
		return Result{}, Change{}, fixed("installed protocol configuration stays with the local node")
	}
	result, change, err := NodeQuick(ep, id, quick)
	if err != nil {
		return Result{}, Change{}, err
	}
	result.Message = configMessage(body.Restart, change.Any())
	result.Settings = nodeView(ep.apply(change), id, false)
	return result, change, nil
}

func panelView(id string, statusOnly bool, key string, have bool) View {
	view := skeleton(id, true, "active")
	switch id {
	case "openvpn":
		view.ConfigPath = openVPNPath
		view.ConfigContent = openVPNText(openVPNPort, "udp")
		view.Port = pint(openVPNPort)
		view.AppliedPort = pint(openVPNPort)
		view.Transport = pstr("udp")
		view.AppliedTransport = pstr("udp")
		view.CanEditPort = true
		view.CanEditTransport = true
		view.ConfigName = ConfigName("openvpn")
		view.CanEditConfigName = true
	case "wireguard":
		view.ConfigPath = wireGuardPath
		view.ConfigContent = wireGuardText(wireGuardPort)
		view.Port = pint(wireGuardPort)
		view.AppliedPort = pint(wireGuardPort)
		view.CanEditPort = true
		view.ConfigName = ConfigName("wireguard")
		view.CanEditConfigName = true
	case "anyconnect":
		view.ConfigPath = anyConnectPath
		view.ConfigContent = anyConnectText(anyConnectPort, anyConnectPort)
		view.Port = pint(anyConnectPort)
		view.PortUDP = pint(anyConnectPort)
		view.AppliedPort = pint(anyConnectPort)
		view.AppliedPortUDP = pint(anyConnectPort)
		view.Transport = pstr("tcp")
		view.AppliedTransport = pstr("tcp")
		view.CanEditPort = true
	case "l2tp":
		secondary := l2tpSecondary
		text := string(l2tp.IPsecConfig())
		view.ConfigPath = l2tpPath
		view.ConfigContent = string(l2tp.ProductConfig())
		view.Port = pint(l2tp.ListenPort)
		view.AppliedPort = pint(l2tp.ListenPort)
		view.Transport = pstr("udp")
		view.AppliedTransport = pstr("udp")
		view.PortsReadonly = []string{"500/udp (IKE)", "4500/udp (NAT-T)", "1701/udp (L2TP)"}
		view.SecondaryConfigPath = &secondary
		view.SecondaryConfigContent = &text
		view.CanEditIPsecPSK = true
		if have {
			view.IPsecPSKConfigured = true
			view.IPsecPSK = &key
		}
	}
	overlayFile(&view, id)
	if Exchange != nil {
		view.ServiceStatus = ServiceState(id)
	}
	if statusOnly {
		hideSecret(&view)
	}
	return view
}

func nodeView(ep Endpoint, id string, statusOnly bool) View {
	installed := ep.has(id)
	view := skeleton(id, installed, nodeStatus(ep, id, installed))
	if !installed {
		if statusOnly {
			hideSecret(&view)
		}
		return view
	}
	switch id {
	case "openvpn":
		port := ep.openVPN()
		transport := ep.transport()
		view.ConfigPath = nodeOpenVPNPath
		view.ConfigContent = nodeOpenVPNText(port, transport)
		view.Port = pint(port)
		view.AppliedPort = pint(port)
		view.Transport = pstr(transport)
		view.AppliedTransport = pstr(transport)
		view.CanEditPort = true
		view.CanEditTransport = true
		if transport == "both" {
			tcpPort := ep.openVPNTCP()
			secPath := nodeOpenVPNTCPPath
			secText := nodeOpenVPNTCPText(tcpPort)
			view.PortTCP = pint(tcpPort)
			view.AppliedPortTCP = pint(tcpPort)
			view.SecondaryConfigPath = &secPath
			view.SecondaryConfigContent = &secText
		}
	case "wireguard":
		port := ep.wireGuard()
		view.ConfigPath = nodeWireGuardPath
		view.ConfigContent = wireGuardText(port)
		view.Port = pint(port)
		view.AppliedPort = pint(port)
		view.CanEditPort = true
	case "anyconnect":
		tcp, udp := ep.anyConnect()
		view.ConfigPath = nodeAnyConnectPath
		view.ConfigContent = nodeAnyConnectText(tcp, udp)
		view.Port = pint(tcp)
		view.PortUDP = pint(udp)
		view.AppliedPort = pint(tcp)
		view.AppliedPortUDP = pint(udp)
		view.Transport = pstr("tcp")
		view.AppliedTransport = pstr("tcp")
		view.CanEditPort = true
	case "l2tp":
		secondary := nodeL2TPSecretPath
		text := string(l2tp.IPsecConfig())
		view.ConfigPath = nodeL2TPPath
		view.ConfigContent = string(l2tp.ProductConfig())
		view.Port = pint(l2tp.ListenPort)
		view.AppliedPort = pint(l2tp.ListenPort)
		view.Transport = pstr("udp")
		view.AppliedTransport = pstr("udp")
		view.PortsReadonly = []string{"500/udp (IKE)", "4500/udp (NAT-T)", "1701/udp (L2TP)"}
		view.SecondaryConfigPath = &secondary
		view.SecondaryConfigContent = &text
		view.CanEditIPsecPSK = true
		if key, have := currentSharedKey(); have {
			view.IPsecPSKConfigured = true
			view.IPsecPSK = &key
		}
	}
	applyStoredFile(&view, ep, id)
	if statusOnly {
		hideSecret(&view)
	}
	return view
}

func applyStoredFile(view *View, ep Endpoint, id string) {
	text := ""
	if ep.Files != nil {
		text = ep.Files[id]
	}
	if text == "" || len(text) > maxConfigBytes || !utf8.ValidString(text) {
		return
	}
	view.ConfigContent = text
	if id == "wireguard" && strings.Contains(text, "wg set") {
		view.ConfigPath = "/var/lib/apadana/node/wg-up.sh"
	}
	if id != "l2tp" || ep.Files == nil {
		return
	}
	secondary := ep.Files["l2tp-ipsec"]
	if secondary == "" || len(secondary) > maxConfigBytes || !utf8.ValidString(secondary) {
		return
	}
	path := "/var/lib/apadana/node/l2tp/ipsec.conf"
	view.SecondaryConfigPath = &path
	view.SecondaryConfigContent = &secondary
}

func nodeStatus(ep Endpoint, id string, installed bool) string {
	base := ep.state(installed)
	if !installed || ep.Status != "active" || ep.Services == nil {
		return base
	}
	status := ep.Services[id]
	if status == "" {
		return base
	}
	if id == "l2tp" {
		ipsec := ep.Services["ipsec"]
		if status == "failed" || ipsec == "failed" {
			return "failed"
		}
		if ipsec != "" && ipsec != "active" {
			return ipsec
		}
	}
	return status
}

func skeleton(id string, installed bool, status string) View {
	return View{
		Protocol: id, Label: labelOf(id), Installed: installed, ServiceStatus: status,
		PortsReadonly: []string{},
	}
}

func hideSecret(view *View) {
	view.ConfigPath = ""
	view.ConfigContent = ""
	view.SecondaryConfigPath = nil
	view.SecondaryConfigContent = nil
	view.IPsecPSK = nil
	view.IPsecPSKConfigured = false
}

func (ep Endpoint) has(id string) bool {
	for _, item := range ep.Protocols {
		if item == id {
			return true
		}
	}
	return false
}

func (ep Endpoint) state(installed bool) string {
	if !installed {
		return "not_installed"
	}
	switch ep.Status {
	case "active":
		return "active"
	case "failed":
		return "failed"
	case "provisioning", "installing":
		return "activating"
	default:
		return "inactive"
	}
}

func (ep Endpoint) openVPN() int    { return orPort(ep.OpenVPNPort, openVPNPort) }
func (ep Endpoint) openVPNTCP() int { return orPort(ep.OpenVPNTCPPort, openVPNTCPPort) }
func (ep Endpoint) wireGuard() int {
	return orPort(ep.WireGuardPort, wireGuardPort)
}
func (ep Endpoint) anyConnect() (int, int) {
	return orPort(ep.AnyConnectPort, anyConnectPort), orPort(ep.AnyConnectUDPPort, anyConnectPort)
}
func (ep Endpoint) transport() string {
	if ep.OpenVPNTransport == "tcp" || ep.OpenVPNTransport == "both" {
		return ep.OpenVPNTransport
	}
	return "udp"
}

func (ep Endpoint) apply(change Change) Endpoint {
	if change.OpenVPN != nil {
		ep.OpenVPNPort = *change.OpenVPN
	}
	if change.OpenVPNTCP != nil {
		ep.OpenVPNTCPPort = *change.OpenVPNTCP
	}
	if change.Transport != "" {
		ep.OpenVPNTransport = change.Transport
		if change.Transport != "both" {
			ep.OpenVPNTCPPort = 0
		}
	}
	if change.WireGuard != nil {
		ep.WireGuardPort = *change.WireGuard
	}
	if change.AnyConnect != nil {
		ep.AnyConnectPort = *change.AnyConnect
	}
	if change.AnyConnectUDP != nil {
		ep.AnyConnectUDPPort = *change.AnyConnectUDP
	}
	return ep
}

func (ep Endpoint) free(protocol string, ports ...int) error {
	used := map[int]bool{}
	if protocol != "openvpn" && ep.has("openvpn") {
		used[ep.openVPN()] = true
		if ep.transport() == "both" {
			used[ep.openVPNTCP()] = true
		}
	}
	if protocol != "wireguard" && ep.has("wireguard") {
		used[ep.wireGuard()] = true
	}
	if protocol != "anyconnect" && ep.has("anyconnect") {
		tcp, udp := ep.anyConnect()
		used[tcp] = true
		used[udp] = true
	}
	if protocol != "l2tp" && ep.has("l2tp") {
		used[1701] = true
		used[500] = true
		used[4500] = true
	}
	for _, port := range ports {
		if used[port] {
			return invalid("port is already used")
		}
	}
	return nil
}

func orPort(value, fallback int) int {
	if value >= 1 && value <= 65535 {
		return value
	}
	return fallback
}

func known(id string) bool {
	switch id {
	case "openvpn", "wireguard", "anyconnect", "l2tp":
		return true
	default:
		return false
	}
}

func labelOf(id string) string {
	switch id {
	case "openvpn":
		return "OpenVPN"
	case "wireguard":
		return "WireGuard"
	case "anyconnect":
		return "Cisco AnyConnect"
	case "l2tp":
		return "L2TP/IPsec"
	default:
		return id
	}
}

func checkPort(port int) error {
	if port < 1 || port > 65535 {
		return invalid("port must be an integer between 1 and 65535")
	}
	switch port {
	case 22, 53, 80, 3306, 5432, 6379, 8000, 8090, 8443:
		return invalid("port " + strconv.Itoa(port) + " is reserved")
	default:
		return nil
	}
}

func checkTransport(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value != "udp" && value != "tcp" && value != "both" {
		return "", invalid("PROTOCOL must be udp, tcp, or both")
	}
	return value, nil
}

func checkConfig(body ConfigText) error {
	if strings.TrimSpace(body.Content) == "" || len(body.Content) > maxConfigBytes {
		return invalid("config content is required")
	}
	if body.Secondary != nil && len(*body.Secondary) > maxConfigBytes {
		return invalid("config content is required")
	}
	if strings.ContainsRune(body.Content, 0) || (body.Secondary != nil && strings.ContainsRune(*body.Secondary, 0)) {
		return invalid("config content is required")
	}
	return nil
}

func acceptSharedKey(value *string) error {
	if value == nil {
		return invalid("ipsec_psk is required to update L2TP/IPsec PSK")
	}
	cleaned := strings.TrimSpace(*value)
	if len(cleaned) < 4 {
		return invalid("IPsec PSK must be at least 4 characters")
	}
	if len(cleaned) > 128 {
		return invalid("IPsec PSK must be at most 128 characters")
	}
	if strings.ContainsAny(cleaned, "\"\\\n\r\x00") {
		return invalid("IPsec PSK contains invalid characters")
	}
	return nil
}

func currentSharedKey() (string, bool) {
	if sharedKey != nil {
		return sharedKey()
	}
	body, err := l2tp.HostPSK(l2tp.ProductDirectory)
	if err != nil {
		return "", false
	}
	key := string(body)
	for i := range body {
		body[i] = 0
	}
	return key, key != ""
}

func subtleEqual(left, right string) bool {
	if len(left) != len(right) {
		return false
	}
	var diff byte
	for i := 0; i < len(left); i++ {
		diff |= left[i] ^ right[i]
	}
	return diff == 0
}

func sameText(left, right string) bool {
	return strings.TrimSpace(left) == strings.TrimSpace(right)
}

func sameSecondary(got, want *string) bool {
	if want == nil || strings.TrimSpace(*want) == "" {
		return got == nil || strings.TrimSpace(*got) == ""
	}
	return got != nil && strings.TrimSpace(*got) == strings.TrimSpace(*want)
}

const (
	nodeOpenVPNPath    = "/var/lib/apadana/node/openvpn/server.conf"
	nodeWireGuardPath  = "/var/lib/apadana/node/wireguard.conf"
	nodeOpenVPNTCPPath = "/var/lib/apadana/node/openvpn/server-tcp.conf"
	nodeAnyConnectPath = "/var/lib/apadana/node/ocserv/ocserv.conf"
	nodeL2TPPath       = "/var/lib/apadana/node/l2tp/xl2tpd.conf"
	nodeL2TPSecretPath = "/var/lib/apadana/node/l2tp/ipsec.secret"
)

func nodeOpenVPNText(port int, transport string) string {
	proto := "udp"
	if transport == "tcp" {
		proto = "tcp"
	}
	return "local 0.0.0.0\nport " + strconv.Itoa(port) + "\nproto " + proto + "\ndev apnodeov0\n"
}

func nodeOpenVPNTCPText(port int) string {
	return "local 0.0.0.0\nport " + strconv.Itoa(port) + "\nproto tcp\ndev apnodeov1\n"
}

func nodeAnyConnectText(tcp, udp int) string {
	return "tcp-port = " + strconv.Itoa(tcp) + "\nudp-port = " + strconv.Itoa(udp) + "\ndevice = apnodecs0\n"
}

func nodeQuickFrom(id, content string) (Quick, bool) {
	switch id {
	case "openvpn":
		port, transport, ok := parseNodeOpenVPN(content)
		if !ok {
			return Quick{}, false
		}
		return Quick{Port: &port, Transport: &transport}, true
	case "wireguard":
		port, ok := parseWireGuard(content)
		if !ok {
			return Quick{}, false
		}
		return Quick{Port: &port}, true
	case "anyconnect":
		tcp, udp, ok := parseNodeAnyConnect(content)
		if !ok {
			return Quick{}, false
		}
		return Quick{Port: &tcp, PortUDP: &udp}, true
	default:
		return Quick{}, false
	}
}

func parseNodeOpenVPN(content string) (int, string, bool) {
	if !strings.Contains(content, "dev apnodeov0") {
		return 0, "", false
	}
	port, ok := firstInt(content, "port ")
	if !ok {
		return 0, "", false
	}
	switch {
	case strings.Contains(content, "\nproto tcp\n") || strings.HasPrefix(content, "proto tcp\n"):
		return port, "tcp", true
	case strings.Contains(content, "\nproto udp\n") || strings.HasPrefix(content, "proto udp\n"):
		return port, "udp", true
	default:
		return 0, "", false
	}
}

func parseNodeAnyConnect(content string) (int, int, bool) {
	if !strings.Contains(content, "device = apnodecs0") {
		return 0, 0, false
	}
	tcp, ok := firstInt(content, "tcp-port = ")
	if !ok {
		return 0, 0, false
	}
	udp, ok := firstInt(content, "udp-port = ")
	if !ok {
		return 0, 0, false
	}
	return tcp, udp, true
}

func openVPNText(port int, transport string) string {
	return openvpn.DisplayConfig(port, transport)
}

func wireGuardText(port int) string {
	return "[Interface]\nListenPort = " + strconv.Itoa(port) + "\n"
}

func anyConnectText(tcp, udp int) string {
	return ocserv.DisplayConfig(tcp, udp)
}

func parseWireGuard(content string) (int, bool) {
	if !strings.Contains(content, "[Interface]") {
		return 0, false
	}
	return firstInt(content, "ListenPort = ")
}

func prefixedInt(line, prefix string) (int, bool) {
	if !strings.HasPrefix(line, prefix) {
		return 0, false
	}
	value, err := strconv.Atoi(strings.TrimPrefix(line, prefix))
	if err != nil || strconv.Itoa(value) != strings.TrimPrefix(line, prefix) {
		return 0, false
	}
	return value, true
}

func done(view View, restart, changed, config bool) Result {
	return Result{
		Protocol: view.Protocol, Restarted: false, ServiceStatus: view.ServiceStatus,
		Settings: view, Message: message(restart, changed, config), FailedHosts: []string{},
	}
}

func message(restart, changed, config bool) string {
	if config {
		return configMessage(restart, changed)
	}
	if changed {
		if restart {
			return "Settings saved — the node applies this listener on its next check (restart could not be queued)"
		}
		return "Settings saved — the node applies this listener on its next check"
	}
	if restart {
		return "Settings saved (restart could not be queued)"
	}
	return "Settings saved"
}

func configMessage(restart, changed bool) string {
	if changed && restart {
		return "Config saved — the node applies this listener on its next check (restart could not be queued)"
	}
	if changed {
		return "Config saved — the node applies this listener on its next check"
	}
	if restart {
		return "Config saved (restart could not be queued)"
	}
	return "Config file saved"
}

var Exchange func(id string, port, udp int, transport, content string) (string, error)

type heardFile struct {
	text string
	gen  uint64
}

var (
	heardMu    sync.Mutex
	heardFiles = map[string]heardFile{}
	heardSeq   uint64
	refreshMu  sync.Mutex
	refreshing bool
)

func resetHeard() {
	heardMu.Lock()
	heardFiles = map[string]heardFile{}
	heardSeq = 0
	heardMu.Unlock()
}

func remember(id, text string) {
	if id == "" || text == "" {
		return
	}
	heardMu.Lock()
	heardSeq++
	heardFiles[id] = heardFile{text: text, gen: heardSeq}
	heardMu.Unlock()
}

func rememberIfCurrent(id, text string, seen uint64) {
	if id == "" || text == "" {
		return
	}
	heardMu.Lock()
	defer heardMu.Unlock()
	if heardFiles[id].gen != seen {
		return
	}
	heardSeq++
	heardFiles[id] = heardFile{text: text, gen: heardSeq}
}

func recall(id string) (string, uint64, bool) {
	heardMu.Lock()
	defer heardMu.Unlock()
	item, ok := heardFiles[id]
	return item.text, item.gen, ok && item.text != ""
}

func refreshIdle() bool {
	refreshMu.Lock()
	defer refreshMu.Unlock()
	return !refreshing
}

func RefreshListeners() {
	exchange := Exchange
	refreshMu.Lock()
	if refreshing || exchange == nil {
		refreshMu.Unlock()
		return
	}
	refreshing = true
	refreshMu.Unlock()
	go func() {
		defer func() {
			refreshMu.Lock()
			refreshing = false
			refreshMu.Unlock()
		}()
		for _, id := range []string{"openvpn", "wireguard", "anyconnect", "l2tp"} {
			_, seen, _ := recall(id)
			text, err := pullWith(exchange, id, "")
			if err == nil && text != "" {
				rememberIfCurrent(id, text, seen)
			}
		}
	}()
}

func overlayFile(view *View, id string) {
	if text, _, ok := recall(id); ok {
		view.ConfigPath = listenerFile(id)
		view.ConfigContent = text
		applyHeard(view, id, text)
		completeWireGuard(view)
		overlaySecondary(view, id)
		RefreshListeners()
		return
	}
	if text, err := pullFile(id, ""); err == nil && heardText(id, text) {
		view.ConfigPath = listenerFile(id)
		view.ConfigContent = text
		remember(id, text)
		applyHeard(view, id, text)
		completeWireGuard(view)
		overlaySecondary(view, id)
		return
	}
	RefreshListeners()
	path := listenerFile(id)
	body, err := os.ReadFile(path)
	if err != nil || len(body) == 0 || len(body) > maxConfigBytes || !utf8.Valid(body) {
		completeWireGuard(view)
		return
	}
	text := string(body)
	view.ConfigPath = path
	view.ConfigContent = text
	switch id {
	case "openvpn":
		if port, ok := firstInt(text, "port "); ok {
			view.Port = pint(port)
			view.AppliedPort = pint(port)
		}
		if strings.Contains(text, "\nproto tcp\n") || strings.HasPrefix(text, "proto tcp\n") {
			view.Transport = pstr("tcp")
			view.AppliedTransport = pstr("tcp")
		}
	case "wireguard":
		if port, ok := firstInt(text, "ListenPort = "); ok {
			view.Port = pint(port)
			view.AppliedPort = pint(port)
		}
	case "anyconnect":
		if port, ok := firstInt(text, "tcp-port = "); ok {
			view.Port = pint(port)
			view.AppliedPort = pint(port)
		}
		if port, ok := firstInt(text, "udp-port = "); ok {
			view.PortUDP = pint(port)
			view.AppliedPortUDP = pint(port)
		}
	}
	completeWireGuard(view)
	overlaySecondary(view, id)
}

func heardText(id, text string) bool {
	if text == "" || len(text) > maxConfigBytes || !utf8.ValidString(text) || strings.HasPrefix(text, "\x1e") {
		return false
	}
	switch id {
	case "openvpn":
		return strings.Contains(text, "dev apovpn0")
	case "wireguard":
		return strings.Contains(text, "[Interface]") || strings.Contains(text, "wg set")
	case "anyconnect":
		return strings.Contains(text, "tcp-port = ")
	default:
		return strings.Contains(text, "port = 1701")
	}
}

func overlaySecondary(view *View, id string) {
	if view == nil {
		return
	}
	if id == "openvpn" {
		text, err := pullFile(id, "secondary\n")
		if err != nil || text == "" || len(text) > maxConfigBytes || !utf8.ValidString(text) || strings.HasPrefix(text, "\x1e") || !strings.Contains(text, "dev apovpn1") {
			localPath := filepath.Join(listenerDir, "openvpn", openvpn.TCPServerConfigFile)
			body, readErr := os.ReadFile(localPath)
			if readErr != nil || len(body) == 0 || len(body) > maxConfigBytes || !utf8.Valid(body) || !strings.Contains(string(body), "dev apovpn1") {
				return
			}
			text = string(body)
		}
		path := openVPNTCPPath
		view.SecondaryConfigPath = &path
		view.SecondaryConfigContent = &text
		view.Transport = pstr("both")
		view.AppliedTransport = pstr("both")
		if tcpPort, ok := firstInt(text, "port "); ok {
			view.PortTCP = pint(tcpPort)
			view.AppliedPortTCP = pint(tcpPort)
		}
		return
	}
	if id != "l2tp" {
		return
	}
	text, err := pullFile(id, "secondary\n")
	if err != nil || text == "" || len(text) > maxConfigBytes || !utf8.ValidString(text) || strings.HasPrefix(text, "\x1e") {
		return
	}
	path := l2tpSecondary
	view.SecondaryConfigPath = &path
	view.SecondaryConfigContent = &text
}

func completeWireGuard(view *View) {
	if view == nil || view.Protocol != "wireguard" || Exchange == nil || strings.Contains(view.ConfigContent, "PrivateKey = ") {
		return
	}
	text, err := pullFile("wireguard", "")
	if err != nil || !strings.Contains(text, "[Interface]") || !strings.Contains(text, "PrivateKey = ") || len(text) > maxConfigBytes || !utf8.ValidString(text) {
		return
	}
	view.ConfigContent = text
	remember("wireguard", text)
	applyHeard(view, "wireguard", text)
}

func applyHeard(view *View, id, text string) {
	switch id {
	case "openvpn":
		if port, ok := firstInt(text, "port "); ok {
			view.Port = pint(port)
			view.AppliedPort = pint(port)
		}
		if strings.Contains(text, "\nproto tcp\n") || strings.HasPrefix(text, "proto tcp\n") {
			view.Transport = pstr("tcp")
			view.AppliedTransport = pstr("tcp")
		}
	case "wireguard":
		if port, ok := firstInt(text, "ListenPort = "); ok {
			view.Port = pint(port)
			view.AppliedPort = pint(port)
		}
	case "anyconnect":
		if port, ok := firstInt(text, "tcp-port = "); ok {
			view.Port = pint(port)
			view.AppliedPort = pint(port)
		}
		if port, ok := firstInt(text, "udp-port = "); ok {
			view.PortUDP = pint(port)
			view.AppliedPortUDP = pint(port)
		}
	}
}

func listenerFile(id string) string {
	switch id {
	case "openvpn":
		return filepath.Join(listenerDir, "openvpn", "server.conf")
	case "wireguard":
		return filepath.Join(listenerDir, "wireguard", "wg0.conf")
	case "anyconnect":
		return filepath.Join(listenerDir, "ocserv", "ocserv.conf")
	default:
		return filepath.Join(listenerDir, "l2tp", "xl2tpd.conf")
	}
}

func queueName(path string) string {
	switch {
	case strings.Contains(path, "wireguard"):
		return "wireguard"
	case strings.Contains(path, "ocserv"):
		return "anyconnect"
	default:
		return "openvpn"
	}
}

func queueListen(name string, fields map[string]any) error {
	if Exchange == nil {
		return fixed("installed protocol listeners stay on their current ports")
	}
	port, _ := fields["port"].(int)
	tcp, _ := fields["tcp"].(int)
	udp, _ := fields["udp"].(int)
	transport, _ := fields["transport"].(string)
	if tcp == 0 {
		tcp = port
	}
	text, err := Exchange(name, tcp, udp, transport, "")
	if err != nil {
		reason := listenerReason(err)
		if reason == "port is already in use" {
			return fixed(reason)
		}
		return fixed("installed protocol listeners stay on their current ports: " + reason)
	}
	remember(name, text)
	return nil
}

func rewriteOpenVPN(port, tcpPort int, transport string) error {
	path := listenerFile("openvpn")
	text, err := readListener(path, "dev apovpn0\n")
	if err != nil {
		fields := map[string]any{"port": port, "transport": transport}
		if transport == "both" && tcpPort > 0 {
			fields["udp"] = tcpPort
		}
		return queueListen("openvpn", fields)
	}
	proto := "udp"
	if transport == "tcp" {
		proto = "tcp"
	}
	text = replacePrefixed(text, "port ", "port "+strconv.Itoa(port))
	text = openvpn.SetTransport(text, proto)
	if err = writeListener(path, text); err != nil {
		fields := map[string]any{"port": port, "transport": transport}
		if transport == "both" && tcpPort > 0 {
			fields["udp"] = tcpPort
		}
		return queueListen("openvpn", fields)
	}
	tcpPath := filepath.Join(listenerDir, "openvpn", openvpn.TCPServerConfigFile)
	if transport == "both" {
		if tcpPort < 1 {
			tcpPort = openVPNTCPPort
		}
		var tcpText string
		if existing, readErr := readListener(tcpPath, "dev apovpn1\n"); readErr == nil {
			tcpText = openvpn.SetTransport(replacePrefixed(existing, "port ", "port "+strconv.Itoa(tcpPort)), "tcp")
		} else {
			tcpText = openvpn.DisplayTCPConfig(tcpPort)
		}
		if writeErr := writeListener(tcpPath, tcpText); writeErr != nil {
			return queueListen("openvpn", map[string]any{"port": port, "udp": tcpPort, "transport": "both"})
		}
	} else {
		_ = os.Remove(tcpPath)
	}
	return nil
}

func rewritePortLine(path, key string, port int) error {
	text, err := readListener(path, key)
	if err != nil {
		return queueListen(queueName(path), map[string]any{"port": port})
	}
	text = replacePrefixed(text, key+" = ", key+" = "+strconv.Itoa(port))
	if err = writeListener(path, text); err != nil {
		return queueListen(queueName(path), map[string]any{"port": port})
	}
	return nil
}

func rewriteAnyConnect(tcp, udp int) error {
	path := listenerFile("anyconnect")
	text, err := readListener(path, "tcp-port = ")
	if err != nil {
		return queueListen("anyconnect", map[string]any{"tcp": tcp, "udp": udp})
	}
	text = replacePrefixed(text, "tcp-port = ", "tcp-port = "+strconv.Itoa(tcp))
	text = replacePrefixed(text, "udp-port = ", "udp-port = "+strconv.Itoa(udp))
	if err = writeListener(path, text); err != nil {
		return queueListen("anyconnect", map[string]any{"tcp": tcp, "udp": udp})
	}
	return nil
}

func writeSharedKey(key *string) (bool, error) {
	if key == nil {
		return false, nil
	}
	cleaned := strings.TrimSpace(*key)
	if current, have := currentSharedKey(); have && subtleEqual(cleaned, current) {
		return false, nil
	}
	if Exchange == nil {
		return false, fixed("the shared key was not saved")
	}
	if _, err := Exchange("l2tp", 0, 0, "", cleaned); err != nil {
		return false, fixed("the shared key was not saved: " + listenerReason(err))
	}
	return true, nil
}

var AfterSharedKey func(key, rotationID string)

func writeConfig(id string, body ConfigText, primaryChanged, secondaryChanged bool) error {
	marker := map[string]string{
		"openvpn": "dev apovpn0\n", "wireguard": "[Interface]", "anyconnect": "tcp-port = ", "l2tp": "port = 1701",
	}[id]
	if !strings.Contains(body.Content, marker) {
		return fixed("installed protocol configuration stays with the local node")
	}
	if Exchange == nil {
		return fixed("installed protocol listeners stay on their current ports")
	}
	if id == "openvpn" && secondaryChanged && body.Secondary != nil && strings.TrimSpace(*body.Secondary) != "" {
		if !strings.Contains(*body.Secondary, "dev apovpn1\n") {
			return fixed("installed protocol configuration stays with the local node")
		}
		if _, secErr := Exchange(id, 0, 0, "", "secondary-write\n"+*body.Secondary); secErr != nil {
			reason := listenerReason(secErr)
			if reason == "port is already in use" {
				return fixed(reason)
			}
			return fixed("installed protocol listeners stay on their current ports: " + reason)
		}
		if !primaryChanged {
			return nil
		}
	}
	text, err := Exchange(id, 0, 0, "", body.Content)
	if err != nil {
		reason := listenerReason(err)
		if reason == "port is already in use" {
			return fixed(reason)
		}
		return fixed("installed protocol listeners stay on their current ports: " + reason)
	}
	if text != "" {
		remember(id, text)
	}
	return nil
}

func listenerReason(err error) string {
	if err == nil {
		return "the listener is not ready"
	}
	switch err.Error() {
	case "port is already in use", "port is reserved", "openvpn service is not running", "ocserv service is not running", "l2tp service is not running":
		return err.Error()
	default:
		return "the listener is not ready"
	}
}

func readListener(path, marker string) (string, error) {
	body, err := os.ReadFile(path)
	if err != nil || len(body) == 0 || len(body) > maxConfigBytes || !utf8.Valid(body) || !strings.Contains(string(body), marker) {
		return "", fixed("installed protocol listeners stay on their current ports")
	}
	return string(body), nil
}

func replacePrefixed(text, prefix, next string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) || strings.HasPrefix(line, prefix) {
			lines[i] = next
			break
		}
	}
	return strings.Join(lines, "\n")
}

func writeListener(path, text string) error {
	temporary := path + ".next"
	if err := os.WriteFile(temporary, []byte(text), 0600); err != nil {
		return fixed("installed protocol listeners stay on their current ports")
	}
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return fixed("installed protocol listeners stay on their current ports")
	}
	return nil
}

func firstInt(text, prefix string) (int, bool) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			return prefixedInt(line, prefix)
		}
	}
	return 0, false
}

func pint(value int) *int       { return &value }
func pstr(value string) *string { return &value }
