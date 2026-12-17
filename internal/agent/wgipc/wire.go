package wgipc

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/protocols/l2tp"
	"apadana.local/apadana/internal/protocols/ocserv"
	"apadana.local/apadana/internal/protocols/openvpn"
)

var (
	ErrProtocol      = errors.New("invalid local wireguard exchange")
	ErrUnavailable   = errors.New("local wireguard exchange unavailable")
	ErrOpenVPNAbsent = errors.New("openvpn service is not running")
	ErrOcservAbsent  = errors.New("ocserv service is not running")
	ErrL2TPAbsent    = errors.New("l2tp service is not running")
)

const maxFrame = 128 << 20
const maxListed = 1 << 16
const maxCalls = 64
const maxCounterReply = 96

type frame struct {
	Version         int                          `json:"v"`
	Kind            string                       `json:"kind"`
	ID              string                       `json:"id"`
	Nonce           string                       `json:"nonce"`
	Node            string                       `json:"node,omitempty"`
	Sequence        uint64                       `json:"seq,omitempty"`
	Epoch           uint64                       `json:"epoch,omitempty"`
	Command         *command.Command             `json:"command,omitempty"`
	Binding         *journal.CounterBinding      `json:"binding,omitempty"`
	PSK             []byte                       `json:"psk,omitempty"`
	Interface       string                       `json:"interface,omitempty"`
	Limit           int                          `json:"limit,omitempty"`
	Samples         []accounting.Sample          `json:"samples,omitempty"`
	Code            string                       `json:"code,omitempty"`
	Receipt         *journal.Receipt             `json:"receipt,omitempty"`
	Counters        *wireguardexec.CounterResult `json:"counters,omitempty"`
	Frames          []journal.CounterFrame       `json:"frames,omitempty"`
	FirstUses       []wgpolicy.FirstUseEvidence  `json:"first_uses,omitempty"`
	EpochLosses     []wgepoch.EpochLoss          `json:"native_epoch_losses,omitempty"`
	Digests         [][32]byte                   `json:"digests,omitempty"`
	User            string                       `json:"user,omitempty"`
	Period          string                       `json:"period,omitempty"`
	Fences          []journal.BillingFence       `json:"fences,omitempty"`
	OpenVPN         []OpenVPNLimit               `json:"openvpn,omitempty"`
	Partial         bool                         `json:"partial,omitempty"`
	OpenVPNSessions []OpenVPNSession             `json:"openvpn_sessions,omitempty"`
	OpenVPNUsage    []OpenVPNUsage               `json:"openvpn_usage,omitempty"`
	OpenVPNTrust    *OpenVPNTrust                `json:"openvpn_trust,omitempty"`
	Ocserv          []OcservLimit                `json:"ocserv,omitempty"`
	OcservUsage     []OcservUsage                `json:"ocserv_usage,omitempty"`
	OcservTrust     *OcservTrust                 `json:"ocserv_trust,omitempty"`
	L2TP            []L2TPLimit                  `json:"l2tp,omitempty"`
	L2TPUsage       []L2TPUsage                  `json:"l2tp_usage,omitempty"`
	L2TPTrust       *L2TPTrust                   `json:"l2tp_trust,omitempty"`
	Listener        string                       `json:"listener,omitempty"`
	Body            string                       `json:"body,omitempty"`
	UDP             int                          `json:"udp,omitempty"`
	Batch           string                       `json:"batch,omitempty"`
	Done            []string                     `json:"done,omitempty"`
	Failed          []string                     `json:"failed,omitempty"`
	Highwaters      []journal.Highwater          `json:"highwaters,omitempty"`
}

type OcservUsage struct {
	Name     string `json:"name"`
	Upload   int64  `json:"upload"`
	Download int64  `json:"download"`
	Sequence int64  `json:"sequence"`
}

type OcservLimit struct {
	Name           string `json:"name"`
	Retire         bool   `json:"retire,omitempty"`
	Volume         *int64 `json:"volume,omitempty"`
	Speed          *int64 `json:"speed,omitempty"`
	Connections    *int64 `json:"connections,omitempty"`
	OtherUpload    int64  `json:"other_upload,omitempty"`
	OtherDownload  int64  `json:"other_download,omitempty"`
	Deadline       int64  `json:"deadline,omitempty"`
	Now            int64  `json:"now"`
	CutoffUpload   *int64 `json:"cutoff_upload,omitempty"`
	CutoffDownload *int64 `json:"cutoff_download,omitempty"`
	LateUpload     *int64 `json:"late_upload,omitempty"`
	LateDownload   *int64 `json:"late_download,omitempty"`
}

type L2TPUsage struct {
	Name     string `json:"name"`
	Upload   int64  `json:"upload"`
	Download int64  `json:"download"`
	Sequence int64  `json:"sequence"`
}

type L2TPLimit struct {
	Name           string `json:"name"`
	Retire         bool   `json:"retire,omitempty"`
	Volume         *int64 `json:"volume,omitempty"`
	Speed          *int64 `json:"speed,omitempty"`
	Connections    *int64 `json:"connections,omitempty"`
	OtherUpload    int64  `json:"other_upload,omitempty"`
	OtherDownload  int64  `json:"other_download,omitempty"`
	Deadline       int64  `json:"deadline,omitempty"`
	Now            int64  `json:"now"`
	CutoffUpload   *int64 `json:"cutoff_upload,omitempty"`
	CutoffDownload *int64 `json:"cutoff_download,omitempty"`
	LateUpload     *int64 `json:"late_upload,omitempty"`
	LateDownload   *int64 `json:"late_download,omitempty"`
}

type OcservTrust struct {
	Host   string        `json:"host,omitempty"`
	Logins []OcservLogin `json:"logins,omitempty"`
}

type OcservLogin struct {
	Name     string `json:"name"`
	Password []byte `json:"secret"`
}

func (OcservTrust) String() string   { return "wgipc.ocserv[redacted]" }
func (OcservTrust) GoString() string { return "wgipc.ocserv[redacted]" }
func (OcservTrust) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "wgipc.ocserv[redacted]")
}

func (t *OcservTrust) Clear() {
	if t == nil {
		return
	}
	for i := range t.Logins {
		clear(t.Logins[i].Password)
	}
}

type L2TPTrust struct {
	Logins []L2TPLogin `json:"logins,omitempty"`
}

type L2TPLogin struct {
	Name     string `json:"name"`
	Password []byte `json:"secret"`
}

func (L2TPTrust) String() string   { return "wgipc.l2tp[redacted]" }
func (L2TPTrust) GoString() string { return "wgipc.l2tp[redacted]" }
func (L2TPTrust) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "wgipc.l2tp[redacted]")
}

func (t *L2TPTrust) Clear() {
	if t == nil {
		return
	}
	for i := range t.Logins {
		clear(t.Logins[i].Password)
	}
}

type OpenVPNTrust struct {
	CA          []byte         `json:"ca"`
	Certificate []byte         `json:"cert"`
	Key         []byte         `json:"key"`
	Logins      []OpenVPNLogin `json:"logins,omitempty"`
}

type OpenVPNLogin struct {
	Name     string `json:"name"`
	Username string `json:"username,omitempty"`
	Password []byte `json:"secret"`
	Serial   string `json:"serial,omitempty"`
}

func (OpenVPNTrust) String() string   { return "wgipc.trust[redacted]" }
func (OpenVPNTrust) GoString() string { return "wgipc.trust[redacted]" }
func (OpenVPNTrust) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "wgipc.trust[redacted]")
}

func (t *OpenVPNTrust) Clear() { t.clear() }

func (t *OpenVPNTrust) clear() {
	if t == nil {
		return
	}
	clear(t.CA)
	clear(t.Certificate)
	clear(t.Key)
	for i := range t.Logins {
		clear(t.Logins[i].Password)
	}
}

type OpenVPNLimit struct {
	Name           string `json:"name"`
	Volume         *int64 `json:"volume,omitempty"`
	Speed          *int64 `json:"speed,omitempty"`
	Connections    *int64 `json:"connections,omitempty"`
	OtherUpload    int64  `json:"other_upload,omitempty"`
	OtherDownload  int64  `json:"other_download,omitempty"`
	Deadline       int64  `json:"deadline,omitempty"`
	Now            int64  `json:"now"`
	CutoffUpload   *int64 `json:"cutoff_upload,omitempty"`
	CutoffDownload *int64 `json:"cutoff_download,omitempty"`
	LateUpload     *int64 `json:"late_upload,omitempty"`
	LateDownload   *int64 `json:"late_download,omitempty"`
}

type OpenVPNSession struct {
	Name      string `json:"name"`
	ClientID  string `json:"client_id"`
	RealHost  string `json:"real_host"`
	Virtual   string `json:"virtual,omitempty"`
	Upload    int64  `json:"upload"`
	Download  int64  `json:"download"`
	Connected int64  `json:"connected"`
}

type OpenVPNUsage struct {
	Name     string `json:"name"`
	Upload   int64  `json:"upload"`
	Download int64  `json:"download"`
}

func (OpenVPNUsage) String() string   { return "wgipc.usage[redacted]" }
func (OpenVPNUsage) GoString() string { return "wgipc.usage[redacted]" }
func (OpenVPNUsage) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "wgipc.usage[redacted]")
}

func (OpenVPNSession) String() string   { return "wgipc.session[redacted]" }
func (OpenVPNSession) GoString() string { return "wgipc.session[redacted]" }
func (OpenVPNSession) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "wgipc.session[redacted]")
}

func (frame) String() string               { return "wgipc.frame[redacted]" }
func (f frame) GoString() string           { return f.String() }
func (f frame) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, f.String()) }
func (f *frame) clear() {
	clear(f.PSK)
	if f.Command != nil {
		clear(f.Command.Payload)
	}
	if f.OpenVPNTrust != nil {
		f.OpenVPNTrust.clear()
	}
	if f.OcservTrust != nil {
		f.OcservTrust.Clear()
	}
	if f.L2TPTrust != nil {
		f.L2TPTrust.Clear()
	}
	f.PSK = nil
	f.Command = nil
	f.OpenVPNTrust = nil
	f.OcservTrust = nil
	f.L2TPTrust = nil
}

func encode(f frame) ([]byte, error) {
	if f.Version != 2 || !command.ValidID(f.ID) || !command.ValidID(f.Nonce) {
		return nil, ErrProtocol
	}
	b, err := json.Marshal(f)
	if err != nil || len(b) == 0 || len(b) > maxFrame {
		clear(b)
		return nil, ErrProtocol
	}
	return b, nil
}
func decode(b []byte) (frame, error) {
	var f frame
	if len(b) == 0 || len(b) > maxFrame {
		return f, ErrProtocol
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&f) != nil {
		f.clear()
		return frame{}, ErrProtocol
	}
	canonical, err := encode(f)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, b) {
		f.clear()
		return frame{}, ErrProtocol
	}
	return f, nil
}
func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", ErrUnavailable
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	var out [36]byte
	hex.Encode(out[:8], b[:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:], b[10:])
	return string(out[:]), nil
}
func errorCode(err error) string {
	if err == nil {
		return "ok"
	}
	for _, v := range []struct {
		e error
		c string
	}{
		{wireguardexec.ErrBusy, "busy"}, {wireguardexec.ErrDenied, "denied"}, {wireguardexec.ErrInvalid, "invalid"}, {wireguardexec.ErrSecret, "secret"},
		{wireguardexec.ErrStorage, "storage"}, {wireguardexec.ErrForeign, "foreign"}, {wireguardexec.ErrNative, "native"}, {ErrOpenVPNAbsent, "absent"}, {ErrOcservAbsent, "ocserv_absent"}, {ErrL2TPAbsent, "l2tp_absent"},
	} {
		if errors.Is(err, v.e) {
			return v.c
		}
	}
	return "unavailable"
}
func responseError(code string) error {
	switch code {
	case "ok":
		return nil
	case "busy":
		return wireguardexec.ErrBusy
	case "denied":
		return wireguardexec.ErrDenied
	case "invalid":
		return wireguardexec.ErrInvalid
	case "secret":
		return wireguardexec.ErrSecret
	case "storage":
		return wireguardexec.ErrStorage
	case "foreign":
		return wireguardexec.ErrForeign
	case "native":
		return wireguardexec.ErrNative
	case "unavailable":
		return ErrUnavailable
	case "absent":
		return ErrOpenVPNAbsent
	case "ocserv_absent":
		return ErrOcservAbsent
	case "l2tp_absent":
		return ErrL2TPAbsent
	case "reserved":
		return ErrPortReserved
	default:
		return ErrProtocol
	}
}

func validOpenVPNLimits(in []OpenVPNLimit) error {
	if len(in) > maxListed {
		return ErrProtocol
	}
	seen := make(map[string]bool, len(in))
	for _, item := range in {
		if !command.ValidID(item.Name) || seen[item.Name] || item.Now < 1 || item.Now > 253402300799 || item.Deadline < 0 || item.Deadline > 253402300799 || item.Volume != nil && *item.Volume < 0 || item.Speed != nil && (*item.Speed < 0 || *item.Speed > 100000000) || item.Connections != nil && *item.Connections < 1 || item.OtherUpload < 0 || item.OtherDownload < 0 {
			return ErrProtocol
		}
		fences := []*int64{item.CutoffUpload, item.CutoffDownload, item.LateUpload, item.LateDownload}
		present := 0
		for _, fence := range fences {
			if fence == nil {
				continue
			}
			if *fence < 0 {
				return ErrProtocol
			}
			present++
		}
		if present != 0 && present != len(fences) {
			return ErrProtocol
		}
		seen[item.Name] = true
	}
	return nil
}

func validOcservLimits(in []OcservLimit) error {
	if len(in) > maxListed {
		return ErrProtocol
	}
	seen := make(map[string]bool, len(in))
	for _, item := range in {
		if item.Retire && (item.Deadline != 1 || item.Now != 2 || item.Volume != nil || item.Speed != nil || item.Connections != nil) {
			return ErrProtocol
		}
		if !command.ValidLoginName(item.Name) || seen[item.Name] || item.Now < 1 || item.Now > 253402300799 || item.Deadline < 0 || item.Deadline > 253402300799 || item.Volume != nil && *item.Volume < 0 || item.Speed != nil && (*item.Speed < 0 || *item.Speed > 100000000) || item.Connections != nil && *item.Connections < 1 || item.OtherUpload < 0 || item.OtherDownload < 0 {
			return ErrProtocol
		}
		fences := []*int64{item.CutoffUpload, item.CutoffDownload, item.LateUpload, item.LateDownload}
		present := 0
		for _, fence := range fences {
			if fence == nil {
				continue
			}
			if *fence < 0 {
				return ErrProtocol
			}
			present++
		}
		if present != 0 && present != len(fences) {
			return ErrProtocol
		}
		seen[item.Name] = true
	}
	return nil
}

func validOcservUsage(in []OcservUsage) error {
	if len(in) > maxListed {
		return ErrProtocol
	}
	seen := make(map[string]bool, len(in))
	for _, item := range in {
		if !command.ValidLoginName(item.Name) || seen[item.Name] || item.Upload < 0 || item.Download < 0 || item.Sequence < 1 {
			return ErrProtocol
		}
		seen[item.Name] = true
	}
	return nil
}

func validL2TPUsage(in []L2TPUsage) error {
	if len(in) > maxListed {
		return ErrProtocol
	}
	seen := make(map[string]bool, len(in))
	for _, item := range in {
		if !command.ValidLoginName(item.Name) || seen[item.Name] || item.Upload < 0 || item.Download < 0 || item.Sequence < 1 {
			return ErrProtocol
		}
		seen[item.Name] = true
	}
	return nil
}

func validL2TPLimits(in []L2TPLimit) error {
	if len(in) > maxListed {
		return ErrProtocol
	}
	seen := make(map[string]bool, len(in))
	for _, item := range in {
		if item.Retire && (item.Deadline != 1 || item.Now != 2 || item.Volume != nil || item.Speed != nil || item.Connections != nil) {
			return ErrProtocol
		}
		if !command.ValidLoginName(item.Name) || seen[item.Name] || item.Now < 1 || item.Now > 253402300799 || item.Deadline < 0 || item.Deadline > 253402300799 || item.Volume != nil && *item.Volume < 0 || item.Speed != nil && (*item.Speed < 0 || *item.Speed > 100000000) || item.Connections != nil && *item.Connections < 1 || item.OtherUpload < 0 || item.OtherDownload < 0 {
			return ErrProtocol
		}
		fences := []*int64{item.CutoffUpload, item.CutoffDownload, item.LateUpload, item.LateDownload}
		present := 0
		for _, fence := range fences {
			if fence == nil {
				continue
			}
			if *fence < 0 {
				return ErrProtocol
			}
			present++
		}
		if present != 0 && present != len(fences) {
			return ErrProtocol
		}
		seen[item.Name] = true
	}
	return nil
}

func validL2TPTrust(in *L2TPTrust) error {
	if in == nil || len(in.Logins) > command.MaxProtocolLogins {
		return ErrProtocol
	}
	seen := make(map[string]bool, len(in.Logins))
	for _, login := range in.Logins {
		if !l2tpLoginAccepted(login) || seen[login.Name] {
			return ErrProtocol
		}
		seen[login.Name] = true
	}
	return nil
}

func validOcservTrust(in *OcservTrust) error {
	if in == nil || len(in.Logins) > command.MaxProtocolLogins || (in.Host != "" && !validOcservHost(in.Host)) {
		return ErrProtocol
	}
	seen := make(map[string]bool, len(in.Logins))
	for _, login := range in.Logins {
		if !ocservLoginAccepted(login) || seen[login.Name] {
			return ErrProtocol
		}
		seen[login.Name] = true
	}
	return nil
}

func validOpenVPNTrust(in *OpenVPNTrust) error {
	if in == nil || len(in.CA) < 64 || len(in.CA) > 4096 || len(in.Certificate) < 64 || len(in.Certificate) > 4096 || len(in.Key) < 32 || len(in.Key) > 512 || len(in.Logins) > command.MaxProtocolLogins {
		return ErrProtocol
	}
	seen := make(map[string]bool, len(in.Logins))
	for _, login := range in.Logins {
		if !openVPNLoginAccepted(login) || seen[login.Name] || login.Username != "" && seen[login.Username] {
			return ErrProtocol
		}
		seen[login.Name] = true
		if login.Username != "" {
			seen[login.Username] = true
		}
	}
	return nil
}

func validOcservHost(host string) bool {
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " \t\r\n#\"'\\/%:") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.To4() != nil && ip.String() == host && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLoopback()
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func l2tpLoginAccepted(login L2TPLogin) bool {
	return command.ValidLoginName(login.Name) && l2tp.PasswordAccepted(login.Password)
}

func ocservLoginAccepted(login OcservLogin) bool {
	return command.ValidLoginName(login.Name) && ocserv.PasswordAccepted(login.Password)
}

func openVPNLoginAccepted(login OpenVPNLogin) bool {
	if !command.ValidID(login.Name) || !openvpn.PasswordAccepted(login.Password) {
		return false
	}
	if login.Username != "" && !command.ValidLoginName(login.Username) {
		return false
	}
	return login.Serial == "" || len(login.Serial) <= 40 && strings.Trim(login.Serial, "0123456789") == ""
}

func keepL2TPLogins(in []L2TPLogin) []L2TPLogin {
	out := in[:0]
	seen := make(map[string]bool, len(in))
	for _, login := range in {
		if !l2tpLoginAccepted(login) || seen[login.Name] {
			clear(login.Password)
			continue
		}
		seen[login.Name] = true
		out = append(out, login)
	}
	return out
}

func keepOcservLogins(in []OcservLogin) []OcservLogin {
	out := in[:0]
	seen := make(map[string]bool, len(in))
	for _, login := range in {
		if !ocservLoginAccepted(login) || seen[login.Name] {
			clear(login.Password)
			continue
		}
		seen[login.Name] = true
		out = append(out, login)
	}
	return out
}

func keepOpenVPNLogins(in []OpenVPNLogin) []OpenVPNLogin {
	out := in[:0]
	seen := make(map[string]bool, len(in))
	for _, login := range in {
		if !openVPNLoginAccepted(login) || seen[login.Name] || login.Username != "" && seen[login.Username] {
			clear(login.Password)
			continue
		}
		seen[login.Name] = true
		if login.Username != "" {
			seen[login.Username] = true
		}
		out = append(out, login)
	}
	return out
}

func validOpenVPNUsage(in []OpenVPNUsage) error {
	if len(in) > maxListed {
		return ErrProtocol
	}
	seen := make(map[string]bool, len(in))
	for _, item := range in {
		if !command.ValidID(item.Name) || seen[item.Name] || item.Upload < 0 || item.Download < 0 {
			return ErrProtocol
		}
		seen[item.Name] = true
	}
	return nil
}

func validOpenVPNSessions(in []OpenVPNSession) error {
	if len(in) > maxListed {
		return ErrProtocol
	}
	seen := make(map[string]bool, len(in))
	for _, item := range in {
		if !command.ValidID(item.Name) || !canonicalDecimal(item.ClientID) || !canonicalIPv4(item.RealHost) || (item.Virtual != "" && !canonicalIPv4(item.Virtual)) || seen[item.ClientID] || item.Upload < 0 || item.Download < 0 || item.Connected < 1 || item.Connected > 253402300799 {
			return ErrProtocol
		}
		seen[item.ClientID] = true
	}
	return nil
}

func canonicalDecimal(id string) bool {
	if id == "0" {
		return true
	}
	if id == "" || id[0] < '1' || id[0] > '9' || len(id) > 18 {
		return false
	}
	for i := 1; i < len(id); i++ {
		if id[i] < '0' || id[i] > '9' {
			return false
		}
	}
	return true
}

func canonicalIPv4(host string) bool {
	ip := net.ParseIP(host).To4()
	return ip != nil && ip.String() == host && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.Equal(net.IPv4bcast)
}

func replyAllowsBody(f frame) bool {
	return f.Receipt == nil && f.Counters == nil && len(f.Frames) == 0 && len(f.FirstUses) == 0 && len(f.EpochLosses) == 0 && len(f.Digests) == 0 && len(f.Fences) == 0 && len(f.OpenVPNSessions) == 0 && len(f.OpenVPNUsage) == 0 && len(f.L2TPUsage) == 0 && len(f.OcservUsage) == 0 && len(f.Highwaters) == 0
}

func equalShape(got, expected frame) bool {
	a, e1 := encode(got)
	defer clear(a)
	b, e2 := encode(expected)
	defer clear(b)
	return e1 == nil && e2 == nil && bytes.Equal(a, b)
}
