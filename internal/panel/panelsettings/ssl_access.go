package panelsettings

import (
	"crypto/tls"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/app/sslhost"
	"apadana.local/apadana/internal/domain/nodeendpoint"
)

func (s *Store) certificateIssuer() func(string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.issuer
}

func (s *Store) materialDir(row sslBinding) string {
	dir := s.bindingDir(row)
	if row.Mode == "manual" {
		return filepath.Join(dir, "manual")
	}
	return dir
}

func (s *Store) bindingDir(row sslBinding) string {
	s.mu.Lock()
	root := s.sslRoot
	s.mu.Unlock()
	return sslhost.Dir(root, row.Surface, row.ResellerID, row.Hostname)
}

func (s *Store) notifySSL() {
	s.mu.Lock()
	fn := s.onSSL
	s.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (s *Store) rows() []sslBinding {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]sslBinding(nil), s.sslRows...)
}

func (s *Store) HTTPS(surface string, reseller int64) bool {
	return s.primaryHost(surface, reseller) != ""
}

func (s *Store) primaryHost(surface string, reseller int64) string {
	var fallback string
	for _, row := range s.rows() {
		if row.Surface != surface || row.ResellerID != reseller || row.Status != "active" || !s.healthyMaterial(row) {
			continue
		}
		if row.Primary {
			return row.Hostname
		}
		if fallback == "" {
			fallback = row.Hostname
		}
	}
	return fallback
}

func (s *Store) NodeOrigin(bootOrigin string) string {
	boot, err := url.Parse(bootOrigin)
	if err != nil {
		return ""
	}
	host := boot.Hostname()
	if boot.Scheme != "https" {
		if tlsHost := s.primaryHost("panel", 0); tlsHost != "" {
			return nodeendpoint.Origin("https://" + tlsHost)
		}
	}
	if host == "" {
		host = s.Read().DetectedAddress
	}
	return nodeendpoint.Origin(boot.Scheme + "://" + net.JoinHostPort(host, strconv.Itoa(nodeendpoint.Port)))
}

func (s *Store) Access(hostport string) string {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
		port = ""
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return ""
	}
	v := s.Read()
	panelPort := strconv.Itoa(v.UIPort)
	subPort := strconv.Itoa(v.SubPort)
	pendingPort := s.PendingPort()
	pending := strconv.Itoa(pendingPort)
	for _, row := range s.rows() {
		if row.Status != "active" || !strings.EqualFold(host, row.Hostname) || !s.healthyMaterial(row) {
			continue
		}
		if row.ResellerID == 0 && row.Surface == "panel" && (port == "" || port == panelPort || (pendingPort > 0 && port == pending)) {
			return "panel-tls"
		}
		if row.ResellerID == 0 && row.Surface == "subscription" && (port == "" || port == subPort) {
			return "subscription-tls"
		}
	}
	isPanelPort := port == "" || port == panelPort || (pendingPort > 0 && port == pending)
	isSubPort := port == subPort || (port == "" && (v.SubPort == 80 || v.SubPort == 443))
	if isSubPort && s.primaryHost("subscription", 0) != "" {
		return "deny"
	}
	if isPanelPort && s.primaryHost("panel", 0) != "" {
		return "deny"
	}
	return ""
}

func (s *Store) PlainAuthority(hostport string) bool {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
		port = ""
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return false
	}
	v := s.Read()
	panelPort := s.ListenPort()
	pendingPort := s.PendingPort()
	onSubPort := v.SubPort > 0 && (port == strconv.Itoa(v.SubPort) || (port == "" && v.SubPort == 80))
	subLocked := s.primaryHost("subscription", 0) != "" || (v.SubPort == panelPort && s.primaryHost("panel", 0) != "")
	if onSubPort && !subLocked {
		if (v.SubAddress != "" && strings.EqualFold(host, v.SubAddress)) || (v.ServerAddress != "" && strings.EqualFold(host, v.ServerAddress)) {
			return true
		}
	}
	onPanelPort := (panelPort > 0 && (port == strconv.Itoa(panelPort) || (port == "" && panelPort == 80))) || (pendingPort > 0 && port == strconv.Itoa(pendingPort))
	if onPanelPort && s.primaryHost("panel", 0) == "" {
		return v.ServerAddress != "" && strings.EqualFold(host, v.ServerAddress)
	}
	return false
}

func (s *Store) PlainPanelAuthority(hostport string) bool {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
		port = ""
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return false
	}
	v := s.Read()
	if v.ServerAddress == "" || !strings.EqualFold(host, v.ServerAddress) {
		return false
	}
	if s.primaryHost("panel", 0) != "" {
		return false
	}
	panelPort := s.ListenPort()
	pendingPort := s.PendingPort()
	return (panelPort > 0 && (port == strconv.Itoa(panelPort) || (port == "" && panelPort == 80))) || (pendingPort > 0 && port == strconv.Itoa(pendingPort))
}

func (s *Store) healthyMaterial(row sslBinding) bool {
	_, _, err := fileCertificate(s.materialDir(row), row.Hostname)
	return err == nil
}

func (s *Store) Certificate(surface string, reseller int64, name string) (*tls.Certificate, error) {
	var chosen *sslBinding
	for _, row := range s.rows() {
		if row.Surface != surface || row.ResellerID != reseller || row.Status != "active" || !s.healthyMaterial(row) {
			continue
		}
		if name != "" && !strings.EqualFold(row.Hostname, name) {
			continue
		}
		copy := row
		if name == "" && !row.Primary && chosen != nil {
			continue
		}
		chosen = &copy
		if name != "" || row.Primary {
			break
		}
	}
	if chosen == nil {
		return nil, ErrInvalid
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(s.materialDir(*chosen), "fullchain.pem"), filepath.Join(s.materialDir(*chosen), "privkey.pem"))
	if err != nil {
		return nil, ErrStorage
	}
	return &pair, nil
}

func (s *Store) SettleSSL() {
	s.sslOp.Lock()
	defer s.sslOp.Unlock()
	changed := false
	for _, row := range s.rows() {
		if row.Mode != "auto" {
			continue
		}
		dir := s.materialDir(row)
		status, reason, ok := sslhost.ReadStatus(dir)
		if !ok {
			continue
		}
		if status == "active" {
			issuer, expires, err := fileCertificate(dir, row.Hostname)
			if err == nil {
				if row.Status != "active" || row.Expires == nil || !row.Expires.Equal(expires) || row.Issuer != issuer {
					row.Status, row.Error, row.Issuer, row.Expires = "active", "", issuer, &expires
					if s.upsertSSL(row) == nil {
						changed = true
					}
				}
				continue
			}
			status = "error"
			reason = sslhost.IssueCertPair
		}
		if status == "error" && row.Status == "pending" {
			row.Status = "error"
			row.Error = sslhost.PublicError(reason)
			_ = s.upsertSSL(row)
		}
	}
	if changed {
		s.notifySSL()
	}
}

func (s *Store) RenewDue() {
	issuer := s.certificateIssuer()
	if issuer == nil {
		return
	}
	for _, row := range s.rows() {
		if row.Mode != "auto" || row.Status != "active" || row.Expires == nil || time.Until(*row.Expires) > 14*24*time.Hour {
			continue
		}
		key := row.Surface + "/" + row.Hostname
		s.mu.Lock()
		if s.renewAt == nil {
			s.renewAt = map[string]time.Time{}
		}
		if time.Since(s.renewAt[key]) < 12*time.Hour {
			s.mu.Unlock()
			continue
		}
		s.renewAt[key] = time.Now()
		s.mu.Unlock()
		_ = issuer(sslhost.Request{Renew: true, Surface: row.Surface, ResellerID: row.ResellerID, Hostname: row.Hostname, Email: s.savedEmail()}.Line())
	}
}

func (s *Store) savedEmail() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sslEmail
}

func fileCertificate(dir, host string) (string, time.Time, error) {
	body, err := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if err != nil {
		return "", time.Time{}, err
	}
	return inspectCertificate(host, string(body), mustKey(dir))
}

func mustKey(dir string) string {
	body, err := os.ReadFile(filepath.Join(dir, "privkey.pem"))
	if err != nil {
		return ""
	}
	return string(body)
}
