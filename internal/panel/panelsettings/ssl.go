package panelsettings

import (
	"apadana.local/apadana/internal/app/sslhost"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Detail struct {
	Kind error
	Text string
}

func (d Detail) Error() string { return d.Text }
func (d Detail) Unwrap() error { return d.Kind }

func detail(kind error, text string) error { return Detail{Kind: kind, Text: text} }

type sslBinding struct {
	ID         int64
	Surface    string
	ResellerID int64
	Hostname   string
	Primary    bool
	Mode       string
	Status     string
	Expires    *time.Time
	Error      string
	Issuer     string
}

type SSLIssue struct {
	Hostname        string
	Surface         string
	ResellerID      int64
	Mode            string
	Email           *string
	CertificatePath string
	PrivateKeyPath  string
}

func (s *Store) SSL() map[string]any {
	s.mu.Lock()
	email := s.sslEmail
	rows := append([]sslBinding(nil), s.sslRows...)
	panelPort := s.values.UIPort
	subPort := s.values.SubPort
	s.mu.Unlock()
	bindings := make([]any, 0, len(rows))
	for _, row := range rows {
		bindings = append(bindings, s.sslView(row, panelPort, subPort))
	}
	return map[string]any{
		"acme_email": email, "host_available": s.certificateIssuer() != nil,
		"bindings": bindings, "surfaces": bindings,
		"targets": []any{
			map[string]any{"surface": "panel", "reseller_id": 0, "label": "panel", "username": "", "listen_port": panelPort},
			map[string]any{"surface": "subscription", "reseller_id": 0, "label": "subscription", "username": "", "listen_port": subPort},
		},
	}
}

func (s *Store) IssueSSL(in SSLIssue) (map[string]any, error) {
	s.sslOp.Lock()
	defer s.sslOp.Unlock()
	host, err := sslHostname(in.Hostname)
	if err != nil {
		return nil, err
	}
	surface := strings.ToLower(strings.TrimSpace(in.Surface))
	if surface != "panel" && surface != "subscription" {
		return nil, detail(ErrInvalid, "choose panel or subscription")
	}
	if in.ResellerID < 0 {
		return nil, detail(ErrInvalid, "choose panel or subscription")
	}
	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	if mode == "" {
		mode = "auto"
	}
	if mode != "auto" && mode != "manual" {
		return nil, detail(ErrInvalid, "mode must be auto or manual")
	}
	if in.Email != nil {
		email, emailErr := sslEmail(*in.Email)
		if emailErr != nil {
			return nil, emailErr
		}
		s.mu.Lock()
		s.sslEmail = email
		s.mu.Unlock()
		if err = s.saveSSLEmail(); err != nil {
			return nil, err
		}
	}
	for _, existing := range s.rows() {
		if existing.Hostname != host {
			continue
		}
		if existing.Surface != surface || existing.ResellerID != in.ResellerID {
			return nil, detail(ErrInvalid, "that domain is already used by another section")
		}
		if existing.Status == "pending" {
			return nil, detail(ErrInvalid, "certificate issuance is already in progress")
		}
		if mode == "auto" && existing.Status == "active" {
			return nil, detail(ErrInvalid, "an active certificate already exists for this domain")
		}
	}
	row := sslBinding{Surface: surface, ResellerID: in.ResellerID, Hostname: host, Mode: mode, Status: "pending", Primary: true}
	if mode == "auto" {
		if s.certificateIssuer() == nil {
			row.Status = "error"
			row.Error = sslhost.IssueHelper
			if err = s.upsertSSL(row); err != nil {
				return nil, err
			}
			return nil, detail(ErrInvalid, row.Error)
		}
		if err = s.upsertSSL(row); err != nil {
			return nil, err
		}
		_ = os.Remove(filepath.Join(s.materialDir(row), "status.txt"))
		email := s.savedEmail()
		line := sslhost.Request{Surface: surface, ResellerID: in.ResellerID, Hostname: host, Email: email}.Line()
		if err = s.certificateIssuer()(line); err != nil {
			row.Status = "error"
			row.Error = sslhost.IssueHelper
			_ = s.upsertSSL(row)
			return nil, detail(ErrInvalid, row.Error)
		}
		return s.SSL(), nil
	}
	req := sslhost.ImportRequest{Surface: surface, ResellerID: in.ResellerID, Hostname: host,
		CertificatePath: strings.TrimSpace(in.CertificatePath), PrivateKeyPath: strings.TrimSpace(in.PrivateKeyPath)}
	line, err := req.Line()
	if err != nil {
		return nil, detail(ErrInvalid, err.Error())
	}
	s.mu.Lock()
	importer := s.importer
	s.mu.Unlock()
	if importer == nil {
		return nil, detail(ErrInvalid, sslhost.ImportError("helper").Error())
	}
	if err = importer(line); err != nil {
		return nil, detail(ErrInvalid, sslhost.ImportError(sslhost.ImportCode(err)).Error())
	}
	issuer, expires, err := fileCertificate(s.materialDir(row), host)
	if err != nil {
		return nil, err
	}
	row.Status = "active"
	row.Issuer = issuer
	row.Expires = &expires
	if err = s.upsertSSL(row); err != nil {
		return nil, err
	}
	s.notifySSL()
	return s.SSL(), nil
}

func (s *Store) DisableSSL(id int64) (map[string]any, error) {
	s.sslOp.Lock()
	defer s.sslOp.Unlock()
	s.mu.Lock()
	var removed sslBinding
	next := s.sslRows[:0]
	found := false
	for _, row := range s.sslRows {
		if row.ID == id {
			removed = row
			found = true
			continue
		}
		next = append(next, row)
	}
	if found {
		s.sslRows = next
	}
	pool := s.pool
	s.mu.Unlock()
	if !found {
		return nil, detail(ErrInvalid, "certificate not found")
	}
	sslhost.Remove(s.bindingDir(removed))
	if pool != nil {
		if _, err := pool.Exec(context.Background(), `DELETE FROM panel_ssl_bindings WHERE id=$1`, id); err != nil {
			return nil, ErrStorage
		}
	}
	if removed.Status == "active" {
		s.notifySSL()
	}
	return s.SSL(), nil
}

func sslSurfaceMatches(surface string, row sslBinding) bool {
	switch surface {
	case "all":
		return true
	case "reseller":
		return row.ResellerID != 0
	default:
		return row.Surface == surface && row.ResellerID == 0
	}
}

func sslDelete(surface string) (string, string) {
	switch surface {
	case "all":
		return `DELETE FROM panel_ssl_bindings WHERE surface<>$1 OR surface=$1`, "panel"
	case "reseller":
		return `DELETE FROM panel_ssl_bindings WHERE reseller_id<>0 AND surface<>$1`, ""
	default:
		return `DELETE FROM panel_ssl_bindings WHERE surface=$1 AND reseller_id=0`, surface
	}
}

func (s *Store) PanelLocked() bool {
	s.mu.Lock()
	rows := append([]sslBinding(nil), s.sslRows...)
	s.mu.Unlock()
	for _, row := range rows {
		if row.Surface == "panel" && row.ResellerID == 0 && row.Status == "active" && s.healthyMaterial(row) {
			return true
		}
	}
	return false
}

func (s *Store) DisableSSLSurface(surface string) (map[string]any, error) {
	s.sslOp.Lock()
	defer s.sslOp.Unlock()
	surface = strings.ToLower(strings.TrimSpace(surface))
	if surface != "panel" && surface != "subscription" && surface != "reseller" && surface != "all" {
		return nil, detail(ErrInvalid, "choose panel, subscription, reseller, or all")
	}
	s.mu.Lock()
	removed := make([]sslBinding, 0)
	kept := make([]sslBinding, 0, len(s.sslRows))
	for _, row := range s.sslRows {
		if sslSurfaceMatches(surface, row) {
			removed = append(removed, row)
			continue
		}
		kept = append(kept, row)
	}
	s.sslRows = kept
	pool := s.pool
	s.mu.Unlock()
	active := false
	for _, row := range removed {
		sslhost.Remove(s.bindingDir(row))
		active = active || row.Status == "active"
	}
	if pool != nil {
		query, arg := sslDelete(surface)
		if _, err := pool.Exec(context.Background(), query, arg); err != nil {
			return nil, ErrStorage
		}
	}
	if active {
		s.notifySSL()
	}
	return s.SSL(), nil
}

func (s *Store) PrimarySSL(id int64) (map[string]any, error) {
	s.sslOp.Lock()
	defer s.sslOp.Unlock()
	s.mu.Lock()
	var surface string
	var reseller int64
	found := false
	for i := range s.sslRows {
		if s.sslRows[i].ID == id && s.sslRows[i].Status == "active" {
			surface = s.sslRows[i].Surface
			reseller = s.sslRows[i].ResellerID
			found = true
			break
		}
	}
	if !found {
		s.mu.Unlock()
		return nil, detail(ErrInvalid, "certificate not found")
	}
	for i := range s.sslRows {
		if s.sslRows[i].Surface == surface && s.sslRows[i].ResellerID == reseller {
			s.sslRows[i].Primary = s.sslRows[i].ID == id
		}
	}
	pool := s.pool
	s.mu.Unlock()
	if pool != nil {
		if _, err := pool.Exec(context.Background(), `UPDATE panel_ssl_bindings SET is_primary=(id=$1) WHERE surface=$2 AND reseller_id=$3`, id, surface, reseller); err != nil {
			return nil, ErrStorage
		}
	}
	s.notifySSL()
	return s.SSL(), nil
}

func (s *Store) upsertSSL(row sslBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.sslRows {
		if s.sslRows[i].Hostname == row.Hostname {
			if s.sslRows[i].Surface != row.Surface || s.sslRows[i].ResellerID != row.ResellerID {
				return detail(ErrInvalid, "that domain is already used by another section")
			}
			row.ID = s.sslRows[i].ID
			row.Primary = s.sslRows[i].Primary || row.Primary
			if err := s.saveSSLRowLocked(row); err != nil {
				return err
			}
			s.sslRows[i] = row
			return nil
		}
	}
	for _, item := range s.sslRows {
		if item.Surface == row.Surface && item.ResellerID == row.ResellerID && item.Primary {
			row.Primary = false
		}
	}
	row.ID = s.sslNext + 1
	if err := s.saveSSLRowLocked(row); err != nil {
		return err
	}
	s.sslNext = row.ID
	s.sslRows = append(s.sslRows, row)
	return nil
}

func (s *Store) saveSSLEmail() error {
	if s.pool == nil {
		return nil
	}
	s.mu.Lock()
	email := s.sslEmail
	s.mu.Unlock()
	_, err := s.pool.Exec(context.Background(), `UPDATE panel_ssl SET acme_email=$1 WHERE id=1`, email)
	if err != nil {
		return ErrStorage
	}
	return nil
}

func (s *Store) saveSSLRowLocked(row sslBinding) error {
	if s.pool == nil {
		return nil
	}
	_, err := s.pool.Exec(context.Background(), `INSERT INTO panel_ssl_bindings(id, surface, reseller_id, hostname, is_primary, mode, status, expires_at, last_error, issuer)
		OVERRIDING SYSTEM VALUE VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (hostname) DO UPDATE SET surface=EXCLUDED.surface, is_primary=EXCLUDED.is_primary, mode=EXCLUDED.mode, status=EXCLUDED.status, expires_at=EXCLUDED.expires_at, last_error=EXCLUDED.last_error, issuer=EXCLUDED.issuer`,
		row.ID, row.Surface, row.ResellerID, row.Hostname, row.Primary, row.Mode, row.Status, row.Expires, row.Error, row.Issuer)
	if err != nil {
		return ErrStorage
	}
	return nil
}

func (s *Store) loadSSL(ctx context.Context) error {
	var email string
	if err := s.pool.QueryRow(ctx, `SELECT acme_email FROM panel_ssl WHERE id=1`).Scan(&email); err != nil {
		return ErrStorage
	}
	rows, err := s.pool.Query(ctx, `SELECT id, surface, reseller_id, hostname, is_primary, mode, status, expires_at, last_error, issuer FROM panel_ssl_bindings ORDER BY id`)
	if err != nil {
		return ErrStorage
	}
	defer rows.Close()
	var list []sslBinding
	var maxID int64
	for rows.Next() {
		var row sslBinding
		if err = rows.Scan(&row.ID, &row.Surface, &row.ResellerID, &row.Hostname, &row.Primary, &row.Mode, &row.Status, &row.Expires, &row.Error, &row.Issuer); err != nil {
			return ErrStorage
		}
		if row.ID > maxID {
			maxID = row.ID
		}
		list = append(list, row)
	}
	if err = rows.Err(); err != nil {
		return ErrStorage
	}
	s.mu.Lock()
	s.sslEmail = email
	s.sslRows = list
	s.sslNext = maxID
	s.mu.Unlock()
	return nil
}

func (s *Store) sslView(row sslBinding, panelPort, subPort int) map[string]any {
	var expires any
	if row.Expires != nil {
		expires = row.Expires.UTC().Format(time.RFC3339)
	}
	port := panelPort
	if row.Surface == "subscription" {
		port = subPort
	}
	if row.ResellerID != 0 {
		s.mu.Lock()
		fn := s.surfacePort
		s.mu.Unlock()
		if fn != nil {
			if next := fn(row.ResellerID, row.Surface); next > 0 {
				port = next
			}
		}
	}
	locked := row.Status == "active" && s.healthyMaterial(row)
	public := ""
	if locked && port > 0 {
		if port == 443 {
			public = "https://" + row.Hostname
		} else {
			public = "https://" + row.Hostname + ":" + strconv.Itoa(port)
		}
		if row.Surface == "panel" && row.ResellerID == 0 {
			if prefix := s.Prefix(); prefix != "" {
				public += prefix
			}
		}
	}
	var stage sslhost.Stage
	var issueError string
	lastError := row.Error
	if row.Mode == "auto" && (row.Status == "pending" || row.Status == "error") {
		_, _, stage, _ = sslhost.ReadProgress(s.materialDir(row))
		if row.Status == "error" {
			issueError = sslhost.ErrorCode(row.Error)
			lastError = sslhost.PublicError(row.Error)
			if stage == "" {
				stage = sslhost.ErrorStage(row.Error)
			}
		} else if stage == "" {
			stage = sslhost.StageQueued
		}
	}
	return map[string]any{
		"id": row.ID, "surface": row.Surface, "reseller_id": row.ResellerID, "hostname": row.Hostname,
		"is_primary": row.Primary, "mode": row.Mode, "status": row.Status, "expires_at": expires,
		"last_error": lastError, "issuer": row.Issuer, "public_url": public, "locked": locked,
		"issue_stage": string(stage), "issue_error": issueError,
		"dns_ok": nil, "dns_warning": "", "target_label": row.Surface,
	}
}

func inspectCertificate(host, certPEM, keyPEM string) (string, time.Time, error) {
	if len(certPEM) > 64*1024 || len(keyPEM) > 64*1024 {
		return "", time.Time{}, detail(ErrInvalid, "certificate is too large")
	}
	if !strings.Contains(certPEM, "-----BEGIN CERTIFICATE-----") {
		return "", time.Time{}, detail(ErrInvalid, "certificate must be a PEM file")
	}
	if !strings.Contains(keyPEM, "PRIVATE KEY-----") {
		return "", time.Time{}, detail(ErrInvalid, "private key must be a PEM file")
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil || len(pair.Certificate) == 0 {
		return "", time.Time{}, detail(ErrInvalid, "certificate and private key do not match")
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return "", time.Time{}, detail(ErrInvalid, "certificate must be a PEM file")
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return "", time.Time{}, detail(ErrInvalid, "certificate is expired or not yet valid")
	}
	if err = cert.VerifyHostname(host); err != nil {
		return "", time.Time{}, detail(ErrInvalid, "certificate does not match the domain")
	}
	issuer := cert.Issuer.CommonName
	if issuer == "" {
		issuer = cert.Issuer.String()
	}
	if len(issuer) > 255 {
		issuer = issuer[:255]
	}
	return issuer, cert.NotAfter, nil
}

var sslHostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
var sslEmailPattern = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

func sslHostname(value string) (string, error) {
	text := strings.ToLower(strings.TrimSpace(strings.TrimRight(value, ".")))
	for _, prefix := range []string{"https://", "http://"} {
		if strings.HasPrefix(text, prefix) {
			text = text[len(prefix):]
		}
	}
	if slash := strings.IndexByte(text, '/'); slash >= 0 {
		text = text[:slash]
	}
	if host, _, err := net.SplitHostPort(text); err == nil {
		text = host
	} else if strings.Count(text, ":") == 1 {
		text = strings.SplitN(text, ":", 2)[0]
	}
	if text == "" {
		return "", detail(ErrInvalid, "enter a domain name")
	}
	if net.ParseIP(text) != nil || strings.HasPrefix(text, "[") {
		return "", detail(ErrInvalid, "enter a domain name, not an IP address")
	}
	if strings.HasSuffix(text, ".local") || strings.HasSuffix(text, ".localhost") {
		return "", detail(ErrInvalid, "that hostname cannot be used for a public certificate")
	}
	if !sslHostPattern.MatchString(text) {
		return "", detail(ErrInvalid, "enter a valid domain name (e.g. panel.example.com)")
	}
	return text, nil
}

func sslEmail(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if len(value) > 255 || !sslEmailPattern.MatchString(value) {
		return "", detail(ErrInvalid, "enter a valid email, or leave empty")
	}
	return value, nil
}
