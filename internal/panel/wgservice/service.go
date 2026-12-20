package wgservice

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"sort"
	"strconv"
	"sync"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/clientprofile"
	wire "apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/apikey"
	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/protocolsettings"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/l2tp"
	"apadana.local/apadana/internal/protocols/openvpn"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalid           = errors.New("invalid wireguard user service input")
	ErrUnauthorized      = errors.New("wireguard user authentication required")
	ErrForbidden         = errors.New("wireguard user role is not supported")
	ErrResellerLimit     = errors.New("reseller limit reached")
	ErrUnsupportedPolicy = errors.New("wireguard user policy is not implemented")
	ErrNotReady          = errors.New("wireguard user configuration is not ready")
	ErrConflict          = errors.New("wireguard user operation conflicts")
	ErrNameTaken         = fmt.Errorf("%w: username already exists", ErrConflict)
	ErrNotFound          = errors.New("wireguard user record not found")
	ErrClosed            = errors.New("subscription is not active")
	ErrStorage           = errors.New("wireguard user storage unavailable")
	ErrBusy              = errors.New("wireguard user batch is already running")
	ErrExhausted         = errors.New("wireguard address pool exhausted")
	ErrOffline           = errors.New("node is offline")
	ErrRateLimited       = errors.New("resync already requested")
)

type Config struct {
	Pool         *pgxpool.Pool
	Identity     *identity.Store
	Users        *users.Store
	WireGuard    *postgres.WireGuardStore
	Secrets      *postgres.SecretStore
	Box          *secretbox.Box
	Interfaces   map[string]string
	OpenVPNKeyID string
	OpenVPNKey   [32]byte
}
type Service struct {
	pool                 *pgxpool.Pool
	identity             *identity.Store
	users                *users.Store
	wg                   *postgres.WireGuardStore
	secrets              *postgres.SecretStore
	box                  *secretbox.Box
	openVPNKeyID         string
	openVPNKey           [32]byte
	interfaces           map[string]string
	accounting           *postgres.AccountingStore
	periodMu             sync.Mutex
	openPeriod           func(context.Context, string, string) ([]postgres.BillingFence, error)
	usageMu              sync.Mutex
	openVPNLive          map[string]accounting.Credit
	ocservLive           map[string]accounting.Credit
	resetMarks           map[string]resetMark
	resetMarksLoaded     bool
	resetLoadFailed      time.Time
	resetLoadMu          sync.Mutex
	batchMu              sync.Mutex
	batchHeld            bool
	reloadMu             sync.Mutex
	reloaded             map[string]time.Time
	planned              map[string]int
	reloadWake           bool
	wantReload           bool
	wantWireGuardRestore bool
	wireGuardRestoreKeys map[[32]byte]bool
	bulkMu               sync.Mutex
	bulkRoot             context.Context
	bulkRunning          map[string]bool
}

type resetMark struct {
	openVPN, cisco accounting.Credit
}

type OcservSample struct {
	Name     string
	Upload   int64
	Download int64
}

func (s *Service) SetOpenVPNLive(usage map[string]accounting.Credit) {
	if s == nil {
		return
	}
	next := make(map[string]accounting.Credit, len(usage))
	for id, credit := range usage {
		if !wire.ValidID(id) || credit.UploadBytes < 0 || credit.DownloadBytes < 0 {
			continue
		}
		next[id] = credit
	}
	s.usageMu.Lock()
	if len(next) == 0 {
		s.openVPNLive = nil
	} else {
		s.openVPNLive = next
	}
	s.usageMu.Unlock()
}

func (s *Service) OpenVPNLive() map[string]accounting.Credit {
	if s == nil {
		return nil
	}
	s.ensureResetMarks()
	s.usageMu.Lock()
	out := make(map[string]accounting.Credit, len(s.openVPNLive))
	cleared := make([]string, 0)
	for id := range s.openVPNLive {
		credit, clear := s.openVPNAdjusted(id)
		out[id] = credit
		if clear {
			cleared = append(cleared, id)
		}
	}
	marks := s.resetMarkCopies(cleared)
	s.usageMu.Unlock()
	s.persistResetMarks(marks)
	return out
}

func (s *Service) CiscoLive() map[string]accounting.Credit {
	if s == nil {
		return nil
	}
	s.ensureResetMarks()
	s.usageMu.Lock()
	out := make(map[string]accounting.Credit, len(s.ocservLive))
	cleared := make([]string, 0)
	for id := range s.ocservLive {
		credit, clear := s.ciscoAdjusted(id)
		out[id] = credit
		if clear {
			cleared = append(cleared, id)
		}
	}
	marks := s.resetMarkCopies(cleared)
	s.usageMu.Unlock()
	s.persistResetMarks(marks)
	return out
}

func (s *Service) LiveByLogin(ctx context.Context, cisco bool) map[string]accounting.Credit {
	live := s.OpenVPNLive()
	if cisco {
		for id, credit := range s.CiscoLive() {
			sum := live[id]
			sum.UploadBytes += credit.UploadBytes
			sum.DownloadBytes += credit.DownloadBytes
			if live == nil {
				live = map[string]accounting.Credit{}
			}
			live[id] = sum
		}
	}
	out := map[string]accounting.Credit{}
	if len(live) == 0 || s.pool == nil {
		return out
	}
	ids := make([]string, 0, len(live))
	for id := range live {
		ids = append(ids, id)
	}
	rows, err := s.pool.Query(ctx, `SELECT resource_id::text, username FROM user_accounts WHERE NOT deleted AND resource_id::text = ANY($1::text[])`, ids)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if rows.Scan(&id, &name) == nil {
			out[name] = live[id]
		}
	}
	return out
}

func (s *Service) rawLive(id string) (accounting.Credit, accounting.Credit) {
	if s == nil {
		return accounting.Credit{}, accounting.Credit{}
	}
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	return s.openVPNLive[id], s.ocservLive[id]
}

func (s *Service) rememberResetMark(id string, open, cisco accounting.Credit) {
	if s == nil || id == "" {
		return
	}
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	if s.resetMarks == nil {
		s.resetMarks = map[string]resetMark{}
	}
	s.resetMarks[id] = resetMark{openVPN: open, cisco: cisco}
}

func (s *Service) ensureResetMarks() {
	if s == nil || s.accounting == nil {
		return
	}
	s.usageMu.Lock()
	if s.resetMarksLoaded || time.Since(s.resetLoadFailed) < time.Second {
		s.usageMu.Unlock()
		return
	}
	s.usageMu.Unlock()
	s.resetLoadMu.Lock()
	defer s.resetLoadMu.Unlock()
	s.usageMu.Lock()
	if s.resetMarksLoaded || time.Since(s.resetLoadFailed) < time.Second {
		s.usageMu.Unlock()
		return
	}
	s.usageMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	loaded, err := s.accounting.LoadLiveResetMarks(ctx)
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	if err != nil {
		s.resetLoadFailed = time.Now()
		return
	}
	if s.resetMarks == nil {
		s.resetMarks = map[string]resetMark{}
	}
	for id, mark := range loaded {
		if _, exists := s.resetMarks[id]; exists {
			continue
		}
		s.resetMarks[id] = resetMark{openVPN: mark.OpenVPN, cisco: mark.Cisco}
	}
	s.resetMarksLoaded = true
	s.resetLoadFailed = time.Time{}
}

func (s *Service) resetMarkCopies(ids []string) map[string]resetMark {
	if len(ids) == 0 || s.resetMarks == nil {
		return nil
	}
	out := make(map[string]resetMark, len(ids))
	for _, id := range ids {
		out[id] = s.resetMarks[id]
	}
	return out
}

func (s *Service) persistResetMarks(marks map[string]resetMark) {
	if s == nil || s.accounting == nil || len(marks) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for id, mark := range marks {
		_ = s.accounting.SaveLiveResetMark(ctx, id, mark.openVPN, mark.cisco)
	}
}

func (s *Service) openVPNAdjusted(id string) (accounting.Credit, bool) {
	current, present := s.openVPNLive[id]
	mark := s.resetMarks[id]
	next, clear := accounting.LiveSinceReset(current, mark.openVPN, present)
	if clear && s.resetMarks != nil {
		mark.openVPN = accounting.Credit{}
		s.resetMarks[id] = mark
		return next, true
	}
	return next, false
}

func (s *Service) ciscoAdjusted(id string) (accounting.Credit, bool) {
	current, present := s.ocservLive[id]
	mark := s.resetMarks[id]
	next, clear := accounting.LiveSinceReset(current, mark.cisco, present)
	if clear && s.resetMarks != nil {
		mark.cisco = accounting.Credit{}
		s.resetMarks[id] = mark
		return next, true
	}
	return next, false
}

func (s *Service) RememberOcserv(ctx context.Context, sampledAfter time.Time, samples []OcservSample) error {
	if s == nil || s.pool == nil || ctx == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(samples) == 0 {
		s.usageMu.Lock()
		s.ocservLive = nil
		s.usageMu.Unlock()
		return nil
	}
	names := make([]string, 0, len(samples))
	seen := make(map[string]accounting.Credit, len(samples))
	for _, sample := range samples {
		if !wire.ValidLoginName(sample.Name) || sample.Upload < 0 || sample.Download < 0 {
			return ErrInvalid
		}
		if _, ok := seen[sample.Name]; ok {
			return ErrInvalid
		}
		seen[sample.Name] = accounting.Credit{UploadBytes: sample.Upload, DownloadBytes: sample.Download}
		names = append(names, sample.Name)
	}
	rows, err := s.pool.Query(ctx, `SELECT username, resource_id::text FROM user_accounts WHERE NOT deleted AND policy->>'anyconnect_enabled' = 'true' AND username = ANY($1::text[]) AND created_at <= $2`, names, sampledAfter)
	if err != nil {
		return ErrStorage
	}
	defer rows.Close()
	next := make(map[string]accounting.Credit, len(names))
	for rows.Next() {
		var name, resource string
		if err = rows.Scan(&name, &resource); err != nil {
			return ErrStorage
		}
		if credit, ok := seen[name]; ok && wire.ValidID(resource) {
			next[resource] = credit
		}
	}
	if err = rows.Err(); err != nil {
		return ErrStorage
	}
	s.usageMu.Lock()
	s.ocservLive = next
	s.usageMu.Unlock()
	return nil
}

func (s *Service) ocservLiveCredit(id string) accounting.Credit {
	if s == nil {
		return accounting.Credit{}
	}
	s.ensureResetMarks()
	s.usageMu.Lock()
	credit, clear := s.ciscoAdjusted(id)
	var marks map[string]resetMark
	if clear {
		marks = s.resetMarkCopies([]string{id})
	}
	s.usageMu.Unlock()
	s.persistResetMarks(marks)
	return credit
}

func (s *Service) openVPNLiveCredit(id string) accounting.Credit {
	if s == nil {
		return accounting.Credit{}
	}
	s.ensureResetMarks()
	s.usageMu.Lock()
	credit, clear := s.openVPNAdjusted(id)
	var marks map[string]resetMark
	if clear {
		marks = s.resetMarkCopies([]string{id})
	}
	s.usageMu.Unlock()
	s.persistResetMarks(marks)
	return credit
}

func (s *Service) liveUsageJSON() []byte {
	if s == nil {
		return []byte("[]")
	}
	s.ensureResetMarks()
	s.usageMu.Lock()
	if len(s.openVPNLive) == 0 && len(s.ocservLive) == 0 {
		s.usageMu.Unlock()
		return []byte("[]")
	}
	type row struct {
		UserID   string `json:"user_id"`
		Upload   int64  `json:"upload_bytes"`
		Download int64  `json:"download_bytes"`
	}
	rows := make([]row, 0, len(s.openVPNLive)+len(s.ocservLive))
	ids := make([]string, 0, len(s.openVPNLive)+len(s.ocservLive))
	for id := range s.openVPNLive {
		ids = append(ids, id)
	}
	for id := range s.ocservLive {
		if _, ok := s.openVPNLive[id]; !ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	cleared := make([]string, 0)
	for _, id := range ids {
		credit, clear := s.openVPNAdjusted(id)
		cisco, ciscoClear := s.ciscoAdjusted(id)
		if clear || ciscoClear {
			cleared = append(cleared, id)
		}
		rows = append(rows, row{UserID: id, Upload: credit.UploadBytes + cisco.UploadBytes, Download: credit.DownloadBytes + cisco.DownloadBytes})
	}
	marks := s.resetMarkCopies(cleared)
	s.usageMu.Unlock()
	s.persistResetMarks(marks)
	body, err := json.Marshal(rows)
	if err != nil {
		return []byte("[]")
	}
	return body
}

type CreateInput struct {
	Username           string
	Note               *string
	Tags               []string
	Policy             users.Policy
	Active             bool
	NodeIDs            []int64
	OpenVPNPassword    []byte
	AnyConnectPassword []byte
	L2TPPassword       []byte
	OwnerID            int64
	TieredSpeed        *TieredSpeedInput
}
type CreateResult struct {
	Account users.Account
	Replay  bool
}

type ExportProfile struct {
	Filename, Content, QRPayload string
}

type ExportResult struct {
	Username                     string
	NodeID                       int64
	Filename, Content, QRPayload string
	Profiles                     []ExportProfile
}

func (ExportProfile) String() string   { return "wgservice.ExportProfile{[REDACTED]}" }
func (ExportProfile) GoString() string { return "wgservice.ExportProfile{[REDACTED]}" }
func (ExportProfile) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "wgservice.ExportProfile{[REDACTED]}")
}

func (ExportResult) String() string   { return "wgservice.ExportResult{[REDACTED]}" }
func (ExportResult) GoString() string { return "wgservice.ExportResult{[REDACTED]}" }
func (ExportResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "wgservice.ExportResult{[REDACTED]}")
}

func nilValue(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}
func New(c Config) (*Service, error) {
	if c.Pool == nil || c.Identity == nil || c.Users == nil || c.WireGuard == nil || c.Secrets == nil || c.Box == nil || len(c.Interfaces) == 0 || len(c.Interfaces) > 10000 {
		return nil, ErrInvalid
	}
	interfaces := make(map[string]string, len(c.Interfaces))
	for node, id := range c.Interfaces {
		if !wire.ValidID(node) || !wire.ValidID(id) {
			return nil, ErrInvalid
		}
		interfaces[node] = id
	}
	keySet := c.OpenVPNKey != [32]byte{}
	if keySet != wire.ValidID(c.OpenVPNKeyID) {
		return nil, ErrInvalid
	}
	return &Service{pool: c.Pool, identity: c.Identity, users: c.Users, wg: c.WireGuard, secrets: c.Secrets, box: c.Box, openVPNKeyID: c.OpenVPNKeyID, openVPNKey: c.OpenVPNKey, interfaces: interfaces, accounting: postgres.NewAccountingStore(c.Pool)}, nil
}
func (s *Service) ready(ctx context.Context, token [32]byte) error {
	if s == nil || s.pool == nil || s.identity == nil || s.users == nil || s.wg == nil || s.secrets == nil || s.box == nil || s.accounting == nil || ctx == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if token == ([32]byte{}) {
		if _, _, ok := apikey.Bound(ctx); !ok {
			return ErrUnauthorized
		}
	}
	return ctx.Err()
}
func serviceError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	for _, e := range []error{context.Canceled, context.DeadlineExceeded, ErrInvalid, ErrUnauthorized, ErrForbidden, ErrResellerLimit, ErrUnsupportedPolicy, ErrNotReady, ErrConflict, ErrNotFound, ErrClosed, ErrStorage, ErrBusy, ErrExhausted, ErrOffline, ErrRateLimited} {
		if errors.Is(err, e) {
			return e
		}
	}
	switch {
	case errors.Is(err, identity.ErrUnauthorized), errors.Is(err, identity.ErrNotFound), errors.Is(err, identity.ErrMFARequired):
		return ErrUnauthorized
	case errors.Is(err, users.ErrInvalid), errors.Is(err, postgres.ErrWGInvalid):
		return ErrInvalid
	case errors.Is(err, users.ErrNotFound), errors.Is(err, postgres.ErrWGNotFound):
		return ErrNotFound
	case errors.Is(err, postgres.ErrWGExhausted):
		return ErrExhausted
	case errors.Is(err, users.ErrNameTaken):
		return ErrNameTaken
	case errors.Is(err, users.ErrConflict), errors.Is(err, postgres.ErrWGConflict), errors.Is(err, postgres.ErrCounterBindingConflict):
		return ErrConflict
	}
	var p *pgconn.PgError
	if errors.As(err, &p) && p.Code == "23505" {
		return ErrConflict
	}
	return ErrStorage
}
func adminRole(a identity.Admin) error {
	if a.Role != "admin" {
		return ErrForbidden
	}
	return nil
}

func panelRole(a identity.Admin) error {
	if a.Role != "admin" && a.Role != "reseller" {
		return ErrForbidden
	}
	return nil
}

func (s *Service) Actor(ctx context.Context, hash [32]byte) (identity.Admin, error) {
	return s.actor(ctx, hash)
}

func (s *Service) actor(ctx context.Context, hash [32]byte) (identity.Admin, error) {
	if admin, ok, err := s.keyActor(ctx, s.pool); ok {
		return admin, err
	}
	a, err := s.identity.Authenticate(ctx, hash)
	if err != nil {
		return identity.Admin{}, serviceError(ctx, err)
	}
	if err = panelRole(a); err != nil {
		return identity.Admin{}, err
	}
	return a, nil
}

func (s *Service) actorTx(ctx context.Context, tx pgx.Tx, hash [32]byte) (identity.Admin, error) {
	if admin, ok, err := s.keyActor(ctx, tx); ok {
		return admin, err
	}
	a, err := s.identity.AuthenticateTx(ctx, tx, hash)
	if err != nil {
		return identity.Admin{}, serviceError(ctx, err)
	}
	if err = panelRole(a); err != nil {
		return identity.Admin{}, err
	}
	return a, nil
}

func (s *Service) keyActor(ctx context.Context, q apikey.Queryer) (identity.Admin, bool, error) {
	id, scope, ok := apikey.Bound(ctx)
	if !ok {
		return identity.Admin{}, false, nil
	}
	admin, err := apikey.Load(ctx, q, id, scope)
	if err != nil {
		if errors.Is(err, apikey.ErrScope) {
			return identity.Admin{}, true, ErrForbidden
		}
		if errors.Is(err, apikey.ErrStorage) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return identity.Admin{}, true, serviceError(ctx, err)
		}
		return identity.Admin{}, true, ErrUnauthorized
	}
	if err = panelRole(admin); err != nil {
		return identity.Admin{}, true, err
	}
	return admin, true, nil
}

func (s *Service) ownAccount(actor identity.Admin, owner int64) error {
	if actor.Role == "reseller" && actor.ID != owner {
		return ErrNotFound
	}
	return nil
}

func (s *Service) allowOwner(ctx context.Context, tx pgx.Tx, actor identity.Admin, owner int64) error {
	if owner == actor.ID {
		return nil
	}
	if actor.Role != "admin" || owner < 1 {
		return ErrForbidden
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM resellers WHERE id=$1)`, owner).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	return nil
}

func (s *Service) authenticateTx(ctx context.Context, tx pgx.Tx, hash [32]byte) (identity.Admin, error) {
	a, err := s.identity.AuthenticateTx(ctx, tx, hash)
	if err != nil {
		return identity.Admin{}, serviceError(ctx, err)
	}
	if err = adminRole(a); err != nil {
		return identity.Admin{}, err
	}
	return a, nil
}
func publicID(id int64) bool { return id > 0 && id <= 9007199254740991 }
func publicNodes(ids []int64) ([]int64, error) {
	if len(ids) < 1 || len(ids) > 50 {
		return nil, ErrInvalid
	}
	out := append([]int64{}, ids...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	for i, id := range out {
		if !publicID(id) || i > 0 && id == out[i-1] {
			return nil, ErrInvalid
		}
	}
	return out, nil
}
func credentialPassword(plain []byte) bool {
	if len(plain) == 0 {
		return true
	}
	return openvpn.PasswordAccepted(plain)
}

func l2tpCredential(plain []byte) bool {
	if len(plain) == 0 {
		return true
	}
	return plain[0] != '@' && l2tp.PasswordAccepted(plain)
}

func copyPointer[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
func copyInput(in CreateInput) CreateInput {
	in.Note = copyPointer(in.Note)
	in.Tags = append([]string{}, in.Tags...)
	in.NodeIDs = append([]int64{}, in.NodeIDs...)
	in.OpenVPNPassword = append([]byte(nil), in.OpenVPNPassword...)
	in.AnyConnectPassword = append([]byte(nil), in.AnyConnectPassword...)
	in.L2TPPassword = append([]byte(nil), in.L2TPPassword...)
	p := &in.Policy
	p.VolumeBytes = copyPointer(p.VolumeBytes)
	p.SpeedKbps = copyPointer(p.SpeedKbps)
	p.MaxConnections = copyPointer(p.MaxConnections)
	p.ExpiryDays = copyPointer(p.ExpiryDays)
	p.ExpiryAt = copyPointer(p.ExpiryAt)
	return in
}

type target struct {
	location    users.Location
	interfaceID string
}

func nodeUUIDs(locations []users.Location) []string {
	out := make([]string, len(locations))
	for i, location := range locations {
		out[i] = location.NodeID
	}
	return out
}

func (s *Service) lookupLocations(ctx context.Context, ids []int64) ([]users.Location, error) {
	out := make([]users.Location, 0, len(ids))
	for _, id := range ids {
		location, err := s.users.GetLocation(ctx, id)
		if err != nil {
			return nil, serviceError(ctx, err)
		}
		out = append(out, location)
	}
	return out, nil
}

func (s *Service) wireTargets(ctx context.Context, locations []users.Location) ([]target, error) {
	out := make([]target, 0, 1)
	for _, location := range locations {
		iface, ok := s.interfaces[location.NodeID]
		if !ok {
			continue
		}
		if _, err := s.wg.GetInterface(ctx, location.NodeID, iface); err != nil {
			return nil, serviceError(ctx, err)
		}
		out = append(out, target{location, iface})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].location.NodeID < out[j].location.NodeID })
	return out, nil
}

func randomUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", ErrStorage
	}
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
func (s *Service) prepare(t target) (postgres.WGProvision, error) {
	var v postgres.WGProvision
	var err error
	v.NodeID = t.location.NodeID
	v.InterfaceID = t.interfaceID
	v.Generation = 1
	v.Revision = 1
	v.CredentialRevision = 1
	if v.ResourceID, err = randomUUID(); err != nil {
		return v, err
	}
	if v.CommandID, err = randomUUID(); err != nil {
		return v, err
	}
	psk, err := randomUUID()
	if err != nil {
		return v, err
	}
	private, err := randomUUID()
	if err != nil {
		return v, err
	}
	keys, err := wireguard.GenerateClientKeys()
	if err != nil {
		return v, ErrStorage
	}
	defer keys.Clear()
	v.PublicKey = keys.PublicKey
	v.PSKBinding = secretbox.Binding{SecretID: psk, NodeID: v.NodeID, ResourceID: v.ResourceID, Generation: 1, CredentialRevision: 1, Version: 1, Kind: secretbox.KindWireGuardPSK}
	v.PrivateBinding = v.PSKBinding
	v.PrivateBinding.SecretID = private
	v.PrivateBinding.Kind = secretbox.KindWireGuardPrivateKey
	v.PSKEnvelope, err = s.box.Seal(v.PSKBinding, keys.PresharedKey)
	if err != nil {
		return postgres.WGProvision{}, ErrStorage
	}
	v.PrivateEnvelope, err = s.box.Seal(v.PrivateBinding, keys.PrivateKey)
	if err != nil {
		return postgres.WGProvision{}, ErrStorage
	}
	return v, nil
}

func (s *Service) Create(ctx context.Context, tokenHash [32]byte, operationID string, input CreateInput) (CreateResult, error) {
	if err := s.ready(ctx, tokenHash); err != nil {
		return CreateResult{}, err
	}
	if !wire.ValidID(operationID) || !credentialPassword(input.OpenVPNPassword) || !credentialPassword(input.AnyConnectPassword) || !l2tpCredential(input.L2TPPassword) {
		return CreateResult{}, ErrInvalid
	}
	defer func() {
		clear(input.OpenVPNPassword)
		clear(input.AnyConnectPassword)
		clear(input.L2TPPassword)
	}()
	ids, err := publicNodes(input.NodeIDs)
	if err != nil {
		return CreateResult{}, err
	}
	a, err := s.actor(ctx, tokenHash)
	if err != nil {
		return CreateResult{}, err
	}

	placeholderNodes := make([]string, len(ids))
	for i := range placeholderNodes {
		placeholderNodes[i] = fmt.Sprintf("00000000-0000-4000-8000-%012x", i+1)
	}
	owner := a.ID
	if input.OwnerID > 0 {
		owner = input.OwnerID
	}
	intent := users.Intent{ResourceID: operationID, Username: input.Username, OwnerID: owner, Note: input.Note, Tags: input.Tags, Policy: input.Policy, Active: input.Active, NodeIDs: placeholderNodes}
	if users.ValidateIntent(intent) != nil {
		return CreateResult{}, ErrInvalid
	}
	if s.rejectPolicy(input.Policy, false) {
		return CreateResult{}, ErrUnsupportedPolicy
	}
	input = copyInput(input)
	locations, err := s.lookupLocations(ctx, ids)
	if err != nil {
		return CreateResult{}, err
	}
	panel := ""
	for _, location := range locations {
		if location.Main {
			panel = location.NodeID
		}
	}
	order := orderedNodeIDs(nodeUUIDs(locations), panel)
	targets, err := s.wireTargets(ctx, locations)
	if err != nil {
		return CreateResult{}, err
	}
	intent.NodeIDs = order
	intent.Note = input.Note
	intent.Tags = input.Tags
	intent.Policy = input.Policy
	if users.ValidateIntent(intent) != nil {
		return CreateResult{}, ErrInvalid
	}
	var result CreateResult
	var known bool
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, tokenHash)
		if err != nil {
			return err
		}
		if err = s.allowOwner(ctx, tx, actor, intent.OwnerID); err != nil {
			return err
		}
		plan, found, err := s.users.CreateReplayTx(ctx, tx, intent)
		if err != nil {
			return err
		}
		if !found {
			var auditExists bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_wireguard_audit WHERE operation_id=$1)`, operationID).Scan(&auditExists); err != nil {
				return err
			}
			if auditExists {
				plan, found, err = s.users.CreateReplayTx(ctx, tx, intent)
				if err != nil {
					return err
				}
			}
			if auditExists && !found {
				return ErrStorage
			}
		}
		known = found
		if !found {
			var gone bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_create_tombstones WHERE operation_id=$1::uuid)`, operationID).Scan(&gone); err != nil {
				return err
			}
			if gone {
				return ErrConflict
			}
			return nil
		}
		if err = s.verifyCreateAuditTx(ctx, tx, actor.ID, intent, plan.After); err != nil {
			return err
		}
		result = CreateResult{plan.After, true}
		return ctx.Err()
	})
	if err != nil {
		return CreateResult{}, serviceError(ctx, err)
	}
	if known {
		return result, nil
	}
	if ResolveResellerSpeed != nil {
		speed, speedErr := ResolveResellerSpeed(ctx, a.ID, intent.Policy.SpeedKbps)
		if speedErr != nil {
			return CreateResult{}, serviceError(ctx, speedErr)
		}
		intent.Policy.SpeedKbps = speed
		input.Policy.SpeedKbps = speed
	}
	prepared := make([]postgres.WGProvision, 0, len(targets))
	defer clear(prepared)
	if input.Active && input.Policy.WireGuardEnabled {
		profiles := wireguardProfiles(input.Policy)
		for _, t := range targets {
			share := s.wireShare(t.location.NodeID, order, profiles)
			for profile := 0; profile < share; profile++ {
				if err := ctx.Err(); err != nil {
					return CreateResult{}, err
				}
				v, err := s.prepare(t)
				if err != nil {
					return CreateResult{}, err
				}
				prepared = append(prepared, v)
			}
		}
	}
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, tokenHash)
		if err != nil {
			return err
		}
		if actor.ID != a.ID {
			return ErrUnauthorized
		}
		if err = s.allowOwner(ctx, tx, actor, intent.OwnerID); err != nil {
			return err
		}
		for _, location := range locations {
			actual, err := s.users.GetLocationTx(ctx, tx, location.ID)
			if err != nil {
				return err
			}
			if actual != location {
				return ErrConflict
			}
		}
		if err = admitReseller(ctx, tx, ResellerUse{Owner: intent.OwnerID, Volume: intent.Policy.VolumeBytes, Speed: intent.Policy.SpeedKbps, OpenVPN: intent.Policy.OpenVPNEnabled, WireGuard: intent.Policy.WireGuardEnabled, AnyConnect: intent.Policy.AnyConnectEnabled, L2TP: intent.Policy.L2TPEnabled, Nodes: intent.NodeIDs, Creating: true, Reseller: actor.Role == "reseller"}); err != nil {
			return err
		}
		plan, err := s.users.CreateTx(ctx, tx, intent)
		if err != nil {
			return err
		}
		result = CreateResult{plan.After, plan.Replay}
		if plan.Replay {
			if err = s.verifyCreateAuditTx(ctx, tx, actor.ID, intent, plan.After); err != nil {
				return err
			}
			return ctx.Err()
		}
		if _, err = s.saveDesiredPolicy(ctx, tx, plan.After, nil); err != nil {
			return err
		}
		if _, err = s.applyUserTieredSpeedTx(ctx, tx, actor.Role, plan.After, input.TieredSpeed, true); err != nil {
			return err
		}
		if err = s.ensureOpenVPNAccount(ctx, tx, plan.After, input.OpenVPNPassword); err != nil {
			return err
		}
		if err = s.ensureOcservAccount(ctx, tx, plan.After, input.AnyConnectPassword); err != nil {
			return err
		}
		if err = s.ensureL2TPAccount(ctx, tx, plan.After, input.L2TPPassword); err != nil {
			return err
		}
		if err = s.syncRemoteAssignments(ctx, tx, plan.After.ResourceID); err != nil {
			return err
		}
		commandIDs := []string{}
		digests := [][]byte{}
		registrations := []postgres.CounterRegistration{}
		for _, v := range prepared {
			var placement postgres.WGPlacement
			var err error
			policy, e := s.managedSnapshot(ctx, tx, plan.After, v, nil, plan.After.ResourceID)
			if e != nil {
				return e
			}
			placement, err = s.wg.ProvisionPolicyTx(ctx, tx, v, policy)
			if err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `INSERT INTO user_wireguard_bindings(user_resource_id,node_id,peer_resource_id,is_current) VALUES($1,$2,$3,true)`, intent.ResourceID, placement.NodeID, placement.ResourceID); err != nil {
				return err
			}
			_, digest, err := wire.Canonicalize(placement.Command)
			if err != nil {
				return ErrStorage
			}
			commandIDs = append(commandIDs, placement.Command.ID)
			digests = append(digests, digest)
			registrations = append(registrations, postgres.CounterRegistration{Binding: postgres.CounterBinding{Lifetime: placement.Command.ID, NodeID: placement.NodeID, UserID: intent.ResourceID, Protocol: "wireguard"}, Baseline: accounting.Sample{Lifetime: placement.Command.ID, Sequence: 1}})
		}
		if len(registrations) > 0 {
			if _, err = s.accounting.RegisterLifetimeBatchTx(ctx, tx, registrations); err != nil {
				return err
			}
		}
		if _, err = tx.Exec(ctx, `INSERT INTO user_wireguard_audit(operation_id,actor_id,user_id,kind,command_ids,command_digests) VALUES($1,$2,$3,'create',$4,$5)`, operationID, actor.ID, plan.After.ID, commandIDs, digests); err != nil {
			return err
		}
		return ctx.Err()
	})
	if err != nil {
		return CreateResult{}, serviceError(ctx, err)
	}
	return result, nil
}

func contains(nodes []string, node string) bool {
	for _, n := range nodes {
		if n == node {
			return true
		}
	}
	return false
}

func (s *Service) verifyCreateAuditTx(ctx context.Context, tx pgx.Tx, actor int64, original users.Intent, current users.Account) error {
	var storedActor, storedUser int64
	var kind string
	var ids []string
	var digests [][]byte
	err := tx.QueryRow(ctx, `SELECT actor_id,user_id,kind,command_ids::text[],command_digests FROM user_wireguard_audit WHERE operation_id=$1`, original.ResourceID).Scan(&storedActor, &storedUser, &kind, &ids, &digests)
	if err != nil || storedActor != actor || storedUser != current.ID || kind != "create" || len(ids) != len(digests) || len(ids) > 50 {
		return ErrStorage
	}
	profiles := 1
	if original.Policy.WireGuardEnabled {
		profiles = wireguardProfiles(original.Policy)
	}
	expected := 0
	if original.Active && original.Policy.WireGuardEnabled {
		for _, id := range original.NodeIDs {
			expected += s.wireShare(id, original.NodeIDs, profiles)
		}
	}
	if len(ids) != expected {
		return ErrStorage
	}
	seenIDs, nodeCount := map[string]bool{}, map[string]int{}
	for i, id := range ids {
		if !wire.ValidID(id) || seenIDs[id] || len(digests[i]) != 32 {
			return ErrStorage
		}
		seenIDs[id] = true
		var c wire.Command
		var digest []byte
		var owned, baseline bool
		err = tx.QueryRow(ctx, `SELECT c.id::text,c.node_id::text,c.resource_id::text,c.generation,c.revision,c.operation,c.payload,c.digest,
 EXISTS(SELECT 1 FROM user_wireguard_bindings b WHERE b.user_resource_id=$2 AND b.node_id=c.node_id AND b.peer_resource_id=c.resource_id),
 EXISTS(SELECT 1 FROM accounting_lifetimes l WHERE l.lifetime=c.id::text AND l.node_id=c.node_id AND l.user_id=$2 AND l.protocol='wireguard' AND l.baseline_sequence=1 AND l.baseline_upload_bytes=0 AND l.baseline_download_bytes=0 AND NOT l.baseline_terminal)
 FROM sync_commands c JOIN wireguard_placements p ON p.node_id=c.node_id AND p.resource_id=c.resource_id AND p.provision_command_id=c.id WHERE c.id=$1`, id, original.ResourceID).Scan(&c.ID, &c.NodeID, &c.ResourceID, &c.Generation, &c.Revision, &c.Operation, &c.Payload, &digest, &owned, &baseline)
		if err != nil || !owned || !baseline || c.Operation != "ensure" || c.Generation != 1 || c.Revision != 1 || !contains(original.NodeIDs, c.NodeID) || nodeCount[c.NodeID] >= s.wireShare(c.NodeID, original.NodeIDs, profiles) {
			return ErrStorage
		}
		nodeCount[c.NodeID]++
		decoded, err := wireguard.DecodePeerCommand(c)
		if err != nil || !bytes.Equal(decoded.Digest[:], digest) || !bytes.Equal(digest, digests[i]) || decoded.Peer.CredentialRevision != 1 || decoded.Peer.PresharedKeyRef == nil || decoded.Peer.PresharedKeyRef.Version != 1 {
			return ErrStorage
		}
		if err = s.wg.VerifyProvisionHistoryTx(ctx, tx, id); err != nil {
			return ErrStorage
		}
	}
	return nil
}

type exportSnapshot struct {
	account                      users.Account
	nodeID                       int64
	nodeName                     string
	placement                    postgres.WGPlacement
	iface                        postgres.WGInterface
	psk, private                 secretbox.Binding
	pskEnvelope, privateEnvelope secretbox.Envelope
}

func (s *Service) exportSnapshotsTx(ctx context.Context, tx pgx.Tx, hash [32]byte, userID, nodeID int64) ([]exportSnapshot, error) {
	actor, err := s.actorTx(ctx, tx, hash)
	if err != nil {
		return nil, err
	}
	account, err := s.users.GetTx(ctx, tx, userID)
	if err != nil {
		return nil, err
	}
	if err = s.ownAccount(actor, account.OwnerID); err != nil {
		return nil, err
	}
	if account.Deleted || !account.Active || !account.Policy.WireGuardEnabled {
		return nil, ErrNotReady
	}
	return s.accountExportSnapshots(ctx, tx, account, nodeID)
}

func (s *Service) accountExportSnapshots(ctx context.Context, tx pgx.Tx, account users.Account, nodeID int64) ([]exportSnapshot, error) {
	if account.Deleted || !account.Active || !account.Policy.WireGuardEnabled {
		return nil, ErrNotReady
	}
	l, err := s.users.GetLocationTx(ctx, tx, nodeID)
	if err != nil {
		return nil, err
	}
	if !contains(account.NodeIDs, l.NodeID) {
		return nil, ErrNotFound
	}
	ifaceID, ok := s.interfaces[l.NodeID]
	if !ok {
		return nil, ErrNotReady
	}
	rows, err := tx.Query(ctx, `SELECT peer_resource_id::text FROM user_wireguard_bindings WHERE user_resource_id=$1 AND node_id=$2 AND is_current ORDER BY peer_resource_id FOR SHARE`, account.ResourceID, l.NodeID)
	if err != nil {
		return nil, err
	}
	var peerIDs []string
	for rows.Next() {
		var peerID string
		if err = rows.Scan(&peerID); err != nil {
			rows.Close()
			return nil, err
		}
		peerIDs = append(peerIDs, peerID)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(peerIDs) == 0 {
		return nil, ErrNotReady
	}
	if len(peerIDs) > 100000 {
		return nil, ErrStorage
	}
	iface, err := s.wg.GetInterfaceTx(ctx, tx, l.NodeID, ifaceID)
	if err != nil {
		return nil, err
	}
	snapshots := make([]exportSnapshot, 0, len(peerIDs))
	for _, peerID := range peerIDs {
		if !wire.ValidID(peerID) || peerID == account.ResourceID {
			return nil, ErrStorage
		}
		p, err := s.wg.ActiveTx(ctx, tx, l.NodeID, peerID)
		if errors.Is(err, postgres.ErrWGConflict) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if p.InterfaceID != ifaceID {
			return nil, ErrStorage
		}
		psk := secretbox.Binding{SecretID: p.PSKRef.ID, NodeID: p.NodeID, ResourceID: p.ResourceID, Generation: p.Generation, CredentialRevision: p.CredentialRevision, Version: p.PSKRef.Version, Kind: secretbox.KindWireGuardPSK}
		private := psk
		private.SecretID = p.PrivateRef.ID
		private.Version = p.PrivateRef.Version
		private.Kind = secretbox.KindWireGuardPrivateKey
		pskEnvelope, err := s.secrets.GetTx(ctx, tx, psk)
		if err != nil {
			return nil, ErrStorage
		}
		privateEnvelope, err := s.secrets.GetTx(ctx, tx, private)
		if err != nil {
			return nil, ErrStorage
		}
		snapshots = append(snapshots, exportSnapshot{account: account, nodeID: nodeID, nodeName: l.Name, placement: p, iface: iface, psk: psk, private: private, pskEnvelope: pskEnvelope, privateEnvelope: privateEnvelope})
	}
	if len(snapshots) == 0 {
		return nil, ErrNotReady
	}
	sort.Slice(snapshots, func(i, j int) bool {
		a, b := snapshots[i].placement.AddressIPv4, snapshots[j].placement.AddressIPv4
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c < 0
		}
		return a.Bits() < b.Bits()
	})
	return snapshots, nil
}
func (s *Service) renderExport(snapshot exportSnapshot) ([]byte, error) {
	var keys wireguard.ClientKeys
	defer keys.Clear()
	keys.PublicKey = snapshot.placement.PublicKey
	var err error
	keys.PresharedKey, err = s.box.Open(snapshot.psk, snapshot.pskEnvelope)
	if err != nil {
		return nil, ErrStorage
	}
	keys.PrivateKey, err = s.box.Open(snapshot.private, snapshot.privateEnvelope)
	if err != nil {
		return nil, ErrStorage
	}
	if wireguard.ValidateClientKeys(keys) != nil {
		return nil, ErrStorage
	}
	content, err := wireguard.RenderClientConfig(wireguard.ClientConfig{Keys: keys, AddressIPv4: snapshot.placement.AddressIPv4, ServerPublicKey: snapshot.iface.PublicKey, Endpoint: snapshot.iface.Endpoint, DNS: snapshot.iface.DNS, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}, PersistentKeepalive: wireguard.ClientKeepalive})
	if err != nil {
		return nil, ErrStorage
	}
	return content, nil
}
func sameExportSnapshot(a, b exportSnapshot) bool {
	if a.account.ID != b.account.ID || a.account.ResourceID != b.account.ResourceID || a.account.Revision != b.account.Revision || a.account.Username != b.account.Username || a.nodeID != b.nodeID || a.psk != b.psk || a.private != b.private || a.pskEnvelope != b.pskEnvelope || a.privateEnvelope != b.privateEnvelope || !samePlacement(a.placement, b.placement) {
		return false
	}
	x, y := a.iface, b.iface
	if x.ID != y.ID || x.NodeID != y.NodeID || x.Pool != y.Pool || x.ServerAddress != y.ServerAddress || x.PublicKey != y.PublicKey || x.Endpoint != y.Endpoint || len(x.DNS) != len(y.DNS) {
		return false
	}
	for i := range x.DNS {
		if x.DNS[i] != y.DNS[i] {
			return false
		}
	}
	return true
}
func exportFilename(username string, index, count int) string {
	if count <= 1 || index == 0 {
		return username + ".conf"
	}
	return username + "-" + strconv.Itoa(index+1) + ".conf"
}

func sameExportList(a, b []exportSnapshot) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !sameExportSnapshot(a[i], b[i]) {
			return false
		}
	}
	return true
}

func (s *Service) Export(ctx context.Context, tokenHash [32]byte, publicUserID, publicNodeID int64) (ExportResult, error) {
	if err := s.ready(ctx, tokenHash); err != nil {
		return ExportResult{}, err
	}
	if !publicID(publicUserID) || !publicID(publicNodeID) {
		return ExportResult{}, ErrInvalid
	}
	if publicNodeID > 1 {
		return s.exportStoredWireGuard(ctx, tokenHash, publicUserID, publicNodeID)
	}
	var snapshots []exportSnapshot
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		snapshots, err = s.exportSnapshotsTx(ctx, tx, tokenHash, publicUserID, publicNodeID)
		return err
	})
	if err != nil {
		return ExportResult{}, serviceError(ctx, err)
	}
	if err = ctx.Err(); err != nil {
		return ExportResult{}, err
	}

	contents := make([][]byte, len(snapshots))
	defer func() {
		for _, content := range contents {
			clear(content)
		}
	}()
	for i, snapshot := range snapshots {
		contents[i], err = s.renderExport(snapshot)
		if err != nil {
			return ExportResult{}, err
		}
	}
	var result ExportResult
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		current, err := s.exportSnapshotsTx(ctx, tx, tokenHash, publicUserID, publicNodeID)
		if err != nil {
			return err
		}
		if !sameExportList(snapshots, current) {
			return ErrConflict
		}
		profiles := make([]ExportProfile, len(current))
		tpl := protocolsettings.ConfigName("wireguard")
		for i := range current {
			text := string(contents[i])
			name := clientprofile.RenderWireGuard(tpl, current[i].account.Username, current[i].nodeName, i+1, len(current))
			profiles[i] = ExportProfile{Filename: name, Content: text, QRPayload: text}
		}
		result = ExportResult{Username: current[0].account.Username, NodeID: publicNodeID, Filename: profiles[0].Filename, Content: profiles[0].Content, QRPayload: profiles[0].QRPayload, Profiles: profiles}
		return ctx.Err()
	})
	if err != nil {
		return ExportResult{}, serviceError(ctx, err)
	}
	return applyLocalWireGuard(result)
}

func (s *Service) ReconcileMainLive(ctx context.Context, live []string) error {
	if s == nil || s.pool == nil {
		return ErrStorage
	}
	if live == nil {
		live = []string{}
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM session_seats s
WHERE s.node_id=1 AND s.protocol IN ('wireguard','anyconnect','l2tp_ipsec')
AND s.created_at < clock_timestamp() - interval '30 seconds'
AND NOT ((s.protocol || ':' || s.instance_id) = ANY($1::text[]))`, live)
	if err != nil {
		return ErrStorage
	}
	return nil
}

func (s *Service) ReconcileMainOpenVPN(ctx context.Context, tokens, resources, uncertain []string) error {
	if s == nil || s.pool == nil || len(tokens) != len(resources) {
		return ErrStorage
	}
	if tokens == nil {
		tokens = []string{}
	}
	if resources == nil {
		resources = []string{}
	}
	if uncertain == nil {
		uncertain = []string{}
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if len(resources) > 0 {
			rows, err := tx.Query(ctx, `SELECT id FROM user_accounts WHERE NOT deleted AND resource_id::text = ANY($1::text[]) ORDER BY resource_id FOR UPDATE`, resources)
			if err != nil {
				return err
			}
			for rows.Next() {
				var id int64
				if err = rows.Scan(&id); err != nil {
					rows.Close()
					return err
				}
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `INSERT INTO session_seats(node_id, protocol, instance_id, resource_id, username)
SELECT 1, 'openvpn', live.token, u.resource_id, u.username
FROM unnest($1::text[], $2::text[]) AS live(token, resource)
JOIN user_accounts u ON u.resource_id::text=live.resource AND NOT u.deleted
WHERE NOT EXISTS (
 SELECT 1 FROM main_openvpn_released_seats r WHERE r.instance_id=live.token AND r.resource_id=u.resource_id
)
ON CONFLICT (node_id, protocol, instance_id) DO NOTHING`, tokens, resources); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `DELETE FROM session_seats s
WHERE s.node_id=1 AND s.protocol='openvpn'
AND s.created_at < clock_timestamp() - interval '30 seconds'
AND NOT (s.instance_id = ANY($1::text[]))
AND NOT EXISTS (
  SELECT 1 FROM user_accounts u
  WHERE NOT u.deleted AND u.username=s.username AND u.resource_id::text = ANY($2::text[])
)`, tokens, uncertain)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM main_openvpn_released_seats WHERE released_at < clock_timestamp() - interval '5 minutes'`)
		return err
	})
	if err != nil {
		return ErrStorage
	}
	return nil
}

func (s *Service) ProtocolUsage() map[string]map[string][2]int64 {
	out := map[string]map[string][2]int64{}
	if s == nil {
		return out
	}
	add := func(protocol string, usage map[string]accounting.Credit) {
		for id, credit := range usage {
			if credit.UploadBytes <= 0 && credit.DownloadBytes <= 0 {
				continue
			}
			if out[id] == nil {
				out[id] = map[string][2]int64{}
			}
			out[id][protocol] = [2]int64{max(credit.UploadBytes, 0), max(credit.DownloadBytes, 0)}
		}
	}
	add("openvpn", s.OpenVPNLive())
	add("ocserv", s.CiscoLive())
	return out
}
