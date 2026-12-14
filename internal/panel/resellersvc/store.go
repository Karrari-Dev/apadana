package resellersvc

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"apadana.local/apadana/internal/domain/nodeendpoint"
	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/panelsettings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalid      = errors.New("invalid reseller")
	ErrLimit        = errors.New("reseller limit")
	ErrAbsent       = errors.New("reseller not found")
	ErrExists       = errors.New("reseller exists")
	ErrCapRequires  = errors.New("ALLOCATION_CAP_REQUIRES_POOL")
	ErrCapUnlimited = errors.New("ALLOCATION_CAP_UNLIMITED_EXISTING")
	ErrCapPool      = errors.New("ALLOCATION_CAP_POOL_TOO_SMALL")
)

type Use struct {
	Owner                   int64
	Volume, Previous, Speed *int64
	OpenVPN                 bool
	WireGuard               bool
	AnyConnect              bool
	L2TP                    bool
	Nodes                   []string
	Creating                bool
	Deleting                bool
	SpeedSet                bool
	VolumeSet               bool
	Reseller                bool
	Activating              bool
}

type Store struct {
	pool       *pgxpool.Pool
	originHost string
	hostname   string
	originPort int
	mu         sync.Mutex
	hosts      map[string]int64
	paths      map[string]string
	ports      map[int]bool
	subPorts   map[int]bool
	owners     map[int]int64
	subOwners  map[int]int64
	subPaths   map[int64]string
	doors      map[int]DoorAddress
	failed     map[int]bool
	tlsEpoch   uint64
	tlsFor     func(int) *tls.Config
	portProbe  func(int) error
}

func Open(pool *pgxpool.Pool, origin string) (*Store, error) {
	parsed, err := url.Parse(origin)
	if pool == nil || err != nil || parsed.Hostname() == "" {
		return nil, ErrInvalid
	}
	port := 80
	if parsed.Scheme == "https" {
		port = 443
	}
	if raw := parsed.Port(); raw != "" {
		port, err = strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 {
			return nil, ErrInvalid
		}
	}
	return &Store{pool: pool, originHost: parsed.Host, hostname: parsed.Hostname(), originPort: port, hosts: map[string]int64{}, paths: map[string]string{}, ports: map[int]bool{}, subPorts: map[int]bool{}, owners: map[int]int64{}, subOwners: map[int]int64{}, failed: map[int]bool{}}, nil
}

var currentAdminHost func() string

func SetCurrentAdminHost(fn func() string) { currentAdminHost = fn }

func (s *Store) movedAdminHost(host string) bool {
	if s == nil || currentAdminHost == nil || host == "" || host == s.originHost {
		return false
	}
	got := currentAdminHost()
	if got == "" || got == s.originHost {
		return false
	}
	name, port, err := net.SplitHostPort(got)
	if err != nil || port == "" || !strings.EqualFold(name, s.hostname) {
		return false
	}
	return strings.EqualFold(host, got)
}

func (s *Store) Refresh(ctx context.Context) error {
	rows, err := s.pool.Query(ctx, `SELECT id, panel_domain, panel_path, panel_port FROM resellers WHERE panel_port IS NOT NULL`)
	if err != nil {
		return err
	}
	defer rows.Close()
	hosts := map[string]int64{}
	paths := map[string]string{}
	ports := map[int]bool{}
	owners := map[int]int64{}
	doors := map[int]DoorAddress{}
	for rows.Next() {
		var id int64
		var domain, panelPath string
		var port int
		if err = rows.Scan(&id, &domain, &panelPath, &port); err != nil {
			return err
		}
		if !portOK(port, s.originPort) {
			continue
		}
		name := strings.TrimSpace(domain)
		if name == "" {
			name = s.hostname
		}
		host := net.JoinHostPort(name, strconv.Itoa(port))
		hosts[host] = id
		if panelPath != "" && panelPath != "/" && strings.HasPrefix(panelPath, "/") && !strings.Contains(panelPath, "..") {
			paths[host] = panelPath
		}
		ports[port] = true
		owners[port] = id
		doors[port] = DoorAddress{Owner: id, Host: name, Path: panelsettings.NormalizeResellerPrefix(panelPath)}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	rows, err = s.pool.Query(ctx, `SELECT id, sub_port, sub_domain, sub_path FROM resellers WHERE sub_port IS NOT NULL`)
	if err != nil {
		return err
	}
	defer rows.Close()
	subPorts := map[int]bool{}
	subOwners := map[int]int64{}
	for rows.Next() {
		var id int64
		var port int
		var domain, prefix string
		if err = rows.Scan(&id, &port, &domain, &prefix); err != nil {
			return err
		}
		if !portOK(port, s.originPort) || ports[port] {
			continue
		}
		subPorts[port] = true
		subOwners[port] = id
		if domain == "" {
			domain = s.hostname
		}
		doors[port] = DoorAddress{Owner: id, Host: domain, Path: panelsettings.NormalizeResellerPrefix(prefix), Subscription: true}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	rows.Close()
	rows, err = s.pool.Query(ctx, `SELECT id, sub_path FROM resellers WHERE sub_path <> ''`)
	if err != nil {
		return err
	}
	defer rows.Close()
	subPaths := map[int64]string{}
	for rows.Next() {
		var id int64
		var path string
		if err = rows.Scan(&id, &path); err != nil {
			return err
		}
		subPaths[id] = strings.Trim(path, "/")
	}
	if err = rows.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	s.hosts = hosts
	s.paths = paths
	s.ports = ports
	s.owners = owners
	s.doors = doors
	s.subPorts = subPorts
	s.subOwners = subOwners
	s.subPaths = subPaths
	s.mu.Unlock()
	return nil
}

type DoorAddress struct {
	Owner        int64
	Host         string
	Path         string
	Subscription bool
}

func (s *Store) DoorAddress(port int) (DoorAddress, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	door, ok := s.doors[port]
	return door, ok
}

type SubscriptionDoor struct {
	Host      string
	Path      string
	SubPort   int
	PanelPort int
}

func (s *Store) SubscriptionDoor(ctx context.Context, id int64) (SubscriptionDoor, bool, error) {
	var door SubscriptionDoor
	var sub, panel *int
	err := s.pool.QueryRow(ctx, `SELECT sub_domain, sub_path, sub_port, panel_port FROM resellers WHERE id=$1`, id).Scan(&door.Host, &door.Path, &sub, &panel)
	if errors.Is(err, pgx.ErrNoRows) {
		return SubscriptionDoor{}, false, nil
	}
	if err != nil {
		return SubscriptionDoor{}, false, err
	}
	if sub != nil {
		door.SubPort = *sub
	}
	if panel != nil {
		door.PanelPort = *panel
	}
	return door, true, nil
}

func (s *Store) DoorSubPath(port int) string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.owners[port]
	if !ok {
		id, ok = s.subOwners[port]
	}
	if !ok {
		return ""
	}
	return s.subPaths[id]
}

func (s *Store) Match(host string) (string, int64, bool) {
	if host == s.originHost || s.movedAdminHost(host) {
		return "admin", 0, true
	}
	s.mu.Lock()
	id, ok := s.hosts[host]
	s.mu.Unlock()
	if ok {
		return "reseller", id, true
	}
	return "", 0, false
}

func (s *Store) ExtraHost(host string) bool {
	kind, _, ok := s.Match(host)
	return ok && kind == "reseller"
}

func (s *Store) PanelPath(host string) string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.paths[host]
}

func (s *Store) AdmitLogin(host, role string, id int64) bool {
	kind, owner, ok := s.Match(host)
	if !ok {
		return false
	}
	if kind == "admin" {
		return role == "admin"
	}
	return role == "reseller" && owner == id
}

func (s *Store) Allowed(ctx context.Context, id int64) (map[int64]bool, error) {
	var nodes []int64
	err := s.pool.QueryRow(ctx, `SELECT allowed_node_ids FROM resellers WHERE id=$1`, id).Scan(&nodes)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrAbsent
	}
	if err != nil {
		return nil, err
	}
	out := map[int64]bool{}
	for _, node := range nodes {
		out[node] = true
	}
	return out, nil
}

func (s *Store) Admit(ctx context.Context, tx pgx.Tx, in Use) error {
	if in.Owner < 1 {
		return ErrInvalid
	}
	var maxUsers, pool, used, allocated, speed *int64
	var cap bool
	var expires *time.Time
	var protocols []string
	var nodes []int64
	var enabled bool
	err := tx.QueryRow(ctx, `SELECT r.max_users, r.traffic_pool_bytes, r.used_bytes, r.allocated_bytes, r.cap_allocation, r.expires_at, r.speed_limit_kbps, r.allowed_protocols, r.allowed_node_ids, a.enabled
FROM resellers r JOIN identity_admins a ON a.id=r.id WHERE r.id=$1 FOR UPDATE OF r`, in.Owner).Scan(&maxUsers, &pool, &used, &allocated, &cap, &expires, &speed, &protocols, &nodes, &enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if in.Deleting {
		return s.release(ctx, tx, in)
	}
	gated := in.Reseller && (in.Creating || in.Activating)
	if gated && (!enabled || (expires != nil && !expires.After(time.Now()))) {
		return ErrLimit
	}
	if gated && pool != nil && used != nil && *used >= *pool {
		return ErrLimit
	}
	if in.Reseller && in.Creating && maxUsers != nil {
		var count int64
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM user_accounts WHERE owner_id=$1 AND NOT deleted`, in.Owner).Scan(&count); err != nil {
			return err
		}
		if count >= *maxUsers {
			return ErrLimit
		}
	}
	if in.Reseller && (in.Creating || in.SpeedSet) && speed != nil && (in.Speed == nil || *in.Speed > *speed) {
		return ErrLimit
	}
	if in.Reseller || in.Creating {
		allowedProtocols := map[string]bool{}
		for _, name := range protocols {
			allowedProtocols[name] = true
		}

		if in.OpenVPN && !allowedProtocols["openvpn"] || in.WireGuard && !allowedProtocols["wireguard"] || in.AnyConnect && !allowedProtocols["anyconnect"] || in.L2TP && !allowedProtocols["l2tp"] {
			return ErrLimit
		}
		if err = s.allowNodes(ctx, tx, nodes, in.Nodes); err != nil {
			return err
		}
	}
	if !cap || !in.Creating && !in.VolumeSet {
		return nil
	}
	next := volumeOf(in.Volume)
	previous := int64(0)
	if !in.Creating {
		previous = volumeOf(in.Previous)
	}
	if in.Reseller {
		if next <= 0 {
			return ErrLimit
		}
		var unlimited int64
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM user_accounts WHERE owner_id=$1 AND NOT deleted AND ((policy->>'volume_bytes') IS NULL OR (policy->>'volume_bytes') = 'null' OR (policy->>'volume_bytes') !~ '^[0-9]+$' OR (policy->>'volume_bytes')::numeric <= 0)`, in.Owner).Scan(&unlimited); err != nil {
			return err
		}
		if !in.Creating && previous <= 0 && unlimited > 0 {
			unlimited--
		}
		if in.Creating && unlimited > 0 || !in.Creating && unlimited > 0 && previous > 0 && next > previous {
			return ErrLimit
		}
	}
	delta := next - previous
	base := int64(0)
	if allocated != nil {
		base = *allocated
	}
	if in.Reseller && pool != nil && base+delta > *pool {
		return ErrLimit
	}
	if delta == 0 {
		return nil
	}
	_, err = tx.Exec(ctx, `UPDATE resellers SET allocated_bytes=GREATEST(0, allocated_bytes+$2) WHERE id=$1`, in.Owner, delta)
	return err
}

func (s *Store) ResolveSpeed(ctx context.Context, owner int64, requested *int64) (*int64, error) {
	if owner < 1 {
		return nil, ErrInvalid
	}
	var speed *int64
	err := s.pool.QueryRow(ctx, `SELECT speed_limit_kbps FROM resellers WHERE id=$1`, owner).Scan(&speed)
	if errors.Is(err, pgx.ErrNoRows) {
		return requested, nil
	}
	if err != nil {
		return nil, err
	}
	if speed == nil || *speed <= 0 {
		if requested != nil && *requested <= 0 {
			return nil, nil
		}
		return requested, nil
	}
	if requested == nil || *requested <= 0 {
		value := *speed
		return &value, nil
	}
	if *requested > *speed {
		return nil, ErrLimit
	}
	return requested, nil
}

func (s *Store) release(ctx context.Context, tx pgx.Tx, in Use) error {
	previous := volumeOf(in.Previous)
	if previous <= 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `UPDATE resellers SET allocated_bytes=GREATEST(0, allocated_bytes-$2) WHERE id=$1 AND cap_allocation`, in.Owner, previous)
	return err
}

func (s *Store) allowNodes(ctx context.Context, tx pgx.Tx, allowed []int64, nodes []string) error {
	if len(nodes) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT id FROM user_locations WHERE node_id=ANY($1::uuid[])`, nodes)
	if err != nil {
		return err
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			return err
		}
		seen++
		if !locationAllowed(allowed, id) {
			return ErrLimit
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if seen != len(nodes) {
		return ErrInvalid
	}
	return nil
}

func locationAllowed(allowed []int64, id int64) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, item := range allowed {
		if item == id {
			return true
		}
	}
	return false
}

func volumeOf(value *int64) int64 {
	if value == nil || *value <= 0 {
		return 0
	}
	return *value
}

func (s *Store) NoteCredits(ctx context.Context, tx pgx.Tx, body []byte) error {
	if len(body) == 0 {
		return nil
	}
	return s.closeCharged(ctx, tx, `UPDATE resellers r SET used_bytes=r.used_bytes+s.delta
FROM (
  SELECT u.owner_id, SUM(v.upload_bytes+v.download_bytes)::bigint AS delta
  FROM jsonb_to_recordset($1::jsonb) AS v(user_id uuid, upload_bytes bigint, download_bytes bigint)
  JOIN user_accounts u ON u.resource_id=v.user_id AND NOT u.deleted
  GROUP BY u.owner_id
) s WHERE r.id=s.owner_id AND s.delta>0 RETURNING r.id`, body)
}

func (s *Store) closeCharged(ctx context.Context, tx pgx.Tx, query string, args ...any) error {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return err
	}
	var owners []int64
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		owners = append(owners, id)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	for _, id := range owners {
		if err = s.closeOver(ctx, tx, &id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) NoteRemote(ctx context.Context, username string, delta int64) {
	if delta <= 0 || username == "" {
		return
	}
	_ = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return s.closeCharged(ctx, tx, `UPDATE resellers r SET used_bytes=r.used_bytes+$2 FROM user_accounts u WHERE u.username=$1 AND u.owner_id=r.id AND NOT u.deleted RETURNING r.id`, username, delta)
	})
}

var OnResellerExpired func(username string, at time.Time)

func (s *Store) Settle(ctx context.Context) {
	_ = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := s.closeOver(ctx, tx, nil); err != nil {
			return err
		}
		if OnResellerExpired == nil {
			return nil
		}
		rows, err := tx.Query(ctx, `UPDATE resellers r SET expiry_alerted=true FROM identity_admins a WHERE a.id=r.id AND r.expires_at IS NOT NULL AND r.expires_at<=clock_timestamp() AND NOT r.expiry_alerted RETURNING a.username, r.expires_at`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			var at time.Time
			if rows.Scan(&name, &at) == nil {
				OnResellerExpired(name, at)
			}
		}
		return rows.Err()
	})
}

func (s *Store) closeOver(ctx context.Context, tx pgx.Tx, owner *int64) error {
	query := `WITH closed AS (
  UPDATE user_accounts u SET active=false, reseller_hold=true, updated_at=clock_timestamp()
  FROM resellers r JOIN identity_admins a ON a.id=r.id
  WHERE u.owner_id=r.id AND NOT u.deleted AND u.active
  AND ($1::bigint IS NULL OR u.owner_id=$1)
  AND (NOT a.enabled OR (r.expires_at IS NOT NULL AND r.expires_at<=clock_timestamp()) OR (r.traffic_pool_bytes IS NOT NULL AND r.used_bytes>=r.traffic_pool_bytes))
  RETURNING u.id
), touched AS (
  SELECT DISTINCT a.node_id FROM remote_assignments a JOIN closed c ON c.id=a.user_id
), bumped AS (
  UPDATE remote_nodes n SET desired_revision=n.desired_revision+1, sync_error=NULL, updated_at=clock_timestamp()
  FROM touched t WHERE n.id=t.node_id
  RETURNING n.id, n.desired_revision
)
UPDATE remote_assignments a SET revision=b.desired_revision
FROM bumped b, closed c
WHERE a.node_id=b.id AND a.user_id=c.id`
	_, err := tx.Exec(ctx, query, owner)
	return err
}

func (s *Store) releaseHold(ctx context.Context, tx pgx.Tx, owner int64) error {
	_, err := tx.Exec(ctx, `WITH opened AS (
  UPDATE user_accounts u SET active=true, reseller_hold=false, updated_at=clock_timestamp()
  FROM resellers r JOIN identity_admins a ON a.id=r.id
  WHERE u.owner_id=r.id AND u.owner_id=$1 AND u.reseller_hold AND NOT u.deleted AND a.enabled
  AND (r.expires_at IS NULL OR r.expires_at>clock_timestamp())
  AND (r.traffic_pool_bytes IS NULL OR r.used_bytes<r.traffic_pool_bytes)
  RETURNING u.id
), touched AS (
  SELECT DISTINCT a.node_id FROM remote_assignments a JOIN opened o ON o.id=a.user_id
), bumped AS (
  UPDATE remote_nodes n SET desired_revision=n.desired_revision+1, sync_error=NULL, updated_at=clock_timestamp()
  FROM touched t WHERE n.id=t.node_id
  RETURNING n.id, n.desired_revision
)
UPDATE remote_assignments a SET revision=b.desired_revision
FROM bumped b, opened o
WHERE a.node_id=b.id AND a.user_id=o.id`, owner)
	return err
}

func validName(name string) bool {
	if len(name) < 3 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' {
			continue
		}
		if i > 0 && (ch == '_' || ch == '-') {
			continue
		}
		return false
	}
	return true
}

func validSecret(text string) bool {
	return identity.FreshPassword(text)
}

func cleanPath(value string) (string, error) {
	if value = strings.Trim(strings.TrimSpace(value), "/"); value == "" {
		return "", nil
	}
	path := panelsettings.NormalizeResellerPrefix(value)
	if path == "" {
		return "", ErrInvalid
	}
	return "/" + path, nil
}

func cleanDomain(value string) (string, error) {
	value = strings.TrimSpace(strings.TrimSuffix(value, "."))
	if value == "" {
		return "", nil
	}
	if len(value) > 253 || strings.ContainsAny(value, " /\\@") {
		return "", ErrInvalid
	}
	return value, nil
}

func conflict(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

func sameHost(ctx context.Context, tx pgx.Tx, id int64, domain string, port int) error {
	var found int64
	err := tx.QueryRow(ctx, `SELECT id FROM resellers WHERE panel_port=$1 AND lower(panel_domain)=lower($2) AND id<>$3 LIMIT 1`, port, domain, id).Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return ErrInvalid
}

type PortError struct {
	Port   int
	Reason string
}

func (e PortError) Error() string { return "TCP port " + strconv.Itoa(e.Port) + " " + e.Reason }
func (e PortError) Unwrap() error { return ErrInvalid }

func portOK(port, origin int) bool {
	return port >= 1024 && port <= 65535 && port != origin && port != nodeendpoint.Port
}

func (s *Store) SetPortProbe(probe func(int) error) {
	s.mu.Lock()
	s.portProbe = probe
	s.mu.Unlock()
}

func (s *Store) checkPorts(current Item, panel, sub int) error {
	s.mu.Lock()
	probe := s.portProbe
	s.mu.Unlock()
	if probe == nil {
		return nil
	}
	for i, port := range []int{panel, sub} {
		existing := []*int{current.PanelPort, current.SubPort}[i]
		if existing != nil && *existing == port {
			continue
		}
		if err := probe(port); err != nil {
			return err
		}
	}
	return nil
}

const resellerPortLock int64 = 482013

func lockResellerPorts(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, resellerPortLock); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `SELECT id FROM panel_settings WHERE id=1 FOR UPDATE`)
	return err
}

func portsFree(ctx context.Context, tx pgx.Tx, id int64, panel, sub int) error {
	var ui, subUI int
	err := tx.QueryRow(ctx, `SELECT ui_port, subscription_ui_port FROM panel_settings WHERE id=1 FOR UPDATE`).Scan(&ui, &subUI)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err == nil {
		for _, port := range []int{panel, sub} {
			if port == ui || port == subUI {
				return PortError{Port: port, Reason: "is already assigned to the main panel or subscription"}
			}
		}
	}
	var found int64
	for _, port := range []int{panel, sub} {
		err = tx.QueryRow(ctx, `SELECT id FROM resellers WHERE id<>$1 AND (panel_port=$2 OR sub_port=$2) LIMIT 1 FOR UPDATE`, id, port).Scan(&found)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		return PortError{Port: port, Reason: "is already assigned to another reseller"}
	}
	return nil
}
