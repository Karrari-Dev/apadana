package users

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalid   = errors.New("invalid user domain input")
	ErrConflict  = errors.New("user domain conflict")
	ErrNameTaken = fmt.Errorf("%w: username already exists", ErrConflict)
	ErrNotFound  = errors.New("user domain record not found")
	ErrStorage   = errors.New("user domain storage unavailable")
)

const maxPublicID int64 = 9007199254740991

const MaxWireGuardDevices int64 = 10
const MaxSimultaneousConnections int64 = 10

func WireGuardDeviceCount(p Policy) int64 {
	if p.ConnectionMode == "unlimited" || p.MaxConnections == nil || *p.MaxConnections < 1 {
		return 1
	}
	return min(*p.MaxConnections, MaxWireGuardDevices)
}

type Policy struct {
	VolumeBytes       *int64     `json:"volume_bytes"`
	SpeedKbps         *int64     `json:"speed_kbps"`
	MaxConnections    *int64     `json:"max_connections"`
	WireGuardDevices  int64      `json:"wireguard_devices"`
	ConnectionMode    string     `json:"connection_mode"`
	OpenVPNEnabled    bool       `json:"openvpn_enabled"`
	WireGuardEnabled  bool       `json:"wireguard_enabled"`
	AnyConnectEnabled bool       `json:"anyconnect_enabled"`
	L2TPEnabled       bool       `json:"l2tp_enabled"`
	ExpiryType        string     `json:"expiry_type"`
	ExpiryDays        *int64     `json:"expiry_days"`
	ExpiryAt          *time.Time `json:"expiry_at"`
	QuotaSuspended    bool       `json:"quota_suspended,omitempty"`
	NodeFirstUnix     int64      `json:"node_first_unix,omitempty"`
}
type Intent struct {
	ResourceID string   `json:"resource_id"`
	Username   string   `json:"username"`
	OwnerID    int64    `json:"owner_id"`
	Note       *string  `json:"note"`
	Tags       []string `json:"tags"`
	Policy     Policy   `json:"policy"`
	Active     bool     `json:"active"`
	NodeIDs    []string `json:"node_ids"`
}
type Account struct {
	Intent
	ID        int64     `json:"id"`
	Revision  int64     `json:"revision"`
	Deleted   bool      `json:"deleted"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
type Location struct {
	ID           int64
	NodeID, Name string
	Main         bool
}
type Field[T any] struct {
	Present bool `json:"present"`
	Value   T    `json:"value"`
}
type PolicyChange struct {
	VolumeBytes       Field[*int64]     `json:"volume_bytes"`
	SpeedKbps         Field[*int64]     `json:"speed_kbps"`
	MaxConnections    Field[*int64]     `json:"max_connections"`
	ConnectionMode    Field[string]     `json:"connection_mode"`
	OpenVPNEnabled    Field[bool]       `json:"openvpn_enabled"`
	WireGuardEnabled  Field[bool]       `json:"wireguard_enabled"`
	AnyConnectEnabled Field[bool]       `json:"anyconnect_enabled"`
	L2TPEnabled       Field[bool]       `json:"l2tp_enabled"`
	ExpiryType        Field[string]     `json:"expiry_type"`
	ExpiryDays        Field[*int64]     `json:"expiry_days"`
	ExpiryAt          Field[*time.Time] `json:"expiry_at"`
}
type Change struct {
	OperationID string          `json:"operation_id"`
	Username    Field[string]   `json:"username"`
	Note        Field[*string]  `json:"note"`
	Tags        Field[[]string] `json:"tags"`
	Active      Field[bool]     `json:"active"`
	NodeIDs     Field[[]string] `json:"node_ids"`
	Policy      PolicyChange    `json:"policy"`
	Credentials []string        `json:"credentials,omitempty"`
}
type Plan struct {
	Before         *Account
	After          Account
	Added, Removed []string
	Replay         bool
}
type Filter struct {
	Limit, Offset              int
	Search                     string
	Status, Protocols, NodeIDs []string
	OwnerID                    int64
	OnlineIDs                  []int64
}
type Page struct {
	Items         []Account
	Total         int64
	Limit, Offset int
	OwnerLabels   map[int64]string
}
type Store struct{ pool *pgxpool.Pool }

func NewStore(pool *pgxpool.Pool) (*Store, error) {
	if pool == nil {
		return nil, ErrInvalid
	}
	return &Store{pool}, nil
}
func (s *Store) valid(ctx context.Context) error {
	if s == nil || s.pool == nil || ctx == nil {
		return ErrInvalid
	}
	return ctx.Err()
}
func (s *Store) validTx(ctx context.Context, tx pgx.Tx) error {
	if err := s.valid(ctx); err != nil {
		return err
	}
	if tx == nil || reflect.ValueOf(tx).Kind() == reflect.Pointer && reflect.ValueOf(tx).IsNil() {
		return ErrInvalid
	}
	return nil
}
func dbError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	for _, e := range []error{ErrInvalid, ErrNameTaken, ErrConflict, ErrNotFound, ErrStorage} {
		if errors.Is(err, e) {
			return e
		}
	}
	var p *pgconn.PgError
	if errors.As(err, &p) {
		if p.Code == "23505" {
			if p.ConstraintName == "user_accounts_username_fold" {
				return ErrNameTaken
			}
			return ErrConflict
		}
		if p.Code == "23503" {
			return ErrInvalid
		}
	}
	return ErrStorage
}
func validID(id int64) bool { return id > 0 && id <= maxPublicID }
func validUUID(id string) bool {
	if len(id) != 36 || id == "00000000-0000-0000-0000-000000000000" {
		return false
	}
	for i := range len(id) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if id[i] != '-' {
				return false
			}
			continue
		}
		if !(id[i] >= '0' && id[i] <= '9' || id[i] >= 'a' && id[i] <= 'f') {
			return false
		}
	}
	return true
}
func validText(text string, max int) bool {
	return len(text) <= max*utf8.UTFMax && utf8.ValidString(text) && !strings.ContainsRune(text, 0) && utf8.RuneCountInString(text) <= max
}
func protocolSelected(p Policy) bool {
	return p.WireGuardEnabled || p.OpenVPNEnabled || p.AnyConnectEnabled || p.L2TPEnabled
}

func validUsername(text string) bool {
	if len(text) < 3 || len(text) > 96 {
		return false
	}
	for i := range len(text) {
		c := text[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
func clonePolicy(p Policy) Policy {
	p.VolumeBytes = clonePtr(p.VolumeBytes)
	p.SpeedKbps = clonePtr(p.SpeedKbps)
	p.MaxConnections = clonePtr(p.MaxConnections)
	p.ExpiryDays = clonePtr(p.ExpiryDays)
	p.ExpiryAt = clonePtr(p.ExpiryAt)
	if p.ExpiryAt != nil {
		v := p.ExpiryAt.UTC()
		p.ExpiryAt = &v
	}
	return p
}
func cloneIntent(i Intent) Intent {
	i.Note = clonePtr(i.Note)
	i.Tags = append([]string{}, i.Tags...)
	i.NodeIDs = append([]string{}, i.NodeIDs...)
	i.Policy = clonePolicy(i.Policy)
	return i
}
func cloneAccount(a Account) Account { a.Intent = cloneIntent(a.Intent); return a }
func nodeSet(nodes []string, allowEmpty bool) ([]string, error) {
	if len(nodes) > 100 || !allowEmpty && len(nodes) == 0 {
		return nil, ErrInvalid
	}
	out := append([]string{}, nodes...)
	sort.Strings(out)
	for i, n := range out {
		if !validUUID(n) || i > 0 && n == out[i-1] {
			return nil, ErrInvalid
		}
	}
	return out, nil
}
func validPolicy(p Policy) bool {
	if p.VolumeBytes != nil && *p.VolumeBytes < 0 || p.SpeedKbps != nil && (*p.SpeedKbps < 0 || *p.SpeedKbps > 100000000) || p.MaxConnections != nil && *p.MaxConnections < 1 || p.WireGuardDevices < 1 || p.WireGuardDevices > MaxWireGuardDevices {
		return false
	}
	if p.ConnectionMode != "strict" && p.ConnectionMode != "soft" && p.ConnectionMode != "unlimited" {
		return false
	}
	switch p.ExpiryType {
	case "none":
		return p.ExpiryDays == nil && p.ExpiryAt == nil
	case "fixed":
		return p.ExpiryDays == nil && p.ExpiryAt != nil && p.ExpiryAt.After(time.Unix(0, 0)) && p.ExpiryAt.Year() <= 9999
	case "duration_days", "first_connection":
		return p.ExpiryAt == nil && p.ExpiryDays != nil && *p.ExpiryDays >= 1 && *p.ExpiryDays <= 3650
	default:
		return false
	}
}
func validMetadata(i Intent) bool {
	if !validUUID(i.ResourceID) || !validUsername(i.Username) || !validID(i.OwnerID) || i.Note != nil && !validText(*i.Note, 4000) || len(i.Tags) > 32 || !validPolicy(i.Policy) {
		return false
	}
	total := 0
	for _, tag := range i.Tags {
		total += len(tag)
		if len(tag) > 16384 || total > 16384 || !utf8.ValidString(tag) || strings.ContainsRune(tag, 0) {
			return false
		}
	}
	return true
}
func boundedJSON(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > 16384 {
		return nil, ErrInvalid
	}
	return raw, nil
}
func canonicalIntent(intent Intent) ([]byte, Intent, error) {
	intent.Policy.WireGuardDevices = WireGuardDeviceCount(intent.Policy)
	if !validMetadata(intent) || intent.Policy.MaxConnections != nil && *intent.Policy.MaxConnections > MaxSimultaneousConnections {
		return nil, Intent{}, ErrInvalid
	}
	nodes, err := nodeSet(intent.NodeIDs, false)
	if err != nil {
		return nil, Intent{}, ErrInvalid
	}
	i := cloneIntent(intent)
	if !validMetadata(i) {
		return nil, Intent{}, ErrInvalid
	}
	i.NodeIDs = nodes
	if !protocolSelected(i.Policy) {
		return nil, Intent{}, ErrInvalid
	}
	raw, err := boundedJSON(i)
	if err != nil {
		return nil, Intent{}, err
	}
	effective := cloneIntent(i)
	if effective.Policy.VolumeBytes != nil && *effective.Policy.VolumeBytes == 0 {
		effective.Policy.VolumeBytes = nil
	}
	return raw, effective, nil
}
func strictDecode(raw []byte, out any) error {
	if len(raw) == 0 || len(raw) > 65536 || !utf8.Valid(raw) {
		return ErrStorage
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return ErrStorage
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrStorage
	}
	return nil
}

func (s *Store) RegisterLocationTx(ctx context.Context, tx pgx.Tx, l Location) error {
	if err := s.validTx(ctx, tx); err != nil {
		return err
	}
	if !validID(l.ID) || !validUUID(l.NodeID) || (l.ID == 1) != l.Main || l.Name == "" || len(l.Name) > 16384 || !validText(l.Name, 16384) {
		return ErrInvalid
	}
	read := func() (Location, error) {
		var found Location
		err := tx.QueryRow(ctx, `SELECT id,node_id::text,name,is_main FROM user_locations WHERE id=$1 OR node_id=$2`, l.ID, l.NodeID).Scan(&found.ID, &found.NodeID, &found.Name, &found.Main)
		return found, err
	}
	old, err := read()
	if err == nil {
		if old == l {
			return nil
		}
		return ErrConflict
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return dbError(ctx, err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO user_locations(id,node_id,name,is_main) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, l.ID, l.NodeID, l.Name, l.Main); err != nil {
		return dbError(ctx, err)
	}
	old, err = read()
	if err != nil {
		return dbError(ctx, err)
	}
	if old != l {
		return ErrConflict
	}
	return nil
}
func scanLocation(row pgx.Row) (Location, error) {
	var l Location
	err := row.Scan(&l.ID, &l.NodeID, &l.Name, &l.Main)
	if err != nil {
		return Location{}, err
	}
	if !validID(l.ID) || !validUUID(l.NodeID) || (l.ID == 1) != l.Main || l.Name == "" || len(l.Name) > 16384 || !validText(l.Name, 16384) {
		return Location{}, ErrStorage
	}
	return l, nil
}
func (s *Store) GetLocation(ctx context.Context, id int64) (Location, error) {
	if err := s.valid(ctx); err != nil {
		return Location{}, err
	}
	if !validID(id) {
		return Location{}, ErrInvalid
	}
	l, err := scanLocation(s.pool.QueryRow(ctx, `SELECT id,node_id::text,name,is_main FROM user_locations WHERE id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Location{}, ErrNotFound
	}
	return l, dbError(ctx, err)
}
func (s *Store) ListLocations(ctx context.Context, limit, offset int) ([]Location, error) {
	if err := s.valid(ctx); err != nil {
		return nil, err
	}
	if limit < 1 || limit > 200 || offset < 0 || offset > 1000000 {
		return nil, ErrInvalid
	}
	rows, err := s.pool.Query(ctx, `SELECT id,node_id::text,name,is_main FROM user_locations ORDER BY id LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, dbError(ctx, err)
	}
	defer rows.Close()
	out := []Location{}
	for rows.Next() {
		l, err := scanLocation(rows)
		if err != nil {
			return nil, dbError(ctx, err)
		}
		out = append(out, l)
	}
	return out, dbError(ctx, rows.Err())
}

const accountJSON = `jsonb_build_object('id',u.id,'resource_id',u.resource_id::text,'username',u.username,'owner_id',u.owner_id,'note',u.note,'tags',u.tags,'policy',u.policy,'active',u.active,'deleted',u.deleted,'revision',u.revision,'created_at',u.created_at,'updated_at',u.updated_at,'node_ids',COALESCE((SELECT jsonb_agg(a.node_id::text ORDER BY a.node_id) FROM user_assignments a WHERE a.resource_id=u.resource_id AND a.desired),'[]'::jsonb))`

type queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func decodeAccount(raw []byte) (Account, error) {
	var a Account
	decodeErr := strictDecode(raw, &a)
	if decodeErr == nil {
		a.Policy.WireGuardDevices = WireGuardDeviceCount(a.Policy)
	}
	if decodeErr != nil || !validID(a.ID) || a.Revision <= 0 || !validMetadata(a.Intent) || a.Policy.VolumeBytes != nil && *a.Policy.VolumeBytes == 0 || a.Deleted && a.Active || a.CreatedAt.IsZero() || a.UpdatedAt.IsZero() {
		return Account{}, ErrStorage
	}
	nodes, err := nodeSet(a.NodeIDs, a.Deleted || !a.Active)
	if err != nil || a.Deleted && len(nodes) != 0 {
		return Account{}, ErrStorage
	}
	a.NodeIDs = nodes
	a.CreatedAt = a.CreatedAt.UTC()
	a.UpdatedAt = a.UpdatedAt.UTC()
	a.Intent = cloneIntent(a.Intent)
	return a, nil
}
func getAccount(ctx context.Context, q queryer, id int64, lock bool) (Account, error) {
	if lock {

		var locked int64
		err := q.QueryRow(ctx, `SELECT id FROM user_accounts WHERE id=$1 FOR UPDATE`, id).Scan(&locked)
		if errors.Is(err, pgx.ErrNoRows) {
			return Account{}, ErrNotFound
		}
		if err != nil {
			return Account{}, err
		}
	}
	var raw []byte
	err := q.QueryRow(ctx, `SELECT `+accountJSON+` FROM user_accounts u WHERE u.id=$1`, id).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return Account{}, ErrNotFound
	}
	if err != nil {
		return Account{}, err
	}
	return decodeAccount(raw)
}
func getResource(ctx context.Context, q queryer, resource string) (Account, error) {
	var raw []byte
	err := q.QueryRow(ctx, `SELECT `+accountJSON+` FROM user_accounts u WHERE u.resource_id=$1`, resource).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return Account{}, ErrNotFound
	}
	if err != nil {
		return Account{}, err
	}
	return decodeAccount(raw)
}
func (s *Store) Get(ctx context.Context, id int64) (Account, error) {
	if err := s.valid(ctx); err != nil {
		return Account{}, err
	}
	if !validID(id) {
		return Account{}, ErrInvalid
	}
	a, err := getAccount(ctx, s.pool, id, false)
	if err != nil {
		return Account{}, dbError(ctx, err)
	}
	return a, nil
}
func knownNodes(ctx context.Context, tx pgx.Tx, nodes []string) error {
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM user_locations WHERE node_id=ANY($1::uuid[])`, nodes).Scan(&count); err != nil {
		return err
	}
	if count != len(nodes) {
		return ErrNotFound
	}
	return nil
}
func setAssignments(ctx context.Context, tx pgx.Tx, resource string, nodes []string) error {
	if _, err := tx.Exec(ctx, `UPDATE user_assignments SET desired=false WHERE resource_id=$1 AND desired AND NOT(node_id=ANY($2::uuid[]))`, resource, nodes); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO user_assignments(resource_id,node_id,desired) SELECT $1,n,true FROM unnest($2::uuid[]) n ON CONFLICT(resource_id,node_id) DO UPDATE SET desired=true WHERE NOT user_assignments.desired`, resource, nodes)
	return err
}
func replayPlan(a Account) Plan {
	before := cloneAccount(a)
	return Plan{Before: &before, After: cloneAccount(a), Added: []string{}, Removed: []string{}, Replay: true}
}
func difference(before, after []string) ([]string, []string) {
	old, next := map[string]bool{}, map[string]bool{}
	for _, n := range before {
		old[n] = true
	}
	for _, n := range after {
		next[n] = true
	}
	added, removed := []string{}, []string{}
	for _, n := range after {
		if !old[n] {
			added = append(added, n)
		}
	}
	for _, n := range before {
		if !next[n] {
			removed = append(removed, n)
		}
	}
	return added, removed
}
func resultPlan(before Account, after Account) Plan {
	added, removed := difference(before.NodeIDs, after.NodeIDs)
	b := cloneAccount(before)
	return Plan{Before: &b, After: cloneAccount(after), Added: added, Removed: removed}
}

func createReplay(ctx context.Context, tx pgx.Tx, a Account, wanted []byte) (Plan, error) {
	var raw, digest []byte
	if err := tx.QueryRow(ctx, `SELECT create_input,create_digest FROM user_accounts WHERE id=$1`, a.ID).Scan(&raw, &digest); err != nil {
		return Plan{}, err
	}
	sum := sha256.Sum256(raw)
	var original Intent
	if len(digest) != 32 || !bytes.Equal(sum[:], digest) || strictDecode(raw, &original) != nil {
		return Plan{}, ErrStorage
	}
	canonical, _, err := canonicalIntent(original)
	if err != nil || !bytes.Equal(raw, canonical) || original.ResourceID != a.ResourceID || original.OwnerID != a.OwnerID {
		return Plan{}, ErrStorage
	}
	if !bytes.Equal(raw, wanted) {
		return Plan{}, ErrConflict
	}
	return replayPlan(a), nil
}

func (s *Store) CreateTx(ctx context.Context, tx pgx.Tx, intent Intent) (Plan, error) {
	if err := s.validTx(ctx, tx); err != nil {
		return Plan{}, err
	}
	raw, effective, err := canonicalIntent(intent)
	if err != nil {
		return Plan{}, ErrInvalid
	}
	old, err := getResource(ctx, tx, effective.ResourceID)
	if err == nil {
		p, err := createReplay(ctx, tx, old, raw)
		return p, dbError(ctx, err)
	}
	if !errors.Is(err, ErrNotFound) {
		return Plan{}, dbError(ctx, err)
	}
	if err = knownNodes(ctx, tx, effective.NodeIDs); err != nil {
		return Plan{}, dbError(ctx, err)
	}
	policy, err := boundedJSON(effective.Policy)
	if err != nil {
		return Plan{}, err
	}
	digest := sha256.Sum256(raw)
	var adminName bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity_admins WHERE username=$1) AND NOT EXISTS(SELECT 1 FROM user_accounts WHERE resource_id=$2)`, effective.Username, effective.ResourceID).Scan(&adminName); err != nil {
		return Plan{}, dbError(ctx, err)
	}
	if adminName {
		return Plan{}, ErrNameTaken
	}
	var id int64
	insert, err := tx.Begin(ctx)
	if err != nil {
		return Plan{}, dbError(ctx, err)
	}
	err = insert.QueryRow(ctx, `INSERT INTO user_accounts(resource_id,username,owner_id,note,tags,policy,active,deleted,revision,create_input,create_digest) VALUES($1,$2,$3,$4,$5,$6,$7,false,1,$8,$9) ON CONFLICT(resource_id) DO NOTHING RETURNING id`, effective.ResourceID, effective.Username, effective.OwnerID, effective.Note, effective.Tags, policy, effective.Active, raw, digest[:]).Scan(&id)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		if rollbackErr := insert.Rollback(ctx); rollbackErr != nil {
			return Plan{}, dbError(ctx, rollbackErr)
		}
		if dbError(ctx, err) == ErrNameTaken {
			if old, lookupErr := getResource(ctx, tx, effective.ResourceID); lookupErr == nil {
				p, replayErr := createReplay(ctx, tx, old, raw)
				return p, dbError(ctx, replayErr)
			}
		}
		return Plan{}, dbError(ctx, err)
	}
	if commitErr := insert.Commit(ctx); commitErr != nil {
		return Plan{}, dbError(ctx, commitErr)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		old, err = getResource(ctx, tx, effective.ResourceID)
		if err != nil {
			return Plan{}, dbError(ctx, err)
		}
		p, err := createReplay(ctx, tx, old, raw)
		return p, dbError(ctx, err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO remote_usage_baselines(user_id, node_id, upload_bytes, download_bytes)
SELECT $1::uuid, node_id, upload_bytes, download_bytes FROM remote_usage WHERE username=$2
ON CONFLICT (user_id, node_id) DO NOTHING`, effective.ResourceID, effective.Username); err != nil {
		return Plan{}, dbError(ctx, err)
	}
	if err = setAssignments(ctx, tx, effective.ResourceID, effective.NodeIDs); err != nil {
		return Plan{}, dbError(ctx, err)
	}
	after, err := getAccount(ctx, tx, id, false)
	if err != nil {
		return Plan{}, dbError(ctx, err)
	}
	return Plan{After: after, Added: append([]string{}, after.NodeIDs...), Removed: []string{}}, nil
}

func zeroAbsent[T any](field *Field[T]) {
	if !field.Present {
		var zero T
		field.Value = zero
	}
}
func canonicalChange(c Change) (Change, error) {
	if !validUUID(c.OperationID) {
		return Change{}, ErrInvalid
	}
	zeroAbsent(&c.Username)
	zeroAbsent(&c.Note)
	zeroAbsent(&c.Tags)
	zeroAbsent(&c.Active)
	zeroAbsent(&c.NodeIDs)
	p := &c.Policy
	zeroAbsent(&p.VolumeBytes)
	zeroAbsent(&p.SpeedKbps)
	zeroAbsent(&p.MaxConnections)
	zeroAbsent(&p.ConnectionMode)
	zeroAbsent(&p.OpenVPNEnabled)
	zeroAbsent(&p.WireGuardEnabled)
	zeroAbsent(&p.AnyConnectEnabled)
	zeroAbsent(&p.L2TPEnabled)
	zeroAbsent(&p.ExpiryType)
	zeroAbsent(&p.ExpiryDays)
	zeroAbsent(&p.ExpiryAt)
	if c.Username.Present && !validUsername(c.Username.Value) || c.Note.Present && c.Note.Value != nil && !validText(*c.Note.Value, 4000) || c.Tags.Present && len(c.Tags.Value) > 32 {
		return Change{}, ErrInvalid
	}
	if c.Note.Present {
		c.Note.Value = clonePtr(c.Note.Value)
	}
	if c.Tags.Present {
		c.Tags.Value = append([]string{}, c.Tags.Value...)
		total := 0
		for _, tag := range c.Tags.Value {
			total += len(tag)
			if len(tag) > 16384 || total > 16384 || !utf8.ValidString(tag) || strings.ContainsRune(tag, 0) {
				return Change{}, ErrInvalid
			}
		}
	}
	if c.NodeIDs.Present {
		nodes, err := nodeSet(c.NodeIDs.Value, false)
		if err != nil {
			return Change{}, err
		}
		c.NodeIDs.Value = nodes
	}
	p.VolumeBytes.Value = clonePtr(p.VolumeBytes.Value)
	p.SpeedKbps.Value = clonePtr(p.SpeedKbps.Value)
	p.MaxConnections.Value = clonePtr(p.MaxConnections.Value)
	p.ExpiryDays.Value = clonePtr(p.ExpiryDays.Value)
	p.ExpiryAt.Value = clonePtr(p.ExpiryAt.Value)
	if p.ExpiryAt.Value != nil {
		t := p.ExpiryAt.Value.UTC()
		p.ExpiryAt.Value = &t
		if !t.After(time.Unix(0, 0)) || t.Year() > 9999 {
			return Change{}, ErrInvalid
		}
	}
	if p.VolumeBytes.Present && p.VolumeBytes.Value != nil && *p.VolumeBytes.Value < 0 || p.SpeedKbps.Present && p.SpeedKbps.Value != nil && (*p.SpeedKbps.Value < 0 || *p.SpeedKbps.Value > 100000000) || p.MaxConnections.Present && p.MaxConnections.Value != nil && (*p.MaxConnections.Value < 1 || *p.MaxConnections.Value > MaxSimultaneousConnections) {
		return Change{}, ErrInvalid
	}
	if p.ConnectionMode.Present && p.ConnectionMode.Value != "strict" && p.ConnectionMode.Value != "soft" && p.ConnectionMode.Value != "unlimited" || p.ExpiryType.Present && p.ExpiryType.Value != "none" && p.ExpiryType.Value != "fixed" && p.ExpiryType.Value != "duration_days" && p.ExpiryType.Value != "first_connection" || p.ExpiryDays.Present && p.ExpiryDays.Value != nil && (*p.ExpiryDays.Value < 1 || *p.ExpiryDays.Value > 3650) {
		return Change{}, ErrInvalid
	}
	if len(c.Credentials) > 0 {
		set := map[string]bool{}
		for _, name := range c.Credentials {
			if name != "anyconnect" && name != "l2tp" && name != "openvpn" || set[name] {
				return Change{}, ErrInvalid
			}
			set[name] = true
		}
		c.Credentials = make([]string, 0, len(set))
		for name := range set {
			c.Credentials = append(c.Credentials, name)
		}
		sort.Strings(c.Credentials)
	} else {
		c.Credentials = nil
	}
	any := len(c.Credentials) > 0 || c.Username.Present || c.Note.Present || c.Tags.Present || c.Active.Present || c.NodeIDs.Present || p.VolumeBytes.Present || p.SpeedKbps.Present || p.MaxConnections.Present || p.ConnectionMode.Present || p.OpenVPNEnabled.Present || p.WireGuardEnabled.Present || p.AnyConnectEnabled.Present || p.L2TPEnabled.Present || p.ExpiryType.Present || p.ExpiryDays.Present || p.ExpiryAt.Present
	if !any {
		return Change{}, ErrInvalid
	}
	return c, nil
}
func applyChange(before Account, c Change) (Intent, error) {
	i := cloneIntent(before.Intent)
	if c.Username.Present {
		i.Username = c.Username.Value
	}
	if c.Note.Present {
		i.Note = clonePtr(c.Note.Value)
	}
	if c.Tags.Present {
		i.Tags = append([]string{}, c.Tags.Value...)
	}
	if c.Active.Present {
		i.Active = c.Active.Value
		if !c.Active.Value {
			i.Policy.QuotaSuspended = false
		}
	}
	if c.NodeIDs.Present {
		i.NodeIDs = append([]string{}, c.NodeIDs.Value...)
	}
	p := &i.Policy
	change := c.Policy
	if change.VolumeBytes.Present {
		p.VolumeBytes = clonePtr(change.VolumeBytes.Value)
	}
	if change.SpeedKbps.Present {
		p.SpeedKbps = clonePtr(change.SpeedKbps.Value)
	}
	if change.MaxConnections.Present {
		p.MaxConnections = clonePtr(change.MaxConnections.Value)
	}
	if change.ConnectionMode.Present {
		p.ConnectionMode = change.ConnectionMode.Value
	}
	if change.OpenVPNEnabled.Present {
		p.OpenVPNEnabled = change.OpenVPNEnabled.Value
	}
	if change.WireGuardEnabled.Present {
		p.WireGuardEnabled = change.WireGuardEnabled.Value
	}
	if change.AnyConnectEnabled.Present {
		p.AnyConnectEnabled = change.AnyConnectEnabled.Value
	}
	if change.L2TPEnabled.Present {
		p.L2TPEnabled = change.L2TPEnabled.Value
	}
	if change.ExpiryType.Present {
		p.ExpiryType = change.ExpiryType.Value
		// Omitted fields from the former mode must not invalidate a PATCH.
		// Explicit fields still go through the policy validator below.
		if !change.ExpiryDays.Present && (p.ExpiryType == "fixed" || p.ExpiryType == "none") {
			p.ExpiryDays = nil
		}
		if !change.ExpiryAt.Present && p.ExpiryType != "fixed" {
			p.ExpiryAt = nil
		}
	}
	if change.ExpiryDays.Present {
		p.ExpiryDays = clonePtr(change.ExpiryDays.Value)
	}
	if change.ExpiryAt.Present {
		p.ExpiryAt = clonePtr(change.ExpiryAt.Value)
	}
	_, effective, err := canonicalIntent(i)
	return effective, err
}

type operation struct {
	OperationID      string  `json:"operation_id"`
	UserID           int64   `json:"user_id"`
	ExpectedRevision int64   `json:"expected_revision"`
	Kind             string  `json:"kind"`
	Change           *Change `json:"change"`
}

func operationBytes(id, revision int64, kind, opID string, change *Change) ([]byte, error) {
	return boundedJSON(operation{opID, id, revision, kind, change})
}
func operationReplay(ctx context.Context, tx pgx.Tx, id, revision int64, kind, opID string, wanted []byte) (Plan, bool, error) {
	var stored operation
	var user, expected int64
	var storedKind string
	var raw, digest []byte
	err := tx.QueryRow(ctx, `SELECT user_id,expected_revision,kind,request_json,request_digest FROM user_operations WHERE operation_id=$1`, opID).Scan(&user, &expected, &storedKind, &raw, &digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return Plan{}, false, nil
	}
	if err != nil {
		return Plan{}, false, err
	}
	sum := sha256.Sum256(raw)
	if len(digest) != 32 || !bytes.Equal(sum[:], digest) || strictDecode(raw, &stored) != nil || !validID(user) || expected < 1 || stored.OperationID != opID || stored.UserID != user || stored.ExpectedRevision != expected || stored.Kind != storedKind {
		return Plan{}, true, ErrStorage
	}
	var canonical []byte
	if stored.Kind == "change" && stored.Change != nil {
		c, err := canonicalChange(*stored.Change)
		if err != nil || c.OperationID != opID {
			return Plan{}, true, ErrStorage
		}
		canonical, err = operationBytes(user, expected, storedKind, opID, &c)
		if err != nil {
			return Plan{}, true, ErrStorage
		}
	} else if stored.Kind == "delete" && stored.Change == nil {
		canonical, err = operationBytes(user, expected, storedKind, opID, nil)
		if err != nil {
			return Plan{}, true, ErrStorage
		}
	} else {
		return Plan{}, true, ErrStorage
	}
	if !bytes.Equal(raw, canonical) {
		return Plan{}, true, ErrStorage
	}
	if user != id || expected != revision || storedKind != kind || !bytes.Equal(raw, wanted) {
		return Plan{}, true, ErrConflict
	}
	a, err := getAccount(ctx, tx, id, false)
	if err != nil {
		return Plan{}, true, err
	}
	return replayPlan(a), true, nil
}
func recordOperation(ctx context.Context, tx pgx.Tx, id, revision int64, kind, opID string, raw []byte) error {
	digest := sha256.Sum256(raw)
	_, err := tx.Exec(ctx, `INSERT INTO user_operations(operation_id,user_id,expected_revision,kind,request_json,request_digest) VALUES($1,$2,$3,$4,$5,$6)`, opID, id, revision, kind, raw, digest[:])
	return err
}
func (s *Store) ChangeTx(ctx context.Context, tx pgx.Tx, id, expectedRevision int64, change Change) (Plan, error) {
	if err := s.validTx(ctx, tx); err != nil {
		return Plan{}, err
	}
	if !validID(id) || expectedRevision < 1 {
		return Plan{}, ErrInvalid
	}
	c, err := canonicalChange(change)
	if err != nil {
		return Plan{}, ErrInvalid
	}
	raw, err := operationBytes(id, expectedRevision, "change", c.OperationID, &c)
	if err != nil {
		return Plan{}, err
	}
	if p, found, err := operationReplay(ctx, tx, id, expectedRevision, "change", c.OperationID, raw); found || err != nil {
		return p, dbError(ctx, err)
	}
	before, err := getAccount(ctx, tx, id, true)
	if err != nil {
		return Plan{}, dbError(ctx, err)
	}
	if p, found, err := operationReplay(ctx, tx, id, expectedRevision, "change", c.OperationID, raw); found || err != nil {
		return p, dbError(ctx, err)
	}
	if before.Deleted || before.Revision != expectedRevision || before.Revision == math.MaxInt64 {
		return Plan{}, ErrConflict
	}
	effective, err := applyChange(before, c)
	if err != nil {
		return Plan{}, ErrInvalid
	}
	if err = knownNodes(ctx, tx, effective.NodeIDs); err != nil {
		return Plan{}, dbError(ctx, err)
	}
	policy, err := boundedJSON(effective.Policy)
	if err != nil {
		return Plan{}, err
	}
	if effective.Username != before.Username {
		var adminName bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity_admins WHERE username=$1)`, effective.Username).Scan(&adminName); err != nil {
			return Plan{}, dbError(ctx, err)
		}
		if adminName {
			return Plan{}, ErrNameTaken
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE user_accounts SET username=$1,note=$2,tags=$3,policy=$4,active=$5,revision=revision+1,updated_at=clock_timestamp() WHERE id=$6 AND revision=$7`, effective.Username, effective.Note, effective.Tags, policy, effective.Active, id, expectedRevision); err != nil {
		return Plan{}, dbError(ctx, err)
	}
	if err = setAssignments(ctx, tx, effective.ResourceID, effective.NodeIDs); err != nil {
		return Plan{}, dbError(ctx, err)
	}
	if err = recordOperation(ctx, tx, id, expectedRevision, "change", c.OperationID, raw); err != nil {
		return Plan{}, dbError(ctx, err)
	}
	after, err := getAccount(ctx, tx, id, false)
	if err != nil {
		return Plan{}, dbError(ctx, err)
	}
	return resultPlan(before, after), nil
}
func (s *Store) DeleteTx(ctx context.Context, tx pgx.Tx, id, expectedRevision int64, operationID string) (Plan, error) {
	if err := s.validTx(ctx, tx); err != nil {
		return Plan{}, err
	}
	if !validID(id) || expectedRevision < 1 || !validUUID(operationID) {
		return Plan{}, ErrInvalid
	}
	raw, err := operationBytes(id, expectedRevision, "delete", operationID, nil)
	if err != nil {
		return Plan{}, err
	}
	if p, found, err := operationReplay(ctx, tx, id, expectedRevision, "delete", operationID, raw); found || err != nil {
		return p, dbError(ctx, err)
	}
	before, err := getAccount(ctx, tx, id, true)
	if err != nil {
		return Plan{}, dbError(ctx, err)
	}
	if p, found, err := operationReplay(ctx, tx, id, expectedRevision, "delete", operationID, raw); found || err != nil {
		return p, dbError(ctx, err)
	}
	if before.Deleted || before.Revision != expectedRevision || before.Revision == math.MaxInt64 {
		return Plan{}, ErrConflict
	}
	if _, err = tx.Exec(ctx, `UPDATE user_accounts SET active=false,deleted=true,erase_pending=true,revision=revision+1,updated_at=clock_timestamp() WHERE id=$1 AND revision=$2`, id, expectedRevision); err != nil {
		return Plan{}, dbError(ctx, err)
	}
	if _, err = tx.Exec(ctx, `UPDATE user_assignments SET desired=false WHERE resource_id=$1 AND desired`, before.ResourceID); err != nil {
		return Plan{}, dbError(ctx, err)
	}
	if err = recordOperation(ctx, tx, id, expectedRevision, "delete", operationID, raw); err != nil {
		return Plan{}, dbError(ctx, err)
	}
	after, err := getAccount(ctx, tx, id, false)
	if err != nil {
		return Plan{}, dbError(ctx, err)
	}
	return resultPlan(before, after), nil
}

func (s *Store) EraseReady(ctx context.Context) error {
	if err := s.valid(ctx); err != nil {
		return err
	}
	eraseMu.Lock()
	after := eraseCursor
	eraseMu.Unlock()
	rows, err := s.pool.Query(ctx, `SELECT u.id FROM user_accounts u WHERE u.erase_pending AND NOT u.local_revoke_pending AND u.id > $1 AND NOT EXISTS (
  SELECT 1 FROM node_commands c
  WHERE c.acked_at IS NULL AND c.kind='drop'
  AND (c.payload->>'resource_id'=u.resource_id::text OR c.payload->>'username'=u.username)
) ORDER BY u.id LIMIT 32`, after)
	if err != nil {
		return dbError(ctx, err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return dbError(ctx, err)
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return dbError(ctx, err)
	}
	next := int64(0)
	if len(ids) == 32 {
		next = ids[len(ids)-1]
	}
	eraseMu.Lock()
	eraseCursor = next
	eraseMu.Unlock()
	for _, id := range ids {
		var resource string
		var done bool
		err = s.pool.QueryRow(ctx, `SELECT resource_id::text FROM user_accounts WHERE id=$1 AND erase_pending`, id).Scan(&resource)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return dbError(ctx, err)
		}
		if _, err = s.pool.Exec(ctx, `INSERT INTO user_create_tombstones(operation_id, resource_id) VALUES($1::uuid, $1::uuid) ON CONFLICT (operation_id) DO NOTHING`, resource); err != nil {
			return dbError(ctx, err)
		}
		if err = s.pool.QueryRow(ctx, `SELECT apadana_erase_user($1)`, id).Scan(&done); err != nil {
			return dbError(ctx, err)
		}
		if !done {
			if _, err = s.pool.Exec(ctx, `DELETE FROM user_create_tombstones WHERE operation_id=$1::uuid`, resource); err != nil {
				return dbError(ctx, err)
			}
		}
	}
	return nil
}

var (
	eraseMu     sync.Mutex
	eraseCursor int64
)

func normalizedFilter(f Filter) (Filter, error) {
	if f.Limit < 1 || f.Limit > 200 || f.Offset < 0 || f.Offset > 1000000 || f.OwnerID < 0 || !validText(f.Search, 96) || len(f.Status) > 4 || len(f.Protocols) > 4 {
		return Filter{}, ErrInvalid
	}
	for _, item := range f.Status {
		if item != "active" && item != "disabled" && item != "deleted" && item != "expired" {
			return Filter{}, ErrInvalid
		}
	}
	for _, item := range f.Protocols {
		if item != "openvpn" && item != "wireguard" && item != "anyconnect" && item != "l2tp" {
			return Filter{}, ErrInvalid
		}
	}
	nodes, err := nodeSet(f.NodeIDs, true)
	if err != nil {
		return Filter{}, err
	}
	f.NodeIDs = nodes
	f.Status = append([]string{}, f.Status...)
	f.Protocols = append([]string{}, f.Protocols...)
	return f, nil
}

const firstUseNodeSQL = `NULLIF(NULLIF(u.policy->>'node_first_unix','')::bigint,0)`
const FirstUseWithMeterSQL = `COALESCE(LEAST(` + firstUseNodeSQL + `,NULLIF(m.first_observed_unix,0)),0)`
const firstUseSQL = `COALESCE(LEAST(` + firstUseNodeSQL + `,NULLIF((SELECT m.first_observed_unix FROM wireguard_user_meters m WHERE m.user_id=u.resource_id),0)),0)`

func FirstUseUnix(a, b int64) int64 {
	if a > 0 && (b <= 0 || a < b) {
		return a
	}
	return max(b, 0)
}

const AccountDeadlineSQL = `CASE
 WHEN u.policy->>'expiry_type'='first_connection' AND (u.policy->>'expiry_days') ~ '^[0-9]{1,4}$'
  THEN CASE WHEN ` + firstUseSQL + ` > 0 THEN ` + firstUseSQL + ` + (u.policy->>'expiry_days')::bigint * 86400 ELSE 0 END
 WHEN u.policy->>'expiry_type'='fixed' AND (u.policy->>'expiry_at') IS NOT NULL THEN EXTRACT(EPOCH FROM (u.policy->>'expiry_at')::timestamptz)::bigint
 ELSE COALESCE((SELECT i.deadline_unix FROM wireguard_user_policy_intents i WHERE i.user_id=u.resource_id),0)
END`

const timeExpiredSQL = `(` + AccountDeadlineSQL + `) BETWEEN 1 AND EXTRACT(EPOCH FROM clock_timestamp())::bigint`

const filterSQL = ` FROM user_accounts u WHERE ($1::text='' OR strpos(lower(u.username COLLATE "C"),lower($1::text COLLATE "C"))>0) AND ((cardinality($2::text[])=0 AND NOT u.deleted) OR ('active'=ANY($2::text[]) AND u.active AND NOT u.deleted AND NOT (` + timeExpiredSQL + `)) OR ('disabled'=ANY($2::text[]) AND NOT u.active AND NOT u.deleted) OR ('deleted'=ANY($2::text[]) AND u.deleted) OR ('expired'=ANY($2::text[]) AND NOT u.deleted AND (` + timeExpiredSQL + `))) AND (cardinality($3::text[])=0 OR ('openvpn'=ANY($3::text[]) AND (u.policy->>'openvpn_enabled')::boolean) OR ('wireguard'=ANY($3::text[]) AND (u.policy->>'wireguard_enabled')::boolean) OR ('anyconnect'=ANY($3::text[]) AND (u.policy->>'anyconnect_enabled')::boolean) OR ('l2tp'=ANY($3::text[]) AND (u.policy->>'l2tp_enabled')::boolean)) AND (cardinality($4::uuid[])=0 OR EXISTS(SELECT 1 FROM user_assignments a WHERE a.resource_id=u.resource_id AND a.desired AND a.node_id=ANY($4::uuid[]))) AND ($7::bigint=0 OR u.owner_id=$7) AND ($8::bigint[] IS NULL OR u.id=ANY($8))`

func (s *Store) List(ctx context.Context, filter Filter) (Page, error) {
	if err := s.valid(ctx); err != nil {
		return Page{}, err
	}
	f, err := normalizedFilter(filter)
	if err != nil {
		return Page{}, ErrInvalid
	}
	sql := `WITH filtered AS MATERIALIZED (SELECT u.*` + filterSQL + `),paged AS (SELECT * FROM filtered ORDER BY id LIMIT $5 OFFSET $6) SELECT (SELECT count(*) FROM filtered),COALESCE((SELECT jsonb_agg(` + accountJSON + ` ORDER BY u.id) FROM paged u),'[]'::jsonb)`
	var total int64
	var raw []byte
	if err = s.pool.QueryRow(ctx, sql, f.Search, f.Status, f.Protocols, f.NodeIDs, f.Limit, f.Offset, f.OwnerID, f.OnlineIDs).Scan(&total, &raw); err != nil {
		return Page{}, dbError(ctx, err)
	}
	if total < 0 || len(raw) > 16*1024*1024 {
		return Page{}, ErrStorage
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil || len(items) > f.Limit {
		return Page{}, ErrStorage
	}
	out := Page{Items: []Account{}, Total: total, Limit: f.Limit, Offset: f.Offset}
	for _, item := range items {
		a, err := decodeAccount(item)
		if err != nil {
			return Page{}, ErrStorage
		}
		out.Items = append(out.Items, a)
	}
	return out, nil
}
