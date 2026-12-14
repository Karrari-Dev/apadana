package apikey

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"apadana.local/apadana/internal/panel/identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

type Key struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	Prefix      string     `json:"prefix"`
	Scopes      []string   `json:"scopes"`
	Limit       int        `json:"rate_limit_per_minute"`
	Expires     *time.Time `json:"expires_at"`
	LastUsed    *time.Time `json:"last_used_at"`
	Created     time.Time  `json:"created_at"`
	RotatedFrom *int64     `json:"rotated_from_id"`
}

type Issued struct {
	Key
	Secret string `json:"key"`
}

type View struct {
	Items     []Key    `json:"items"`
	Grantable []string `json:"grantable_scopes"`
	Active    int      `json:"active_count"`
	Max       int      `json:"max_active"`
}

type Note struct {
	IP, Agent string
}

type Principal struct {
	ID     int64
	Admin  identity.Admin
	Scopes map[string]struct{}
}

type Store struct {
	pool    *pgxpool.Pool
	limiter *limiter
}

func New(pool *pgxpool.Pool) (*Store, error) {
	if pool == nil {
		return nil, ErrInvalid
	}
	return &Store{pool: pool, limiter: newLimiter()}, nil
}

func (s *Store) List(ctx context.Context, owner identity.Admin) (View, error) {
	if err := s.ready(ctx, owner); err != nil {
		return View{}, err
	}
	rows, err := s.pool.Query(ctx, `SELECT id,name,prefix,scopes,rate_limit_per_minute,expires_at,last_used_at,created_at,rotated_from_id FROM api_keys WHERE owner_user_id=$1 AND revoked_at IS NULL ORDER BY id DESC`, owner.ID)
	if err != nil {
		return View{}, stored(ctx, err)
	}
	defer rows.Close()
	items := []Key{}
	for rows.Next() {
		item, err := scanKey(rows)
		if err != nil {
			return View{}, stored(ctx, err)
		}
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		return View{}, stored(ctx, err)
	}
	var active int
	if err = s.pool.QueryRow(ctx, `SELECT count(*) FROM api_keys WHERE owner_user_id=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp())`, owner.ID).Scan(&active); err != nil {
		return View{}, stored(ctx, err)
	}
	return View{Items: items, Grantable: Grantable(owner.Role), Active: active, Max: MaxActive}, nil
}

func (s *Store) Create(ctx context.Context, owner identity.Admin, in Input, note Note) (Issued, error) {
	if err := s.ready(ctx, owner); err != nil || in.Name == "" || len(in.Scopes) == 0 {
		return Issued{}, ErrInvalid
	}
	var issued Issued
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockOwner(ctx, tx, owner); err != nil {
			return err
		}
		active, err := countActive(ctx, tx, owner.ID)
		if err != nil {
			return err
		}
		if active >= MaxActive {
			return ErrCap
		}
		item, secret, err := insertKey(ctx, tx, owner.ID, in, nil)
		if err != nil {
			return err
		}
		if err = writeAudit(ctx, tx, owner.ID, "api_key.create", item.ID, note, map[string]any{"name": item.Name, "scopes": item.Scopes}); err != nil {
			return err
		}
		issued = Issued{Key: item, Secret: secret}
		return nil
	})
	if err != nil {
		return Issued{}, stored(ctx, err)
	}
	return issued, nil
}

func (s *Store) Revoke(ctx context.Context, owner identity.Admin, id int64, note Note) (Key, error) {
	if err := s.ready(ctx, owner); err != nil || id < 1 {
		return Key{}, ErrInvalid
	}
	var item Key
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockOwner(ctx, tx, owner); err != nil {
			return err
		}
		var err error
		item, err = lockKey(ctx, tx, owner.ID, id)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE api_keys SET revoked_at=clock_timestamp() WHERE id=$1 AND owner_user_id=$2 AND revoked_at IS NULL`, id, owner.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrRevoked
		}
		return writeAudit(ctx, tx, owner.ID, "api_key.revoke", id, note, map[string]any{"name": item.Name})
	})
	if err != nil {
		return Key{}, stored(ctx, err)
	}
	return item, nil
}

func (s *Store) Rotate(ctx context.Context, owner identity.Admin, id int64, note Note) (Issued, error) {
	if err := s.ready(ctx, owner); err != nil || id < 1 {
		return Issued{}, ErrInvalid
	}
	var issued Issued
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockOwner(ctx, tx, owner); err != nil {
			return err
		}
		current, err := lockKey(ctx, tx, owner.ID, id)
		if err != nil {
			return err
		}
		kept, err := KeepScopes(owner.Role, current.Scopes)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE api_keys SET revoked_at=clock_timestamp() WHERE id=$1 AND owner_user_id=$2 AND revoked_at IS NULL`, id, owner.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrRevoked
		}
		item, secret, err := insertKey(ctx, tx, owner.ID, Input{Name: current.Name, Scopes: kept, Expires: current.Expires, Limit: current.Limit}, &id)
		if err != nil {
			return err
		}
		if err = writeAudit(ctx, tx, owner.ID, "api_key.rotate", item.ID, note, map[string]any{"name": item.Name, "rotated_from_id": id}); err != nil {
			return err
		}
		issued = Issued{Key: item, Secret: secret}
		return nil
	})
	if err != nil {
		return Issued{}, stored(ctx, err)
	}
	return issued, nil
}

func (s *Store) Authenticate(ctx context.Context, secret string) (Principal, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return Principal{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return Principal{}, err
	}
	sum, ok := digest(secret)
	if !ok {
		return Principal{}, ErrUnauthenticated
	}
	var item keyRow
	var storedDigest string
	err := s.pool.QueryRow(ctx, authSQL, sum).Scan(&item.id, &storedDigest, &item.scopes, &item.limit, &item.expires, &item.enabled, &item.adminID, &item.username, &item.role, &item.epoch, &item.mfa, &item.resellerExpired)
	if errors.Is(err, pgx.ErrNoRows) {
		return Principal{}, ErrUnauthenticated
	}
	if err != nil {
		return Principal{}, stored(ctx, err)
	}
	if !sameDigest(storedDigest, sum) || item.id < 1 || item.adminID < 1 {
		return Principal{}, ErrUnauthenticated
	}
	if !s.limiter.allow(item.id, item.limit, time.Now()) {
		return Principal{}, ErrLimited
	}
	if item.expires != nil && !item.expires.After(time.Now()) {
		return Principal{}, ErrExpired
	}
	if !item.enabled || item.resellerExpired || (item.role != "admin" && item.role != "reseller") {
		return Principal{}, ErrUnauthenticated
	}
	_, _ = s.pool.Exec(ctx, `UPDATE api_keys SET last_used_at=clock_timestamp() WHERE id=$1 AND (last_used_at IS NULL OR last_used_at < clock_timestamp() - interval '60 seconds')`, item.id)
	scopes := scopeSet(item.scopes)
	return Principal{ID: item.id, Admin: identity.Admin{ID: item.adminID, Username: item.username, Role: item.role, Epoch: item.epoch, MFAEnabled: item.mfa}, Scopes: scopes}, nil
}

const authSQL = `SELECT k.id,k.key_digest,k.scopes,k.rate_limit_per_minute,k.expires_at,a.enabled,a.id,a.username,a.role,a.security_epoch,a.mfa_enabled,
(a.role='reseller' AND r.expires_at IS NOT NULL AND r.expires_at<=clock_timestamp())
FROM api_keys k
JOIN identity_admins a ON a.id=k.owner_user_id
LEFT JOIN resellers r ON r.id=a.id
WHERE k.key_digest=$1 AND k.revoked_at IS NULL`

func Load(ctx context.Context, q Queryer, id int64, scope string) (identity.Admin, error) {
	if q == nil || ctx == nil || id < 1 || scope == "" {
		return identity.Admin{}, ErrUnauthenticated
	}
	if err := ctx.Err(); err != nil {
		return identity.Admin{}, err
	}
	var item keyRow
	err := q.QueryRow(ctx, `SELECT k.scopes,a.enabled,a.id,a.username,a.role,a.security_epoch,a.mfa_enabled,
(a.role='reseller' AND r.expires_at IS NOT NULL AND r.expires_at<=clock_timestamp())
FROM api_keys k
JOIN identity_admins a ON a.id=k.owner_user_id
LEFT JOIN resellers r ON r.id=a.id
WHERE k.id=$1 AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at>clock_timestamp())`, id).Scan(&item.scopes, &item.enabled, &item.adminID, &item.username, &item.role, &item.epoch, &item.mfa, &item.resellerExpired)
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.Admin{}, ErrUnauthenticated
	}
	if err != nil {
		return identity.Admin{}, stored(ctx, err)
	}
	if !item.enabled || item.resellerExpired || !Allows(item.role, scopeSet(item.scopes), scope) {
		if !Allows(item.role, scopeSet(item.scopes), scope) && item.enabled && !item.resellerExpired {
			return identity.Admin{}, ErrScope
		}
		return identity.Admin{}, ErrUnauthenticated
	}
	return identity.Admin{ID: item.adminID, Username: item.username, Role: item.role, Epoch: item.epoch, MFAEnabled: item.mfa}, nil
}

type keyRow struct {
	id, adminID, epoch int64
	limit              int
	scopes             []string
	expires            *time.Time
	enabled, mfa       bool
	resellerExpired    bool
	username, role     string
}

func (s *Store) ready(ctx context.Context, owner identity.Admin) error {
	if s == nil || s.pool == nil || ctx == nil || owner.ID < 1 || (owner.Role != "admin" && owner.Role != "reseller") {
		return ErrInvalid
	}
	return ctx.Err()
}

func lockOwner(ctx context.Context, tx pgx.Tx, owner identity.Admin) error {
	var role string
	var enabled bool
	err := tx.QueryRow(ctx, `SELECT role,enabled FROM identity_admins WHERE id=$1 FOR UPDATE`, owner.ID).Scan(&role, &enabled)
	if errors.Is(err, pgx.ErrNoRows) || !enabled || role != owner.Role {
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		return ErrUnauthenticated
	}
	return err
}

func countActive(ctx context.Context, tx pgx.Tx, owner int64) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM api_keys WHERE owner_user_id=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp())`, owner).Scan(&n)
	return n, err
}

func lockKey(ctx context.Context, tx pgx.Tx, owner, id int64) (Key, error) {
	rows, err := tx.Query(ctx, `SELECT id,name,prefix,scopes,rate_limit_per_minute,expires_at,last_used_at,created_at,rotated_from_id FROM api_keys WHERE id=$1 AND owner_user_id=$2 AND revoked_at IS NULL FOR UPDATE`, id, owner)
	if err != nil {
		return Key{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err = rows.Err(); err != nil {
			return Key{}, err
		}
		return Key{}, ErrNotFound
	}
	return scanKey(rows)
}

func insertKey(ctx context.Context, tx pgx.Tx, owner int64, in Input, rotated *int64) (Key, string, error) {
	secret, prefix, sum, err := newSecret()
	if err != nil {
		return Key{}, "", err
	}
	limit := in.Limit
	if limit < 1 || limit > 10000 {
		limit = RateLimit
	}
	item := Key{Name: in.Name, Prefix: prefix, Scopes: append([]string{}, in.Scopes...), Limit: limit, Expires: in.Expires, RotatedFrom: rotated}
	err = tx.QueryRow(ctx, `INSERT INTO api_keys(owner_user_id,name,prefix,key_digest,scopes,rate_limit_per_minute,expires_at,rotated_from_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id,created_at`, owner, in.Name, prefix, sum, in.Scopes, limit, in.Expires, rotated).Scan(&item.ID, &item.Created)
	if err != nil {
		return Key{}, "", err
	}
	return item, secret, nil
}

func writeAudit(ctx context.Context, tx pgx.Tx, actor int64, action string, id int64, note Note, meta map[string]any) error {
	body, err := json.Marshal(meta)
	if err != nil || len(body) > 4000 {
		return ErrInvalid
	}
	ip := clip(note.IP, 64)
	agent := clip(note.Agent, 512)
	_, err = tx.Exec(ctx, `INSERT INTO audit_logs(actor_user_id,action,target_type,target_id,ip_address,user_agent,metadata) VALUES($1,$2,'api_key',$3,$4,$5,$6::jsonb)`, actor, action, strconv.FormatInt(id, 10), empty(ip), empty(agent), body)
	return err
}

func scanKey(row pgx.Row) (Key, error) {
	var item Key
	var rotated *int64
	if err := row.Scan(&item.ID, &item.Name, &item.Prefix, &item.Scopes, &item.Limit, &item.Expires, &item.LastUsed, &item.Created, &rotated); err != nil {
		return Key{}, err
	}
	if item.Scopes == nil {
		item.Scopes = []string{}
	}
	item.RotatedFrom = rotated
	return item, nil
}

func scopeSet(items []string) map[string]struct{} {
	out := make(map[string]struct{}, len(items))
	for _, item := range items {
		out[item] = struct{}{}
	}
	return out
}

func clip(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max]
}

func empty(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func stored(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	for _, item := range []error{ErrInvalid, ErrUnauthenticated, ErrExpired, ErrLimited, ErrScope, ErrScopeGone, ErrCap, ErrNotFound, ErrRevoked, ErrStorage, ErrInput, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, item) {
			return err
		}
	}
	var input InputError
	if errors.As(err, &input) {
		return err
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return ErrStorage
	}
	return ErrStorage
}
