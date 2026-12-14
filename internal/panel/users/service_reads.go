package users

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
)

func CanonicalChange(change Change) (Change, []byte, error) {
	c, err := canonicalChange(change)
	if err != nil {
		return Change{}, nil, err
	}
	raw, err := boundedJSON(c)
	return c, raw, err
}

func PreviewChange(before Account, change Change) (Intent, error) {
	c, err := canonicalChange(change)
	if err != nil {
		return Intent{}, err
	}
	return applyChange(before, c)
}

func (s *Store) ListTx(ctx context.Context, tx pgx.Tx, filter Filter) (Page, error) {
	if err := s.validTx(ctx, tx); err != nil {
		return Page{}, err
	}
	f, err := normalizedFilter(filter)
	if err != nil {
		return Page{}, ErrInvalid
	}
	sql := `WITH filtered AS MATERIALIZED (SELECT u.*` + filterSQL + `),paged AS (SELECT * FROM filtered ORDER BY id LIMIT $5 OFFSET $6) SELECT (SELECT count(*) FROM filtered),COALESCE((SELECT jsonb_agg(` + accountJSON + ` ORDER BY u.id) FROM paged u),'[]'::jsonb)`
	var total int64
	var raw []byte
	if err = tx.QueryRow(ctx, sql, f.Search, f.Status, f.Protocols, f.NodeIDs, f.Limit, f.Offset, f.OwnerID, f.OnlineIDs).Scan(&total, &raw); err != nil {
		return Page{}, dbError(ctx, err)
	}
	if total < 0 || len(raw) > 16*1024*1024 {
		return Page{}, ErrStorage
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil || len(items) > f.Limit {
		return Page{}, ErrStorage
	}
	accounts := make([]Account, 0, len(items))
	for _, item := range items {
		a, err := decodeAccount(item)
		if err != nil {
			return Page{}, err
		}
		accounts = append(accounts, a)
	}
	return Page{Items: accounts, Total: total, Limit: f.Limit, Offset: f.Offset}, nil
}

func ValidateIntent(intent Intent) error {
	_, _, err := canonicalIntent(intent)
	return err
}

func (s *Store) CreateReplayTx(ctx context.Context, tx pgx.Tx, intent Intent) (Plan, bool, error) {
	if err := s.validTx(ctx, tx); err != nil {
		return Plan{}, false, err
	}
	raw, effective, err := canonicalIntent(intent)
	if err != nil {
		return Plan{}, false, ErrInvalid
	}
	current, err := getResource(ctx, tx, effective.ResourceID)
	if errors.Is(err, ErrNotFound) {
		return Plan{}, false, nil
	}
	if err != nil {
		return Plan{}, false, dbError(ctx, err)
	}
	current, err = getAccount(ctx, tx, current.ID, true)
	if err != nil {
		return Plan{}, true, dbError(ctx, err)
	}
	plan, err := createReplay(ctx, tx, current, raw)
	return plan, true, dbError(ctx, err)
}

func (s *Store) GetTx(ctx context.Context, tx pgx.Tx, id int64) (Account, error) {
	if err := s.validTx(ctx, tx); err != nil {
		return Account{}, err
	}
	if !validID(id) {
		return Account{}, ErrInvalid
	}
	a, err := getAccount(ctx, tx, id, true)
	return a, dbError(ctx, err)
}

func (s *Store) GetByResourceTx(ctx context.Context, tx pgx.Tx, resource string) (Account, error) {
	if err := s.validTx(ctx, tx); err != nil {
		return Account{}, err
	}
	if !validUUID(resource) {
		return Account{}, ErrInvalid
	}
	a, err := getResource(ctx, tx, resource)
	return a, dbError(ctx, err)
}

func (s *Store) GetLocationTx(ctx context.Context, tx pgx.Tx, id int64) (Location, error) {
	if err := s.validTx(ctx, tx); err != nil {
		return Location{}, err
	}
	if !validID(id) {
		return Location{}, ErrInvalid
	}
	l, err := scanLocation(tx.QueryRow(ctx, `SELECT id,node_id::text,name,is_main FROM user_locations WHERE id=$1 FOR SHARE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Location{}, ErrNotFound
	}
	return l, dbError(ctx, err)
}

type Stats struct {
	Total   int64 `json:"total"`
	Active  int64 `json:"active"`
	Online  int64 `json:"online"`
	Expired int64 `json:"expired"`
}

func (s *Store) StatsTx(ctx context.Context, tx pgx.Tx, owner int64, onlineIDs []int64) (Stats, error) {
	if err := s.validTx(ctx, tx); err != nil {
		return Stats{}, err
	}
	var out Stats
	err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE active AND NOT expired),
count(*) FILTER (WHERE id=ANY($2::bigint[])), count(*) FILTER (WHERE expired)
FROM (SELECT u.id, u.active, (`+timeExpiredSQL+`) AS expired
FROM user_accounts u WHERE NOT u.deleted AND ($1::bigint=0 OR u.owner_id=$1)) matched`, owner, onlineIDs).Scan(&out.Total, &out.Active, &out.Online, &out.Expired)
	return out, dbError(ctx, err)
}
