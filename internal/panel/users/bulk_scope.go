package users

import (
	"context"
)

const bulkExpiredSQL = timeExpiredSQL

func (s *Store) BulkScopeIDs(ctx context.Context, owner int64, scope string, limit int) ([]int64, error) {
	if err := s.valid(ctx); err != nil {
		return nil, err
	}
	if !validID(owner) || limit < 1 || limit > 1<<20 {
		return nil, ErrInvalid
	}
	var sql string
	switch scope {
	case "expired":
		sql = `SELECT u.id FROM user_accounts u WHERE NOT u.deleted AND u.owner_id=$1 AND (` + bulkExpiredSQL + `) ORDER BY u.id LIMIT $2`
	case "disabled":
		sql = `SELECT u.id FROM user_accounts u WHERE NOT u.deleted AND u.owner_id=$1 AND NOT u.active ORDER BY u.id LIMIT $2`
	case "active":
		sql = `SELECT u.id FROM user_accounts u WHERE NOT u.deleted AND u.owner_id=$1 AND u.active AND NOT (` + bulkExpiredSQL + `) ORDER BY u.id LIMIT $2`
	case "all":
		sql = `SELECT u.id FROM user_accounts u WHERE NOT u.deleted AND u.owner_id=$1 ORDER BY u.id LIMIT $2`
	default:
		return nil, ErrInvalid
	}
	rows, err := s.pool.Query(ctx, sql, owner, limit)
	if err != nil {
		return nil, dbError(ctx, err)
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			return nil, dbError(ctx, err)
		}
		out = append(out, id)
	}
	if err = rows.Err(); err != nil {
		return nil, dbError(ctx, err)
	}
	return out, nil
}

func (s *Store) BulkOwnedIDs(ctx context.Context, owner int64, ids []int64) ([]int64, error) {
	if err := s.valid(ctx); err != nil {
		return nil, err
	}
	if !validID(owner) || len(ids) > 200 {
		return nil, ErrInvalid
	}
	if len(ids) == 0 {
		return []int64{}, nil
	}
	for _, id := range ids {
		if !validID(id) {
			return nil, ErrInvalid
		}
	}
	rows, err := s.pool.Query(ctx, `SELECT id FROM user_accounts WHERE NOT deleted AND owner_id=$1 AND id = ANY($2::bigint[]) ORDER BY id`, owner, ids)
	if err != nil {
		return nil, dbError(ctx, err)
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			return nil, dbError(ctx, err)
		}
		out = append(out, id)
	}
	if err = rows.Err(); err != nil {
		return nil, dbError(ctx, err)
	}
	return out, nil
}
