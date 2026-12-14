package postgres

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"time"

	wire "apadana.local/apadana/internal/domain/command"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalid   = wire.ErrInvalid
	ErrStale     = errors.New("stale desired version")
	ErrConflict  = errors.New("immutable command conflict")
	ErrLeaseLost = errors.New("command lease lost or superseded")
	errorCode    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

type Command = wire.Command

type Delivery struct {
	Command
	Digest                []byte
	LeaseToken            string
	LeaseUntil            time.Time
	Attempts              int
	RecoveryProofRequired bool
}

type Queue struct{ pool *pgxpool.Pool }

func NewQueue(pool *pgxpool.Pool) *Queue { return &Queue{pool: pool} }

func validID(value string) bool {
	return wire.ValidID(value)
}

func normalize(c Command) (Command, []byte, error) {
	return wire.Canonicalize(c)
}

func (q *Queue) Publish(ctx context.Context, incoming Command) (bool, error) {
	c, digest, err := normalize(incoming)
	if err != nil {
		return false, err
	}
	var inserted bool
	err = pgx.BeginFunc(ctx, q.pool, func(tx pgx.Tx) error {
		var err error
		inserted, err = publishTx(ctx, tx, c, digest)
		return err
	})
	if err != nil {
		return false, err
	}
	return inserted, nil
}

func PublishTx(ctx context.Context, tx pgx.Tx, incoming Command) (bool, error) {
	c, digest, err := normalize(incoming)
	if err != nil {
		return false, err
	}
	return publishTx(ctx, tx, c, digest)
}

func publishTx(ctx context.Context, tx pgx.Tx, c Command, digest []byte) (bool, error) {
	inserted := false
	err := func() error {
		var acceptedDigest []byte
		priorErr := tx.QueryRow(ctx, `SELECT digest FROM sync_commands WHERE id=$1`, c.ID).Scan(&acceptedDigest)
		if priorErr == nil {
			if !bytes.Equal(acceptedDigest, digest) {
				return ErrConflict
			}
			return nil
		}
		if priorErr != pgx.ErrNoRows {
			return priorErr
		}

		_, err := tx.Exec(ctx, `INSERT INTO sync_resources (node_id,resource_id,generation,revision,command_id,operation,digest,payload) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (node_id,resource_id) DO NOTHING`, c.NodeID, c.ResourceID, c.Generation, c.Revision, c.ID, c.Operation, digest, c.Payload)
		if err != nil {
			return err
		}
		var generation, revision int64
		var commandID string
		var priorDigest []byte
		if err := tx.QueryRow(ctx, `SELECT generation,revision,command_id::text,digest FROM sync_resources WHERE node_id=$1 AND resource_id=$2 FOR UPDATE`, c.NodeID, c.ResourceID).Scan(&generation, &revision, &commandID, &priorDigest); err != nil {
			return err
		}

		priorErr = tx.QueryRow(ctx, `SELECT digest FROM sync_commands WHERE id=$1`, c.ID).Scan(&acceptedDigest)
		if priorErr == nil {
			if !bytes.Equal(acceptedDigest, digest) {
				return ErrConflict
			}
			return nil
		}
		if priorErr != pgx.ErrNoRows {
			return priorErr
		}
		if c.Generation < generation || c.Generation == generation && c.Revision < revision {
			return ErrStale
		}
		if c.Generation == generation && c.Revision == revision {
			if commandID != c.ID || !bytes.Equal(priorDigest, digest) {
				return ErrConflict
			}
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sync_commands WHERE id=$1 AND digest=$2)`, c.ID, digest).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return nil
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE sync_resources SET generation=$3,revision=$4,command_id=$5,operation=$6,digest=$7,payload=$8 WHERE node_id=$1 AND resource_id=$2`, c.NodeID, c.ResourceID, c.Generation, c.Revision, c.ID, c.Operation, digest, c.Payload); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE sync_commands SET state='superseded',lease_token=NULL,lease_until=NULL,finished_at=clock_timestamp() WHERE node_id=$1 AND resource_id=$2 AND state IN ('queued','leased')`, c.NodeID, c.ResourceID); err != nil {
			return err
		}
		priority := 10
		if c.Operation == "remove" {
			priority = 0
		}
		_, err = tx.Exec(ctx, `INSERT INTO sync_commands (id,node_id,resource_id,generation,revision,operation,digest,payload,priority) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, c.ID, c.NodeID, c.ResourceID, c.Generation, c.Revision, c.Operation, digest, c.Payload, priority)
		if err != nil {
			return err
		}
		inserted = true
		return nil
	}()
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return false, ErrConflict
		}
		return false, err
	}
	return inserted, nil
}

func validLease(ttl time.Duration) bool { return ttl >= time.Second && ttl <= 5*time.Minute }

func (q *Queue) Claim(ctx context.Context, nodeID string, limit int, ttl time.Duration) ([]Delivery, error) {
	if !validID(nodeID) || limit < 1 || limit > 200 || !validLease(ttl) {
		return nil, ErrInvalid
	}
	rows, err := q.pool.Query(ctx, `WITH exhausted_candidates AS (
 SELECT id FROM sync_commands WHERE node_id=$1 AND attempts>=COALESCE(recovery_attempt,10) AND state='leased' AND lease_until<=clock_timestamp()
 ORDER BY lease_until,id FOR UPDATE SKIP LOCKED LIMIT 100
), exhausted AS (
 UPDATE sync_commands c SET state='dead',lease_token=NULL,lease_until=NULL,finished_at=clock_timestamp(),error_code='lease_exhausted'
 FROM exhausted_candidates e WHERE c.id=e.id RETURNING c.id
), picked AS (
 SELECT id FROM sync_commands WHERE node_id=$1 AND
 ((state='queued' AND available_at<=clock_timestamp()) OR (state='leased' AND lease_until<=clock_timestamp()))
 AND attempts<COALESCE(recovery_attempt,10)
 ORDER BY priority,created_at,id FOR UPDATE SKIP LOCKED LIMIT $2
), claimed AS (UPDATE sync_commands c SET state='leased',lease_token=gen_random_uuid(),lease_until=clock_timestamp()+($3::bigint*interval '1 millisecond'),attempts=attempts+1
FROM picked WHERE c.id=picked.id
RETURNING c.*)
SELECT id::text,node_id::text,resource_id::text,generation,revision,operation,payload,digest,lease_token::text,lease_until,attempts,recovery_attempt IS NOT NULL FROM claimed ORDER BY priority,created_at,id`, nodeID, limit, ttl.Milliseconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Delivery
	for rows.Next() {
		var v Delivery
		if err := rows.Scan(&v.ID, &v.NodeID, &v.ResourceID, &v.Generation, &v.Revision, &v.Operation, &v.Payload, &v.Digest, &v.LeaseToken, &v.LeaseUntil, &v.Attempts, &v.RecoveryProofRequired); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (q *Queue) Acknowledge(ctx context.Context, nodeID, id, token string, digest []byte) error {
	if q == nil || q.pool == nil || ctx == nil {
		return ErrInvalid
	}
	if !validID(nodeID) || !validID(id) || !validID(token) || len(digest) != 32 {
		return ErrInvalid
	}
	return acknowledge(ctx, q.pool, nodeID, id, token, digest)
}

func AcknowledgeTx(ctx context.Context, tx pgx.Tx, nodeID, id, token string, digest []byte) error {
	if ctx == nil || tx == nil {
		return ErrInvalid
	}
	return acknowledge(ctx, tx, nodeID, id, token, digest)
}

type ackQueries interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

func acknowledge(ctx context.Context, queries ackQueries, nodeID, id, token string, digest []byte) error {
	if !validID(nodeID) || !validID(id) || !validID(token) || len(digest) != 32 {
		return ErrInvalid
	}
	tag, err := queries.Exec(ctx, `UPDATE sync_commands c SET state='applied',finished_at=clock_timestamp(),completed_lease_token=lease_token,lease_token=NULL,lease_until=NULL
 WHERE c.node_id=$1 AND c.id=$2 AND c.lease_token=$3 AND c.digest=$4 AND c.state='leased' AND c.lease_until>clock_timestamp()
 AND EXISTS(SELECT 1 FROM sync_resources r WHERE r.node_id=c.node_id AND r.resource_id=c.resource_id AND r.command_id=c.id AND r.digest=c.digest)`, nodeID, id, token, digest)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var duplicate bool
	err = queries.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sync_commands WHERE node_id=$1 AND id=$2 AND completed_lease_token=$3 AND digest=$4 AND state='applied')`, nodeID, id, token, digest).Scan(&duplicate)
	if err != nil {
		return err
	}
	if duplicate {
		return nil
	}
	return ErrLeaseLost
}

func (q *Queue) Renew(ctx context.Context, nodeID, id, token string, ttl time.Duration) error {
	if !validID(nodeID) || !validID(id) || !validID(token) || !validLease(ttl) {
		return ErrInvalid
	}
	tag, err := q.pool.Exec(ctx, `UPDATE sync_commands SET lease_until=clock_timestamp()+($4::bigint*interval '1 millisecond') WHERE node_id=$1 AND id=$2 AND lease_token=$3 AND state='leased' AND lease_until>clock_timestamp()`, nodeID, id, token, ttl.Milliseconds())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrLeaseLost
	}
	return nil
}

func (q *Queue) Fail(ctx context.Context, nodeID, id, token, code string, delay time.Duration) error {
	if !validID(nodeID) || !validID(id) || !validID(token) || delay < time.Second || delay > time.Hour || !errorCode.MatchString(code) {
		return ErrInvalid
	}
	tag, err := q.pool.Exec(ctx, `UPDATE sync_commands SET state=CASE WHEN attempts>=COALESCE(recovery_attempt,10) THEN 'dead' ELSE 'queued' END,
 available_at=clock_timestamp()+($5::bigint*interval '1 millisecond'),error_code=$4,lease_token=NULL,lease_until=NULL,
 finished_at=CASE WHEN attempts>=COALESCE(recovery_attempt,10) THEN clock_timestamp() ELSE NULL END
 WHERE node_id=$1 AND id=$2 AND lease_token=$3 AND state='leased' AND lease_until>clock_timestamp()`, nodeID, id, token, code, delay.Milliseconds())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrLeaseLost
	}
	return nil
}

func (q *Queue) RequeueStuck(ctx context.Context, nodeID string, quiet time.Duration) (int, error) {
	if q == nil || q.pool == nil || !validID(nodeID) || quiet < 0 || quiet > time.Hour {
		return 0, ErrInvalid
	}
	tag, err := q.pool.Exec(ctx, `WITH due AS (
 SELECT c.id FROM sync_commands c
 JOIN wireguard_placements p ON p.node_id=c.node_id AND p.resource_id=c.resource_id AND p.command_id=c.id
 WHERE c.node_id=$1 AND c.state='dead'
 AND c.lease_token IS NULL AND c.lease_until IS NULL AND c.completed_lease_token IS NULL
 AND c.finished_at IS NOT NULL AND c.finished_at<=clock_timestamp()-($2::bigint*interval '1 millisecond')
 AND c.attempts BETWEEN 1 AND 2147483646 AND c.error_code ~ '^[a-z][a-z0-9_]{0,63}$'
 AND (c.operation='remove' AND p.state IN('removing','disabling')
  OR c.operation='ensure' AND (c.generation>1 OR c.revision>1) AND p.state IN('pending','active'))
 ORDER BY c.finished_at,c.id
 FOR UPDATE OF c SKIP LOCKED
 LIMIT 50
) UPDATE sync_commands AS c SET state='queued',available_at=clock_timestamp(),finished_at=NULL,recovery_attempt=c.attempts+1
 FROM due WHERE c.id=due.id`, nodeID, quiet.Milliseconds())
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}
