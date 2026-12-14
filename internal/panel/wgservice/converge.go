package wgservice

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"time"

	"apadana.local/apadana/internal/panel/users"
	"github.com/jackc/pgx/v5"
)

func convergePending(ctx context.Context, tx pgx.Tx, id int64) (bool, error) {
	var pending bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM wireguard_user_converge WHERE user_id=$1)`, id).Scan(&pending)
	return pending, err
}

func deferConverge(ctx context.Context, tx pgx.Tx, applied users.Account) error {
	baseline, err := json.Marshal(applied.Intent)
	if err != nil {
		return ErrStorage
	}
	_, err = tx.Exec(ctx, `INSERT INTO wireguard_user_converge(user_id,baseline) VALUES($1,$2) ON CONFLICT (user_id) DO UPDATE SET attempts=0, next_at=clock_timestamp()`, applied.ID, baseline)
	return err
}

var convergeBackoff = []time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute}

const convergeWaitCap = 3

func convergeDelay(attempts int, waiting bool) time.Duration {
	i := attempts - 1
	if i < 0 {
		i = 0
	}
	if waiting && i > convergeWaitCap {
		i = convergeWaitCap
	}
	if i >= len(convergeBackoff) {
		i = len(convergeBackoff) - 1
	}
	return convergeBackoff[i]
}

func convergeReason(err error) (string, bool) {
	if errors.Is(err, ErrConflict) {
		return "waiting for the node to acknowledge the change still in flight", true
	}
	msg := strings.ToValidUTF8(err.Error(), "?")
	if r := []rune(msg); len(r) > 400 {
		msg = string(r[:400])
	}
	return msg, false
}

func (s *Service) ConvergeDeferred(ctx context.Context) error {
	if s == nil || s.pool == nil {
		return nil
	}
	rows, err := s.pool.Query(ctx, `SELECT user_id FROM wireguard_user_converge WHERE next_at <= clock_timestamp() ORDER BY next_at, user_id LIMIT 64`)
	if err != nil {
		return serviceError(ctx, err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return serviceError(ctx, err)
	}
	for _, id := range ids {
		if err = ctx.Err(); err != nil {
			return err
		}
		outcome, err := s.convergeOne(ctx, id)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			if outcome != "" {
				log.Printf("wireguard deferred change user_id=%d %s", id, outcome)
			}
			continue
		}
		s.convergeFailed(ctx, id, err)
	}
	return nil
}

func (s *Service) convergeFailed(ctx context.Context, id int64, cause error) {
	reason, waiting := convergeReason(cause)
	var attempts int
	var previous string
	err := s.pool.QueryRow(ctx, `SELECT attempts, COALESCE(last_error,'') FROM wireguard_user_converge WHERE user_id=$1`, id).Scan(&attempts, &previous)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			log.Printf("wireguard deferred change user_id=%d state unreadable: %v", id, err)
		}
		return
	}
	attempts++
	delay := convergeDelay(attempts, waiting)
	if _, err = s.pool.Exec(ctx, `UPDATE wireguard_user_converge SET attempts=$2, last_error=$3, next_at=clock_timestamp()+$4::interval WHERE user_id=$1`, id, attempts, reason, delay.String()); err != nil {
		log.Printf("wireguard deferred change user_id=%d backoff not recorded: %v", id, err)
		return
	}
	if reason != previous || attempts%20 == 0 {
		log.Printf("wireguard deferred change user_id=%d attempt=%d not applied, retry in %s: %s", id, attempts, delay, reason)
	}
}

func (s *Service) convergeOne(ctx context.Context, id int64) (string, error) {
	op, err := randomUUID()
	if err != nil {
		return "", ErrStorage
	}
	var request mutationRequest
	var snapshot mutationSnapshot
	var baseline, resource, rebuilt string
	gone := false
	defer func() { clear(snapshot.placements) }()
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT baseline::text FROM wireguard_user_converge WHERE user_id=$1`, id).Scan(&baseline); err != nil {
			return err
		}
		current, err := s.users.GetTx(ctx, tx, id)
		if errors.Is(err, users.ErrNotFound) || errors.Is(err, ErrNotFound) {
			gone = true
			return nil
		}
		if err != nil {
			return err
		}
		resource = current.ResourceID
		applied, problem := usableBaseline(baseline, current)
		rebuilt = problem
		if problem != "" {
			fresh, err := json.Marshal(current.Intent)
			if err != nil {
				return err
			}
			if err = tx.QueryRow(ctx, `UPDATE wireguard_user_converge SET baseline=$2 WHERE user_id=$1 RETURNING baseline::text`, id, fresh).Scan(&baseline); err != nil {
				return err
			}
			applied = current.Intent
		}
		base := current
		base.Deleted = false
		base.Intent = applied
		base.ResourceID, base.Username, base.OwnerID = current.ResourceID, current.Username, current.OwnerID
		target := current.Intent
		control := actionControl{OperationID: op, Kind: "hold", UserID: current.ID, ExpectedRevision: current.Revision}
		raw, err := encodeControl(control)
		if err != nil {
			return err
		}
		request = mutationRequest{control: control, raw: raw, target: &target, removeAll: current.Deleted}
		snapshot, err = s.snapshot(ctx, tx, base, request)
		return err
	})
	if err == nil && gone {
		if _, err = s.pool.Exec(ctx, `DELETE FROM wireguard_user_converge WHERE user_id=$1 AND baseline::text=$2`, id, baseline); err != nil {
			return "", err
		}
		return "cleared: the user no longer exists", nil
	}
	if err == nil && rebuilt != "" {
		log.Printf("wireguard deferred change user_id=%d stored baseline unusable (%s); rebuilt from the current user state", id, rebuilt)
	}
	if err == nil {
		err = s.prepareMutation(ctx, &snapshot)
	}
	work := placementWork(snapshot)
	if err == nil {
		err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
			current, err := s.users.GetTx(ctx, tx, id)
			if err != nil {
				return err
			}
			var stored string
			if err = tx.QueryRow(ctx, `SELECT baseline::text FROM wireguard_user_converge WHERE user_id=$1 FOR UPDATE`, id).Scan(&stored); err != nil {
				return err
			}
			if stored != baseline || current.Deleted != request.removeAll || current.Revision != snapshot.before.Revision || current.Revision != request.control.ExpectedRevision {
				return ErrConflict
			}
			if work {
				if err = s.recheckPlacements(ctx, tx, current, snapshot); err != nil {
					return err
				}
				if err = s.ensureDesiredPolicy(ctx, tx, current); err != nil {
					return err
				}
				proof, err := s.applyPlacements(ctx, tx, current, snapshot)
				if err != nil {
					return err
				}
				if err = s.recordAction(ctx, tx, current.OwnerID, request, proof); err != nil {
					return err
				}
			}
			_, err = tx.Exec(ctx, `DELETE FROM wireguard_user_converge WHERE user_id=$1`, id)
			return err
		})
	}
	if err == nil {
		if work {
			return "applied", nil
		}
		return "cleared: the latest stored state needs no WireGuard change", nil
	}
	if errors.Is(err, ErrConflict) || resource == "" {
		return "", err
	}
	var live int
	if e := s.pool.QueryRow(ctx, `SELECT count(*) FROM user_wireguard_bindings b JOIN wireguard_placements p ON p.node_id=b.node_id AND p.resource_id=b.peer_resource_id WHERE b.user_resource_id=$1 AND b.is_current AND p.state NOT IN ('retired','cancelled_retired','epoch_retired')`, resource).Scan(&live); e != nil || live > 0 {
		return "", err
	}
	if _, e := s.pool.Exec(ctx, `DELETE FROM wireguard_user_converge WHERE user_id=$1 AND baseline::text=$2`, id, baseline); e != nil {
		return "", err
	}
	reason, _ := convergeReason(err)
	return "cleared: no WireGuard peer is left to change (" + reason + ")", nil
}

func usableBaseline(raw string, current users.Account) (users.Intent, string) {
	var applied users.Intent
	if err := json.Unmarshal([]byte(raw), &applied); err != nil {
		reason, _ := convergeReason(err)
		return applied, "unreadable: " + reason
	}
	if applied.ResourceID == "" || applied.Username == "" || applied.OwnerID < 1 {
		return applied, "empty"
	}
	if applied.ResourceID != current.ResourceID {
		return applied, "belongs to another user"
	}
	return applied, ""
}
