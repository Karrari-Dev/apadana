package wgservice

import (
	"context"

	wire "apadana.local/apadana/internal/domain/command"
	"github.com/jackc/pgx/v5"
)

func (s *Service) recordActionCancellations(ctx context.Context, tx pgx.Tx, control actionControl, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	if tx == nil || len(ids) > 50 || (control.Kind != "change" && control.Kind != "delete") {
		return ErrStorage
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !wire.ValidID(id) || seen[id] {
			return ErrStorage
		}
		seen[id] = true
		_, err := tx.Exec(ctx, `INSERT INTO user_wireguard_action_cancellations(operation_id,cancellation_id) VALUES($1,$2)`, control.OperationID, id)
		if err != nil {
			return err
		}
	}
	return s.verifyActionCancellations(ctx, tx, control)
}

func (s *Service) verifyActionCancellations(ctx context.Context, tx pgx.Tx, control actionControl) error {

	rows, err := tx.Query(ctx, `SELECT a.cancellation_id::text,w.node_id::text,w.resource_id::text,u.id
 FROM user_wireguard_action_cancellations a
 LEFT JOIN wireguard_cancellations w ON w.operation_id=a.cancellation_id
 LEFT JOIN user_accounts u ON u.resource_id=w.user_id
 WHERE a.operation_id=$1 ORDER BY a.cancellation_id LIMIT 51`, control.OperationID)
	if err != nil {
		return err
	}
	type witness struct{ id, node, resource string }
	items := []witness{}
	for rows.Next() {
		var v witness
		var userID int64
		if err = rows.Scan(&v.id, &v.node, &v.resource, &userID); err != nil {
			rows.Close()
			return err
		}
		if userID != control.UserID {
			rows.Close()
			return ErrStorage
		}
		items = append(items, v)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if len(items) > 50 || len(items) > 0 && control.Kind == "rekey" {
		return ErrStorage
	}
	for _, v := range items {
		if !wire.ValidID(v.id) || !wire.ValidID(v.node) || !wire.ValidID(v.resource) {
			return ErrStorage
		}
		if err = s.wg.VerifyNeverDispatchedTx(ctx, tx, v.node, v.resource, v.id); err != nil {
			return ErrStorage
		}
	}
	return nil
}
