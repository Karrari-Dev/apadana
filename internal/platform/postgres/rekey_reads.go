package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"
)

func (s *WireGuardStore) VerifyRekeyHistoryTx(ctx context.Context, tx pgx.Tx, parentID, childID string) error {
	if err := s.ready(ctx, tx, true); err != nil {
		return err
	}
	if !validID(parentID) || !validID(childID) || parentID == childID {
		return ErrWGInvalid
	}
	parent, err := s.loadWGOperation(ctx, tx, parentID)
	if err != nil {
		return wgError(ctx, err)
	}
	if parent.input.Kind != "rekey" || parent.proofID != parentID || parent.input.Intent == nil || parent.input.Intent.CommandID != childID {
		return ErrWGStorage
	}
	reserved, err := readWGRekey(ctx, tx, parentID)
	if err != nil {
		return err
	}
	if reserved.Command.ID != childID {
		return ErrWGStorage
	}
	if reserved.Phase != "removing" {
		child, err := s.loadWGOperation(ctx, tx, childID)
		if err != nil {
			return wgError(ctx, err)
		}
		if child.input.Kind != "rekey_apply" || child.input.ParentOperationID != parentID || child.proofID != childID {
			return ErrWGStorage
		}
	}
	return nil
}
