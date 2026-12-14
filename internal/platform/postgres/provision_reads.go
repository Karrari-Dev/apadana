package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"
)

func (s *WireGuardStore) VerifyProvisionHistoryTx(ctx context.Context, tx pgx.Tx, commandID string) error {
	if err := s.ready(ctx, tx, true); err != nil {
		return err
	}
	if !validID(commandID) {
		return ErrWGInvalid
	}
	op, err := s.loadWGOperation(ctx, tx, commandID)
	if err != nil {
		return wgError(ctx, err)
	}
	if op.input.Kind != "provision" || op.proofID != commandID || op.input.Intent == nil || !validWGProvision(*op.input.Intent) || op.input.Intent.CommandID != commandID {
		return ErrWGStorage
	}
	return nil
}
