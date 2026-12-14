package postgres

import (
	"context"
	"errors"

	"apadana.local/apadana/internal/platform/secretbox"
	"github.com/jackc/pgx/v5"
)

func (s *WireGuardStore) GetTx(ctx context.Context, tx pgx.Tx, nodeID, resourceID string) (WGPlacement, error) {
	if err := s.ready(ctx, tx, true); err != nil {
		return WGPlacement{}, err
	}
	if !validID(nodeID) || !validID(resourceID) {
		return WGPlacement{}, ErrWGInvalid
	}
	v, err := lockedWGPlacement(ctx, tx, nodeID, resourceID)
	if err != nil {
		return WGPlacement{}, err
	}
	return v.WGPlacement, nil
}

func (s *WireGuardStore) ActiveTx(ctx context.Context, tx pgx.Tx, nodeID, resourceID string) (WGPlacement, error) {
	if err := s.ready(ctx, tx, true); err != nil {
		return WGPlacement{}, err
	}
	if !validID(nodeID) || !validID(resourceID) {
		return WGPlacement{}, ErrWGInvalid
	}
	v, err := lockedWGPlacement(ctx, tx, nodeID, resourceID)
	if err != nil {
		return WGPlacement{}, err
	}
	if v.State != "active" || v.Command.Operation != "ensure" {
		return WGPlacement{}, ErrWGConflict
	}
	if err = s.currentWGApplied(ctx, tx, v); err != nil {
		return WGPlacement{}, err
	}
	return v.WGPlacement, nil
}

func (s *WireGuardStore) GetInterfaceTx(ctx context.Context, tx pgx.Tx, nodeID, interfaceID string) (WGInterface, error) {
	if err := s.ready(ctx, tx, true); err != nil {
		return WGInterface{}, err
	}
	if !validID(nodeID) || !validID(interfaceID) {
		return WGInterface{}, ErrWGInvalid
	}
	v, err := readWGInterface(tx.QueryRow(ctx, `SELECT `+wgInterfaceColumns+` FROM wireguard_interfaces WHERE node_id=$1 AND id=$2`, nodeID, interfaceID))
	if errors.Is(err, pgx.ErrNoRows) {
		return WGInterface{}, ErrWGNotFound
	}
	if err != nil {
		return WGInterface{}, wgError(ctx, err)
	}
	return v, nil
}

func (s *SecretStore) GetTx(ctx context.Context, tx pgx.Tx, b secretbox.Binding) (secretbox.Envelope, error) {
	if s == nil || s.pool == nil || tx == nil {
		return secretbox.Envelope{}, ErrInvalid
	}
	if err := secretContext(ctx); err != nil {
		return secretbox.Envelope{}, err
	}
	if secretbox.ValidateBinding(b) != nil {
		return secretbox.Envelope{}, ErrInvalid
	}
	_, env, err := readSecret(tx.QueryRow(ctx, `SELECT `+secretSelectColumns+` FROM protocol_secrets WHERE secret_id=$1 AND version=$2 AND node_id=$3 AND resource_id=$4 AND generation=$5 AND credential_revision=$6 AND kind=$7`, b.SecretID, b.Version, b.NodeID, b.ResourceID, b.Generation, b.CredentialRevision, b.Kind))
	if errors.Is(err, pgx.ErrNoRows) {
		return secretbox.Envelope{}, ErrSecretNotFound
	}
	if err != nil {
		return secretbox.Envelope{}, secretDBError(ctx, err, false)
	}
	return env, nil
}
