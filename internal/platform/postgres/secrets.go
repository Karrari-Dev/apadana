package postgres

import (
	"context"
	"errors"

	"apadana.local/apadana/internal/platform/secretbox"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrSecretConflict = errors.New("immutable protocol secret or nonce conflict")
	ErrSecretNotFound = errors.New("protocol secret not found for binding")
	ErrSecretStorage  = errors.New("protocol secret storage unavailable")
)

type SecretStore struct{ pool *pgxpool.Pool }

func NewSecretStore(pool *pgxpool.Pool) (*SecretStore, error) {
	if pool == nil {
		return nil, ErrInvalid
	}
	return &SecretStore{pool: pool}, nil
}

func secretContext(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalid
	}
	return ctx.Err()
}

func secretDBError(ctx context.Context, err error, inserting bool) error {
	if contextErr := ctx.Err(); contextErr != nil {
		return contextErr
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var pgErr *pgconn.PgError
	if inserting && errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrSecretConflict
	}

	return ErrSecretStorage
}

const secretSelectColumns = `secret_id::text,version,node_id::text,resource_id::text,generation,credential_revision,kind,format,key_id::text,nonce,ciphertext`

func readSecret(row pgx.Row) (secretbox.Binding, secretbox.Envelope, error) {
	var binding secretbox.Binding
	var envelope secretbox.Envelope
	var format int16
	var nonce, ciphertext []byte
	err := row.Scan(&binding.SecretID, &binding.Version, &binding.NodeID, &binding.ResourceID,
		&binding.Generation, &binding.CredentialRevision, &binding.Kind, &format, &envelope.KeyID, &nonce, &ciphertext)
	if err != nil {
		return secretbox.Binding{}, secretbox.Envelope{}, err
	}
	if format != 1 || len(nonce) != len(envelope.Nonce) || len(ciphertext) != len(envelope.Ciphertext) {
		return secretbox.Binding{}, secretbox.Envelope{}, ErrSecretStorage
	}
	envelope.Format = 1
	copy(envelope.Nonce[:], nonce)
	copy(envelope.Ciphertext[:], ciphertext)
	if secretbox.ValidateBinding(binding) != nil || secretbox.ValidateEnvelope(envelope) != nil {
		return secretbox.Binding{}, secretbox.Envelope{}, ErrSecretStorage
	}
	return binding, envelope, nil
}

func (s *SecretStore) PutTx(ctx context.Context, tx pgx.Tx, binding secretbox.Binding, envelope secretbox.Envelope) error {
	if s == nil || s.pool == nil || tx == nil {
		return ErrInvalid
	}
	if err := secretContext(ctx); err != nil {
		return err
	}
	if secretbox.ValidateBinding(binding) != nil || secretbox.ValidateEnvelope(envelope) != nil {
		return ErrInvalid
	}
	_, err := tx.Exec(ctx, `INSERT INTO protocol_secrets(secret_id,version,node_id,resource_id,generation,credential_revision,kind,format,key_id,nonce,ciphertext)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT(secret_id,version) DO NOTHING`,
		binding.SecretID, binding.Version, binding.NodeID, binding.ResourceID, binding.Generation, binding.CredentialRevision, binding.Kind,
		int16(envelope.Format), envelope.KeyID, envelope.Nonce[:], envelope.Ciphertext[:])
	if err != nil {
		return secretDBError(ctx, err, true)
	}
	storedBinding, storedEnvelope, err := readSecret(tx.QueryRow(ctx, `SELECT `+secretSelectColumns+` FROM protocol_secrets WHERE secret_id=$1 AND version=$2`, binding.SecretID, binding.Version))
	if err != nil {
		return secretDBError(ctx, err, false)
	}
	if storedBinding != binding || storedEnvelope != envelope {
		return ErrSecretConflict
	}
	return nil
}

func (s *SecretStore) Get(ctx context.Context, binding secretbox.Binding) (secretbox.Envelope, error) {
	if s == nil || s.pool == nil {
		return secretbox.Envelope{}, ErrInvalid
	}
	if err := secretContext(ctx); err != nil {
		return secretbox.Envelope{}, err
	}
	if secretbox.ValidateBinding(binding) != nil {
		return secretbox.Envelope{}, ErrInvalid
	}
	_, envelope, err := readSecret(s.pool.QueryRow(ctx, `SELECT `+secretSelectColumns+` FROM protocol_secrets
 WHERE secret_id=$1 AND version=$2 AND node_id=$3 AND resource_id=$4 AND generation=$5 AND credential_revision=$6 AND kind=$7`,
		binding.SecretID, binding.Version, binding.NodeID, binding.ResourceID, binding.Generation, binding.CredentialRevision, binding.Kind))
	if errors.Is(err, pgx.ErrNoRows) {
		return secretbox.Envelope{}, ErrSecretNotFound
	}
	if err != nil {
		return secretbox.Envelope{}, secretDBError(ctx, err, false)
	}
	return envelope, nil
}
