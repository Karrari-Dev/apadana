package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"apadana.local/apadana/db/migrations"
	"apadana.local/apadana/internal/platform/secretbox"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const secretID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
const secretKeyID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"

func secretBinding() secretbox.Binding {
	return secretbox.Binding{SecretID: secretID, Version: 1, NodeID: testNode, ResourceID: command(1).ResourceID, Generation: 1, CredentialRevision: 1, Kind: secretbox.KindWireGuardPSK}
}

func encryptedFixture(t *testing.T, b secretbox.Binding) (*secretbox.Box, secretbox.Envelope) {
	t.Helper()
	box, err := secretbox.New(map[string][32]byte{secretKeyID: {17, 34, 91}}, secretKeyID)
	if err != nil {
		t.Fatal("cannot create synthetic secret box")
	}
	envelope, err := box.Seal(b, [32]byte{19, 81, 3})
	if err != nil {
		t.Fatal("cannot seal synthetic material")
	}
	return box, envelope
}

func secretDatabase(t *testing.T) (*SecretStore, *pgxpool.Pool, context.Context) {
	t.Helper()
	pool, ctx := database(t)
	store, err := NewSecretStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	return store, pool, ctx
}

func putSecret(t *testing.T, s *SecretStore, pool *pgxpool.Pool, ctx context.Context, b secretbox.Binding, e secretbox.Envelope) {
	t.Helper()
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.PutTx(ctx, tx, b, e) }); err != nil {
		t.Fatal(err)
	}
}

type forbiddenSecretTx struct{ pgx.Tx }

func TestSecretValidationBeforeDatabase(t *testing.T) {
	if got, err := NewSecretStore(nil); !errors.Is(err, ErrInvalid) || got != nil {
		t.Fatal("nil pool accepted")
	}
	s, _ := NewSecretStore(new(pgxpool.Pool))
	b := secretBinding()
	_, e := encryptedFixture(t, b)
	for _, tc := range []struct {
		name   string
		mutate func(*secretbox.Binding, *secretbox.Envelope)
	}{
		{"secret-id", func(b *secretbox.Binding, _ *secretbox.Envelope) { b.SecretID = "invalid" }},
		{"node-zero", func(b *secretbox.Binding, _ *secretbox.Envelope) { b.NodeID = "00000000-0000-0000-0000-000000000000" }},
		{"resource-upper", func(b *secretbox.Binding, _ *secretbox.Envelope) { b.ResourceID = strings.ToUpper(b.ResourceID) }},
		{"generation", func(b *secretbox.Binding, _ *secretbox.Envelope) { b.Generation = 0 }},
		{"credential", func(b *secretbox.Binding, _ *secretbox.Envelope) { b.CredentialRevision = 0 }},
		{"version", func(b *secretbox.Binding, _ *secretbox.Envelope) { b.Version = 0 }},
		{"kind", func(b *secretbox.Binding, _ *secretbox.Envelope) { b.Kind = "unknown" }},
		{"format", func(_ *secretbox.Binding, e *secretbox.Envelope) { e.Format = 2 }},
		{"key-id", func(_ *secretbox.Binding, e *secretbox.Envelope) { e.KeyID = "00000000-0000-0000-0000-000000000000" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding, envelope := b, e
			tc.mutate(&binding, &envelope)
			if err := s.PutTx(context.Background(), forbiddenSecretTx{}, binding, envelope); !errors.Is(err, ErrInvalid) {
				t.Fatal("invalid input reached database", err)
			}
			if secretbox.ValidateBinding(binding) != nil {
				if _, err := s.Get(context.Background(), binding); !errors.Is(err, ErrInvalid) {
					t.Fatal(err)
				}
			}
		})
	}
	if err := s.PutTx(context.Background(), nil, b, e); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := s.PutTx(nil, forbiddenSecretTx{}, b, e); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	var zero SecretStore
	if _, err := zero.Get(context.Background(), b); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	var absent *SecretStore
	if err := absent.PutTx(context.Background(), nil, b, e); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestSecretExactReplayRoundTripAndNoUpdate(t *testing.T) {
	s, pool, ctx := secretDatabase(t)
	b := secretBinding()
	box, e := encryptedFixture(t, b)
	putSecret(t, s, pool, ctx, b, e)
	var before string
	if err := pool.QueryRow(ctx, "SELECT xmin::text FROM protocol_secrets WHERE secret_id=$1 AND version=$2", b.SecretID, b.Version).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := s.PutTx(ctx, tx, b, e); err != nil {
			return err
		}
		return s.PutTx(ctx, tx, b, e)
	}); err != nil {
		t.Fatal(err)
	}
	actual, err := s.Get(ctx, b)
	if err != nil || actual != e {
		t.Fatal("stored envelope changed", err)
	}
	plain, err := box.Open(b, actual)
	defer clear(plain[:])
	if err != nil || plain != ([32]byte{19, 81, 3}) {
		t.Fatal("encrypted storage roundtrip failed")
	}
	var after string
	var count int
	if err := pool.QueryRow(ctx, "SELECT xmin::text FROM protocol_secrets WHERE secret_id=$1 AND version=$2", b.SecretID, b.Version).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM protocol_secrets").Scan(&count); err != nil || count != 1 || before != after {
		t.Fatal("retry inserted or updated immutable row")
	}
}

func TestSecretGetExactBindingHidesWrongOwnership(t *testing.T) {
	s, pool, ctx := secretDatabase(t)
	b := secretBinding()
	_, e := encryptedFixture(t, b)
	putSecret(t, s, pool, ctx, b, e)
	for _, tc := range []struct {
		name   string
		mutate func(*secretbox.Binding)
	}{
		{"secret-id", func(b *secretbox.Binding) { b.SecretID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee" }},
		{"version", func(b *secretbox.Binding) { b.Version++ }},
		{"node", func(b *secretbox.Binding) { b.NodeID = otherNode }},
		{"resource", func(b *secretbox.Binding) { b.ResourceID = command(2).ResourceID }},
		{"generation", func(b *secretbox.Binding) { b.Generation++ }},
		{"credential", func(b *secretbox.Binding) { b.CredentialRevision++ }},
		{"kind", func(b *secretbox.Binding) { b.Kind = secretbox.KindWireGuardPrivateKey }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wrong := b
			tc.mutate(&wrong)
			actual, err := s.Get(ctx, wrong)
			if !errors.Is(err, ErrSecretNotFound) || actual != (secretbox.Envelope{}) {
				t.Fatal("wrong binding returned envelope", err)
			}
		})
	}
}

func TestSecretImmutableConflictNeverOverwrites(t *testing.T) {
	s, pool, ctx := secretDatabase(t)
	b := secretBinding()
	_, e := encryptedFixture(t, b)
	putSecret(t, s, pool, ctx, b, e)
	for _, tc := range []struct {
		name   string
		mutate func(*secretbox.Binding, *secretbox.Envelope)
	}{
		{"node", func(b *secretbox.Binding, _ *secretbox.Envelope) { b.NodeID = otherNode }},
		{"resource", func(b *secretbox.Binding, _ *secretbox.Envelope) { b.ResourceID = command(2).ResourceID }},
		{"generation", func(b *secretbox.Binding, _ *secretbox.Envelope) { b.Generation++ }},
		{"credential", func(b *secretbox.Binding, _ *secretbox.Envelope) { b.CredentialRevision++ }},
		{"kind", func(b *secretbox.Binding, _ *secretbox.Envelope) { b.Kind = secretbox.KindWireGuardPrivateKey }},
		{"key-id", func(_ *secretbox.Binding, e *secretbox.Envelope) { e.KeyID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee" }},
		{"nonce", func(_ *secretbox.Binding, e *secretbox.Envelope) { e.Nonce[0] ^= 1 }},
		{"ciphertext", func(_ *secretbox.Binding, e *secretbox.Envelope) { e.Ciphertext[0] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding, envelope := b, e
			tc.mutate(&binding, &envelope)
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.PutTx(ctx, tx, binding, envelope) })
			if !errors.Is(err, ErrSecretConflict) {
				t.Fatal("immutable change accepted", err)
			}
			if got, err := s.Get(ctx, b); err != nil || got != e {
				t.Fatal("existing envelope changed", err)
			}
		})
	}
}

func TestSecretNonceUniquenessAndNewVersion(t *testing.T) {
	s, pool, ctx := secretDatabase(t)
	b := secretBinding()
	_, e := encryptedFixture(t, b)
	putSecret(t, s, pool, ctx, b, e)
	for _, tc := range []struct {
		name   string
		mutate func(*secretbox.Binding)
	}{
		{"different-id", func(b *secretbox.Binding) { b.SecretID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee" }},
		{"different-version", func(b *secretbox.Binding) { b.Version++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := b
			tc.mutate(&other)
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.PutTx(ctx, tx, other, e) })
			if !errors.Is(err, ErrSecretConflict) {
				t.Fatal("nonce reused", err)
			}
			if _, err := s.Get(ctx, other); !errors.Is(err, ErrSecretNotFound) {
				t.Fatal(err)
			}
		})
	}
	next := b
	next.Version++
	_, fresh := encryptedFixture(t, next)
	putSecret(t, s, pool, ctx, next, fresh)
	if got, err := s.Get(ctx, next); err != nil || got != fresh {
		t.Fatal(err)
	}

	other := b
	other.SecretID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
	differentKey := e
	differentKey.KeyID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	putSecret(t, s, pool, ctx, other, differentKey)
}

func TestSecretSealAgainConflictsInsteadOfReencryptingExistingVersion(t *testing.T) {
	s, pool, ctx := secretDatabase(t)
	b := secretBinding()
	box, e := encryptedFixture(t, b)
	putSecret(t, s, pool, ctx, b, e)
	fresh, err := box.Seal(b, [32]byte{19, 81, 3})
	if err != nil || fresh == e {
		t.Fatal("synthetic random nonce did not change")
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.PutTx(ctx, tx, b, fresh) })
	if !errors.Is(err, ErrSecretConflict) {
		t.Fatal("re-encryption replaced immutable envelope", err)
	}
}

func TestSecretRollbackIsAtomicWithDesiredAndOutbox(t *testing.T) {
	s, pool, ctx := secretDatabase(t)
	b := secretBinding()
	_, e := encryptedFixture(t, b)
	if _, err := pool.Exec(ctx, "CREATE TABLE secret_domain_fixture(id uuid PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	stop := errors.New("synthetic domain rollback")
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO secret_domain_fixture(id) VALUES($1)", b.ResourceID); err != nil {
			return err
		}
		if err := s.PutTx(ctx, tx, b, e); err != nil {
			return err
		}
		c := command(1)
		if _, err := PublishTx(ctx, tx, c); err != nil {
			return err
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, b); !errors.Is(err, ErrSecretNotFound) {
		t.Fatal("secret survived rollback", err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM secret_domain_fixture)+(SELECT count(*) FROM sync_resources)+(SELECT count(*) FROM sync_commands)`).Scan(&count); err != nil || count != 0 {
		t.Fatal("domain/outbox survived rollback", err)
	}
}

func TestSecretConflictCallerRollsBackOtherDomainChanges(t *testing.T) {
	s, pool, ctx := secretDatabase(t)
	b := secretBinding()
	_, e := encryptedFixture(t, b)
	putSecret(t, s, pool, ctx, b, e)
	if _, err := pool.Exec(ctx, "CREATE TABLE secret_domain_fixture(id uuid PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	conflict := e
	conflict.Ciphertext[0] ^= 1
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO secret_domain_fixture(id) VALUES($1)", b.ResourceID); err != nil {
			return err
		}
		if _, err := PublishTx(ctx, tx, command(1)); err != nil {
			return err
		}
		return s.PutTx(ctx, tx, b, conflict)
	})
	if !errors.Is(err, ErrSecretConflict) {
		t.Fatal(err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM secret_domain_fixture)+(SELECT count(*) FROM sync_resources)+(SELECT count(*) FROM sync_commands)`).Scan(&count); err != nil || count != 0 {
		t.Fatal("caller did not roll back whole transaction", err)
	}
	if got, err := s.Get(ctx, b); err != nil || got != e {
		t.Fatal("conflict damaged prior secret", err)
	}
}

func TestSecretNonceCollisionRollsBackNewDesiredAndOutbox(t *testing.T) {
	s, pool, ctx := secretDatabase(t)
	b := secretBinding()
	_, e := encryptedFixture(t, b)
	putSecret(t, s, pool, ctx, b, e)
	if _, err := pool.Exec(ctx, "CREATE TABLE secret_domain_fixture(id uuid PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	other := b
	other.SecretID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	other.ResourceID = command(2).ResourceID
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO secret_domain_fixture(id) VALUES($1)", other.ResourceID); err != nil {
			return err
		}
		if _, err := PublishTx(ctx, tx, command(2)); err != nil {
			return err
		}
		return s.PutTx(ctx, tx, other, e)
	})
	if !errors.Is(err, ErrSecretConflict) {
		t.Fatal("nonce collision not reported", err)
	}
	if _, err := s.Get(ctx, other); !errors.Is(err, ErrSecretNotFound) {
		t.Fatal(err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM secret_domain_fixture)+(SELECT count(*) FROM sync_resources)+(SELECT count(*) FROM sync_commands)`).Scan(&count); err != nil || count != 0 {
		t.Fatal("nonce collision left domain/outbox state", err)
	}
	if actual, err := s.Get(ctx, b); err != nil || actual != e {
		t.Fatal("nonce collision damaged original envelope", err)
	}
}

func TestSecretConcurrentIdenticalAndConflictingWriters(t *testing.T) {
	for _, identical := range []bool{true, false} {
		t.Run(fmt.Sprint(identical), func(t *testing.T) {
			s, pool, ctx := secretDatabase(t)
			b := secretBinding()
			box, e := encryptedFixture(t, b)
			envelopes := make([]secretbox.Envelope, 8)
			for i := range envelopes {
				envelopes[i] = e
				if !identical {
					var err error
					envelopes[i], err = box.Seal(b, [32]byte{19, 81, 3})
					if err != nil {
						t.Fatal("cannot seal concurrent fixture")
					}
				}
			}
			var wg sync.WaitGroup
			results := make(chan error, len(envelopes))
			for _, envelope := range envelopes {
				wg.Add(1)
				go func(e secretbox.Envelope) {
					defer wg.Done()
					results <- pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.PutTx(ctx, tx, b, e) })
				}(envelope)
			}
			wg.Wait()
			close(results)
			successes, conflicts := 0, 0
			for err := range results {
				if err == nil {
					successes++
				} else if errors.Is(err, ErrSecretConflict) {
					conflicts++
				} else {
					t.Fatal("unexpected concurrent failure", err)
				}
			}
			if identical && successes != 8 || !identical && (successes != 1 || conflicts != 7) {
				t.Fatalf("success=%d conflicts=%d", successes, conflicts)
			}
			var count int
			if err := pool.QueryRow(ctx, "SELECT count(*) FROM protocol_secrets").Scan(&count); err != nil || count != 1 {
				t.Fatal("concurrent duplicates", err)
			}
		})
	}
}

func TestSecretCommitFailureRollsBackEnvelopeDesiredAndOutbox(t *testing.T) {
	s, pool, ctx := secretDatabase(t)
	b := secretBinding()
	_, e := encryptedFixture(t, b)
	if _, err := pool.Exec(ctx, `CREATE TABLE secret_domain_fixture(id uuid PRIMARY KEY);
CREATE TABLE secret_deferred_guard(id uuid REFERENCES secret_domain_fixture(id) DEFERRABLE INITIALLY DEFERRED);
CREATE FUNCTION secret_fail_at_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO secret_deferred_guard(id) VALUES('eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee'); RETURN NEW; END; $$;
CREATE TRIGGER secret_commit_guard AFTER INSERT ON protocol_secrets FOR EACH ROW EXECUTE FUNCTION secret_fail_at_commit()`); err != nil {
		t.Fatal(err)
	}
	accepted := false
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO secret_domain_fixture(id) VALUES($1)", b.ResourceID); err != nil {
			return err
		}
		if err := s.PutTx(ctx, tx, b, e); err != nil {
			return err
		}
		accepted = true
		_, err := PublishTx(ctx, tx, command(1))
		return err
	})
	if !accepted || err == nil {
		t.Fatal("fixture did not fail at commit")
	}
	if _, err := s.Get(ctx, b); !errors.Is(err, ErrSecretNotFound) {
		t.Fatal("uncommitted secret visible", err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM secret_domain_fixture)+(SELECT count(*) FROM sync_resources)+(SELECT count(*) FROM sync_commands)`).Scan(&count); err != nil || count != 0 {
		t.Fatal("partial commit", err)
	}
}

func TestSecretDirectSQLConstraintsRejectNullAndMalformedMetadata(t *testing.T) {
	s, pool, ctx := secretDatabase(t)
	_ = s
	b := secretBinding()
	_, e := encryptedFixture(t, b)
	for _, tc := range []struct {
		name  string
		index int
		value any
	}{
		{"secret-null", 0, nil}, {"secret-zero", 0, "00000000-0000-0000-0000-000000000000"},
		{"version-null", 1, nil}, {"version-zero", 1, int64(0)},
		{"node-null", 2, nil}, {"node-zero", 2, "00000000-0000-0000-0000-000000000000"},
		{"resource-null", 3, nil}, {"resource-zero", 3, "00000000-0000-0000-0000-000000000000"},
		{"generation-null", 4, nil}, {"generation-zero", 4, int64(0)},
		{"credential-null", 5, nil}, {"credential-zero", 5, int64(0)},
		{"kind-null", 6, nil}, {"kind-unknown", 6, "wireguard.unknown"},
		{"format-null", 7, nil}, {"format-zero", 7, int16(0)}, {"format-future", 7, int16(2)},
		{"key-null", 8, nil}, {"key-zero", 8, "00000000-0000-0000-0000-000000000000"},
		{"nonce-null", 9, nil}, {"nonce-short", 9, make([]byte, 11)}, {"nonce-long", 9, make([]byte, 13)},
		{"cipher-null", 10, nil}, {"cipher-short", 10, make([]byte, 47)}, {"cipher-long", 10, make([]byte, 49)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []any{b.SecretID, b.Version, b.NodeID, b.ResourceID, b.Generation, b.CredentialRevision, b.Kind, int16(e.Format), e.KeyID, e.Nonce[:], e.Ciphertext[:]}
			args[tc.index] = tc.value
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `INSERT INTO protocol_secrets(secret_id,version,node_id,resource_id,generation,credential_revision,kind,format,key_id,nonce,ciphertext) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, args...)
				return err
			})
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || (pgErr.Code != "23502" && pgErr.Code != "23514") {
				t.Fatal("expected direct SQL constraint rejection", err)
			}
		})
	}
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM protocol_secrets").Scan(&count); err != nil || count != 0 {
		t.Fatal("invalid rows persisted", err)
	}
}

func TestSecretCancellationAndDatabaseFailureStayDistinctFromNotFound(t *testing.T) {
	s, pool, ctx := secretDatabase(t)
	b := secretBinding()
	_, e := encryptedFixture(t, b)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if value, err := s.Get(canceled, b); !errors.Is(err, context.Canceled) || value != (secretbox.Envelope{}) {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutTx(canceled, tx, b, e); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	tx.Rollback(ctx)
	expired, done := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer done()
	if _, err := s.Get(expired, b); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "ALTER TABLE protocol_secrets RENAME TO secret_fixture_missing"); err != nil {
		t.Fatal(err)
	}
	if value, err := s.Get(ctx, b); !errors.Is(err, ErrSecretStorage) || errors.Is(err, ErrSecretNotFound) || value != (secretbox.Envelope{}) {
		t.Fatal("DB failure became NotFound", err)
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.PutTx(ctx, tx, b, e) })
	if !errors.Is(err, ErrSecretStorage) || strings.Contains(err.Error(), "protocol_secrets") {
		t.Fatal("raw SQL details escaped")
	}
}

func TestSecretClosedPoolAndClosedTransactionAreSanitized(t *testing.T) {
	s, pool, ctx := secretDatabase(t)
	b := secretBinding()
	_, e := encryptedFixture(t, b)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	pool.Close()
	if actual, err := s.Get(ctx, b); !errors.Is(err, ErrSecretStorage) || errors.Is(err, ErrSecretNotFound) || actual != (secretbox.Envelope{}) {
		t.Fatal("closed pool was not a storage failure", err)
	}
	if err := s.PutTx(ctx, tx, b, e); !errors.Is(err, ErrSecretStorage) || strings.Contains(err.Error(), "closed") {
		t.Fatal("closed transaction details escaped", err)
	}
}

func TestSecretMigrationUpgradeFrom0002PreservesExistingData(t *testing.T) {
	pool, ctx := databaseEmpty(t)
	if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations (name text PRIMARY KEY, sha256 text NOT NULL, applied_at timestamptz NOT NULL DEFAULT clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"0001_sync.sql", "0002_accounting.sql"} {
		body, err := migrations.Files.ReadFile(name)
		if err != nil {
			t.Fatal("old migration fixture unavailable")
		}
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(body)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations(name,sha256) VALUES($1,$2)`, name, fmt.Sprintf("%x", sha256.Sum256(body)))
			return err
		}); err != nil {
			t.Fatal("old schema fixture failed")
		}
	}
	q := NewQueue(pool)
	mustPublish(t, q, ctx, command(1))
	if _, err := pool.Exec(ctx, "INSERT INTO accounting_user_totals(user_id,upload_bytes,download_bytes) VALUES($1,42,84)", secretID); err != nil {
		t.Fatal(err)
	}
	var before string
	if err := pool.QueryRow(ctx, "SELECT sha256 FROM schema_migrations WHERE name='0002_accounting.sql'").Scan(&before); err != nil {
		t.Fatal(err)
	}

	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	var after string
	var count int
	if err := pool.QueryRow(ctx, "SELECT sha256 FROM schema_migrations WHERE name='0002_accounting.sql'").Scan(&after); err != nil || before != after {
		t.Fatal("older migration changed", err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM sync_commands").Scan(&count); err != nil || count != 1 {
		t.Fatal("upgrade lost prior queue", err)
	}
	var uploaded, downloaded int64
	if err := pool.QueryRow(ctx, "SELECT upload_bytes,download_bytes FROM accounting_user_totals WHERE user_id=$1", secretID).Scan(&uploaded, &downloaded); err != nil || uploaded != 42 || downloaded != 84 {
		t.Fatal("upgrade lost accounting data", err)
	}
	s, err := NewSecretStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	b := secretBinding()
	_, e := encryptedFixture(t, b)
	putSecret(t, s, pool, ctx, b, e)
}
