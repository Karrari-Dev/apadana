package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestAcknowledgeTxRejectsInvalidBeforeDatabase(t *testing.T) {
	if err := AcknowledgeTx(nil, forbiddenSecretTx{}, testNode, command(1).ID, otherNode, make([]byte, 32)); !errors.Is(err, ErrInvalid) {
		t.Fatal("nil context accepted")
	}
	if err := AcknowledgeTx(context.Background(), nil, testNode, command(1).ID, otherNode, make([]byte, 32)); !errors.Is(err, ErrInvalid) {
		t.Fatal("nil transaction accepted")
	}
	if err := AcknowledgeTx(context.Background(), forbiddenSecretTx{}, testNode, command(1).ID, otherNode, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid digest reached database")
	}
}

func TestAcknowledgeTxRollsBackTogetherWithDomainReceipt(t *testing.T) {
	pool, ctx := database(t)
	q := NewQueue(pool)
	mustPublish(t, q, ctx, command(1))
	items, err := q.Claim(ctx, testNode, 1, time.Minute)
	if err != nil || len(items) != 1 {
		t.Fatal("claim fixture failed")
	}
	d := items[0]
	if _, err := pool.Exec(ctx, `CREATE TABLE ack_domain_fixture(command_id uuid PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	stop := errors.New("synthetic domain failure after ack")
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := AcknowledgeTx(ctx, tx, d.NodeID, d.ID, d.LeaseToken, d.Digest); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ack_domain_fixture(command_id) VALUES($1)`, d.ID); err != nil {
			return err
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatal("expected whole-transaction rollback")
	}
	var state, token string
	var count int
	if err := pool.QueryRow(ctx, `SELECT state,lease_token::text FROM sync_commands WHERE id=$1`, d.ID).Scan(&state, &token); err != nil || state != "leased" || token != d.LeaseToken {
		t.Fatal("ACK escaped rollback")
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ack_domain_fixture`).Scan(&count); err != nil || count != 0 {
		t.Fatal("domain receipt escaped rollback")
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := AcknowledgeTx(ctx, tx, d.NodeID, d.ID, d.LeaseToken, d.Digest); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO ack_domain_fixture(command_id) VALUES($1)`, d.ID)
		return err
	})
	if err != nil {
		t.Fatal("valid atomic ACK commit failed")
	}
	if err := q.Acknowledge(ctx, d.NodeID, d.ID, d.LeaseToken, d.Digest); err != nil {
		t.Fatal("committed ACK replay was not idempotent")
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM sync_commands WHERE id=$1`, d.ID).Scan(&state); err != nil || state != "applied" {
		t.Fatal("valid ACK not applied")
	}
}
