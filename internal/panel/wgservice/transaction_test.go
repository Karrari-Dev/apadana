package wgservice

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"reflect"
	"testing"
)

type txTestTx struct {
	pgx.Tx
	events    *[]string
	commitErr error
}

func (t *txTestTx) Commit(ctx context.Context) error {
	*t.events = append(*t.events, "commit")
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return t.commitErr
}
func (t *txTestTx) Rollback(context.Context) error {
	*t.events = append(*t.events, "rollback")
	return nil
}

func TestShortTxCancellationAndCompletionOrdering(t *testing.T) {
	for _, kind := range []string{"success", "cancel-before-begin", "begin-failure", "nil-transaction", "callback-failure", "cancel-before-commit", "commit-failure"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			events := []string{}
			failure := errors.New("synthetic transaction failure")
			tx := &txTestTx{events: &events}
			if kind == "cancel-before-begin" {
				cancel()
			}
			if kind == "commit-failure" {
				tx.commitErr = failure
			}
			err := withShortTx(ctx, func(context.Context) (pgx.Tx, error) {
				events = append(events, "begin")
				if kind == "begin-failure" {
					return nil, failure
				}
				if kind == "nil-transaction" {
					return nil, nil
				}
				return tx, nil
			}, func(context.Context, pgx.Tx) error {
				events = append(events, "body")
				if kind == "callback-failure" {
					return failure
				}
				if kind == "cancel-before-commit" {
					cancel()
				}
				return nil
			})
			expected := map[string][]string{
				"success":             {"begin", "body", "commit", "rollback"},
				"cancel-before-begin": {}, "begin-failure": {"begin"}, "nil-transaction": {"begin"},
				"callback-failure": {"begin", "body", "rollback"}, "cancel-before-commit": {"begin", "body", "rollback"},
				"commit-failure": {"begin", "body", "commit", "rollback"},
			}[kind]
			if !reflect.DeepEqual(events, expected) {
				t.Fatal("transaction work/cleanup order changed")
			}
			if kind == "success" && err != nil || kind != "success" && err == nil {
				t.Fatal("transaction result lost failure")
			}
			if (kind == "cancel-before-begin" || kind == "cancel-before-commit") && !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation was lost")
			}
		})
	}
}
