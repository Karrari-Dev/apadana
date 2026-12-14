package postgres

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type wgCancelDiagnostic struct {
	firstCode, firstMessage, firstStage string
	lastStage                           string
	calls                               int
}

var wgCancelDiagnosticLiteral = regexp.MustCompile(`'[^']*'|[A-Za-z0-9+/=_-]{36,}`)

func (d *wgCancelDiagnostic) stage(method, query string) string {
	d.calls++

	label := "other"
	for _, table := range []string{"wireguard_cancellations", "wireguard_placements", "wireguard_operations", "wireguard_rekeys", "protocol_secrets", "sync_resources", "sync_commands", "user_wireguard_bindings", "accounting_lifetimes"} {
		if strings.Contains(query, table) {
			label = table
			break
		}
	}
	if strings.Contains(query, "pg_advisory_xact_lock") {
		label = "advisory_lock"
	}
	d.lastStage = method + ":" + label
	return d.lastStage
}

func (d *wgCancelDiagnostic) capture(stage string, err error) {
	if d.firstCode != "" {
		return
	}
	var server *pgconn.PgError
	if !errors.As(err, &server) {
		return
	}
	d.firstCode, d.firstStage = server.Code, stage
	message := strings.Join(strings.Fields(server.Message), " ")
	message = wgCancelDiagnosticLiteral.ReplaceAllString(message, "[REDACTED]")
	if len(message) > 256 {
		message = message[:256]
	}
	d.firstMessage = message
}

type wgCancelDiagnosticTx struct {
	pgx.Tx
	d *wgCancelDiagnostic
}

func (tx wgCancelDiagnosticTx) Exec(ctx context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	stage := tx.d.stage("exec", query)
	tag, err := tx.Tx.Exec(ctx, query, args...)
	tx.d.capture(stage, err)
	return tag, err
}

type wgCancelDiagnosticRow struct {
	pgx.Row
	d     *wgCancelDiagnostic
	stage string
}

func (r wgCancelDiagnosticRow) Scan(dest ...any) error {
	err := r.Row.Scan(dest...)
	r.d.capture(r.stage, err)
	return err
}

func (tx wgCancelDiagnosticTx) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	stage := tx.d.stage("queryrow", query)
	return wgCancelDiagnosticRow{tx.Tx.QueryRow(ctx, query, args...), tx.d, stage}
}

type wgCancelDiagnosticRows struct {
	pgx.Rows
	d     *wgCancelDiagnostic
	stage string
}

func (r wgCancelDiagnosticRows) Scan(dest ...any) error {
	err := r.Rows.Scan(dest...)
	r.d.capture(r.stage, err)
	return err
}
func (r wgCancelDiagnosticRows) Err() error {
	err := r.Rows.Err()
	r.d.capture(r.stage, err)
	return err
}

func (tx wgCancelDiagnosticTx) Query(ctx context.Context, query string, args ...any) (pgx.Rows, error) {
	stage := tx.d.stage("query", query)
	rows, err := tx.Tx.Query(ctx, query, args...)
	tx.d.capture(stage, err)
	if err != nil {
		return rows, err
	}
	return wgCancelDiagnosticRows{rows, tx.d, stage}, nil
}

func (tx wgCancelDiagnosticTx) Commit(ctx context.Context) error {
	stage := tx.d.stage("commit", "")
	err := tx.Tx.Commit(ctx)
	tx.d.capture(stage, err)
	return err
}

func TestWGCancelPGDiagnostic(t *testing.T) {
	for _, retire := range []bool{false, true} {
		name := "disabled"
		if retire {
			name = "retired"
		}
		t.Run(name, func(t *testing.T) {
			f := cancelPGSetup(t)
			tx, err := f.pool.Begin(f.ctx)
			if err != nil {
				t.Fatal("diagnostic private transaction unavailable")
			}
			defer func() {
				cleanup, done := context.WithTimeout(context.Background(), 5*time.Second)
				defer done()
				_ = tx.Rollback(cleanup)
			}()
			diagnostic := &wgCancelDiagnostic{}
			wrapped := wgCancelDiagnosticTx{tx, diagnostic}
			_, err = f.store.CancelNeverDispatchedTx(f.ctx, wrapped, testNode, f.intent.ResourceID, cancelOperation(901), 1, 1, retire)
			phase := "body"
			if err == nil {
				phase = "commit"
				err = wrapped.Commit(f.ctx)
			}
			kind := "none"
			if err != nil {
				kind = "other"
				if errors.Is(err, ErrWGStorage) {
					kind = "storage"
				} else if errors.Is(err, ErrWGConflict) {
					kind = "conflict"
				}
			}
			t.Logf("cancel_diagnostic phase=%s public_error=%s first_sqlstate=%q first_message=%q first_stage=%s last_stage=%s calls=%d", phase, kind, diagnostic.firstCode, diagnostic.firstMessage, diagnostic.firstStage, diagnostic.lastStage, diagnostic.calls)
			if err != nil {
				t.Fatal("real positive cancellation failed; bounded first PostgreSQL diagnostic is recorded above")
			}
			f.requireClosed(t)
		})
	}
}
