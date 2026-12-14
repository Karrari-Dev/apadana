package wgservice

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type publicNodeCatalogTrace struct{ queries atomic.Int32 }

func (t *publicNodeCatalogTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if strings.Contains(d.SQL, "FROM user_locations WHERE node_id=ANY") {
		t.queries.Add(1)
	}
	return ctx
}
func (*publicNodeCatalogTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestPublicNodeIDsPGOneBatchFor200ResponseRowsAndCurrentAuthority(t *testing.T) {
	pool, ctx := wgServicePGDatabase(t)
	idStore, err := identity.NewStore(pool)
	if err != nil {
		t.Fatal("identity fixture")
	}
	token := [32]byte{19, 9}
	phc := "$argon2id$v=19$m=65536,t=3,p=4$" + base64.RawStdEncoding.EncodeToString(make([]byte, 16)) + "$" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	if _, err := idStore.Setup(ctx, "PublicNodeFixture", phc, token, time.Now().Add(time.Hour)); err != nil {
		t.Fatal("synthetic administrator storage/session fixture")
	}
	u, err := users.NewStore(pool)
	if err != nil {
		t.Fatal("users fixture")
	}
	wg, err := postgres.NewWireGuardStore(pool)
	if err != nil {
		t.Fatal("WG fixture")
	}
	secrets, err := postgres.NewSecretStore(pool)
	if err != nil {
		t.Fatal("secret store fixture")
	}
	box, err := secretbox.New(map[string][32]byte{wgServicePGKeyID: {17, 19, 21}}, wgServicePGKeyID)
	if err != nil {
		t.Fatal("synthetic box")
	}
	nodes := make([]string, 10)
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		for i := range nodes {
			nodes[i] = fmt.Sprintf("%08x-1111-4111-8111-111111111111", i+1)
			if err := u.RegisterLocationTx(ctx, tx, users.Location{ID: int64(i + 1), NodeID: nodes[i], Name: fmt.Sprintf("Node%d", i+1), Main: i == 0}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal("real catalog registrations")
	}
	trace := new(publicNodeCatalogTrace)
	cfg := pool.Config().Copy()
	cfg.ConnConfig.Tracer = trace
	measured, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("measured schema connection")
	}
	defer measured.Close()
	s, err := New(Config{Pool: measured, Identity: idStore, Users: u, WireGuard: wg, Secrets: secrets, Box: box, Interfaces: map[string]string{nodes[0]: wgServicePGInterfaceOne}})
	if err != nil {
		t.Fatal("real authority user service")
	}

	rows := make([]users.Account, 200)
	flattened := make([]string, 0, 2000)
	for i := range rows {
		rows[i].NodeIDs = append([]string(nil), nodes...)
		flattened = append(flattened, rows[i].NodeIDs...)
	}
	t.Run("batch-200x10-and-detached-map", func(t *testing.T) {
		trace.queries.Store(0)
		got, err := s.PublicNodeIDs(ctx, token, flattened)
		if err != nil || len(got) != 10 || trace.queries.Load() != 1 {
			t.Fatal("catalog page projection was not one deduplicated batch")
		}
		for i, n := range nodes {
			if got[n] != int64(i+1) {
				t.Fatal("immutable public catalog mapping changed")
			}
		}
		got[nodes[0]] = 9999
		again, err := s.PublicNodeIDs(ctx, token, []string{nodes[0]})
		if err != nil || again[nodes[0]] != 1 {
			t.Fatal("result map mutated catalog/cache")
		}
	})
	t.Run("unknown-fails-without-partial-map", func(t *testing.T) {
		trace.queries.Store(0)
		bad := append(append([]string(nil), nodes...), "ffffffff-ffff-4fff-8fff-ffffffffffff")
		out, err := s.PublicNodeIDs(ctx, token, bad)
		if out != nil || err != ErrNotFound || trace.queries.Load() != 1 {
			t.Fatal("unknown node returned partial catalog or per-node SQL")
		}
	})
	t.Run("empty-authenticated-no-catalog-query", func(t *testing.T) {
		trace.queries.Store(0)
		out, err := s.PublicNodeIDs(ctx, token, nil)
		if err != nil || len(out) != 0 || trace.queries.Load() != 0 {
			t.Fatal("empty projection skipped auth or performed catalog query")
		}
	})
	t.Run("invalid-bounded-input", func(t *testing.T) {
		for _, in := range [][]string{{"invalid"}, make([]string, 10001)} {
			if out, err := s.PublicNodeIDs(ctx, token, in); out != nil || err != ErrInvalid {
				t.Fatal("invalid catalog input accepted")
			}
		}
	})
	t.Run("current-session-not-cached", func(t *testing.T) {
		if _, err := pool.Exec(ctx, `UPDATE identity_sessions SET revoked_at=clock_timestamp() WHERE token_hash=$1`, token[:]); err != nil {
			t.Fatal("synthetic session revocation")
		}
		trace.queries.Store(0)
		if out, err := s.PublicNodeIDs(ctx, token, nodes); out != nil || err != ErrUnauthorized || trace.queries.Load() != 0 {
			t.Fatal("revoked administrator reached catalog")
		}
	})
}
