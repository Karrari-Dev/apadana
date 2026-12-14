package wgservice

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func ProofBundle(t *testing.T) (*Service, *pgxpool.Pool, context.Context, [32]byte, [32]byte) {
	t.Helper()
	f := managedPG(t)
	return f.service, f.pool, f.ctx, f.token, managedOpenVPNKey(f)
}
