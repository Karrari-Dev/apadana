package panelapi

import (
	"context"
	"strings"

	"apadana.local/apadana/db/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openSeatPool(ctx context.Context, cfg *pgxpool.Config, user string) (*pgxpool.Pool, error) {
	entries, err := migrations.Manifest()
	if err != nil || len(entries) == 0 {
		return nil, ErrStorage
	}
	var want strings.Builder
	for i, e := range entries {
		if i > 0 {
			want.WriteByte('\n')
		}
		want.WriteString(e.Name + " " + e.SHA256)
	}
	cfg.MaxConns = 1
	cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, ErrStorage
	}
	var sameUser, unixSocket bool
	var applied string
	if err = pool.QueryRow(ctx, `SELECT current_user=$1 AND session_user=$1, inet_server_addr() IS NULL, COALESCE((SELECT string_agg(name||' '||sha256, E'\n' ORDER BY name COLLATE "C") FROM schema_migrations),'')`, user).Scan(&sameUser, &unixSocket, &applied); err != nil || !sameUser || !unixSocket || applied != want.String() {
		pool.Close()
		return nil, ErrStorage
	}
	return pool, nil
}
