package wgservice

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type closeCount struct{ calls atomic.Int64 }

func (c *closeCount) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	c.calls.Add(1)
	return ctx
}

func (c *closeCount) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func closeRemoteFixture(t *testing.T) (*wgServicePGFixture, *Service, *closeCount, []string) {
	f := wgServicePGSetup(t)
	input := wgServicePGInput()
	input.Username = "RemoteTemplate"
	template := f.create(t, input).Account
	var cols string
	if err := f.pool.QueryRow(f.ctx, `SELECT string_agg(quote_ident(column_name), ',' ORDER BY ordinal_position) FROM information_schema.columns
		WHERE table_schema=current_schema() AND table_name='user_accounts' AND column_name NOT IN ('id','username','resource_id') AND is_generated='NEVER'`).Scan(&cols); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO user_accounts(username,resource_id,`+cols+`) SELECT 'rq'||lpad(g::text,3,'0'), gen_random_uuid(), `+cols+` FROM user_accounts, generate_series(1,399) g WHERE id=$1`, template.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE user_accounts SET policy=jsonb_set(policy,'{volume_bytes}','1000') WHERE username IN ('rq010','rq020','rq030','rq040','rq050')`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO remote_nodes(id, address, ssh_port, region, status, protocols, credential_hash) VALUES (2, '127.0.0.1', 9, 'a', 'active', '{l2tp}', decode(repeat('ab',32),'hex'))`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO remote_assignments(node_id,user_id,username) SELECT 2, id, username FROM user_accounts WHERE NOT deleted`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO remote_usage(node_id,username,upload_bytes,download_bytes,owner_id,upload_mark,download_mark) SELECT 2, username, 3000, 3000, resource_id, 3000, 3000 FROM user_accounts WHERE NOT deleted`); err != nil {
		t.Fatal(err)
	}
	var names []string
	rows, err := f.pool.Query(f.ctx, `SELECT username FROM remote_assignments WHERE node_id=2 ORDER BY username`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	rows.Close()
	cfg := f.pool.Config()
	count := &closeCount{}
	cfg.ConnConfig.Tracer = count
	counted, err := pgxpool.NewWithConfig(f.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(counted.Close)
	s, err := New(Config{Pool: counted, Identity: f.identity, Users: f.users, WireGuard: f.wg, Secrets: f.secrets, Box: f.box, Interfaces: map[string]string{wgServicePGNodeOne: wgServicePGInterfaceOne}})
	if err != nil {
		t.Fatal(err)
	}
	return f, s, count, names
}

func TestAccessRowsMatchOneByOne(t *testing.T) {
	f, s, _, _ := closeRemoteFixture(t)
	var ids []string
	rows, err := f.pool.Query(f.ctx, `SELECT upper(resource_id::text) FROM user_accounts WHERE NOT deleted ORDER BY id LIMIT 60`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	all, err := accessRows(f.ctx, f.pool, ids)
	if err != nil || len(all) != len(ids) {
		t.Fatalf("batch %v %d", err, len(all))
	}
	for _, id := range ids {
		one, err := accessRows(f.ctx, f.pool, []string{id})
		if err != nil {
			t.Fatal(err)
		}
		a, b := all[id], one[id]
		a.now, b.now = 0, 0
		if fmt.Sprint(a) != fmt.Sprint(b) || a.remoteUp != 3000 {
			t.Fatalf("%s batch %+v one %+v", id, a, b)
		}
	}
	_ = s
}
