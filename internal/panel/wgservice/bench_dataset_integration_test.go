package wgservice

import (
	"context"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
)

type cloneSpec struct {
	table, where string
	set          map[string]string
}

func cloneRows(t *testing.T, ctx context.Context, tx pgx.Tx, n int, spec cloneSpec) {
	t.Helper()
	rows, err := tx.Query(ctx, `SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=$1 AND is_generated='NEVER' AND is_identity='NO' ORDER BY ordinal_position`, spec.table)
	if err != nil {
		t.Fatal(err)
	}
	var cols, vals string
	for rows.Next() {
		var c string
		if err = rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		v := "t." + pgx.Identifier{c}.Sanitize()
		if e, ok := spec.set[c]; ok {
			v = e
		}
		if cols != "" {
			cols += ","
			vals += ","
		}
		cols += pgx.Identifier{c}.Sanitize()
		vals += v
	}
	rows.Close()
	q := fmt.Sprintf(`INSERT INTO %s(%s) SELECT %s FROM %s t, generate_series(1,%d) g WHERE %s`, pgx.Identifier{spec.table}.Sanitize(), cols, vals, pgx.Identifier{spec.table}.Sanitize(), n, spec.where)
	if _, err = tx.Exec(ctx, q); err != nil {
		t.Fatalf("%s: %v", spec.table, err)
	}
}

func benchDataset(t *testing.T) *wgServicePGFixture {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	f.peer(t, a, wgServicePGNodeOne)
	n := 400
	u := `md5('u'||g)::uuid`
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			return err
		}
		res := fmt.Sprintf("t.resource_id='%s'", a.ResourceID)
		cloneRows(t, f.ctx, tx, n, cloneSpec{"user_accounts", res, map[string]string{
			"resource_id": u, "username": `'bench'||lpad(g::text,3,'0')`,
			"policy": `t.policy || jsonb_build_object('l2tp_enabled', true, 'openvpn_enabled', true, 'anyconnect_enabled', true, 'volume_bytes', CASE WHEN g % 10 = 0 THEN 1000000 ELSE 50000000000 END)`}})
		cloneRows(t, f.ctx, tx, n, cloneSpec{"user_assignments", fmt.Sprintf("t.resource_id='%s'", a.ResourceID), map[string]string{"resource_id": u}})
		cloneRows(t, f.ctx, tx, n, cloneSpec{"user_wireguard_bindings", fmt.Sprintf("t.user_resource_id='%s'", a.ResourceID), map[string]string{"user_resource_id": u, "peer_resource_id": `md5('p'||g)::uuid`}})
		cloneRows(t, f.ctx, tx, n, cloneSpec{"wireguard_placements", "t.resource_id IN (SELECT peer_resource_id FROM user_wireguard_bindings WHERE user_resource_id='" + a.ResourceID + "')", map[string]string{
			"resource_id": `md5('p'||g)::uuid`, "provision_command_id": `md5('c'||g)::uuid`, "command_id": `md5('c'||g)::uuid`,
			"address_ipv4": `'10.200.0.0'::inet + g`, "public_key": `sha256(('k'||g)::bytea)`, "state": `'active'`, "revision": `1`}})
		cloneRows(t, f.ctx, tx, n, cloneSpec{"wireguard_user_policy_intents", fmt.Sprintf("t.user_id='%s'", a.ResourceID), map[string]string{"user_id": u}})
		if _, err := tx.Exec(f.ctx, `INSERT INTO wireguard_user_meters(user_id,meter_epoch,first_observed_unix) SELECT md5('u'||g)::uuid, md5('m'||g)::uuid, 0 FROM generate_series(1,$1) g`, n); err != nil {
			return err
		}
		if _, err := tx.Exec(f.ctx, `INSERT INTO accounting_user_totals(user_id,upload_bytes,download_bytes) SELECT md5('u'||g)::uuid, 1000*g, 3000*g FROM generate_series(1,$1) g`, n); err != nil {
			return err
		}
		if _, err := tx.Exec(f.ctx, `INSERT INTO accounting_protocol_totals(user_id,protocol,upload_bytes,download_bytes) SELECT md5('u'||g)::uuid, 'openvpn', 10*g, 30*g FROM generate_series(1,$1) g WHERE g % 4 = 0`, n); err != nil {
			return err
		}
		if _, err := tx.Exec(f.ctx, `INSERT INTO remote_nodes(id, address, ssh_port, region, status, protocols, credential_hash) VALUES (2, '127.0.0.2', 9, 'a', 'active', '{l2tp}', decode(repeat('ab',32),'hex')), (3, '127.0.0.3', 9, 'b', 'active', '{l2tp}', decode(repeat('cd',32),'hex'))`); err != nil {
			return err
		}
		_, err := tx.Exec(f.ctx, `INSERT INTO remote_usage(node_id,username,upload_bytes,download_bytes,owner_id,upload_mark,download_mark)
SELECT nd, 'bench'||lpad(g::text,3,'0'), 5000*g, 9000*g, CASE WHEN g % 50 = 0 THEN NULL ELSE md5('u'||g)::uuid END, 0, 0 FROM generate_series(1,$1) g, (VALUES (2),(3)) v(nd)`, n)
		if err != nil {
			return err
		}
		_, err = tx.Exec(f.ctx, `INSERT INTO remote_usage_baselines(user_id,node_id,upload_bytes,download_bytes) SELECT md5('u'||g)::uuid, 2, 7000*g, 100*g FROM generate_series(1,$1) g WHERE g % 7 = 0`, n)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}
