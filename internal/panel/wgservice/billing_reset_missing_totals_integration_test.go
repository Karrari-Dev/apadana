package wgservice

import (
	"context"
	"testing"

	"apadana.local/apadana/internal/platform/postgres"
)

func TestManagedPGResetDistinguishesFreshAndBrokenCentralLedger(t *testing.T) {
	for _, broken := range []bool{false, true} {
		name := "fresh without a registered lifetime"
		if broken {
			name = "registered lifetime missing its total"
		}
		t.Run(name, func(t *testing.T) {
			f := wgServicePGSetup(t)
			input := wgServicePGInput()
			input.Active = false
			a := f.create(t, input).Account
			exec := func(query string, args ...any) {
				t.Helper()
				if _, err := f.pool.Exec(f.ctx, query, args...); err != nil {
					t.Fatalf("seed isolated accounting fixture: %v", err)
				}
			}
			if broken {
				exec(`INSERT INTO accounting_lifetimes(lifetime,node_id,user_id,protocol,baseline_sequence,baseline_upload_bytes,baseline_download_bytes,baseline_terminal,sequence,upload_bytes,download_bytes,terminal)
 VALUES('qa-reset-ledger-lifetime',$1::uuid,$2::uuid,'wireguard',1,0,0,false,2,70,90,false)`, wgServicePGNodeOne, a.ResourceID)
			}
			var totals, lifetimes int
			if err := f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM accounting_user_totals WHERE user_id=$1::uuid),(SELECT count(*) FROM accounting_lifetimes WHERE user_id=$1::uuid)`, a.ResourceID).Scan(&totals, &lifetimes); err != nil {
				t.Fatal(err)
			}
			if totals != 0 || (lifetimes == 1) != broken || lifetimes > 1 {
				t.Fatalf("unexpected fixture: totals=%d, lifetimes=%d", totals, lifetimes)
			}
			exec(`INSERT INTO remote_nodes(id,address,ssh_port,region,status,protocols,credential_hash) VALUES(2,'192.0.2.2',22,'test','active','{openvpn}',decode(repeat('ab',32),'hex'))`)
			exec(`INSERT INTO remote_usage(node_id,username,upload_bytes,download_bytes,owner_id,upload_mark,download_mark)
 VALUES(2,$1,900,1100,$2::uuid,900,1100)`, a.Username, a.ResourceID)
			exec(`INSERT INTO remote_usage_baselines(user_id,node_id,upload_bytes,download_bytes) VALUES($1::uuid,2,200,300)`, a.ResourceID)
			if broken {
				exec(`INSERT INTO accounting_traffic_days(user_id,bucket_date,rx_bytes,tx_bytes) VALUES($1::uuid,current_date,23,29)`, a.ResourceID)
			}
			f.service.SetUsagePeriodOpener(func(context.Context, string, string) ([]postgres.BillingFence, error) {
				return nil, nil
			})
			period := mutationOperation(19131)
			result, err := f.service.ResetUsage(f.ctx, f.token, period, a.ID, a.Revision, false)
			var up, down int64
			var complete bool
			if readErr := f.pool.QueryRow(f.ctx, `SELECT upload_bytes,download_bytes,EXISTS(SELECT 1 FROM usage_reset_fences WHERE operation_id=$2::uuid)
 FROM remote_usage_baselines WHERE user_id=$1::uuid AND node_id=2`, a.ResourceID, period).Scan(&up, &down, &complete); readErr != nil {
				t.Fatal(readErr)
			}
			if !broken {
				if err != nil || result.Account.ID != a.ID || !complete || up != 900 || down != 1100 {
					t.Fatalf("legitimate zero reset: err=%v complete=%v baseline=(%d,%d)", err, complete, up, down)
				}
				return
			}
			if err == nil || complete || up != 200 || down != 300 {
				t.Errorf("invariant failure masked or reset partially applied: err=%v complete=%v baseline=(%d,%d)", err, complete, up, down)
			}
			var rx, tx int64
			if readErr := f.pool.QueryRow(f.ctx, `SELECT rx_bytes,tx_bytes FROM accounting_traffic_days WHERE user_id=$1::uuid AND bucket_date=current_date`, a.ResourceID).Scan(&rx, &tx); readErr != nil || rx != 23 || tx != 29 {
				t.Errorf("invariant failure did not preserve existing daily traffic: err=%v traffic=(%d,%d)", readErr, rx, tx)
			}
		})
	}
}
