package wgservice

import (
	"errors"
	"testing"
)

func TestDeleteErasesTheFinishedAccount(t *testing.T) {
	f := wgServicePGSetup(t)
	keeper := f.create(t, wgServicePGInput()).Account
	input := wgServicePGInput()
	input.Username = "WGErasedUser"
	created, err := f.service.Create(f.ctx, f.token, mutationOperation(910), input)
	if err != nil {
		t.Fatal("second account was not created")
	}
	account := created.Account
	peer := f.peer(t, account, wgServicePGNodeOne)
	if err = f.service.EraseReady(f.ctx); err != nil {
		t.Fatal("erase before delete failed")
	}
	if _, err = f.service.Get(f.ctx, f.token, account.ID); err != nil {
		t.Fatal("live account was erased")
	}
	deleted, err := f.service.Delete(f.ctx, f.token, mutationOperation(911), account.ID, account.Revision)
	if err != nil || !deleted.Account.Deleted || deleted.Account.Active {
		t.Fatal("delete did not finish the account")
	}
	if _, err = f.service.Create(f.ctx, f.token, mutationOperation(912), input); !errors.Is(err, ErrConflict) {
		t.Fatal("name was released before the stored account was erased")
	}
	if err = f.service.EraseReady(f.ctx); err != nil {
		var done bool
		raw := f.pool.QueryRow(f.ctx, `SELECT apadana_erase_user($1)`, account.ID).Scan(&done)
		t.Fatalf("erasure failed: %v raw=%v done=%v", err, raw, done)
	}
	gone := []struct {
		name  string
		query string
		arg   any
	}{
		{"account", `SELECT count(*) FROM user_accounts WHERE id=$1 OR resource_id=$2`, account.ID},
		{"username", `SELECT count(*) FROM user_accounts WHERE username=$1`, input.Username},
		{"assignments", `SELECT count(*) FROM user_assignments WHERE resource_id=$1`, account.ResourceID},
		{"operations", `SELECT count(*) FROM user_operations WHERE user_id=$1`, account.ID},
		{"bindings", `SELECT count(*) FROM user_wireguard_bindings WHERE user_resource_id=$1`, account.ResourceID},
		{"audit", `SELECT count(*) FROM user_wireguard_audit WHERE user_id=$1`, account.ID},
		{"actions", `SELECT count(*) FROM user_wireguard_actions WHERE user_id=$1`, account.ID},
		{"secrets", `SELECT count(*) FROM protocol_secrets WHERE resource_id=$1`, peer.ResourceID},
		{"peers", `SELECT count(*) FROM wireguard_placements WHERE resource_id=$1`, peer.ResourceID},
		{"commands", `SELECT count(*) FROM sync_commands WHERE resource_id=$1`, peer.ResourceID},
		{"resources", `SELECT count(*) FROM sync_resources WHERE resource_id=$1`, peer.ResourceID},
		{"wg-operations", `SELECT count(*) FROM wireguard_operations WHERE resource_id=$1`, peer.ResourceID},
		{"cancellations", `SELECT count(*) FROM wireguard_cancellations WHERE user_id=$1`, account.ResourceID},
		{"lifetimes", `SELECT count(*) FROM accounting_lifetimes WHERE user_id=$1`, account.ResourceID},
		{"totals", `SELECT count(*) FROM accounting_user_totals WHERE user_id=$1`, account.ResourceID},
		{"reset-marks", `SELECT count(*) FROM accounting_live_reset_marks WHERE user_id=$1`, account.ResourceID},
		{"protocol-totals", `SELECT count(*) FROM accounting_protocol_totals WHERE user_id=$1`, account.ResourceID},
		{"meters", `SELECT count(*) FROM wireguard_user_meters WHERE user_id=$1`, account.ResourceID},
		{"policy", `SELECT count(*) FROM wireguard_user_policy_intents WHERE user_id=$1`, account.ResourceID},
	}
	for _, item := range gone {
		arg := item.arg
		query := item.query
		if item.name == "account" {
			var n int
			if err = f.pool.QueryRow(f.ctx, query, account.ID, account.ResourceID).Scan(&n); err != nil || n != 0 {
				var state, command string
				_ = f.pool.QueryRow(f.ctx, `SELECT p.state, c.state FROM user_wireguard_bindings b JOIN wireguard_placements p ON p.node_id=b.node_id AND p.resource_id=b.peer_resource_id JOIN sync_commands c ON c.id=p.command_id WHERE b.user_resource_id=$1`, account.ResourceID).Scan(&state, &command)
				t.Fatalf("erased %s remained: %v placement=%s command=%s", item.name, err, state, command)
			}
			continue
		}
		var n int
		if err = f.pool.QueryRow(f.ctx, query, arg).Scan(&n); err != nil || n != 0 {
			t.Fatalf("erased %s remained: %v", item.name, err)
		}
	}
	again, err := f.service.Create(f.ctx, f.token, mutationOperation(913), input)
	if err != nil || again.Account.Username != input.Username || again.Account.ID == account.ID {
		t.Fatal("erased name was not usable")
	}
	got, err := f.service.Get(f.ctx, f.token, keeper.ID)
	if err != nil || got.Deleted || got.Username != keeper.Username || got.Revision != keeper.Revision {
		t.Fatal("another account changed")
	}
	var keeperSecrets int
	keeperPeer := f.peer(t, keeper, wgServicePGNodeOne)
	if f.pool.QueryRow(f.ctx, `SELECT count(*) FROM protocol_secrets WHERE resource_id=$1`, keeperPeer.ResourceID).Scan(&keeperSecrets) != nil || keeperSecrets == 0 {
		t.Fatal("another account lost its protocol material")
	}
}
