package wgservice

import (
	"testing"

	"apadana.local/apadana/internal/panel/users"
)

func findShopSession(rows []ShopSession, id int64) (ShopSession, bool) {
	for _, row := range rows {
		if row.ID == id {
			return row, true
		}
	}
	return ShopSession{}, false
}

func resetShopSessionCursor() {
	shopSessionMu.Lock()
	shopSessionCursor = 0
	shopSessionMu.Unlock()
}

func TestShopSessionsClosesDisabledProtocolOnActiveUser(t *testing.T) {
	f := managedPG(t)
	managedOpenVPNKey(f)
	in := managedFiniteInput()
	in.Username = "ShopDisableProto"
	in.Policy.OpenVPNEnabled = true
	in.Policy.AnyConnectEnabled = true
	in.OpenVPNPassword = []byte("SyntheticOpenVPN1")
	in.AnyConnectPassword = []byte("SyntheticCisco1")
	a := f.create(t, in).Account
	f.drain(t, wgServicePGNodeOne)

	resetShopSessionCursor()
	rows, err := f.service.ShopSessions(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, found := findShopSession(rows, a.ID); found {
		t.Fatal("active user with all protocols enabled should not be in ShopSessions")
	}

	a = mutationChange(t, f, a, mutationOperation(9501), ChangeInput{
		Policy: users.PolicyChange{
			OpenVPNEnabled: users.Field[bool]{Present: true, Value: false},
		},
	}).Account
	resetShopSessionCursor()
	rows, err = f.service.ShopSessions(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	row, found := findShopSession(rows, a.ID)
	if !found || row.OpenVPN != a.ResourceID || row.Cisco != "" || row.Pending {
		t.Fatalf("disabling OpenVPN did not schedule local OpenVPN close: found=%v row=%+v", found, row)
	}

	a = mutationChange(t, f, a, mutationOperation(9502), ChangeInput{
		Policy: users.PolicyChange{
			OpenVPNEnabled:    users.Field[bool]{Present: true, Value: true},
			AnyConnectEnabled: users.Field[bool]{Present: true, Value: false},
		},
	}).Account
	resetShopSessionCursor()
	rows, err = f.service.ShopSessions(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	row, found = findShopSession(rows, a.ID)
	if !found || row.Cisco != a.Username || row.OpenVPN != "" || row.Pending {
		t.Fatalf("disabling AnyConnect did not schedule local Cisco close: found=%v row=%+v", found, row)
	}
}

func TestDeleteAfterDisablingProtocolStillMarksLocalRevokePending(t *testing.T) {
	for _, proto := range []string{"openvpn", "anyconnect"} {
		t.Run(proto, func(t *testing.T) {
			f := managedPG(t)
			managedOpenVPNKey(f)
			in := managedFiniteInput()
			in.Username = "DisableThenDel_" + proto
			if proto == "openvpn" {
				in.Policy.OpenVPNEnabled = true
				in.OpenVPNPassword = []byte("SyntheticOpenVPN2")
			} else {
				in.Policy.AnyConnectEnabled = true
				in.AnyConnectPassword = []byte("SyntheticCisco2")
			}
			a := f.create(t, in).Account
			f.drain(t, wgServicePGNodeOne)

			var patch users.PolicyChange
			if proto == "openvpn" {
				patch.OpenVPNEnabled = users.Field[bool]{Present: true, Value: false}
			} else {
				patch.AnyConnectEnabled = users.Field[bool]{Present: true, Value: false}
			}
			a = mutationChange(t, f, a, mutationOperation(9510), ChangeInput{Policy: patch}).Account
			f.drain(t, wgServicePGNodeOne)

			deleted, err := f.service.Delete(f.ctx, f.token, mutationOperation(9511), a.ID, a.Revision)
			if err != nil || !deleted.Account.Deleted {
				t.Fatalf("delete failed: %v", err)
			}
			f.drain(t, wgServicePGNodeOne)

			var pending bool
			if err = f.pool.QueryRow(f.ctx, "SELECT local_revoke_pending FROM user_accounts WHERE id=$1", a.ID).Scan(&pending); err != nil {
				t.Fatal(err)
			}
			if !pending {
				t.Fatalf("local_revoke_pending was not set after disabling %s then deleting", proto)
			}

			if err = f.service.EraseReady(f.ctx); err != nil {
				t.Fatal(err)
			}
			var remaining int
			if err = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM user_accounts WHERE id=$1", a.ID).Scan(&remaining); err != nil || remaining != 1 {
				t.Fatalf("user was erased before local revocation completed: remaining=%d err=%v", remaining, err)
			}

			resetShopSessionCursor()
			rows, err := f.service.ShopSessions(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			row, found := findShopSession(rows, a.ID)
			if !found || !row.Pending {
				t.Fatalf("ShopSessions missed deleted user after disabling %s: found=%v row=%+v", proto, found, row)
			}
			if proto == "openvpn" && row.OpenVPN != a.ResourceID {
				t.Fatalf("ShopSessions missed OpenVPN resource on pending delete: %+v", row)
			}
			if proto == "anyconnect" && row.Cisco != a.Username {
				t.Fatalf("ShopSessions missed Cisco username on pending delete: %+v", row)
			}

			if err = f.service.ConfirmLocalRevocations(f.ctx, []int64{a.ID}); err != nil {
				t.Fatal(err)
			}
			if err = f.service.EraseReady(f.ctx); err != nil {
				t.Fatal(err)
			}
			if err = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM user_accounts WHERE id=$1", a.ID).Scan(&remaining); err != nil || remaining != 0 {
				t.Fatalf("user was not erased after ConfirmLocalRevocations: remaining=%d err=%v", remaining, err)
			}
		})
	}
}

func TestDirectDeleteOfActiveUserStillMarksLocalRevokePending(t *testing.T) {
	f := managedPG(t)
	managedOpenVPNKey(f)
	in := managedFiniteInput()
	in.Username = "DirectDelActive"
	in.Policy.OpenVPNEnabled = true
	in.Policy.AnyConnectEnabled = true
	in.OpenVPNPassword = []byte("SyntheticOpenVPN3")
	in.AnyConnectPassword = []byte("SyntheticCisco3")
	a := f.create(t, in).Account
	f.drain(t, wgServicePGNodeOne)

	if _, err := f.service.Delete(f.ctx, f.token, mutationOperation(9520), a.ID, a.Revision); err != nil {
		t.Fatal(err)
	}
	f.drain(t, wgServicePGNodeOne)

	resetShopSessionCursor()
	rows, err := f.service.ShopSessions(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	row, found := findShopSession(rows, a.ID)
	if !found || !row.Pending || row.OpenVPN != a.ResourceID || row.Cisco != a.Username {
		t.Fatalf("direct delete did not queue both OpenVPN and Cisco revocations: found=%v row=%+v", found, row)
	}
}
