package resellersvc

import (
	"strings"
	"testing"
)

func TestResellerSubscriptionDoorAndPortPath(t *testing.T) {
	pool, _, ctx := closeDatabase(t)
	hash := "$argon2id$v=19$m=65536,t=3,p=4$" + strings.Repeat("A", 22) + "$" + strings.Repeat("A", 43)
	ids := map[string]int64{}
	for _, name := range []string{"owner1", "shop1", "shop2"} {
		role := "reseller"
		if name == "owner1" {
			role = "admin"
		}
		var id int64
		if err := pool.QueryRow(ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled) VALUES ($1, $2, $3, 1, true, false) RETURNING id`, name, hash, role).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	if _, err := pool.Exec(ctx, `INSERT INTO resellers(id, allowed_protocols, panel_port, sub_port, sub_path) VALUES ($1, '{openvpn}', 20001, 20002, '/shop1'), ($2, '{openvpn}', NULL, NULL, '')`, ids["shop1"], ids["shop2"]); err != nil {
		t.Fatal(err)
	}
	store, err := Open(pool, "https://panel.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := store.SubscriptionDoor(ctx, ids["owner1"]); ok || err != nil {
		t.Fatal("an admin was treated as a reseller", err)
	}
	door, ok, err := store.SubscriptionDoor(ctx, ids["shop1"])
	if err != nil || !ok || door.Path != "/shop1" || door.SubPort != 20002 || door.PanelPort != 20001 {
		t.Fatalf("shop1 door: %+v %v %v", door, ok, err)
	}
	door, ok, err = store.SubscriptionDoor(ctx, ids["shop2"])
	if err != nil || !ok || door.Path != "" || door.SubPort != 0 || door.PanelPort != 0 {
		t.Fatalf("shop2 door: %+v %v %v", door, ok, err)
	}
	if store.DoorSubPath(20002) != "shop1" || store.DoorSubPath(20001) != "shop1" || store.DoorSubPath(20003) != "" {
		t.Fatal("reseller ports do not know the reseller subscription path")
	}
}
