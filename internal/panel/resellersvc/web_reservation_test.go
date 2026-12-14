package resellersvc

import (
	"errors"
	"reflect"
	"testing"
)

func TestResellerPortProbeChecksOnlyNewPorts(t *testing.T) {
	store := &Store{}
	panel, subscription := 2101, 2102
	current := Item{PanelPort: &panel, SubPort: &subscription}
	var checked []int
	store.SetPortProbe(func(port int) error {
		checked = append(checked, port)
		if port == 2103 {
			return PortError{Port: port, Reason: "is already in use"}
		}
		return nil
	})
	err := store.checkPorts(current, 2101, 2103)
	var conflict PortError
	if !errors.As(err, &conflict) || conflict.Port != 2103 || !reflect.DeepEqual(checked, []int{2103}) {
		t.Fatalf("checked %v, detail %v", checked, err)
	}
}

func TestResellersCannotClaimMainOrAnotherResellerPorts(t *testing.T) {
	pool, ctx := resellerDatabase(t)
	store, err := Open(pool, "http://127.0.0.1:8443")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE panel_settings SET subscription_ui_port=2099 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	hash, err := HashPassword(ctx, "FixturePass9")
	if err != nil {
		t.Fatal(err)
	}
	record := func(user string, panel, sub int) Record {
		return Record{Username: user, Password: "FixturePass9", Protocols: []string{"l2tp"}, PanelPort: &panel, SubPort: &sub}
	}
	first, err := store.Create(ctx, hash, record("shop-alpha", 2101, 2102))
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range []Record{
		record("shop-main", 2099, 2104),
		record("shop-other", 2103, 2101),
		record("shop-node", 2104, 8000),
		record("shop-same", 2105, 2105),
	} {
		expect := []int{2099, 2101, 8000, 2105}[i]
		_, err := store.Create(ctx, hash, r)
		var conflict PortError
		if !errors.As(err, &conflict) || conflict.Port != expect {
			t.Fatalf("expected port %d, got %v", expect, err)
		}
	}
	second, err := store.Create(ctx, hash, record("shop-beta", 2103, 2104))
	if err != nil || second.ID == first.ID {
		t.Fatalf("second dedicated pair: %v", err)
	}
	r := record("shop-alpha", 2104, 2102)
	_, err = store.Update(ctx, first.ID, "", r)
	var conflict PortError
	if !errors.As(err, &conflict) || conflict.Port != 2104 {
		t.Fatalf("edit accepted second reseller's port: %v", err)
	}
}
