package wgservice

import (
	"testing"

	"apadana.local/apadana/internal/panel/users"
)

func deviceLive(t *testing.T, f *wgServicePGFixture, a users.Account) int {
	t.Helper()
	var live int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM wireguard_placements p JOIN user_wireguard_bindings b ON b.node_id=p.node_id AND b.peer_resource_id=p.resource_id WHERE b.user_resource_id=$1 AND p.state NOT IN ('retired','cancelled_retired','epoch_retired')`, a.ResourceID).Scan(&live); err != nil {
		t.Fatal(err)
	}
	return live
}

func deviceExport(t *testing.T, f *wgServicePGFixture, a users.Account) []string {
	t.Helper()
	out, err := f.service.Export(f.ctx, f.token, a.ID, 1)
	if err != nil {
		t.Fatal("export failed", err)
	}
	names := make([]string, 0, len(out.Profiles))
	for _, p := range out.Profiles {
		names = append(names, p.Filename)
	}
	if out.Filename != names[0] || out.Content != out.Profiles[0].Content {
		t.Fatal("the single-file export is not device 1")
	}
	return names
}

func deviceChange(t *testing.T, f *wgServicePGFixture, a users.Account, op int, n int64) users.Account {
	t.Helper()
	return mutationChange(t, f, a, mutationOperation(op), ChangeInput{Policy: users.PolicyChange{MaxConnections: users.Field[*int64]{Present: true, Value: &n}, ConnectionMode: users.Field[string]{Present: true, Value: "strict"}}}).Account
}

func TestManagedPGDevicesGrowAndShrinkPlacements(t *testing.T) {
	f := managedPG(t)
	input := managedFiniteInput()
	input.Username = "WGDevices"
	a := f.create(t, input).Account
	if a.Policy.WireGuardDevices != 1 || deviceLive(t, f, a) != 1 {
		t.Fatal("a new user does not default to one device", a.Policy.WireGuardDevices)
	}
	f.complete(t, wgServicePGNodeOne)
	first := f.peer(t, a, wgServicePGNodeOne)
	a = deviceChange(t, f, a, 901, 3)
	if a.Policy.WireGuardDevices != 3 || deviceLive(t, f, a) != 3 {
		t.Fatal("three connections did not give three placements", deviceLive(t, f, a))
	}
	f.drain(t, wgServicePGNodeOne)
	if got := deviceExport(t, f, a); len(got) != 3 || got[0] != "WGDevices.conf" || got[1] != "WGDevices-2.conf" || got[2] != "WGDevices-3.conf" {
		t.Fatal("three connections did not export three files", got)
	}
	a = deviceChange(t, f, a, 902, 1)
	f.drain(t, wgServicePGNodeOne)
	if deviceLive(t, f, a) != 1 {
		t.Fatal("shrinking to one connection left placements", deviceLive(t, f, a))
	}
	kept := f.peer(t, a, wgServicePGNodeOne)
	if kept.ResourceID != first.ResourceID || kept.PublicKey != first.PublicKey {
		t.Fatal("shrinking replaced the first device")
	}
	if got := deviceExport(t, f, a); len(got) != 1 || got[0] != "WGDevices.conf" {
		t.Fatal("one device export changed", got)
	}
}

func TestManagedPGCreateWithAConnectionCapMakesThatManyPlacements(t *testing.T) {
	f := managedPG(t)
	input := managedFiniteInput()
	two := int64(2)
	input.Policy.MaxConnections = &two
	input.Policy.ConnectionMode = "strict"
	input.Username = "WGTwoOnCreate"
	a := f.create(t, input).Account
	if a.Policy.WireGuardDevices != 2 || deviceLive(t, f, a) != 2 {
		t.Fatal("a cap of two did not give two placements on create", a.Policy.WireGuardDevices, deviceLive(t, f, a))
	}
	f.drain(t, wgServicePGNodeOne)
	if got := deviceExport(t, f, a); len(got) != 2 || got[0] != "WGTwoOnCreate.conf" || got[1] != "WGTwoOnCreate-2.conf" {
		t.Fatal("a cap of two did not export two files", got)
	}
}

func TestManagedPGUnlimitedConnectionsKeepOnePlacement(t *testing.T) {
	f := managedPG(t)
	input := managedFiniteInput()
	three := int64(3)
	input.Policy.MaxConnections = &three
	input.Username = "WGOneDevice"
	a := f.create(t, input).Account
	if a.Policy.WireGuardDevices != 1 || deviceLive(t, f, a) != 1 {
		t.Fatal("unlimited mode did not keep one placement", a.Policy.WireGuardDevices, deviceLive(t, f, a))
	}
	f.complete(t, wgServicePGNodeOne)
	a = mutationChange(t, f, a, mutationOperation(903), ChangeInput{Policy: users.PolicyChange{MaxConnections: users.Field[*int64]{Present: true, Value: nil}}}).Account
	f.drain(t, wgServicePGNodeOne)
	if a.Policy.WireGuardDevices != 1 || deviceLive(t, f, a) != 1 {
		t.Fatal("no connection cap has extra placements")
	}
	if got := deviceExport(t, f, a); len(got) != 1 || got[0] != "WGOneDevice.conf" {
		t.Fatal("one device control export changed", got)
	}
}

func TestDeviceCountFollowsTheConnectionCap(t *testing.T) {
	n := func(v int64) *int64 { return &v }
	for _, tc := range []struct {
		mode string
		cap  *int64
		want int
	}{{"strict", nil, 1}, {"strict", n(1), 1}, {"strict", n(2), 2}, {"soft", n(4), 4}, {"strict", n(10), 10}, {"strict", n(25), 10}, {"unlimited", n(5), 1}, {"unlimited", nil, 1}} {
		p := users.Policy{WireGuardEnabled: true, ConnectionMode: tc.mode, MaxConnections: tc.cap, WireGuardDevices: 7}
		if got := wireguardProfiles(p); got != tc.want {
			t.Fatalf("mode %s cap %v: %d profiles, want %d", tc.mode, tc.cap, got, tc.want)
		}
		p.WireGuardEnabled = false
		if wireguardProfiles(p) != 0 {
			t.Fatal("disabled WireGuard still has profiles")
		}
	}
}

func TestNodeDesiredCarriesTheDeviceCount(t *testing.T) {
	f := wgServicePGSetup(t)
	input := wgServicePGInput()
	input.Username = "WGThreeDevices"
	three3 := int64(3)
	input.Policy.MaxConnections = &three3
	input.Policy.ConnectionMode = "strict"
	three := f.create(t, input).Account
	input = wgServicePGInput()
	input.Username = "WGDefaultDevice"
	created, err := f.service.Create(f.ctx, f.token, mutationOperation(904), input)
	if err != nil {
		t.Fatal(err)
	}
	one := created.Account
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO remote_nodes(id, address, ssh_port, region, status, protocols, credential_hash) VALUES (2, '127.0.0.1', 9, 'a', 'active', '{wireguard}', decode(repeat('ab',32),'hex'))`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO remote_assignments(node_id,user_id,username) SELECT 2, id, username FROM user_accounts WHERE id IN ($1,$2)`, three.ID, one.ID); err != nil {
		t.Fatal(err)
	}
	got, err := f.service.NodeDesired(f.ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"WGThreeDevices": 3, "WGDefaultDevice": 1}
	if len(got) != 2 {
		t.Fatal("desired accounts", len(got))
	}
	for _, a := range got {
		if a.WireGuardProfiles != want[a.Username] {
			t.Fatalf("%s carries %d profiles, want %d", a.Username, a.WireGuardProfiles, want[a.Username])
		}
	}
}
