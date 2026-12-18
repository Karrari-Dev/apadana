package wgservice

import (
	"bytes"
	"testing"

	"apadana.local/apadana/internal/panel/users"
)

func TestManagedPGWireGuardToggleWithLimitChangeSameSaveResumesOldKey(t *testing.T) {
	f := managedPG(t)
	managedOpenVPNKey(f)
	in := managedFiniteInput()
	one := int64(1)
	in.Username = "WGToggleCap12"
	in.Policy.MaxConnections = &one
	in.Policy.ConnectionMode = "strict"
	in.Policy.OpenVPNEnabled = true
	in.OpenVPNPassword = []byte("SyntheticOpenVPN4")

	a := f.create(t, in).Account
	f.drain(t, wgServicePGNodeOne)

	first := f.peer(t, a, wgServicePGNodeOne)
	firstExport, err := f.service.Export(f.ctx, f.token, a.ID, 1)
	if err != nil || len(firstExport.Profiles) != 1 {
		t.Fatalf("initial export failed: err=%v count=%d", err, len(firstExport.Profiles))
	}

	two := int64(2)
	a = mutationChange(t, f, a, mutationOperation(9601), ChangeInput{
		Policy: users.PolicyChange{
			WireGuardEnabled: users.Field[bool]{Present: true, Value: false},
			MaxConnections:   users.Field[*int64]{Present: true, Value: &two},
			ConnectionMode:   users.Field[string]{Present: true, Value: "strict"},
		},
	}).Account
	f.drain(t, wgServicePGNodeOne)

	suspended := f.peer(t, a, wgServicePGNodeOne)
	if suspended.State != "disabled" {
		t.Fatalf("peer was not suspended after disabling WireGuard: state=%s", suspended.State)
	}

	a = mutationChange(t, f, a, mutationOperation(9602), ChangeInput{
		Policy: users.PolicyChange{
			WireGuardEnabled: users.Field[bool]{Present: true, Value: true},
		},
	}).Account
	if err = f.service.ConvergeDeferred(f.ctx); err != nil {
		t.Fatal(err)
	}
	f.drain(t, wgServicePGNodeOne)

	var pendingConverge int
	if err = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM wireguard_user_converge WHERE user_id=$1", a.ID).Scan(&pendingConverge); err != nil || pendingConverge != 0 {
		t.Fatalf("wireguard_user_converge remained stuck: count=%d err=%v", pendingConverge, err)
	}
	if live := deviceLive(t, f, a); live != 2 {
		t.Fatalf("expected 2 live WireGuard placements after re-enable with cap 2, got %d", live)
	}

	afterExport, err := f.service.Export(f.ctx, f.token, a.ID, 1)
	if err != nil {
		t.Fatalf("export after re-enable failed (expected 200, not 409): %v", err)
	}
	if len(afterExport.Profiles) != 2 {
		t.Fatalf("expected 2 exported profiles, got %d", len(afterExport.Profiles))
	}
	if afterExport.Profiles[0].Content != firstExport.Profiles[0].Content {
		t.Fatal("resumed first WireGuard profile did not preserve the previously saved config/keys")
	}
	var resumedKey []byte
	if err = f.pool.QueryRow(f.ctx, "SELECT public_key FROM wireguard_placements WHERE node_id=$1 AND resource_id=$2 AND state='active'", wgServicePGNodeOne, first.ResourceID).Scan(&resumedKey); err != nil || !bytes.Equal(resumedKey, first.PublicKey[:]) {
		t.Fatalf("original peer did not resume to active with same key: err=%v key=%x", err, resumedKey)
	}
}

func TestManagedPGWireGuardLimitChangeWhileDisabledSeparateSaveResumesOldKey(t *testing.T) {
	f := managedPG(t)
	managedOpenVPNKey(f)
	in := managedFiniteInput()
	one := int64(1)
	in.Username = "WGToggleSep12"
	in.Policy.MaxConnections = &one
	in.Policy.ConnectionMode = "strict"
	in.Policy.OpenVPNEnabled = true
	in.OpenVPNPassword = []byte("SyntheticOpenVPN5")

	a := f.create(t, in).Account
	f.drain(t, wgServicePGNodeOne)
	firstExport, err := f.service.Export(f.ctx, f.token, a.ID, 1)
	if err != nil {
		t.Fatal(err)
	}

	a = mutationChange(t, f, a, mutationOperation(9611), ChangeInput{
		Policy: users.PolicyChange{
			WireGuardEnabled: users.Field[bool]{Present: true, Value: false},
		},
	}).Account
	f.drain(t, wgServicePGNodeOne)

	two := int64(2)
	a = mutationChange(t, f, a, mutationOperation(9612), ChangeInput{
		Policy: users.PolicyChange{
			MaxConnections: users.Field[*int64]{Present: true, Value: &two},
			ConnectionMode: users.Field[string]{Present: true, Value: "strict"},
		},
	}).Account

	a = mutationChange(t, f, a, mutationOperation(9613), ChangeInput{
		Policy: users.PolicyChange{
			WireGuardEnabled: users.Field[bool]{Present: true, Value: true},
		},
	}).Account
	if err = f.service.ConvergeDeferred(f.ctx); err != nil {
		t.Fatal(err)
	}
	f.drain(t, wgServicePGNodeOne)

	afterExport, err := f.service.Export(f.ctx, f.token, a.ID, 1)
	if err != nil || len(afterExport.Profiles) != 2 {
		t.Fatalf("export failed after separate-save cap increase: err=%v count=%d", err, len(afterExport.Profiles))
	}
	if afterExport.Profiles[0].Content != firstExport.Profiles[0].Content {
		t.Fatal("first profile config changed after separate-save cap increase")
	}
}

func TestManagedPGWireGuardShrinkLimitWhileDisabledResumesLowestAndRetiresExtra(t *testing.T) {
	f := managedPG(t)
	managedOpenVPNKey(f)
	in := managedFiniteInput()
	two := int64(2)
	in.Username = "WGToggleShrink21"
	in.Policy.MaxConnections = &two
	in.Policy.ConnectionMode = "strict"
	in.Policy.OpenVPNEnabled = true
	in.OpenVPNPassword = []byte("SyntheticOpenVPN6")

	a := f.create(t, in).Account
	f.drain(t, wgServicePGNodeOne)
	firstExport, err := f.service.Export(f.ctx, f.token, a.ID, 1)
	if err != nil || len(firstExport.Profiles) != 2 {
		t.Fatalf("initial 2-profile export failed: err=%v count=%d", err, len(firstExport.Profiles))
	}

	one := int64(1)
	a = mutationChange(t, f, a, mutationOperation(9621), ChangeInput{
		Policy: users.PolicyChange{
			WireGuardEnabled: users.Field[bool]{Present: true, Value: false},
			MaxConnections:   users.Field[*int64]{Present: true, Value: &one},
			ConnectionMode:   users.Field[string]{Present: true, Value: "strict"},
		},
	}).Account
	f.drain(t, wgServicePGNodeOne)

	a = mutationChange(t, f, a, mutationOperation(9622), ChangeInput{
		Policy: users.PolicyChange{
			WireGuardEnabled: users.Field[bool]{Present: true, Value: true},
		},
	}).Account
	if err = f.service.ConvergeDeferred(f.ctx); err != nil {
		t.Fatal(err)
	}
	f.drain(t, wgServicePGNodeOne)

	if live := deviceLive(t, f, a); live != 1 {
		t.Fatalf("expected 1 live placement after shrinking while disabled, got %d", live)
	}
	afterExport, err := f.service.Export(f.ctx, f.token, a.ID, 1)
	if err != nil || len(afterExport.Profiles) != 1 {
		t.Fatalf("export failed after shrink while disabled: err=%v count=%d", err, len(afterExport.Profiles))
	}
	if afterExport.Profiles[0].Content != firstExport.Profiles[0].Content {
		t.Fatal("kept profile config did not match original first profile")
	}
}
