package install

import (
	"bytes"
	"encoding/json"
	"testing"

	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/platform/journal"
)

func TestInstallBootRejectsPreexistingOwnedNAT(t *testing.T) {
	for _, name := range []string{"empty", "foreign", "owned", "owned-other-family", "null", "malformed"} {
		t.Run(name, func(t *testing.T) {
			cfg := networkDisk{NodeID: "11111111-1111-4111-8111-111111111111", InterfaceID: "22222222-2222-4222-8222-222222222222"}
			table, _ := natNames(cfg)
			raw := []byte(`{"nftables":[]}`)
			switch name {
			case "foreign":
				raw = []byte(`{"nftables":[{"table":{"family":"ip","name":"foreign","comment":"preserve"}}]}`)
			case "owned", "owned-other-family":
				family := "ip"
				if name == "owned-other-family" {
					family = "inet"
				}
				raw, _ = json.Marshal(map[string]any{"nftables": []any{map[string]any{"table": map[string]any{"family": family, "name": table}}}})
			case "null":
				raw = []byte(`{"nftables":null}`)
			case "malformed":
				raw = []byte(`{"nftables":[`)
			}
			err := validateNoOwnedNAT(raw, cfg)
			if name == "empty" || name == "foreign" {
				if err != nil {
					t.Fatal("absence or unrelated table rejected")
				}
			} else if name == "owned" || name == "owned-other-family" {
				if err != ErrConflict {
					t.Fatal("preexisting derived table adopted")
				}
			} else if err != ErrNetwork {
				t.Fatal("invalid native response treated as absence")
			}
		})
	}
}

func reconstructionFixture() networkState {
	return networkState{Version: 1, NodeID: "11111111-1111-4111-8111-111111111111", InterfaceID: "22222222-2222-4222-8222-222222222222", BootID: "33333333-3333-4333-8333-333333333333", Phase: "ready", Index: 12, RequestHash: hexBytes(make([]byte, 32))}
}

func TestInstallNetworkReconstructionIntent(t *testing.T) {
	for _, name := range []string{"ready", "created", "same-boot", "invalid-boot", "unknown-planned", "invalid-old-index"} {
		t.Run(name, func(t *testing.T) {
			old := reconstructionFixture()
			current := "44444444-4444-4444-8444-444444444444"
			switch name {
			case "created":
				old.Phase = "created"
			case "same-boot":
				current = old.BootID
			case "invalid-boot":
				current = "invalid"
			case "unknown-planned":
				old.Phase, old.Index = "planned", 0
			case "invalid-old-index":
				old.Index = 0
			}
			next, err := reconstructionIntent(old, current)
			if name != "ready" && name != "created" {
				if err != ErrPartial || next != (networkState{}) {
					t.Fatal("unproven reconstruction intent accepted")
				}
				return
			}
			if err != nil || !validNetworkState(next) || next.Phase != "retiring" || next.BootID != current || next.PreviousBootID != old.BootID || next.PreviousIndex != old.Index || next.Index != 0 || next.NodeID != old.NodeID || next.RequestHash != old.RequestHash {
				t.Fatal("reconstruction intent lost immutable ownership")
			}
			var seed [32]byte
			seed[0] = 1
			raw, err := sealNetworkState(next, seed)
			if err != nil {
				t.Fatal("seal reconstruction intent")
			}
			if got, err := openNetworkState(raw, seed); err != nil || got != next {
				t.Fatal("reconstruction intent signature mismatch")
			}
		})
	}
}

func TestInstallNetworkRecoveryJournalProvenance(t *testing.T) {
	for _, name := range []string{"bound", "lost", "legacy-empty", "legacy-live", "wrong-boot", "wrong-index", "wrong-stamp", "wrong-node", "wrong-interface", "invalid-state", "lost-with-current-resources"} {
		t.Run(name, func(t *testing.T) {
			old := reconstructionFixture()
			state, _ := reconstructionIntent(old, "44444444-4444-4444-8444-444444444444")
			stamp := [32]byte{1}
			epoch := wgepoch.NativeEpoch{Version: 1, NodeID: old.NodeID, InterfaceID: old.InterfaceID, EpochID: "55555555-5555-4555-8555-555555555555", BootID: old.BootID, InterfaceIndex: int64(old.Index), InterfaceIdentity: stamp}
			snapshot := journal.NativeRecoverySnapshot{Epoch: &epoch, State: "bound", Digest: [32]byte{2}}
			switch name {
			case "lost":
				snapshot.State = "lost"
			case "legacy-empty", "legacy-live":
				snapshot.Epoch, snapshot.State = nil, "unknown"
				if name == "legacy-live" {
					snapshot.Resources = []wgepoch.Resource{{}}
				}
			case "wrong-boot":
				epoch.BootID = state.BootID
			case "wrong-index":
				epoch.InterfaceIndex++
			case "wrong-stamp":
				epoch.InterfaceIdentity[0]++
			case "wrong-node":
				epoch.NodeID = state.InterfaceID
			case "wrong-interface":
				epoch.InterfaceID = state.NodeID
			case "invalid-state":
				snapshot.State = "unknown"
			case "lost-with-current-resources":
				snapshot.State = "lost"
				snapshot.Resources = []wgepoch.Resource{{}}
			}
			err := recoveryJournalAssociation(snapshot, state, state.NodeID, stamp)
			if name == "bound" || name == "lost" {
				if err != nil {
					t.Fatal("exact bound/lost journal association rejected")
				}
			} else if err != ErrPartial {
				t.Fatal("unknown or mismatched epoch inferred usable")
			}
		})
	}
}

func TestInstallRuntimeReceiptBindsBootAndOnlyRuntimeDirectories(t *testing.T) {
	for _, name := range []string{"canonical", "tampered", "wrong-seed", "persistent-path", "duplicate-path", "same-boot-transition", "root-owner", "pg-owner"} {
		t.Run(name, func(t *testing.T) {
			var seed [32]byte
			seed[0] = 1
			r := runtimeOwnership{Version: 1, BootID: "44444444-4444-4444-8444-444444444444", PreviousBootID: "33333333-3333-4333-8333-333333333333", Phase: "complete", Directories: []ownedDirectory{{Path: "/run/apadana", Device: 1, Inode: 2, Mode: 0755}, {Path: postgresSocket, Device: 1, Inode: 3, Mode: 0755, UID: 26, GID: 26}}}
			switch name {
			case "persistent-path":
				r.Directories[0].Path = stateDirectory
			case "duplicate-path":
				r.Directories[1].Path = r.Directories[0].Path
			case "same-boot-transition":
				r.PreviousBootID = r.BootID
			case "root-owner":
				r.Directories[0].UID = 26
			case "pg-owner":
				r.Directories[1].UID = 0
			}
			raw, err := sealRuntimeOwnership(r, seed)
			if name != "canonical" && name != "tampered" && name != "wrong-seed" {
				if err != ErrInvalid || raw != nil {
					t.Fatal("runtime exception widened to invalid ownership")
				}
				return
			}
			if err != nil {
				t.Fatal("seal canonical runtime receipt")
			}
			if name == "tampered" {
				raw = bytes.Replace(raw, []byte(`"signature":"`), []byte(`"signature":"A`), 1)
			} else if name == "wrong-seed" {
				seed[0]++
			}
			got, err := openRuntimeOwnership(raw, seed)
			if name == "canonical" {
				if err != nil || !bytes.Equal(mustJSON(got), mustJSON(r)) {
					t.Fatal("runtime boot/inode identity changed")
				}
			} else if err != ErrDrift {
				t.Fatal("unverified runtime receipt accepted")
			}
		})
	}
}
