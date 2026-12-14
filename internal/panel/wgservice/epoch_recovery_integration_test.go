package wgservice

import (
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"testing"
)

func TestManagedEpochRecoveryInvalidAndDefaultClosed(t *testing.T) {
	if _, e := new(Service).RecoverNativeEpoch(context.Background(), wgServicePGNodeOne, [32]byte{}); !errors.Is(e, ErrInvalid) {
		t.Fatal("invalid recovery accepted")
	}
}
func serviceEpochPG(t *testing.T, input CreateInput) (*wgServicePGFixture, users.Account, postgres.WGPlacement, [32]byte) {
	t.Helper()
	f := managedPG(t)
	a := f.create(t, input).Account
	f.complete(t, wgServicePGNodeOne)
	p := f.peer(t, a, wgServicePGNodeOne)
	sample := accounting.Sample{Lifetime: p.Command.ID, Sequence: 2, UploadBytes: 17, DownloadBytes: 19}
	managedCounter(t, f, a, p.Command.ID, 2, 17, 19)
	d, e := wireguard.DecodePeerCommand(p.Command)
	if e != nil {
		t.Fatal("fixture command")
	}
	fact := wgepoch.EpochLoss{Version: 1, RecoveryID: mutationOperation(15001), OldEpoch: wgepoch.NativeEpoch{Version: 1, NodeID: p.NodeID, InterfaceID: p.InterfaceID, EpochID: mutationOperation(15002), BootID: mutationOperation(15003), InterfaceIndex: 7, InterfaceIdentity: [32]byte{17}}, CurrentBootID: mutationOperation(15004), Tail: "unknown", Resource: wgepoch.Resource{ResourceID: p.ResourceID, Generation: p.Generation, PublicKey: p.PublicKey, AddressIPv4: p.AddressIPv4.String(), CredentialRevision: p.CredentialRevision, PSKRefID: p.PSKRef.ID, PSKRefVersion: p.PSKRef.Version, PeerState: "active", Command: wgepoch.CommandProof{ID: p.Command.ID, Revision: p.Revision, Operation: "ensure", State: "completed", Digest: d.Digest}, Counter: &wgepoch.CounterEvidence{UserID: a.ResourceID, Baseline: accounting.Sample{Lifetime: p.Command.ID, Sequence: 1}, Latest: sample, Acknowledged: sample}, Policy: &wgepoch.PolicyProof{CommandID: p.Command.ID, CommandRevision: p.Revision, CommandDigest: d.Digest, CanonicalPolicy: p.Policy.Canonical()}, MeterEpoch: p.Policy.Spec().MeterEpoch, KnownUploadBytes: 17, KnownDownloadBytes: 19}}
	_, digest, e := wgepoch.CanonicalLoss(fact)
	if e != nil {
		t.Fatal("fixture loss")
	}
	e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		_, e := f.wg.RecordNativeEpochLossBatchTx(f.ctx, tx, p.NodeID, []wgepoch.EpochLoss{fact})
		return e
	})
	if e != nil {
		t.Fatal("synthetic trusted ROOT metadata", e)
	}
	return f, a, p, digest
}
func TestManagedEpochRecoveryPGConcreteResealReplayAndProjection(t *testing.T) {
	f, a, old, d := serviceEpochPG(t, wgServicePGInput())
	if _, e := f.service.Export(f.ctx, f.token, a.ID, 1); !errors.Is(e, ErrNotReady) {
		t.Fatal("lost epoch exported as currently applied", e)
	}
	projection, e := f.service.ProjectUsers(f.ctx, f.token, []int64{a.ID})
	if e != nil {
		t.Fatal("projection", e)
	}
	v := projection[a.ID]
	if v.Usage.State != "accounting_gap" || v.Usage.UploadBytes == nil || *v.Usage.UploadBytes != 17 || len(v.Sync) != 1 || v.Sync[0].State != "closed_after_epoch_loss" || v.Sync[0].AcknowledgedAt != nil {
		t.Fatal("loss was projected as currently configured/exact usage")
	}
	result, e := f.service.RecoverNativeEpoch(f.ctx, old.NodeID, d)
	if e != nil || result.Outcome != "queued" {
		t.Fatal("recover service", e)
	}
	fresh := f.peer(t, a, old.NodeID)
	if fresh.PublicKey != old.PublicKey || fresh.AddressIPv4 != old.AddressIPv4 || fresh.CredentialRevision != old.CredentialRevision || fresh.Generation != old.Generation+1 || fresh.Policy.Spec().MeterEpoch != old.Policy.Spec().MeterEpoch || fresh.Policy.Spec().KnownSpentUpload != 17 || fresh.Policy.Spec().KnownSpentDownload != 19 {
		t.Fatal("identity/accounting changed")
	}
	for _, pair := range [][2]secretbox.Binding{func() [2]secretbox.Binding {
		x, _ := placementBindings(old)
		y, _ := placementBindings(fresh)
		return [2]secretbox.Binding{x, y}
	}(), func() [2]secretbox.Binding {
		_, x := placementBindings(old)
		_, y := placementBindings(fresh)
		return [2]secretbox.Binding{x, y}
	}()} {
		oldEnvelope, e := f.secrets.Get(f.ctx, pair[0])
		if e != nil {
			t.Fatal("old ciphertext")
		}
		newEnvelope, e := f.secrets.Get(f.ctx, pair[1])
		if e != nil {
			t.Fatal("new ciphertext")
		}
		x, e := f.box.Open(pair[0], oldEnvelope)
		if e != nil {
			t.Fatal("old synthetic plaintext")
		}
		y, e := f.box.Open(pair[1], newEnvelope)
		same := e == nil && x == y
		clear(x[:])
		clear(y[:])
		if !same {
			t.Fatal("same-material reseal failed")
		}
	}
	f.counts(t, map[string]int{"protocol_secrets": 4, "accounting_lifetimes": 2, "wireguard_native_epoch_recoveries": 1})
	f.complete(t, old.NodeID)
	replay, e := f.service.RecoverNativeEpoch(f.ctx, old.NodeID, d)
	if e != nil || replay.Outcome != "replay" || replay.Placement.Command.ID != fresh.Command.ID || replay.Placement.State != "historical" {
		t.Fatal("lost response did not return original read-only history", e)
	}
	f.counts(t, map[string]int{"protocol_secrets": 4, "accounting_lifetimes": 2, "wireguard_native_epoch_recoveries": 1})
}
func TestManagedEpochRecoveryPGDeniedOrInvalidKeysDoNotPublish(t *testing.T) {
	for _, mode := range []string{"wrong-vault-material"} {
		t.Run(mode, func(t *testing.T) {
			input := wgServicePGInput()
			f, _, old, d := serviceEpochPG(t, input)
			if mode == "wrong-vault-material" {
				box, e := secretbox.New(map[string][32]byte{wgServicePGKeyID: {91, 23, 18}}, wgServicePGKeyID)
				if e != nil {
					t.Fatal("fixture box")
				}
				f.service.box = box
			}
			_, e := f.service.RecoverNativeEpoch(f.ctx, old.NodeID, d)
			if e == nil {
				t.Fatal("denied/invalid material published")
			}
			f.counts(t, map[string]int{"protocol_secrets": 2, "accounting_lifetimes": 1, "wireguard_native_epoch_recoveries": 0})
		})
	}
}
