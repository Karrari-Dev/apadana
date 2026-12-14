package wgdispatch

import (
	"apadana.local/apadana/internal/agent/wgipc"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/panel/wgservice"
	"apadana.local/apadana/internal/platform/postgres"
	"context"
	"errors"
	"github.com/jackc/pgx/v5/pgxpool"
	"testing"
)

func epochPumpFact() wgepoch.EpochLoss {
	return wgepoch.EpochLoss{Version: 1, RecoveryID: "22222222-2222-4222-8222-222222222222", OldEpoch: wgepoch.NativeEpoch{Version: 1, NodeID: workerTestNode, InterfaceID: "33333333-3333-4333-8333-333333333333", EpochID: "44444444-4444-4444-8444-444444444444", BootID: "55555555-5555-4555-8555-555555555555", InterfaceIndex: 7, InterfaceIdentity: [32]byte{1}}, CurrentBootID: "66666666-6666-4666-8666-666666666666", Tail: "unknown", Resource: wgepoch.Resource{ResourceID: "77777777-7777-4777-8777-777777777777", Generation: 1, PublicKey: [32]byte{1}, AddressIPv4: "10.77.0.2/32", CredentialRevision: 1, PeerState: "active", Command: wgepoch.CommandProof{ID: "88888888-8888-4888-8888-888888888888", Revision: 1, Operation: "ensure", State: "completed", Digest: [32]byte{1}}}}
}
func TestEpochRecoveryPumpCanonicalDigestAndInvalidBatch(t *testing.T) {
	f := epochPumpFact()
	raw, want, e := wgepoch.CanonicalLoss(f)
	clear(raw)
	if e != nil {
		t.Fatal("fixture")
	}
	got, e := epochLossDigests(workerTestNode, []wgepoch.EpochLoss{f})
	if e != nil || len(got) != 1 || got[0] != want {
		t.Fatal("ACK not exact")
	}
	for _, v := range [][]wgepoch.EpochLoss{nil, {f, f}, {{}}, make([]wgepoch.EpochLoss, wgepoch.MaxLossBatch+1)} {
		if _, e = epochLossDigests(workerTestNode, v); !errors.Is(e, ErrTransport) {
			t.Fatal("invalid metadata allowed")
		}
	}
	if _, e = epochLossDigests("", []wgepoch.EpochLoss{f}); !errors.Is(e, ErrTransport) {
		t.Fatal("wrong node")
	}
}
func TestEpochRecoveryPumpInvalidAndUnpinnedRootBeforeSQL(t *testing.T) {
	if _, e := NewEpochRecoveryPump(nil, nil, nil, nil, workerTestNode); !errors.Is(e, ErrInvalid) {
		t.Fatal("invalid constructor")
	}
	pool := new(pgxpool.Pool)
	store, _ := postgres.NewWireGuardStore(pool)
	p, e := NewEpochRecoveryPump(pool, store, new(wgservice.Service), new(wgipc.Client), workerTestNode)
	if e != nil {
		t.Fatal("fixture")
	}
	if _, e = p.Flush(context.Background()); !errors.Is(e, ErrDenied) {
		t.Fatal("unpinned root reached SQL or recovery")
	}
	copy := *p
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = copy.Flush(ctx); !errors.Is(e, context.Canceled) {
		t.Fatal("cancel ignored")
	}
	if _, e = new(EpochRecoveryPump).Flush(context.Background()); !errors.Is(e, ErrInvalid) {
		t.Fatal("zero pump")
	}
}
