package journal

import (
	"context"
	"testing"
)

func TestNewBootContinuesTheEpochAndKeepsEveryActivePeer(t *testing.T) {
	s, d, b, epoch := nativeEpochFixture(t, false)
	ctx := context.Background()
	if err := s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 150, DownloadBytes: 260}}); err != nil {
		t.Fatal(err)
	}
	next := epoch
	next.EpochID, next.BootID = nativeRecoveryID, nativeNextBoot
	got, err := s.ContinueNativeEpoch(ctx, next)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].PublicKey != d.Peer.PublicKey || got[0].Lifetime != b.Lifetime || got[0].UploadBytes != 150 || got[0].DownloadBytes != 260 {
		t.Fatalf("continued counters %+v", got)
	}
	snap, err := s.ReadNativeRecovery(ctx, epoch.InterfaceID)
	if err != nil || snap.State != "bound" || snap.Epoch == nil || *snap.Epoch != next {
		t.Fatal("the new boot was not bound", err, snap.State)
	}
	var active int
	if s.db.QueryRow(`SELECT count(*) FROM peer_bindings WHERE state='active'`).Scan(&active) != nil || active != 1 {
		t.Fatal("a peer was retired by the new boot")
	}
	if terminal, err := s.CheckCounterBinding(ctx, b); err != nil || terminal {
		t.Fatal("the counter lifetime did not continue")
	}
	if _, err := s.ContinueNativeEpoch(ctx, next); err == nil {
		t.Fatal("the same boot was continued twice")
	}
}
