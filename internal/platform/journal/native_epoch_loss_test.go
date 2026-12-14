package journal

import (
	"context"
	"testing"

	"apadana.local/apadana/internal/domain/wgepoch"
)

func TestNativeEpochLossAtomicFailureKeepsPriorSampling(t *testing.T) {
	s, _, b, e := nativeEpochFixture(t, true)
	ctx := context.Background()
	v, err := s.ReadNativeRecovery(ctx, e.InterfaceID)
	if err != nil {
		t.Fatal("snapshot unavailable")
	}
	if _, err = s.db.Exec(`CREATE TRIGGER private_loss_abort BEFORE UPDATE OF state ON peer_bindings BEGIN SELECT RAISE(ABORT,'private fixture failure');END`); err != nil {
		t.Fatal("private transaction failure injection unavailable")
	}
	if _, err = s.RecordNativeEpochLoss(ctx, NativeEpochLossPlan{RecoveryID: nativeRecoveryID, InterfaceID: e.InterfaceID, OldEpochID: e.EpochID, CurrentBootID: nativeNextBoot, ExpectedDigest: v.Digest}); err == nil {
		t.Fatal("injected loss transaction unexpectedly committed")
	}
	var headers, events int
	if s.db.QueryRow(`SELECT count(*) FROM native_epoch_losses`).Scan(&headers) != nil || s.db.QueryRow(`SELECT count(*) FROM native_epoch_loss_evidence`).Scan(&events) != nil || headers != 0 || events != 0 {
		t.Fatal("failed transaction left partial loss/fence")
	}
	if s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 101, DownloadBytes: 200}}) != nil {
		t.Fatal("rollback still fenced original counter")
	}
}

func TestNativeEpochLossRowsAndACKRemainImmutable(t *testing.T) {
	s, _, _, e := nativeEpochFixture(t, true)
	recordNativeLoss(t, s, e)
	ctx := context.Background()
	events, err := s.PendingEpochLossBatch(ctx, 1)
	if err != nil || len(events) != 1 {
		t.Fatal("loss unavailable")
	}
	_, digest, _ := wgepoch.CanonicalLoss(events[0])
	if s.AcknowledgeEpochLossBatch(ctx, [][32]byte{digest}) != nil {
		t.Fatal("metadata ACK unavailable")
	}
	for _, q := range []string{`UPDATE native_epochs SET interface_id=interface_id`, `DELETE FROM native_epochs`, `UPDATE native_epoch_peers SET epoch_id=epoch_id`, `DELETE FROM native_epoch_peers`, `UPDATE native_epoch_losses SET resource_count=resource_count`, `DELETE FROM native_epoch_losses`, `UPDATE native_epoch_loss_evidence SET canonical_evidence=canonical_evidence`, `DELETE FROM native_epoch_loss_evidence`, `UPDATE native_epoch_loss_acknowledged SET digest=digest`, `DELETE FROM native_epoch_loss_acknowledged`} {
		if _, err = s.db.Exec(q); err == nil {
			t.Fatal("immutable native recovery history rewritten")
		}
	}
}

func TestNativeEpochLossCorruptCapsuleFailsClosed(t *testing.T) {
	s, _, _, e := nativeEpochFixture(t, true)
	recordNativeLoss(t, s, e)
	if _, err := s.db.Exec(`DROP TRIGGER native_loss_evidence_immutable;UPDATE native_epoch_loss_evidence SET canonical_evidence=CAST('{}' AS BLOB)`); err != nil {
		t.Fatal("private corruption injection unavailable")
	}
	if got, err := s.PendingEpochLossBatch(context.Background(), 4); got != nil || err == nil {
		t.Fatal("corrupt evidence produced partial valid metadata")
	}
}
