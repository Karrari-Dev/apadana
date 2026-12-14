package journal

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/protocols/wireguard"
)

func firstUseUnobservedFixture(t *testing.T) (*Store, wireguard.DecodedCommand, CounterBinding) {
	t.Helper()
	s := openTest(t, privateTempDir(t))
	header := peerCommand(t)
	v1, e := wireguard.DecodePeerCommand(header)
	if e != nil {
		t.Fatal("synthetic peer unavailable")
	}
	header.Payload = nil
	b := CounterBinding{Lifetime: header.ID, NodeID: testNode, UserID: otherNode, ResourceID: header.ResourceID, Generation: 1, Protocol: "wireguard"}
	p, e := wgpolicy.New(wgpolicy.Spec{Version: 1, UserID: b.UserID, NodeID: b.NodeID, ResourceID: b.ResourceID, Generation: 1, Revision: 1, Lifetime: b.Lifetime, MeterEpoch: policyEpoch, ConnectionMode: "strict", ExpiryMode: "first_connection", FirstObservedDays: 1})
	if e != nil {
		t.Fatal("synthetic policy unavailable")
	}
	d, e := wireguard.NewPeerCommandV2(header, v1.Peer, "peer", p)
	if e != nil {
		t.Fatal("real closed V2 command unavailable")
	}
	ctx := context.Background()
	requirePeerReserved(t, s, d.Envelope)
	if s.RegisterCounter(ctx, b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1, UploadBytes: 100, DownloadBytes: 200}) != nil || s.BindCounterCommand(ctx, d.Envelope, peerIdentity, b) != nil {
		t.Fatal("original explicit lifetime unavailable")
	}
	if _, e := s.RegisterPolicy(ctx, d.Envelope, peerIdentity, b, p); e != nil {
		t.Fatal("actual pending policy unavailable")
	}

	requirePeerComplete(t, s, d.Envelope)
	return s, d, b
}

func firstUseDigest(t *testing.T, e wgpolicy.FirstUseEvidence) [32]byte {
	t.Helper()
	_, d, err := wgpolicy.CanonicalFirstUse(e)
	if err != nil {
		t.Fatal("actual causal event is invalid")
	}
	return d
}
func requireFirstUse(t *testing.T, s *Store) wgpolicy.FirstUseEvidence {
	t.Helper()
	v, e := s.PendingFirstUseBatch(context.Background(), 32)
	if e != nil || len(v) != 1 {
		t.Fatal("exact independent causal outbox unavailable")
	}
	return v[0]
}

func TestFirstUseOutboxDuplicatePositiveSampleIndependentOfCounterACK(t *testing.T) {
	s, d, b := firstUseUnobservedFixture(t)
	ctx := context.Background()
	point := CounterPoint{Lifetime: b.Lifetime, UploadBytes: 120, DownloadBytes: 230}
	if s.RecordCounterBatch(ctx, []CounterPoint{point}) != nil {
		t.Fatal("earlier positive sample unavailable")
	}
	flight, e := s.PendingCounterBatch(ctx, 1)
	if e != nil || len(flight) != 1 {
		t.Fatal("old frozen counter flight unavailable")
	}
	if s.RecordCounterBatchObserved(ctx, []CounterPoint{point}, 1000) != nil {
		t.Fatal("same positive sample cannot reconcile causal first use")
	}
	ev := requireFirstUse(t, s)
	if ev.CommandID != d.Envelope.ID || ev.CommandDigest != d.Digest || ev.PolicyDigest != d.Policy.Digest() || ev.UserID != b.UserID || ev.Lifetime != b.Lifetime || ev.ObservedUnix != 1000 || ev.Sample != flight[0].Sample {
		t.Fatal("causal event replaced original command/lifetime/checkpoint")
	}
	if s.AcknowledgeCounterBatch(ctx, []accounting.Sample{flight[0].Sample}) != nil {
		t.Fatal("counter ACK unavailable")
	}
	if pending, e := s.PendingCounterBatch(ctx, 1); e != nil || len(pending) != 0 {
		t.Fatal("counter flight did not independently drain")
	}
	var before, after int64
	_ = s.db.QueryRow(`SELECT total_changes()`).Scan(&before)
	copy := requireFirstUse(t, s)
	copy.Sample.DownloadBytes++
	if got := requireFirstUse(t, s); got != ev {
		t.Fatal("caller mutation changed immutable event")
	}
	_ = s.db.QueryRow(`SELECT total_changes()`).Scan(&after)
	if before != after {
		t.Fatal("outbox retry wrote a replacement event")
	}
	ack := firstUseDigest(t, ev)
	if s.AcknowledgeFirstUseBatch(ctx, [][32]byte{ack}) != nil {
		t.Fatal("committed exact causal ACK unavailable")
	}
	_ = s.db.QueryRow(`SELECT total_changes()`).Scan(&before)
	if s.AcknowledgeFirstUseBatch(ctx, [][32]byte{ack}) != nil {
		t.Fatal("lost ACK exact retry failed")
	}
	_ = s.db.QueryRow(`SELECT total_changes()`).Scan(&after)
	if before != after {
		t.Fatal("exact ACK retry rewrote event/state")
	}
	var path string
	if s.db.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&path) != nil || s.Close() != nil {
		t.Fatal("actual outbox close unavailable")
	}
	s = openTest(t, filepath.Dir(path))
	if v, e := s.PendingFirstUseBatch(ctx, 32); e != nil || len(v) != 0 || s.AcknowledgeFirstUseBatch(ctx, [][32]byte{ack}) != nil {
		t.Fatal("actual reopen lost acknowledged causal identity")
	}
	st, e := s.ReadPolicy(ctx, b.ResourceID, b.Generation)
	total, te := s.ReadObservedTotal(ctx, b.UserID, policyEpoch)
	if e != nil || te != nil || st.FirstObservedUnix != 1000 || total.UploadBytes != 20 || total.DownloadBytes != 30 {
		t.Fatal("outbox/ACK reset first time or double credited native baseline")
	}
}

func TestFirstUseOutboxIncomingCheckpointSurvivesFrozenFlightAndTerminalCoalescing(t *testing.T) {
	s, _, b := firstUseUnobservedFixture(t)
	ctx := context.Background()
	if s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 110, DownloadBytes: 220}}) != nil {
		t.Fatal("older un-timestamped sample unavailable")
	}
	old, e := s.PendingCounterBatch(ctx, 1)
	if e != nil || len(old) != 1 || old[0].Sample.Sequence != 2 {
		t.Fatal("old frozen flight unavailable")
	}
	if s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 120, DownloadBytes: 230}}, 1000) != nil {
		t.Fatal("incoming causal advancement failed before latest update")
	}
	ev := requireFirstUse(t, s)
	if ev.Sample.Sequence != 3 || ev.Sample.UploadBytes != 120 || ev.Sample.DownloadBytes != 230 || ev.ObservedUnix != 1000 {
		t.Fatal("event read the old latest/frozen checkpoint instead of incoming sample")
	}
	if s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 125, DownloadBytes: 237, Terminal: true}}, 2000) != nil || s.AcknowledgeCounterBatch(ctx, []accounting.Sample{old[0].Sample}) != nil {
		t.Fatal("terminal coalescing or old ACK failed")
	}
	latest, e := s.PendingCounterBatch(ctx, 1)
	if e != nil || len(latest) != 1 || latest[0].Sample.Sequence != 4 || !latest[0].Sample.Terminal || s.AcknowledgeCounterBatch(ctx, []accounting.Sample{latest[0].Sample}) != nil {
		t.Fatal("coalesced terminal checkpoint unavailable")
	}
	if got := requireFirstUse(t, s); got != ev {
		t.Fatal("counter flight/terminal ACK erased or extended independent first-use evidence")
	}
}

func TestFirstUseOutboxAtomicEventMeterCounterTotalRollback(t *testing.T) {
	for _, mode := range []string{"event", "meter", "counter", "commit"} {
		t.Run(mode, func(t *testing.T) {
			s, _, b := firstUseUnobservedFixture(t)
			q := `CREATE TRIGGER first_fixture_fail BEFORE INSERT ON first_use_evidence BEGIN SELECT RAISE(ABORT,'private-fault');END`
			switch mode {
			case "meter":
				q = `CREATE TRIGGER first_fixture_fail BEFORE UPDATE OF first_observed ON policy_user_meters BEGIN SELECT RAISE(ABORT,'private-fault');END`
			case "counter":
				q = `CREATE TRIGGER first_fixture_fail AFTER UPDATE ON counter_spool BEGIN SELECT RAISE(ABORT,'private-fault');END`
			case "commit":
				q = `CREATE TABLE first_fixture_parent(id INTEGER PRIMARY KEY);CREATE TABLE first_fixture_child(id INTEGER REFERENCES first_fixture_parent(id) DEFERRABLE INITIALLY DEFERRED);CREATE TRIGGER first_fixture_fail AFTER INSERT ON first_use_evidence BEGIN INSERT INTO first_fixture_child VALUES(1);END`
			}
			if _, e := s.db.Exec(q); e != nil {
				t.Fatal("private atomic fault unavailable")
			}
			ctx := context.Background()
			if s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 120, DownloadBytes: 230}}, 1000) == nil {
				t.Fatal("atomic persistence fault was guessed successful")
			}
			st, e := s.ReadPolicy(ctx, b.ResourceID, b.Generation)
			total, te := s.ReadObservedTotal(ctx, b.UserID, policyEpoch)
			out, oe := s.PendingFirstUseBatch(ctx, 32)
			counter, ce := s.PendingCounterBatch(ctx, 32)
			var rows int
			if s.db.QueryRow(`SELECT count(*) FROM first_use_evidence`).Scan(&rows) != nil || rows != 0 || e != nil || te != nil || oe != nil || ce != nil || st.FirstObservedUnix != 0 || total.UploadBytes != 0 || total.DownloadBytes != 0 || len(out) != 0 || len(counter) != 0 {
				t.Fatal("first event, meter, sample or total escaped failed transaction")
			}
		})
	}
}

func TestFirstUseOutboxACKBatchValidationRollbackAndDurability(t *testing.T) {
	s, _, b := firstUseUnobservedFixture(t)
	ctx := context.Background()
	if s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 120, DownloadBytes: 230}}, 1000) != nil {
		t.Fatal("real causal event unavailable")
	}
	ev := requireFirstUse(t, s)
	d := firstUseDigest(t, ev)
	unknown := [32]byte{7}
	for _, tc := range []struct {
		name string
		acks [][32]byte
		want error
	}{
		{"mixed-unknown", [][32]byte{d, unknown}, ErrConflict},
		{"unknown", [][32]byte{unknown}, ErrConflict},
		{"duplicate", [][32]byte{d, d}, accounting.ErrInvalid},
		{"zero", [][32]byte{{}}, accounting.ErrInvalid},
		{"empty", nil, accounting.ErrInvalid},
		{"oversized", make([][32]byte, 33), accounting.ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if e := s.AcknowledgeFirstUseBatch(ctx, tc.acks); !errors.Is(e, tc.want) || requireFirstUse(t, s) != ev {
				t.Fatal("bad ACK partially drained or changed immutable event")
			}
		})
	}
	t.Run("commit-fault", func(t *testing.T) {
		if _, e := s.db.Exec(`CREATE TABLE first_ack_parent(id INTEGER PRIMARY KEY);CREATE TABLE first_ack_child(id INTEGER REFERENCES first_ack_parent(id) DEFERRABLE INITIALLY DEFERRED);CREATE TRIGGER first_ack_fail AFTER INSERT ON first_use_acknowledged BEGIN INSERT INTO first_ack_child VALUES(1);END`); e != nil {
			t.Fatal("private ACK commit fault unavailable")
		}
		if s.AcknowledgeFirstUseBatch(ctx, [][32]byte{d}) == nil || requireFirstUse(t, s) != ev {
			t.Fatal("failed ACK commit was guessed durable")
		}
	})
}

func TestFirstUseOutboxDirectImmutabilityAndMeterProofGuards(t *testing.T) {
	for _, mode := range []string{"event-update", "event-delete", "event-raw-rewrite", "ack-update", "ack-delete", "meter-without-event"} {
		t.Run(mode, func(t *testing.T) {
			s, _, b := firstUseUnobservedFixture(t)
			ctx := context.Background()
			if mode == "meter-without-event" {
				if _, e := s.db.Exec(`UPDATE policy_user_meters SET first_observed=1000`); e == nil {
					t.Fatal("timestamp appeared without native causal event")
				}
				return
			}
			if s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 120, DownloadBytes: 230}}, 1000) != nil {
				t.Fatal("actual event unavailable")
			}
			d := firstUseDigest(t, requireFirstUse(t, s))
			q := `UPDATE first_use_evidence SET observed_unix=1001`
			switch mode {
			case "event-delete":
				q = `DELETE FROM first_use_evidence`
			case "event-raw-rewrite":
				q = `UPDATE first_use_evidence SET canonical_evidence=CAST(' '||CAST(canonical_evidence AS TEXT) AS BLOB)`
			case "ack-update", "ack-delete":
				if s.AcknowledgeFirstUseBatch(ctx, [][32]byte{d}) != nil {
					t.Fatal("exact ACK unavailable")
				}
				q = `UPDATE first_use_acknowledged SET digest=digest`
				if mode == "ack-delete" {
					q = `DELETE FROM first_use_acknowledged`
				}
			}
			if _, e := s.db.Exec(q); e == nil {
				t.Fatal("immutable causal event/ACK was rewritten or deleted")
			}
		})
	}
}

func TestFirstUseOutboxConcurrentSameSampleDoesNotRecreditOrReplace(t *testing.T) {
	s, _, b := firstUseUnobservedFixture(t)
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan error, 2)
	for _, timestamp := range []int64{1000, 2000} {
		wg.Add(1)
		go func(stamp int64) {
			defer wg.Done()
			<-start
			errs <- s.RecordCounterBatchObserved(context.Background(), []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 120, DownloadBytes: 230}}, stamp)
		}(timestamp)
	}
	close(start)
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal("concurrent exact observation did not serialize")
		}
	}
	ev := requireFirstUse(t, s)
	st, e := s.ReadPolicy(context.Background(), b.ResourceID, b.Generation)
	total, te := s.ReadObservedTotal(context.Background(), b.UserID, policyEpoch)
	if e != nil || te != nil || ev.ObservedUnix != st.FirstObservedUnix || ev.ObservedUnix != 1000 && ev.ObservedUnix != 2000 || ev.Sample.Sequence != 2 || total.UploadBytes != 20 || total.DownloadBytes != 30 {
		t.Fatal("concurrent first-CAS split event/time or credited twice")
	}
}

func TestFirstUseOutboxHistoricalEvidenceAfterRetirementAndGenerationReuse(t *testing.T) {
	s, d, b := firstUseUnobservedFixture(t)
	ctx := context.Background()
	if s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 120, DownloadBytes: 230}}, 1000) != nil {
		t.Fatal("original native observation unavailable")
	}
	old := requireFirstUse(t, s)
	header := d.Envelope
	header.ID, header.Revision, header.Operation, header.Payload = "81818181-8181-4181-8181-818181818181", 2, "remove", nil
	peer := d.Peer
	peer.PresharedKeyRef = nil
	remove, e := wireguard.NewPeerCommandV2(header, peer, "peer", d.Policy)
	if e != nil {
		t.Fatal("closed old removal unavailable")
	}
	requirePeerReserved(t, s, remove.Envelope)
	if s.BindCounterCommand(ctx, remove.Envelope, peerIdentity, b) != nil {
		t.Fatal("old removal lifetime unavailable")
	}
	if _, e := s.CompletePeerAndCounter(ctx, remove.Envelope, peerIdentity, b); e != nil {
		t.Fatal("storage-level caller-confirmed retirement unavailable")
	}
	header.ID, header.Revision, header.Generation, header.Operation = "91919191-9191-4191-8191-919191919191", 1, 2, "ensure"
	spec := d.Policy.Spec()
	spec.Generation, spec.Lifetime = 2, header.ID
	p, e := wgpolicy.New(spec)
	if e != nil {
		t.Fatal("new-generation policy unavailable")
	}
	peer = d.Peer
	peer.CredentialRevision, peer.PublicKey = 2, [32]byte{23, 68}
	next, e := wireguard.NewPeerCommandV2(header, peer, "peer", p)
	if e != nil {
		t.Fatal("new-generation command unavailable")
	}
	requirePeerReserved(t, s, next.Envelope)
	newBinding := b
	newBinding.Lifetime, newBinding.Generation = header.ID, 2
	if s.RegisterCounter(ctx, newBinding, accounting.Sample{Lifetime: newBinding.Lifetime, Sequence: 1}) != nil || s.BindCounterCommand(ctx, next.Envelope, peerIdentity, newBinding) != nil {
		t.Fatal("new native counter epoch unavailable")
	}
	if _, e := s.RegisterPolicy(ctx, next.Envelope, peerIdentity, newBinding, p); e != nil {
		t.Fatal("new current policy unavailable")
	}
	requirePeerComplete(t, s, next.Envelope)
	if got := requireFirstUse(t, s); got != old || got.Generation != 1 || got.Lifetime != b.Lifetime {
		t.Fatal("resume/rekey rebound old causal evidence to current generation")
	}
	if s.AcknowledgeFirstUseBatch(ctx, [][32]byte{firstUseDigest(t, old)}) != nil {
		t.Fatal("delayed historical ACK required current generation or live old lifetime")
	}
	st, e := s.ReadPolicy(ctx, b.ResourceID, 2)
	if e != nil || st.FirstObservedUnix != 1000 {
		t.Fatal("generation reuse extended the durable first-use clock")
	}
}

func TestFirstUseOutboxMalformedStoredEventFailsClosed(t *testing.T) {
	for _, mode := range []string{"raw", "digest", "causal-future"} {
		t.Run(mode, func(t *testing.T) {
			s, _, b := firstUseUnobservedFixture(t)
			ctx := context.Background()
			if s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 120, DownloadBytes: 230}}, 1000) != nil {
				t.Fatal("actual event unavailable")
			}
			ev := requireFirstUse(t, s)
			if _, e := s.db.Exec(`DROP TRIGGER first_use_evidence_immutable`); e != nil {
				t.Fatal("private corruption boundary unavailable")
			}
			q := `UPDATE first_use_evidence SET canonical_evidence=CAST(' '||CAST(canonical_evidence AS TEXT) AS BLOB)`
			var args []any
			switch mode {
			case "digest":
				q = `UPDATE first_use_evidence SET digest=?`
				args = []any{make([]byte, 32)}
				args[0].([]byte)[0] = 9
			case "causal-future":
				ev.Sample.Sequence++
				ev.Sample.UploadBytes++
				raw, digest, e := wgpolicy.CanonicalFirstUse(ev)
				if e != nil {
					t.Fatal("closed malformed history fixture unavailable")
				}
				q, args = `UPDATE first_use_evidence SET canonical_evidence=?,digest=?`, []any{raw, digest[:]}
			}
			if _, e := s.db.Exec(q, args...); e != nil {
				t.Fatal("private event corruption unavailable")
			}
			if got, e := s.PendingFirstUseBatch(ctx, 32); got != nil || !errors.Is(e, ErrConflict) {
				t.Fatal("malformed causal metadata became a deliverable event")
			}
		})
	}
}

func TestFirstUseOutboxBoundaryValidation(t *testing.T) {
	for _, mode := range []string{"nil-store", "zero-store", "nil-context", "limit-zero", "limit-oversized", "canceled", "closed"} {
		t.Run(mode, func(t *testing.T) {
			s, _, b := firstUseUnobservedFixture(t)
			ctx := context.Background()
			if s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 120, DownloadBytes: 230}}, 1000) != nil {
				t.Fatal("real boundary event unavailable")
			}
			d := firstUseDigest(t, requireFirstUse(t, s))
			limit := 1
			acks := [][32]byte{d}
			want := accounting.ErrInvalid
			switch mode {
			case "nil-store":
				s = nil
			case "zero-store":
				s = new(Store)
				want = ErrClosed
			case "nil-context":
				ctx = nil
			case "limit-zero":
				limit, acks = 0, nil
			case "limit-oversized":
				limit, acks = 33, make([][32]byte, 33)
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				want = context.Canceled
			case "closed":
				if s.Close() != nil {
					t.Fatal("real store close failed")
				}
				want = ErrClosed
			}
			if out, e := s.PendingFirstUseBatch(ctx, limit); out != nil || !errors.Is(e, want) || !errors.Is(s.AcknowledgeFirstUseBatch(ctx, acks), want) {
				t.Fatal("invalid outbox/ACK escaped sanitized boundary")
			}
		})
	}
}

func TestFirstUseStartedPolicyCannotInventOriginalCausalTimestamp(t *testing.T) {
	s, d, b := firstUseUnobservedFixture(t)
	ctx := context.Background()
	if s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 120, DownloadBytes: 230}}) != nil {
		t.Fatal("actual untimestamped positive sample unavailable")
	}
	spec := d.Policy.Spec()
	spec.Revision, spec.FirstObservedUnix, spec.DeadlineUnix = 2, 1000, 87400
	p, e := wgpolicy.New(spec)
	if e != nil {
		t.Fatal("closed started-policy fixture unavailable")
	}
	header := d.Envelope
	header.Payload, header.ID, header.Revision = nil, "81818181-8181-4181-8181-818181818181", 2
	next, e := wireguard.NewPeerCommandV2(header, d.Peer, "policy", p)
	if e != nil {
		t.Fatal("actual started-policy command unavailable")
	}
	requirePeerReserved(t, s, next.Envelope)
	if s.BindCounterCommand(ctx, next.Envelope, peerIdentity, b) != nil {
		t.Fatal("started-policy lifetime unavailable")
	}
	if _, e := s.RegisterPolicy(ctx, next.Envelope, peerIdentity, b, p); !errors.Is(e, ErrConflict) {
		t.Fatal("policy-supplied date invented original native causality")
	}
	if out, e := s.PendingFirstUseBatch(ctx, 32); e != nil || len(out) != 0 {
		t.Fatal("rejected started policy left fabricated causal event")
	}
	if _, e := s.ObservePolicyFirstUse(ctx, b.ResourceID, 1, 1, 1000); e != nil {
		t.Fatal("explicit actual positive checkpoint reconciliation failed")
	}
	old := requireFirstUse(t, s)
	if _, e := s.RegisterPolicy(ctx, next.Envelope, peerIdentity, b, p); e != nil || requireFirstUse(t, s) != old || old.CommandID != d.Envelope.ID {
		t.Fatal("started policy could not reuse exact prior causal evidence")
	}
}
