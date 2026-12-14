package wgservice

import (
	"reflect"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
)

func knownContinuityServicePG(t *testing.T, input CreateInput, first int64) (*wgServicePGFixture, users.Account, postgres.WGPlacement, [32]byte) {
	t.Helper()
	f := managedPG(t)
	a := f.create(t, input).Account
	f.complete(t, wgServicePGNodeOne)
	p := f.peer(t, a, wgServicePGNodeOne)
	sample := accounting.Sample{Lifetime: p.Command.ID, Sequence: 2, UploadBytes: 17, DownloadBytes: 19}
	managedCounter(t, f, a, p.Command.ID, sample.Sequence, sample.UploadBytes, sample.DownloadBytes)
	d, err := wireguard.DecodePeerCommand(p.Command)
	if err != nil {
		t.Fatal("synthetic historical command unavailable")
	}
	var firstFact *wgpolicy.FirstUseEvidence
	if first != 0 {
		s := p.Policy.Spec()
		v := wgpolicy.FirstUseEvidence{Version: 1, NodeID: p.NodeID, CommandID: p.Command.ID, UserID: a.ResourceID, ResourceID: p.ResourceID, MeterEpoch: s.MeterEpoch, Lifetime: p.Command.ID, CommandRevision: p.Revision, Generation: p.Generation, PolicyRevision: s.Revision, ObservedUnix: first, CommandDigest: d.Digest, PolicyDigest: p.Policy.Digest(), Sample: sample}
		if err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
			_, err := f.wg.RecordFirstUseBatchTx(f.ctx, tx, p.NodeID, []wgpolicy.FirstUseEvidence{v})
			return err
		}); err != nil {
			t.Fatal("committed synthetic preboot first observation unavailable")
		}
		firstFact = &v
	}
	fact := wgepoch.EpochLoss{Version: 1, RecoveryID: mutationOperation(16001), OldEpoch: wgepoch.NativeEpoch{Version: 1, NodeID: p.NodeID, InterfaceID: p.InterfaceID, EpochID: mutationOperation(16002), BootID: mutationOperation(16003), InterfaceIndex: 7, InterfaceIdentity: [32]byte{17}}, CurrentBootID: mutationOperation(16004), Tail: "unknown", Resource: wgepoch.Resource{ResourceID: p.ResourceID, Generation: p.Generation, PublicKey: p.PublicKey, AddressIPv4: p.AddressIPv4.String(), CredentialRevision: p.CredentialRevision, PSKRefID: p.PSKRef.ID, PSKRefVersion: p.PSKRef.Version, PeerState: "active", Command: wgepoch.CommandProof{ID: p.Command.ID, Revision: p.Revision, Operation: "ensure", State: "completed", Digest: d.Digest}, Counter: &wgepoch.CounterEvidence{UserID: a.ResourceID, Baseline: accounting.Sample{Lifetime: p.Command.ID, Sequence: 1}, Latest: sample, Acknowledged: sample}, Policy: &wgepoch.PolicyProof{CommandID: p.Command.ID, CommandRevision: p.Revision, CommandDigest: d.Digest, CanonicalPolicy: p.Policy.Canonical()}, MeterEpoch: p.Policy.Spec().MeterEpoch, FirstObservedUnix: first, FirstUse: firstFact, KnownUploadBytes: 17, KnownDownloadBytes: 19}}
	_, digest, err := wgepoch.CanonicalLoss(fact)
	if err != nil {
		t.Fatal("synthetic unknown-tail capsule unavailable")
	}
	if err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		_, err := f.wg.RecordNativeEpochLossBatchTx(f.ctx, tx, p.NodeID, []wgepoch.EpochLoss{fact})
		return err
	}); err != nil {
		t.Fatal("durable synthetic ROOT loss unavailable")
	}
	return f, a, p, digest
}

func knownContinuitySameMaterial(t *testing.T, f *wgServicePGFixture, old, fresh postgres.WGPlacement) {
	t.Helper()
	oldPSK, oldPrivate := placementBindings(old)
	newPSK, newPrivate := placementBindings(fresh)
	for _, pair := range [][2]secretbox.Binding{{oldPSK, newPSK}, {oldPrivate, newPrivate}} {
		func() {
			a, err := f.secrets.Get(f.ctx, pair[0])
			if err != nil {
				t.Fatal("old encrypted synthetic material unavailable")
			}
			b, err := f.secrets.Get(f.ctx, pair[1])
			if err != nil {
				t.Fatal("new encrypted synthetic material unavailable")
			}
			x, err := f.box.Open(pair[0], a)
			defer clear(x[:])
			if err != nil {
				t.Fatal("old synthetic material did not open")
			}
			y, err := f.box.Open(pair[1], b)
			defer clear(y[:])
			if err != nil || x != y {
				t.Fatal("automatic recovery regenerated instead of resealing material")
			}
			if _, err := f.box.Open(pair[1], a); err == nil {
				t.Fatal("old envelope accepted under new generation binding")
			}
		}()
	}
}

func TestManagedEpochKnownContinuityPGMaterialAndPolicy(t *testing.T) {
	for _, mode := range []string{"finite", "fixed", "duration", "first-started", "first-unknown"} {
		t.Run(mode, func(t *testing.T) {
			input := managedFiniteInput()
			var first int64
			switch mode {
			case "fixed":
				at := time.Unix(1893456000, 0).UTC()
				input.Policy.ExpiryType, input.Policy.ExpiryAt = "fixed", &at
			case "duration":
				days := int64(30)
				input.Policy.ExpiryType, input.Policy.ExpiryDays = "duration_days", &days
			case "first-started", "first-unknown":
				days := int64(3)
				input.Policy.ExpiryType, input.Policy.ExpiryDays = "first_connection", &days
				if mode == "first-started" {
					first = 1794300000
				}
			}
			f, account, old, digest := knownContinuityServicePG(t, input, first)
			result, err := f.service.RecoverNativeEpoch(f.ctx, old.NodeID, digest)
			if err != nil || result.Outcome != "queued" || result.ContinuityVersion != wgepoch.KnownContinuityVersion {
				t.Fatal("owner-known continuity was not durably queued", err)
			}
			fresh := f.peer(t, account, old.NodeID)
			before, after := old.Policy.Spec(), fresh.Policy.Spec()
			if fresh.Generation != old.Generation+1 || fresh.Revision != 1 || fresh.Command.ID == old.Command.ID || fresh.PublicKey != old.PublicKey || fresh.AddressIPv4 != old.AddressIPv4 || fresh.CredentialRevision != old.CredentialRevision || fresh.PSKRef.ID != old.PSKRef.ID || fresh.PrivateRef.ID != old.PrivateRef.ID || fresh.PSKRef.Version != old.PSKRef.Version+1 || fresh.PrivateRef.Version != old.PrivateRef.Version+1 || after.MeterEpoch != before.MeterEpoch || after.Lifetime != fresh.Command.ID || after.KnownSpentUpload != 17 || after.KnownSpentDownload != 19 || !reflect.DeepEqual(after.SpeedKbps, before.SpeedKbps) || !reflect.DeepEqual(after.VolumeBytes, before.VolumeBytes) || after.ExpiryMode != before.ExpiryMode {
				t.Fatal("recovery reset consumption, limits or stable user identity")
			}
			expectedDeadline := before.DeadlineUnix
			if first != 0 {
				expectedDeadline = first + *input.Policy.ExpiryDays*86400
			}
			if after.FirstObservedUnix != first || after.DeadlineUnix != expectedDeadline {
				t.Fatal("recovery guessed or extended first-use/deadline")
			}
			knownContinuitySameMaterial(t, f, old, fresh)
			var terminal bool
			var sequence, upload, download, newSequence, newUpload, newDownload, accountRevision int64
			if err := f.pool.QueryRow(f.ctx, `SELECT sequence,upload_bytes,download_bytes,terminal FROM accounting_lifetimes WHERE lifetime=$1`, old.Command.ID).Scan(&sequence, &upload, &download, &terminal); err != nil || sequence != 2 || upload != 17 || download != 19 || terminal {
				t.Fatal("old observed lifetime was reset or fabricated as terminal")
			}
			if err := f.pool.QueryRow(f.ctx, `SELECT sequence,upload_bytes,download_bytes FROM accounting_lifetimes WHERE lifetime=$1`, fresh.Command.ID).Scan(&newSequence, &newUpload, &newDownload); err != nil || newSequence != 1 || newUpload != 0 || newDownload != 0 {
				t.Fatal("new epoch did not use its genuine fresh native baseline")
			}
			if err := f.pool.QueryRow(f.ctx, `SELECT revision FROM user_accounts WHERE id=$1`, account.ID).Scan(&accountRevision); err != nil || accountRevision != account.Revision {
				t.Fatal("automatic recovery fabricated an administrator account change")
			}
			var gaps int
			if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM wireguard_accounting_gaps WHERE user_id=$1 AND status='unresolved'`, account.ResourceID).Scan(&gaps); err != nil || gaps != 1 {
				t.Fatal("unknown tail audit was silently resolved")
			}
			f.complete(t, old.NodeID)
			beforeReplay := managedFullSnapshot(t, f)
			for table, h := range mutationPGSnapshot(t, f, []string{"wireguard_native_epoch_losses", "wireguard_accounting_gaps", "wireguard_native_epoch_recoveries"}) {
				beforeReplay[table] = h
			}
			replay, err := f.service.RecoverNativeEpoch(f.ctx, old.NodeID, digest)
			if err != nil || replay.Outcome != "replay" || replay.ContinuityVersion != wgepoch.KnownContinuityVersion || replay.Placement.Command.ID != fresh.Command.ID || replay.Placement.State != "historical" {
				t.Fatal("exact replay regenerated a recovery instead of returning history", err)
			}
			mutationUnchanged(t, f, beforeReplay)
		})
	}
}

func TestManagedEpochKnownContinuityPGExhaustedQuotaStaysExhausted(t *testing.T) {
	input := managedFiniteInput()
	quota := int64(36)
	input.Policy.VolumeBytes = &quota
	f, account, old, digest := knownContinuityServicePG(t, input, 0)
	result, err := f.service.RecoverNativeEpoch(f.ctx, old.NodeID, digest)
	if err != nil || result.Outcome != "queued" || result.ContinuityVersion != wgepoch.KnownContinuityVersion {
		t.Fatal("continuity of exhausted policy failed", err)
	}
	fresh := f.peer(t, account, old.NodeID)
	s := fresh.Policy.Spec()
	reached, err := fresh.Policy.QuotaReached(s.KnownSpentUpload, s.KnownSpentDownload)
	if err != nil || !reached || s.VolumeBytes == nil || *s.VolumeBytes != quota || s.KnownSpentUpload != 17 || s.KnownSpentDownload != 19 {
		t.Fatal("recovery gave an exhausted account fresh data allowance")
	}
}
