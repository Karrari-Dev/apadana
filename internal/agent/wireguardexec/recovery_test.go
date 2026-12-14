package wireguardexec

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
)

func bindRecoveryEpoch(t *testing.T, r rig, boot string) {
	t.Helper()
	if err := r.store.BindNativeEpoch(context.Background(), wgepoch.NativeEpoch{Version: 1, NodeID: node, InterfaceID: ifaceID, EpochID: "81818181-8181-4181-8181-818181818181", BootID: boot, InterfaceIndex: int64(r.resolver.value.Native.Index), InterfaceIdentity: identity(node, r.resolver.value)}); err != nil {
		t.Fatal("bind original empty native epoch")
	}
}

func testRecoveryBoot(t *testing.T) string {
	t.Helper()
	boot, err := recoveryBootID()
	if err != nil {
		t.Skip("NOT_RUN: Linux boot provenance required")
	}
	return boot
}

func TestRecoveryReceiptRequiresLiveProofAndPreservesHistoricalReplay(t *testing.T) {
	for _, mode := range []string{"matching", "missing", "psk", "unavailable-secret", "address", "overlap", "regression", "missing-counter-read", "read-error", "newer-command", "wrong-epoch", "unknown-epoch", "interface-index", "revoked"} {
		t.Run(mode, func(t *testing.T) {
			boot := testRecoveryBoot(t)
			r, n, b := accountedRig(t)
			ctx := context.Background()
			if mode == "wrong-epoch" {
				boot = "82828282-8282-4282-8282-828282828282"
			}
			if mode != "unknown-epoch" {
				bindRecoveryEpoch(t, r, boot)
			}
			c := intent(t, 1, 1, 1, "ensure")
			first, err := r.executor.ApplyAccounted(ctx, caller(), c, b)
			if err != nil {
				t.Fatal("initial fixture create")
			}
			if err := r.store.RecordCounterBatch(ctx, []journal.CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 100, DownloadBytes: 200}}); err != nil {
				t.Fatal("durable genuine observations")
			}
			switch mode {
			case "missing":
				delete(n.peers, fixturePeerKey)
			case "psk":
				p := n.peers[fixturePeerKey]
				p.psk = [32]byte{99}
				n.peers[fixturePeerKey] = p
			case "unavailable-secret":
				r.secrets.unavailable = true
			case "address":
				p := n.peers[fixturePeerKey]
				p.peer.AddressIPv4 = netip.MustParsePrefix("10.41.0.3/32")
				n.peers[fixturePeerKey] = p
			case "overlap":
				n.foreignOverlap = true
			case "regression":
				n.values[0].ReceiveBytes = 1
			case "missing-counter-read":
				n.values = nil
			case "read-error":
				n.readErr = errors.New("synthetic counter read failure")
			case "newer-command":
				if _, err := r.executor.ApplyAccounted(ctx, caller(), intent(t, 2, 2, 1, "ensure"), b); err != nil {
					t.Fatal("later desired command")
				}
			case "interface-index":
				r.resolver.value.Native.Index++
			case "revoked":
				n.readHook = func() { r.authority.checkHook = func() error { return ErrDenied } }
			}
			observes, secrets := n.observes, r.secrets.calls
			history, err := r.executor.ApplyAccounted(ctx, caller(), c, b)
			if err != nil || history.CommandID != first.CommandID || n.observes != observes || r.secrets.calls != secrets {
				t.Fatal("ordinary historical replay changed semantics")
			}
			proof, err := r.executor.ApplyAccountedRecovery(ctx, caller(), c, b)
			if mode == "matching" {
				if err != nil || proof.CommandID != first.CommandID || n.reads != 1 || n.observes != observes+2 || r.secrets.calls != secrets+1 {
					t.Fatal("matching owned receipt lacked fresh proof")
				}
			} else if err == nil || proof.CommandID != "" {
				t.Fatal("old receipt acknowledged unproved current state")
			}
			if mode == "regression" && !errors.Is(err, accounting.ErrRegression) {
				t.Fatal("counter regression did not fail closed")
			}
			if n.ensures != 1 || n.removes != 0 {
				t.Fatal("completed recovery repaired or recreated native peer")
			}
			frames, err := r.store.PendingCounterBatch(ctx, 1)
			if err != nil || len(frames) != 1 || frames[0].Sample.UploadBytes < 100 || frames[0].Sample.DownloadBytes < 200 || frames[0].Sample.Terminal {
				t.Fatal("recovery rewound or invented terminal usage")
			}
		})
	}
}

func TestRecoveryReceiptCannotRestoreRetiredInitialGeneration(t *testing.T) {
	r, n, b := accountedRig(t)
	bindRecoveryEpoch(t, r, testRecoveryBoot(t))
	ctx := context.Background()
	c := intent(t, 1, 1, 1, "ensure")
	first, err := r.executor.ApplyAccounted(ctx, caller(), c, b)
	if err != nil {
		t.Fatal("original create")
	}
	if _, err := r.executor.ApplyAccounted(ctx, caller(), intent(t, 2, 2, 1, "remove"), b); err != nil {
		t.Fatal("lawful removal")
	}
	if historical, err := r.executor.ApplyAccounted(ctx, caller(), c, b); err != nil || historical.CommandID != first.CommandID {
		t.Fatal("historical receipt no longer replayable")
	}
	if proof, err := r.executor.ApplyAccountedRecovery(ctx, caller(), c, b); err == nil || proof.CommandID != "" || n.ensures != 1 || n.removes != 1 {
		t.Fatal("recovery restored retired initial generation")
	}
}

func TestRecoveryInitialCreateUsesExistingSafeEnsureAndAccounting(t *testing.T) {
	for _, pending := range []bool{false, true} {
		t.Run(map[bool]string{false: "never-applied", true: "uncertain-owned-ensure"}[pending], func(t *testing.T) {
			r, n, b := accountedRig(t)
			bindRecoveryEpoch(t, r, testRecoveryBoot(t))
			ctx := context.Background()
			c := intent(t, 1, 1, 1, "ensure")
			if pending {
				n.observeErrorAfterWrite = true
				if _, err := r.executor.ApplyAccounted(ctx, caller(), c, b); !errors.Is(err, ErrNative) {
					t.Fatal("pending owned fixture")
				}
			}
			if _, err := r.executor.ApplyAccountedRecovery(ctx, caller(), c, b); err != nil || n.ensures != 1 || n.reads != 1 {
				t.Fatal("safe initial recovery failed or repeated ensure")
			}
			if _, err := r.executor.ApplyAccountedRecovery(ctx, caller(), c, b); err != nil || n.ensures != 1 || n.reads != 2 {
				t.Fatal("recovery replay skipped fresh proof")
			}
		})
	}
}

func TestRecoveryCannotAdoptForeignPeerOrInventMissingBaseline(t *testing.T) {
	for _, owned := range []bool{false, true} {
		t.Run(map[bool]string{false: "foreign", true: "owned-no-baseline"}[owned], func(t *testing.T) {
			r, n, b := accountedRig(t)
			ctx := context.Background()
			c := intent(t, 1, 1, 1, "ensure")
			if owned {
				if _, err := r.store.ReservePeer(ctx, c, identity(node, r.resolver.value)); err != nil {
					t.Fatal("reserve incomplete ownership")
				}
			}
			n.peers[fixturePeerKey] = fakePeer{peer: wgnative.Peer{PublicKey: fixturePeerKey, AddressIPv4: netip.MustParsePrefix("10.41.0.2/32")}, psk: fixturePSK}
			_, err := r.executor.ApplyAccountedRecovery(ctx, caller(), c, b)
			want := ErrForeign
			if owned {
				want = journal.ErrCounterMissing
			}
			if !errors.Is(err, want) || n.ensures != 0 {
				t.Fatal("recovery adopted foreign peer or invented baseline")
			}
			if _, err := r.store.CheckCounterBinding(ctx, b); !errors.Is(err, journal.ErrCounterMissing) {
				t.Fatal("recovery registered a guessed counter baseline")
			}
		})
	}
}

func TestRecoveryCurrentRequiresExactPolicyAndAccountingAssociation(t *testing.T) {
	c := intent(t, 1, 1, 1, "ensure")
	v1, err := wireguard.DecodePeerCommand(c)
	if err != nil {
		t.Fatal("peer fixture")
	}
	b := journal.CounterBinding{Lifetime: c.ID, NodeID: node, UserID: caller().subjectID, ResourceID: resource, Generation: 1, Protocol: "wireguard"}
	p, err := wgpolicy.New(wgpolicy.Spec{Version: 1, NodeID: node, UserID: b.UserID, ResourceID: resource, Generation: 1, Revision: 1, Lifetime: b.Lifetime, MeterEpoch: b.UserID, ConnectionMode: "strict", ExpiryMode: "none"})
	if err != nil {
		t.Fatal("policy fixture")
	}
	c.Payload = nil
	d, err := wireguard.NewPeerCommandV2(c, v1.Peer, "peer", p)
	if err != nil {
		t.Fatal("exact policy command")
	}
	for _, mode := range []string{"exact", "missing-policy", "different-policy", "different-command", "different-lifetime", "different-user", "terminal", "pending"} {
		t.Run(mode, func(t *testing.T) {
			r := wgepoch.Resource{ResourceID: resource, Generation: 1, PublicKey: d.Peer.PublicKey, AddressIPv4: d.Peer.AddressIPv4.String(), CredentialRevision: d.Peer.CredentialRevision, PSKRefID: d.Peer.PresharedKeyRef.ID, PSKRefVersion: d.Peer.PresharedKeyRef.Version, PeerState: "active", Command: wgepoch.CommandProof{ID: d.Envelope.ID, Revision: 1, Operation: "ensure", State: "completed", Digest: d.Digest}, Counter: &wgepoch.CounterEvidence{UserID: b.UserID, Latest: accounting.Sample{Lifetime: b.Lifetime, Sequence: 1}}, Policy: &wgepoch.PolicyProof{CommandID: d.Envelope.ID, CommandRevision: 1, CommandDigest: d.Digest, CanonicalPolicy: p.Canonical()}}
			switch mode {
			case "missing-policy":
				r.Policy = nil
			case "different-policy":
				r.Policy.CanonicalPolicy = []byte(`{}`)
			case "different-command":
				r.Policy.CommandRevision++
			case "different-lifetime":
				r.Counter.Latest.Lifetime = b.UserID
			case "different-user":
				r.Counter.UserID = b.Lifetime
			case "terminal":
				r.Counter.Latest.Terminal = true
			case "pending":
				r.Command.State = "pending"
			}
			err := recoveryCurrent([]wgepoch.Resource{r}, d, b)
			if mode == "exact" && err != nil || mode != "exact" && err == nil {
				t.Fatal("recovery accepted different current policy/accounting state")
			}
		})
	}
}
