//go:build linux

package localnode

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"testing"

	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
)

const startupEpochNode = "11111111-1111-4111-8111-111111111111"
const startupEpochBoot = "41414141-4141-4141-8141-414141414141"
const startupEpochNextBoot = "42424242-4242-4242-8242-424242424242"

func startupEpochInterface() wireguardexec.OwnedInterface {
	return wireguardexec.OwnedInterface{ID: "22222222-2222-4222-8222-222222222222", NamespaceID: "33333333-3333-4333-8333-333333333333", Native: wgnative.Interface{Name: "apdtwg0", Index: 7, PublicKey: [32]byte{17}}, Pool: netip.MustParsePrefix("10.41.0.0/24"), ServerAddress: netip.MustParseAddr("10.41.0.1")}
}
func startupEpochJournal(t *testing.T) *journal.Store {
	t.Helper()
	j, err := journal.Open(context.Background(), filepath.Join(t.TempDir(), "journal"), startupEpochNode)
	if err != nil {
		t.Fatal("private startup journal")
	}
	t.Cleanup(func() { _ = j.Close() })
	return j
}

func startupEpochPeer(t *testing.T, j *journal.Store, iface wireguardexec.OwnedInterface, complete bool) (wireguard.DecodedCommand, journal.CounterBinding) {
	t.Helper()
	ctx := context.Background()
	stamp, err := wireguardexec.InterfaceIdentity(startupEpochNode, iface)
	if err != nil {
		t.Fatal("synthetic stable identity")
	}
	c := command.Command{ID: "44444444-4444-4444-8444-444444444444", NodeID: startupEpochNode, ResourceID: "55555555-5555-4555-8555-555555555555", Generation: 1, Revision: 1, Operation: "ensure"}
	b := journal.CounterBinding{NodeID: startupEpochNode, UserID: "66666666-6666-4666-8666-666666666666", ResourceID: c.ResourceID, Generation: 1, Lifetime: c.ID, Protocol: "wireguard"}
	p, err := wgpolicy.New(wgpolicy.Spec{Version: 1, NodeID: b.NodeID, UserID: b.UserID, ResourceID: b.ResourceID, Generation: 1, Revision: 1, Lifetime: b.Lifetime, MeterEpoch: "77777777-7777-4777-8777-777777777777", ConnectionMode: "strict", ExpiryMode: "first_connection", FirstObservedDays: 1})
	if err != nil {
		t.Fatal("synthetic policy")
	}
	d, err := wireguard.NewPeerCommandV2(c, wireguard.PeerSpec{InterfaceID: iface.ID, PublicKey: [32]byte{29}, AddressIPv4: netip.MustParsePrefix("10.41.0.2/32"), CredentialRevision: 1, PresharedKeyRef: &wireguard.SecretRef{ID: c.ID, Version: 1}}, "peer", p)
	if err != nil {
		t.Fatal("synthetic typed command")
	}
	if _, err = j.ReservePeer(ctx, d.Envelope, stamp); err != nil {
		t.Fatal("pending storage owner")
	}
	if j.RegisterCounter(ctx, b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1}) != nil || j.BindCounterCommand(ctx, d.Envelope, stamp, b) != nil {
		t.Fatal("original counter storage registration")
	}
	if _, err = j.RegisterPolicy(ctx, d.Envelope, stamp, b, p); err != nil {
		t.Fatal("policy storage registration")
	}
	if complete {
		if _, err = j.CompletePeer(ctx, d.Envelope, stamp); err != nil {
			t.Fatal("synthetic caller-confirmed storage fixture")
		}
	}

	if j.RecordCounterBatchObserved(ctx, []journal.CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 10, DownloadBytes: 20}}, 1000) != nil {
		t.Fatal("known original observation")
	}
	return d, b
}

func TestNativeEpochStartupStrictBootID(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		ok        bool
	}{{"canonical", startupEpochBoot + "\n", true}, {"no-newline", startupEpochBoot, false}, {"extra-newline", startupEpochBoot + "\n\n", false}, {"uppercase", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA\n", false}, {"zero", "00000000-0000-0000-0000-000000000000\n", false}, {"space", startupEpochBoot + " \n", false}, {"oversize", startupEpochBoot + "\nignored", false}} {
		t.Run(tc.name, func(t *testing.T) {
			boot, err := parseNativeBoot([]byte(tc.raw))
			if (err == nil) != tc.ok || tc.ok && boot != startupEpochBoot || !tc.ok && boot != "" {
				t.Fatal("kernel boot identity was guessed or noncanonical")
			}
		})
	}
}

func TestNativeEpochStartupFreshAndSameBootReplay(t *testing.T) {
	j := startupEpochJournal(t)
	iface := startupEpochInterface()
	ctx := context.Background()
	if bindObservedNativeEpoch(ctx, startupEpochNode, &iface, startupEpochBoot, nil, j) != nil {
		t.Fatal("fresh empty startup binding")
	}
	before, err := j.ReadNativeRecovery(ctx, iface.ID)
	if err != nil || before.Epoch == nil || before.State != "bound" {
		t.Fatal("durable epoch unavailable")
	}
	if bindObservedNativeEpoch(ctx, startupEpochNode, &iface, startupEpochBoot, nil, j) != nil {
		t.Fatal("same empty boot replay")
	}
	after, err := j.ReadNativeRecovery(ctx, iface.ID)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("same boot minted another epoch")
	}
}

func TestNativeEpochStartupSameBootCountersAndPendingRemoval(t *testing.T) {
	for _, mode := range []string{"intact", "counter-regression", "applied-missing", "pending-remove-absent", "index-drift", "logical-key-drift", "foreign-peer", "duplicate-peer"} {
		t.Run(mode, func(t *testing.T) {
			j := startupEpochJournal(t)
			iface := startupEpochInterface()
			ctx := context.Background()
			if bindObservedNativeEpoch(ctx, startupEpochNode, &iface, startupEpochBoot, nil, j) != nil {
				t.Fatal("initial epoch")
			}
			d, _ := startupEpochPeer(t, j, iface, true)
			before, err := j.ReadNativeRecovery(ctx, iface.ID)
			if err != nil {
				t.Fatal("old snapshot")
			}
			values := []wgnative.PeerCounters{{PublicKey: d.Peer.PublicKey, ReceiveBytes: 12, TransmitBytes: 24}}
			switch mode {
			case "counter-regression":
				values[0].ReceiveBytes = 9
			case "applied-missing":
				values = nil
			case "pending-remove-absent":
				h := d.Envelope
				h.Payload = nil
				h.ID = "88888888-8888-4888-8888-888888888888"
				h.Revision++
				h.Operation = "remove"
				peer := d.Peer
				peer.PresharedKeyRef = nil
				r, err := wireguard.NewPeerCommandV2(h, peer, "peer", d.Policy)
				if err != nil {
					t.Fatal("synthetic pending remove")
				}
				stamp, _ := wireguardexec.InterfaceIdentity(startupEpochNode, iface)
				if _, err = j.ReservePeer(ctx, r.Envelope, stamp); err != nil {
					t.Fatal("pending remove storage")
				}
				values = nil
			case "index-drift":
				iface.Native.Index++
			case "logical-key-drift":
				iface.Native.PublicKey[0]++
			case "foreign-peer":
				values = append(values, wgnative.PeerCounters{PublicKey: [32]byte{31}})
			case "duplicate-peer":
				values = append(values, values[0])
			}
			err = bindObservedNativeEpoch(ctx, startupEpochNode, &iface, startupEpochBoot, values, j)
			if mode == "intact" || mode == "pending-remove-absent" || mode == "applied-missing" || mode == "counter-regression" {
				if err != nil {
					t.Fatal("safe sameboot retry lost liveness")
				}
			} else if err == nil {
				t.Fatal("sameboot anomaly silently reset/adopted")
			}
			after, readErr := j.ReadNativeRecovery(ctx, iface.ID)
			if readErr != nil || after.Epoch == nil || *after.Epoch != *before.Epoch {
				t.Fatal("sameboot anomaly changed native epoch")
			}
			if losses, err := j.PendingEpochLossBatch(ctx, 4); err != nil || len(losses) != 0 {
				t.Fatal("sameboot anomaly became reboot loss")
			}
		})
	}
}

func TestNativeEpochStartupNewBootContinuesPeersAndCounters(t *testing.T) {
	saved := wireguardexec.CounterContinuityPath
	wireguardexec.CounterContinuityPath = filepath.Join(t.TempDir(), "continuity.json")
	t.Cleanup(func() { wireguardexec.CounterContinuityPath = saved })
	j := startupEpochJournal(t)
	iface := startupEpochInterface()
	ctx := context.Background()
	if bindObservedNativeEpoch(ctx, startupEpochNode, &iface, startupEpochBoot, nil, j) != nil {
		t.Fatal("original epoch")
	}
	_, b := startupEpochPeer(t, j, iface, false)
	beforeFrames, err := j.PendingCounterBatch(ctx, 1)
	if err != nil || len(beforeFrames) != 1 {
		t.Fatal("original flight")
	}
	before, err := j.ReadNativeRecovery(ctx, iface.ID)
	if err != nil || len(before.Resources) != 1 {
		t.Fatal("original epoch snapshot")
	}
	iface.Native.Index++
	if err := bindObservedNativeEpoch(ctx, startupEpochNode, &iface, startupEpochNextBoot, nil, j); err != nil {
		t.Fatal("actual different boot empty reconciliation", err)
	}
	after, err := j.ReadNativeRecovery(ctx, iface.ID)
	if err != nil || after.State != "bound" || after.Epoch == nil || after.Epoch.EpochID == before.Epoch.EpochID || after.Epoch.BootID != startupEpochNextBoot || after.Epoch.InterfaceIndex != int64(iface.Native.Index) || len(after.Resources) != 1 {
		t.Fatal("new boot did not continue the bound peers", err)
	}
	if losses, err := j.PendingEpochLossBatch(ctx, 4); err != nil || len(losses) != 0 {
		t.Fatal("new boot recorded a loss")
	}
	if got, err := j.PendingCounterBatch(ctx, 1); err != nil || !reflect.DeepEqual(got, beforeFrames) {
		t.Fatal("old counter flight lost")
	}
	if bindObservedNativeEpoch(ctx, startupEpochNode, &iface, startupEpochNextBoot, nil, j) != nil {
		t.Fatal("postcommit startup replay")
	}
	if again, _ := j.ReadNativeRecovery(ctx, iface.ID); *again.Epoch != *after.Epoch {
		t.Fatal("postcommit replay changed the epoch")
	}
	if err := j.RecordCounterBatch(ctx, []journal.CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 11, DownloadBytes: 20}}); err != nil {
		t.Fatal("continued lifetime refused new samples", err)
	}
}

func TestNativeEpochStartupLostBeforeBindAndLegacyUnknown(t *testing.T) {
	for _, mode := range []string{"after-loss-before-bind", "legacy-live", "fresh-foreign-native", "differentboot-native-notempty"} {
		t.Run(mode, func(t *testing.T) {
			j := startupEpochJournal(t)
			iface := startupEpochInterface()
			ctx := context.Background()
			if mode != "legacy-live" && mode != "fresh-foreign-native" {
				if bindObservedNativeEpoch(ctx, startupEpochNode, &iface, startupEpochBoot, nil, j) != nil {
					t.Fatal("initial epoch")
				}
			}
			var values []wgnative.PeerCounters
			if mode == "fresh-foreign-native" {
				values = []wgnative.PeerCounters{{PublicKey: [32]byte{29}}}
			} else {
				d, _ := startupEpochPeer(t, j, iface, false)
				if mode == "differentboot-native-notempty" {
					values = []wgnative.PeerCounters{{PublicKey: d.Peer.PublicKey, ReceiveBytes: 10, TransmitBytes: 20}}
				}
			}
			if mode == "after-loss-before-bind" {
				v, err := j.ReadNativeRecovery(ctx, iface.ID)
				if err != nil {
					t.Fatal("snapshot")
				}
				if _, err = j.RecordNativeEpochLoss(ctx, journal.NativeEpochLossPlan{RecoveryID: "99999999-9999-4999-8999-999999999999", InterfaceID: iface.ID, OldEpochID: v.Epoch.EpochID, CurrentBootID: startupEpochNextBoot, ExpectedDigest: v.Digest}); err != nil {
					t.Fatal("durable loss fixture")
				}
			}
			err := bindObservedNativeEpoch(ctx, startupEpochNode, &iface, startupEpochNextBoot, values, j)
			if mode == "after-loss-before-bind" {
				if err != nil {
					t.Fatal("loss commit replay failed")
				}
				if events, err := j.PendingEpochLossBatch(ctx, 4); err != nil || len(events) != 1 || events[0].RecoveryID != "99999999-9999-4999-8999-999999999999" {
					t.Fatal("restart replaced committed recovery")
				}
			} else if err == nil {
				t.Fatal("unproven foreign/legacy state adopted")
			}
		})
	}
}

func TestNativeEpochStartupRetiredLeftoverDoesNotBlockRestart(t *testing.T) {
	j := startupEpochJournal(t)
	iface := startupEpochInterface()
	ctx := context.Background()
	if bindObservedNativeEpoch(ctx, startupEpochNode, &iface, startupEpochBoot, nil, j) != nil {
		t.Fatal("initial epoch")
	}
	d, _ := startupEpochPeer(t, j, iface, true)
	before, err := j.ReadNativeRecovery(ctx, iface.ID)
	if err != nil || before.Epoch == nil {
		t.Fatal("epoch before retirement")
	}
	h := d.Envelope
	h.Payload = nil
	h.ID = "88888888-8888-4888-8888-888888888888"
	h.Revision++
	h.Operation = "remove"
	peer := d.Peer
	peer.PresharedKeyRef = nil
	removal, err := wireguard.NewPeerCommandV2(h, peer, "peer", d.Policy)
	if err != nil {
		t.Fatal("synthetic remove")
	}
	stamp, _ := wireguardexec.InterfaceIdentity(startupEpochNode, iface)
	if _, err = j.ReservePeer(ctx, removal.Envelope, stamp); err != nil {
		t.Fatal("reserve remove")
	}
	if _, err = j.CompletePeer(ctx, removal.Envelope, stamp); err != nil {
		t.Fatal("complete remove")
	}
	left := []wgnative.PeerCounters{{PublicKey: d.Peer.PublicKey, ReceiveBytes: 12, TransmitBytes: 24}}
	if err = bindObservedNativeEpoch(ctx, startupEpochNode, &iface, startupEpochBoot, left, j); err != nil {
		t.Fatal("retired leftover blocked startup")
	}
	after, err := j.ReadNativeRecovery(ctx, iface.ID)
	if err != nil || after.Epoch == nil || *after.Epoch != *before.Epoch {
		t.Fatal("retired leftover changed the epoch")
	}
	left = append(left, wgnative.PeerCounters{PublicKey: [32]byte{31}, ReceiveBytes: 1, TransmitBytes: 1})
	if bindObservedNativeEpoch(ctx, startupEpochNode, &iface, startupEpochBoot, left, j) == nil {
		t.Fatal("unknown peer was accepted beside a retired leftover")
	}
}

func TestNativeEpochStartupCanceledAndInvalidAreClosed(t *testing.T) {
	j := startupEpochJournal(t)
	i := startupEpochInterface()
	c, cancel := context.WithCancel(context.Background())
	cancel()
	if err := bindObservedNativeEpoch(c, startupEpochNode, &i, startupEpochBoot, nil, j); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled startup changed epoch")
	}
	if bindObservedNativeEpoch(context.Background(), startupEpochNode, &i, "bad", nil, j) == nil {
		t.Fatal("non-kernel boot accepted")
	}
	if bindNativeEpochs(context.Background(), startupEpochNode, []wireguardexec.OwnedInterface{i}, j, nil) == nil {
		t.Fatal("nil concrete native driver accepted")
	}
	if v, err := j.ReadNativeRecovery(context.Background(), i.ID); err != nil || v.Epoch != nil {
		t.Fatal("invalid request left an epoch")
	}
}

func TestNativeEpochStartupKeepsTheStampWhenThePoolWidens(t *testing.T) {
	j := startupEpochJournal(t)
	iface := startupEpochInterface()
	ctx := context.Background()
	if bindObservedNativeEpoch(ctx, startupEpochNode, &iface, startupEpochBoot, nil, j) != nil {
		t.Fatal("initial")
	}
	before, err := j.ReadNativeRecovery(ctx, iface.ID)
	if err != nil || before.Epoch == nil {
		t.Fatal("epoch")
	}
	wide := iface
	wide.Pool = netip.MustParsePrefix("10.41.0.0/16")
	if bindObservedNativeEpoch(ctx, startupEpochNode, &wide, startupEpochBoot, nil, j) != nil || wide.IdentityPool.String() != "10.41.0.0/24" {
		t.Fatal("widen")
	}
	after, err := j.ReadNativeRecovery(ctx, iface.ID)
	if err != nil || after.Epoch == nil || *after.Epoch != *before.Epoch {
		t.Fatal("epoch changed")
	}
	moved := iface
	moved.Pool = netip.MustParsePrefix("10.41.0.0/16")
	moved.ServerAddress = netip.MustParseAddr("10.41.1.1")
	if bindObservedNativeEpoch(ctx, startupEpochNode, &moved, startupEpochBoot, nil, j) == nil {
		t.Fatal("other server adopted")
	}
}
