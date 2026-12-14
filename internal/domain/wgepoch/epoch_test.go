package wgepoch

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgpolicy"
)

const node = "11111111-1111-4111-8111-111111111111"
const iface = "22222222-2222-4222-8222-222222222222"
const epoch = "33333333-3333-4333-8333-333333333333"
const boot = "44444444-4444-4444-8444-444444444444"
const newBoot = "55555555-5555-4555-8555-555555555555"
const resource = "66666666-6666-4666-8666-666666666666"
const user = "77777777-7777-4777-8777-777777777777"
const commandID = "88888888-8888-4888-8888-888888888888"
const recovery = "99999999-9999-4999-8999-999999999999"
const meter = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

func lossFixture(t *testing.T) EpochLoss {
	t.Helper()
	p, err := wgpolicy.New(wgpolicy.Spec{Version: 1, UserID: user, NodeID: node, ResourceID: resource, Generation: 1, Revision: 1, Lifetime: commandID, MeterEpoch: meter, ConnectionMode: "strict", ExpiryMode: "none"})
	if err != nil {
		t.Fatal("synthetic policy unavailable")
	}
	return EpochLoss{Version: 1, RecoveryID: recovery, OldEpoch: NativeEpoch{Version: 1, NodeID: node, InterfaceID: iface, EpochID: epoch, BootID: boot, InterfaceIndex: 3, InterfaceIdentity: [32]byte{1}}, CurrentBootID: newBoot, Tail: "unknown", Resource: Resource{ResourceID: resource, Generation: 1, PublicKey: [32]byte{2}, AddressIPv4: "10.41.0.2/32", CredentialRevision: 1, PSKRefID: commandID, PSKRefVersion: 1, PeerState: "active", Command: CommandProof{ID: commandID, Revision: 1, Operation: "ensure", State: "completed", Digest: [32]byte{3}}, Counter: &CounterEvidence{UserID: user, Baseline: accounting.Sample{Lifetime: commandID, Sequence: 1}, Latest: accounting.Sample{Lifetime: commandID, Sequence: 2, UploadBytes: 10, DownloadBytes: 20}, Acknowledged: accounting.Sample{Lifetime: commandID, Sequence: 1}}, Policy: &PolicyProof{CommandID: commandID, CommandRevision: 1, CommandDigest: [32]byte{3}, CanonicalPolicy: json.RawMessage(p.Canonical())}, MeterEpoch: meter, KnownUploadBytes: 10, KnownDownloadBytes: 20}}
}

func TestNativeEpochCanonicalLossDetachedAndStrict(t *testing.T) {
	e := lossFixture(t)
	raw, sum, err := CanonicalLoss(e)
	if err != nil || sum == ([32]byte{}) {
		t.Fatal("valid metadata rejected")
	}
	d, err := DecodeLoss(raw)
	if err != nil {
		t.Fatal("canonical metadata rejected")
	}
	d.Resource.Policy.CanonicalPolicy[0] = '!'
	if !bytes.Equal(e.Resource.Policy.CanonicalPolicy, lossFixture(t).Resource.Policy.CanonicalPolicy) {
		t.Fatal("decoded bytes alias input")
	}
	if _, err := DecodeLoss(append(raw, ' ')); !errors.Is(err, ErrInvalid) {
		t.Fatal("noncanonical bytes accepted")
	}
	if _, err := DecodeLoss(bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)); !errors.Is(err, ErrInvalid) {
		t.Fatal("duplicate key accepted")
	}
	if _, err := DecodeLoss(append([]byte(`{"extra":0,`), raw[1:]...)); !errors.Is(err, ErrInvalid) {
		t.Fatal("unknown key accepted")
	}
}

func TestNativeEpochRejectsInvalidLossShape(t *testing.T) {
	cases := map[string]func(*EpochLoss){
		"same-boot":     func(e *EpochLoss) { e.CurrentBootID = e.OldEpoch.BootID },
		"guessed-final": func(e *EpochLoss) { e.Tail = "exact" },
		"missing-epoch": func(e *EpochLoss) { e.OldEpoch.EpochID = "" },
		"bad-index":     func(e *EpochLoss) { e.OldEpoch.InterfaceIndex = 0 },
		"zero-stamp":    func(e *EpochLoss) { e.OldEpoch.InterfaceIdentity = [32]byte{} },
		"regression": func(e *EpochLoss) {
			e.Resource.Counter.Acknowledged = e.Resource.Counter.Latest
			e.Resource.Counter.Latest.UploadBytes = 0
		},
		"stale-sequence": func(e *EpochLoss) {
			e.Resource.Counter.Acknowledged = e.Resource.Counter.Latest
			e.Resource.Counter.Acknowledged.Sequence++
		},
		"fake-terminal":      func(e *EpochLoss) { e.Resource.Counter.Latest.Terminal = true },
		"flight-ahead":       func(e *EpochLoss) { v := e.Resource.Counter.Latest; v.Sequence++; e.Resource.Counter.FrozenFlight = &v },
		"wrong-policy-owner": func(e *EpochLoss) { e.Resource.Counter.UserID = node },
		"invented-first":     func(e *EpochLoss) { e.Resource.FirstObservedUnix = 1000 },
		"invented-total":     func(e *EpochLoss) { e.Resource.KnownUploadBytes = 0 },
		"missing-command":    func(e *EpochLoss) { e.Resource.Command.ID = "" },
		"bad-address":        func(e *EpochLoss) { e.Resource.AddressIPv4 = "10.41.0.2/24" },
		"bad-state":          func(e *EpochLoss) { e.Resource.PeerState = "retired" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			e := lossFixture(t)
			mutate(&e)
			if _, _, err := CanonicalLoss(e); !errors.Is(err, ErrInvalid) {
				t.Fatal("invalid metadata accepted")
			}
		})
	}
}

func TestNativeEpochResolutionIsNotPermission(t *testing.T) {
	for _, mode := range []string{"unlimited", "finite", "first-unknown", "unknown-policy"} {
		t.Run(mode, func(t *testing.T) {
			e := lossFixture(t)
			if mode == "unknown-policy" {
				e.Resource.Policy = nil
				e.Resource.MeterEpoch = ""
			} else {
				p, _ := wgpolicy.Decode(e.Resource.Policy.CanonicalPolicy)
				s := p.Spec()
				if mode == "finite" {
					v := int64(100)
					s.VolumeBytes = &v
				}
				if mode == "first-unknown" {
					s.ExpiryMode = "first_connection"
					s.FirstObservedDays = 1
				}
				p, err := wgpolicy.New(s)
				if err != nil {
					t.Fatal("synthetic policy unavailable")
				}
				e.Resource.Policy.CanonicalPolicy = p.Canonical()
			}
			if _, _, err := CanonicalLoss(e); err != nil {
				t.Fatal("valid loss metadata rejected")
			}
			if (e.ResolutionCause() != "") != (mode != "unlimited") {
				t.Fatal("unsafe admission projection")
			}
			if got := fmt.Sprintf("%+v %#v", e, e); bytes.Contains([]byte(got), []byte(resource)) {
				t.Fatal("metadata leaked through formatting")
			}
		})
	}
}
