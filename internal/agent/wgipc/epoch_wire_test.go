package wgipc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"testing"

	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/domain/wgpolicy"
)

func rpcEpochWideFact(t *testing.T) wgepoch.EpochLoss {
	t.Helper()
	var wide [32]byte
	for i := range wide {
		wide[i] = 255
	}
	const user = "22222222-2222-4222-8222-222222222222"
	const boot = "33333333-3333-4333-8333-333333333333"
	const nextBoot = "44444444-4444-4444-8444-444444444444"
	firstUnix := int64(253402300799 - 3650*86400)
	last := accounting.Sample{Lifetime: fixtureID, Sequence: math.MaxInt64, UploadBytes: math.MaxInt64, DownloadBytes: math.MaxInt64}
	ack := last
	ack.Sequence -= 2
	ack.UploadBytes -= 2
	ack.DownloadBytes -= 2
	flight := last
	flight.Sequence--
	flight.UploadBytes--
	flight.DownloadBytes--
	volume, speed, maxConnections := int64(math.MaxInt64), int64(100000000), int64(math.MaxInt64)
	p, err := wgpolicy.New(wgpolicy.Spec{Version: 1, UserID: user, NodeID: materialNode, ResourceID: fixtureID, Generation: math.MaxInt64, Revision: math.MaxInt64, Lifetime: fixtureID, MeterEpoch: fixtureID, SpeedKbps: &speed, VolumeBytes: &volume, KnownSpentUpload: math.MaxInt64, KnownSpentDownload: math.MaxInt64, MaxConnections: &maxConnections, ConnectionMode: "unlimited", ExpiryMode: "first_connection", FirstObservedDays: 3650})
	if err != nil {
		t.Fatal("maximum-width policy fixture unavailable")
	}
	e := wgepoch.EpochLoss{Version: 1, RecoveryID: fixtureID, OldEpoch: wgepoch.NativeEpoch{Version: 1, NodeID: materialNode, InterfaceID: fixtureID, EpochID: fixtureID, BootID: boot, InterfaceIndex: 2147483647, InterfaceIdentity: wide}, CurrentBootID: nextBoot, Tail: "unknown", Resource: wgepoch.Resource{ResourceID: fixtureID, Generation: math.MaxInt64, PublicKey: wide, AddressIPv4: "223.255.255.254/32", CredentialRevision: math.MaxInt64, PSKRefID: fixtureID, PSKRefVersion: math.MaxInt64, PeerState: "active", Command: wgepoch.CommandProof{ID: fixtureID, Revision: math.MaxInt64, Operation: "ensure", State: "completed", Digest: wide}, Counter: &wgepoch.CounterEvidence{UserID: user, Baseline: accounting.Sample{Lifetime: fixtureID, Sequence: 1}, Latest: last, Acknowledged: ack, FrozenFlight: &flight}, Policy: &wgepoch.PolicyProof{CommandID: fixtureID, CommandRevision: math.MaxInt64, CommandDigest: wide, CanonicalPolicy: json.RawMessage(p.Canonical())}, MeterEpoch: fixtureID, FirstObservedUnix: firstUnix, FirstUse: &wgpolicy.FirstUseEvidence{Version: 1, NodeID: materialNode, CommandID: fixtureID, UserID: user, ResourceID: fixtureID, MeterEpoch: fixtureID, Lifetime: fixtureID, CommandRevision: math.MaxInt64, Generation: math.MaxInt64, PolicyRevision: math.MaxInt64, ObservedUnix: firstUnix, CommandDigest: wide, PolicyDigest: wide, Sample: last}, KnownUploadBytes: math.MaxInt64, KnownDownloadBytes: math.MaxInt64}}
	if _, _, err = wgepoch.CanonicalLoss(e); err != nil {
		t.Fatal("maximum-width canonical event fixture unavailable")
	}
	return e
}

func TestWGEpochWireWorstCaseBoundedReply(t *testing.T) {
	f := frame{Version: 2, Kind: "reply", ID: fixtureID, Nonce: fixtureID, Code: "ok", EpochLosses: make([]wgepoch.EpochLoss, wgepoch.MaxLossBatch)}
	for i := range f.EpochLosses {
		f.EpochLosses[i] = rpcEpochWideFact(t)
	}
	raw, err := encode(f)
	if err != nil || len(raw) > maxFrame {
		t.Fatal("four maximum-width epoch capsules exceed channel budget")
	}
	copy, err := decode(raw)
	if err != nil || !equalShape(copy, f) {
		t.Fatal("epoch reply canonical framing changed metadata")
	}
	if equalShape(f, frame{Version: 2, Kind: "reply", ID: fixtureID, Nonce: fixtureID, Code: "ok"}) {
		t.Fatal("epoch capsule ignored in empty reply shape")
	}
}

func TestWGEpochClientInvalidInputsNeverReachChannel(t *testing.T) {

	c := &Client{state: &clientState{nonce: fixtureID, pending: make(map[string]chan frame, maxCalls)}}
	for i := 0; i < maxCalls; i++ {
		c.state.pending[strconv.Itoa(i)] = nil
	}
	oversized := make([][32]byte, wgepoch.MaxLossBatch+1)
	for i := range oversized {
		oversized[i][0] = byte(i + 1)
	}
	for _, tc := range []struct {
		name  string
		limit int
	}{{"limit-zero", 0}, {"limit-negative", -1}, {"limit-oversize", wgepoch.MaxLossBatch + 1}} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := c.PendingNativeEpochLossBatch(context.Background(), tc.limit); !errors.Is(err, wireguardexec.ErrInvalid) {
				t.Fatal("invalid batch reached channel")
			}
		})
	}
	for _, tc := range []struct {
		name string
		d    [][32]byte
	}{{"ack-empty", nil}, {"ack-zero", [][32]byte{{}}}, {"ack-duplicate", [][32]byte{{1}, {1}}}, {"ack-oversize", oversized}} {
		t.Run(tc.name, func(t *testing.T) {
			if err := c.AcknowledgeNativeEpochLossBatch(context.Background(), tc.d); !errors.Is(err, wireguardexec.ErrInvalid) {
				t.Fatal("invalid ACK batch reached channel")
			}
		})
	}
	t.Run("nil-context", func(t *testing.T) {
		if _, err := c.PendingNativeEpochLossBatch(nil, 1); !errors.Is(err, wireguardexec.ErrInvalid) {
			t.Fatal("nil context accepted")
		}
	})
}

func TestWGEpochWireNoncanonicalAndForeignFields(t *testing.T) {
	f := frame{Version: 2, Kind: "reply", ID: fixtureID, Nonce: fixtureID, Code: "ok", EpochLosses: []wgepoch.EpochLoss{rpcEpochWideFact(t)}}
	raw, err := encode(f)
	if err != nil {
		t.Fatal("canonical frame unavailable")
	}
	for _, bad := range [][]byte{append(append([]byte(nil), raw...), ' '), bytes.Replace(raw, []byte(`"v":2`), []byte(`"v":2,"v":2`), 1), append([]byte(`{"unexpected":0,`), raw[1:]...)} {
		if bytes.Equal(bad, raw) {
			t.Fatal("malformed fixture did not change canonical frame")
		}
		if _, err := decode(bad); !errors.Is(err, ErrProtocol) {
			t.Fatal("noncanonical exchange accepted")
		}
	}
	with := f
	with.Samples = []accounting.Sample{{Lifetime: fixtureID, Sequence: 1}}
	if equalShape(f, with) {
		t.Fatal("unrelated counter samples ignored")
	}
	with = f
	with.FirstUses = []wgpolicy.FirstUseEvidence{{}}
	if equalShape(f, with) {
		t.Fatal("unrelated first-use fields ignored")
	}
}
