package wgipc

import (
	"context"
	"math"
	"testing"

	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/journal"
)

func TestWGFirstUseWireWorstCaseBoundedReplies(t *testing.T) {
	var wide [32]byte
	for n := range wide {
		wide[n] = 255
	}
	sample := accounting.Sample{Lifetime: fixtureID, Sequence: math.MaxInt64, UploadBytes: math.MaxInt64, DownloadBytes: math.MaxInt64, Terminal: false}
	point := journal.CounterFrame{Binding: journal.CounterBinding{Lifetime: fixtureID, NodeID: fixtureID, UserID: fixtureID, ResourceID: fixtureID, Protocol: "wireguard", Generation: math.MaxInt64}, Baseline: sample, Sample: sample}
	f := frame{Version: 2, Kind: "reply", ID: fixtureID, Nonce: fixtureID, Code: "ok"}
	f.Frames = make([]journal.CounterFrame, maxCounterReply)
	for n := range f.Frames {
		f.Frames[n] = point
	}
	raw, err := encode(f)
	if err != nil || len(raw) > maxFrame {
		t.Fatal("96 widest counter attribution+baseline+sample frames exceed channel")
	}
	e := wgpolicy.FirstUseEvidence{Version: 1, NodeID: fixtureID, CommandID: fixtureID, UserID: "22222222-2222-4222-8222-222222222222", ResourceID: fixtureID, MeterEpoch: fixtureID, Lifetime: fixtureID, CommandRevision: math.MaxInt64, Generation: math.MaxInt64, PolicyRevision: math.MaxInt64, ObservedUnix: 253402300799, CommandDigest: wide, PolicyDigest: wide, Sample: sample}
	if _, _, err := wgpolicy.CanonicalFirstUse(e); err != nil {
		t.Fatal("maximum-width evidence invalid fixture")
	}
	f.Frames = nil
	f.FirstUses = make([]wgpolicy.FirstUseEvidence, wgpolicy.MaxFirstUseBatch)
	for n := range f.FirstUses {
		f.FirstUses[n] = e
	}
	raw, err = encode(f)
	if err != nil || len(raw) > maxFrame {
		t.Fatal("32 widest first-use records exceed channel")
	}
	decoded, err := decode(raw)
	if err != nil || !equalShape(decoded, f) {
		t.Fatal("first-use canonical framing mismatch")
	}
	if equalShape(f, frame{Version: 2, Kind: "reply", ID: fixtureID, Nonce: fixtureID, Code: "ok"}) {
		t.Fatal("first-use accepted in unrelated empty reply")
	}
}

func TestWGFirstUseClientInvalidInputsNeverReachChannel(t *testing.T) {
	c := &Client{}
	for _, n := range []int{0, -1, wgpolicy.MaxFirstUseBatch + 1} {
		if _, err := c.PendingFirstUseBatch(context.Background(), n); err != wireguardexec.ErrInvalid {
			t.Fatal("invalid limit reached channel")
		}
	}
	for _, d := range [][][32]byte{nil, {{}}, {{1}, {1}}, make([][32]byte, wgpolicy.MaxFirstUseBatch+1)} {
		if err := c.AcknowledgeFirstUseBatch(context.Background(), d); err != wireguardexec.ErrInvalid {
			t.Fatal("invalid digest batch reached channel")
		}
	}
}
