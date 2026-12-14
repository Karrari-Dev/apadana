package wgpolicy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
)

func firstEvidenceFixture() FirstUseEvidence {
	return FirstUseEvidence{Version: 1, NodeID: "11111111-1111-4111-8111-111111111111", CommandID: "22222222-2222-4222-8222-222222222222", UserID: "33333333-3333-4333-8333-333333333333", ResourceID: "44444444-4444-4444-8444-444444444444", MeterEpoch: "55555555-5555-4555-8555-555555555555", Lifetime: "22222222-2222-4222-8222-222222222222", CommandRevision: 1, Generation: 1, PolicyRevision: 1, ObservedUnix: 1800000000, CommandDigest: [32]byte{1}, PolicyDigest: [32]byte{2}, Sample: accounting.Sample{Lifetime: "22222222-2222-4222-8222-222222222222", Sequence: 2, UploadBytes: 9}}
}
func TestWGFirstUseCanonicalDigestAndDetachedBytes(t *testing.T) {
	e := firstEvidenceFixture()
	raw, digest, err := CanonicalFirstUse(e)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeFirstUse(raw)
	if err != nil || got != e {
		t.Fatal("canonical evidence lost exact causal metadata")
	}
	_, same, err := CanonicalFirstUse(got)
	if err != nil || same != digest {
		t.Fatal("same evidence has unstable ACK")
	}
	raw[0] = '!'
	raw2, same, _ := CanonicalFirstUse(e)
	if raw2[0] != '{' || same != digest {
		t.Fatal("caller bytes mutated evidence/ACK")
	}
	for name, change := range map[string]func(*FirstUseEvidence){"time": func(v *FirstUseEvidence) { v.ObservedUnix++ }, "sample": func(v *FirstUseEvidence) { v.Sample.UploadBytes++ }, "digest": func(v *FirstUseEvidence) { v.PolicyDigest[0]++ }, "terminal": func(v *FirstUseEvidence) { v.Sample.Terminal = true }} {
		t.Run(name, func(t *testing.T) {
			other := e
			change(&other)
			_, d, err := CanonicalFirstUse(other)
			if err != nil || d == digest {
				t.Fatal("ACK not bound to exact evidence")
			}
		})
	}
	if fmt.Sprint(e) != "wgpolicy.FirstUseEvidence[metadata]" {
		t.Fatal("fmt exposes attribution")
	}
}
func TestWGFirstUseRejectsUnprovedShape(t *testing.T) {
	for name, change := range map[string]func(*FirstUseEvidence){"version": func(e *FirstUseEvidence) { e.Version = 2 }, "node": func(e *FirstUseEvidence) { e.NodeID = "" }, "user_resource": func(e *FirstUseEvidence) { e.UserID = e.ResourceID }, "epoch": func(e *FirstUseEvidence) { e.MeterEpoch = "" }, "command_revision": func(e *FirstUseEvidence) { e.CommandRevision = 0 }, "generation": func(e *FirstUseEvidence) { e.Generation = 0 }, "policy_revision": func(e *FirstUseEvidence) { e.PolicyRevision = 0 }, "time": func(e *FirstUseEvidence) { e.ObservedUnix = 0 }, "future_time": func(e *FirstUseEvidence) { e.ObservedUnix = maxUnix + 1 }, "command_digest": func(e *FirstUseEvidence) { e.CommandDigest = [32]byte{} }, "policy_digest": func(e *FirstUseEvidence) { e.PolicyDigest = [32]byte{} }, "other_lifetime": func(e *FirstUseEvidence) { e.Sample.Lifetime = e.UserID }, "baseline": func(e *FirstUseEvidence) { e.Sample.Sequence = 1 }, "zero": func(e *FirstUseEvidence) { e.Sample.UploadBytes = 0 }, "regression": func(e *FirstUseEvidence) { e.Sample.DownloadBytes = -1 }} {
		t.Run(name, func(t *testing.T) {
			e := firstEvidenceFixture()
			change(&e)
			raw, d, err := CanonicalFirstUse(e)
			if err != ErrInvalid || raw != nil || d != ([32]byte{}) {
				t.Fatal("invalid first-use metadata accepted")
			}
		})
	}
}
func TestWGFirstUseDecoderRejectsNoncanonical(t *testing.T) {
	raw, _, _ := CanonicalFirstUse(firstEvidenceFixture())
	var obj map[string]any
	_ = json.Unmarshal(raw, &obj)
	for name, b := range map[string][]byte{"empty": nil, "null": []byte("null"), "space": append([]byte(" "), raw...), "duplicate": append([]byte(`{"version":1,`), raw[1:]...), "unknown": append([]byte(`{"unknown":1,`), raw[1:]...), "wrong_case": bytes.Replace(raw, []byte(`"node_id"`), []byte(`"Node_id"`), 1), "oversized": bytes.Repeat([]byte(" "), MaxFirstUseEncodedSize+1)} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeFirstUse(b); err != ErrInvalid {
				t.Fatal("noncanonical evidence accepted")
			}
		})
	}
}
