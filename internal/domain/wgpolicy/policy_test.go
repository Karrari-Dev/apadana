package wgpolicy

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
)

func policySpec() Spec {
	return Spec{Version: 1, UserID: "11111111-1111-4111-8111-111111111111", NodeID: "22222222-2222-4222-8222-222222222222", ResourceID: "33333333-3333-4333-8333-333333333333", Generation: 1, Revision: 1, Lifetime: "44444444-4444-4444-8444-444444444444", MeterEpoch: "55555555-5555-4555-8555-555555555555", ConnectionMode: "strict", ExpiryMode: "none"}
}
func iptr(v int64) *int64 { return &v }

func TestWGPolicyImmutableCanonicalRoundTrip(t *testing.T) {
	s := policySpec()
	s.SpeedKbps = iptr(1000)
	s.VolumeBytes = iptr(5000)
	s.MaxConnections = iptr(1)
	p, e := New(s)
	if e != nil {
		t.Fatal("valid policy rejected")
	}
	s.SpeedKbps = iptr(9)
	*s.VolumeBytes = 8
	got := p.Spec()
	if *got.SpeedKbps != 1000 || *got.VolumeBytes != 5000 {
		t.Fatal("input alias")
	}
	*got.SpeedKbps = 7
	raw := p.Canonical()
	q, e := Decode(raw)
	if e != nil || q.Digest() != p.Digest() {
		t.Fatal("round trip drift")
	}
	raw[0] = '!'
	if !p.Valid() || p.Canonical()[0] != '{' {
		t.Fatal("output alias")
	}
	if strings.Contains(fmt.Sprintf("%v %#v %+v", p, p, p), p.Spec().UserID) {
		t.Fatal("format exposes metadata")
	}
	z := policySpec()
	z.SpeedKbps = iptr(0)
	z.VolumeBytes = iptr(0)
	a, _ := New(z)
	b, _ := New(policySpec())
	if a.Digest() != b.Digest() {
		t.Fatal("unlimited normalization differs")
	}
	if (Snapshot{}).Valid() || (Snapshot{}).Digest() != ([32]byte{}) {
		t.Fatal("zero snapshot valid")
	}
}
func TestWGPolicyRejectsInvalidSpec(t *testing.T) {
	tests := map[string]func(*Spec){"version": func(s *Spec) { s.Version = 2 }, "uuid": func(s *Spec) { s.NodeID = strings.ToUpper(s.NodeID[:8]) + "X" }, "generation": func(s *Spec) { s.Generation = 0 }, "revision": func(s *Spec) { s.Revision = 0 }, "speed": func(s *Spec) { s.SpeedKbps = iptr(100000001) }, "negativevolume": func(s *Spec) { s.VolumeBytes = iptr(-1) }, "floor": func(s *Spec) { s.KnownSpentDownload = -1 }, "connections": func(s *Spec) { s.MaxConnections = iptr(0) }, "mode": func(s *Spec) { s.ConnectionMode = "per_node" }, "expiry": func(s *Spec) { s.ExpiryMode = "later" }, "noneextra": func(s *Spec) { s.DeadlineUnix = 1 }, "fixedmissing": func(s *Spec) { s.ExpiryMode = "fixed" }, "yearoverflow": func(s *Spec) { s.ExpiryMode = "fixed"; s.DeadlineUnix = 253402300800 }, "firstdays": func(s *Spec) { s.ExpiryMode = "first_connection" }, "firstmismatch": func(s *Spec) {
		s.ExpiryMode = "first_connection"
		s.FirstObservedDays = 1
		s.FirstObservedUnix = 100
		s.DeadlineUnix = 200
	}, "firstoverflow": func(s *Spec) {
		s.ExpiryMode = "first_connection"
		s.FirstObservedDays = 3650
		s.FirstObservedUnix = math.MaxInt64
		s.DeadlineUnix = math.MaxInt64
	}}
	for n, f := range tests {
		t.Run(n, func(t *testing.T) {
			s := policySpec()
			f(&s)
			p, e := New(s)
			if !errors.Is(e, ErrInvalid) || p.Valid() {
				t.Fatal("invalid accepted")
			}
		})
	}
}
func TestWGPolicyDecodeStrict(t *testing.T) {
	p, _ := New(policySpec())
	raw := string(p.Canonical())
	bad := map[string]string{"duplicate": strings.Replace(raw, `"version":1`, `"version":1,"version":1`, 1), "unknown": strings.Replace(raw, `"version":1`, `"unknown":1,"version":1`, 1), "case": strings.Replace(raw, `"version":1`, `"Version":1`, 1), "missing": strings.Replace(raw, `"version":1,`, "", 1), "float": strings.Replace(raw, `"version":1`, `"version":1.0`, 1), "exponent": strings.Replace(raw, `"version":1`, `"version":1e0`, 1), "null": strings.Replace(raw, `"version":1`, `"version":null`, 1), "trailing": raw + "{}", "array": "[]", "oversize": strings.Repeat(" ", MaxEncodedSize) + raw, "nested": strings.Replace(raw, `"speed_kbps":null`, `"speed_kbps":{}`, 1), "invalidutf8": string([]byte{0xff})}
	for n, r := range bad {
		t.Run(n, func(t *testing.T) {
			q, e := Decode([]byte(r))
			if !errors.Is(e, ErrInvalid) || q.Valid() {
				t.Fatal("invalid wire accepted")
			}
		})
	}
}
func TestWGPolicyDeadlineAndQuota(t *testing.T) {
	s := policySpec()
	s.ExpiryMode = "first_connection"
	s.FirstObservedDays = 2
	p, e := New(s)
	if e != nil {
		t.Fatal("waiting first use invalid")
	}
	d, e := p.EffectiveDeadline(0)
	if e != nil || d != 0 {
		t.Fatal("unused account expired")
	}
	d, e = p.EffectiveDeadline(1000)
	if e != nil || d != 173800 {
		t.Fatal("first deadline wrong")
	}
	s.FirstObservedUnix = 1000
	s.DeadlineUnix = d
	p, e = New(s)
	if e != nil {
		t.Fatal("started invalid")
	}
	if _, e = p.EffectiveDeadline(1001); !errors.Is(e, ErrInvalid) {
		t.Fatal("first timestamp extended")
	}
	if _, e = p.EffectiveDeadline(253402300799); e == nil {
		t.Fatal("overflow not rejected")
	}
	s = policySpec()
	s.VolumeBytes = iptr(100)
	p, _ = New(s)
	for _, v := range []struct {
		u, d int64
		want bool
	}{{40, 59, false}, {40, 60, true}, {math.MaxInt64, math.MaxInt64, true}} {
		b, e := p.QuotaReached(v.u, v.d)
		if e != nil || b != v.want {
			t.Fatal("quota compare wrong")
		}
	}
	s.VolumeBytes = nil
	q, _ := New(s)
	if yes, e := q.QuotaReached(math.MaxInt64, math.MaxInt64); e != nil || yes {
		t.Fatal("unlimited quota clipped")
	}
	if _, e = q.QuotaReached(-1, 0); e == nil {
		t.Fatal("negative sample")
	}
	s = policySpec()
	s.ExpiryMode = "duration_days"
	s.DeadlineUnix = 300
	p, _ = New(s)
	if d, e := p.EffectiveDeadline(0); e != nil || d != 300 {
		t.Fatal("explicit UTC deadline lost")
	}
	if bytes.Equal(p.Canonical(), q.Canonical()) || p.Digest() == q.Digest() {
		t.Fatal("digest did not bind policy")
	}
}

func TestDecodeReturnsTheSameSnapshotForTheSameBytes(t *testing.T) {
	p, err := New(policySpec())
	if err != nil {
		t.Fatal(err)
	}
	raw := p.Canonical()
	a, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Decode(append([]byte(nil), raw...))
	if err != nil || a.Digest() != b.Digest() || string(a.Canonical()) != string(raw) {
		t.Fatal("cached decode differs")
	}
	bad := append([]byte(nil), raw...)
	bad[len(bad)-1] = ' '
	if _, err = Decode(bad); err == nil {
		t.Fatal("invalid bytes decoded")
	}
}
