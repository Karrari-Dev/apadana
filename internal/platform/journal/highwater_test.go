package journal

import (
	"context"
	"testing"
)

func TestWireGuardHighwatersReportResourceRevisionAndPolicy(t *testing.T) {
	s, d, _ := policyTargetsFixture(t)
	v, e := s.WireGuardHighwaters(context.Background())
	if e != nil || len(v) != 1 {
		t.Fatalf("highwater list: %v %d", e, len(v))
	}
	h := v[0]
	if h.ResourceID != d.Envelope.ResourceID || h.CommandID != d.Envelope.ID || h.Generation != d.Envelope.Generation || h.Revision != d.Envelope.Revision || h.PolicyRevision != d.Policy.Spec().Revision {
		t.Fatalf("highwater %+v", h)
	}
	empty := openTest(t, privateTempDir(t))
	if v, e := empty.WireGuardHighwaters(context.Background()); e != nil || len(v) != 0 {
		t.Fatalf("empty journal: %v %d", e, len(v))
	}
	if s.Close() != nil {
		t.Fatal("close")
	}
	if _, e := s.WireGuardHighwaters(context.Background()); e == nil {
		t.Fatal("closed store answered")
	}
}
