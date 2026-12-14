package wgdispatch

import (
	"apadana.local/apadana/internal/agent/wgipc"
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/postgres"
	"context"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5/pgxpool"
	"strings"
	"testing"
)

func pumpFirstFact() wgpolicy.FirstUseEvidence {
	return wgpolicy.FirstUseEvidence{Version: 1, NodeID: workerTestNode, CommandID: "22222222-2222-4222-8222-222222222222", UserID: "33333333-3333-4333-8333-333333333333", ResourceID: "44444444-4444-4444-8444-444444444444", MeterEpoch: "55555555-5555-4555-8555-555555555555", Lifetime: "66666666-6666-4666-8666-666666666666", CommandRevision: 1, Generation: 1, PolicyRevision: 1, ObservedUnix: 1000, CommandDigest: [32]byte{1}, PolicyDigest: [32]byte{2}, Sample: accounting.Sample{Lifetime: "66666666-6666-4666-8666-666666666666", Sequence: 2, UploadBytes: 10}}
}
func TestFirstUsePumpExactDigestAndMalformedReceipt(t *testing.T) {
	f := pumpFirstFact()
	d, e := firstUseDigests(workerTestNode, []wgpolicy.FirstUseEvidence{f})
	_, want, _ := wgpolicy.CanonicalFirstUse(f)
	if e != nil || len(d) != 1 || d[0] != want {
		t.Fatal("ACK identity not canonical evidence digest")
	}
	if !sameFirstUseReceipts(d, d) || sameFirstUseReceipts(d, nil) {
		t.Fatal("receipt count binding lost")
	}
	other := append([][32]byte(nil), d...)
	other[0][0] ^= 1
	if sameFirstUseReceipts(d, other) {
		t.Fatal("wrong event digest accepted")
	}
	for _, facts := range [][]wgpolicy.FirstUseEvidence{nil, {{}}, {f, f}} {
		if _, e = firstUseDigests(workerTestNode, facts); !errors.Is(e, ErrTransport) {
			t.Fatal("invalid/duplicate source evidence accepted")
		}
	}
	f.NodeID = "77777777-7777-4777-8777-777777777777"
	if _, e = firstUseDigests(workerTestNode, []wgpolicy.FirstUseEvidence{f}); !errors.Is(e, ErrTransport) {
		t.Fatal("foreign ROOT node accepted")
	}
}
func TestFirstUsePumpAdmissionAndCopiesBeforeDatabase(t *testing.T) {
	p, e := NewFirstUsePump(new(pgxpool.Pool), new(postgres.WireGuardStore), new(wgipc.Client), workerTestNode)
	if e != nil {
		t.Fatal("valid config shape rejected")
	}
	if _, e = p.Flush(context.Background()); !errors.Is(e, ErrDenied) {
		t.Fatal("untrusted ROOT reached database")
	}
	copy := *p
	p.state.busy.Store(true)
	if _, e = copy.Flush(context.Background()); !errors.Is(e, ErrBusy) {
		t.Fatal("copy bypassed single-flight")
	}
	p.state.busy.Store(false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = p.Flush(ctx); !errors.Is(e, context.Canceled) {
		t.Fatal("cancelled pump reached ROOT")
	}
	if _, e = p.Flush(nil); !errors.Is(e, ErrInvalid) {
		t.Fatal("nil context accepted")
	}
	if _, e = NewFirstUsePump(nil, new(postgres.WireGuardStore), new(wgipc.Client), workerTestNode); !errors.Is(e, ErrInvalid) {
		t.Fatal("nil pool accepted")
	}
	for _, v := range []any{p, *p, &copy} {
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			if strings.Contains(fmt.Sprintf(verb, v), workerTestNode) {
				t.Fatal("pump formatting exposed metadata")
			}
		}
	}
}
