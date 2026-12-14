package wgpolicykernel

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"apadana.local/apadana/internal/platform/wgnative"
)

func TestKernelTCEmptyClassOutputPinnedProfile(t *testing.T) {
	const noqueue = `[{"kind":"noqueue","handle":"0:","root":true,"refcnt":2,"options":{}}]`
	for _, tc := range []struct {
		name, part, raw string
		runErr, wantErr error
	}{
		{"exact-actual-empty-class", "class", "", nil, nil},
		{"json-empty-class", "class", "[]", nil, nil},
		{"failed-empty-class", "class", "", ErrNative, ErrNative},
		{"truncated-class", "class", "[", nil, ErrVerify},
		{"object-class", "class", "{}", nil, ErrVerify},
		{"whitespace-class", "class", " \n", nil, ErrVerify},
		{"empty-qdisc", "qdisc", "", nil, ErrVerify},
		{"empty-filter", "filter", "", nil, ErrVerify},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			d := &Driver{identity: func(context.Context) error { return nil }}
			d.run = func(_ context.Context, r execRequest, guard wgnative.MutationGuard) ([]byte, error) {
				calls++
				if r.tool != "tc" || len(r.args) < 2 || r.mutation || len(r.input) != 0 || r.prepare != nil || guard != nil {
					t.Fatal("unexpected mutation or command")
				}
				part := r.args[1]
				want := []string{"-j", part, "show", "dev", "apdt0"}
				if part == "filter" {
					want = append(want, "parent", "1:")
				}
				if !reflect.DeepEqual(r.args, want) {
					t.Fatal("unexpected read arguments")
				}
				if part == tc.part {
					return []byte(tc.raw), tc.runErr
				}
				switch part {
				case "qdisc":
					return []byte(noqueue), nil
				case "class", "filter":
					return []byte("[]"), nil
				default:
					t.Fatal("unexpected inventory kind")
					return nil, ErrNative
				}
			}
			graph, err := d.tcRead(context.Background(), "apdt0")
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("wrong fixed error: %v", err)
				}
				return
			}
			if err != nil || calls != 3 || !emptyTC(graph) {
				t.Fatal("verified empty inventory rejected")
			}
		})
	}
}

func TestKernelTCGenericListStillRejectsEmptyBytes(t *testing.T) {
	if _, err := tcList(nil); !errors.Is(err, ErrVerify) {
		t.Fatal("empty generic JSON accepted")
	}
}
