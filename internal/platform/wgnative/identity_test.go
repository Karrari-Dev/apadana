package wgnative

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
)

func TestReadOnlyCheckIdentityWrapper(t *testing.T) {
	iface := Interface{Name: "apdt0", Index: 12, PublicKey: [32]byte{1}}
	calls := 0
	d := &Driver{checkIndex: func(Interface) error { return nil }, run: func(ctx context.Context, args []string, secret *[32]byte, guard MutationGuard) ([]byte, error) {
		calls++
		if !reflect.DeepEqual(args, []string{"show", "apdt0", "public-key"}) || secret != nil || guard != nil {
			t.Fatal("identity query escaped read-only boundary")
		}
		return []byte(base64.StdEncoding.EncodeToString(iface.PublicKey[:]) + "\n"), nil
	}}
	if e := d.CheckIdentity(context.Background(), iface); e != nil || calls != 1 {
		t.Fatal("valid identity rejected", e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := d.CheckIdentity(ctx, iface); !errors.Is(e, ErrCanceled) || calls != 1 {
		t.Fatal("cancelled identity ran query", e)
	}
	var zero *Driver
	if e := zero.CheckIdentity(context.Background(), iface); !errors.Is(e, ErrInvalid) {
		t.Fatal("nil driver")
	}
	d.checkIndex = func(Interface) error { return ErrIdentity }
	if e := d.CheckIdentity(context.Background(), iface); !errors.Is(e, ErrIdentity) || calls != 1 {
		t.Fatal("mismatched index queried key", e)
	}
}
