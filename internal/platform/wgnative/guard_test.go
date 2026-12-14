package wgnative

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func allowTestMutation(context.Context) error { return nil }

func TestMutatorNilGuardFailsBeforeAnyNativeCall(t *testing.T) {
	for _, op := range []string{"ensure", "remove"} {
		t.Run(op, func(t *testing.T) {
			f, i, p, s := fakeFixture()
			var err error
			if op == "ensure" {
				err = f.driver().Ensure(context.Background(), i, p, s, nil)
			} else {
				err = f.driver().Remove(context.Background(), i, p.PublicKey, nil)
			}
			if !errors.Is(err, ErrGuardDenied) || f.calls != 0 || f.writes != 0 {
				t.Fatalf("calls=%d writes=%d err=%v", f.calls, f.writes, err)
			}
		})
	}
}

func TestGuardRevokedDuringObservePreventsSet(t *testing.T) {
	for _, op := range []string{"ensure", "remove"} {
		t.Run(op, func(t *testing.T) {
			f, i, p, s := fakeFixture()
			if op == "remove" {
				f.peers[p.PublicKey] = fakePeer{allowed: p.AddressIPv4.String(), psk: s}
			}
			revoked := false
			f.onField = func(field string) {
				if field == "allowed-ips" || op == "remove" && field == "peers" {
					revoked = true
				}
			}
			guard := func(context.Context) error {
				if revoked {
					return errors.New("revoked synthetic-sensitive-detail")
				}
				return nil
			}
			var err error
			if op == "ensure" {
				err = f.driver().Ensure(context.Background(), i, p, s, guard)
			} else {
				err = f.driver().Remove(context.Background(), i, p.PublicKey, guard)
			}
			if !errors.Is(err, ErrGuardDenied) || f.writes != 0 {
				t.Fatalf("writes=%d err=%v", f.writes, err)
			}
			if strings.Contains(err.Error(), "synthetic") {
				t.Fatal("guard error detail escaped")
			}
		})
	}
}

func TestExpiredGuardCannotMutate(t *testing.T) {
	f, i, p, s := fakeFixture()
	err := f.driver().Ensure(context.Background(), i, p, s, func(context.Context) error { return context.DeadlineExceeded })
	if !errors.Is(err, ErrGuardDenied) || f.writes != 0 {
		t.Fatalf("writes=%d err=%v", f.writes, err)
	}
}

func TestGuardCheckedOncePerMutationNotReadOrNoOp(t *testing.T) {
	f, i, p, s := fakeFixture()
	checks := 0
	guard := func(context.Context) error { checks++; return nil }
	if _, err := f.driver().Observe(context.Background(), i, p, &s); err != nil {
		t.Fatal(err)
	}
	if checks != 0 {
		t.Fatal("observation invoked mutation guard")
	}
	if err := f.driver().Ensure(context.Background(), i, p, s, guard); err != nil || checks != 1 {
		t.Fatalf("checks=%d err=%v", checks, err)
	}
	if err := f.driver().Ensure(context.Background(), i, p, s, guard); err != nil || checks != 1 {
		t.Fatalf("no-op checks=%d err=%v", checks, err)
	}
	if err := f.driver().Remove(context.Background(), i, p.PublicKey, guard); err != nil || checks != 2 {
		t.Fatalf("remove checks=%d err=%v", checks, err)
	}
	if err := f.driver().Remove(context.Background(), i, p.PublicKey, guard); err != nil || checks != 2 {
		t.Fatalf("absent checks=%d err=%v", checks, err)
	}
}
