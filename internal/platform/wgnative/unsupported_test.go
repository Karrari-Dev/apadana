//go:build !linux

package wgnative

import (
	"errors"
	"testing"
)

func TestNativeConstructorFailsClosedOnUnsupportedPlatform(t *testing.T) {
	d, err := New()
	if d != nil || !errors.Is(err, ErrUnsupported) {
		t.Fatalf("constructor=%v err=%v", d, err)
	}
}
