//go:build !linux

package localipc

import (
	"errors"
	"net"
	"testing"
)

func TestOtherOSWrapHasNoIdentityFallback(t *testing.T) {
	if c, err := Wrap(nil, 0); c != nil || !errors.Is(err, ErrInvalid) {
		t.Fatal("nil Unix connection accepted")
	}
	if c, err := Wrap(new(net.UnixConn), 0); c != nil || !errors.Is(err, ErrUnsupported) {
		t.Fatal("unsupported OS forged a peer identity")
	}
}
