//go:build !linux

package localipc

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestOtherOSFilesystemSocketHasNoFallback(t *testing.T) {
	if l, err := Listen("/run/synthetic.sock", 1001, 1001); l != nil || !errors.Is(err, ErrUnsupported) {
		t.Fatal("unsupported OS created a listener")
	}
	if c, err := Dial(context.Background(), "/run/synthetic.sock"); c != nil || !errors.Is(err, ErrUnsupported) {
		t.Fatal("unsupported OS created a root peer")
	}
	var l Listener
	if c, err := l.Accept(context.Background()); c != nil || !errors.Is(err, ErrUnsupported) {
		t.Fatal("unsupported OS accepted a peer")
	}
	if l.Close() != nil || (*Listener)(nil).Close() != nil {
		t.Fatal("unsupported listener Close is not idempotent")
	}
	if fmt.Sprintf("%#v", &l) != "localipc.Listener[redacted]" {
		t.Fatal("listener formatting exposed filesystem state")
	}
}

func TestOtherOSFilesystemSocketContexts(t *testing.T) {
	if _, err := Dial(nil, "/run/synthetic.sock"); !errors.Is(err, ErrInvalid) {
		t.Fatal("nil dial context accepted")
	}
	var l Listener
	if _, err := l.Accept(nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("nil accept context accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Dial(ctx, "/run/synthetic.sock"); !errors.Is(err, context.Canceled) {
		t.Fatal("dial cancellation lost")
	}
	if _, err := l.Accept(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("accept cancellation lost")
	}
}
