//go:build !linux

package localipc

import (
	"os"
	"strings"
	"testing"
)

func TestActivationUnsupportedPlatformHasNoAdoption(t *testing.T) {
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "LISTEN_") {
			t.Setenv(key, "")
			if os.Unsetenv(key) != nil {
				t.Fatal("cannot isolate activation environment")
			}
		}
	}
	if listener, present, err := Activated("unused", 1, 1); listener != nil || present || err != nil {
		t.Fatal("absent activation was not a no-op")
	}
	t.Setenv("LISTEN_FDS", "1")
	if listener, present, err := Activated("unused", 1, 1); listener != nil || !present || err != ErrUnsupported {
		t.Fatal("unsupported OS adopted activation")
	}
}
