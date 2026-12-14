//go:build linux

package install

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestInstallCoordinatorStateFormattingIsRedacted(t *testing.T) {
	s := installState{admin: bootstrapAdmin{Username: "synthetic-private-admin", PasswordHash: "synthetic-private-verifier"}}
	s.seed[0] = 233
	for _, format := range []string{"%v", "%+v", "%#v"} {
		got := fmt.Sprintf(format, s)
		if got != "install.State[redacted]" {
			t.Fatal("private coordinator state formatted")
		}
	}
}

func TestInstallPostgresHelperRequiresInheritedRootPeer(t *testing.T) {
	if e := PostgresBootstrap(context.Background()); !errors.Is(e, ErrDenied) {
		t.Fatal("unauthenticated helper invocation accepted")
	}
}
func TestInstallPrivateControlFrameBounds(t *testing.T) {
	for _, c := range []struct {
		name, raw string
		valid     bool
	}{{"complete", "{\"version\":1}\n", true}, {"truncated", "{\"version\":1}", false}, {"oversize", strings.Repeat("a", 33) + "\n", false}} {
		t.Run(c.name, func(t *testing.T) {
			_, e := readFrame(strings.NewReader(c.raw), 32)
			if (e == nil) != c.valid {
				t.Fatal("private control framing validation mismatch")
			}
		})
	}
}
