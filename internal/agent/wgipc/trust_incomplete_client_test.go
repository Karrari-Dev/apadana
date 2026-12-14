package wgipc

import (
	"context"
	"errors"
	"testing"
)

func TestAllUnusableLoginsCannotBeSentAsAnIntentionalEmptySet(t *testing.T) {
	c := &Client{}
	ctx := context.Background()
	if err := c.ApplyOcservTrust(ctx, OcservTrust{Logins: []OcservLogin{{Name: "Tester", Password: []byte("x")}}}); !errors.Is(err, errIncompleteLoginSet) {
		t.Fatal(err)
	}
	if err := c.ApplyL2TPTrust(ctx, L2TPTrust{Logins: []L2TPLogin{{Name: "Tester", Password: []byte("x")}}}); !errors.Is(err, errIncompleteLoginSet) {
		t.Fatal(err)
	}
	if err := c.ApplyOpenVPNTrust(ctx, OpenVPNTrust{Logins: []OpenVPNLogin{{Name: "Tester", Password: []byte("x")}}}); !errors.Is(err, errIncompleteLoginSet) {
		t.Fatal(err)
	}
}
