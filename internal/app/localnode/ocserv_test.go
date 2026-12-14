package localnode

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"

	"apadana.local/apadana/internal/agent/wgipc"
)

func TestAnyConnectDecisionDoesNotStartTheService(t *testing.T) {
	const dir = "/var/lib/apadana/ocserv"
	_, before := os.Stat(dir)
	name := "11111111-1111-4111-8111-111111111111"
	if err := enforceSupervisedOcserv(context.Background(), []wgipc.OcservLimit{{Name: name, Now: 100}}, false); !errors.Is(err, wgipc.ErrOcservAbsent) {
		t.Fatal("a missing service invented a close")
	}
	_, after := os.Stat(dir)
	if os.IsNotExist(before) != os.IsNotExist(after) {
		t.Fatal("the decision created the product directory")
	}
	if err := enforceSupervisedOcserv(context.Background(), nil, false); err != nil {
		t.Fatal("an empty decision changed the service")
	}
	password := bytes.Repeat([]byte("A"), 20)
	defer clear(password)
	if err := applySupervisedOcservLogins(context.Background(), wgipc.OcservTrust{Logins: []wgipc.OcservLogin{{Name: name, Password: password}}}); !errors.Is(err, wgipc.ErrOcservAbsent) {
		t.Fatal("a missing service accepted a password")
	}
	_, afterPassword := os.Stat(dir)
	if os.IsNotExist(before) != os.IsNotExist(afterPassword) {
		t.Fatal("the stored password created the product directory")
	}
}
