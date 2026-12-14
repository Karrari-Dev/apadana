package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"apadana.local/apadana/internal/app/install"
)

func TestPanelCLIRejectsInvalidRoleArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"unknown"}, {"install"}, {"install", "--config", "DO-NOT-ECHO"}, {"install", "--request", "x", "extra"}, {"install-refresh"}, {"install-refresh", "--config", "DO-NOT-ECHO"}, {"install-refresh", "--request", "x", "extra"}, {"network-up", "--config", "DO-NOT-ECHO"}, {"postgres-bootstrap", "arbitrary-sql"}, {"install-migrate", "arbitrary-sql"}, {"serve"}, {"local-node"}} {
		var out, errOut bytes.Buffer
		if run(args, &out, &errOut) != 2 || out.Len() != 0 || strings.Contains(errOut.String(), "DO-NOT-ECHO") {
			t.Fatal("invalid CLI reached role or leaked input")
		}
	}
}

func TestPanelCLIInstallationErrorIsSanitized(t *testing.T) {
	for _, e := range []error{install.ErrNetwork, install.ErrDenied, install.ErrPartial, errors.New("DO-NOT-ECHO secret SQL")} {
		var out bytes.Buffer
		if installExit(e, &out) != 1 || strings.Contains(out.String(), "DO-NOT-ECHO") || out.Len() == 0 {
			t.Fatal("installation error leaked or passed")
		}
	}
}
