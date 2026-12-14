package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestPanelCLIReleaseRefreshArguments(t *testing.T) {
	for _, args := range [][]string{{"install-refresh"}, {"install-refresh", "--config", "DO-NOT-ECHO"}, {"install-refresh", "--request", "DO-NOT-ECHO", "extra"}, {"install-refresh-local-node"}, {"install-refresh-local-node", "--request", "DO-NOT-ECHO", "extra"}, {"install-publish-units", "DO-NOT-ECHO"}} {
		var out, errOut bytes.Buffer
		if run(args, &out, &errOut) != 2 || out.Len() != 0 || strings.Contains(errOut.String(), "DO-NOT-ECHO") {
			t.Fatal("refresh argument validation failed or leaked")
		}
	}
}
