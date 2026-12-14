package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestSetupLinkUsage(t *testing.T) {
	var out, errOut bytes.Buffer
	if setupLink([]string{"--config", "/etc/apadana/panel-api.json", "extra"}, &out, &errOut) != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), "setup-link") {
		t.Fatal("setup-link accepted extra arguments")
	}
}
