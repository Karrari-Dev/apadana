package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestPanelCLIHasNoInitialAccountsRepairRole(t *testing.T) {
	var out, err bytes.Buffer
	code := run([]string{"install-repair-initial-accounts", "--original-request", "/root/a.json", "--request", "/root/b.json"}, &out, &err)
	if code != 2 || !strings.HasPrefix(err.String(), "usage:") || strings.Contains(err.String(), "repair") {
		t.Fatalf("removed role still dispatched: code=%d", code)
	}
}

func TestPanelCLIHasNoInstallUpgradeRole(t *testing.T) {
	var out, err bytes.Buffer
	code := run([]string{"install-upgrade", "--request", "/root/a.json"}, &out, &err)
	if code != 2 || !strings.HasPrefix(err.String(), "usage:") || strings.Contains(err.String(), "install-upgrade") {
		t.Fatalf("removed role still dispatched: code=%d", code)
	}
}

func TestPanelCLIInstallRefreshRoleStillParsesControl(t *testing.T) {
	var out, err bytes.Buffer
	code := run([]string{"install-refresh"}, &out, &err)
	if code != 2 || strings.HasPrefix(err.String(), "usage:") {
		t.Fatalf("install-refresh no longer dispatched: code=%d", code)
	}
}
