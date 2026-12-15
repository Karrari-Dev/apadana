package nodeagent

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestProtocolRefreshRemainsIndependent(t *testing.T) {
	var calls []string
	mock := func(name string, fail bool) func() error {
		return func() error {
			calls = append(calls, name)
			if fail {
				return errors.New("private diagnostic")
			}
			return nil
		}
	}
	err := refreshProtocolFiles(mock("openvpn", true), mock("anyconnect", true), mock("l2tp", false))
	if !slices.Equal(calls, []string{"openvpn", "anyconnect", "l2tp"}) {
		t.Fatalf("unexpected refresh order: %v", calls)
	}
	if err == nil || !strings.Contains(err.Error(), "openvpn") || !strings.Contains(err.Error(), "anyconnect") || strings.Contains(err.Error(), "private diagnostic") {
		t.Fatalf("missing or unsafe aggregate failure: %v", err)
	}
	if err := refreshProtocolFiles(nil, mock("anyconnect", false), nil); err != nil {
		t.Fatalf("successful selected refresh: %v", err)
	}
}
