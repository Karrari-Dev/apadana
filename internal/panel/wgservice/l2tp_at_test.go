package wgservice

import "testing"

func TestServiceRefusesAnL2TPPasswordStartingWithAt(t *testing.T) {
	if l2tpCredential([]byte("@/etc/ppp/chap-secrets")) || !l2tpCredential([]byte("ab@cd")) || !l2tpCredential(nil) {
		t.Fatal("the service input check does not refuse a leading @ only")
	}
}
