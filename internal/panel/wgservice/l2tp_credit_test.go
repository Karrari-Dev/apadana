package wgservice

import "testing"

func TestL2TPAccountingSequenceKeepsTheZeroBaseline(t *testing.T) {
	if seq, ok := l2tpAccountingSequence(1); !ok || seq != 2 {
		t.Fatal("the first listener sample must follow the zero baseline")
	}
	if seq, ok := l2tpAccountingSequence(8); !ok || seq != 9 {
		t.Fatal("a later listener sample lost its place")
	}
	if _, ok := l2tpAccountingSequence(0); ok {
		t.Fatal("a missing listener count was accepted")
	}
}
