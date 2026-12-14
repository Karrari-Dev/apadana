package localnode

import "testing"

func TestProtocolStateDefaultsToStopped(t *testing.T) {
	var state protocolState
	if state.get() != "no" {
		t.Fatalf("empty state = %q", state.get())
	}
	state.set("failed")
	if state.get() != "failed" {
		t.Fatalf("failed state = %q", state.get())
	}
	state.set("yes")
	if state.get() != "yes" {
		t.Fatalf("running state = %q", state.get())
	}
}

func TestSuperviseWaitIsBounded(t *testing.T) {
	last := superviseBackoff[len(superviseBackoff)-1]
	for _, failures := range []int{0, 3, 50} {
		timer := superviseWait(failures)
		stopTimer(timer)
	}
	if superviseBackoff[0] <= 0 || last < superviseBackoff[0] {
		t.Fatal("backoff order")
	}
}
