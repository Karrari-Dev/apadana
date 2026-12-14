package wgservice

import "testing"

func TestProjectPeriodUsageUsesOpenCutoff(t *testing.T) {
	up, down, ok := projectPeriodUsage(30, 50, nil, nil, nil, nil)
	if !ok || up != 30 || down != 50 {
		t.Fatal("missing period changed the all-time total")
	}
	cutUp, cutDown, lateUp, lateDown := int64(12), int64(20), int64(1), int64(2)
	up, down, ok = projectPeriodUsage(30, 50, &cutUp, &cutDown, &lateUp, &lateDown)
	if !ok || up != 17 || down != 28 {
		t.Fatal("open period did not remove the frozen cutoff")
	}
	cutUp = 31
	if _, _, ok = projectPeriodUsage(30, 50, &cutUp, &cutDown, &lateUp, &lateDown); ok {
		t.Fatal("cutoff above the total became a displayed number")
	}
	if _, _, ok = projectPeriodUsage(30, 50, &cutUp, nil, &lateUp, &lateDown); ok {
		t.Fatal("partial cutoff became a displayed number")
	}
}
