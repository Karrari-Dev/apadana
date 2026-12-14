package users

import "testing"

func TestEnforcementUsesSharedDeadline(t *testing.T) {
	for _, tc := range []struct {
		mode                string
		resolved, old, want int64
	}{
		{"duration_days", 200, 100, 200}, {"duration_days", 0, 100, 100}, {"fixed", 200, 100, 200},
		{"first_connection", 200, 0, 200}, {"first_connection", 0, 0, 0}, {"none", 0, 100, 0},
	} {
		if got := EnforcementDeadline(tc.mode, tc.resolved, tc.old); got != tc.want {
			t.Errorf("%+v: got %d", tc, got)
		}
	}
}
