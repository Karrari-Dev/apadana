package wgservice

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestRemoteUsageProjectionRequiresKnownLocalContribution(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	zero := int64(0)
	knownZero := UserProjection{Usage: WireGuardUsage{State: "accounted", UploadBytes: &zero, DownloadBytes: &zero, AccountedAt: &now}}
	unknown := UserProjection{Usage: WireGuardUsage{State: "unknown"}}
	for _, tc := range []struct {
		name            string
		base            UserProjection
		remoteUp        int64
		remoteDown      int64
		established     bool
		localIncomplete bool
		wantState       string
		wantUp          int64
		wantDown        int64
	}{
		{"remote only with traffic", unknown, 20, 5, true, false, "accounted", 20, 5},
		{"remote only with recorded zero", unknown, 0, 0, true, false, "accounted", 0, 0},
		{"no remote evidence", unknown, 0, 0, false, false, "unknown", 0, 0},
		{"mixed with unobserved local traffic", unknown, 20, 5, true, true, "unknown", 0, 0},
		{"mixed with remote baseline only", unknown, 0, 0, true, true, "unknown", 0, 0},
		{"mixed with genuinely zero local traffic", knownZero, 20, 5, true, false, "accounted", 20, 5},
		{"known local zero is preserved", knownZero, 0, 0, false, false, "accounted", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := mergeRemoteContribution(tc.base, tc.remoteUp, tc.remoteDown, tc.established, tc.localIncomplete, now).Usage
			if got.State != tc.wantState {
				t.Fatalf("state=%q; want %q", got.State, tc.wantState)
			}
			if tc.wantState == "unknown" {
				if got.UploadBytes != nil || got.DownloadBytes != nil {
					t.Fatal("incomplete values were presented as known usage")
				}
			} else if got.UploadBytes == nil || got.DownloadBytes == nil || *got.UploadBytes != tc.wantUp || *got.DownloadBytes != tc.wantDown {
				t.Fatal("known totals were not preserved")
			}
		})
	}
}

func TestRemoteUsageProjectionDoesNotOverflow(t *testing.T) {
	up, down := int64(math.MaxInt64), int64(0)
	v := UserProjection{Usage: WireGuardUsage{State: "accounted", UploadBytes: &up, DownloadBytes: &down}}
	if got := mergeRemoteContribution(v, 1, 0, true, false, time.Time{}); got.Usage.State != "unknown" || got.Usage.UploadBytes != nil {
		t.Fatal("overflow was presented as known usage")
	}
}

type usageProjectionFailedRow struct{ err error }

func (r usageProjectionFailedRow) QueryRow(context.Context, string, ...any) pgx.Row { return r }
func (r usageProjectionFailedRow) Scan(...any) error                                { return r.err }

func TestRemoteUsageProjectionPropagatesReadFailure(t *testing.T) {
	want := errors.New("fixture remote usage read failure")
	s := &Service{}
	_, err := s.addRemoteUsageChecked(context.Background(), usageProjectionFailedRow{want}, "22222222-2222-4222-8222-222222222222", UserProjection{}, false)
	if !errors.Is(err, want) {
		t.Fatalf("read failure not propagated: %v", err)
	}
}
