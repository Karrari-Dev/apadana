package wgservice

import (
	"context"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/platform/postgres"
)

func TestManagedPGCompletedResetReplayKeepsOpenVPNTraffic(t *testing.T) {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	f.service.SetUsagePeriodOpener(func(context.Context, string, string) ([]postgres.BillingFence, error) {
		return nil, nil
	})
	reset := func(period string) {
		t.Helper()
		if _, err := f.service.ResetUsage(f.ctx, f.token, period, a.ID, a.Revision, false); err != nil {
			t.Fatalf("reset operation failed: %v", err)
		}
	}
	sample := func(up, down int64) {
		f.service.SetOpenVPNLive(map[string]accounting.Credit{a.ResourceID: {UploadBytes: up, DownloadBytes: down}})
	}
	check := func(stage string, markUp, markDown, creditUp, creditDown int64) {
		t.Helper()
		var up, down int64
		if err := f.pool.QueryRow(f.ctx, `SELECT openvpn_upload_bytes,openvpn_download_bytes FROM accounting_live_reset_marks WHERE user_id=$1`, a.ResourceID).Scan(&up, &down); err != nil {
			t.Fatalf("%s: cannot read persisted reset mark: %v", stage, err)
		}
		if up != markUp || down != markDown {
			t.Errorf("%s: persisted reset mark = (%d, %d), want (%d, %d)", stage, up, down, markUp, markDown)
		}
		if got := f.service.openVPNLiveCredit(a.ResourceID); got.UploadBytes != creditUp || got.DownloadBytes != creditDown {
			t.Errorf("%s: live traffic = (%d, %d), want (%d, %d)", stage, got.UploadBytes, got.DownloadBytes, creditUp, creditDown)
		}
	}
	first, second := mutationOperation(19101), mutationOperation(19102)
	sample(100, 160)
	reset(first)
	check("initial reset", 100, 160, 0, 0)

	sample(145, 215)
	reset(first)
	check("retry completed reset", 100, 160, 45, 55)

	sample(175, 260)
	reset(second)
	check("new reset", 175, 260, 0, 0)

	sample(198, 290)
	reset(first)
	check("retry older reset after new cycle", 175, 260, 23, 30)
}

func TestManagedPGBulkCheckpointResetReplayKeepsNextTraffic(t *testing.T) {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	f.service.SetUsagePeriodOpener(func(context.Context, string, string) ([]postgres.BillingFence, error) { return nil, nil })
	job := bulkStored{Owner: a.OwnerID, Hash: f.token, Action: "reset_traffic", Inflight: &a.ID, InflightOp: mutationOperation(19107)}
	f.service.SetOpenVPNLive(map[string]accounting.Credit{a.ResourceID: {UploadBytes: 100, DownloadBytes: 200}})
	if _, _, err := f.service.applyBulkAttempt(f.ctx, job, a.ID); err != nil {
		t.Fatal(err)
	}
	f.service.SetOpenVPNLive(map[string]accounting.Credit{a.ResourceID: {UploadBytes: 120, DownloadBytes: 240}})
	if _, _, err := f.service.applyBulkAttempt(f.ctx, job, a.ID); err != nil {
		t.Fatal(err)
	}
	if got := f.service.openVPNLiveCredit(a.ResourceID); got.UploadBytes != 20 || got.DownloadBytes != 40 {
		t.Fatal("resumed bulk reset lost subsequent usage")
	}
	var periods int
	if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM accounting_billing_periods WHERE user_id=$1", a.ResourceID).Scan(&periods); err != nil || periods != 1 {
		t.Fatalf("want exactly one billing period, got %d: %v", periods, err)
	}
}
