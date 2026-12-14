package postgres

import (
	"errors"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
)

func TestBillingPeriodFencesLateFramesAndKeepsAllTime(t *testing.T) {
	pool, ctx := database(t)
	store := NewAccountingStore(pool)
	binding := counterBinding("billing-life")
	base := accountingBaseline("billing-life")
	registerCounter(t, store, ctx, binding, base)
	opened := base
	opened.Sequence = 2
	opened.UploadBytes += 10
	opened.DownloadBytes += 20
	if _, err := store.IngestBatch(ctx, testNode, []accounting.Sample{opened}); err != nil {
		t.Fatal(err)
	}
	const period = "55555555-5555-4555-8555-555555555555"
	fence := BillingFence{Lifetime: binding.Lifetime, Fence: accounting.Fence{Sequence: 4, UploadBytes: opened.UploadBytes + 20, DownloadBytes: opened.DownloadBytes + 30}}
	if err := store.OpenBillingPeriod(ctx, binding.UserID, period, []BillingFence{fence}); err != nil {
		t.Fatal(err)
	}
	if err := store.OpenBillingPeriod(ctx, binding.UserID, period, []BillingFence{fence}); err != nil {
		t.Fatal("replay", err)
	}
	closed := opened
	closed.Sequence = 4
	closed.UploadBytes += 20
	closed.DownloadBytes += 30
	if _, err := store.IngestBatch(ctx, testNode, []accounting.Sample{closed}); err != nil {
		t.Fatal(err)
	}
	current := closed
	current.Sequence = 5
	current.UploadBytes += 10
	current.DownloadBytes += 10
	if _, err := store.IngestBatch(ctx, testNode, []accounting.Sample{current}); err != nil {
		t.Fatal(err)
	}
	var cutoff, late, all accounting.Credit
	if err := pool.QueryRow(ctx, `SELECT cutoff_upload_bytes,cutoff_download_bytes,late_upload_bytes,late_download_bytes FROM accounting_billing_periods WHERE period_id=$1`, period).Scan(&cutoff.UploadBytes, &cutoff.DownloadBytes, &late.UploadBytes, &late.DownloadBytes); err != nil {
		t.Fatal(err)
	}
	if cutoff != (accounting.Credit{UploadBytes: 10, DownloadBytes: 20}) || late != (accounting.Credit{UploadBytes: 20, DownloadBytes: 30}) {
		t.Fatalf("cutoff=%+v late=%+v", cutoff, late)
	}
	all = accountingTotals(t, pool, ctx, binding.UserID, "")
	if all != (accounting.Credit{UploadBytes: 40, DownloadBytes: 60}) {
		t.Fatalf("all-time changed: %+v", all)
	}
	usage, err := accounting.PeriodUsage(all, accounting.Credit{UploadBytes: cutoff.UploadBytes + late.UploadBytes, DownloadBytes: cutoff.DownloadBytes + late.DownloadBytes})
	if err != nil || usage != (accounting.Credit{UploadBytes: 10, DownloadBytes: 10}) {
		t.Fatalf("period=%+v err=%v", usage, err)
	}
	if _, err = pool.Exec(ctx, `DELETE FROM accounting_billing_periods WHERE period_id=$1`, period); err == nil {
		t.Fatal("billing period delete accepted")
	}
	var meters int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM wireguard_user_meters WHERE user_id=$1`, binding.UserID).Scan(&meters); err != nil || meters != 0 {
		t.Fatal("meter epoch changed", err, meters)
	}
	if err = store.OpenBillingPeriod(ctx, binding.UserID, period, nil); err != nil {
		t.Fatal("replay with a different fence request", err)
	}
	if err = store.OpenBillingPeriod(ctx, accountingOtherUser, period, nil); !errors.Is(err, ErrBillingConflict) && !errors.Is(err, ErrAccountingInvariant) {
		t.Fatal("foreign period accepted", err)
	}
}

func TestLiveResetMarkSurvivesReloadAndStopsAtClose(t *testing.T) {
	pool, ctx := database(t)
	store := NewAccountingStore(pool)
	binding := counterBinding("live-reset-mark")
	registerCounter(t, store, ctx, binding, accountingBaseline("live-reset-mark"))
	const period = "77777777-7777-4777-8777-777777777777"
	if err := store.OpenBillingPeriod(ctx, binding.UserID, period, nil); err != nil {
		t.Fatal(err)
	}
	openVPN := accounting.Credit{UploadBytes: 11, DownloadBytes: 22}
	cisco := accounting.Credit{UploadBytes: 33, DownloadBytes: 44}
	if err := store.SaveLiveResetMark(ctx, binding.UserID, openVPN, cisco); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.LoadLiveResetMarks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if loaded[binding.UserID] != (LiveResetMark{OpenVPN: openVPN, Cisco: cisco}) {
		t.Fatalf("%+v", loaded[binding.UserID])
	}
	if err = store.SaveLiveResetMark(ctx, binding.UserID, accounting.Credit{}, accounting.Credit{UploadBytes: 1, DownloadBytes: 2}); err != nil {
		t.Fatal(err)
	}
	if err = store.SaveLiveResetMark(ctx, binding.UserID, accounting.Credit{UploadBytes: -1}, accounting.Credit{}); !errors.Is(err, accounting.ErrInvalid) {
		t.Fatal(err)
	}
	loaded, err = store.LoadLiveResetMarks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if loaded[binding.UserID] != (LiveResetMark{Cisco: accounting.Credit{UploadBytes: 1, DownloadBytes: 2}}) {
		t.Fatalf("%+v", loaded[binding.UserID])
	}
	if _, err = pool.Exec(ctx, `UPDATE accounting_billing_periods SET closed_at=clock_timestamp() WHERE period_id=$1 AND closed_at IS NULL`, period); err != nil {
		t.Fatal(err)
	}
	loaded, err = store.LoadLiveResetMarks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := loaded[binding.UserID]; ok {
		t.Fatal("closed period mark loaded")
	}
}
