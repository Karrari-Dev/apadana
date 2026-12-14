package wgservice

import (
	"context"
	"errors"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/platform/postgres"
)

func TestResetMarkClearDropsOnlyTheWrappedCounter(t *testing.T) {
	s := &Service{}
	const id = "33333333-3333-4333-8333-333333333333"
	s.SetOpenVPNLive(map[string]accounting.Credit{id: {UploadBytes: 50, DownloadBytes: 80}})
	s.rememberResetMark(id, accounting.Credit{UploadBytes: 40, DownloadBytes: 70}, accounting.Credit{})
	if got := s.openVPNLiveCredit(id); got != (accounting.Credit{UploadBytes: 10, DownloadBytes: 10}) {
		t.Fatal(got)
	}
	s.SetOpenVPNLive(map[string]accounting.Credit{id: {UploadBytes: 3, DownloadBytes: 4}})
	if got := s.openVPNLiveCredit(id); got != (accounting.Credit{UploadBytes: 3, DownloadBytes: 4}) {
		t.Fatal(got)
	}
	s.SetOpenVPNLive(map[string]accounting.Credit{id: {UploadBytes: 5, DownloadBytes: 6}})
	if got := s.openVPNLiveCredit(id); got != (accounting.Credit{UploadBytes: 5, DownloadBytes: 6}) {
		t.Fatal(got)
	}
}

func TestUsageResetOpensTheNodeBeforeTheCentralPeriod(t *testing.T) {
	ctx := context.Background()
	const user = "33333333-3333-4333-8333-333333333333"
	const period = "55555555-5555-4555-8555-555555555555"
	life := "44444444-4444-4444-8444-444444444444"
	want := postgres.BillingFence{Lifetime: life, Fence: accounting.Fence{Sequence: 4, UploadBytes: 20, DownloadBytes: 30}}
	var order []string
	err := commitUsagePeriod(ctx, func(_ context.Context, gotUser, gotPeriod string) ([]postgres.BillingFence, error) {
		order = append(order, "node")
		if gotUser != user || gotPeriod != period {
			t.Fatal("node identity changed")
		}
		return []postgres.BillingFence{want}, nil
	}, user, period, func(_ context.Context, gotUser, gotPeriod string, fences []postgres.BillingFence) error {
		order = append(order, "central")
		if gotUser != user || gotPeriod != period || len(fences) != 1 || fences[0] != want {
			t.Fatal("central fence changed")
		}
		return nil
	})
	if err != nil || len(order) != 2 || order[0] != "node" || order[1] != "central" {
		t.Fatal(order, err)
	}
	opened := false
	err = commitUsagePeriod(ctx, func(context.Context, string, string) ([]postgres.BillingFence, error) {
		return nil, ErrStorage
	}, user, period, func(context.Context, string, string, []postgres.BillingFence) error {
		opened = true
		return nil
	})
	if !errors.Is(err, ErrStorage) || opened {
		t.Fatal("central period opened after the node refused", err, opened)
	}
	err = commitUsagePeriod(ctx, func(context.Context, string, string) ([]postgres.BillingFence, error) {
		return []postgres.BillingFence{want}, nil
	}, user, period, func(context.Context, string, string, []postgres.BillingFence) error {
		return postgres.ErrBillingConflict
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	err = commitUsagePeriod(ctx, func(context.Context, string, string) ([]postgres.BillingFence, error) {
		return []postgres.BillingFence{{Lifetime: life, Fence: accounting.Fence{Sequence: 0}}}, nil
	}, user, period, func(context.Context, string, string, []postgres.BillingFence) error {
		t.Fatal("invalid fence reached the central store")
		return nil
	})
	if !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}
