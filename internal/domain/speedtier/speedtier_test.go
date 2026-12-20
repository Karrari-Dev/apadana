package speedtier

import (
	"errors"
	"testing"
	"time"
)

func i64(v int64) *int64 { return &v }

func TestValidate(t *testing.T) {
	limit := i64(100 * BytesPerGB)
	validGB := Config{
		Enabled: true,
		Mode:    ModeGB,
		Window:  Window24h,
		Tiers:   []Tier{{Threshold: 0.01, SpeedMbps: 10}, {Threshold: 20, SpeedMbps: 5}},
	}
	if err := Validate(validGB, nil); err != nil {
		t.Fatalf("validGB unlimited failed: %v", err)
	}
	validPct := Config{
		Enabled: true,
		Mode:    ModePercent,
		Window:  WindowTotal,
		Tiers:   []Tier{{Threshold: 50, SpeedMbps: 15}, {Threshold: 80, SpeedMbps: 5}},
	}
	if err := Validate(validPct, limit); err != nil {
		t.Fatalf("validPct finite failed: %v", err)
	}
	if err := Validate(validPct, nil); !errors.Is(err, ErrPercentRequiresVolume) {
		t.Fatalf("percent with nil volume = %v, want ErrPercentRequiresVolume", err)
	}
	if err := Validate(validPct, i64(0)); !errors.Is(err, ErrPercentRequiresVolume) {
		t.Fatalf("percent with zero volume = %v, want ErrPercentRequiresVolume", err)
	}
	badCases := []Config{
		{Enabled: true, Mode: "invalid", Window: Window24h, Tiers: []Tier{{Threshold: 1, SpeedMbps: 5}}},
		{Enabled: true, Mode: ModeGB, Window: "3d", Tiers: []Tier{{Threshold: 1, SpeedMbps: 5}}},
		{Enabled: true, Mode: ModeGB, Window: Window24h, Tiers: nil},
		{Enabled: true, Mode: ModeGB, Window: Window24h, Tiers: []Tier{{Threshold: 0, SpeedMbps: 5}}},
		{Enabled: true, Mode: ModeGB, Window: Window24h, Tiers: []Tier{{Threshold: 10, SpeedMbps: 5}, {Threshold: 10, SpeedMbps: 2}}},
		{Enabled: true, Mode: ModeGB, Window: Window24h, Tiers: []Tier{{Threshold: 20, SpeedMbps: 5}, {Threshold: 10, SpeedMbps: 2}}},
		{Enabled: true, Mode: ModeGB, Window: Window24h, Tiers: []Tier{{Threshold: 10, SpeedMbps: 0}}},
		{Enabled: true, Mode: ModePercent, Window: WindowTotal, Tiers: []Tier{{Threshold: 101, SpeedMbps: 5}}},
	}
	for i, tc := range badCases {
		if err := Validate(tc, limit); err == nil {
			t.Fatalf("case %d unexpectedly passed validation", i)
		}
	}
}

func TestEvaluateGBAndRollover(t *testing.T) {
	base := i64(15_000)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	cfg := Config{
		Enabled: true,
		Mode:    ModeGB,
		Window:  Window12h,
		Tiers: []Tier{
			{Threshold: 0.01, SpeedMbps: 5},
			{Threshold: 0.02, SpeedMbps: 2},
		},
	}

	ev := Evaluate(base, cfg, 5_000_000, 0, nil, &now, now.Add(time.Hour))
	if ev.ActiveTierIndex != -1 || ev.AppliedOverrideKbps != nil || *ev.EffectiveKbps != 15_000 {
		t.Fatalf("below tier1: got %+v", ev)
	}

	ev = Evaluate(base, cfg, 10_000_000, 0, nil, &now, now.Add(2*time.Hour))
	if ev.ActiveTierIndex != 0 || ev.AppliedOverrideKbps == nil || *ev.EffectiveKbps != 5_000 {
		t.Fatalf("at tier1: got %+v", ev)
	}

	ev = Evaluate(base, cfg, 25_000_000, 0, nil, &now, now.Add(3*time.Hour))
	if ev.ActiveTierIndex != 1 || ev.AppliedOverrideKbps == nil || *ev.EffectiveKbps != 2_000 {
		t.Fatalf("at tier2: got %+v", ev)
	}

	ev = Evaluate(base, cfg, 25_000_000, 0, nil, &now, now.Add(12*time.Hour))
	if ev.ActiveTierIndex != -1 || ev.AppliedOverrideKbps != nil || *ev.EffectiveKbps != 15_000 || ev.NextBaselineBytes != 25_000_000 || ev.WindowUsedBytes != 0 {
		t.Fatalf("after 12h rollover: got %+v", ev)
	}

	ev = Evaluate(base, cfg, 5_000_000, 25_000_000, nil, ev.NextWindowStart, now.Add(13*time.Hour))
	if ev.ActiveTierIndex != -1 || ev.NextBaselineBytes != 5_000_000 || ev.WindowUsedBytes != 0 {
		t.Fatalf("after traffic reset below baseline: got %+v", ev)
	}
}

func TestEvaluatePercentAndUnlimitedBase(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	limit := i64(100 * BytesPerGB)
	cfg := Config{
		Enabled: true,
		Mode:    ModePercent,
		Window:  WindowTotal,
		Tiers: []Tier{
			{Threshold: 50, SpeedMbps: 20},
			{Threshold: 80, SpeedMbps: 5},
		},
	}

	ev := Evaluate(nil, cfg, 49*BytesPerGB, 0, limit, nil, now)
	if ev.ActiveTierIndex != -1 || ev.EffectiveKbps != nil {
		t.Fatalf("49%% unlimited base: got %+v", ev)
	}

	ev = Evaluate(nil, cfg, 50*BytesPerGB, 0, limit, nil, now)
	if ev.ActiveTierIndex != 0 || ev.EffectiveKbps == nil || *ev.EffectiveKbps != 20_000 {
		t.Fatalf("50%%: got %+v", ev)
	}

	ev = Evaluate(nil, cfg, 80*BytesPerGB, 0, limit, nil, now)
	if ev.ActiveTierIndex != 1 || ev.EffectiveKbps == nil || *ev.EffectiveKbps != 5_000 {
		t.Fatalf("80%%: got %+v", ev)
	}

	ev = Evaluate(nil, cfg, 90*BytesPerGB, 0, nil, nil, now)
	if ev.ActiveTierIndex != -1 || ev.EffectiveKbps != nil {
		t.Fatalf("percent with nil limit fallback: got %+v", ev)
	}
}

func TestValidateRequiresStrictlyDecreasingSpeeds(t *testing.T) {
	if err := Validate(Config{
		Enabled: true,
		Mode:    ModeGB,
		Window:  Window24h,
		Tiers: []Tier{
			{Threshold: 10, SpeedMbps: 10},
			{Threshold: 20, SpeedMbps: 10},
		},
	}, nil); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for equal tier speeds, got %v", err)
	}
	if err := Validate(Config{
		Enabled: true,
		Mode:    ModeGB,
		Window:  Window24h,
		Tiers: []Tier{
			{Threshold: 10, SpeedMbps: 5},
			{Threshold: 20, SpeedMbps: 10},
		},
	}, nil); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for increasing tier speeds, got %v", err)
	}
	if err := Validate(Config{
		Enabled: true,
		Mode:    ModeGB,
		Window:  Window24h,
		Tiers: []Tier{
			{Threshold: 10, SpeedMbps: 20},
			{Threshold: 20, SpeedMbps: 5},
		},
	}, nil); err != nil {
		t.Fatalf("expected valid strictly decreasing tiers, got %v", err)
	}
}

func TestEvaluateCapsTierSpeedAtBaseSpeed(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	base := int64(5_000)
	cfg := Config{
		Enabled: true,
		Mode:    ModeGB,
		Window:  WindowTotal,
		Tiers: []Tier{
			{Threshold: 5, SpeedMbps: 10},
			{Threshold: 10, SpeedMbps: 2},
		},
	}
	ev1 := Evaluate(&base, cfg, 6*BytesPerGB, 0, nil, nil, now)
	if ev1.EffectiveKbps == nil || *ev1.EffectiveKbps != 5_000 {
		t.Fatalf("expected capped effective 5000 kbps, got %v", ev1.EffectiveKbps)
	}
	if ev1.AppliedOverrideKbps == nil || *ev1.AppliedOverrideKbps != 5_000 {
		t.Fatalf("expected capped override 5000 kbps, got %v", ev1.AppliedOverrideKbps)
	}
	ev2 := Evaluate(&base, cfg, 11*BytesPerGB, 0, nil, nil, now)
	if ev2.EffectiveKbps == nil || *ev2.EffectiveKbps != 2_000 {
		t.Fatalf("expected lower tier 2000 kbps, got %v", ev2.EffectiveKbps)
	}
}

func TestCombineEvaluationsTakesMinimumAcrossAllBounds(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	base := int64(20_000)
	cap := int64(15_000)
	userCfg := Config{
		Enabled: true,
		Mode:    ModeGB,
		Window:  WindowTotal,
		Tiers:   []Tier{{Threshold: 5, SpeedMbps: 8}},
	}
	resellerCfg := Config{
		Enabled: true,
		Mode:    ModeGB,
		Window:  WindowTotal,
		Tiers:   []Tier{{Threshold: 2, SpeedMbps: 4}},
	}
	userEv := Evaluate(&base, userCfg, 6*BytesPerGB, 0, nil, nil, now)
	resellerEv := Evaluate(&base, resellerCfg, 6*BytesPerGB, 0, nil, nil, now)
	eff, ov := CombineEvaluations(&base, &cap, userEv, resellerEv)
	if eff == nil || *eff != 4_000 || ov == nil || *ov != 4_000 {
		t.Fatalf("expected combined 4000 kbps, got eff=%v ov=%v", eff, ov)
	}
	userEvBefore := Evaluate(&base, userCfg, 1*BytesPerGB, 0, nil, nil, now)
	resellerEvBefore := Evaluate(&base, resellerCfg, 1*BytesPerGB, 0, nil, nil, now)
	eff2, ov2 := CombineEvaluations(&base, &cap, userEvBefore, resellerEvBefore)
	if eff2 == nil || *eff2 != 15_000 || ov2 == nil || *ov2 != 15_000 {
		t.Fatalf("expected reseller cap 15000 kbps before tiers, got eff=%v ov=%v", eff2, ov2)
	}
}
