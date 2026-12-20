package speedtier

import (
	"errors"
	"math"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	BytesPerGB   int64 = 1_000_000_000
	KbpsPerMbps  int64 = 1_000
	MaxSpeedMbps int   = 100_000
	MaxTiers     int   = 10
	MaxNameRunes int   = 80

	ModeGB      = "gb"
	ModePercent = "percent"

	Window12h   = "12h"
	Window24h   = "24h"
	Window7d    = "7d"
	Window30d   = "30d"
	WindowTotal = "total"
)

var (
	ErrInvalid               = errors.New("invalid tiered speed configuration")
	ErrPercentRequiresVolume = errors.New("percent mode requires a finite traffic limit")
)

type Tier struct {
	Threshold float64 `json:"threshold"`
	SpeedMbps int     `json:"speed_mbps"`
}

type Config struct {
	Enabled  bool   `json:"enabled"`
	PresetID *int64 `json:"preset_id,omitempty"`
	Mode     string `json:"mode"`
	Window   string `json:"window"`
	Tiers    []Tier `json:"tiers"`
}

type Evaluation struct {
	EffectiveKbps       *int64
	AppliedOverrideKbps *int64
	ActiveTierIndex     int
	WindowUsedBytes     int64
	NextWindowStart     *time.Time
	NextBaselineBytes   int64
}

func NormalizeMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case ModePercent:
		return ModePercent
	case "", ModeGB:
		return ModeGB
	default:
		return strings.ToLower(strings.TrimSpace(mode))
	}
}

func NormalizeWindow(window string) string {
	switch strings.ToLower(strings.TrimSpace(window)) {
	case Window12h:
		return Window12h
	case "", Window24h:
		return Window24h
	case Window7d:
		return Window7d
	case Window30d:
		return Window30d
	case WindowTotal:
		return WindowTotal
	default:
		return strings.ToLower(strings.TrimSpace(window))
	}
}

func WindowDuration(window string) (time.Duration, bool) {
	switch window {
	case Window12h:
		return 12 * time.Hour, true
	case Window24h:
		return 24 * time.Hour, true
	case Window7d:
		return 7 * 24 * time.Hour, true
	case Window30d:
		return 30 * 24 * time.Hour, true
	default:
		return 0, false
	}
}

func ValidMode(mode string) bool {
	return mode == ModeGB || mode == ModePercent
}

func ValidWindow(window string) bool {
	switch window {
	case Window12h, Window24h, Window7d, Window30d, WindowTotal:
		return true
	default:
		return false
	}
}

func Validate(cfg Config, trafficLimitBytes *int64) error {
	mode := cfg.Mode
	window := cfg.Window
	if !cfg.Enabled {
		if mode != "" && !ValidMode(mode) {
			return ErrInvalid
		}
		if window != "" && !ValidWindow(window) {
			return ErrInvalid
		}
		if len(cfg.Tiers) == 0 {
			return nil
		}
	}
	if !ValidMode(mode) || !ValidWindow(window) {
		return ErrInvalid
	}
	if cfg.Enabled && len(cfg.Tiers) == 0 {
		return ErrInvalid
	}
	if len(cfg.Tiers) > MaxTiers {
		return ErrInvalid
	}
	if cfg.Enabled && mode == ModePercent && (trafficLimitBytes == nil || *trafficLimitBytes <= 0) {
		return ErrPercentRequiresVolume
	}
	prev := 0.0
	prevSpeed := 0
	for i, tier := range cfg.Tiers {
		if math.IsNaN(tier.Threshold) || math.IsInf(tier.Threshold, 0) || tier.Threshold <= 0 {
			return ErrInvalid
		}
		if i > 0 && tier.Threshold <= prev {
			return ErrInvalid
		}
		if mode == ModePercent && tier.Threshold > 100 {
			return ErrInvalid
		}
		if mode == ModeGB && tier.Threshold > 1_000_000 {
			return ErrInvalid
		}
		if tier.SpeedMbps < 1 || tier.SpeedMbps > MaxSpeedMbps {
			return ErrInvalid
		}
		if i > 0 && tier.SpeedMbps >= prevSpeed {
			return ErrInvalid
		}
		prev = tier.Threshold
		prevSpeed = tier.SpeedMbps
	}
	return nil
}

func ValidatePreset(name, mode, window string, tiers []Tier) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || utf8.RuneCountInString(trimmed) > MaxNameRunes {
		return ErrInvalid
	}
	limit := 100 * BytesPerGB
	return Validate(Config{
		Enabled: true,
		Mode:    mode,
		Window:  window,
		Tiers:   tiers,
	}, &limit)
}

func copyInt64Ptr(v *int64) *int64 {
	if v == nil {
		return nil
	}
	n := *v
	return &n
}

func CombineEffectiveSpeed(speeds ...*int64) *int64 {
	var best *int64
	for _, s := range speeds {
		if s == nil || *s <= 0 {
			continue
		}
		if best == nil || *s < *best {
			v := *s
			best = &v
		}
	}
	return best
}

func CombineEvaluations(baseSpeedKbps, resellerCapKbps *int64, userEval, resellerEval Evaluation) (*int64, *int64) {
	base := CombineEffectiveSpeed(baseSpeedKbps, resellerCapKbps)
	effective := CombineEffectiveSpeed(base, userEval.AppliedOverrideKbps, resellerEval.AppliedOverrideKbps)
	if userEval.AppliedOverrideKbps != nil || resellerEval.AppliedOverrideKbps != nil {
		return effective, copyInt64Ptr(effective)
	}
	if resellerCapKbps != nil && *resellerCapKbps > 0 && (baseSpeedKbps == nil || *baseSpeedKbps <= 0 || *resellerCapKbps < *baseSpeedKbps) {
		return effective, copyInt64Ptr(effective)
	}
	return effective, nil
}

func Evaluate(baseSpeedKbps *int64, cfg Config, totalUsedBytes, windowBaselineBytes int64, trafficLimitBytes *int64, windowStart *time.Time, now time.Time) Evaluation {
	if totalUsedBytes < 0 {
		totalUsedBytes = 0
	}
	if windowBaselineBytes < 0 {
		windowBaselineBytes = 0
	}
	nowUTC := now.UTC()
	out := Evaluation{
		EffectiveKbps:   copyInt64Ptr(baseSpeedKbps),
		ActiveTierIndex: -1,
	}
	if !cfg.Enabled || len(cfg.Tiers) == 0 {
		if windowStart != nil {
			t := windowStart.UTC()
			out.NextWindowStart = &t
		}
		out.NextBaselineBytes = windowBaselineBytes
		return out
	}

	var windowUsed int64
	if dur, hasWindow := WindowDuration(cfg.Window); hasWindow {
		if windowStart == nil || nowUTC.Sub(windowStart.UTC()) >= dur {
			t := nowUTC
			out.NextWindowStart = &t
			out.NextBaselineBytes = totalUsedBytes
		} else {
			t := windowStart.UTC()
			out.NextWindowStart = &t
			if totalUsedBytes < windowBaselineBytes {
				out.NextBaselineBytes = totalUsedBytes
			} else {
				out.NextBaselineBytes = windowBaselineBytes
			}
		}
		windowUsed = totalUsedBytes - out.NextBaselineBytes
		if windowUsed < 0 {
			windowUsed = 0
		}
	} else {
		out.NextWindowStart = nil
		out.NextBaselineBytes = 0
		windowUsed = totalUsedBytes
	}
	out.WindowUsedBytes = windowUsed

	matched := -1
	switch cfg.Mode {
	case ModeGB:
		for i, tier := range cfg.Tiers {
			thresholdBytes := int64(math.Round(tier.Threshold * float64(BytesPerGB)))
			if thresholdBytes <= 0 {
				thresholdBytes = 1
			}
			if windowUsed >= thresholdBytes {
				matched = i
			}
		}
	case ModePercent:
		if trafficLimitBytes != nil && *trafficLimitBytes > 0 {
			pct := (float64(windowUsed) * 100.0) / float64(*trafficLimitBytes)
			for i, tier := range cfg.Tiers {
				if pct >= tier.Threshold {
					matched = i
				}
			}
		}
	}

	if matched >= 0 {
		kbps := int64(cfg.Tiers[matched].SpeedMbps) * KbpsPerMbps
		if baseSpeedKbps != nil && *baseSpeedKbps > 0 && kbps > *baseSpeedKbps {
			kbps = *baseSpeedKbps
		}
		out.ActiveTierIndex = matched
		out.AppliedOverrideKbps = &kbps
		out.EffectiveKbps = copyInt64Ptr(&kbps)
	}
	return out
}
