//go:build !linux

package nodeagent

import "context"

func absorbUsage() error { return nil }

func absorbUsageWith(*toolReads) error { return nil }

func collectLiveWith(cfg Config, _ *toolReads) ([]liveReport, []string, bool) {
	return collectLive(cfg)
}

func collectLive(Config) ([]liveReport, []string, bool) {
	return nil, nil, false
}

func applyFast(ctx context.Context, limits []desiredAccount) {}

func applyFastWith(context.Context, *toolReads, []desiredAccount) {}
