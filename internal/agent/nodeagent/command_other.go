//go:build !linux

package nodeagent

import "context"

func reconcile(context.Context, Config, string) error { return nil }

func applyCommand(context.Context, *Config, agentCommand) error { return nil }

func closeExpired(context.Context, *Config) {}
