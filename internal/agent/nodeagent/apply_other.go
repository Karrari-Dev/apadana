//go:build !linux

package nodeagent

import "context"

func panelHost() bool { return false }

func apply(context.Context, Config) error { return errString("node install runs on Linux") }

func installService() error { return errString("node install runs on Linux") }

func upgradeOpenVPNTimers(context.Context) error { return nil }

func restartAgent() error { return errString("node install runs on Linux") }

func setListeners(context.Context, bool) error { return errString("node install runs on Linux") }

func reviveListeners(context.Context) {}

func sampleUsage(string) [2]int64 { return [2]int64{} }

func sessionCounts() map[string]int { return map[string]int{} }

func enforceWireGuard(context.Context) {}

func enforceWireGuardWith(context.Context, *toolReads) {}

func shapeHeldWith(context.Context, *toolReads) error { return nil }

func syncAccounts(context.Context, Config, []desiredAccount, string) error { return nil }

func Remove(context.Context) error { return errString("node install runs on Linux") }

func refreshL2TPGates() {}

func pruneLiveSlots() {}

func pruneLiveSlotsWith(*toolReads) {}
