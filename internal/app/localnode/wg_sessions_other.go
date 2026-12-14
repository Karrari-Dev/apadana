//go:build !linux

package localnode

import "context"

func superviseWireGuardSessions(context.Context, string, uint32, uint32) {}
