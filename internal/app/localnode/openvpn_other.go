//go:build !linux

package localnode

import (
	"context"

	"apadana.local/apadana/internal/agent/wgipc"
)

func superviseOpenVPN(context.Context, string) {}

func enforceSupervisedOpenVPN(_ context.Context, limits []wgipc.OpenVPNLimit, _ bool) error {
	if len(limits) == 0 {
		return nil
	}
	return wgipc.ErrOpenVPNAbsent
}

func listSupervisedOpenVPN(context.Context) ([]wgipc.OpenVPNSession, error) {
	return nil, wgipc.ErrOpenVPNAbsent
}

func reportSupervisedOpenVPN(context.Context) ([]wgipc.OpenVPNUsage, error) {
	return nil, wgipc.ErrOpenVPNAbsent
}

func applySupervisedOpenVPNTrust(context.Context, wgipc.OpenVPNTrust) error {
	return wgipc.ErrOpenVPNAbsent
}
