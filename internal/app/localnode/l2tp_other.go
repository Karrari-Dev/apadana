//go:build !linux

package localnode

import (
	"context"

	"apadana.local/apadana/internal/agent/wgipc"
)

func superviseL2TP(context.Context, string) {}

func applySupervisedL2TPLogins(ctx context.Context, trust wgipc.L2TPTrust) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for i := range trust.Logins {
		defer clear(trust.Logins[i].Password)
	}
	return wgipc.ErrL2TPAbsent
}

func enforceSupervisedL2TP(ctx context.Context, limits []wgipc.L2TPLimit) ([]wgipc.L2TPUsage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(limits) == 0 {
		return nil, nil
	}
	return nil, wgipc.ErrL2TPAbsent
}
