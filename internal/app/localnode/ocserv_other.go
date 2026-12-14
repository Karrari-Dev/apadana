//go:build !linux

package localnode

import (
	"context"

	"apadana.local/apadana/internal/agent/wgipc"
)

func superviseOcserv(context.Context, string) {}

func reportSupervisedOcserv(context.Context) ([]wgipc.OcservUsage, error) {
	return nil, nil
}

func enforceSupervisedOcserv(ctx context.Context, limits []wgipc.OcservLimit, _ bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(limits) == 0 {
		return nil
	}
	return wgipc.ErrOcservAbsent
}

func applySupervisedOcservLogins(ctx context.Context, trust wgipc.OcservTrust) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for i := range trust.Logins {
		defer clear(trust.Logins[i].Password)
	}
	return wgipc.ErrOcservAbsent
}
