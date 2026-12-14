//go:build linux

package panelapi

import (
	"context"

	"apadana.local/apadana/internal/panel/nodesvc"
)

func Seat(ctx context.Context, configPath string, drop bool, username, protocol, instance string) int {
	cfg, err := Load(configPath)
	if err != nil {
		return 2
	}
	poolCfg, err := poolConfig(cfg.Postgres)
	if err != nil {
		return 2
	}
	pool, err := openSeatPool(ctx, poolCfg, cfg.Postgres.User)
	if err != nil {
		return 2
	}
	defer pool.Close()
	service, err := nodesvc.New(pool)
	if err != nil {
		return 2
	}
	if drop {
		if err = service.ReleaseSeat(ctx, 1, username, protocol, instance); err != nil {
			return 2
		}
		return 0
	}
	held, err := service.HoldSeat(ctx, 1, username, protocol, instance)
	if err != nil {
		return 2
	}
	if !held {
		return 1
	}
	return 0
}
