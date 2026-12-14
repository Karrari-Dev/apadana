package wgservice

import (
	"context"
	"github.com/jackc/pgx/v5"
	"time"
)

func (s *Service) shortTx(ctx context.Context, body func(context.Context, pgx.Tx) error) error {
	if s == nil || s.pool == nil || ctx == nil || body == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return withShortTx(short, s.pool.Begin, body)
}

func withShortTx(ctx context.Context, begin func(context.Context) (pgx.Tx, error), body func(context.Context, pgx.Tx) error) error {
	if ctx == nil || begin == nil || body == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	tx, err := begin(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if nilValue(tx) {
		return ErrStorage
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = body(ctx, tx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	return nil
}
