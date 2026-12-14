//go:build !linux

package install

import "context"

func Apply(ctx context.Context, _ Request) (Result, error) {
	if e := checkContext(ctx); e != nil {
		return Result{}, e
	}
	return Result{}, ErrUnsupported
}
func NetworkUp(ctx context.Context) error {
	if e := checkContext(ctx); e != nil {
		return e
	}
	return ErrUnsupported
}
func PostgresBootstrap(ctx context.Context) error {
	if e := checkContext(ctx); e != nil {
		return e
	}
	return ErrUnsupported
}
