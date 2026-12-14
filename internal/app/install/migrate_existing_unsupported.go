//go:build !linux

package install

import "context"

func MigrateExisting(ctx context.Context) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	return ErrUnsupported
}
