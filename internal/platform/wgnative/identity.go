package wgnative

import "context"

func (d *Driver) CheckIdentity(ctx context.Context, iface Interface) error {
	if ctx == nil || d == nil || d.run == nil || d.checkIndex == nil || !validInterface(iface) {
		return ErrInvalid
	}
	if err := contextError(ctx); err != nil {
		return err
	}
	return d.identity(ctx, iface)
}
