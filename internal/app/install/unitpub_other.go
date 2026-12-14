//go:build !linux

package install

import "context"

func PublishUnits(ctx context.Context) (UnitPublicationResult, error) {
	if err := checkContext(ctx); err != nil {
		return UnitPublicationResult{}, err
	}
	return UnitPublicationResult{}, ErrUnsupported
}
