//go:build !linux

package install

import "context"

func RefreshLocalNode(ctx context.Context, r ReleaseRefreshRequest) (ReleaseRefreshResult, error) {
	return RefreshExisting(ctx, r)
}

func RefreshExisting(ctx context.Context, _ ReleaseRefreshRequest) (ReleaseRefreshResult, error) {
	if err := checkContext(ctx); err != nil {
		return ReleaseRefreshResult{}, err
	}
	return ReleaseRefreshResult{}, ErrUnsupported
}
