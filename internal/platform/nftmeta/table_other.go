//go:build !linux

package nftmeta

import "context"

func TableComment(context.Context, string, string, uint64) (string, error) {
	return "", ErrUnsupported
}
