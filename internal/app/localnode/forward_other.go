//go:build !linux

package localnode

import "context"

func ensureTransit(context.Context) error { return nil }
