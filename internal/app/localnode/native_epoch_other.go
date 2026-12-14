//go:build !linux

package localnode

import (
	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/wgnative"
	"context"
)

func bindNativeEpochs(context.Context, string, []wireguardexec.OwnedInterface, *journal.Store, *wgnative.Driver) error {
	return ErrUnsupported
}
