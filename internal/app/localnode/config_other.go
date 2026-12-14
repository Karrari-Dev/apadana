//go:build !linux

package localnode

import (
	"context"

	"apadana.local/apadana/internal/agent/wireguardexec"
)

func platformAllowed() error      { return ErrUnsupported }
func Load(string) (Config, error) { return Config{}, ErrUnsupported }
func resolveInterfaces(context.Context, []wireguardexec.OwnedInterface) ([]wireguardexec.OwnedInterface, error) {
	return nil, ErrUnsupported
}
