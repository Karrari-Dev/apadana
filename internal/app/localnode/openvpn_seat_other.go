//go:build !linux

package localnode

import "context"

func startOpenVPNSeatBroker(context.Context, string, uint32, uint32) (func(), error) {
	return func() {}, nil
}

func OpenVPNSeatCommand([]string) int { return 2 }
