//go:build !linux

package localnode

import "context"

func startOpenVPNSeatBroker(context.Context, string, uint32, uint32) (func(), error) {
	return func() {}, nil
}

func ProtocolSeatCommand(string, []string) int { return 2 }
