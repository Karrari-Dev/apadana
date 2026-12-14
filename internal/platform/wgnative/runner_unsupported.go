//go:build !linux

package wgnative

func newPlatformDriver() (*Driver, error) { return nil, ErrUnsupported }
