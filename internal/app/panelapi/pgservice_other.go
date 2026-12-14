//go:build !linux

package panelapi

func fixedPGService() (string, func(), error) { return "", nil, ErrUnsupported }
