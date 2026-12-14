//go:build !linux

package wireguardexec

func recoveryBootID() (string, error) { return "", ErrNative }
