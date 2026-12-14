//go:build !linux

package openvpn

func Shape(device, address string, kbps *int64) error {
	if err := validSpeedTarget(device, address, kbps); err != nil {
		return err
	}
	return ErrDaemon
}
