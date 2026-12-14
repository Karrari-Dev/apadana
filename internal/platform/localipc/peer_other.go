//go:build !linux

package localipc

import "net"

func Wrap(conn *net.UnixConn, expectedUID uint32) (*Channel, error) {
	if conn == nil {
		return nil, ErrInvalid
	}
	_ = conn.Close()
	return nil, ErrUnsupported
}
