//go:build linux

package localipc

import (
	"net"

	"golang.org/x/sys/unix"
)

func Wrap(conn *net.UnixConn, expectedUID uint32) (*Channel, error) {
	if conn == nil {
		return nil, ErrInvalid
	}
	accepted := false
	defer func() {
		if !accepted {
			_ = conn.Close()
		}
	}()
	if expectedUID == ^uint32(0) {
		return nil, ErrInvalid
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, ErrIO
	}
	var peer *unix.Ucred
	var socketErr error
	err = raw.Control(func(fd uintptr) {
		domain, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN)
		if err != nil || domain != unix.AF_UNIX {
			socketErr = ErrInvalid
			return
		}
		kind, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TYPE)
		if err != nil || kind != unix.SOCK_STREAM {
			socketErr = ErrInvalid
			return
		}

		address, err := unix.Getpeername(int(fd))
		if err != nil {
			socketErr = ErrDenied
			return
		}
		if _, ok := address.(*unix.SockaddrUnix); !ok {
			socketErr = ErrDenied
			return
		}
		peer, socketErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if err != nil {
		return nil, ErrIO
	}
	if socketErr != nil {
		if socketErr == ErrInvalid || socketErr == ErrDenied {
			return nil, socketErr
		}
		return nil, ErrIO
	}
	if peer == nil || peer.Pid <= 0 || peer.Uid == ^uint32(0) || peer.Gid == ^uint32(0) || peer.Uid != expectedUID {
		return nil, ErrDenied
	}
	channel, err := newVerifiedChannel(conn, Peer{verified: true, uid: peer.Uid, gid: peer.Gid, pid: peer.Pid})
	if err != nil {
		return nil, err
	}
	accepted = true
	return channel, nil
}
