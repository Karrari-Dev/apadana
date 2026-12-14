//go:build linux

package nftmeta

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	nftNewTable = 10 << 8
	nftGetTable = nftNewTable | 1
	maxTableMsg = 4096
)

func familyID(family string) byte {
	switch family {
	case "inet":
		return 1
	case "ip":
		return 2
	}
	return 0
}

func tableRequest(family byte, name string, sequence, port uint32) []byte {
	n := 4 + len(name) + 1
	b := make([]byte, 20+(n+3)&^3)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], nftGetTable)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(b[8:], sequence)
	binary.NativeEndian.PutUint32(b[12:], port)
	b[16] = family
	binary.NativeEndian.PutUint16(b[20:], uint16(n))
	binary.NativeEndian.PutUint16(b[22:], 1)
	copy(b[24:], name)
	return b
}

func tableAttributes(raw []byte) (map[uint16][]byte, error) {
	out := make(map[uint16][]byte, 6)
	for count := 0; len(raw) > 0; count++ {
		if len(raw) < 4 || count >= 8 {
			return nil, ErrVerify
		}
		n, kind := int(binary.NativeEndian.Uint16(raw)), binary.NativeEndian.Uint16(raw[2:])
		aligned := (n + 3) &^ 3
		if n < 4 || aligned > len(raw) || kind < 1 || kind > 6 {
			return nil, ErrVerify
		}
		if _, exists := out[kind]; exists {
			return nil, ErrVerify
		}
		for _, v := range raw[n:aligned] {
			if v != 0 {
				return nil, ErrVerify
			}
		}
		out[kind] = raw[4:n]
		raw = raw[aligned:]
	}
	return out, nil
}

func decodeTable(raw []byte, family byte, name string, handle uint64, sequence, port uint32, sender, groups uint32, flags int) (string, error) {
	if len(raw) < 20 || len(raw) > maxTableMsg || sender != 0 || groups != 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || binary.NativeEndian.Uint32(raw) != uint32(len(raw)) || binary.NativeEndian.Uint16(raw[4:]) != nftNewTable || binary.NativeEndian.Uint16(raw[6:]) != 0 || binary.NativeEndian.Uint32(raw[8:]) != sequence || binary.NativeEndian.Uint32(raw[12:]) != port || raw[16] != family || raw[17] != 0 {
		return "", ErrVerify
	}

	a, err := tableAttributes(raw[20:])
	if err != nil || !bytes.Equal(a[1], append([]byte(name), 0)) || len(a[2]) != 4 || binary.BigEndian.Uint32(a[2]) != 0 || len(a[3]) != 4 || len(a[4]) != 8 || binary.BigEndian.Uint64(a[4]) != handle {
		return "", ErrVerify
	}
	if pad, exists := a[5]; exists && len(pad) != 0 {
		return "", ErrVerify
	}

	u := a[6]
	if len(u) < 4 || u[0] != 0 || int(u[1])+2 != len(u) || u[len(u)-1] != 0 || bytes.IndexByte(u[2:len(u)-1], 0) >= 0 || !utf8.Valid(u[2:len(u)-1]) {
		return "", ErrVerify
	}
	return string(u[2 : len(u)-1]), nil
}

func TableComment(ctx context.Context, family, name string, handle uint64) (string, error) {
	fam := familyID(family)
	if ctx == nil || fam == 0 || !validName(name) || handle == 0 {
		return "", ErrInvalid
	}
	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := short.Err(); err != nil {
		return "", err
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_NETFILTER)
	if err != nil {
		return "", ErrUnavailable
	}
	defer unix.Close(fd)
	if unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) != nil {
		return "", ErrUnavailable
	}
	address, err := unix.Getsockname(fd)
	own, ok := address.(*unix.SockaddrNetlink)
	if err != nil || !ok || own.Pid == 0 || own.Groups != 0 {
		return "", ErrVerify
	}
	var random [4]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", ErrUnavailable
	}
	sequence := binary.NativeEndian.Uint32(random[:])
	if sequence == 0 {
		sequence = 1
	}
	if unix.Sendto(fd, tableRequest(fam, name, sequence, own.Pid), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) != nil {
		return "", ErrUnavailable
	}
	buffer := make([]byte, maxTableMsg)
	for {
		if err := short.Err(); err != nil {
			return "", err
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(poll, 50)
		if err == unix.EINTR || n == 0 && err == nil {
			continue
		}
		if err != nil || poll[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 || poll[0].Revents&unix.POLLIN == 0 {
			return "", ErrUnavailable
		}
		n, _, flags, from, err := unix.Recvmsg(fd, buffer, nil, 0)
		if err == unix.EINTR || err == unix.EAGAIN {
			continue
		}
		if err != nil || n < 1 {
			return "", ErrUnavailable
		}
		peer, ok := from.(*unix.SockaddrNetlink)
		if !ok {
			return "", ErrVerify
		}
		comment, err := decodeTable(buffer[:n], fam, name, handle, sequence, own.Pid, peer.Pid, peer.Groups, flags)
		if err != nil {
			return "", err
		}
		if err := short.Err(); err != nil {
			return "", err
		}
		return comment, nil
	}
}
