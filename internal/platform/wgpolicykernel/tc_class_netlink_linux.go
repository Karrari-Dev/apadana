//go:build linux

package wgpolicykernel

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxTCClassBytes     = 64 << 20
	maxTCClassDatagrams = 1024
	maxTCClassDatagram  = 256 << 10
)

type tcClassDump struct {
	ifindex          int
	sequence, port   uint32
	datagrams, bytes int
	rows             []map[string]any
	handles          map[uint32]bool
	done             bool
}

func tcClassRequest(index int, sequence, port uint32) ([]byte, error) {
	if index < 1 || int64(index) > 2147483647 || sequence == 0 || port == 0 {
		return nil, ErrInvalid
	}
	b := make([]byte, 36)
	binary.NativeEndian.PutUint32(b, 36)
	binary.NativeEndian.PutUint16(b[4:], unix.RTM_GETTCLASS)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(b[8:], sequence)
	binary.NativeEndian.PutUint32(b[12:], port)
	binary.NativeEndian.PutUint32(b[20:], uint32(index))

	binary.NativeEndian.PutUint32(b[28:], 0x10000)
	return b, nil
}

func tcAttrs(b []byte, max int) (map[uint16][]byte, error) {
	out := make(map[uint16][]byte)
	count := 0
	for len(b) > 0 {
		count++
		if len(b) < 4 || count > max {
			return nil, ErrVerify
		}
		n := int(binary.NativeEndian.Uint16(b))
		kind := binary.NativeEndian.Uint16(b[2:])
		if n < 4 || n > len(b) || kind&0x4000 != 0 {
			return nil, ErrVerify
		}
		kind &= 0x3fff

		_, exists := out[kind]
		if exists && !((kind == 8 || kind == 9) && n == 4 && len(out[kind]) == 0) {
			return nil, ErrVerify
		}
		out[kind] = b[4:n]
		aligned := (n + 3) &^ 3
		if aligned > len(b) {
			return nil, ErrVerify
		}
		for _, v := range b[n:aligned] {
			if v != 0 {
				return nil, ErrVerify
			}
		}
		b = b[aligned:]
	}
	return out, nil
}

func decodeHTBClass(b []byte, index int) (map[string]any, uint32, error) {
	if len(b) < 20 || b[0] != unix.AF_UNSPEC || b[1] != 0 || binary.NativeEndian.Uint16(b[2:]) != 0 || binary.NativeEndian.Uint32(b[4:]) != uint32(index) {
		return nil, 0, ErrVerify
	}
	handle := binary.NativeEndian.Uint32(b[8:])
	parent := binary.NativeEndian.Uint32(b[12:])
	if handle>>16 != 1 || handle&65535 == 0 || handle&65535 == 65535 || parent != ^uint32(0) {
		return nil, 0, ErrConflict
	}
	a, e := tcAttrs(b[20:], 32)
	if e != nil {
		return nil, 0, e
	}
	for kind, value := range a {
		switch kind {
		case 1, 2:
		case 3, 4, 5, 6, 7:
			if len(value) > 16384 {
				return nil, 0, ErrOutputLimit
			}
		case 9:
			if len(value) != 0 {
				return nil, 0, ErrVerify
			}
		case 12:
			if len(value) != 1 || value[0] != 0 {
				return nil, 0, ErrConflict
			}
		default:
			return nil, 0, ErrVerify
		}
	}
	if string(a[1]) != "htb\x00" {
		return nil, 0, ErrConflict
	}
	o, e := tcAttrs(a[2], 10)
	if e != nil {
		return nil, 0, e
	}
	for kind, value := range o {
		switch kind {
		case 1:
			if len(value) != 44 {
				return nil, 0, ErrVerify
			}
		case 6, 7:
			if len(value) != 8 {
				return nil, 0, ErrVerify
			}
		case 8:
			if len(value) != 0 {
				return nil, 0, ErrVerify
			}
		default:
			return nil, 0, ErrConflict
		}
	}
	p := o[1]
	if len(p) != 44 {
		return nil, 0, ErrVerify
	}
	rate := uint64(binary.NativeEndian.Uint32(p[8:]))
	ceil := uint64(binary.NativeEndian.Uint32(p[20:]))
	for _, x := range []struct {
		kind uint16
		v    *uint64
	}{{6, &rate}, {7, &ceil}} {
		if wide, exists := o[x.kind]; exists {
			n := binary.NativeEndian.Uint64(wide)
			if *x.v != uint64(^uint32(0)) || n < 1<<32 {
				return nil, 0, ErrVerify
			}
			*x.v = n
		}
	}
	if rate == 0 || ceil == 0 {
		return nil, 0, ErrVerify
	}
	native := tcHTBParameters{rate: rate, ceil: ceil, buffer: binary.NativeEndian.Uint32(p[24:]), cbuffer: binary.NativeEndian.Uint32(p[28:]), quantum: binary.NativeEndian.Uint32(p[32:]), level: binary.NativeEndian.Uint32(p[36:]), priority: binary.NativeEndian.Uint32(p[40:]), linklayer: p[1], ceilLinklayer: p[13], overhead: binary.NativeEndian.Uint16(p[2:]), ceilOverhead: binary.NativeEndian.Uint16(p[14:]), mpu: binary.NativeEndian.Uint16(p[6:]), ceilMPU: binary.NativeEndian.Uint16(p[18:])}
	return map[string]any{"kind": "htb", "handle": "1:" + minor(uint16(handle)), "parent": "1:", "native_htb": native}, handle, nil
}

func (d *tcClassDump) consume(b []byte, sender, groups uint32, flags int) (bool, error) {
	if d == nil || d.ifindex < 1 || d.sequence == 0 || d.port == 0 || d.handles == nil {
		return false, ErrInvalid
	}
	if d.done || sender != 0 || groups != 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || len(b) == 0 || len(b) > maxTCClassDatagram {
		return false, ErrVerify
	}
	d.datagrams++
	d.bytes += len(b)
	if d.datagrams > maxTCClassDatagrams || d.bytes > maxTCClassBytes {
		return false, ErrOutputLimit
	}
	for len(b) > 0 {
		if len(b) < 16 {
			return false, ErrVerify
		}
		n := int(binary.NativeEndian.Uint32(b))
		kind := binary.NativeEndian.Uint16(b[4:])
		f := binary.NativeEndian.Uint16(b[6:])
		if n < 16 || n > len(b) || f&unix.NLM_F_DUMP_INTR != 0 || f&unix.NLM_F_MULTI == 0 || f & ^uint16(unix.NLM_F_MULTI|unix.NLM_F_DUMP_FILTERED) != 0 || binary.NativeEndian.Uint32(b[8:]) != d.sequence || binary.NativeEndian.Uint32(b[12:]) != d.port {
			return false, ErrVerify
		}
		aligned := (n + 3) &^ 3
		if aligned > len(b) {
			return false, ErrVerify
		}
		for _, v := range b[n:aligned] {
			if v != 0 {
				return false, ErrVerify
			}
		}
		payload := b[16:n]
		switch kind {
		case unix.NLMSG_DONE:
			if (len(payload) != 0 && (len(payload) != 4 || binary.NativeEndian.Uint32(payload) != 0)) || aligned != len(b) {
				return false, ErrVerify
			}
			d.done = true
			return true, nil
		case unix.RTM_NEWTCLASS:
			row, h, e := decodeHTBClass(payload, d.ifindex)
			if e != nil {
				return false, e
			}
			if len(d.rows) >= maxPeers || d.handles[h] {
				return false, ErrConflict
			}
			d.handles[h] = true
			d.rows = append(d.rows, row)
		case unix.NLMSG_ERROR:
			return false, ErrNative
		case unix.NLMSG_OVERRUN:
			return false, ErrOutputLimit
		default:
			return false, ErrVerify
		}
		b = b[aligned:]
	}
	return false, nil
}

func readTCClasses(ctx, root context.Context, index int) ([]map[string]any, error) {
	if ctx == nil || root == nil || index < 1 || int64(index) > 2147483647 {
		return nil, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if e := root.Err(); e != nil {
		return nil, e
	}
	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	fd, e := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if e != nil {
		return nil, ErrNative
	}
	defer unix.Close(fd)
	if unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) != nil {
		return nil, ErrNative
	}
	address, e := unix.Getsockname(fd)
	own, ok := address.(*unix.SockaddrNetlink)
	if e != nil || !ok || own.Pid == 0 || own.Groups != 0 {
		return nil, ErrIdentity
	}
	var seqBytes [4]byte
	if _, e = rand.Read(seqBytes[:]); e != nil {
		return nil, ErrNative
	}
	seq := binary.NativeEndian.Uint32(seqBytes[:])
	if seq == 0 {
		seq = 1
	}
	request, e := tcClassRequest(index, seq, own.Pid)
	if e != nil {
		return nil, e
	}
	if unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) != nil {
		return nil, ErrNative
	}
	dump := tcClassDump{ifindex: index, sequence: seq, port: own.Pid, handles: map[uint32]bool{}}
	buffer := make([]byte, maxTCClassDatagram)
	for {
		if e = short.Err(); e != nil {
			return nil, e
		}
		if e = root.Err(); e != nil {
			return nil, e
		}

		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, e := unix.Poll(poll, 20)
		if e == unix.EINTR {
			continue
		}
		if e != nil {
			return nil, ErrNative
		}
		if n == 0 {
			continue
		}
		if poll[0].Revents & ^int16(unix.POLLIN) != 0 {
			return nil, ErrNative
		}
		n, _, flags, from, e := unix.Recvmsg(fd, buffer, nil, 0)
		if e == unix.EINTR || e == unix.EAGAIN {
			continue
		}
		if e != nil {
			return nil, ErrNative
		}
		if n < 1 || n > len(buffer) {
			return nil, ErrOutputLimit
		}
		peer, ok := from.(*unix.SockaddrNetlink)
		if !ok {
			return nil, ErrVerify
		}
		done, e := dump.consume(buffer[:n], peer.Pid, peer.Groups, flags)
		if e != nil {
			return nil, e
		}
		if done {
			if e = short.Err(); e != nil {
				return nil, e
			}
			if e = root.Err(); e != nil {
				return nil, e
			}
			return dump.rows, nil
		}
	}
}

func (d *Driver) readNativeTCClasses(ctx context.Context, dev string) ([]map[string]any, error) {
	if d == nil || d.ctx == nil || d.identity == nil || ctx == nil {
		return nil, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if e := d.ctx.Err(); e != nil {
		return nil, e
	}
	combined, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(d.ctx, cancel)
	defer stop()
	ctx = combined
	if e := d.identity(ctx); e != nil {
		return nil, e
	}
	index := d.cfg.Native.Index
	if dev == d.names.IFB {
		index = int(d.ifbIndex.Load())
	} else if dev != d.cfg.Native.Name {
		return nil, ErrIdentity
	}
	if index < 1 || int64(index) > 2147483647 {
		return nil, ErrIdentity
	}
	before, e := net.InterfaceByName(dev)
	if e != nil || before.Index != index {
		return nil, ErrIdentity
	}
	rows, e := readTCClasses(ctx, d.ctx, index)
	if e != nil {
		return nil, e
	}
	after, e := net.InterfaceByName(dev)
	if e != nil || after.Index != index {
		return nil, ErrIdentity
	}
	if e = d.identity(ctx); e != nil {
		return nil, e
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	if e = d.ctx.Err(); e != nil {
		return nil, e
	}
	return rows, nil
}
