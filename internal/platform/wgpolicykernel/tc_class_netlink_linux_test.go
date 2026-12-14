//go:build linux

package wgpolicykernel

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"

	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/wgnative"
	"golang.org/x/sys/unix"
)

func htbTestAttr(kind uint16, data []byte) []byte {
	n := len(data) + 4
	b := make([]byte, (n+3)&^3)
	binary.NativeEndian.PutUint16(b, uint16(n))
	binary.NativeEndian.PutUint16(b[2:], kind)
	copy(b[4:], data)
	return b
}
func htbTestMessage(kind uint16, data []byte) []byte {
	n := len(data) + 16
	b := make([]byte, (n+3)&^3)
	binary.NativeEndian.PutUint32(b, uint32(n))
	binary.NativeEndian.PutUint16(b[4:], kind)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_MULTI)
	binary.NativeEndian.PutUint32(b[8:], 71)
	binary.NativeEndian.PutUint32(b[12:], 83)
	copy(b[16:], data)
	return b
}
func htbTestClass(rate uint64) []byte {
	p := make([]byte, 44)
	p[1], p[13] = 1, 1
	low := uint32(rate)
	if rate >= 1<<32 {
		low = ^uint32(0)
	}
	binary.NativeEndian.PutUint32(p[8:], low)
	binary.NativeEndian.PutUint32(p[20:], low)
	binary.NativeEndian.PutUint32(p[24:], 156250)
	binary.NativeEndian.PutUint32(p[28:], 24415)
	binary.NativeEndian.PutUint32(p[32:], 1514)
	options := htbTestAttr(1, p)
	if rate >= 1<<32 {
		wide := make([]byte, 8)
		binary.NativeEndian.PutUint64(wide, rate)
		options = append(options, htbTestAttr(6, wide)...)
		options = append(options, htbTestAttr(7, wide)...)
	}
	tcm := make([]byte, 20)
	binary.NativeEndian.PutUint32(tcm[4:], 2)
	binary.NativeEndian.PutUint32(tcm[8:], 0x10002)
	binary.NativeEndian.PutUint32(tcm[12:], ^uint32(0))
	binary.NativeEndian.PutUint32(tcm[16:], 0x80010000)
	tcm = append(tcm, htbTestAttr(1, []byte("htb\x00"))...)
	tcm = append(tcm, htbTestAttr(2, options)...)
	return htbTestMessage(unix.RTM_NEWTCLASS, tcm)
}
func htbTestDone() []byte { return htbTestMessage(unix.NLMSG_DONE, make([]byte, 4)) }

func TestKernelHTBNetlinkDecodeStrict(t *testing.T) {
	for _, name := range []string{"valid", "empty", "split", "wide-rate", "wide-rate-padded", "statistics-pads", "attribute-budget", "wrong-sequence", "wrong-port", "foreign-sender", "multicast", "truncated", "interrupted", "error", "wrong-type", "short-header", "short-message", "length-overrun", "trailing-byte", "wrong-ifindex", "foreign-kind", "wrong-parent", "foreign-handle", "duplicate-class", "duplicate-kind", "missing-options", "short-parameters", "duplicate-parameters", "unknown-configuration", "unknown-top-attribute", "offload", "nonzero-done", "trailing-after-done", "missing-multi", "duplicate-done", "datagram-budget", "byte-budget", "class-budget"} {
		t.Run(name, func(t *testing.T) {
			data := htbTestClass(1024000)
			sender, groups, flags := uint32(0), uint32(0), 0
			d := tcClassDump{ifindex: 2, sequence: 71, port: 83, handles: map[uint32]bool{}}
			switch name {
			case "empty":
				data = nil
			case "wide-rate":
				data = htbTestClass(1 << 33)
			case "wide-rate-padded":
				data = htbTestClass(1 << 33)
				options := append([]byte(nil), data[48:96]...)
				options = append(options, htbTestAttr(8, nil)...)
				options = append(options, data[96:108]...)
				options = append(options, htbTestAttr(8, nil)...)
				options = append(options, data[108:]...)
				data = htbTestMessage(unix.RTM_NEWTCLASS, append(data[16:44], htbTestAttr(2, options)...))
			case "statistics-pads":
				extra := append(htbTestAttr(9, nil), htbTestAttr(3, make([]byte, 40))...)
				extra = append(extra, htbTestAttr(9, nil)...)
				data = htbTestMessage(unix.RTM_NEWTCLASS, append(data[16:], extra...))
			case "attribute-budget":
				options := append([]byte(nil), data[48:]...)
				for i := 0; i < 11; i++ {
					options = append(options, htbTestAttr(8, nil)...)
				}
				data = htbTestMessage(unix.RTM_NEWTCLASS, append(data[16:44], htbTestAttr(2, options)...))
			case "wrong-sequence":
				binary.NativeEndian.PutUint32(data[8:], 72)
			case "wrong-port":
				binary.NativeEndian.PutUint32(data[12:], 84)
			case "foreign-sender":
				sender = 1
			case "multicast":
				groups = 1
			case "truncated":
				flags = unix.MSG_TRUNC
			case "interrupted":
				binary.NativeEndian.PutUint16(data[6:], unix.NLM_F_MULTI|unix.NLM_F_DUMP_INTR)
			case "error":
				data = htbTestMessage(unix.NLMSG_ERROR, []byte{1, 0, 0, 0})
			case "wrong-type":
				binary.NativeEndian.PutUint16(data[4:], unix.RTM_NEWQDISC)
			case "short-header":
				data = data[:15]
			case "short-message":
				data = htbTestMessage(unix.RTM_NEWTCLASS, make([]byte, 19))
			case "length-overrun":
				binary.NativeEndian.PutUint32(data, uint32(len(data)+4))
			case "trailing-byte":
				data = append(data, 0)
			case "wrong-ifindex":
				binary.NativeEndian.PutUint32(data[20:], 3)
			case "foreign-kind":
				copy(data[40:], "hfsc")
			case "wrong-parent":
				binary.NativeEndian.PutUint32(data[28:], 0x10003)
			case "foreign-handle":
				binary.NativeEndian.PutUint32(data[24:], 0x20002)
			case "duplicate-class":
				data = append(data, data...)
			case "duplicate-kind":
				data = htbTestMessage(unix.RTM_NEWTCLASS, append(data[16:], htbTestAttr(1, []byte("htb\x00"))...))
			case "missing-options":
				data = htbTestMessage(unix.RTM_NEWTCLASS, data[16:44])
			case "short-parameters":
				binary.NativeEndian.PutUint16(data[48:], 47)
			case "duplicate-parameters":
				data = htbTestMessage(unix.RTM_NEWTCLASS, append(data[16:44], htbTestAttr(2, append(data[48:], htbTestAttr(1, make([]byte, 44))...))...))
			case "unknown-configuration":
				data = htbTestMessage(unix.RTM_NEWTCLASS, append(data[16:44], htbTestAttr(2, append(data[48:], htbTestAttr(9, nil)...))...))
			case "unknown-top-attribute":
				data = htbTestMessage(unix.RTM_NEWTCLASS, append(data[16:], htbTestAttr(99, nil)...))
			case "offload":
				data = htbTestMessage(unix.RTM_NEWTCLASS, append(data[16:], htbTestAttr(12, []byte{1})...))
			case "nonzero-done":
				data = htbTestMessage(unix.NLMSG_DONE, []byte{1, 0, 0, 0})
			case "trailing-after-done":
				data = append(htbTestDone(), data...)
			case "missing-multi":
				binary.NativeEndian.PutUint16(data[6:], 0)
			case "duplicate-done":
				data = append(htbTestDone(), htbTestDone()...)
			case "datagram-budget":
				d.datagrams = maxTCClassDatagrams
			case "byte-budget":
				d.bytes = maxTCClassBytes
			case "class-budget":
				d.rows = make([]map[string]any, maxPeers)
			}
			valid := name == "valid" || name == "empty" || name == "split" || name == "wide-rate" || name == "wide-rate-padded" || name == "statistics-pads"
			if name == "split" {
				if done, err := d.consume(data, sender, groups, flags); done || err != nil {
					t.Fatal("valid multipart first frame rejected")
				}
				data = htbTestDone()
			} else if valid {
				data = append(data, htbTestDone()...)
			}
			done, err := d.consume(data, sender, groups, flags)
			if valid {
				want := 1
				if name == "empty" {
					want = 0
				}
				if err != nil || !done || len(d.rows) != want {
					t.Fatal("genuine typed response rejected", err)
				}
				if want == 1 && (d.rows[0]["handle"] != "1:2" || d.rows[0]["parent"] != "1:") {
					t.Fatal("root class normalization changed identity")
				}
			} else if err == nil || done {
				t.Fatal("foreign, partial or malformed response accepted")
			}
		})
	}
}

func TestKernelHTBNativeParametersExact(t *testing.T) {
	for _, name := range []string{"valid", "rate", "ceil", "buffer", "cbuffer", "quantum", "level", "priority", "linklayer", "overhead", "mpu"} {
		t.Run(name, func(t *testing.T) {
			_, target := kernelTarget(t)
			spec := target.Policy.Spec()
			rate := int64(8192)
			spec.SpeedKbps = &rate
			target.Policy, _ = wgpolicy.New(spec)
			raw := htbTestClass(1024000)

			p := raw[52:96]
			switch name {
			case "rate":
				binary.NativeEndian.PutUint32(p[8:], 1024001)
			case "ceil":
				binary.NativeEndian.PutUint32(p[20:], 1024001)
			case "buffer":
				binary.NativeEndian.PutUint32(p[24:], 156251)
			case "cbuffer":
				binary.NativeEndian.PutUint32(p[28:], 24416)
			case "quantum":
				binary.NativeEndian.PutUint32(p[32:], 1515)
			case "level":
				binary.NativeEndian.PutUint32(p[36:], 1)
			case "priority":
				binary.NativeEndian.PutUint32(p[40:], 1)
			case "linklayer":
				p[1] = 2
			case "overhead":
				p[2] = 1
			case "mpu":
				p[6] = 1
			}
			d := tcClassDump{ifindex: 2, sequence: 71, port: 83, handles: map[uint32]bool{}}
			_, err := d.consume(append(raw, htbTestDone()...), 0, 0, 0)
			matched := err == nil && classMatches(d.rows[0], target, 2)
			if matched != (name == "valid") {
				t.Fatal("native HTB property not checked exactly")
			}
		})
	}
}

func TestKernelFQCoDelExactKernelQuantization(t *testing.T) {
	for _, name := range []string{"valid", "requested-target", "requested-interval", "target-minus-one", "target-plus-one", "interval-minus-one", "interval-plus-one", "wrong-rate-independent"} {
		t.Run(name, func(t *testing.T) {
			m := map[string]any{"kind": "fq_codel", "parent": "1:2", "options": map[string]any{"limit": json.Number("32"), "flows": json.Number("16"), "memory_limit": json.Number("32768"), "quantum": json.Number("1514"), "target": json.Number("4999"), "interval": json.Number("99999")}}
			o := obj(m, "options")
			switch name {
			case "requested-target":
				o["target"] = json.Number("5000")
			case "requested-interval":
				o["interval"] = json.Number("100000")
			case "target-minus-one":
				o["target"] = json.Number("4998")
			case "target-plus-one":
				o["target"] = json.Number("5000")
			case "interval-minus-one":
				o["interval"] = json.Number("99998")
			case "interval-plus-one":
				o["interval"] = json.Number("100000")
			case "wrong-rate-independent":
				o["quantum"] = json.Number("1515")
			}
			if queueMatches(m, 2) != (name == "valid") {
				t.Fatal("FQ readback allowed an unproved tolerance")
			}
		})
	}
}

func TestKernelHTBRequestAndCancelledRead(t *testing.T) {
	raw, err := tcClassRequest(2, 71, 83)
	if err != nil || len(raw) != 36 || binary.NativeEndian.Uint16(raw[4:]) != unix.RTM_GETTCLASS || binary.NativeEndian.Uint32(raw[28:]) != 0x10000 {
		t.Fatal("typed request not scoped to root HTB qdisc")
	}
	for _, args := range [][3]uint32{{0, 71, 83}, {2, 0, 83}, {2, 71, 0}, {1 << 31, 71, 83}} {
		if _, e := tcClassRequest(int(args[0]), args[1], args[2]); e == nil {
			t.Fatal("invalid request accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := readTCClasses(ctx, ctx, 2); !errors.Is(e, context.Canceled) {
		t.Fatal("cancelled read reached native")
	}
}

func TestKernelHTBTicksPinnedEncoder(t *testing.T) {
	for _, name := range []string{"burst8192", "cburst8192", "minimum-rate", "fractional-usec", "zero-rate", "size-overflow", "ticks-overflow"} {
		t.Run(name, func(t *testing.T) {
			rate, size, want, valid := uint64(1024000), uint64(10240), uint32(156250), true
			switch name {
			case "cburst8192":
				size, want = 1600, 24415
			case "minimum-rate":
				rate, size, want = 125, 1600, 200000000
			case "fractional-usec":
				rate, size, want = 125125, 1600, 199801
			case "zero-rate":
				rate, valid = 0, false
			case "size-overflow":
				size, want = ^uint64(0), ^uint32(0)
			case "ticks-overflow":
				rate, size, want = 1, 1000000, ^uint32(0)
			}
			v, ok := htbBufferTicks(rate, size)
			if ok != valid || valid && v != want {
				t.Fatal("pinned Ubuntu ceil encoder changed", v)
			}
		})
	}
}

func TestKernelHTBPrivateReadHookNoClassCLI(t *testing.T) {
	for _, name := range []string{"empty", "one", "error"} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			cfg, _ := kernelTarget(t)
			d := &Driver{cfg: cfg, identity: func(context.Context) error { return nil }}
			d.classRead = func(context.Context, string) ([]map[string]any, error) {
				calls++
				if name == "error" {
					return nil, ErrVerify
				}
				if name == "one" {
					return []map[string]any{{"kind": "htb"}}, nil
				}
				return nil, nil
			}
			d.run = func(_ context.Context, r execRequest, g wgnative.MutationGuard) ([]byte, error) {
				if r.mutation || g != nil || len(r.args) < 2 || r.args[1] == "class" {
					t.Fatal("typed read attempted a CLI class read or mutation")
				}
				return []byte("[]"), nil
			}
			graph, e := d.tcRead(context.Background(), cfg.Native.Name)
			if calls != 1 || (name == "error") != (e != nil) || name == "one" && len(graph.classes) != 1 {
				t.Fatal("typed class result/error not preserved")
			}
		})
	}
}

func TestKernelHTBNativeReaderRejectsBeforeSocket(t *testing.T) {
	for _, name := range []string{"nil", "zero", "cancelled-caller", "cancelled-driver", "foreign-device", "missing-ifindex"} {
		t.Run(name, func(t *testing.T) {
			cfg, _ := kernelTarget(t)
			ctx := context.Background()
			d := &Driver{cfg: cfg, names: derive(cfg), ctx: ctx, identity: func(context.Context) error { return nil }}
			dev := cfg.Native.Name
			switch name {
			case "nil":
				d = nil
			case "zero":
				d = &Driver{}
			case "cancelled-caller":
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			case "cancelled-driver":
				c, cancel := context.WithCancel(ctx)
				cancel()
				d.ctx = c
			case "foreign-device":
				dev = "foreign0"
			case "missing-ifindex":
				dev = d.names.IFB
			}
			if rows, e := d.readNativeTCClasses(ctx, dev); e == nil || rows != nil {
				t.Fatal("invalid native read reached kernel")
			}
		})
	}
}
