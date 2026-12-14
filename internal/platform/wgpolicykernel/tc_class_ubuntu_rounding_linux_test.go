//go:build linux

package wgpolicykernel

import (
	"encoding/binary"
	"encoding/hex"
	"testing"

	"apadana.local/apadana/internal/domain/wgpolicy"
	"golang.org/x/sys/unix"
)

const actualUbuntuHTBWG07 = "000000000200000002000100ffffffff0000058008000100687462003400020030000100000100000000000000a00f00000100000000000000a00f005a6202005f5f0000ea0500000000000000000000480007001400010000000000000000000000000000000000180003000000000000000000000000000000000000000000180004000000000000000000000000005a6202005f5f00002c00030000000000000000000000000000000000000000000000000000000000000000000000000000000000180004000000000000000000000000005a6202005f5f0000"
const actualUbuntuHTBIFB07 = "000000000400000002000100ffffffff0000068008000100687462003400020030000100000100000000000000a00f00000100000000000000a00f005a6202005f5f0000ea0500000000000000000000480007001400010000000000000000000000000000000000180003000000000000000000000000000000000000000000180004000000000000000000000000005a6202005f5f00002c00030000000000000000000000000000000000000000000000000000000000000000000000000000000000180004000000000000000000000000005a6202005f5f0000"

func actualUbuntuHTBTarget(t *testing.T) Target {
	t.Helper()
	_, target := kernelTarget(t)
	spec := target.Policy.Spec()
	rate := int64(8192)
	spec.SpeedKbps = &rate
	var err error
	target.Policy, err = wgpolicy.New(spec)
	if err != nil {
		t.Fatal("valid raw readback target")
	}
	return target
}

func TestKernelHTBUbuntuActualClassReadback(t *testing.T) {
	for _, name := range []string{"wireguard", "ifb"} {
		t.Run(name, func(t *testing.T) {
			encoded, index := actualUbuntuHTBWG07, 2
			if name == "ifb" {
				encoded, index = actualUbuntuHTBIFB07, 4
			}
			payload, err := hex.DecodeString(encoded)
			if err != nil || len(payload) != 220 {
				t.Fatal("actual public payload changed")
			}
			d := tcClassDump{ifindex: index, sequence: 71, port: 83, handles: map[uint32]bool{}}
			done, err := d.consume(append(htbTestMessage(unix.RTM_NEWTCLASS, payload), htbTestDone()...), 0, 0, 0)
			if err != nil || !done || len(d.rows) != 1 || !classMatches(d.rows[0], actualUbuntuHTBTarget(t), 2) {
				t.Fatal("actual Ubuntu SRU HTB class rejected", err)
			}
		})
	}
}

func TestKernelHTBUbuntuCBurstExact(t *testing.T) {
	for _, name := range []string{"actual24415", "lower24414", "upper24416", "legacy24406", "zero"} {
		t.Run(name, func(t *testing.T) {
			payload, err := hex.DecodeString(actualUbuntuHTBWG07)
			if err != nil {
				t.Fatal("actual public payload")
			}
			ticks := uint32(24415)
			switch name {
			case "lower24414":
				ticks = 24414
			case "upper24416":
				ticks = 24416
			case "legacy24406":
				ticks = 24406
			case "zero":
				ticks = 0
			}

			binary.NativeEndian.PutUint32(payload[64:], ticks)
			row, _, err := decodeHTBClass(payload, 2)
			matched := err == nil && classMatches(row, actualUbuntuHTBTarget(t), 2)
			if matched != (name == "actual24415" || name == "legacy24406") {
				t.Fatal("cburst matching gained an unsupported encoder or tolerance")
			}
		})
	}
}
