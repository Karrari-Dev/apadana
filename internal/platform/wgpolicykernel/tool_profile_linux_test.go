//go:build linux

package wgpolicykernel

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func executableFixture() []byte {
	b := make([]byte, 128)
	copy(b, "\x7fELF")
	b[4], b[5], b[6] = 2, 1, 1
	binary.LittleEndian.PutUint16(b[16:], 2)
	binary.LittleEndian.PutUint16(b[18:], 62)
	binary.LittleEndian.PutUint32(b[20:], 1)
	binary.LittleEndian.PutUint64(b[24:], 0x400000)
	binary.LittleEndian.PutUint64(b[32:], 64)
	binary.LittleEndian.PutUint16(b[52:], 64)
	binary.LittleEndian.PutUint16(b[54:], 56)
	binary.LittleEndian.PutUint16(b[56:], 1)
	binary.LittleEndian.PutUint32(b[64:], 1)
	binary.LittleEndian.PutUint32(b[68:], 5)
	binary.LittleEndian.PutUint64(b[96:], 128)
	binary.LittleEndian.PutUint64(b[104:], 128)
	return b
}

func TestTrustedToolExecutableShape(t *testing.T) {
	for _, mode := range []string{"amd64", "pie", "script", "foreign-machine", "32-bit", "big-endian", "shared-data-only", "write-executable", "truncated"} {
		t.Run(mode, func(t *testing.T) {
			b := executableFixture()
			switch mode {
			case "pie":
				binary.LittleEndian.PutUint16(b[16:], 3)
			case "script":
				b = []byte("#!/bin/sh\necho version\n")
			case "foreign-machine":
				binary.LittleEndian.PutUint16(b[18:], 183)
			case "32-bit":
				b[4] = 1
			case "big-endian":
				b[5] = 2
			case "shared-data-only":
				binary.LittleEndian.PutUint32(b[68:], 4)
			case "write-executable":
				binary.LittleEndian.PutUint32(b[68:], 7)
			case "truncated":
				b = b[:63]
			}
			if executableELF(bytes.NewReader(b)) != (mode == "amd64" || mode == "pie") {
				t.Fatal("unqualified executable shape accepted")
			}
		})
	}
}

func TestPSchedProfileExact(t *testing.T) {
	for _, raw := range []string{"000003e8 00000040 000f4240 3b9aca00\n", "000003e8 00000041 000f4240 3b9aca00", "000003e8 00000040 000f4240", "000003e8 00000040 000f4240 3b9aca00 extra", ""} {
		if supportedPSched([]byte(raw)) != (raw == "000003e8 00000040 000f4240 3b9aca00\n") {
			t.Fatal("unknown psched clock profile accepted")
		}
	}
}
