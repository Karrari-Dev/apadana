//go:build linux

package nftmeta

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func capturedTable(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/jammy-native.txt")
	if err != nil {
		t.Fatal("actual nft1.0.2 public fixture")
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	b, err := hex.DecodeString(strings.TrimSpace(lines[len(lines)-1]))
	if err != nil {
		t.Fatal("actual NFT_MSG_NEWTABLE fixture")
	}
	return b
}

func TestActualJammyTableOwnershipStrict(t *testing.T) {
	for _, mode := range []string{"actual", "wrong-family", "wrong-name", "wrong-handle", "wrong-sequence", "wrong-port", "foreign-sender", "multicast", "truncated", "dormant", "userdata-type", "userdata-length", "missing-nul", "duplicate-name", "unknown-attribute"} {
		t.Run(mode, func(t *testing.T) {
			b := capturedTable(t)
			family, name, handle := byte(1), "apd_0090fe853cdb5bfb", uint64(3)
			sequence, port := uint32(1), binary.NativeEndian.Uint32(b[12:])
			sender, groups, flags := uint32(0), uint32(0), 0
			switch mode {
			case "wrong-family":
				family = 2
			case "wrong-name":
				name = "foreign"
			case "wrong-handle":
				handle++
			case "wrong-sequence":
				sequence++
			case "wrong-port":
				port++
			case "foreign-sender":
				sender = 1
			case "multicast":
				groups = 1
			case "truncated":
				flags = unix.MSG_TRUNC
			}
			for offset := 20; offset < len(b); {
				n, kind := int(binary.NativeEndian.Uint16(b[offset:])), binary.NativeEndian.Uint16(b[offset+2:])
				if mode == "dormant" && kind == 2 {
					binary.BigEndian.PutUint32(b[offset+4:], 1)
				}
				if kind == 6 {
					switch mode {
					case "userdata-type":
						b[offset+4] = 1
					case "userdata-length":
						b[offset+5]--
					case "missing-nul":
						b[offset+n-1] = 'x'
					case "duplicate-name":
						binary.NativeEndian.PutUint16(b[offset+2:], 1)
					case "unknown-attribute":
						binary.NativeEndian.PutUint16(b[offset+2:], 7)
					}
				}
				offset += (n + 3) &^ 3
			}
			comment, err := decodeTable(b, family, name, handle, sequence, port, sender, groups, flags)
			if mode == "actual" {
				if err != nil || comment != "apadana:88888888-8888-4888-8888-888888888888" {
					t.Fatal("actual native table ownership rejected", err)
				}
			} else if err == nil || comment != "" {
				t.Fatal("unverified table ownership escaped")
			}
		})
	}
}

func TestTableCommentInvalidOrCancelledBeforeSocket(t *testing.T) {
	for _, v := range []struct {
		family, name string
		handle       uint64
	}{{"bridge", "owned", 1}, {"ip", "owned;delete", 1}, {"ip", "1owned", 1}, {"inet", "owned", 0}} {
		if _, err := TableComment(context.Background(), v.family, v.name, v.handle); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid request reached native socket")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := TableComment(ctx, "ip", "owned", 1); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled ownership read reached native socket")
	}
	r := tableRequest(2, "owned", 7, 9)
	if binary.NativeEndian.Uint16(r[4:]) != nftGetTable || binary.NativeEndian.Uint16(r[6:]) != unix.NLM_F_REQUEST || r[16] != 2 {
		t.Fatal("ownership API gained dump or mutation capability")
	}
}
