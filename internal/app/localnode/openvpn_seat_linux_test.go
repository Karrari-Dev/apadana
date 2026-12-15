//go:build linux

package localnode

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"apadana.local/apadana/internal/platform/localipc"
)

func TestOpenVPNSeatBrokerKeepsDenialAndDoesNotRunInvalidRequests(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("root-owned local peer test needs root")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	socket := filepath.Join(t.TempDir(), "seat.sock")
	var calls atomic.Int32
	stop, err := listenOpenVPNSeatBroker(ctx, socket, func(args []string) int {
		calls.Add(1)
		if args[0] == "hold" {
			return 1
		}
		return 0
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	request := func(data string, want byte) {
		t.Helper()
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		ch, err := localipc.Wrap(conn, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer ch.Close()
		if err := ch.Send(ctx, []byte(data)); err != nil {
			t.Fatal(err)
		}
		got, err := ch.ReceiveBounded(ctx, 1)
		if err != nil || len(got) != 1 || got[0] != want {
			t.Fatalf("got=%v err=%v want=%d", got, err, want)
		}
	}
	request("hold\x00fixture\x0010x71x0x4", 1)
	request("drop\x00fixture\x0010x71x0x4", 0)
	request("hold\x00fixture\x00bad-token", 2)
	request("open\x00fixture\x0010x71x0x4", 2)
	if calls.Load() != 2 {
		t.Fatalf("unexpected helper calls=%d", calls.Load())
	}
	stop()
	if _, err := os.Lstat(socket); !os.IsNotExist(err) {
		t.Fatalf("socket not removed: %v", err)
	}
}
