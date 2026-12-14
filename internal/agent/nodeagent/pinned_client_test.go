package nodeagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func cpuTime(t *testing.T) time.Duration {
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		t.Fatal(err)
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

func TestPanelCallsReuseOnePinnedConnection(t *testing.T) {
	var conns atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	pin := hex.EncodeToString(sum[:])
	calls := 200
	run := func(fresh bool) (int64, time.Duration) {
		pinnedClients.Delete(pin)
		conns.Store(0)
		start := cpuTime(t)
		for i := 0; i < calls; i++ {
			if fresh {
				pinnedClients.Delete(pin)
			}
			code, err := postCodeWithin(context.Background(), 3*time.Second, srv.URL+"/api/v1/agent/seat", "x", pin, map[string]string{"a": "b"})
			if err != nil || code != http.StatusOK {
				t.Fatalf("call %d: %d %v", i, code, err)
			}
		}
		return conns.Load(), (cpuTime(t) - start) / time.Duration(calls)
	}
	oldConns, oldCPU := run(true)
	newConns, newCPU := run(false)
	t.Logf("%d calls: a client per call opened %d connections, %v CPU per call; the shared client opened %d, %v CPU per call", calls, oldConns, oldCPU, newConns, newCPU)
	if oldConns != int64(calls) {
		t.Fatalf("control: a client per call opened %d connections", oldConns)
	}
	if newConns != 1 {
		t.Fatalf("the shared client opened %d connections", newConns)
	}
	sum[0] ^= 0xff
	if code, err := postCodeWithin(context.Background(), 3*time.Second, srv.URL, "x", hex.EncodeToString(sum[:]), nil); err == nil {
		t.Fatalf("a wrong pin was accepted (%d)", code)
	}
}
