//go:build linux

package openvpn

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

const slotsCN = "6f13045a-bb0e-4c7f-bc3b-7c7bcb4f015d"

func fakeManagement(t *testing.T, dir string) *atomic.Int64 {
	t.Helper()
	ln, err := net.Listen("unix", filepath.Join(dir, "mgmt.sock"))
	if err != nil {
		t.Fatal("listen")
	}
	t.Cleanup(func() { _ = ln.Close() })
	var calls atomic.Int64
	body := "TITLE,OpenVPN\nHEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID,Data Channel Cipher\nCLIENT_LIST," + slotsCN + ",203.0.113.10:5555,10.71.0.5,,100,200,2026-12-08 10:00:00,1765188000,UNDEF,7,0,AES-256-GCM\nEND\n"
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			calls.Add(1)
			_, _ = bufio.NewReader(conn).ReadString('\n')
			_, _ = conn.Write([]byte(body))
			_ = conn.Close()
		}
	}()
	return &calls
}

func TestStaleSlotsOfEndedSessionsAreRemoved(t *testing.T) {
	dir := t.TempDir()
	fakeManagement(t, dir)
	r := &Running{log: filepath.Join(dir, "service.log")}
	live := filepath.Join(dir, "live", slotsCN)
	if os.MkdirAll(live, 0700) != nil {
		t.Fatal("fixture")
	}
	old := time.Now().Add(-time.Minute)
	for _, ip := range []string{"10.71.0.5", "10.71.0.9", "10.71.1.79"} {
		path := filepath.Join(live, ip)
		if os.WriteFile(path, []byte(ip+"\n"), 0600) != nil || os.Chtimes(path, old, old) != nil {
			t.Fatal("fixture")
		}
	}
	if os.WriteFile(filepath.Join(live, "10.71.0.12"), []byte("10.71.0.12\n"), 0600) != nil {
		t.Fatal("fixture")
	}
	if err := r.reconcileSlots(slotsCN); err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]bool{"10.71.0.5": true, "10.71.0.9": false, "10.71.1.79": false, "10.71.0.12": true} {
		_, err := os.Stat(filepath.Join(live, ip))
		if (err == nil) != want {
			t.Fatalf("slot %s kept=%v", ip, err == nil)
		}
	}
	if err := r.reconcileSlots("82daf146-6d25-4ebe-98cb-dbc1b1a5bfb9"); err != nil {
		t.Fatal("a user without slots")
	}
}

func TestStatusIsReadOncePerSecondAndAgainAfterAKill(t *testing.T) {
	dir := t.TempDir()
	calls := fakeManagement(t, dir)
	r := &Running{log: filepath.Join(dir, "service.log")}
	for i := 0; i < 5; i++ {
		if _, err := r.readClientUsages(slotsCN); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("status read %d times", calls.Load())
	}
	r.forgetStatus()
	if _, err := r.Sessions(); err != nil || calls.Load() != 2 {
		t.Fatal("status was not read again after it was dropped")
	}
}
