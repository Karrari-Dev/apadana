//go:build linux

package wgipc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"syscall"
	"testing"
	"time"

	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/localipc"
	"apadana.local/apadana/internal/platform/wgnative"
)

func rpcControlChild(t *testing.T, mode string) {
	t.Helper()
	if os.Geteuid() != 65534 {
		t.Fatal("data RPC child UID")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, e := net.DialTimeout("unix", os.Getenv("APADANA_WGIPC_DATA_SOCKET"), 2*time.Second)
	if e != nil {
		t.Fatal("actual data RPC connect")
	}
	u, ok := conn.(*net.UnixConn)
	if !ok {
		t.Fatal("actual Unix data transport")
	}
	ch, e := localipc.Wrap(u, 0)
	if e != nil {
		t.Fatal("actual root peer identity")
	}
	c, e := NewClient(ctx, ch, materialNode)
	if e != nil {
		t.Fatal("actual root hello")
	}
	defer c.Close()
	if mode == "reserved-control" {
		c.state.mu.Lock()
		for i := 0; i < 60; i++ {
			id, e := newID()
			if e != nil {
				c.state.mu.Unlock()
				t.Fatal("synthetic occupancy identity")
			}
			c.state.pending[id] = make(chan frame, 1)
		}
		c.state.mu.Unlock()
	}
	epoch := c.state.epoch
	switch mode {
	case "heartbeat", "reserved-control":
		if e = c.Heartbeat(ctx, epoch); e != nil {
			t.Fatal("reserved heartbeat denied")
		}
		if _, e = c.Session(ctx); e != nil {
			t.Fatal("ACK did not publish session")
		}
	case "poison":
		if e = c.Heartbeat(ctx, epoch); e != nil {
			t.Fatal("heartbeat")
		}
		if e = c.Heartbeat(ctx, epoch+1); !errors.Is(e, wireguardexec.ErrDenied) {
			t.Fatal("wrong epoch did not poison session")
		}
		if _, e = c.Session(ctx); e == nil {
			t.Fatal("poisoned client retained admission")
		}

	case "wrong-epoch":
		if e = c.Heartbeat(ctx, epoch+1); !errors.Is(e, wireguardexec.ErrDenied) {
			t.Fatal("foreign epoch accepted")
		}
	case "removed-kind":
		if _, e = c.call(ctx, frame{Kind: "data_snapshot", Sequence: 1}); e == nil {
			t.Fatal("removed commercial command accepted")
		}
	case "shape-heartbeat":
		if _, e = c.call(ctx, frame{Kind: "heartbeat", Sequence: 1, Epoch: epoch, Limit: 1}); e == nil {
			t.Fatal("unrelated heartbeat field accepted")
		}
	default:
		t.Fatal("invalid fixed child mode")
	}

}

func TestWGIPCControlActualAuthenticatedBoundaries(t *testing.T) {
	if mode := os.Getenv("APADANA_WGIPC_DATA_CHILD"); mode != "" {
		rpcControlChild(t, mode)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: root plus actual UID-dropped data RPC required")
	}
	dir := os.Getenv("APADANA_UID_FIXTURE_EXEC_DIR")
	if !regexp.MustCompile(`^/run/apadana-go-lab-uid-[a-z0-9-]+$`).MatchString(dir) || filepath.Clean(dir) != dir {
		t.Fatal("NOT_RUN: trusted public synthetic executable directory required")
	}
	for p := dir; ; p = filepath.Dir(p) {
		info, e := os.Lstat(p)
		if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&022 != 0 {
			t.Fatal("unsafe synthetic executable ancestor")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			t.Fatal("foreign synthetic executable ancestor")
		}
		if p == "/" {
			break
		}
	}
	for _, mode := range []string{"heartbeat", "poison", "reserved-control", "wrong-epoch", "removed-kind", "shape-heartbeat"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			j, e := journal.Open(ctx, filepath.Join(t.TempDir(), "journal"), materialNode)
			if e != nil {
				t.Fatal("real RPC data journal")
			}
			defer j.Close()
			a, e := wireguardexec.NewLocalAuthority(ctx, wireguardexec.LocalAuthorityConfig{NodeID: materialNode, APIUID: 65534, Journal: j})
			if e != nil {
				t.Fatal("concrete root data authority")
			}
			m, e := NewMaterialStore(materialNode)
			if e != nil {
				t.Fatal("actual material store")
			}
			defer m.Close()
			iface := wireguardexec.OwnedInterface{ID: "44444444-4444-4444-8444-444444444444", NamespaceID: fixtureID, Native: wgnative.Interface{Name: "apdNoSuchTest", Index: 999999, PublicKey: [32]byte{17}}, Pool: netip.MustParsePrefix("10.99.0.0/24"), ServerAddress: netip.MustParseAddr("10.99.0.1")}
			if _, e := net.InterfaceByName(iface.Native.Name); e == nil {
				t.Fatal("refuse existing fixture interface")
			}
			resolver, e := wireguardexec.NewStaticResolver(materialNode, fixtureID, []wireguardexec.OwnedInterface{iface})
			if e != nil {
				t.Fatal("actual resolver")
			}
			driver, e := wgnative.New()
			if e != nil {
				t.Fatal("actual fixed native driver")
			}
			executor, e := wireguardexec.New(materialNode, j, resolver, driver, a, m)
			if e != nil {
				t.Fatal("actual executor")
			}
			defer func() { _ = a.Close(); _ = executor.Close() }()
			server, e := NewServer(materialNode, a, executor, m, j)
			if e != nil {
				t.Fatal("actual RPC server")
			}
			id, e := newID()
			if e != nil {
				t.Fatal("synthetic listener identity")
			}
			listener, e := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: "@apd-rpc-data-" + id})
			if e != nil {
				t.Fatal("actual RPC listener")
			}
			defer listener.Close()
			_ = listener.SetDeadline(time.Now().Add(10 * time.Second))
			exe, e := os.Executable()
			if e != nil {
				t.Fatal("synthetic executable")
			}
			src, e := os.Open(exe)
			if e != nil {
				t.Fatal("synthetic executable read")
			}
			defer src.Close()
			copy, e := os.CreateTemp(dir, "rpc-data-child-*")
			if e != nil {
				t.Fatal("synthetic child copy")
			}
			path := copy.Name()
			defer os.Remove(path)
			if _, e = io.Copy(copy, src); e != nil {
				_ = copy.Close()
				t.Fatal("synthetic child bytes")
			}
			if copy.Chmod(0555) != nil || copy.Close() != nil {
				t.Fatal("synthetic child metadata")
			}
			cmd := exec.CommandContext(ctx, path, "-test.run=^TestWGIPCControlActualAuthenticatedBoundaries$")
			cmd.WaitDelay = time.Second
			cmd.Env = []string{"LANG=C", "LC_ALL=C", "APADANA_WGIPC_DATA_CHILD=" + mode, "APADANA_WGIPC_DATA_SOCKET=" + listener.Addr().String()}
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
			var output bytes.Buffer
			cmd.Stdout = &output
			cmd.Stderr = &output
			if cmd.Start() != nil {
				t.Fatal("actual dropped-UID child start")
			}
			defer func() {
				if cmd.ProcessState == nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			conn, e := listener.AcceptUnix()
			if e != nil {
				t.Fatal("actual child accept")
			}
			ch, e := localipc.Wrap(conn, 65534)
			if e != nil {
				t.Fatal("actual API UID")
			}
			done := make(chan error, 1)
			go func() { done <- server.Serve(ctx, ch) }()
			if e = cmd.Wait(); e != nil {
				t.Fatalf("data RPC child assertion failure: %.2000s", output.String())
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("data RPC EOF not joined")
			}
			lease, e := a.AcquirePolicyRuntime(ctx)
			if e != nil || lease == nil {
				t.Fatal("API control/EOF revoked healthy ROOT data role")
			}
			if _, e = lease.Clock(ctx); e != nil {
				t.Fatal("ROOT policy clock")
			}
			_ = lease.Close()
			floor, e := j.ReadClockFloor(ctx)
			if e != nil || floor <= 0 {
				t.Fatal("ROOT clock high-water missing")
			}

		})
	}
}
