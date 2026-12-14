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

func rpcChild(t *testing.T) {
	if os.Geteuid() != 65534 {
		t.Fatal("RPC child did not drop privileges")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := net.DialTimeout("unix", os.Getenv("APADANA_WGIPC_TEST_SOCKET"), 2*time.Second)
	if err != nil {
		t.Fatal("RPC child connection")
	}
	u, ok := conn.(*net.UnixConn)
	if !ok {
		t.Fatal("RPC actual Unix transport")
	}
	ch, err := localipc.Wrap(u, 0)
	if err != nil {
		t.Fatal("RPC actual root peer")
	}
	c, err := NewClient(ctx, ch, materialNode)
	if err != nil {
		t.Fatal("RPC root hello")
	}
	defer c.Close()
	if c.AuthenticatedNode() != materialNode {
		t.Fatal("RPC node binding")
	}
	if f, err := c.PendingCounterBatch(ctx, 128); err != nil || len(f) != 0 {
		t.Fatal("offline read requires no mutation grant")
	}
	cmd, _, key := materialFixture(t, 1)
	binding := journal.CounterBinding{Lifetime: cmd.ID, NodeID: cmd.NodeID, ResourceID: cmd.ResourceID, UserID: cmd.ResourceID, Generation: cmd.Generation, Protocol: "wireguard"}
	if _, err := c.Session(ctx); err == nil {
		t.Fatal("session published before heartbeat ACK")
	}
	epoch := c.state.epoch
	if err := c.Heartbeat(ctx, epoch); err != nil {
		t.Fatal("actual authenticated heartbeat")
	}
	session, err := c.Session(ctx)
	if err != nil || session.NodeID() != materialNode || session.Epoch() != epoch || c.CheckSession(ctx, session) != nil {
		t.Fatal("opaque actual session")
	}

	if _, err := c.ApplyAccounted(ctx, cmd, binding, key); !errors.Is(err, wireguardexec.ErrNative) {
		t.Fatal("authenticated request did not reach real missing-interface denial")
	}
	if _, err := c.ApplyAccountedRecovery(ctx, cmd, binding, key); !errors.Is(err, wireguardexec.ErrNative) {
		t.Fatal("explicit recovery request did not reach real missing-interface denial")
	}
	if _, err := c.call(ctx, frame{Kind: "heartbeat", Sequence: 2, Epoch: epoch + 1}); !errors.Is(err, wireguardexec.ErrDenied) {
		t.Fatal("wrong epoch must poison live session")
	}
	if _, err := c.ApplyAccounted(ctx, cmd, binding, key); !errors.Is(err, wireguardexec.ErrDenied) {
		t.Fatal("invalidated grant survived")
	}
	if _, err := c.PendingCounterBatch(ctx, 1); err != nil {
		t.Fatal("invalidation disabled durable reporting")
	}
	if err := c.Heartbeat(ctx, epoch); !errors.Is(err, wireguardexec.ErrDenied) {
		t.Fatal("invalidated connection reopened")
	}

}
func TestWGIPCActualRootAndUnprivilegedClient(t *testing.T) {
	if os.Getenv("APADANA_WGIPC_TEST_CHILD") == "1" {
		rpcChild(t)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: root and actual credential-dropped RPC child required")
	}
	dir := os.Getenv("APADANA_UID_FIXTURE_EXEC_DIR")
	if !regexp.MustCompile(`^/run/apadana-go-lab-uid-[a-z0-9-]+$`).MatchString(dir) || filepath.Clean(dir) != dir {
		t.Fatal("NOT_RUN: controller-owned public synthetic executable directory required")
	}
	for p := dir; ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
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
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	j, err := journal.Open(ctx, filepath.Join(t.TempDir(), "journal"), materialNode)
	if err != nil {
		t.Fatal("RPC real private journal")
	}
	defer j.Close()
	a, err := wireguardexec.NewLocalAuthority(ctx, wireguardexec.LocalAuthorityConfig{NodeID: materialNode, APIUID: 65534, Journal: j})
	if err != nil {
		t.Fatal("RPC concrete authority")
	}
	m, err := NewMaterialStore(materialNode)
	if err != nil {
		t.Fatal("RPC material")
	}
	defer m.Close()
	iface := wireguardexec.OwnedInterface{ID: "44444444-4444-4444-8444-444444444444", NamespaceID: fixtureID, Native: wgnative.Interface{Name: "apdNoSuchTest", Index: 999999, PublicKey: [32]byte{17}}, Pool: netip.MustParsePrefix("10.99.0.0/24"), ServerAddress: netip.MustParseAddr("10.99.0.1")}
	if _, err := net.InterfaceByName(iface.Native.Name); err == nil {
		t.Fatal("fixture interface unexpectedly exists")
	}
	resolver, err := wireguardexec.NewStaticResolver(materialNode, fixtureID, []wireguardexec.OwnedInterface{iface})
	if err != nil {
		t.Fatal("RPC static resolver")
	}
	driver, err := wgnative.New()
	if err != nil {
		t.Fatal("RPC real native driver")
	}
	e, err := wireguardexec.New(materialNode, j, resolver, driver, a, m)
	if err != nil {
		t.Fatal("RPC executor")
	}
	defer func() { _ = a.Close(); _ = e.Close() }()
	s, err := NewServer(materialNode, a, e, m, j)
	if err != nil {
		t.Fatal("RPC server")
	}
	id, _ := newID()
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: "@apd-rpc-test-" + id})
	if err != nil {
		t.Fatal("RPC test listener")
	}
	defer listener.Close()
	_ = listener.SetDeadline(time.Now().Add(10 * time.Second))
	executable, err := os.Executable()
	if err != nil {
		t.Fatal("RPC executable")
	}
	src, err := os.Open(executable)
	if err != nil {
		t.Fatal("RPC test binary read")
	}
	defer src.Close()
	copy, err := os.CreateTemp(dir, "rpc-child-*")
	if err != nil {
		t.Fatal("RPC child copy")
	}
	path := copy.Name()
	defer os.Remove(path)
	if _, err = io.Copy(copy, src); err != nil {
		_ = copy.Close()
		t.Fatal("RPC child copy data")
	}
	if copy.Chmod(0555) != nil || copy.Close() != nil {
		t.Fatal("RPC child executable mode")
	}
	cmd := exec.CommandContext(ctx, path, "-test.run=^TestWGIPCActualRootAndUnprivilegedClient$")
	cmd.WaitDelay = time.Second
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "APADANA_WGIPC_TEST_CHILD=1", "APADANA_WGIPC_TEST_SOCKET=" + listener.Addr().String()}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if cmd.Start() != nil {
		t.Fatal("RPC child start failed")
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal("RPC child accept")
	}
	ch, err := localipc.Wrap(conn, 65534)
	if err != nil {
		t.Fatal("RPC actual API UID")
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ch) }()
	if err = cmd.Wait(); err != nil {
		t.Fatalf("synthetic RPC child assertions failed: %.2000s", out.String())
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("RPC server did not fence EOF and drain")
	}
	floor, err := j.ReadClockFloor(ctx)
	if err != nil || floor <= 0 {
		t.Fatal("actual ROOT safe clock not durable")
	}
}
