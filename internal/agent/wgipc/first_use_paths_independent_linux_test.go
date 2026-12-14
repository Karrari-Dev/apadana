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
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/localipc"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
)

func rpcFirstUseEvidenceFixture(t *testing.T, j *journal.Store) wgpolicy.FirstUseEvidence {
	t.Helper()
	c, _, _ := materialFixture(t, 1)
	old, e := wireguard.DecodePeerCommand(c)
	if e != nil {
		t.Fatal("closed synthetic peer unavailable")
	}
	spec := wgpolicy.Spec{Version: 1, NodeID: materialNode, UserID: materialOther, ResourceID: c.ResourceID, Generation: 1, Revision: 1, Lifetime: c.ID, MeterEpoch: "66666666-6666-4666-8666-666666666666", ConnectionMode: "strict", ExpiryMode: "first_connection", FirstObservedDays: 1}
	policy, e := wgpolicy.New(spec)
	if e != nil {
		t.Fatal("closed synthetic policy unavailable")
	}
	c.Payload = nil
	d, e := wireguard.NewPeerCommandV2(c, old.Peer, "peer", policy)
	if e != nil {
		t.Fatal("registered V2 input unavailable")
	}
	ctx := context.Background()
	stamp := [32]byte{71}
	if _, e = j.ReservePeer(ctx, d.Envelope, stamp); e != nil {
		t.Fatal("pending ownership unavailable")
	}
	binding := journal.CounterBinding{NodeID: materialNode, UserID: spec.UserID, ResourceID: spec.ResourceID, Generation: 1, Lifetime: c.ID, Protocol: "wireguard"}
	if j.RegisterCounter(ctx, binding, accounting.Sample{Lifetime: c.ID, Sequence: 1, UploadBytes: 100, DownloadBytes: 200}) != nil || j.BindCounterCommand(ctx, d.Envelope, stamp, binding) != nil {
		t.Fatal("original registered baseline unavailable")
	}
	if _, e = j.RegisterPolicy(ctx, d.Envelope, stamp, binding, policy); e != nil {
		t.Fatal("exact registered policy unavailable")
	}
	if j.RecordCounterBatchObserved(ctx, []journal.CounterPoint{{Lifetime: c.ID, UploadBytes: 120, DownloadBytes: 230}}, 1000) != nil {
		t.Fatal("atomic causal observation unavailable")
	}
	if v, e := j.PendingCounterBatch(ctx, 1); e != nil || len(v) != 1 {
		t.Fatal("independent frozen counter flight unavailable")
	}
	v, e := j.PendingFirstUseBatch(ctx, 32)
	if e != nil || len(v) != 1 {
		t.Fatal("actual independent causal event unavailable")
	}
	return v[0]
}

func rpcFirstUseChild(t *testing.T, mode string) {
	t.Helper()
	if os.Geteuid() != 65534 {
		t.Fatal("first-use RPC child UID")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, e := net.DialTimeout("unix", os.Getenv("APADANA_WGIPC_FIRST_SOCKET"), 2*time.Second)
	if e != nil {
		t.Fatal("actual first-use RPC connect")
	}
	u, ok := conn.(*net.UnixConn)
	if !ok {
		t.Fatal("actual Unix first-use transport")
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
	first, e := c.PendingFirstUseBatch(ctx, 32)
	if e != nil || len(first) != 1 {
		t.Fatal("authenticated first-use delivery unavailable")
	}
	ev := first[0]
	_, digest, e := wgpolicy.CanonicalFirstUse(ev)
	if e != nil || ev.NodeID != materialNode || ev.ObservedUnix != 1000 || ev.Sample.Sequence != 2 || ev.Sample.UploadBytes != 120 || ev.Sample.DownloadBytes != 230 {
		t.Fatal("first-use delivery changed causal metadata")
	}
	switch mode {
	case "delivery-ack":
		frames, e := c.PendingCounterBatch(ctx, 1)
		if e != nil || len(frames) != 1 || c.AcknowledgeCounterBatch(ctx, []accounting.Sample{frames[0].Sample}) != nil {
			t.Fatal("independent counter ACK unavailable")
		}
		copy, e := c.PendingFirstUseBatch(ctx, 32)
		if e != nil || len(copy) != 1 || copy[0] != ev {
			t.Fatal("counter ACK erased first-use event")
		}
		if c.AcknowledgeFirstUseBatch(ctx, [][32]byte{digest}) != nil || c.AcknowledgeFirstUseBatch(ctx, [][32]byte{digest}) != nil {
			t.Fatal("exact/lost first-use ACK failed")
		}
		if copy, e := c.PendingFirstUseBatch(ctx, 32); e != nil || len(copy) != 0 {
			t.Fatal("first-use ACK did not drain exact event")
		}

		if _, e := c.call(ctx, frame{Kind: "heartbeat", Sequence: 1, Epoch: c.state.epoch + 1}); !errors.Is(e, wireguardexec.ErrDenied) {
			t.Fatal("bad epoch did not fence current session")
		}
		cmd, _, key := materialFixture(t, 1)
		binding := journal.CounterBinding{Lifetime: cmd.ID, NodeID: cmd.NodeID, ResourceID: cmd.ResourceID, UserID: materialOther, Generation: cmd.Generation, Protocol: "wireguard"}
		if _, e := c.ApplyAccounted(ctx, cmd, binding, key); !errors.Is(e, wireguardexec.ErrDenied) {
			t.Fatal("first-use metadata granted native mutation")
		}
	case "mixed-unknown-ack":
		if c.AcknowledgeFirstUseBatch(ctx, [][32]byte{digest, {7}}) == nil {
			t.Fatal("mixed unknown ACK accepted")
		}
		if again, e := c.PendingFirstUseBatch(ctx, 32); e != nil || len(again) != 1 || again[0] != ev {
			t.Fatal("mixed ACK partially committed")
		}
	case "shape-first-pending":
		if _, e := c.call(ctx, frame{Kind: "first_pending", Limit: 1, Epoch: 1}); e == nil {
			t.Fatal("first pending accepted unrelated epoch")
		}
	case "shape-first-ack":
		if _, e := c.call(ctx, frame{Kind: "first_ack", Digests: [][32]byte{digest}, Samples: []accounting.Sample{ev.Sample}}); e == nil {
			t.Fatal("first ACK accepted unrelated counter sample")
		}
	default:
		t.Fatal("invalid fixed first-use mode")
	}
}

func TestWGIPCFirstUseActualAuthenticatedBoundaries(t *testing.T) {
	if mode := os.Getenv("APADANA_WGIPC_FIRST_CHILD"); mode != "" {
		rpcFirstUseChild(t, mode)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: root plus actual UID-dropped first-use RPC required")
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
	for _, mode := range []string{"delivery-ack", "mixed-unknown-ack", "shape-first-pending", "shape-first-ack"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			j, e := journal.Open(ctx, filepath.Join(t.TempDir(), "journal"), materialNode)
			if e != nil {
				t.Fatal("real RPC data journal")
			}
			defer j.Close()
			expected := rpcFirstUseEvidenceFixture(t, j)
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
			listener, e := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: "@apd-rpc-first-" + id})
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
			copy, e := os.CreateTemp(dir, "rpc-first-child-*")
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
			cmd := exec.CommandContext(ctx, path, "-test.run=^TestWGIPCFirstUseActualAuthenticatedBoundaries$")
			cmd.WaitDelay = time.Second
			cmd.Env = []string{"LANG=C", "LC_ALL=C", "APADANA_WGIPC_FIRST_CHILD=" + mode, "APADANA_WGIPC_FIRST_SOCKET=" + listener.Addr().String()}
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
			pending, e := j.PendingFirstUseBatch(ctx, 32)
			if e != nil {
				t.Fatal("actual durable first-use outbox unavailable after RPC")
			}
			if mode == "delivery-ack" {
				if len(pending) != 0 {
					t.Fatal("exact authenticated ACK was not durable")
				}
			} else if len(pending) != 1 || pending[0] != expected {
				t.Fatal("bad ACK or unrelated frame partially changed causal outbox")
			}
			state, e := j.ReadPolicy(ctx, expected.ResourceID, expected.Generation)
			total, te := j.ReadObservedTotal(ctx, expected.UserID, expected.MeterEpoch)
			if e != nil || te != nil || state.FirstObservedUnix != 1000 || total.UploadBytes != 20 || total.DownloadBytes != 30 {
				t.Fatal("RPC/ACK rewrote first-use time or native cumulative baseline")
			}
			if lease, e := a.AcquirePolicyRuntime(ctx); e != nil || lease == nil {
				t.Fatal("healthy ROOT policy role unavailable")
			} else {
				_ = lease.Close()
			}
		})
	}
}
