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
	"reflect"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/localipc"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
)

func rpcEpochEvidenceFixture(t *testing.T, j *journal.Store) wgepoch.EpochLoss {
	t.Helper()
	c, _, _ := materialFixture(t, 1)
	d, err := wireguard.DecodePeerCommand(c)
	if err != nil {
		t.Fatal("synthetic owned metadata unavailable")
	}
	epoch := wgepoch.NativeEpoch{Version: 1, NodeID: materialNode, InterfaceID: d.Peer.InterfaceID, EpochID: "81818181-8181-4181-8181-818181818181", BootID: "82828282-8282-4282-8282-828282828282", InterfaceIndex: 7, InterfaceIdentity: [32]byte{71}}
	ctx := context.Background()
	if j.BindNativeEpoch(ctx, epoch) != nil {
		t.Fatal("synthetic empty-interface observation registration unavailable")
	}
	_ = rpcFirstUseEvidenceFixture(t, j)
	snap, err := j.ReadNativeRecovery(ctx, d.Peer.InterfaceID)
	if err != nil || snap.State != "bound" || len(snap.Resources) != 1 {
		t.Fatal("registered recovery metadata unavailable")
	}
	if _, err = j.RecordNativeEpochLoss(ctx, journal.NativeEpochLossPlan{RecoveryID: "83838383-8383-4383-8383-838383838383", InterfaceID: d.Peer.InterfaceID, OldEpochID: epoch.EpochID, CurrentBootID: "84848484-8484-4484-8484-848484848484", ExpectedDigest: snap.Digest}); err != nil {
		t.Fatal("actual journal loss transaction unavailable")
	}
	v, err := j.PendingEpochLossBatch(ctx, 4)
	if err != nil || len(v) != 1 || v[0].Resource.Command.State != "pending" || v[0].Resource.Counter.Latest.Terminal {
		t.Fatal("loss invented applied/final native facts")
	}
	return v[0]
}

func rpcEpochChild(t *testing.T, mode string) {
	t.Helper()
	if os.Geteuid() != 65534 {
		t.Fatal("epoch RPC child UID")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := net.DialTimeout("unix", os.Getenv("APADANA_WGIPC_EPOCH_SOCKET"), 2*time.Second)
	if err != nil {
		t.Fatal("actual epoch RPC connect")
	}
	u, ok := conn.(*net.UnixConn)
	if !ok {
		t.Fatal("actual Unix epoch transport")
	}
	ch, err := localipc.Wrap(u, 0)
	if err != nil {
		t.Fatal("actual ROOT peer identity")
	}
	c, err := NewClient(ctx, ch, materialNode)
	if err != nil {
		t.Fatal("actual ROOT epoch hello")
	}
	defer c.Close()
	facts, err := c.PendingNativeEpochLossBatch(ctx, 4)
	if strings.HasPrefix(mode, "foreign-") {
		if facts != nil || !errors.Is(err, ErrProtocol) {
			t.Fatal("foreign node/reply shape accepted")
		}
		return
	}
	if err != nil || len(facts) != 1 {
		t.Fatal("authenticated epoch metadata unavailable")
	}
	ev := facts[0]
	_, digest, err := wgepoch.CanonicalLoss(ev)
	if err != nil || ev.OldEpoch.NodeID != materialNode || ev.Tail != "unknown" || ev.Resource.Counter == nil || ev.Resource.Counter.Latest.Sequence != 2 || ev.Resource.Counter.Latest.UploadBytes != 120 || ev.Resource.Counter.Latest.DownloadBytes != 230 || ev.Resource.FirstObservedUnix != 1000 || ev.Resource.FirstUse == nil {
		t.Fatal("epoch delivery changed original known facts")
	}
	switch mode {
	case "delivery-ack":
		frames, err := c.PendingCounterBatch(ctx, 1)
		if err != nil || len(frames) != 1 {
			t.Fatal("old frozen counter frame unavailable")
		}
		first, err := c.PendingFirstUseBatch(ctx, 1)
		if err != nil || len(first) != 1 {
			t.Fatal("old causal first-use event unavailable")
		}
		if c.AcknowledgeNativeEpochLossBatch(ctx, [][32]byte{digest}) != nil || c.AcknowledgeNativeEpochLossBatch(ctx, [][32]byte{digest}) != nil {
			t.Fatal("exact/replayed epoch metadata ACK failed")
		}
		if again, err := c.PendingNativeEpochLossBatch(ctx, 4); err != nil || len(again) != 0 {
			t.Fatal("exact epoch ACK did not drain metadata")
		}
		if again, err := c.PendingCounterBatch(ctx, 1); err != nil || !reflect.DeepEqual(again, frames) {
			t.Fatal("epoch ACK rewrote/ACKed native counter flight")
		}
		if again, err := c.PendingFirstUseBatch(ctx, 1); err != nil || !reflect.DeepEqual(again, first) {
			t.Fatal("epoch ACK rewrote/ACKed first-use event")
		}

		if _, e := c.call(ctx, frame{Kind: "heartbeat", Sequence: 1, Epoch: c.state.epoch + 1}); !errors.Is(e, wireguardexec.ErrDenied) {
			t.Fatal("bad epoch did not fence current session")
		}
		cmd, _, key := materialFixture(t, 1)
		binding := journal.CounterBinding{Lifetime: cmd.ID, NodeID: cmd.NodeID, ResourceID: cmd.ResourceID, UserID: materialOther, Generation: cmd.Generation, Protocol: "wireguard"}
		if _, err := c.ApplyAccounted(ctx, cmd, binding, key); !errors.Is(err, wireguardexec.ErrDenied) {
			t.Fatal("epoch metadata created a native mutation permission")
		}
	case "mixed-unknown-ack":
		if c.AcknowledgeNativeEpochLossBatch(ctx, [][32]byte{digest, {19}}) == nil {
			t.Fatal("unknown mixed ACK accepted")
		}
		again, err := c.PendingNativeEpochLossBatch(ctx, 4)
		if err != nil || len(again) != 1 {
			t.Fatal("mixed ACK partially committed")
		}
		_, sum, err := wgepoch.CanonicalLoss(again[0])
		if err != nil || sum != digest {
			t.Fatal("mixed ACK changed capsule")
		}
	case "shape-epoch-pending":
		if _, err := c.call(ctx, frame{Kind: "epoch_pending", Limit: 1, Epoch: 1}); err == nil {
			t.Fatal("epoch pending accepted unrelated control epoch")
		}
	case "shape-epoch-ack":
		if _, err := c.call(ctx, frame{Kind: "epoch_ack", Digests: [][32]byte{digest}, Samples: []accounting.Sample{ev.Resource.Counter.Latest}}); err == nil {
			t.Fatal("epoch ACK accepted unrelated counter sample")
		}
	default:
		t.Fatal("invalid fixed epoch mode")
	}
}

func rpcEpochExecDirectory(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("APADANA_UID_FIXTURE_EXEC_DIR")
	if !regexp.MustCompile(`^/run/apadana-go-lab-uid-[a-z0-9-]+$`).MatchString(dir) || filepath.Clean(dir) != dir {
		t.Fatal("NOT_RUN: trusted public synthetic executable directory required")
	}
	for p := dir; ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&022 != 0 {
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
	return dir
}

func rpcEpochForeignReply(ctx context.Context, ch *localipc.Channel, mode string, expected wgepoch.EpochLoss) error {
	id, err := newID()
	if err != nil {
		return err
	}
	hello := frame{Version: 2, Kind: "hello", ID: id, Nonce: id, Node: materialNode, Epoch: 1}
	raw, err := encode(hello)
	if err != nil {
		return err
	}
	if err = ch.Send(ctx, raw); err != nil {
		clear(raw)
		return err
	}
	clear(raw)
	raw, err = ch.Receive(ctx)
	if err != nil {
		return err
	}
	request, err := decode(raw)
	clear(raw)
	if err != nil || request.Kind != "epoch_pending" {
		return ErrProtocol
	}
	reply := frame{Version: 2, Kind: "reply", ID: request.ID, Nonce: id, Code: "ok", EpochLosses: []wgepoch.EpochLoss{expected}}
	if mode == "foreign-node" {
		f := expected
		f.OldEpoch.NodeID = materialOther
		p, err := wgpolicy.Decode(expected.Resource.Policy.CanonicalPolicy)
		if err != nil {
			return err
		}
		spec := p.Spec()
		spec.NodeID = materialOther
		p, err = wgpolicy.New(spec)
		if err != nil {
			return err
		}
		proof := *expected.Resource.Policy
		proof.CanonicalPolicy = p.Canonical()
		f.Resource.Policy = &proof
		first := *expected.Resource.FirstUse
		first.NodeID = materialOther
		f.Resource.FirstUse = &first
		if _, _, err = wgepoch.CanonicalLoss(f); err != nil {
			return ErrProtocol
		}
		reply.EpochLosses = []wgepoch.EpochLoss{f}
	} else if mode == "foreign-shape" {
		reply.FirstUses = []wgpolicy.FirstUseEvidence{*expected.Resource.FirstUse}
	} else {
		return ErrProtocol
	}
	raw, err = encode(reply)
	if err != nil {
		return err
	}
	if err = ch.Send(ctx, raw); err != nil {
		clear(raw)
		return err
	}
	clear(raw)

	_, _ = ch.Receive(ctx)
	return nil
}

func TestWGEpochActualAuthenticatedBoundaries(t *testing.T) {
	if mode := os.Getenv("APADANA_WGIPC_EPOCH_CHILD"); mode != "" {
		rpcEpochChild(t, mode)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: ROOT plus actual UID-dropped epoch RPC required")
	}
	dir := rpcEpochExecDirectory(t)
	for _, mode := range []string{"delivery-ack", "mixed-unknown-ack", "shape-epoch-pending", "shape-epoch-ack", "foreign-node", "foreign-shape"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			j, err := journal.Open(ctx, filepath.Join(t.TempDir(), "journal"), materialNode)
			if err != nil {
				t.Fatal("actual epoch journal")
			}
			defer j.Close()
			expected := rpcEpochEvidenceFixture(t, j)
			beforeFrames, err := j.PendingCounterBatch(ctx, 1)
			if err != nil {
				t.Fatal("frozen original counter unavailable")
			}
			beforeFirst, err := j.PendingFirstUseBatch(ctx, 1)
			if err != nil {
				t.Fatal("original first-use unavailable")
			}
			a, err := wireguardexec.NewLocalAuthority(ctx, wireguardexec.LocalAuthorityConfig{NodeID: materialNode, APIUID: 65534, Journal: j})
			if err != nil {
				t.Fatal("concrete root authority")
			}
			m, err := NewMaterialStore(materialNode)
			if err != nil {
				t.Fatal("actual material store")
			}
			defer m.Close()
			iface := wireguardexec.OwnedInterface{ID: "44444444-4444-4444-8444-444444444444", NamespaceID: fixtureID, Native: wgnative.Interface{Name: "apdNoSuchTest", Index: 999999, PublicKey: [32]byte{17}}, Pool: netip.MustParsePrefix("10.99.0.0/24"), ServerAddress: netip.MustParseAddr("10.99.0.1")}
			if _, err := net.InterfaceByName(iface.Native.Name); err == nil {
				t.Fatal("refuse existing fixture interface")
			}
			resolver, err := wireguardexec.NewStaticResolver(materialNode, fixtureID, []wireguardexec.OwnedInterface{iface})
			if err != nil {
				t.Fatal("actual resolver")
			}
			driver, err := wgnative.New()
			if err != nil {
				t.Fatal("actual fixed native driver")
			}
			executor, err := wireguardexec.New(materialNode, j, resolver, driver, a, m)
			if err != nil {
				t.Fatal("actual executor")
			}
			defer func() { _ = a.Close(); _ = executor.Close() }()
			server, err := NewServer(materialNode, a, executor, m, j)
			if err != nil {
				t.Fatal("actual RPC server")
			}
			id, err := newID()
			if err != nil {
				t.Fatal("synthetic socket identity")
			}
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: "@apd-rpc-epoch-" + id})
			if err != nil {
				t.Fatal("actual RPC listener")
			}
			defer listener.Close()
			_ = listener.SetDeadline(time.Now().Add(10 * time.Second))
			exe, err := os.Executable()
			if err != nil {
				t.Fatal("synthetic executable")
			}
			src, err := os.Open(exe)
			if err != nil {
				t.Fatal("synthetic executable read")
			}
			defer src.Close()
			copy, err := os.CreateTemp(dir, "rpc-epoch-child-*")
			if err != nil {
				t.Fatal("synthetic executable copy")
			}
			path := copy.Name()
			defer os.Remove(path)
			if _, err = io.Copy(copy, src); err != nil {
				_ = copy.Close()
				t.Fatal("synthetic executable bytes")
			}
			if copy.Chmod(0555) != nil || copy.Close() != nil {
				t.Fatal("synthetic executable metadata")
			}
			cmd := exec.CommandContext(ctx, path, "-test.run=^TestWGEpochActualAuthenticatedBoundaries$")
			cmd.WaitDelay = time.Second
			cmd.Env = []string{"LANG=C", "LC_ALL=C", "APADANA_WGIPC_EPOCH_CHILD=" + mode, "APADANA_WGIPC_EPOCH_SOCKET=" + listener.Addr().String()}
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
			var output bytes.Buffer
			cmd.Stdout = &output
			cmd.Stderr = &output
			if cmd.Start() != nil {
				t.Fatal("actual UID-dropped child start")
			}
			defer func() {
				if cmd.ProcessState == nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			conn, err := listener.AcceptUnix()
			if err != nil {
				t.Fatal("actual UID child accept")
			}
			ch, err := localipc.Wrap(conn, 65534)
			if err != nil {
				t.Fatal("actual API UID peer")
			}
			defer ch.Close()
			done := make(chan error, 1)
			go func() {
				if strings.HasPrefix(mode, "foreign-") {
					done <- rpcEpochForeignReply(ctx, ch, mode, expected)
				} else {
					done <- server.Serve(ctx, ch)
				}
			}()
			if err = cmd.Wait(); err != nil {
				t.Fatalf("epoch RPC child assertion failure: %.2000s", output.String())
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("epoch RPC EOF not joined")
			}
			pending, err := j.PendingEpochLossBatch(ctx, 4)
			if err != nil {
				t.Fatal("durable epoch outbox unavailable")
			}
			if mode == "delivery-ack" {
				if len(pending) != 0 {
					t.Fatal("exact metadata ACK not durable")
				}
			} else {
				if len(pending) != 1 {
					t.Fatal("invalid request partially ACKed epoch")
				}
				_, want, _ := wgepoch.CanonicalLoss(expected)
				_, got, _ := wgepoch.CanonicalLoss(pending[0])
				if want != got {
					t.Fatal("capsule changed after invalid exchange")
				}
			}
			afterFrames, err := j.PendingCounterBatch(ctx, 1)
			if err != nil || !reflect.DeepEqual(beforeFrames, afterFrames) {
				t.Fatal("epoch RPC rewrote counter baseline/flight/ACK")
			}
			afterFirst, err := j.PendingFirstUseBatch(ctx, 1)
			if err != nil || !reflect.DeepEqual(beforeFirst, afterFirst) {
				t.Fatal("epoch RPC rewrote causal first-use/ACK")
			}
			total, err := j.ReadObservedTotal(ctx, expected.Resource.Counter.UserID, expected.Resource.MeterEpoch)
			if err != nil || total.UploadBytes != 20 || total.DownloadBytes != 30 {
				t.Fatal("epoch RPC changed observed consumption floor")
			}
			if lease, e := a.AcquirePolicyRuntime(ctx); e != nil || lease == nil {
				t.Fatal("healthy ROOT policy role unavailable")
			} else {
				_ = lease.Close()
			}
		})
	}
}
