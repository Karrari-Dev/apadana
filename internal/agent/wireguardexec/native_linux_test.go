//go:build linux

package wireguardexec

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
)

type kernelFixture struct {
	Interface       wgnative.Interface
	Peer            wgnative.Peer
	PSK             [32]byte
	Pool            netip.Prefix
	ServerAddress   netip.Addr
	ClientNamespace string
}

func readKernelFixture() (kernelFixture, error) {
	var f kernelFixture
	path := os.Getenv("APADANA_WG_NATIVE_FIXTURE_FILE")
	if path == "" {
		return f, errors.New("native fixture not configured")
	}
	self, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return f, errors.New("cannot inspect fixture namespace")
	}
	init, err := os.Stat("/proc/1/ns/net")
	if err != nil {
		return f, errors.New("cannot inspect initial namespace")
	}
	a, aok := self.Sys().(*syscall.Stat_t)
	b, bok := init.Sys().(*syscall.Stat_t)
	if !aok || !bok || a.Dev == b.Dev && a.Ino == b.Ino {
		return f, errors.New("native tests require separate network namespace")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return f, errors.New("native fixture must be regular0600")
	}
	h, err := os.Open(path)
	if err != nil {
		return f, errors.New("cannot open private fixture")
	}
	defer h.Close()
	raw, err := io.ReadAll(io.LimitReader(h, 4097))
	if err != nil || len(raw) > 4096 {
		return f, errors.New("invalid private fixture length")
	}
	defer clear(raw)
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil {
		return kernelFixture{}, errors.New("invalid private fixture JSON")
	}
	if err := d.Decode(new(any)); !errors.Is(err, io.EOF) {
		return kernelFixture{}, errors.New("trailing fixture JSON")
	}
	if !strings.HasPrefix(f.Interface.Name, "apdt") || f.PSK == ([32]byte{}) || !f.Peer.AddressIPv4.IsValid() {
		return kernelFixture{}, errors.New("invalid native fixture identity")
	}
	if !f.Pool.IsValid() {
		f.Pool = netip.PrefixFrom(f.Peer.AddressIPv4.Addr(), 24).Masked()
	}
	if !f.ServerAddress.IsValid() {
		f.ServerAddress = f.Pool.Addr().Next()
	}
	if wireguard.ValidatePlacement(wireguard.PeerSpec{AddressIPv4: f.Peer.AddressIPv4}, f.Pool, f.ServerAddress) != nil {
		return kernelFixture{}, errors.New("invalid native fixture placement")
	}
	return f, nil
}

func requireKernelFixture(t *testing.T) kernelFixture {
	t.Helper()
	if os.Getenv("APADANA_WG_NATIVE_FIXTURE_FILE") == "" {
		t.Skip("isolated native executor fixture not configured")
	}
	f, err := readKernelFixture()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(f.PSK[:]) })
	return f
}

func kernelIntent(f kernelFixture, id, revision, generation int, operation string) command.Command {
	p := map[string]any{"kind": wireguard.PeerKind, "interface_id": ifaceID, "public_key": base64.StdEncoding.EncodeToString(f.Peer.PublicKey[:]), "address_ipv4": f.Peer.AddressIPv4.String(), "credential_revision": 1}
	if operation == "ensure" {
		p["preshared_key_ref"] = map[string]any{"id": refID, "version": 1}
	}
	body, _ := json.Marshal(p)
	return command.Command{ID: fmt.Sprintf("%08x-1111-4111-8111-111111111111", id), NodeID: node, ResourceID: resource, Generation: int64(generation), Revision: int64(revision), Operation: operation, Payload: body}
}

type kernelSecrets struct {
	psk         [32]byte
	unavailable bool
	calls       int
}

func (s *kernelSecrets) ResolvePSK(_ context.Context, c command.Command, ref wireguard.SecretRef) ([32]byte, error) {
	s.calls++
	if s.unavailable || c.NodeID != node || c.ResourceID != resource || ref.ID != refID || ref.Version != 1 {
		return [32]byte{}, ErrSecret
	}
	return s.psk, nil
}

type countedKernel struct {
	real                                       *wgnative.Driver
	observes, ensures, removes, mutationStarts int
	crashStage                                 string
	failVerifyOnce                             bool
}

func (n *countedKernel) Observe(ctx context.Context, i wgnative.Interface, p wgnative.Peer, s *[32]byte) (wgnative.Observation, error) {
	n.observes++
	if n.failVerifyOnce && n.ensures > 0 {
		n.failVerifyOnce = false
		return wgnative.Observation{}, wgnative.ErrNative
	}
	return n.real.Observe(ctx, i, p, s)
}
func (n *countedKernel) guard(g wgnative.MutationGuard) wgnative.MutationGuard {
	return func(ctx context.Context) error {
		if g == nil {
			return wgnative.ErrGuardDenied
		}
		if err := g(ctx); err != nil {
			return err
		}
		n.mutationStarts++
		return nil
	}
}
func (n *countedKernel) Ensure(ctx context.Context, i wgnative.Interface, p wgnative.Peer, s [32]byte, g wgnative.MutationGuard) error {
	n.ensures++
	if n.crashStage == "before_effect" {
		os.Exit(42)
	}
	err := n.real.Ensure(ctx, i, p, s, n.guard(g))
	if err == nil && n.crashStage == "after_effect" {
		os.Exit(42)
	}
	return err
}
func (n *countedKernel) Remove(ctx context.Context, i wgnative.Interface, k [32]byte, g wgnative.MutationGuard) error {
	n.removes++
	return n.real.Remove(ctx, i, k, n.guard(g))
}

type kernelRig struct {
	executor *Executor
	store    *journal.Store
	native   *countedKernel
	secrets  *kernelSecrets
	resolver *testResolver
	once     sync.Once
	closeErr error
}

func openKernelRig(dir string, f kernelFixture, crash string) (*kernelRig, error) {
	s, err := journal.Open(context.Background(), dir, node)
	if err != nil {
		return nil, ErrStorage
	}
	d, err := wgnative.New()
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	n := &countedKernel{real: d, crashStage: crash}
	secrets := &kernelSecrets{psk: f.PSK}
	r := &testResolver{OwnedInterface{ID: ifaceID, NamespaceID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", Native: f.Interface, Pool: f.Pool, ServerAddress: f.ServerAddress}}
	e, err := New(node, s, r, n, &testAuthority{}, secrets)
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	return &kernelRig{executor: e, store: s, native: n, secrets: secrets, resolver: r}, nil
}
func (r *kernelRig) close() error {
	r.once.Do(func() {
		if err := r.executor.Close(); err != nil {
			r.closeErr = err
		}
		if err := r.store.Close(); err != nil && r.closeErr == nil {
			r.closeErr = err
		}
		clear(r.secrets.psk[:])
	})
	return r.closeErr
}
func newKernelRig(t *testing.T, f kernelFixture, dir string) *kernelRig {
	t.Helper()
	r, err := openKernelRig(dir, f, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.close(); err != nil {
			t.Errorf("native rig close failed: %v", err)
		}
	})
	return r
}

func kernelContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	t.Cleanup(cancel)
	return ctx
}
func allowKernelCleanup(context.Context) error { return nil }

func requireKernelTargetAbsent(t *testing.T, f kernelFixture) *wgnative.Driver {
	t.Helper()
	d, err := wgnative.New()
	if err != nil {
		t.Fatal(err)
	}
	o, err := d.Observe(kernelContext(t), f.Interface, f.Peer, &f.PSK)
	if err != nil || o.Present || o.AddressInUse {
		t.Fatal("native fixture target must initially be absent and unassigned")
	}

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if err := d.Remove(ctx, f.Interface, f.Peer.PublicKey, allowKernelCleanup); err != nil {
			t.Errorf("native fixture target cleanup: %v", err)
		}
	})
	return d
}

func TestNativeExecutorLifecycleReplayAndFreshNoOp(t *testing.T) {
	f := requireKernelFixture(t)
	d := requireKernelTargetAbsent(t, f)
	r := newKernelRig(t, f, t.TempDir())
	ctx := kernelContext(t)
	c := kernelIntent(f, 101, 1, 1, "ensure")
	first, err := r.executor.Apply(ctx, caller(), c)
	if err != nil {
		t.Fatal(err)
	}
	if r.native.ensures != 1 || r.native.mutationStarts != 1 {
		t.Fatal("first ensure did not have exactly one checked mutation")
	}
	before := r.native.observes
	r.secrets.unavailable = true
	again, err := r.executor.Apply(ctx, caller(), c)
	if err != nil || !reflect.DeepEqual(again, first) || r.native.observes != before || r.native.mutationStarts != 1 || r.secrets.calls != 1 {
		t.Fatal("historical replay repeated native or secret work")
	}
	r.secrets.unavailable = false
	if _, err := r.executor.Apply(ctx, caller(), kernelIntent(f, 102, 2, 1, "ensure")); err != nil {
		t.Fatal(err)
	}
	if r.native.ensures != 1 || r.native.mutationStarts != 1 {
		t.Fatal("unchanged fresh revision caused native write")
	}
	r.secrets.unavailable = true
	if _, err := r.executor.Apply(ctx, caller(), kernelIntent(f, 103, 3, 1, "remove")); err != nil {
		t.Fatal(err)
	}
	if r.secrets.calls != 2 || r.native.removes != 1 || r.native.mutationStarts != 2 {
		t.Fatal("remove required secret or repeated mutation")
	}
	o, err := d.Observe(ctx, f.Interface, f.Peer, nil)
	if err != nil || o.Present {
		t.Fatal("native removal not verified")
	}
}

func TestNativeExecutorRetirementReuseAndOldRemoveReplay(t *testing.T) {
	f := requireKernelFixture(t)
	d := requireKernelTargetAbsent(t, f)
	r := newKernelRig(t, f, t.TempDir())
	ctx := kernelContext(t)
	oldRemove := kernelIntent(f, 112, 2, 1, "remove")
	for _, c := range []command.Command{kernelIntent(f, 111, 1, 1, "ensure"), oldRemove} {
		if _, err := r.executor.Apply(ctx, caller(), c); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.executor.Apply(ctx, caller(), kernelIntent(f, 113, 3, 1, "ensure")); !errors.Is(err, journal.ErrPeerRetired) {
		t.Fatalf("retired generation not refused: %v", err)
	}
	if _, err := r.executor.Apply(ctx, caller(), kernelIntent(f, 114, 1, 2, "ensure")); err != nil {
		t.Fatal(err)
	}
	beforeObserve, beforeStarts := r.native.observes, r.native.mutationStarts
	if _, err := r.executor.Apply(ctx, caller(), oldRemove); err != nil {
		t.Fatal(err)
	}
	if r.native.observes != beforeObserve || r.native.mutationStarts != beforeStarts {
		t.Fatal("old removal reached native after target reuse")
	}
	o, err := d.Observe(ctx, f.Interface, f.Peer, &f.PSK)
	if err != nil || !o.Present || !o.Matches {
		t.Fatal("new generation peer lost")
	}
}

func TestNativeExecutorMatchingForeignPeerIsNotAdopted(t *testing.T) {
	f := requireKernelFixture(t)
	d := requireKernelTargetAbsent(t, f)
	ctx := kernelContext(t)
	if err := d.Ensure(ctx, f.Interface, f.Peer, f.PSK, allowKernelCleanup); err != nil {
		t.Fatal(err)
	}
	r := newKernelRig(t, f, t.TempDir())
	c := kernelIntent(f, 121, 1, 1, "ensure")
	if receipt, err := r.executor.Apply(ctx, caller(), c); !errors.Is(err, ErrForeign) || receipt.CommandID != "" {
		t.Fatalf("foreign peer admitted: %v", err)
	}
	view, err := r.store.LookupPeer(ctx, c, identity(node, r.resolver.value))
	if err != nil || view.Binding != nil || view.Reservation != nil || r.native.ensures != 0 || r.native.mutationStarts != 0 {
		t.Fatal("foreign peer acquired ownership")
	}
	o, err := d.Observe(ctx, f.Interface, f.Peer, &f.PSK)
	if err != nil || !o.Present || !o.Matches {
		t.Fatal("foreign peer was changed")
	}
}

func TestNativeExecutorPendingReconcilesWithoutAnotherWrite(t *testing.T) {
	f := requireKernelFixture(t)
	_ = requireKernelTargetAbsent(t, f)
	r := newKernelRig(t, f, t.TempDir())
	ctx := kernelContext(t)
	c := kernelIntent(f, 131, 1, 1, "ensure")
	r.native.failVerifyOnce = true
	if receipt, err := r.executor.Apply(ctx, caller(), c); !errors.Is(err, ErrNative) || receipt.CommandID != "" {
		t.Fatal("failed post-effect verification completed")
	}
	view, err := r.store.LookupPeer(ctx, c, identity(node, r.resolver.value))
	if err != nil || view.Reservation == nil || !view.Reservation.NeedsReconcile || view.Reservation.Receipt != nil {
		t.Fatal("pending state not durable")
	}
	if _, err := r.executor.Apply(ctx, caller(), c); err != nil {
		t.Fatal(err)
	}
	if r.native.ensures != 1 || r.native.mutationStarts != 1 {
		t.Fatal("recovery repeated an already matching native write")
	}
}

func TestNativeExecutorInterfaceIdentityConflicts(t *testing.T) {
	for _, mode := range []string{"namespace_identity", "server_key", "ifindex"} {
		t.Run(mode, func(t *testing.T) {
			f := requireKernelFixture(t)
			_ = requireKernelTargetAbsent(t, f)
			r := newKernelRig(t, f, t.TempDir())
			ctx := kernelContext(t)
			if _, err := r.executor.Apply(ctx, caller(), kernelIntent(f, 141, 1, 1, "ensure")); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "namespace_identity":
				r.resolver.value.NamespaceID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
			case "server_key":
				r.resolver.value.Native.PublicKey[0] ^= 0x80
			case "ifindex":
				r.resolver.value.Native.Index++
			}
			before := r.native.mutationStarts
			if receipt, err := r.executor.Apply(ctx, caller(), kernelIntent(f, 142, 2, 1, "ensure")); err == nil || receipt.CommandID != "" {
				t.Fatal("changed interface identity admitted")
			}
			if r.native.mutationStarts != before {
				t.Fatal("identity conflict reached mutation")
			}
		})
	}
}

func TestNativeExecutorPreservesNeighborPeer(t *testing.T) {
	f := requireKernelFixture(t)
	d := requireKernelTargetAbsent(t, f)
	ctx := kernelContext(t)
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("cannot generate synthetic neighbor")
	}
	var neighborKey, neighborPSK [32]byte
	copy(neighborKey[:], private.PublicKey().Bytes())
	if _, err := rand.Read(neighborPSK[:]); err != nil {
		t.Fatal("cannot generate synthetic neighbor PSK")
	}
	defer clear(neighborPSK[:])
	neighbor := wgnative.Peer{PublicKey: neighborKey}
	for address, n := f.Pool.Addr().Next(), 0; n < 32 && address.IsValid() && f.Pool.Contains(address); address, n = address.Next(), n+1 {
		if address == f.ServerAddress || address == f.Peer.AddressIPv4.Addr() {
			continue
		}
		p := netip.PrefixFrom(address, 32)
		if wireguard.ValidatePlacement(wireguard.PeerSpec{AddressIPv4: p}, f.Pool, f.ServerAddress) != nil {
			continue
		}
		candidate := wgnative.Peer{PublicKey: neighborKey, AddressIPv4: p}
		o, err := d.Observe(ctx, f.Interface, candidate, &neighborPSK)
		if err == nil && !o.Present && !o.AddressInUse {
			neighbor = candidate
			break
		}
	}
	if !neighbor.AddressIPv4.IsValid() {
		t.Fatal("native fixture has no free neighbor address")
	}
	if err := d.Ensure(ctx, f.Interface, neighbor, neighborPSK, allowKernelCleanup); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if err := d.Remove(ctx, f.Interface, neighbor.PublicKey, allowKernelCleanup); err != nil {
			t.Errorf("neighbor cleanup: %v", err)
		}
	})
	r := newKernelRig(t, f, t.TempDir())
	for _, c := range []command.Command{kernelIntent(f, 151, 1, 1, "ensure"), kernelIntent(f, 152, 2, 1, "remove")} {
		if _, err := r.executor.Apply(ctx, caller(), c); err != nil {
			t.Fatal(err)
		}
	}
	o, err := d.Observe(ctx, f.Interface, neighbor, &neighborPSK)
	if err != nil || !o.Present || !o.Matches {
		t.Fatal("neighbor configuration was changed")
	}
}

func TestMain(m *testing.M) {
	for n, arg := range os.Args {
		if arg == "--apd-wg-crash-child" {
			kernelCrashChild(os.Args[n+1:])
			os.Exit(99)
		}
		if arg == "--apd-wg-transfer-client" {
			kernelTransferChild(os.Args[n+1:])
			os.Exit(99)
		}
	}
	os.Exit(m.Run())
}

func kernelCrashChild(args []string) {
	if len(args) != 2 {
		os.Exit(91)
	}
	f, err := readKernelFixture()
	if err != nil {
		os.Exit(92)
	}
	defer clear(f.PSK[:])
	r, err := openKernelRig(args[1], f, args[0])
	if err != nil {
		os.Exit(93)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if _, err := r.executor.Apply(ctx, caller(), kernelIntent(f, 161, 1, 1, "ensure")); err != nil {
		os.Exit(94)
	}
	if args[0] == "after_complete" {
		os.Exit(42)
	}
	_ = r.close()
	os.Exit(95)
}

type kernelLimitedOutput struct {
	data   []byte
	limit  int
	cancel context.CancelFunc
}

func (b *kernelLimitedOutput) Write(p []byte) (int, error) {
	if len(b.data)+len(p) > b.limit {
		b.cancel()
		return 0, errors.New("helper output limit")
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

func runKernelHelper(ctx context.Context, path string, args, env []string) ([]byte, error) {
	bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(bounded, path, args...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = 250 * time.Millisecond
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	out := &kernelLimitedOutput{limit: 4096, cancel: cancel}
	errout := &kernelLimitedOutput{limit: 4096, cancel: cancel}
	cmd.Stdout = out
	cmd.Stderr = errout
	err := cmd.Run()
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	clear(errout.data)
	return out.data, err
}

func TestNativeExecutorProcessCrashRecovery(t *testing.T) {
	for _, mode := range []string{"before_effect", "after_effect", "after_complete"} {
		t.Run(mode, func(t *testing.T) {
			f := requireKernelFixture(t)
			d := requireKernelTargetAbsent(t, f)
			dir := t.TempDir()
			ctx := kernelContext(t)
			prepared := newKernelRig(t, f, dir)
			if err := prepared.close(); err != nil {
				t.Fatal(err)
			}
			binary, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			out, err := runKernelHelper(ctx, binary, []string{"-test.run=^$", "--", "--apd-wg-crash-child", mode, dir}, []string{"LANG=C", "LC_ALL=C", "APADANA_WG_NATIVE_FIXTURE_FILE=" + os.Getenv("APADANA_WG_NATIVE_FIXTURE_FILE")})
			clear(out)
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 42 {
				t.Fatal("native crash helper did not exit at the requested durable boundary")
			}
			r := newKernelRig(t, f, dir)
			c := kernelIntent(f, 161, 1, 1, "ensure")
			view, err := r.store.LookupPeer(ctx, c, identity(node, r.resolver.value))
			if err != nil || view.Reservation == nil {
				t.Fatal("crash lost durable reservation")
			}
			complete := view.Reservation.Receipt != nil
			if complete != (mode == "after_complete") || !complete && !view.Reservation.NeedsReconcile {
				t.Fatal("crash recovery state incorrect")
			}
			o, err := d.Observe(ctx, f.Interface, f.Peer, &f.PSK)
			if err != nil || o.Present != (mode != "before_effect") {
				t.Fatal("native effect does not match crash boundary")
			}
			receipt, err := r.executor.Apply(ctx, caller(), c)
			if err != nil || receipt.CommandID != c.ID {
				t.Fatal("crashed command did not recover")
			}
			wantWrites := 0
			if mode == "before_effect" {
				wantWrites = 1
			}
			if r.native.mutationStarts != wantWrites || r.native.ensures != wantWrites {
				t.Fatal("recovery repeated or omitted native effect")
			}
			if mode == "after_complete" && r.native.observes != 0 {
				t.Fatal("completed crash replay reobserved native state")
			}
			o, err = d.Observe(ctx, f.Interface, f.Peer, &f.PSK)
			if err != nil || !o.Present || !o.Matches {
				t.Fatal("recovered peer not verified")
			}
		})
	}
}

const kernelTransferSize int64 = 10 << 20

type kernelPattern struct {
	position, remaining int64
	seed                byte
}

func (p *kernelPattern) Read(b []byte) (int, error) {
	if p.remaining == 0 {
		return 0, io.EOF
	}
	n := len(b)
	if int64(n) > p.remaining {
		n = int(p.remaining)
	}
	for i := 0; i < n; i++ {
		b[i] = byte((p.position+int64(i))*31 + int64(p.seed))
	}
	p.position += int64(n)
	p.remaining -= int64(n)
	return n, nil
}
func kernelPatternHash(seed byte) string {
	h := sha256.New()
	_, _ = io.Copy(h, &kernelPattern{remaining: kernelTransferSize, seed: seed})
	return fmt.Sprintf("%x", h.Sum(nil))
}

type kernelTransferResult struct {
	Sent, Received               int64
	UploadSHA256, DownloadSHA256 string
}

func kernelTransferChild(args []string) {
	if len(args) != 1 {
		os.Exit(81)
	}
	c, err := net.DialTimeout("tcp4", args[0], 15*time.Second)
	if err != nil {
		os.Exit(82)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(25 * time.Second))
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		os.Exit(83)
	}
	sent, err := io.CopyN(c, &kernelPattern{remaining: kernelTransferSize, seed: 7}, kernelTransferSize)
	if err != nil || sent != kernelTransferSize {
		os.Exit(84)
	}
	if tcp.CloseWrite() != nil {
		os.Exit(85)
	}
	h := sha256.New()
	received, err := io.CopyN(h, c, kernelTransferSize)
	if err != nil || received != kernelTransferSize {
		os.Exit(86)
	}
	var extra [1]byte
	if n, err := c.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		os.Exit(87)
	}
	download := fmt.Sprintf("%x", h.Sum(nil))
	if download != kernelPatternHash(19) {
		os.Exit(88)
	}
	_ = json.NewEncoder(os.Stdout).Encode(kernelTransferResult{sent, received, kernelPatternHash(7), download})
	os.Exit(0)
}

func kernelNativeFields(ctx context.Context, f kernelFixture, field string) ([]byte, error) {
	if field != "transfer" && field != "latest-handshakes" {
		return nil, errors.New("unsupported test observation")
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := runKernelHelper(bounded, "/usr/bin/wg", []string{"show", f.Interface.Name, field}, []string{"LANG=C", "LC_ALL=C"})
	if err != nil {
		clear(out)
		return nil, errors.New("native counter observation failed")
	}
	return out, nil
}
func kernelCounter(ctx context.Context, f kernelFixture) (uint64, uint64, error) {
	raw, err := kernelNativeFields(ctx, f, "transfer")
	if err != nil {
		return 0, 0, err
	}
	defer clear(raw)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		parts := strings.Fields(line)
		if len(parts) != 3 {
			return 0, 0, errors.New("invalid counter shape")
		}
		if parts[0] != base64.StdEncoding.EncodeToString(f.Peer.PublicKey[:]) {
			continue
		}
		rx, erx := strconv.ParseUint(parts[1], 10, 64)
		tx, etx := strconv.ParseUint(parts[2], 10, 64)
		if erx != nil || etx != nil {
			return 0, 0, errors.New("invalid counter bytes")
		}
		return rx, tx, nil
	}
	return 0, 0, errors.New("target native counter missing")
}

func TestNativeExecutorHandshakeAndTenMiBEachDirection(t *testing.T) {
	f := requireKernelFixture(t)
	if f.ClientNamespace == "" {
		t.Skip("separate synthetic client namespace not configured")
	}
	if !strings.HasPrefix(f.ClientNamespace, "apdgo-") || len(f.ClientNamespace) > 32 {
		t.Fatal("invalid synthetic client namespace")
	}
	for _, c := range f.ClientNamespace {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			t.Fatal("invalid synthetic client namespace")
		}
	}
	_ = requireKernelTargetAbsent(t, f)
	r := newKernelRig(t, f, t.TempDir())
	ctx := kernelContext(t)
	if _, err := r.executor.Apply(ctx, caller(), kernelIntent(f, 171, 1, 1, "ensure")); err != nil {
		t.Fatal(err)
	}
	beforeRX, beforeTX, err := kernelCounter(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IP(f.ServerAddress.AsSlice())})
	if err != nil {
		t.Fatal("cannot listen on isolated server address")
	}
	defer listener.Close()
	_ = listener.SetDeadline(time.Now().Add(30 * time.Second))
	type serverResult struct {
		upload, download string
		received, sent   int64
		err              error
	}
	done := make(chan serverResult, 1)
	go func() {
		var result serverResult
		c, err := listener.AcceptTCP()
		if err != nil {
			result.err = errors.New("isolated accept failed")
			done <- result
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(25 * time.Second))
		h := sha256.New()
		result.received, result.err = io.CopyN(h, c, kernelTransferSize)
		if result.err == nil {
			var extra [1]byte
			if n, err := c.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
				result.err = errors.New("unexpected client transfer length")
			}
		}
		result.upload = fmt.Sprintf("%x", h.Sum(nil))
		if result.err == nil && result.upload != kernelPatternHash(7) {
			result.err = errors.New("upload checksum mismatch")
		}
		if result.err == nil {
			result.sent, result.err = io.CopyN(c, &kernelPattern{remaining: kernelTransferSize, seed: 19}, kernelTransferSize)
			result.download = kernelPatternHash(19)
			_ = c.CloseWrite()
		}
		done <- result
	}()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out, clientErr := runKernelHelper(ctx, "/usr/sbin/ip", []string{"netns", "exec", f.ClientNamespace, binary, "-test.run=^$", "--", "--apd-wg-transfer-client", listener.Addr().String()}, []string{"LANG=C", "LC_ALL=C"})
	defer clear(out)
	if clientErr != nil {
		_ = listener.Close()
	}
	var result serverResult
	select {
	case result = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("isolated transfer did not finish")
	}
	if clientErr != nil || result.err != nil {
		t.Fatal("isolated TCP transfer failed")
	}
	var client kernelTransferResult
	if json.Unmarshal(out, &client) != nil || client.Sent != kernelTransferSize || client.Received != kernelTransferSize || result.sent != kernelTransferSize || result.received != kernelTransferSize || client.UploadSHA256 != result.upload || client.DownloadSHA256 != result.download {
		t.Fatal("transfer bytes or checksum mismatch")
	}
	afterRX, afterTX, err := kernelCounter(ctx, f)
	if err != nil || afterRX < beforeRX || afterTX < beforeTX || afterRX-beforeRX < uint64(kernelTransferSize) || afterTX-beforeTX < uint64(kernelTransferSize) {
		t.Fatal("native counter directions not verified")
	}
	raw, err := kernelNativeFields(ctx, f, "latest-handshakes")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	handshake := int64(0)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		parts := strings.Fields(line)
		if len(parts) == 2 && parts[0] == base64.StdEncoding.EncodeToString(f.Peer.PublicKey[:]) {
			handshake, _ = strconv.ParseInt(parts[1], 10, 64)
		}
	}
	if handshake <= 0 {
		t.Fatal("real WireGuard handshake missing")
	}
	driver, err := wgnative.New()
	if err != nil {
		t.Fatal("cannot initialize counter reader")
	}
	counters, err := driver.ReadCounters(ctx, f.Interface)
	if err != nil {
		t.Fatal("typed native counter snapshot failed")
	}
	found := false
	for _, counter := range counters {
		if counter.PublicKey == f.Peer.PublicKey {
			found = true
			if counter.ReceiveBytes < afterRX || counter.TransmitBytes < afterTX || counter.LastHandshake.Unix() != handshake {
				t.Fatal("typed counter direction or handshake mismatch")
			}
		}
	}
	if !found {
		t.Fatal("typed native snapshot omitted connected peer")
	}
	t.Logf("application_upload_bytes=%d application_download_bytes=%d upload_sha256=%s download_sha256=%s native_server_rx_delta=%d native_server_tx_delta=%d handshake_unix=%d", result.received, result.sent, result.upload, result.download, afterRX-beforeRX, afterTX-beforeTX, handshake)
}
