package wgnative

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestEnsureManyUsesOneUpdate(t *testing.T) {
	iface, peer, psk := fixture()
	other := peer
	other.PublicKey = key(4)
	other.AddressIPv4 = netip.MustParsePrefix("10.77.0.3/32")
	sets := 0
	d := &Driver{checkIndex: func(Interface) error { return nil }, run: func(_ context.Context, args []string, _ *[32]byte, _ MutationGuard) ([]byte, error) {
		if len(args) >= 3 && args[2] == "public-key" {
			return []byte(encoded(iface.PublicKey) + "\n"), nil
		}
		return nil, ErrNative
	}, runMany: func(_ context.Context, args []string, secrets [][32]byte, guard MutationGuard) ([]byte, error) {
		sets++
		if guard == nil || guard(context.Background()) != nil || len(secrets) != 2 || len(args) < 2 || args[0] != "set" {
			return nil, ErrNative
		}
		return nil, nil
	}}
	if err := d.EnsureMany(context.Background(), iface, []Peer{peer, other}, [][32]byte{psk, key(5)}, func(context.Context) error { return nil }); err != nil || sets != 1 {
		t.Fatalf("batch update count=%d err=%v", sets, err)
	}
}

func key(n byte) [32]byte       { var k [32]byte; k[0] = n; return k }
func encoded(k [32]byte) string { return base64.StdEncoding.EncodeToString(k[:]) }
func countedKey(n int) [32]byte {
	var k [32]byte
	binary.BigEndian.PutUint32(k[:4], uint32(n))
	return k
}
func fixture() (Interface, Peer, [32]byte) {
	return Interface{Name: "apdtwg0", Index: 7, PublicKey: key(1)}, Peer{PublicKey: key(2), AddressIPv4: netip.MustParsePrefix("10.77.0.2/32")}, key(3)
}

type fakePeer struct {
	allowed   string
	psk       [32]byte
	keepalive uint16
}
type fakeNative struct {
	iface             Interface
	peers             map[[32]byte]fakePeer
	calls             int
	writes            int
	indexErr          bool
	corruptField      string
	failField         string
	postWriteWrongKey bool
	onField           func(string)
	ignoreWrite       bool
	lastArgs          []string
}

func (f *fakeNative) driver() *Driver {
	return &Driver{checkIndex: func(i Interface) error {
		if f.indexErr || i.Index != f.iface.Index {
			return ErrIdentity
		}
		return nil
	}, run: f.run}
}
func (f *fakeNative) run(ctx context.Context, args []string, secret *[32]byte, guard MutationGuard) ([]byte, error) {
	f.calls++
	if args[0] == "set" {
		if guard == nil || guard(ctx) != nil {
			return nil, ErrGuardDenied
		}
		if err := contextError(ctx); err != nil {
			return nil, err
		}
		f.writes++
		f.lastArgs = append([]string(nil), args...)
		if f.failField == "set" {
			return []byte("synthetic secret must not escape"), ErrNative
		}
		k, err := parseKey([]byte(args[3]))
		if err != nil {
			return nil, err
		}
		if !f.ignoreWrite {
			if args[4] == "remove" {
				delete(f.peers, k)
			} else {
				if secret == nil || args[4] != "preshared-key" || args[5] != "/proc/self/fd/3" || args[6] != "allowed-ips" || args[8] != "persistent-keepalive" || args[9] != "0" {
					return nil, ErrNative
				}
				f.peers[k] = fakePeer{allowed: args[7], psk: *secret}
			}
		}
		if f.postWriteWrongKey {
			f.iface.PublicKey = key(99)
		}
		return nil, nil
	}
	field := args[2]
	if f.onField != nil {
		f.onField(field)
	}
	if field == f.failField {
		return nil, ErrNative
	}
	if field == f.corruptField {
		return []byte("sensitive malformed data"), nil
	}
	if field == "public-key" {
		return []byte(encoded(f.iface.PublicKey) + "\n"), nil
	}
	var out strings.Builder
	for k, p := range f.peers {
		out.WriteString(encoded(k))
		switch field {
		case "peers":
		case "allowed-ips":
			out.WriteString("\t" + p.allowed)
		case "persistent-keepalive":
			out.WriteString(fmt.Sprintf("\t%d", p.keepalive))
		case "preshared-keys":
			if p.psk == ([32]byte{}) {
				out.WriteString("\t(none)")
			} else {
				out.WriteString("\t" + encoded(p.psk))
			}
		default:
			return nil, ErrNative
		}
		out.WriteByte('\n')
	}
	return []byte(out.String()), nil
}
func fakeFixture() (*fakeNative, Interface, Peer, [32]byte) {
	i, p, s := fixture()
	return &fakeNative{iface: i, peers: make(map[[32]byte]fakePeer)}, i, p, s
}

func TestObserveDesiredAndRemovalMetadata(t *testing.T) {
	f, i, p, s := fakeFixture()
	f.peers[p.PublicKey] = fakePeer{allowed: p.AddressIPv4.String(), psk: s}
	o, err := f.driver().Observe(context.Background(), i, p, &s)
	if err != nil || o != (Observation{Present: true, Matches: true, PeerCount: 1}) {
		t.Fatalf("observation=%+v err=%v", o, err)
	}
	o, err = f.driver().Observe(context.Background(), i, p, nil)
	if err != nil || !o.Present || o.Matches {
		t.Fatalf("remove observation=%+v err=%v", o, err)
	}
	if f.writes != 0 {
		t.Fatal("observation mutated state")
	}
}

func TestObserveDriftAndAddressOverlap(t *testing.T) {
	for _, tc := range []struct {
		name, allowed   string
		psk             [32]byte
		keep            uint16
		foreign         string
		match, conflict bool
	}{
		{"desired", "10.77.0.2/32", key(3), 0, "", true, false},
		{"wrong_psk", "10.77.0.2/32", key(9), 0, "", false, false},
		{"missing_psk", "10.77.0.2/32", [32]byte{}, 0, "", false, false},
		{"wrong_address", "10.77.0.3/32", key(3), 0, "", false, false},
		{"extra_address", "10.77.0.2/32 10.77.0.3/32", key(3), 0, "", false, false},
		{"no_address", "(none)", key(3), 0, "", false, false},
		{"keepalive", "10.77.0.2/32", key(3), 25, "", false, false},
		{"foreign_exact", "10.77.0.2/32", key(3), 0, "10.77.0.2/32", true, true},
		{"foreign_broad", "10.77.0.2/32", key(3), 0, "10.77.0.0/24", true, true},
		{"foreign_default", "10.77.0.2/32", key(3), 0, "0.0.0.0/0", true, true},
		{"foreign_ipv6", "10.77.0.2/32", key(3), 0, "::/0", true, false},
		{"foreign_nonoverlap", "10.77.0.2/32", key(3), 0, "10.78.0.0/24", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, i, p, s := fakeFixture()
			f.peers[p.PublicKey] = fakePeer{tc.allowed, tc.psk, tc.keep}
			if tc.foreign != "" {
				f.peers[key(5)] = fakePeer{allowed: tc.foreign}
			}
			o, err := f.driver().Observe(context.Background(), i, p, &s)
			if err != nil || o.Matches != tc.match || o.AddressInUse != tc.conflict {
				t.Fatalf("observation=%+v err=%v", o, err)
			}
		})
	}
}

func TestEnsureScopedNoOpAndVerify(t *testing.T) {
	f, i, p, s := fakeFixture()
	foreign := fakePeer{allowed: "10.77.0.9/32", psk: key(8), keepalive: 25}
	f.peers[key(7)] = foreign
	if err := f.driver().Ensure(context.Background(), i, p, s, allowTestMutation); err != nil {
		t.Fatal(err)
	}
	if f.writes != 1 || f.peers[key(7)] != foreign || f.peers[p.PublicKey].psk != s {
		t.Fatal("scoped state changed incorrectly")
	}
	want := []string{"set", i.Name, "peer", encoded(p.PublicKey), "preshared-key", "/proc/self/fd/3", "allowed-ips", p.AddressIPv4.String(), "persistent-keepalive", "0"}
	if !reflect.DeepEqual(f.lastArgs, want) {
		t.Fatal("unexpected scoped argv")
	}
	if strings.Contains(strings.Join(f.lastArgs, " "), encoded(s)) {
		t.Fatal("secret in argv")
	}
	if err := f.driver().Ensure(context.Background(), i, p, s, allowTestMutation); err != nil || f.writes != 1 {
		t.Fatalf("no-op writes=%d err=%v", f.writes, err)
	}
}

func TestEnsureRefusesConflictsAndCapacity(t *testing.T) {
	for _, tc := range []struct {
		name     string
		count    int
		existing bool
		foreign  string
		want     error
	}{
		{"empty", 0, false, "", nil}, {"two_hundred", 200, false, "", nil}, {"at_limit_new", maxPeers, false, "", ErrCapacity}, {"at_limit_existing", maxPeers, true, "", nil}, {"over_limit", maxPeers + 1, false, "", ErrCapacity}, {"overlap", 0, false, "10.77.0.0/24", ErrConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, i, p, s := fakeFixture()
			for n := 0; n < tc.count; n++ {
				f.peers[countedKey(n+10)] = fakePeer{allowed: fmt.Sprintf("10.80.%d.%d/32", (n+1)/256, (n+1)%256)}
			}
			if tc.existing {
				delete(f.peers, countedKey(10))
				f.peers[p.PublicKey] = fakePeer{allowed: p.AddressIPv4.String(), psk: key(99)}
			}
			if tc.foreign != "" {
				f.peers[key(250)] = fakePeer{allowed: tc.foreign}
			}
			err := f.driver().Ensure(context.Background(), i, p, s, allowTestMutation)
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v got %v", tc.want, err)
			}
			if tc.want != nil && f.writes != 0 {
				t.Fatal("refused request mutated")
			}
		})
	}
}

func TestEnsureErrorsCannotBecomeSuccess(t *testing.T) {
	for _, tc := range []struct {
		name, fail      string
		ignore, replace bool
		want            error
	}{
		{"set_failure", "set", false, false, ErrNative}, {"ignored_write", "", true, false, ErrVerify}, {"interface_replaced", "", false, true, ErrIdentity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, i, p, s := fakeFixture()
			f.failField = tc.fail
			f.ignoreWrite = tc.ignore
			f.postWriteWrongKey = tc.replace
			err := f.driver().Ensure(context.Background(), i, p, s, allowTestMutation)
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v got %v", tc.want, err)
			}
		})
	}
}

func TestRemoveScopesAndAbsentNoOp(t *testing.T) {
	f, i, p, s := fakeFixture()
	f.peers[p.PublicKey] = fakePeer{allowed: p.AddressIPv4.String(), psk: s}
	foreign := fakePeer{allowed: "10.77.0.5/32", psk: key(5)}
	f.peers[key(4)] = foreign
	if err := f.driver().Remove(context.Background(), i, p.PublicKey, allowTestMutation); err != nil {
		t.Fatal(err)
	}
	if f.writes != 1 || len(f.peers) != 1 || f.peers[key(4)] != foreign {
		t.Fatal("foreign peer modified")
	}
	if err := f.driver().Remove(context.Background(), i, p.PublicKey, allowTestMutation); err != nil || f.writes != 1 {
		t.Fatalf("absent remove mutated err=%v", err)
	}
}

func TestRemoveFailedVerification(t *testing.T) {
	f, i, p, s := fakeFixture()
	f.peers[p.PublicKey] = fakePeer{allowed: p.AddressIPv4.String(), psk: s}
	f.ignoreWrite = true
	if err := f.driver().Remove(context.Background(), i, p.PublicKey, allowTestMutation); !errors.Is(err, ErrVerify) {
		t.Fatalf("want verify error got %v", err)
	}
}

func TestInvalidInputHasNoCalls(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Interface, *Peer, *[32]byte)
	}{
		{"empty_name", func(i *Interface, p *Peer, s *[32]byte) { i.Name = "" }},
		{"long_name", func(i *Interface, p *Peer, s *[32]byte) { i.Name = strings.Repeat("a", 16) }},
		{"path_name", func(i *Interface, p *Peer, s *[32]byte) { i.Name = "../wg0" }},
		{"space_name", func(i *Interface, p *Peer, s *[32]byte) { i.Name = "wg 0" }},
		{"option_name", func(i *Interface, p *Peer, s *[32]byte) { i.Name = "--all" }},
		{"reserved_all", func(i *Interface, p *Peer, s *[32]byte) { i.Name = "all" }},
		{"reserved_interfaces", func(i *Interface, p *Peer, s *[32]byte) { i.Name = "interfaces" }},
		{"zero_index", func(i *Interface, p *Peer, s *[32]byte) { i.Index = 0 }},
		{"negative_index", func(i *Interface, p *Peer, s *[32]byte) { i.Index = -1 }},
		{"zero_server_key", func(i *Interface, p *Peer, s *[32]byte) { i.PublicKey = [32]byte{} }},
		{"zero_peer_key", func(i *Interface, p *Peer, s *[32]byte) { p.PublicKey = [32]byte{} }},
		{"server_key_as_peer", func(i *Interface, p *Peer, s *[32]byte) { p.PublicKey = i.PublicKey }},
		{"zero_address", func(i *Interface, p *Peer, s *[32]byte) { p.AddressIPv4 = netip.Prefix{} }},
		{"subnet", func(i *Interface, p *Peer, s *[32]byte) { p.AddressIPv4 = netip.MustParsePrefix("10.77.0.0/24") }},
		{"ipv6", func(i *Interface, p *Peer, s *[32]byte) { p.AddressIPv4 = netip.MustParsePrefix("2001:db8::1/128") }},
		{"multicast", func(i *Interface, p *Peer, s *[32]byte) { p.AddressIPv4 = netip.MustParsePrefix("224.0.0.1/32") }},
		{"loopback", func(i *Interface, p *Peer, s *[32]byte) { p.AddressIPv4 = netip.MustParsePrefix("127.0.0.1/32") }},
		{"zero_psk", func(i *Interface, p *Peer, s *[32]byte) { *s = [32]byte{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, i, p, s := fakeFixture()
			tc.mutate(&i, &p, &s)
			err := f.driver().Ensure(context.Background(), i, p, s, allowTestMutation)
			if !errors.Is(err, ErrInvalid) || f.calls != 0 {
				t.Fatalf("calls=%d err=%v", f.calls, err)
			}
		})
	}
}

func TestNilAndCanceledInputs(t *testing.T) {
	i, p, s := fixture()
	var d *Driver
	if err := d.Ensure(context.Background(), i, p, s, allowTestMutation); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	f, _, _, _ := fakeFixture()
	if _, err := f.driver().Observe(nil, i, p, &s); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.driver().Ensure(ctx, i, p, s, allowTestMutation); !errors.Is(err, ErrCanceled) || f.calls != 0 {
		t.Fatal("canceled request executed")
	}
	if err := f.driver().Remove(context.Background(), i, [32]byte{}, allowTestMutation); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestObserveRejectsMismatchedIdentityAndOutput(t *testing.T) {
	for _, field := range []string{"public-key", "peers", "allowed-ips", "persistent-keepalive", "preshared-keys"} {
		t.Run(field, func(t *testing.T) {
			f, i, p, s := fakeFixture()
			f.peers[p.PublicKey] = fakePeer{allowed: p.AddressIPv4.String(), psk: s}
			f.corruptField = field
			_, err := f.driver().Observe(context.Background(), i, p, &s)
			if err == nil || strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("unsafe err=%v", err)
			}
			if f.writes != 0 {
				t.Fatal("observation mutated")
			}
		})
	}
	f, i, p, s := fakeFixture()
	f.indexErr = true
	if _, err := f.driver().Observe(context.Background(), i, p, &s); !errors.Is(err, ErrIdentity) || f.calls != 0 {
		t.Fatal("index mismatch proceeded")
	}
}

func TestObservePropagatesSanitizedNativeFailures(t *testing.T) {
	for _, field := range []string{"public-key", "peers", "allowed-ips", "persistent-keepalive", "preshared-keys"} {
		t.Run(field, func(t *testing.T) {
			f, i, p, s := fakeFixture()
			f.peers[p.PublicKey] = fakePeer{allowed: p.AddressIPv4.String(), psk: s}
			f.failField = field
			if _, err := f.driver().Observe(context.Background(), i, p, &s); !errors.Is(err, ErrNative) {
				t.Fatal(err)
			}
		})
	}
}
