package wireguardexec

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"apadana.local/apadana/internal/platform/wgnative"
)

const staticNamespace = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"

func staticFixture(n int) OwnedInterface {
	return OwnedInterface{ID: fmt.Sprintf("eeeeeeee-eeee-4eee-8eee-%012d", n+1), NamespaceID: staticNamespace,
		Native: wgnative.Interface{Name: fmt.Sprintf("apdt%d", n), Index: n + 1, PublicKey: [32]byte{byte(n + 1)}},
		Pool:   netip.MustParsePrefix(fmt.Sprintf("10.%d.0.0/24", n)), ServerAddress: netip.MustParseAddr(fmt.Sprintf("10.%d.0.1", n))}
}

func TestStaticResolverExactCopiedMapping(t *testing.T) {
	input := []OwnedInterface{staticFixture(0), staticFixture(1)}
	want := append([]OwnedInterface(nil), input...)
	r, err := NewStaticResolver(node, staticNamespace, input)
	if err != nil || r == nil {
		t.Fatal("valid trusted config rejected")
	}
	for i := range input {
		input[i] = staticFixture(i + 10)
	}
	for _, expected := range want {
		got, err := r.Resolve(context.Background(), node, expected.ID)
		if err != nil || got != expected {
			t.Fatal("trusted configuration was aliased, omitted, or mapped to a different interface")
		}
		got.Native.PublicKey[0] ^= 0xff
		got.Native.Index++
		got.Pool = netip.MustParsePrefix("192.0.2.0/24")
		got.ID, got.NamespaceID, got.Native.Name = "caller mutation", "caller mutation", "caller mutation"
		again, err := r.Resolve(context.Background(), node, expected.ID)
		if err != nil || again != expected {
			t.Fatal("returned configuration aliases resolver state")
		}
	}
}

func TestStaticResolverRejectsMalformedConfiguration(t *testing.T) {
	for name, edit := range map[string]func(*OwnedInterface){
		"logical_id":         func(i *OwnedInterface) { i.ID = "bad" },
		"zero_logical_id":    func(i *OwnedInterface) { i.ID = "00000000-0000-0000-0000-000000000000" },
		"uppercase_id":       func(i *OwnedInterface) { i.ID = strings.ToUpper(i.ID) },
		"namespace_mismatch": func(i *OwnedInterface) { i.NamespaceID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd" },
		"namespace_invalid":  func(i *OwnedInterface) { i.NamespaceID = "bad" },
		"zero_key":           func(i *OwnedInterface) { i.Native.PublicKey = [32]byte{} },
		"index_zero":         func(i *OwnedInterface) { i.Native.Index = 0 },
		"index_negative":     func(i *OwnedInterface) { i.Native.Index = -1 },
		"index_overflow":     func(i *OwnedInterface) { largest := int64(math.MaxInt32); i.Native.Index = int(largest + 1) },
		"name_empty":         func(i *OwnedInterface) { i.Native.Name = "" },
		"name_16_bytes":      func(i *OwnedInterface) { i.Native.Name = strings.Repeat("a", 16) },
		"name_path":          func(i *OwnedInterface) { i.Native.Name = "../apdt0" },
		"name_option":        func(i *OwnedInterface) { i.Native.Name = "-apdt0" },
		"name_space":         func(i *OwnedInterface) { i.Native.Name = "apdt 0" },
		"name_nul":           func(i *OwnedInterface) { i.Native.Name = "apdt\x000" },
		"name_unicode":       func(i *OwnedInterface) { i.Native.Name = "apdté" },
		"name_dot":           func(i *OwnedInterface) { i.Native.Name = "." },
		"name_dotdot":        func(i *OwnedInterface) { i.Native.Name = ".." },
		"name_all":           func(i *OwnedInterface) { i.Native.Name = "all" },
		"name_interfaces":    func(i *OwnedInterface) { i.Native.Name = "interfaces" },
		"pool_zero":          func(i *OwnedInterface) { i.Pool = netip.Prefix{} },
		"pool_ipv6":          func(i *OwnedInterface) { i.Pool = netip.MustParsePrefix("2001:db8::/64") },
		"pool_mapped_ipv6":   func(i *OwnedInterface) { i.Pool = netip.MustParsePrefix("::ffff:10.0.0.0/120") },
		"pool_unmasked":      func(i *OwnedInterface) { i.Pool = netip.MustParsePrefix("10.0.0.1/24") },
		"pool_too_large":     func(i *OwnedInterface) { i.Pool = netip.MustParsePrefix("10.0.0.0/15") },
		"pool_31":            func(i *OwnedInterface) { i.Pool = netip.MustParsePrefix("10.0.0.0/31") },
		"pool_32":            func(i *OwnedInterface) { i.Pool = netip.MustParsePrefix("10.0.0.1/32") },
		"server_zero":        func(i *OwnedInterface) { i.ServerAddress = netip.Addr{} },
		"server_ipv6":        func(i *OwnedInterface) { i.ServerAddress = netip.MustParseAddr("2001:db8::1") },
		"server_mapped_ipv6": func(i *OwnedInterface) { i.ServerAddress = netip.MustParseAddr("::ffff:10.0.0.1") },
		"server_outside":     func(i *OwnedInterface) { i.ServerAddress = netip.MustParseAddr("10.1.0.1") },
		"server_network":     func(i *OwnedInterface) { i.ServerAddress = netip.MustParseAddr("10.0.0.0") },
		"server_broadcast":   func(i *OwnedInterface) { i.ServerAddress = netip.MustParseAddr("10.0.0.255") },
		"loopback_pool": func(i *OwnedInterface) {
			i.Pool = netip.MustParsePrefix("127.0.0.0/24")
			i.ServerAddress = netip.MustParseAddr("127.0.0.1")
		},
		"link_local_pool": func(i *OwnedInterface) {
			i.Pool = netip.MustParsePrefix("169.254.0.0/16")
			i.ServerAddress = netip.MustParseAddr("169.254.0.1")
		},
		"multicast_pool": func(i *OwnedInterface) {
			i.Pool = netip.MustParsePrefix("224.0.0.0/24")
			i.ServerAddress = netip.MustParseAddr("224.0.0.1")
		},
	} {
		t.Run(name, func(t *testing.T) {
			i := staticFixture(0)
			edit(&i)
			r, err := NewStaticResolver(node, staticNamespace, []OwnedInterface{i})
			if err != ErrInvalid || r != nil {
				t.Fatal("malformed trusted config did not return fixed ErrInvalid and nil resolver")
			}
		})
	}
}

func TestStaticResolverIdentityAndCountBounds(t *testing.T) {
	for name, tc := range map[string]struct {
		node, namespace string
		count           int
	}{
		"node_invalid":        {"bad", staticNamespace, 1},
		"node_zero":           {"00000000-0000-0000-0000-000000000000", staticNamespace, 1},
		"node_uppercase":      {strings.ToUpper(ifaceID), staticNamespace, 1},
		"namespace_invalid":   {node, "bad", 1},
		"namespace_zero":      {node, "00000000-0000-0000-0000-000000000000", 1},
		"namespace_uppercase": {node, strings.ToUpper(staticNamespace), 1},
		"empty":               {node, staticNamespace, 0},
		"too_many":            {node, staticNamespace, 65},
	} {
		t.Run(name, func(t *testing.T) {
			interfaces := make([]OwnedInterface, tc.count)
			for j := range interfaces {
				interfaces[j] = staticFixture(j)
			}
			if r, err := NewStaticResolver(tc.node, tc.namespace, interfaces); err != ErrInvalid || r != nil {
				t.Fatal("invalid constructor identity/count accepted")
			}
		})
	}
}

func TestStaticResolverRejectsAliasesAndOverlaps(t *testing.T) {
	for name, edit := range map[string]func([]OwnedInterface){
		"logical_id":   func(v []OwnedInterface) { v[1].ID = v[0].ID },
		"native_name":  func(v []OwnedInterface) { v[1].Native.Name = v[0].Native.Name },
		"native_index": func(v []OwnedInterface) { v[1].Native.Index = v[0].Native.Index },
		"same_pool":    func(v []OwnedInterface) { v[1].Pool = v[0].Pool; v[1].ServerAddress = netip.MustParseAddr("10.0.0.2") },
		"contained_pool": func(v []OwnedInterface) {
			v[0].Pool = netip.MustParsePrefix("10.0.0.0/16")
			v[1].Pool = netip.MustParsePrefix("10.0.1.0/24")
			v[1].ServerAddress = netip.MustParseAddr("10.0.1.1")
		},
		"containing_pool": func(v []OwnedInterface) {
			v[1].Pool = netip.MustParsePrefix("10.0.0.0/16")
			v[1].ServerAddress = netip.MustParseAddr("10.0.1.1")
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := []OwnedInterface{staticFixture(0), staticFixture(1)}
			edit(v)
			if r, err := NewStaticResolver(node, staticNamespace, v); err != ErrInvalid || r != nil {
				t.Fatal("ambiguous logical/physical/pool alias accepted")
			}
		})
	}
}

func TestStaticResolverAcceptsValidBoundaryConfiguration(t *testing.T) {
	for name, edit := range map[string]func(*OwnedInterface){
		"pool_16":              func(i *OwnedInterface) { i.Pool = netip.MustParsePrefix("10.0.0.0/16") },
		"pool_30_first_server": func(i *OwnedInterface) { i.Pool = netip.MustParsePrefix("10.0.0.0/30") },
		"pool_30_last_server": func(i *OwnedInterface) {
			i.Pool = netip.MustParsePrefix("10.0.0.0/30")
			i.ServerAddress = netip.MustParseAddr("10.0.0.2")
		},
		"name_15_bytes": func(i *OwnedInterface) { i.Native.Name = "A_012345678.a-b" },
		"max_index":     func(i *OwnedInterface) { i.Native.Index = math.MaxInt32 },
	} {
		t.Run(name, func(t *testing.T) {
			i := staticFixture(0)
			edit(&i)
			r, err := NewStaticResolver(node, staticNamespace, []OwnedInterface{i})
			if err != nil {
				t.Fatal("valid boundary rejected")
			}
			if got, err := r.Resolve(context.Background(), node, i.ID); err != nil || got != i {
				t.Fatal("valid boundary mapping changed")
			}
		})
	}
	interfaces := make([]OwnedInterface, 64)
	for j := range interfaces {
		interfaces[j] = staticFixture(j)
	}

	interfaces[1].Native.PublicKey = interfaces[0].Native.PublicKey
	r, err := NewStaticResolver(node, staticNamespace, interfaces)
	if err != nil {
		t.Fatal("maximum valid interface inventory rejected")
	}
	for _, expected := range interfaces {
		if got, err := r.Resolve(context.Background(), node, expected.ID); err != nil || got != expected {
			t.Fatal("bounded complete inventory mapping failed")
		}
	}
}

func TestStaticResolverLookupAndContextFailClosed(t *testing.T) {
	i := staticFixture(0)
	r, err := NewStaticResolver(node, staticNamespace, []OwnedInterface{i})
	if err != nil {
		t.Fatal("valid fixture rejected")
	}
	for name, tc := range map[string]struct{ node, id string }{
		"other_node":        {"dddddddd-dddd-4ddd-8ddd-dddddddddddd", i.ID},
		"invalid_node":      {"bad", i.ID},
		"other_interface":   {node, staticFixture(1).ID},
		"invalid_interface": {node, "bad"},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := r.Resolve(context.Background(), tc.node, tc.id); err != ErrDenied || got != (OwnedInterface{}) {
				t.Fatal("unknown identity leaked/adopted configuration")
			}
		})
	}
	for name, resolver := range map[string]*StaticResolver{"nil": nil, "zero": {}} {
		t.Run(name, func(t *testing.T) {
			if got, err := resolver.Resolve(context.Background(), node, i.ID); err != ErrInvalid || got != (OwnedInterface{}) {
				t.Fatal("uninitialized resolver did not fail closed")
			}
		})
	}
	if got, err := r.Resolve(nil, node, i.ID); err != ErrInvalid || got != (OwnedInterface{}) {
		t.Fatal("nil context accepted")
	}
	for name, tc := range map[string]struct {
		ctx  context.Context
		want error
	}{
		"cancelled": func() struct {
			ctx  context.Context
			want error
		} {
			c, cancel := context.WithCancel(context.Background())
			cancel()
			return struct {
				ctx  context.Context
				want error
			}{c, context.Canceled}
		}(),
		"expired": func() struct {
			ctx  context.Context
			want error
		} {
			c, cancel := context.WithDeadline(context.Background(), time.Unix(1, 0))
			t.Cleanup(cancel)
			return struct {
				ctx  context.Context
				want error
			}{c, context.DeadlineExceeded}
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := r.Resolve(tc.ctx, "unknown", "unknown"); !errors.Is(err, tc.want) || got != (OwnedInterface{}) {
				t.Fatal("context error lost to lookup error or config returned")
			}
		})
	}
}

func TestStaticResolverAdjacentPoolsAreDistinct(t *testing.T) {
	interfaces := []OwnedInterface{staticFixture(0), staticFixture(1)}
	interfaces[0].Pool = netip.MustParsePrefix("10.0.0.0/30")
	interfaces[1].Pool = netip.MustParsePrefix("10.0.0.4/30")
	interfaces[1].ServerAddress = netip.MustParseAddr("10.0.0.5")
	r, err := NewStaticResolver(node, staticNamespace, interfaces)
	if err != nil {
		t.Fatal("adjacent non-overlapping usable pools were rejected")
	}
	for _, expected := range interfaces {
		if got, err := r.Resolve(context.Background(), node, expected.ID); err != nil || got != expected {
			t.Fatal("adjacent pool mapping changed")
		}
	}
}

func TestStaticResolverConcurrentReadsAndRedactedFormatting(t *testing.T) {
	i := staticFixture(0)
	r, err := NewStaticResolver(node, staticNamespace, []OwnedInterface{i})
	if err != nil {
		t.Fatal("valid fixture rejected")
	}
	if r.String() != "wireguardexec.StaticResolver{[REDACTED]}" || r.GoString() != r.String() {
		t.Fatal("direct resolver formatting is not fixed and redacted")
	}
	var workers sync.WaitGroup
	for j := 0; j < 32; j++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for k := 0; k < 100; k++ {
				got, err := r.Resolve(context.Background(), node, i.ID)
				if err != nil || got != i {
					t.Error("concurrent immutable lookup changed")
					return
				}
			}
		}()
	}
	workers.Wait()
	for _, value := range []any{r, *r} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
			formatted := fmt.Sprintf(verb, value)
			if !strings.Contains(formatted, "REDACTED") {
				t.Fatal("resolver formatting lacks fixed redaction")
			}
			for _, private := range []string{node, i.ID, staticNamespace, i.Native.Name, i.Pool.String(), i.ServerAddress.String()} {
				if strings.Contains(formatted, private) {
					t.Fatal("resolver formatting exposed trusted configuration")
				}
			}
		}
	}
}
