package wireguardexec

import (
	"context"
	"fmt"
	"io"
	"math"
	"net/netip"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/protocols/wireguard"
)

const maxStaticInterfaces = 64

type StaticResolver struct {
	nodeID     string
	interfaces map[string]OwnedInterface
}

var _ Resolver = (*StaticResolver)(nil)

func (StaticResolver) String() string   { return "wireguardexec.StaticResolver{[REDACTED]}" }
func (StaticResolver) GoString() string { return "wireguardexec.StaticResolver{[REDACTED]}" }
func (StaticResolver) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "wireguardexec.StaticResolver{[REDACTED]}")
}

func NewStaticResolver(nodeID, namespaceID string, interfaces []OwnedInterface) (*StaticResolver, error) {
	if !command.ValidID(nodeID) || !command.ValidID(namespaceID) || len(interfaces) == 0 || len(interfaces) > maxStaticInterfaces {
		return nil, ErrInvalid
	}
	copyByID := make(map[string]OwnedInterface, len(interfaces))
	names := make(map[string]bool, len(interfaces))
	indices := make(map[int]bool, len(interfaces))
	for _, iface := range interfaces {
		if !command.ValidID(iface.ID) || iface.NamespaceID != namespaceID || !validStaticNative(iface) || !validStaticPlacement(iface) {
			return nil, ErrInvalid
		}
		if _, duplicate := copyByID[iface.ID]; duplicate || names[iface.Native.Name] || indices[iface.Native.Index] {
			return nil, ErrInvalid
		}
		for _, prior := range copyByID {
			if prior.Pool.Overlaps(iface.Pool) {
				return nil, ErrInvalid
			}
		}
		copyByID[iface.ID] = iface
		names[iface.Native.Name], indices[iface.Native.Index] = true, true
	}
	return &StaticResolver{nodeID: nodeID, interfaces: copyByID}, nil
}

func validStaticNative(iface OwnedInterface) bool {
	n := iface.Native
	if len(n.Name) == 0 || len(n.Name) >= 16 || n.Index <= 0 || n.Index > math.MaxInt32 || n.PublicKey == ([32]byte{}) {
		return false
	}
	for _, c := range n.Name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return n.Name != "." && n.Name != ".." && n.Name != "all" && n.Name != "interfaces" && n.Name[0] != '-'
}

func validPool(pool netip.Prefix, server netip.Addr) bool {
	if !pool.IsValid() || !pool.Addr().Is4() || pool != pool.Masked() || pool.Bits() < 16 || pool.Bits() > 30 {
		return false
	}
	probe := pool.Addr().Next()
	if probe == server {
		probe = probe.Next()
	}
	return wireguard.ValidatePlacement(wireguard.PeerSpec{AddressIPv4: netip.PrefixFrom(probe, 32)}, pool, server) == nil
}

func validStaticPlacement(iface OwnedInterface) bool {
	if !validPool(iface.Pool, iface.ServerAddress) {
		return false
	}
	recorded := iface.IdentityPool
	if !recorded.IsValid() {
		return true
	}
	if !validPool(recorded, iface.ServerAddress) || recorded.Bits() <= iface.Pool.Bits() || !iface.Pool.Contains(recorded.Addr()) {
		return false
	}
	return true
}

func (r *StaticResolver) Resolve(ctx context.Context, nodeID, interfaceID string) (OwnedInterface, error) {
	if ctx == nil {
		return OwnedInterface{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return OwnedInterface{}, err
	}
	if r == nil || r.nodeID == "" || len(r.interfaces) == 0 {
		return OwnedInterface{}, ErrInvalid
	}
	if nodeID != r.nodeID {
		return OwnedInterface{}, ErrDenied
	}
	iface, exists := r.interfaces[interfaceID]
	if !exists {
		return OwnedInterface{}, ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return OwnedInterface{}, err
	}
	return iface, nil
}
