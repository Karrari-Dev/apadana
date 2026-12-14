package wireguard

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgpolicy"
)

const PeerKind = "wireguard.peer.v1"

var (
	ErrInvalid   = errors.New("invalid wireguard peer command")
	ErrPlacement = errors.New("invalid wireguard peer placement")
)

type SecretRef struct {
	ID      string `json:"id"`
	Version int64  `json:"version"`
}

type PeerSpec struct {
	InterfaceID        string
	PublicKey          [32]byte
	AddressIPv4        netip.Prefix
	CredentialRevision int64
	PresharedKeyRef    *SecretRef
}

type DecodedCommand struct {
	Envelope command.Command
	Digest   [sha256.Size]byte
	Peer     PeerSpec
	Purpose  string
	Policy   wgpolicy.Snapshot
}

type peerPayload struct {
	Kind               string          `json:"kind"`
	InterfaceID        string          `json:"interface_id"`
	PublicKey          string          `json:"public_key"`
	AddressIPv4        string          `json:"address_ipv4"`
	CredentialRevision int64           `json:"credential_revision"`
	PresharedKeyRef    json.RawMessage `json:"preshared_key_ref"`
}

func DecodePeerCommand(incoming command.Command) (DecodedCommand, error) {
	c, digest, err := command.Canonicalize(incoming)
	if err != nil {
		return DecodedCommand{}, ErrInvalid
	}
	var discriminator struct {
		Kind string `json:"kind"`
	}
	if json.Unmarshal(c.Payload, &discriminator) == nil && discriminator.Kind == PeerKindV2 {
		return decodePeerV2Canonical(c, digest)
	}
	fields, ok := exactObject(c.Payload, []string{"kind", "interface_id", "public_key", "address_ipv4", "credential_revision"}, "preshared_key_ref")
	if !ok {
		return DecodedCommand{}, ErrInvalid
	}
	_, hasPSK := fields["preshared_key_ref"]
	if c.Operation == "ensure" && !hasPSK || c.Operation == "remove" && hasPSK {
		return DecodedCommand{}, ErrInvalid
	}
	var wire peerPayload
	if err := json.Unmarshal(c.Payload, &wire); err != nil || wire.Kind != PeerKind || !command.ValidID(wire.InterfaceID) || wire.CredentialRevision <= 0 {
		return DecodedCommand{}, ErrInvalid
	}
	if len(wire.PublicKey) != 44 {
		return DecodedCommand{}, ErrInvalid
	}
	key, err := base64.StdEncoding.Strict().DecodeString(wire.PublicKey)
	if err != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != wire.PublicKey {
		return DecodedCommand{}, ErrInvalid
	}
	var publicKey [32]byte
	copy(publicKey[:], key)
	if publicKey == ([32]byte{}) {
		return DecodedCommand{}, ErrInvalid
	}
	address, err := netip.ParsePrefix(wire.AddressIPv4)
	if err != nil || !ipv4Host(address) || address.String() != wire.AddressIPv4 {
		return DecodedCommand{}, ErrInvalid
	}
	peer := PeerSpec{InterfaceID: wire.InterfaceID, PublicKey: publicKey, AddressIPv4: address, CredentialRevision: wire.CredentialRevision}
	if hasPSK {
		if _, ok := exactObject(wire.PresharedKeyRef, []string{"id", "version"}, ""); !ok {
			return DecodedCommand{}, ErrInvalid
		}
		var ref SecretRef
		if err := json.Unmarshal(wire.PresharedKeyRef, &ref); err != nil || !command.ValidID(ref.ID) || ref.Version <= 0 {
			return DecodedCommand{}, ErrInvalid
		}
		peer.PresharedKeyRef = &ref
	}
	var sum [sha256.Size]byte
	copy(sum[:], digest)
	return DecodedCommand{Envelope: c, Digest: sum, Peer: peer}, nil
}

func exactObject(raw []byte, required []string, optional string) (map[string]json.RawMessage, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return nil, false
	}
	for key := range fields {
		allowed := optional != "" && key == optional
		for _, name := range required {
			allowed = allowed || key == name
		}
		if !allowed {
			return nil, false
		}
	}
	for _, key := range required {
		if _, exists := fields[key]; !exists {
			return nil, false
		}
	}
	return fields, true
}

func ipv4Host(prefix netip.Prefix) bool {
	return prefix.IsValid() && prefix.Addr().Is4() && prefix.Bits() == 32
}

func ValidatePlacement(peer PeerSpec, pool netip.Prefix, serverIP netip.Addr) error {
	if !ipv4Host(peer.AddressIPv4) || !pool.IsValid() || !pool.Addr().Is4() || pool != pool.Masked() || !serverIP.Is4() {
		return ErrPlacement
	}
	address := peer.AddressIPv4.Addr()
	if !address.IsGlobalUnicast() || !serverIP.IsGlobalUnicast() || !pool.Contains(address) || !pool.Contains(serverIP) || address == serverIP {
		return ErrPlacement
	}
	if pool.Bits() <= 30 {
		network := pool.Addr()
		v4 := network.As4()
		last := binary.BigEndian.Uint32(v4[:]) | (^uint32(0) >> pool.Bits())
		binary.BigEndian.PutUint32(v4[:], last)
		broadcast := netip.AddrFrom4(v4)
		if address == network || address == broadcast || serverIP == network || serverIP == broadcast {
			return ErrPlacement
		}
	}
	return nil
}
