package wireguard

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/netip"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgpolicy"
)

const PeerKindV2 = "wireguard.peer.v2"

func decodePeerV2Canonical(c command.Command, digest []byte) (DecodedCommand, error) {
	f, ok := exactObject(c.Payload, []string{"kind", "interface_id", "public_key", "address_ipv4", "credential_revision", "purpose", "policy"}, "preshared_key_ref")
	if !ok {
		return DecodedCommand{}, ErrInvalid
	}
	_, hasPSK := f["preshared_key_ref"]
	if c.Operation == "ensure" && !hasPSK || c.Operation == "remove" && hasPSK {
		return DecodedCommand{}, ErrInvalid
	}
	var p peerPayload
	var purpose string
	if json.Unmarshal(c.Payload, &p) != nil || json.Unmarshal(f["purpose"], &purpose) != nil || p.Kind != PeerKindV2 || !command.ValidID(p.InterfaceID) || p.CredentialRevision < 1 || len(p.PublicKey) != 44 {
		return DecodedCommand{}, ErrInvalid
	}
	key, e := base64.StdEncoding.Strict().DecodeString(p.PublicKey)
	defer clear(key)
	if e != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != p.PublicKey {
		return DecodedCommand{}, ErrInvalid
	}
	var pub [32]byte
	copy(pub[:], key)
	address, e := netip.ParsePrefix(p.AddressIPv4)
	if e != nil || !ipv4Host(address) || address.String() != p.AddressIPv4 || pub == ([32]byte{}) {
		return DecodedCommand{}, ErrInvalid
	}
	peer := PeerSpec{InterfaceID: p.InterfaceID, PublicKey: pub, AddressIPv4: address, CredentialRevision: p.CredentialRevision}
	if hasPSK {
		if _, ok := exactObject(p.PresharedKeyRef, []string{"id", "version"}, ""); !ok {
			return DecodedCommand{}, ErrInvalid
		}
		var ref SecretRef
		if json.Unmarshal(p.PresharedKeyRef, &ref) != nil || !command.ValidID(ref.ID) || ref.Version < 1 {
			return DecodedCommand{}, ErrInvalid
		}
		peer.PresharedKeyRef = &ref
	}
	policy, e := wgpolicy.Decode(f["policy"])
	if e != nil {
		return DecodedCommand{}, ErrInvalid
	}
	s := policy.Spec()
	if s.NodeID != c.NodeID || s.ResourceID != c.ResourceID || s.Generation != c.Generation || s.UserID == s.ResourceID {
		return DecodedCommand{}, ErrInvalid
	}
	switch purpose {
	case "peer":
		if c.Operation == "ensure" && (c.Revision != 1 || s.Lifetime != c.ID) || c.Operation == "remove" && (c.Revision <= 1 || s.Lifetime == c.ID) {
			return DecodedCommand{}, ErrInvalid
		}
	case "policy":
		if c.Operation != "ensure" || c.Revision <= 1 || s.Lifetime == c.ID {
			return DecodedCommand{}, ErrInvalid
		}
	default:
		return DecodedCommand{}, ErrInvalid
	}
	var sum [sha256.Size]byte
	copy(sum[:], digest)
	return DecodedCommand{Envelope: c, Digest: sum, Peer: peer, Purpose: purpose, Policy: policy}, nil
}

func NewPeerCommandV2(header command.Command, peer PeerSpec, purpose string, policy wgpolicy.Snapshot) (DecodedCommand, error) {
	if len(header.Payload) != 0 || !policy.Valid() || header.Operation == "remove" && peer.PresharedKeyRef != nil {
		return DecodedCommand{}, ErrInvalid
	}
	p := map[string]any{"kind": PeerKindV2, "interface_id": peer.InterfaceID, "public_key": base64.StdEncoding.EncodeToString(peer.PublicKey[:]), "address_ipv4": peer.AddressIPv4.String(), "credential_revision": peer.CredentialRevision, "purpose": purpose, "policy": json.RawMessage(policy.Canonical())}
	if header.Operation == "ensure" {
		p["preshared_key_ref"] = peer.PresharedKeyRef
	}
	raw, e := json.Marshal(p)
	if e != nil {
		return DecodedCommand{}, ErrInvalid
	}
	header.Payload = raw
	return DecodePeerCommand(header)
}
