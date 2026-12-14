package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/netip"
	"sort"

	wire "apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrWGInvalid   = errors.New("invalid wireguard placement input")
	ErrWGConflict  = errors.New("wireguard placement conflict")
	ErrWGNotFound  = errors.New("wireguard placement not found")
	ErrWGExhausted = errors.New("wireguard address pool exhausted")
	ErrWGStorage   = errors.New("wireguard placement storage unavailable")
)

type WGInterface struct {
	ID, NodeID    string
	Pool          netip.Prefix
	ServerAddress netip.Addr
	PublicKey     [32]byte
	Endpoint      string
	DNS           []netip.Addr
}

type WGProvision struct {
	CommandID, NodeID, ResourceID, InterfaceID string
	Generation, Revision, CredentialRevision   int64
	PublicKey                                  [32]byte
	PSKBinding, PrivateBinding                 secretbox.Binding
	PSKEnvelope, PrivateEnvelope               secretbox.Envelope
}

type WGPlacement struct {
	NodeID, ResourceID, InterfaceID          string
	Generation, Revision, CredentialRevision int64
	PublicKey                                [32]byte
	AddressIPv4                              netip.Prefix
	PSKRef, PrivateRef                       wireguard.SecretRef
	State                                    string
	Command                                  wire.Command
	Policy                                   wgpolicy.Snapshot
}

type WireGuardStore struct {
	pool    *pgxpool.Pool
	secrets *SecretStore
}

func NewWireGuardStore(pool *pgxpool.Pool) (*WireGuardStore, error) {
	if pool == nil {
		return nil, ErrWGInvalid
	}
	s, _ := NewSecretStore(pool)
	return &WireGuardStore{pool: pool, secrets: s}, nil
}

func (s *WireGuardStore) ready(ctx context.Context, tx pgx.Tx, needsTx bool) error {
	if s == nil || s.pool == nil || s.secrets == nil || ctx == nil || needsTx && tx == nil {
		return ErrWGInvalid
	}
	return ctx.Err()
}

func wgError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	if errors.Is(err, ErrLeaseLost) {
		return errors.Join(ErrWGConflict, ErrLeaseLost)
	}
	if errors.Is(err, ErrConflict) || errors.Is(err, ErrStale) || errors.Is(err, ErrSecretConflict) {
		return ErrWGConflict
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrWGConflict
	}
	return ErrWGStorage
}

func validWGInterface(v WGInterface) bool {
	if !validID(v.ID) || !validID(v.NodeID) || !v.Pool.IsValid() || !v.Pool.Addr().Is4() || v.Pool != v.Pool.Masked() || v.Pool.Bits() < 16 || v.Pool.Bits() > 30 || !v.ServerAddress.Is4() || !v.ServerAddress.IsGlobalUnicast() || !v.Pool.Contains(v.ServerAddress) || v.PublicKey == ([32]byte{}) {
		return false
	}
	first, last := wgPoolBounds(v.Pool)
	if v.ServerAddress.Less(first) || last.Less(v.ServerAddress) {
		return false
	}
	return wireguard.ValidateEndpointDNS(v.Endpoint, v.DNS) == nil
}

func wgPoolBounds(pool netip.Prefix) (netip.Addr, netip.Addr) {
	base := pool.Addr().As4()
	n := binary.BigEndian.Uint32(base[:])
	last := n | (^uint32(0) >> pool.Bits())
	var firstBytes, lastBytes [4]byte
	binary.BigEndian.PutUint32(firstBytes[:], n+1)
	binary.BigEndian.PutUint32(lastBytes[:], last-1)
	return netip.AddrFrom4(firstBytes), netip.AddrFrom4(lastBytes)
}

const wgInterfaceColumns = `id::text,node_id::text,pool::text,host(server_address),public_key,endpoint,ARRAY(SELECT host(d) FROM unnest(dns) d)`

func readWGInterface(row pgx.Row) (WGInterface, error) {
	var v WGInterface
	var pool, server string
	var key []byte
	var dns []string
	if err := row.Scan(&v.ID, &v.NodeID, &pool, &server, &key, &v.Endpoint, &dns); err != nil {
		return WGInterface{}, err
	}
	var err error
	if v.Pool, err = netip.ParsePrefix(pool); err != nil {
		return WGInterface{}, ErrWGStorage
	}
	if v.ServerAddress, err = netip.ParseAddr(server); err != nil || len(key) != 32 {
		return WGInterface{}, ErrWGStorage
	}
	copy(v.PublicKey[:], key)
	for _, item := range dns {
		address, err := netip.ParseAddr(item)
		if err != nil {
			return WGInterface{}, ErrWGStorage
		}
		v.DNS = append(v.DNS, address)
	}
	if !validWGInterface(v) {
		return WGInterface{}, ErrWGStorage
	}
	return v, nil
}

func sameWGInterface(a, b WGInterface) bool {
	if a.ID != b.ID || a.NodeID != b.NodeID || a.Pool != b.Pool || a.ServerAddress != b.ServerAddress || a.PublicKey != b.PublicKey || a.Endpoint != b.Endpoint || len(a.DNS) != len(b.DNS) {
		return false
	}
	for i := range a.DNS {
		if a.DNS[i] != b.DNS[i] {
			return false
		}
	}
	return true
}

func (s *WireGuardStore) RegisterInterfaceTx(ctx context.Context, tx pgx.Tx, v WGInterface) error {
	if err := s.ready(ctx, tx, true); err != nil {
		return err
	}
	if !validWGInterface(v) {
		return ErrWGInvalid
	}

	dns := make([]netip.Prefix, 0, len(v.DNS))
	for _, a := range v.DNS {
		dns = append(dns, netip.PrefixFrom(a, a.BitLen()))
	}
	_, err := tx.Exec(ctx, `INSERT INTO wireguard_interfaces(node_id,id,pool,server_address,public_key,endpoint,dns) VALUES($1,$2,$3::cidr,$4::inet,$5,$6,$7::inet[]) ON CONFLICT(node_id,id) DO NOTHING`, v.NodeID, v.ID, v.Pool.String(), v.ServerAddress.String(), v.PublicKey[:], v.Endpoint, dns)
	if err != nil {
		return wgError(ctx, err)
	}
	stored, err := readWGInterface(tx.QueryRow(ctx, `SELECT `+wgInterfaceColumns+` FROM wireguard_interfaces WHERE node_id=$1 AND id=$2 FOR UPDATE`, v.NodeID, v.ID))
	if err != nil {
		return wgError(ctx, err)
	}
	if !sameWGInterface(stored, v) {
		return ErrWGConflict
	}
	return nil
}

func validWGProvision(v WGProvision) bool {
	return validWGIntent(v) && v.Generation == 1 && v.Revision == 1 && v.CredentialRevision == 1
}

type wgPlacementRow struct {
	WGPlacement
	provisionID string
}

const wgPlacementColumns = `p.node_id::text,p.resource_id::text,p.interface_id::text,p.generation,p.revision,p.credential_revision,p.public_key,p.address_ipv4::text,p.psk_secret_id::text,p.psk_version,p.private_secret_id::text,p.private_version,p.state,p.provision_command_id::text,c.id::text,c.node_id::text,c.resource_id::text,c.generation,c.revision,c.operation,c.payload,c.digest`
const wgPlacementFrom = ` FROM wireguard_placements p JOIN sync_commands c ON c.id=p.command_id WHERE p.node_id=$1 AND p.resource_id=$2`

func readWGPlacement(row pgx.Row) (wgPlacementRow, error) {
	var v wgPlacementRow
	var key, digest []byte
	var address string
	err := row.Scan(&v.NodeID, &v.ResourceID, &v.InterfaceID, &v.Generation, &v.Revision, &v.CredentialRevision, &key, &address, &v.PSKRef.ID, &v.PSKRef.Version, &v.PrivateRef.ID, &v.PrivateRef.Version, &v.State, &v.provisionID, &v.Command.ID, &v.Command.NodeID, &v.Command.ResourceID, &v.Command.Generation, &v.Command.Revision, &v.Command.Operation, &v.Command.Payload, &digest)
	if err != nil {
		return wgPlacementRow{}, err
	}
	if len(key) != 32 {
		return wgPlacementRow{}, ErrWGStorage
	}
	copy(v.PublicKey[:], key)
	if v.AddressIPv4, err = netip.ParsePrefix(address); err != nil {
		return wgPlacementRow{}, ErrWGStorage
	}
	decoded, err := wireguard.DecodePeerCommand(v.Command)
	if err != nil || !bytes.Equal(decoded.Digest[:], digest) || decoded.Envelope.NodeID != v.NodeID || decoded.Envelope.ResourceID != v.ResourceID || decoded.Envelope.Generation != v.Generation || decoded.Envelope.Revision != v.Revision || decoded.Peer.InterfaceID != v.InterfaceID || decoded.Peer.PublicKey != v.PublicKey || decoded.Peer.AddressIPv4 != v.AddressIPv4 || decoded.Peer.CredentialRevision != v.CredentialRevision {
		return wgPlacementRow{}, ErrWGStorage
	}
	if (v.State == "pending" || v.State == "active" || v.State == "cancelled_disabled" || v.State == "cancelled_retired") && (v.Command.Operation != "ensure" || decoded.Peer.PresharedKeyRef == nil || *decoded.Peer.PresharedKeyRef != v.PSKRef) {
		return wgPlacementRow{}, ErrWGStorage
	}
	if (v.State == "disabling" || v.State == "disabled" || v.State == "removing" || v.State == "retired" || v.State == "rekey_removing") && v.Command.Operation != "remove" {
		return wgPlacementRow{}, ErrWGStorage
	}
	v.Command = decoded.Envelope
	v.Policy = decoded.Policy
	return v, nil
}

func wgCommand(p WGPlacement, id, operation string) (wire.Command, error) {
	if p.Policy.Valid() {
		peer := wireguard.PeerSpec{InterfaceID: p.InterfaceID, PublicKey: p.PublicKey, AddressIPv4: p.AddressIPv4, CredentialRevision: p.CredentialRevision}
		if operation == "ensure" {
			ref := p.PSKRef
			peer.PresharedKeyRef = &ref
		}
		purpose := "peer"
		if operation == "ensure" && p.Revision > 1 {
			purpose = "policy"
		}
		d, err := wireguard.NewPeerCommandV2(wire.Command{ID: id, NodeID: p.NodeID, ResourceID: p.ResourceID, Generation: p.Generation, Revision: p.Revision, Operation: operation}, peer, purpose, p.Policy)
		if err != nil {
			return wire.Command{}, ErrWGInvalid
		}
		return d.Envelope, nil
	}
	payload := map[string]any{"kind": wireguard.PeerKind, "interface_id": p.InterfaceID, "public_key": base64.StdEncoding.EncodeToString(p.PublicKey[:]), "address_ipv4": p.AddressIPv4.String(), "credential_revision": p.CredentialRevision}
	if operation == "ensure" {
		payload["preshared_key_ref"] = p.PSKRef
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return wire.Command{}, ErrWGInvalid
	}
	decoded, err := wireguard.DecodePeerCommand(wire.Command{ID: id, NodeID: p.NodeID, ResourceID: p.ResourceID, Generation: p.Generation, Revision: p.Revision, Operation: operation, Payload: raw})
	if err != nil {
		return wire.Command{}, ErrWGInvalid
	}
	return decoded.Envelope, nil
}

func freeWGAddress(ctx context.Context, tx pgx.Tx, v WGInterface) (netip.Prefix, error) {
	first, last := wgPoolBounds(v.Pool)
	var address string
	err := tx.QueryRow(ctx, `SELECT host(candidate) FROM (
 SELECT $3::inet AS candidate UNION ALL SELECT address_ipv4+1 FROM wireguard_placements
 WHERE node_id=$1 AND interface_id=$2 AND state NOT IN ('retired','cancelled_retired','epoch_retired')
 UNION ALL SELECT $5::inet+1
 ) candidates WHERE candidate >= $3::inet AND candidate <= $4::inet AND candidate <> $5::inet
 AND NOT EXISTS(SELECT 1 FROM wireguard_placements p WHERE p.node_id=$1 AND p.interface_id=$2 AND p.address_ipv4=candidate AND p.state NOT IN ('retired','cancelled_retired','epoch_retired'))
 ORDER BY candidate LIMIT 1`, v.NodeID, v.ID, first.String(), last.String(), v.ServerAddress.String()).Scan(&address)
	if errors.Is(err, pgx.ErrNoRows) {
		return netip.Prefix{}, ErrWGExhausted
	}
	if err != nil {
		return netip.Prefix{}, wgError(ctx, err)
	}
	a, err := netip.ParseAddr(address)
	if err != nil {
		return netip.Prefix{}, ErrWGStorage
	}
	return netip.PrefixFrom(a, 32), nil
}

func (s *WireGuardStore) ProvisionTx(ctx context.Context, tx pgx.Tx, v WGProvision) (WGPlacement, error) {
	return s.provisionPolicy(ctx, tx, v, wgpolicy.Snapshot{})
}

func (s *WireGuardStore) provisionPolicy(ctx context.Context, tx pgx.Tx, v WGProvision, policy wgpolicy.Snapshot) (WGPlacement, error) {
	if err := s.ready(ctx, tx, true); err != nil {
		return WGPlacement{}, err
	}
	if !validWGProvision(v) {
		return WGPlacement{}, ErrWGInvalid
	}
	input := wgProvisionOperation(v)
	if replay, err := s.replayWGOperation(ctx, tx, input); err != nil {
		return WGPlacement{}, err
	} else if replay {
		if err := s.verifyRequestedInitialPolicy(ctx, tx, v.CommandID, policy); err != nil {
			return WGPlacement{}, err
		}
		current, err := lockedWGPlacement(ctx, tx, v.NodeID, v.ResourceID)
		return current.WGPlacement, err
	}
	iface, err := readWGInterface(tx.QueryRow(ctx, `SELECT `+wgInterfaceColumns+` FROM wireguard_interfaces WHERE node_id=$1 AND id=$2 FOR UPDATE`, v.NodeID, v.InterfaceID))
	if errors.Is(err, pgx.ErrNoRows) {
		return WGPlacement{}, ErrWGNotFound
	}
	if err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	stored, err := lockedWGPlacement(ctx, tx, v.NodeID, v.ResourceID)
	if err == nil {
		if err = s.ensureWGHistory(ctx, tx, stored); err != nil {
			return WGPlacement{}, err
		}
		if replay, err := s.replayWGOperation(ctx, tx, input); err != nil {
			return WGPlacement{}, err
		} else if replay {
			if err := s.verifyRequestedInitialPolicy(ctx, tx, v.CommandID, policy); err != nil {
				return WGPlacement{}, err
			}
			return stored.WGPlacement, nil
		}
		return WGPlacement{}, ErrWGConflict
	}
	if !errors.Is(err, ErrWGNotFound) {
		return WGPlacement{}, wgError(ctx, err)
	}
	if v.PublicKey == iface.PublicKey {
		return WGPlacement{}, ErrWGConflict
	}

	var live int64
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM wireguard_placements WHERE node_id=$1 AND interface_id=$2 AND state NOT IN ('retired','cancelled_retired','epoch_retired')`, v.NodeID, v.InterfaceID).Scan(&live); err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if live >= int64(wireguard.MaxPeersPerInterface) {
		return WGPlacement{}, ErrWGExhausted
	}
	address, err := freeWGAddress(ctx, tx, iface)
	if err != nil {
		return WGPlacement{}, err
	}
	p := WGPlacement{NodeID: v.NodeID, ResourceID: v.ResourceID, InterfaceID: v.InterfaceID, Generation: 1, Revision: 1, CredentialRevision: 1, PublicKey: v.PublicKey, AddressIPv4: address, PSKRef: wireguard.SecretRef{ID: v.PSKBinding.SecretID, Version: v.PSKBinding.Version}, PrivateRef: wireguard.SecretRef{ID: v.PrivateBinding.SecretID, Version: v.PrivateBinding.Version}, State: "pending"}
	p.Policy = policy
	if wireguard.ValidatePlacement(wireguard.PeerSpec{AddressIPv4: address}, iface.Pool, iface.ServerAddress) != nil {
		return WGPlacement{}, ErrWGStorage
	}

	material := []struct {
		b secretbox.Binding
		e secretbox.Envelope
	}{{v.PSKBinding, v.PSKEnvelope}, {v.PrivateBinding, v.PrivateEnvelope}}
	if material[1].b.SecretID < material[0].b.SecretID {
		material[0], material[1] = material[1], material[0]
	}
	for _, item := range material {
		if err = s.secrets.PutTx(ctx, tx, item.b, item.e); err != nil {
			return WGPlacement{}, wgError(ctx, err)
		}
	}
	p.Command, err = wgCommand(p, v.CommandID, "ensure")
	if err != nil {
		return WGPlacement{}, err
	}
	inserted, err := PublishTx(ctx, tx, p.Command)
	if err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if !inserted {
		return WGPlacement{}, ErrWGConflict
	}
	_, err = tx.Exec(ctx, `INSERT INTO wireguard_placements(node_id,resource_id,interface_id,generation,revision,credential_revision,public_key,address_ipv4,psk_secret_id,psk_version,private_secret_id,private_version,state,provision_command_id,command_id) VALUES($1,$2,$3,1,1,1,$4,$5::inet,$6,$7,$8,$9,'pending',$10,$10)`, p.NodeID, p.ResourceID, p.InterfaceID, p.PublicKey[:], p.AddressIPv4.String(), p.PSKRef.ID, p.PSKRef.Version, p.PrivateRef.ID, p.PrivateRef.Version, p.Command.ID)
	if err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if err = s.recordWGOperation(ctx, tx, input, p.Command.ID, p.Policy); err != nil {
		return WGPlacement{}, err
	}
	return p, nil
}

func (s *WireGuardStore) SuspendTx(ctx context.Context, tx pgx.Tx, nodeID, resourceID, operationID string, expectedGeneration, expectedRevision int64) (WGPlacement, error) {
	return s.removeWGVersion(ctx, tx, "suspend", nodeID, resourceID, operationID, expectedGeneration, expectedRevision)
}

func (s *WireGuardStore) RemoveVersionTx(ctx context.Context, tx pgx.Tx, nodeID, resourceID, operationID string, expectedGeneration, expectedRevision int64) (WGPlacement, error) {
	return s.removeWGVersion(ctx, tx, "remove", nodeID, resourceID, operationID, expectedGeneration, expectedRevision)
}

func (s *WireGuardStore) removeWGVersion(ctx context.Context, tx pgx.Tx, kind, nodeID, resourceID, operationID string, expectedGeneration, expectedRevision int64) (WGPlacement, error) {
	if err := s.ready(ctx, tx, true); err != nil {
		return WGPlacement{}, err
	}
	in := wgOperationInput{Kind: kind, OperationID: operationID, NodeID: nodeID, ResourceID: resourceID, ExpectedGeneration: expectedGeneration, ExpectedRevision: expectedRevision}
	if _, _, err := encodeWGOperation(in); err != nil {
		return WGPlacement{}, err
	}
	if replay, err := s.replayWGOperation(ctx, tx, in); err != nil {
		return WGPlacement{}, err
	} else if replay {
		v, err := lockedWGPlacement(ctx, tx, nodeID, resourceID)
		return v.WGPlacement, err
	}
	v, err := lockedWGPlacement(ctx, tx, nodeID, resourceID)
	if err != nil {
		return WGPlacement{}, err
	}
	if busy, err := wgRekeyInFlight(ctx, tx, nodeID, resourceID); err != nil {
		return WGPlacement{}, err
	} else if busy {
		return WGPlacement{}, ErrWGConflict
	}
	if err = s.ensureWGHistory(ctx, tx, v); err != nil {
		return WGPlacement{}, err
	}
	if replay, err := s.replayWGOperation(ctx, tx, in); err != nil {
		return WGPlacement{}, err
	} else if replay {
		return v.WGPlacement, nil
	}
	if v.Generation != expectedGeneration || v.Revision != expectedRevision {
		return WGPlacement{}, ErrWGConflict
	}
	if kind == "remove" && (v.State == "cancelled_disabled" || v.State == "cancelled_retired") {
		return s.CancelNeverDispatchedTx(ctx, tx, nodeID, resourceID, operationID, expectedGeneration, expectedRevision, true)
	}
	if kind == "remove" && v.State == "disabled" {
		if err = s.currentWGApplied(ctx, tx, v); err != nil {
			return WGPlacement{}, err
		}
		if _, err = tx.Exec(ctx, `UPDATE wireguard_placements SET state='retired' WHERE node_id=$1 AND resource_id=$2`, nodeID, resourceID); err != nil {
			return WGPlacement{}, wgError(ctx, err)
		}
		if err = s.recordWGOperation(ctx, tx, in, v.Command.ID, v.Policy); err != nil {
			return WGPlacement{}, err
		}
		v.State = "retired"
		return v.WGPlacement, nil
	}
	if v.State != "pending" && v.State != "active" {
		return WGPlacement{}, ErrWGConflict
	}
	if v.Revision == math.MaxInt64 {
		return WGPlacement{}, ErrWGInvalid
	}
	v.Revision++
	v.State = "removing"
	if kind == "suspend" {
		v.State = "disabling"
	}
	v.Command, err = wgCommand(v.WGPlacement, operationID, "remove")
	if err != nil {
		return WGPlacement{}, err
	}
	inserted, err := PublishTx(ctx, tx, v.Command)
	if err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if !inserted {
		return WGPlacement{}, ErrWGConflict
	}
	if _, err = tx.Exec(ctx, `UPDATE wireguard_placements SET revision=$3,state=$4,command_id=$5 WHERE node_id=$1 AND resource_id=$2`, nodeID, resourceID, v.Revision, v.State, operationID); err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if err = s.recordWGOperation(ctx, tx, in, operationID, v.Policy); err != nil {
		return WGPlacement{}, err
	}
	return v.WGPlacement, nil
}

func (s *WireGuardStore) ResumeTx(ctx context.Context, tx pgx.Tx, intent WGProvision, expectedGeneration, expectedRevision int64) (WGPlacement, error) {
	return s.resumePolicyTx(ctx, tx, intent, expectedGeneration, expectedRevision, wgpolicy.Snapshot{})
}
func (s *WireGuardStore) resumePolicyTx(ctx context.Context, tx pgx.Tx, intent WGProvision, expectedGeneration, expectedRevision int64, policy wgpolicy.Snapshot) (WGPlacement, error) {
	if err := s.ready(ctx, tx, true); err != nil {
		return WGPlacement{}, err
	}
	in := wgOperationInput{Kind: "resume", OperationID: intent.CommandID, NodeID: intent.NodeID, ResourceID: intent.ResourceID, ExpectedGeneration: expectedGeneration, ExpectedRevision: expectedRevision, Intent: &intent}
	if policy.Valid() {
		spec := policy.Spec()
		in.Policy = &spec
	}
	if _, _, err := encodeWGOperation(in); err != nil {
		return WGPlacement{}, err
	}
	if replay, err := s.replayWGOperation(ctx, tx, in); err != nil {
		return WGPlacement{}, err
	} else if replay {
		v, err := lockedWGPlacement(ctx, tx, intent.NodeID, intent.ResourceID)
		return v.WGPlacement, err
	}
	v, err := lockedWGPlacement(ctx, tx, intent.NodeID, intent.ResourceID)
	if err != nil {
		return WGPlacement{}, err
	}
	if busy, err := wgRekeyInFlight(ctx, tx, intent.NodeID, intent.ResourceID); err != nil {
		return WGPlacement{}, err
	} else if busy {
		return WGPlacement{}, ErrWGConflict
	}
	if err = s.ensureWGHistory(ctx, tx, v); err != nil {
		return WGPlacement{}, err
	}
	if replay, err := s.replayWGOperation(ctx, tx, in); err != nil {
		return WGPlacement{}, err
	} else if replay {
		return v.WGPlacement, nil
	}
	if v.Generation != expectedGeneration || v.Revision != expectedRevision || v.State != "disabled" && v.State != "cancelled_disabled" {
		return WGPlacement{}, ErrWGConflict
	}
	if v.Generation == math.MaxInt64 || v.PSKRef.Version == math.MaxInt64 || v.PrivateRef.Version == math.MaxInt64 {
		return WGPlacement{}, ErrWGInvalid
	}
	if intent.Generation != v.Generation+1 || intent.Revision != 1 || intent.CredentialRevision != v.CredentialRevision || intent.InterfaceID != v.InterfaceID || intent.PublicKey != v.PublicKey || intent.PSKBinding.SecretID != v.PSKRef.ID || intent.PSKBinding.Version != v.PSKRef.Version+1 || intent.PrivateBinding.SecretID != v.PrivateRef.ID || intent.PrivateBinding.Version != v.PrivateRef.Version+1 {
		return WGPlacement{}, ErrWGConflict
	}
	if v.State == "cancelled_disabled" {
		err = s.cancelledWGInactive(ctx, tx, v.NodeID, v.ResourceID)
	} else {
		err = s.currentWGApplied(ctx, tx, v)
	}
	if err != nil {
		return WGPlacement{}, err
	}
	material := []struct {
		b secretbox.Binding
		e secretbox.Envelope
	}{{intent.PSKBinding, intent.PSKEnvelope}, {intent.PrivateBinding, intent.PrivateEnvelope}}
	if material[1].b.SecretID < material[0].b.SecretID {
		material[0], material[1] = material[1], material[0]
	}
	for _, item := range material {
		if err = s.secrets.PutTx(ctx, tx, item.b, item.e); err != nil {
			return WGPlacement{}, wgError(ctx, err)
		}
	}
	if policy.Valid() {
		if err = s.validateWGTransitionPolicy(ctx, tx, v, policy, intent); err != nil {
			return WGPlacement{}, err
		}
		v.Policy = policy
	}
	v.Generation = intent.Generation
	if v.Policy.Valid() && !policy.Valid() {
		v.Policy, err = rebindWGPolicy(v.Policy, intent.Generation, intent.CommandID)
		if err != nil {
			return WGPlacement{}, err
		}
	}
	v.Revision = 1
	v.State = "pending"
	v.PSKRef.Version = intent.PSKBinding.Version
	v.PrivateRef.Version = intent.PrivateBinding.Version
	v.Command, err = wgCommand(v.WGPlacement, intent.CommandID, "ensure")
	if err != nil {
		return WGPlacement{}, err
	}
	inserted, err := PublishTx(ctx, tx, v.Command)
	if err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if !inserted {
		return WGPlacement{}, ErrWGConflict
	}
	_, err = tx.Exec(ctx, `UPDATE wireguard_placements SET generation=$3,revision=1,state='pending',psk_version=$4,private_version=$5,command_id=$6 WHERE node_id=$1 AND resource_id=$2`, v.NodeID, v.ResourceID, v.Generation, v.PSKRef.Version, v.PrivateRef.Version, intent.CommandID)
	if err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if err = s.recordWGOperation(ctx, tx, in, intent.CommandID, v.Policy); err != nil {
		return WGPlacement{}, err
	}
	return v.WGPlacement, nil
}

func (s *WireGuardStore) CompleteTx(ctx context.Context, tx pgx.Tx, d Delivery) (WGPlacement, error) {
	if err := s.ready(ctx, tx, true); err != nil {
		return WGPlacement{}, err
	}
	decoded, err := wireguard.DecodePeerCommand(d.Command)
	if err != nil || !validID(d.LeaseToken) || !bytes.Equal(d.Digest, decoded.Digest[:]) {
		return WGPlacement{}, ErrWGInvalid
	}
	v, err := lockedWGPlacement(ctx, tx, d.NodeID, d.ResourceID)
	if err != nil {
		return WGPlacement{}, err
	}
	if err := s.nativeEpochLost(ctx, tx, d.NodeID, d.ResourceID, d.Generation); err != nil {
		return WGPlacement{}, err
	}
	if err = s.ensureWGHistory(ctx, tx, v); err != nil {
		return WGPlacement{}, err
	}
	peer := decoded.Peer
	if d.Generation > v.Generation || peer.InterfaceID != v.InterfaceID || peer.AddressIPv4 != v.AddressIPv4 {
		return WGPlacement{}, ErrWGConflict
	}
	rows, err := tx.Query(ctx, `SELECT id::text FROM wireguard_operations WHERE node_id=$1 AND resource_id=$2 AND command_proof_id=$3 LIMIT 3`, d.NodeID, d.ResourceID, d.ID)
	if err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	var operations []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return WGPlacement{}, wgError(ctx, err)
		}
		operations = append(operations, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if len(operations) == 0 {
		return WGPlacement{}, ErrWGConflict
	}
	if len(operations) > 2 {
		return WGPlacement{}, ErrWGStorage
	}
	for _, id := range operations {
		if _, err = s.loadWGOperation(ctx, tx, id); err != nil {
			return WGPlacement{}, err
		}
	}
	proof, err := readWGCommandProof(ctx, tx, d.ID)
	if err != nil {
		return WGPlacement{}, err
	}
	if proof.decoded.Digest != decoded.Digest {
		return WGPlacement{}, ErrWGConflict
	}
	if v.Command.ID == d.ID && v.State == "rekey_removing" {
		return s.completeWGRekeyOld(ctx, tx, v, d)
	}
	state := v.State
	if v.Command.ID == d.ID {
		if v.Generation != d.Generation || v.Revision != d.Revision {
			return WGPlacement{}, ErrWGConflict
		}
		switch v.State {
		case "pending":
			if d.Operation != "ensure" {
				return WGPlacement{}, ErrWGConflict
			}
			state = "active"
		case "disabling":
			if d.Operation != "remove" {
				return WGPlacement{}, ErrWGConflict
			}
			state = "disabled"
		case "removing":
			if d.Operation != "remove" {
				return WGPlacement{}, ErrWGConflict
			}
			state = "retired"
		case "active", "disabled", "retired":
		default:
			return WGPlacement{}, ErrWGConflict
		}
	}
	if err = AcknowledgeTx(ctx, tx, d.NodeID, d.ID, d.LeaseToken, d.Digest); err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if v.Command.ID != d.ID || state == v.State {
		return v.WGPlacement, nil
	}
	if _, err = tx.Exec(ctx, `UPDATE wireguard_placements SET state=$3 WHERE node_id=$1 AND resource_id=$2`, v.NodeID, v.ResourceID, state); err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	v.State = state
	if state == "retired" {
		if _, err = tx.Exec(ctx, `UPDATE user_wireguard_bindings SET is_current=false WHERE node_id=$1 AND peer_resource_id=$2 AND is_current`, v.NodeID, v.ResourceID); err != nil {
			return WGPlacement{}, wgError(ctx, err)
		}
	}
	if state == "active" {
		if _, err = tx.Exec(ctx, `UPDATE wireguard_rekeys SET phase='active' WHERE node_id=$1 AND resource_id=$2 AND ensure_id=$3 AND phase='ensuring'`, v.NodeID, v.ResourceID, d.ID); err != nil {
			return WGPlacement{}, wgError(ctx, err)
		}
	}
	return v.WGPlacement, nil
}

func (s *WireGuardStore) Get(ctx context.Context, nodeID, resourceID string) (WGPlacement, error) {
	if err := s.ready(ctx, nil, false); err != nil {
		return WGPlacement{}, err
	}
	if !validID(nodeID) || !validID(resourceID) {
		return WGPlacement{}, ErrWGInvalid
	}
	v, err := readWGPlacement(s.pool.QueryRow(ctx, `SELECT `+wgPlacementColumns+wgPlacementFrom, nodeID, resourceID))
	if errors.Is(err, pgx.ErrNoRows) {
		return WGPlacement{}, ErrWGNotFound
	}
	if err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	return v.WGPlacement, nil
}

func (s *WireGuardStore) GetInterface(ctx context.Context, nodeID, interfaceID string) (WGInterface, error) {
	if err := s.ready(ctx, nil, false); err != nil {
		return WGInterface{}, err
	}
	if !validID(nodeID) || !validID(interfaceID) {
		return WGInterface{}, ErrWGInvalid
	}
	v, err := readWGInterface(s.pool.QueryRow(ctx, `SELECT `+wgInterfaceColumns+` FROM wireguard_interfaces WHERE node_id=$1 AND id=$2`, nodeID, interfaceID))
	if errors.Is(err, pgx.ErrNoRows) {
		return WGInterface{}, ErrWGNotFound
	}
	if err != nil {
		return WGInterface{}, wgError(ctx, err)
	}
	return v, nil
}

const wgOperationDomain = "apadana.wireguard.lifecycle.v2\x00"
const wgOperationMaxInput = 8192

type wgOperationInput struct {
	Kind                   string         `json:"kind"`
	OperationID            string         `json:"operation_id"`
	NodeID                 string         `json:"node_id"`
	ResourceID             string         `json:"resource_id"`
	ExpectedGeneration     int64          `json:"expected_generation"`
	ExpectedRevision       int64          `json:"expected_revision"`
	Intent                 *WGProvision   `json:"intent,omitempty"`
	ParentOperationID      string         `json:"parent_operation_id,omitempty"`
	ExpectedPolicyRevision int64          `json:"expected_policy_revision,omitempty"`
	Policy                 *wgpolicy.Spec `json:"policy,omitempty"`
	EpochLossDigest        *[32]byte      `json:"epoch_loss_digest,omitempty"`
	EpochCloseOperationID  *string        `json:"epoch_close_operation_id,omitempty"`
	ContinuityVersion      int64          `json:"continuity_policy_version,omitempty"`
}

type wgOperationRow struct {
	input     wgOperationInput
	canonical []byte
	digest    [32]byte
	proofID   string
	proof     wireguard.DecodedCommand
}

func validWGIntent(v WGProvision) bool {
	if !validID(v.CommandID) || !validID(v.NodeID) || !validID(v.ResourceID) || !validID(v.InterfaceID) || v.Generation < 1 || v.Revision != 1 || v.CredentialRevision < 1 || v.PublicKey == ([32]byte{}) || v.PSKBinding.SecretID == v.PrivateBinding.SecretID {
		return false
	}
	for _, b := range []secretbox.Binding{v.PSKBinding, v.PrivateBinding} {
		if secretbox.ValidateBinding(b) != nil || b.NodeID != v.NodeID || b.ResourceID != v.ResourceID || b.Generation != v.Generation || b.CredentialRevision != v.CredentialRevision {
			return false
		}
	}
	return v.PSKBinding.Kind == secretbox.KindWireGuardPSK && v.PrivateBinding.Kind == secretbox.KindWireGuardPrivateKey && secretbox.ValidateEnvelope(v.PSKEnvelope) == nil && secretbox.ValidateEnvelope(v.PrivateEnvelope) == nil
}

func encodeWGOperation(in wgOperationInput) ([]byte, [32]byte, error) {
	if !validID(in.OperationID) || !validID(in.NodeID) || !validID(in.ResourceID) {
		return nil, [32]byte{}, ErrWGInvalid
	}
	switch in.Kind {
	case "policy":
		if in.ExpectedGeneration < 1 || in.ExpectedRevision < 1 || in.ExpectedRevision == math.MaxInt64 || in.ExpectedPolicyRevision < 0 || in.ExpectedPolicyRevision == math.MaxInt64 || in.Intent != nil || in.Policy == nil {
			return nil, [32]byte{}, ErrWGInvalid
		}
		p, err := wgpolicy.New(*in.Policy)
		if err != nil || p.Spec().NodeID != in.NodeID || p.Spec().ResourceID != in.ResourceID || p.Spec().Generation != in.ExpectedGeneration || p.Spec().Revision != in.ExpectedPolicyRevision+1 {
			return nil, [32]byte{}, ErrWGInvalid
		}
		canonicalPolicy := p.Spec()
		in.Policy = &canonicalPolicy
	case "provision":
		if in.ExpectedGeneration != 0 || in.ExpectedRevision != 0 || in.Intent == nil || !validWGProvision(*in.Intent) {
			return nil, [32]byte{}, ErrWGInvalid
		}
	case "resume", "rekey", "rekey_apply", "recover_epoch":
		if in.ExpectedGeneration < 1 || in.ExpectedGeneration == math.MaxInt64 || in.ExpectedRevision < 1 || in.ExpectedRevision == math.MaxInt64 || in.Intent == nil || !validWGIntent(*in.Intent) || in.Intent.Generation != in.ExpectedGeneration+1 {
			return nil, [32]byte{}, ErrWGInvalid
		}
	case "suspend", "remove":
		if in.ExpectedGeneration < 1 || in.ExpectedRevision < 1 || in.ExpectedRevision == math.MaxInt64 || in.Intent != nil {
			return nil, [32]byte{}, ErrWGInvalid
		}
	default:
		return nil, [32]byte{}, ErrWGInvalid
	}
	if in.Kind != "policy" && in.ExpectedPolicyRevision != 0 || in.Policy != nil && in.Kind != "policy" && in.Kind != "resume" && in.Kind != "rekey" && in.Kind != "rekey_apply" && in.Kind != "recover_epoch" {
		return nil, [32]byte{}, ErrWGInvalid
	}
	if in.Policy != nil && in.Kind != "policy" {
		p, e := wgpolicy.New(*in.Policy)
		if e != nil || in.Intent == nil || p.Spec().NodeID != in.NodeID || p.Spec().ResourceID != in.ResourceID || p.Spec().Generation != in.Intent.Generation || p.Spec().Lifetime != in.Intent.CommandID {
			return nil, [32]byte{}, ErrWGInvalid
		}
		spec := p.Spec()
		in.Policy = &spec
	}
	if in.Kind == "recover_epoch" {
		if in.EpochLossDigest == nil || *in.EpochLossDigest == ([32]byte{}) || in.Policy == nil || in.EpochCloseOperationID != nil && !validID(*in.EpochCloseOperationID) || in.ContinuityVersion < 0 || in.ContinuityVersion > wgepoch.KnownContinuityVersion {
			return nil, [32]byte{}, ErrWGInvalid
		}
	} else if in.EpochLossDigest != nil || in.EpochCloseOperationID != nil || in.ContinuityVersion != 0 {
		return nil, [32]byte{}, ErrWGInvalid
	}
	if in.Kind == "rekey_apply" {
		if !validID(in.ParentOperationID) || in.ParentOperationID == in.OperationID {
			return nil, [32]byte{}, ErrWGInvalid
		}
	} else if in.ParentOperationID != "" {
		return nil, [32]byte{}, ErrWGInvalid
	}
	if in.Kind == "rekey" && (in.Intent == nil || in.Intent.CommandID == in.OperationID) {
		return nil, [32]byte{}, ErrWGInvalid
	}
	if in.Intent != nil && ((in.Kind != "rekey" && in.Intent.CommandID != in.OperationID) || in.Intent.NodeID != in.NodeID || in.Intent.ResourceID != in.ResourceID) {
		return nil, [32]byte{}, ErrWGInvalid
	}
	raw, err := json.Marshal(in)
	if err != nil || len(raw) > wgOperationMaxInput {
		return nil, [32]byte{}, ErrWGInvalid
	}
	h := sha256.New()
	domain := wgOperationDomain
	if in.Kind == "rekey" || in.Kind == "rekey_apply" {
		domain = "apadana.wireguard.rekey.v3\x00"
	}
	if in.Kind == "recover_epoch" {
		domain = "apadana.wireguard.native-epoch.v1\x00"
	}
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write(raw)
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return raw, digest, nil
}

func wgProvisionOperation(v WGProvision) wgOperationInput {
	return wgOperationInput{Kind: "provision", OperationID: v.CommandID, NodeID: v.NodeID, ResourceID: v.ResourceID, Intent: &v}
}

type wgCommandProof struct {
	decoded        wireguard.DecodedCommand
	state          string
	completedToken *string
}

func readWGCommandProof(ctx context.Context, tx pgx.Tx, id string) (wgCommandProof, error) {
	var p wgCommandProof
	var c wire.Command
	var digest []byte
	err := tx.QueryRow(ctx, `SELECT id::text,node_id::text,resource_id::text,generation,revision,operation,payload,digest,state,completed_lease_token::text FROM sync_commands WHERE id=$1`, id).Scan(&c.ID, &c.NodeID, &c.ResourceID, &c.Generation, &c.Revision, &c.Operation, &c.Payload, &digest, &p.state, &p.completedToken)
	if err != nil {
		return wgCommandProof{}, wgError(ctx, err)
	}
	p.decoded, err = wireguard.DecodePeerCommand(c)
	if err != nil || !bytes.Equal(p.decoded.Digest[:], digest) {
		return wgCommandProof{}, ErrWGStorage
	}
	return p, nil
}

func (s *WireGuardStore) verifyWGIntentSecrets(ctx context.Context, tx pgx.Tx, v WGProvision) error {
	for _, item := range []struct {
		b secretbox.Binding
		e secretbox.Envelope
	}{{v.PSKBinding, v.PSKEnvelope}, {v.PrivateBinding, v.PrivateEnvelope}} {
		b, e, err := readSecret(tx.QueryRow(ctx, `SELECT `+secretSelectColumns+` FROM protocol_secrets WHERE secret_id=$1 AND version=$2`, item.b.SecretID, item.b.Version))
		if errors.Is(err, pgx.ErrNoRows) {
			folded, ferr := replacedSecretFolded(ctx, tx, item.b)
			if ferr != nil {
				return ferr
			}
			if folded {
				continue
			}
			return wgError(ctx, err)
		}
		if err != nil {
			return wgError(ctx, err)
		}
		if b != item.b || e != item.e {
			return ErrWGStorage
		}
	}
	return nil
}

func replacedSecretFolded(ctx context.Context, tx pgx.Tx, b secretbox.Binding) (bool, error) {
	var pskID, privateID string
	var pskVersion, privateVersion int64
	err := tx.QueryRow(ctx, `SELECT psk_secret_id::text,psk_version,private_secret_id::text,private_version FROM wireguard_placements WHERE node_id=$1 AND resource_id=$2`, b.NodeID, b.ResourceID).Scan(&pskID, &pskVersion, &privateID, &privateVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, wgError(ctx, err)
	}
	switch b.Kind {
	case secretbox.KindWireGuardPSK:
		return b.SecretID == pskID && b.Version < pskVersion, nil
	case secretbox.KindWireGuardPrivateKey:
		return b.SecretID == privateID && b.Version < privateVersion, nil
	default:
		return false, nil
	}
}

func (s *WireGuardStore) verifyWGOperationProof(ctx context.Context, tx pgx.Tx, in wgOperationInput, proofID string) (wireguard.DecodedCommand, error) {
	p, err := readWGCommandProof(ctx, tx, proofID)
	if err != nil {
		return wireguard.DecodedCommand{}, err
	}
	c, peer := p.decoded.Envelope, p.decoded.Peer
	if c.NodeID != in.NodeID || c.ResourceID != in.ResourceID {
		return wireguard.DecodedCommand{}, ErrWGStorage
	}
	if in.Kind == "policy" {
		return s.verifyWGPolicyOperation(ctx, tx, in, proofID, p.decoded)
	}
	if in.Kind == "rekey" {
		return s.verifyWGRekeyParent(ctx, tx, in, p)
	}
	if in.Intent != nil {
		v := in.Intent
		if proofID != in.OperationID || c.Operation != "ensure" || c.Generation != v.Generation || c.Revision != 1 || peer.InterfaceID != v.InterfaceID || peer.PublicKey != v.PublicKey || peer.CredentialRevision != v.CredentialRevision || peer.PresharedKeyRef == nil || *peer.PresharedKeyRef != (wireguard.SecretRef{ID: v.PSKBinding.SecretID, Version: v.PSKBinding.Version}) {
			return wireguard.DecodedCommand{}, ErrWGStorage
		}
		if err := s.verifyWGIntentSecrets(ctx, tx, *v); err != nil {
			return wireguard.DecodedCommand{}, err
		}
		if in.Kind == "resume" && in.ExpectedGeneration == 1 && in.ExpectedRevision == 1 {
			if err := s.cancelledWGInactive(ctx, tx, in.NodeID, in.ResourceID); err != nil {
				return wireguard.DecodedCommand{}, err
			}
		}
		if in.Kind == "resume" && p.decoded.Policy.Valid() {
			if err := s.verifyWGResumePolicy(ctx, tx, in, p.decoded); err != nil {
				return wireguard.DecodedCommand{}, err
			}
		}
		if in.Kind == "recover_epoch" {
			if err := s.verifyWGEpochRecoveryProof(ctx, tx, in, p.decoded); err != nil {
				return wireguard.DecodedCommand{}, err
			}
		}
		if in.Kind == "rekey_apply" {
			if err := s.verifyWGRekeyChild(ctx, tx, in, p.decoded); err != nil {
				return wireguard.DecodedCommand{}, err
			}
		}
		return p.decoded, nil
	}
	if c.Operation != "remove" || c.Generation != in.ExpectedGeneration {
		return wireguard.DecodedCommand{}, ErrWGStorage
	}
	if _, err := s.verifyWGRemoveLineage(ctx, tx, p.decoded); err != nil {
		return wireguard.DecodedCommand{}, err
	}
	if proofID == in.OperationID {
		if c.Revision != in.ExpectedRevision+1 {
			return wireguard.DecodedCommand{}, ErrWGStorage
		}
	} else {

		if in.Kind != "remove" || c.Revision != in.ExpectedRevision || p.state != "applied" || p.completedToken == nil || !validID(*p.completedToken) {
			return wireguard.DecodedCommand{}, ErrWGStorage
		}
	}
	return p.decoded, nil
}

func (s *WireGuardStore) loadWGOperationCore(ctx context.Context, tx pgx.Tx, id string) (wgOperationRow, error) {
	var op wgOperationRow
	var node, resource, kind string
	var raw, digest []byte
	err := tx.QueryRow(ctx, `SELECT node_id::text,resource_id::text,kind,input_digest,input_json,command_proof_id::text FROM wireguard_operations WHERE id=$1`, id).Scan(&node, &resource, &kind, &digest, &raw, &op.proofID)
	if errors.Is(err, pgx.ErrNoRows) {
		return wgOperationRow{}, pgx.ErrNoRows
	}
	if err != nil {
		return wgOperationRow{}, wgError(ctx, err)
	}
	if len(raw) > wgOperationMaxInput || len(digest) != 32 || !validID(op.proofID) {
		return wgOperationRow{}, ErrWGStorage
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&op.input) != nil {
		return wgOperationRow{}, ErrWGStorage
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return wgOperationRow{}, ErrWGStorage
	}
	op.canonical, op.digest, err = encodeWGOperation(op.input)
	if err != nil || !bytes.Equal(raw, op.canonical) || !bytes.Equal(digest, op.digest[:]) || op.digest == ([32]byte{}) || op.input.OperationID != id || op.input.NodeID != node || op.input.ResourceID != resource || op.input.Kind != kind {
		return wgOperationRow{}, ErrWGStorage
	}
	return op, nil
}

func (s *WireGuardStore) loadWGOperation(ctx context.Context, tx pgx.Tx, id string) (wgOperationRow, error) {
	op, err := s.loadWGOperationCore(ctx, tx, id)
	if err != nil {
		return wgOperationRow{}, err
	}
	op.proof, err = s.verifyWGOperationProof(ctx, tx, op.input, op.proofID)
	if err != nil {
		return wgOperationRow{}, err
	}
	if op.proof.Policy.Valid() {
		if err := s.verifyWGPolicyCommand(ctx, tx, op.proof); err != nil {
			return wgOperationRow{}, err
		}
	}

	var iface, address string
	if err = tx.QueryRow(ctx, `SELECT interface_id::text,address_ipv4::text FROM wireguard_placements WHERE node_id=$1 AND resource_id=$2`, op.input.NodeID, op.input.ResourceID).Scan(&iface, &address); err != nil {
		return wgOperationRow{}, wgError(ctx, err)
	}
	parsed, err := netip.ParsePrefix(address)
	if err != nil || op.proof.Peer.InterfaceID != iface || op.proof.Peer.AddressIPv4 != parsed {
		return wgOperationRow{}, ErrWGStorage
	}
	return op, nil
}

func (s *WireGuardStore) wgGenerationEnsure(ctx context.Context, tx pgx.Tx, node, resource string, generation int64) (wgOperationRow, error) {
	var id string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM sync_commands WHERE node_id=$1 AND resource_id=$2 AND generation=$3 AND revision=1 AND operation='ensure'`, node, resource, generation).Scan(&id); err != nil {
		return wgOperationRow{}, wgError(ctx, err)
	}
	op, err := s.loadWGOperationCore(ctx, tx, id)
	if err != nil {
		return wgOperationRow{}, wgError(ctx, err)
	}
	if op.input.Intent == nil || (op.input.Kind != "provision" && op.input.Kind != "resume" && op.input.Kind != "rekey_apply" && op.input.Kind != "recover_epoch") || op.proofID != id {
		return wgOperationRow{}, ErrWGStorage
	}
	op.proof, err = s.verifyWGOperationProof(ctx, tx, op.input, id)
	if err != nil {
		return wgOperationRow{}, err
	}
	if op.proof.Policy.Valid() {
		if err := s.verifyWGPolicyCommand(ctx, tx, op.proof); err != nil {
			return wgOperationRow{}, err
		}
	}
	return op, nil
}

func (s *WireGuardStore) verifyWGRemoveLineage(ctx context.Context, tx pgx.Tx, p wireguard.DecodedCommand) (wgOperationRow, error) {
	c := p.Envelope
	ensure, err := s.wgGenerationEnsure(ctx, tx, c.NodeID, c.ResourceID, c.Generation)
	if err != nil {
		return wgOperationRow{}, err
	}
	old := ensure.proof.Peer
	if c.Operation != "remove" || old.InterfaceID != p.Peer.InterfaceID || old.AddressIPv4 != p.Peer.AddressIPv4 || old.PublicKey != p.Peer.PublicKey || old.CredentialRevision != p.Peer.CredentialRevision {
		return wgOperationRow{}, ErrWGStorage
	}
	return ensure, nil
}

func (s *WireGuardStore) replayWGOperation(ctx context.Context, tx pgx.Tx, in wgOperationInput) (bool, error) {
	raw, digest, err := encodeWGOperation(in)
	if err != nil {
		return false, err
	}
	op, err := s.loadWGOperation(ctx, tx, in.OperationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if op.digest != digest || !bytes.Equal(op.canonical, raw) {
		return false, ErrWGConflict
	}
	return true, nil
}

func (s *WireGuardStore) recordWGOperation(ctx context.Context, tx pgx.Tx, in wgOperationInput, proofID string, policies ...wgpolicy.Snapshot) error {
	raw, digest, err := encodeWGOperation(in)
	if err != nil {
		return err
	}
	if !validID(proofID) {
		return ErrWGInvalid
	}
	_, err = tx.Exec(ctx, `INSERT INTO wireguard_operations(id,node_id,resource_id,kind,input_digest,input_json,command_proof_id) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(id) DO NOTHING`, in.OperationID, in.NodeID, in.ResourceID, in.Kind, digest[:], raw, proofID)
	if err != nil {
		return wgError(ctx, err)
	}
	if len(policies) > 1 {
		return ErrWGInvalid
	}
	if len(policies) == 1 && policies[0].Valid() {
		proof, err := readWGCommandProof(ctx, tx, proofID)
		if err != nil {
			return err
		}
		if proof.decoded.Policy.Digest() != policies[0].Digest() {
			return ErrWGStorage
		}
		if err = s.recordWGPolicyCommand(ctx, tx, proof.decoded, in.Kind); err != nil {
			return err
		}
	}
	op, err := s.loadWGOperation(ctx, tx, in.OperationID)
	if err != nil {
		return err
	}
	if op.digest != digest || !bytes.Equal(op.canonical, raw) || op.proofID != proofID {
		return ErrWGConflict
	}
	return nil
}

func lockedWGPlacement(ctx context.Context, tx pgx.Tx, node, resource string) (wgPlacementRow, error) {

	var lockedResource string
	err := tx.QueryRow(ctx, `SELECT resource_id::text FROM wireguard_placements WHERE node_id=$1 AND resource_id=$2 FOR UPDATE`, node, resource).Scan(&lockedResource)
	if errors.Is(err, pgx.ErrNoRows) {
		return wgPlacementRow{}, ErrWGNotFound
	}
	if err != nil {
		return wgPlacementRow{}, wgError(ctx, err)
	}
	v, err := readWGPlacement(tx.QueryRow(ctx, `SELECT `+wgPlacementColumns+wgPlacementFrom, node, resource))
	if errors.Is(err, pgx.ErrNoRows) {
		return wgPlacementRow{}, ErrWGStorage
	}
	if err != nil {
		return wgPlacementRow{}, wgError(ctx, err)
	}
	return v, nil
}

func (s *WireGuardStore) ensureWGHistory(ctx context.Context, tx pgx.Tx, v wgPlacementRow) error {
	initial, err := s.loadWGOperation(ctx, tx, v.provisionID)
	if errors.Is(err, pgx.ErrNoRows) {
		if v.Generation != 1 {
			return ErrWGStorage
		}
		proof, err := readWGCommandProof(ctx, tx, v.provisionID)
		if err != nil {
			return err
		}
		c, peer := proof.decoded.Envelope, proof.decoded.Peer
		if proof.decoded.Policy.Valid() {
			return ErrWGStorage
		}
		if c.Operation != "ensure" || c.Generation != 1 || c.Revision != 1 || c.NodeID != v.NodeID || c.ResourceID != v.ResourceID || peer.InterfaceID != v.InterfaceID || peer.PublicKey != v.PublicKey || peer.AddressIPv4 != v.AddressIPv4 || peer.CredentialRevision != v.CredentialRevision || peer.PresharedKeyRef == nil || *peer.PresharedKeyRef != v.PSKRef {
			return ErrWGStorage
		}
		pskBinding, pskEnvelope, err := readSecret(tx.QueryRow(ctx, `SELECT `+secretSelectColumns+` FROM protocol_secrets WHERE secret_id=$1 AND version=$2`, v.PSKRef.ID, v.PSKRef.Version))
		if err != nil {
			return wgError(ctx, err)
		}
		privateBinding, privateEnvelope, err := readSecret(tx.QueryRow(ctx, `SELECT `+secretSelectColumns+` FROM protocol_secrets WHERE secret_id=$1 AND version=$2`, v.PrivateRef.ID, v.PrivateRef.Version))
		if err != nil {
			return wgError(ctx, err)
		}
		intent := WGProvision{CommandID: v.provisionID, NodeID: v.NodeID, ResourceID: v.ResourceID, InterfaceID: v.InterfaceID, Generation: 1, Revision: 1, CredentialRevision: v.CredentialRevision, PublicKey: v.PublicKey, PSKBinding: pskBinding, PrivateBinding: privateBinding, PSKEnvelope: pskEnvelope, PrivateEnvelope: privateEnvelope}
		if !validWGProvision(intent) {
			return ErrWGStorage
		}
		if err = s.recordWGOperation(ctx, tx, wgProvisionOperation(intent), v.provisionID); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else if initial.input.Kind != "provision" || initial.proofID != v.provisionID || initial.input.NodeID != v.NodeID || initial.input.ResourceID != v.ResourceID {
		return ErrWGStorage
	}
	if v.Command.ID != v.provisionID {
		current, err := s.loadWGOperation(ctx, tx, v.Command.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			if v.Policy.Valid() {
				return ErrWGStorage
			}
			if v.Generation != 1 || v.Revision != 2 || v.Command.Operation != "remove" || (v.State != "removing" && v.State != "retired") {
				return ErrWGStorage
			}
			in := wgOperationInput{Kind: "remove", OperationID: v.Command.ID, NodeID: v.NodeID, ResourceID: v.ResourceID, ExpectedGeneration: 1, ExpectedRevision: 1}
			if err = s.recordWGOperation(ctx, tx, in, v.Command.ID); err != nil {
				return err
			}
		} else if err != nil {
			return err
		} else if current.proofID != v.Command.ID || current.input.NodeID != v.NodeID || current.input.ResourceID != v.ResourceID {
			return ErrWGStorage
		}
	}

	var ensureID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM sync_commands WHERE node_id=$1 AND resource_id=$2 AND generation=$3 AND revision=1 AND operation='ensure'`, v.NodeID, v.ResourceID, v.Generation).Scan(&ensureID)
	if err != nil {
		return wgError(ctx, err)
	}
	ensure, err := s.loadWGOperation(ctx, tx, ensureID)
	if err != nil {
		return err
	}
	if ensure.input.Intent == nil {
		return ErrWGStorage
	}
	intent := ensure.input.Intent
	if intent.Generation != v.Generation || intent.CredentialRevision != v.CredentialRevision || intent.PublicKey != v.PublicKey || intent.PSKBinding.SecretID != v.PSKRef.ID || intent.PSKBinding.Version != v.PSKRef.Version || intent.PrivateBinding.SecretID != v.PrivateRef.ID || intent.PrivateBinding.Version != v.PrivateRef.Version {
		return ErrWGStorage
	}
	return nil
}

func (s *WireGuardStore) currentWGApplied(ctx context.Context, tx pgx.Tx, v wgPlacementRow) error {
	if e := s.nativeEpochLost(ctx, tx, v.NodeID, v.ResourceID, v.Generation); e != nil {
		return e
	}
	p, err := readWGCommandProof(ctx, tx, v.Command.ID)
	if err != nil {
		return err
	}
	if p.state != "applied" || p.completedToken == nil || !validID(*p.completedToken) {
		return ErrWGStorage
	}
	var current bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sync_resources WHERE node_id=$1 AND resource_id=$2 AND command_id=$3 AND generation=$4 AND revision=$5 AND digest=$6)`, v.NodeID, v.ResourceID, v.Command.ID, v.Generation, v.Revision, p.decoded.Digest[:]).Scan(&current)
	if err != nil {
		return wgError(ctx, err)
	}
	if !current {
		return ErrWGStorage
	}
	return nil
}

type wgRekeyPrepared struct {
	ID, NodeID, ResourceID, InterfaceID       string
	Address                                   netip.Prefix
	OldGeneration, OldRevision, OldCredential int64
	OldKey                                    [32]byte
	Command                                   wire.Command
	NewCredential                             int64
	NewKey                                    [32]byte
	Digest                                    [32]byte
	Phase                                     string
}

func readWGRekey(ctx context.Context, tx pgx.Tx, id string) (wgRekeyPrepared, error) {
	var r wgRekeyPrepared
	var address string
	var oldKey, newKey, digest []byte
	err := tx.QueryRow(ctx, `SELECT operation_id::text,node_id::text,resource_id::text,interface_id::text,address_ipv4::text,old_generation,old_revision,old_credential_revision,old_public_key,ensure_id::text,new_generation,new_credential_revision,new_public_key,ensure_digest,ensure_payload,phase FROM wireguard_rekeys WHERE operation_id=$1`, id).Scan(&r.ID, &r.NodeID, &r.ResourceID, &r.InterfaceID, &address, &r.OldGeneration, &r.OldRevision, &r.OldCredential, &oldKey, &r.Command.ID, &r.Command.Generation, &r.NewCredential, &newKey, &digest, &r.Command.Payload, &r.Phase)
	if err != nil {
		return wgRekeyPrepared{}, wgError(ctx, err)
	}
	if len(oldKey) != 32 || len(newKey) != 32 || len(digest) != 32 {
		return wgRekeyPrepared{}, ErrWGStorage
	}
	copy(r.OldKey[:], oldKey)
	copy(r.NewKey[:], newKey)
	copy(r.Digest[:], digest)
	r.Address, err = netip.ParsePrefix(address)
	if err != nil {
		return wgRekeyPrepared{}, ErrWGStorage
	}
	r.Command.NodeID = r.NodeID
	r.Command.ResourceID = r.ResourceID
	r.Command.Revision = 1
	r.Command.Operation = "ensure"
	decoded, err := wireguard.DecodePeerCommand(r.Command)
	if err != nil || decoded.Digest != r.Digest || decoded.Peer.InterfaceID != r.InterfaceID || decoded.Peer.AddressIPv4 != r.Address || decoded.Peer.PublicKey != r.NewKey || decoded.Peer.CredentialRevision != r.NewCredential || r.OldGeneration < 1 || r.OldGeneration == math.MaxInt64 || r.Command.Generation != r.OldGeneration+1 || r.OldCredential < 1 || r.OldCredential == math.MaxInt64 || r.NewCredential != r.OldCredential+1 || r.OldKey == r.NewKey || (r.Phase != "removing" && r.Phase != "ensuring" && r.Phase != "active") {
		return wgRekeyPrepared{}, ErrWGStorage
	}
	r.Command = decoded.Envelope
	var coherent bool
	if r.Phase == "removing" {
		err = tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM sync_commands WHERE id=$1)`, r.Command.ID).Scan(&coherent)
	} else {
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sync_commands WHERE id=$1 AND node_id=$2 AND resource_id=$3 AND generation=$4 AND revision=$5 AND operation='remove' AND state='applied' AND completed_lease_token IS NOT NULL)
 AND EXISTS(SELECT 1 FROM sync_commands WHERE id=$6 AND node_id=$2 AND resource_id=$3 AND generation=$7 AND revision=1 AND operation='ensure' AND digest=$8 AND ($9<>'active' OR state='applied' AND completed_lease_token IS NOT NULL))`, r.ID, r.NodeID, r.ResourceID, r.OldGeneration, r.OldRevision, r.Command.ID, r.Command.Generation, r.Digest[:], r.Phase).Scan(&coherent)
	}
	if err != nil {
		return wgRekeyPrepared{}, wgError(ctx, err)
	}
	if !coherent {
		return wgRekeyPrepared{}, ErrWGStorage
	}
	return r, nil
}

func wgRekeyInFlight(ctx context.Context, tx pgx.Tx, node, resource string) (bool, error) {
	var busy bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM wireguard_rekeys WHERE node_id=$1 AND resource_id=$2 AND phase<>'active')`, node, resource).Scan(&busy)
	if err != nil {
		return false, wgError(ctx, err)
	}
	return busy, nil
}

func preparedWGCommand(in wgOperationInput, old wireguard.DecodedCommand) (wire.Command, error) {
	if in.Intent == nil {
		return wire.Command{}, ErrWGStorage
	}
	v := in.Intent
	p := WGPlacement{NodeID: in.NodeID, ResourceID: in.ResourceID, InterfaceID: v.InterfaceID, Generation: v.Generation, Revision: 1, CredentialRevision: v.CredentialRevision, PublicKey: v.PublicKey, AddressIPv4: old.Peer.AddressIPv4, PSKRef: wireguard.SecretRef{ID: v.PSKBinding.SecretID, Version: v.PSKBinding.Version}}
	if in.Policy != nil {
		var err error
		p.Policy, err = wgpolicy.New(*in.Policy)
		if err != nil {
			return wire.Command{}, ErrWGStorage
		}
	} else if old.Policy.Valid() {
		var err error
		p.Policy, err = rebindWGPolicy(old.Policy, v.Generation, v.CommandID)
		if err != nil {
			return wire.Command{}, err
		}
	}
	return wgCommand(p, v.CommandID, "ensure")
}

func validateWGPrepared(r wgRekeyPrepared, in wgOperationInput, old wireguard.DecodedCommand) error {
	c, err := preparedWGCommand(in, old)
	if err != nil {
		return ErrWGStorage
	}
	_, digest, err := normalize(c)
	if err != nil || !bytes.Equal(digest, r.Digest[:]) || r.ID != in.OperationID || r.NodeID != in.NodeID || r.ResourceID != in.ResourceID || r.InterfaceID != old.Peer.InterfaceID || r.Address != old.Peer.AddressIPv4 || r.OldGeneration != old.Envelope.Generation || r.OldRevision != old.Envelope.Revision || r.OldCredential != old.Peer.CredentialRevision || r.OldKey != old.Peer.PublicKey || r.Command.ID != c.ID || !bytes.Equal(r.Command.Payload, c.Payload) {
		return ErrWGStorage
	}
	return nil
}

func (s *WireGuardStore) verifyWGRekeyParent(ctx context.Context, tx pgx.Tx, in wgOperationInput, p wgCommandProof) (wireguard.DecodedCommand, error) {
	c, peer := p.decoded.Envelope, p.decoded.Peer
	if c.ID != in.OperationID || c.Operation != "remove" || c.Generation != in.ExpectedGeneration || c.Revision != in.ExpectedRevision+1 || in.Intent == nil {
		return wireguard.DecodedCommand{}, ErrWGStorage
	}
	old, err := s.verifyWGRemoveLineage(ctx, tx, p.decoded)
	if err != nil {
		return wireguard.DecodedCommand{}, err
	}
	prior := old.input.Intent
	v := in.Intent
	if prior == nil || peer.CredentialRevision == math.MaxInt64 || prior.PSKBinding.Version == math.MaxInt64 || prior.PrivateBinding.Version == math.MaxInt64 || v.CredentialRevision != peer.CredentialRevision+1 || v.PublicKey == peer.PublicKey || v.InterfaceID != peer.InterfaceID || v.PSKBinding.SecretID != prior.PSKBinding.SecretID || v.PrivateBinding.SecretID != prior.PrivateBinding.SecretID || v.PSKBinding.Version != prior.PSKBinding.Version+1 || v.PrivateBinding.Version != prior.PrivateBinding.Version+1 {
		return wireguard.DecodedCommand{}, ErrWGStorage
	}
	if err = s.verifyWGIntentSecrets(ctx, tx, *v); err != nil {
		return wireguard.DecodedCommand{}, err
	}
	r, err := readWGRekey(ctx, tx, in.OperationID)
	if err != nil {
		return wireguard.DecodedCommand{}, err
	}
	if err = validateWGPrepared(r, in, p.decoded); err != nil {
		return wireguard.DecodedCommand{}, err
	}
	return p.decoded, nil
}

func (s *WireGuardStore) verifyWGRekeyChild(ctx context.Context, tx pgx.Tx, in wgOperationInput, proof wireguard.DecodedCommand) error {
	parent, err := s.loadWGOperationCore(ctx, tx, in.ParentOperationID)
	if err != nil {
		return wgError(ctx, err)
	}
	if parent.input.Kind != "rekey" || parent.input.Intent == nil || in.Intent == nil || *parent.input.Intent != *in.Intent || parent.input.ExpectedGeneration != in.ExpectedGeneration || parent.input.ExpectedRevision != in.ExpectedRevision || parent.input.NodeID != in.NodeID || parent.input.ResourceID != in.ResourceID || parent.proofID != in.ParentOperationID {
		return ErrWGStorage
	}
	if (parent.input.Policy == nil) != (in.Policy == nil) {
		return ErrWGStorage
	}
	if in.Policy != nil {
		a, e := wgpolicy.New(*in.Policy)
		b, other := wgpolicy.New(*parent.input.Policy)
		if e != nil || other != nil || a.Digest() != b.Digest() || a.Digest() != proof.Policy.Digest() {
			return ErrWGStorage
		}
	}
	old, err := readWGCommandProof(ctx, tx, parent.proofID)
	if err != nil {
		return err
	}
	if old.state != "applied" || old.completedToken == nil || !validID(*old.completedToken) || old.decoded.Envelope.Operation != "remove" || old.decoded.Envelope.Generation != in.ExpectedGeneration || old.decoded.Envelope.Revision != in.ExpectedRevision+1 {
		return ErrWGStorage
	}
	r, err := readWGRekey(ctx, tx, parent.proofID)
	if err != nil {
		return err
	}
	if r.Phase == "removing" || r.Command.ID != in.OperationID || r.Digest != proof.Digest || validateWGPrepared(r, parent.input, old.decoded) != nil {
		return ErrWGStorage
	}
	return nil
}

func lockWGRekeyIDs(ctx context.Context, tx pgx.Tx, v wgPlacementRow, ids ...string) error {

	var current string
	if err := tx.QueryRow(ctx, `SELECT command_id::text FROM sync_resources WHERE node_id=$1 AND resource_id=$2 FOR UPDATE`, v.NodeID, v.ResourceID).Scan(&current); err != nil {
		return wgError(ctx, err)
	}
	if current != v.Command.ID {
		return ErrWGConflict
	}
	sort.Strings(ids)
	for _, id := range ids {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(1095784263,hashtext($1))`, id); err != nil {
			return wgError(ctx, err)
		}
	}
	return nil
}

func (s *WireGuardStore) RekeyTx(ctx context.Context, tx pgx.Tx, intent WGProvision, removeCommandID string, expectedGeneration, expectedRevision int64) (WGPlacement, error) {
	return s.rekeyPolicyTx(ctx, tx, intent, removeCommandID, expectedGeneration, expectedRevision, wgpolicy.Snapshot{})
}
func (s *WireGuardStore) rekeyPolicyTx(ctx context.Context, tx pgx.Tx, intent WGProvision, removeCommandID string, expectedGeneration, expectedRevision int64, policy wgpolicy.Snapshot) (WGPlacement, error) {
	if err := s.ready(ctx, tx, true); err != nil {
		return WGPlacement{}, err
	}
	in := wgOperationInput{Kind: "rekey", OperationID: removeCommandID, NodeID: intent.NodeID, ResourceID: intent.ResourceID, ExpectedGeneration: expectedGeneration, ExpectedRevision: expectedRevision, Intent: &intent}
	if policy.Valid() {
		spec := policy.Spec()
		in.Policy = &spec
	}
	if _, _, err := encodeWGOperation(in); err != nil {
		return WGPlacement{}, err
	}
	if replay, err := s.replayWGOperation(ctx, tx, in); err != nil {
		return WGPlacement{}, err
	} else if replay {
		v, err := lockedWGPlacement(ctx, tx, intent.NodeID, intent.ResourceID)
		return v.WGPlacement, err
	}
	iface, err := readWGInterface(tx.QueryRow(ctx, `SELECT `+wgInterfaceColumns+` FROM wireguard_interfaces WHERE node_id=$1 AND id=$2 FOR UPDATE`, intent.NodeID, intent.InterfaceID))
	if errors.Is(err, pgx.ErrNoRows) {
		return WGPlacement{}, ErrWGNotFound
	}
	if err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	v, err := lockedWGPlacement(ctx, tx, intent.NodeID, intent.ResourceID)
	if err != nil {
		return WGPlacement{}, err
	}
	if replay, err := s.replayWGOperation(ctx, tx, in); err != nil {
		return WGPlacement{}, err
	} else if replay {
		return v.WGPlacement, nil
	}
	if v.State != "active" || v.Generation != expectedGeneration || v.Revision != expectedRevision {
		return WGPlacement{}, ErrWGConflict
	}
	if v.Generation == math.MaxInt64 || v.Revision == math.MaxInt64 || v.CredentialRevision == math.MaxInt64 || v.PSKRef.Version == math.MaxInt64 || v.PrivateRef.Version == math.MaxInt64 {
		return WGPlacement{}, ErrWGInvalid
	}
	if intent.Generation != v.Generation+1 || intent.CredentialRevision != v.CredentialRevision+1 || intent.PublicKey == v.PublicKey || intent.PublicKey == iface.PublicKey || intent.InterfaceID != v.InterfaceID || intent.PSKBinding.SecretID != v.PSKRef.ID || intent.PrivateBinding.SecretID != v.PrivateRef.ID || intent.PSKBinding.Version != v.PSKRef.Version+1 || intent.PrivateBinding.Version != v.PrivateRef.Version+1 {
		return WGPlacement{}, ErrWGConflict
	}
	if busy, err := wgRekeyInFlight(ctx, tx, v.NodeID, v.ResourceID); err != nil {
		return WGPlacement{}, err
	} else if busy {
		return WGPlacement{}, ErrWGConflict
	}
	if err = s.ensureWGHistory(ctx, tx, v); err != nil {
		return WGPlacement{}, err
	}
	if err = lockWGRekeyIDs(ctx, tx, v, removeCommandID, intent.CommandID); err != nil {
		return WGPlacement{}, err
	}
	if err = s.currentWGApplied(ctx, tx, v); err != nil {
		return WGPlacement{}, err
	}
	var used bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sync_commands WHERE id IN ($1,$2)) OR EXISTS(SELECT 1 FROM wireguard_operations WHERE id IN ($1,$2)) OR EXISTS(SELECT 1 FROM wireguard_rekeys WHERE operation_id IN ($1,$2) OR ensure_id IN ($1,$2))`, removeCommandID, intent.CommandID).Scan(&used)
	if err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if used {
		return WGPlacement{}, ErrWGConflict
	}
	if _, err = tx.Exec(ctx, `INSERT INTO wireguard_key_claims(node_id,public_key,resource_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, v.NodeID, intent.PublicKey[:], v.ResourceID); err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	var owner string
	if err = tx.QueryRow(ctx, `SELECT resource_id::text FROM wireguard_key_claims WHERE node_id=$1 AND public_key=$2`, v.NodeID, intent.PublicKey[:]).Scan(&owner); err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if owner != v.ResourceID {
		return WGPlacement{}, ErrWGConflict
	}
	material := []struct {
		b secretbox.Binding
		e secretbox.Envelope
	}{{intent.PSKBinding, intent.PSKEnvelope}, {intent.PrivateBinding, intent.PrivateEnvelope}}
	if material[1].b.SecretID < material[0].b.SecretID {
		material[0], material[1] = material[1], material[0]
	}
	for _, item := range material {
		if err = s.secrets.PutTx(ctx, tx, item.b, item.e); err != nil {
			return WGPlacement{}, wgError(ctx, err)
		}
	}
	if policy.Valid() {
		if err = s.validateWGTransitionPolicy(ctx, tx, v, policy, intent); err != nil {
			return WGPlacement{}, err
		}
	}
	oldDecoded, err := wireguard.DecodePeerCommand(v.Command)
	if err != nil {
		return WGPlacement{}, ErrWGStorage
	}
	future, err := preparedWGCommand(in, oldDecoded)
	if err != nil {
		return WGPlacement{}, err
	}
	_, futureDigest, err := normalize(future)
	if err != nil {
		return WGPlacement{}, err
	}
	v.Revision++
	v.State = "rekey_removing"
	v.Command, err = wgCommand(v.WGPlacement, removeCommandID, "remove")
	if err != nil {
		return WGPlacement{}, err
	}
	inserted, err := PublishTx(ctx, tx, v.Command)
	if err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if !inserted {
		return WGPlacement{}, ErrWGConflict
	}
	if _, err = tx.Exec(ctx, `UPDATE wireguard_placements SET revision=$3,state='rekey_removing',command_id=$4 WHERE node_id=$1 AND resource_id=$2`, v.NodeID, v.ResourceID, v.Revision, removeCommandID); err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO wireguard_rekeys(operation_id,node_id,resource_id,interface_id,address_ipv4,old_generation,old_revision,old_credential_revision,old_public_key,ensure_id,new_generation,new_credential_revision,new_public_key,ensure_digest,ensure_payload,phase) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,'removing')`, removeCommandID, v.NodeID, v.ResourceID, v.InterfaceID, v.AddressIPv4.String(), v.Generation, v.Revision, v.CredentialRevision, v.PublicKey[:], intent.CommandID, intent.Generation, intent.CredentialRevision, intent.PublicKey[:], futureDigest, future.Payload)
	if err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if err = s.recordWGOperation(ctx, tx, in, removeCommandID, v.Policy); err != nil {
		return WGPlacement{}, err
	}
	return v.WGPlacement, nil
}

func (s *WireGuardStore) completeWGRekeyOld(ctx context.Context, tx pgx.Tx, v wgPlacementRow, d Delivery) (WGPlacement, error) {
	parent, err := s.loadWGOperation(ctx, tx, d.ID)
	if err != nil {
		return WGPlacement{}, err
	}
	if parent.input.Kind != "rekey" || parent.input.Intent == nil {
		return WGPlacement{}, ErrWGStorage
	}
	r, err := readWGRekey(ctx, tx, d.ID)
	if err != nil {
		return WGPlacement{}, err
	}
	if r.Phase != "removing" {
		return WGPlacement{}, ErrWGStorage
	}
	if err = lockWGRekeyIDs(ctx, tx, v, r.Command.ID); err != nil {
		return WGPlacement{}, err
	}
	if err = AcknowledgeTx(ctx, tx, d.NodeID, d.ID, d.LeaseToken, d.Digest); err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if _, err = tx.Exec(ctx, `UPDATE wireguard_rekeys SET phase='ensuring' WHERE operation_id=$1`, d.ID); err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	inserted, err := PublishTx(ctx, tx, r.Command)
	if err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if !inserted {
		return WGPlacement{}, ErrWGConflict
	}
	intent := parent.input.Intent
	v.Generation = intent.Generation
	v.Revision = 1
	v.CredentialRevision = intent.CredentialRevision
	v.PublicKey = intent.PublicKey
	v.PSKRef.Version = intent.PSKBinding.Version
	v.PrivateRef.Version = intent.PrivateBinding.Version
	v.Command = r.Command
	decodedPolicy, decodeErr := wireguard.DecodePeerCommand(r.Command)
	if decodeErr != nil {
		return WGPlacement{}, ErrWGStorage
	}
	v.Policy = decodedPolicy.Policy
	v.State = "pending"
	_, err = tx.Exec(ctx, `UPDATE wireguard_placements SET generation=$3,revision=1,credential_revision=$4,public_key=$5,psk_version=$6,private_version=$7,state='pending',command_id=$8 WHERE node_id=$1 AND resource_id=$2`, v.NodeID, v.ResourceID, v.Generation, v.CredentialRevision, v.PublicKey[:], v.PSKRef.Version, v.PrivateRef.Version, r.Command.ID)
	if err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	child := parent.input
	child.Kind = "rekey_apply"
	child.OperationID = r.Command.ID
	child.ParentOperationID = d.ID
	if err = s.recordWGOperation(ctx, tx, child, r.Command.ID, v.Policy); err != nil {
		return WGPlacement{}, err
	}
	return v.WGPlacement, nil
}
