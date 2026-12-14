package journal

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"sync"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/protocols/wireguard"
	"modernc.org/sqlite"
)

var (
	ErrPeerAPIRequired        = errors.New("peer command requires ownership API")
	ErrPeerBindingMissing     = errors.New("peer command has no durable ownership binding")
	ErrPeerTargetConflict     = errors.New("immutable peer target conflict")
	ErrPeerOwnershipConflict  = errors.New("peer target belongs to another resource")
	ErrPeerRetired            = errors.New("peer generation is retired")
	ErrPeerRetirementRequired = errors.New("prior peer generation must be retired")
)

type PeerBinding struct {
	NodeID, ResourceID string
	Generation         int64
	InterfaceID        string
	InterfaceIdentity  [32]byte
	PublicKey          [32]byte
	AddressIPv4        netip.Prefix
	CredentialRevision int64
	PresharedKeyRef    *wireguard.SecretRef
	State              string
}

type PeerLookup struct {
	Reservation *Reservation
	Binding     *PeerBinding
}

const peerSchemaSQL = `
CREATE TABLE peer_bindings (
 resource_id TEXT NOT NULL CHECK(length(resource_id)=36),
 generation INTEGER NOT NULL CHECK(generation>0),
 interface_id TEXT NOT NULL CHECK(length(interface_id)=36),
 interface_identity BLOB NOT NULL CHECK(length(interface_identity)=32),
 public_key BLOB NOT NULL CHECK(length(public_key)=32),
 address_ipv4 TEXT NOT NULL CHECK(length(address_ipv4) BETWEEN 9 AND 18),
 credential_revision INTEGER NOT NULL CHECK(credential_revision>0),
 psk_ref_id TEXT,
 psk_ref_version INTEGER,
 state TEXT NOT NULL CHECK(state IN ('reserved','active','retired')),
 PRIMARY KEY(resource_id,generation),
 CHECK((psk_ref_id IS NULL AND psk_ref_version IS NULL) OR
       (psk_ref_id IS NOT NULL AND length(psk_ref_id)=36 AND psk_ref_version IS NOT NULL AND psk_ref_version>0))
) STRICT;
CREATE UNIQUE INDEX peer_live_resource ON peer_bindings(resource_id) WHERE state<>'retired';
CREATE UNIQUE INDEX peer_live_key ON peer_bindings(interface_id,public_key) WHERE state<>'retired';
CREATE UNIQUE INDEX peer_live_address ON peer_bindings(interface_id,address_ipv4) WHERE state<>'retired';
CREATE TABLE peer_command_bindings (
 command_id TEXT PRIMARY KEY NOT NULL REFERENCES inbox(command_id),
 resource_id TEXT NOT NULL,
 generation INTEGER NOT NULL,
 FOREIGN KEY(resource_id,generation) REFERENCES peer_bindings(resource_id,generation)
) STRICT;
`

func (s *Store) ClaimPeerCoordinator(nodeID string) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrClosed
	}
	if nodeID != s.nodeID {
		return nil, ErrWrongNode
	}
	if s.peerCoordinatorClaimed {
		return nil, ErrCoordinatorOwned
	}
	s.peerCoordinatorClaimed = true
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.peerCoordinatorClaimed = false
		})
	}, nil
}

func requireGenericAPI(ctx context.Context, tx *sql.Tx, c command.Command) error {
	var kind struct {
		Kind string `json:"kind"`
	}
	_ = json.Unmarshal(c.Payload, &kind)
	if kind.Kind == wireguard.PeerKind || kind.Kind == wireguard.PeerKindV2 {
		return ErrPeerAPIRequired
	}
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM peer_bindings WHERE resource_id=?", c.ResourceID).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return ErrPeerAPIRequired
	}
	return nil
}

func (s *Store) validatePeer(c command.Command, identity [32]byte) (wireguard.DecodedCommand, error) {
	decoded, err := wireguard.DecodePeerCommand(c)
	if err != nil {
		return wireguard.DecodedCommand{}, err
	}
	if decoded.Envelope.NodeID != s.nodeID {
		return wireguard.DecodedCommand{}, ErrWrongNode
	}
	if identity == ([32]byte{}) {
		return wireguard.DecodedCommand{}, ErrPeerTargetConflict
	}
	return decoded, nil
}

func (s *Store) LookupPeer(ctx context.Context, c command.Command, identity [32]byte) (PeerLookup, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return PeerLookup{}, ErrClosed
	}
	d, err := s.validatePeer(c, identity)
	if err != nil {
		return PeerLookup{}, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return PeerLookup{}, err
	}
	defer tx.Rollback()
	lookup, err := s.lookupPeerTx(ctx, tx, d, identity)
	if err != nil {
		return PeerLookup{}, err
	}
	if err := tx.Commit(); err != nil {
		return PeerLookup{}, err
	}
	return lookup, nil
}

func readPeerBinding(ctx context.Context, tx *sql.Tx, node, resource string, generation int64) (*PeerBinding, error) {
	b := &PeerBinding{NodeID: node, ResourceID: resource, Generation: generation}
	var identity, key []byte
	var address string
	var refID sql.NullString
	var refVersion sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT interface_id,interface_identity,public_key,address_ipv4,credential_revision,psk_ref_id,psk_ref_version,state FROM peer_bindings WHERE resource_id=? AND generation=?`, resource, generation).
		Scan(&b.InterfaceID, &identity, &key, &address, &b.CredentialRevision, &refID, &refVersion, &b.State)
	if err != nil {
		return nil, err
	}
	if len(identity) != 32 || len(key) != 32 || !command.ValidID(b.InterfaceID) || b.CredentialRevision <= 0 {
		return nil, ErrUnknownSchema
	}
	copy(b.InterfaceIdentity[:], identity)
	copy(b.PublicKey[:], key)
	b.AddressIPv4, err = netip.ParsePrefix(address)
	if err != nil || !b.AddressIPv4.Addr().Is4() || b.AddressIPv4.Bits() != 32 || b.AddressIPv4.String() != address {
		return nil, ErrUnknownSchema
	}
	if refID.Valid != refVersion.Valid {
		return nil, ErrUnknownSchema
	}
	if refID.Valid {
		if !command.ValidID(refID.String) || refVersion.Int64 <= 0 {
			return nil, ErrUnknownSchema
		}
		b.PresharedKeyRef = &wireguard.SecretRef{ID: refID.String, Version: refVersion.Int64}
	}
	return b, nil
}

func samePeerTarget(b *PeerBinding, d wireguard.DecodedCommand, identity [32]byte, historical bool) bool {
	p := d.Peer
	if b.InterfaceID != p.InterfaceID || (!historical && b.InterfaceIdentity != identity) || b.PublicKey != p.PublicKey || b.AddressIPv4 != p.AddressIPv4 || b.CredentialRevision != p.CredentialRevision {
		return false
	}

	return d.Envelope.Operation == "remove" || b.PresharedKeyRef != nil && p.PresharedKeyRef != nil && *b.PresharedKeyRef == *p.PresharedKeyRef
}

func (s *Store) lookupPeerTx(ctx context.Context, tx *sql.Tx, d wireguard.DecodedCommand, identity [32]byte) (PeerLookup, error) {
	c := d.Envelope
	r, err := readRecord(ctx, tx, c.ID)
	var reservation *Reservation
	if err == nil {
		if !sameRecord(r, c, d.Digest[:]) {
			return PeerLookup{}, ErrConflict
		}
		var matches int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM peer_command_bindings WHERE command_id=? AND resource_id=? AND generation=?`, c.ID, c.ResourceID, c.Generation).Scan(&matches); err != nil {
			return PeerLookup{}, err
		}
		if matches != 1 {
			return PeerLookup{}, ErrPeerBindingMissing
		}
		reservation = &Reservation{CommandID: c.ID, Digest: bytes.Clone(d.Digest[:])}
		if r.state == "completed" {
			b, err := readPeerBinding(ctx, tx, s.nodeID, c.ResourceID, c.Generation)
			if err != nil {
				return PeerLookup{}, err
			}
			if !samePeerTarget(b, d, identity, true) {
				return PeerLookup{}, ErrPeerTargetConflict
			}
			receipt := r.receipt(s.nodeID)
			reservation.Receipt = &receipt
			return PeerLookup{Reservation: reservation, Binding: b}, nil
		}
		if r.state != "pending" {
			return PeerLookup{}, ErrStale
		}
		if err := checkCurrent(ctx, tx, c, d.Digest[:]); err != nil {
			return PeerLookup{}, err
		}
		reservation.NeedsReconcile = true
	} else if !errors.Is(err, sql.ErrNoRows) {
		return PeerLookup{}, err
	}

	var unbound int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM inbox i WHERE i.resource_id=? AND NOT EXISTS(SELECT 1 FROM peer_command_bindings p WHERE p.command_id=i.command_id)`, c.ResourceID).Scan(&unbound); err != nil {
		return PeerLookup{}, err
	}
	if unbound != 0 {
		return PeerLookup{}, ErrPeerBindingMissing
	}
	var generation, revision int64
	err = tx.QueryRowContext(ctx, `SELECT generation,revision FROM resource_highwater WHERE resource_id=?`, c.ResourceID).Scan(&generation, &revision)
	if err == nil && reservation == nil {
		if c.Generation < generation || c.Generation == generation && c.Revision < revision {
			return PeerLookup{}, ErrStale
		}
		if c.Generation == generation && c.Revision == revision {
			return PeerLookup{}, ErrConflict
		}
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return PeerLookup{}, err
	}

	b, err := readPeerBinding(ctx, tx, s.nodeID, c.ResourceID, c.Generation)
	if errors.Is(err, sql.ErrNoRows) {
		b = nil
	} else if err != nil {
		return PeerLookup{}, err
	}
	if b != nil {
		if !samePeerTarget(b, d, identity, false) {
			return PeerLookup{}, ErrPeerTargetConflict
		}
		if b.State == "retired" {
			return PeerLookup{}, ErrPeerRetired
		}
	}
	var liveOtherGeneration int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM peer_bindings WHERE resource_id=? AND generation<>? AND state<>'retired'`, c.ResourceID, c.Generation).Scan(&liveOtherGeneration); err != nil {
		return PeerLookup{}, err
	}
	if liveOtherGeneration != 0 {
		return PeerLookup{}, ErrPeerRetirementRequired
	}
	var collision int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM peer_bindings WHERE interface_id=? AND state<>'retired' AND (public_key=? OR address_ipv4=?) AND NOT(resource_id=? AND generation=?)`, d.Peer.InterfaceID, d.Peer.PublicKey[:], d.Peer.AddressIPv4.String(), c.ResourceID, c.Generation).Scan(&collision); err != nil {
		return PeerLookup{}, err
	}
	if collision != 0 {
		return PeerLookup{}, ErrPeerOwnershipConflict
	}
	return PeerLookup{Reservation: reservation, Binding: b}, nil
}

func (s *Store) ReservePeer(ctx context.Context, c command.Command, identity [32]byte) (Reservation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return Reservation{}, ErrClosed
	}
	d, err := s.validatePeer(c, identity)
	if err != nil {
		return Reservation{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Reservation{}, err
	}
	defer tx.Rollback()
	lookup, err := s.lookupPeerTx(ctx, tx, d, identity)
	if err != nil {
		return Reservation{}, err
	}
	if lookup.Reservation != nil && lookup.Reservation.Receipt != nil {
		if err := tx.Commit(); err != nil {
			return Reservation{}, err
		}
		return *lookup.Reservation, nil
	}
	if lookup.Binding == nil {
		var refID, refVersion any
		if d.Peer.PresharedKeyRef != nil {
			refID, refVersion = d.Peer.PresharedKeyRef.ID, d.Peer.PresharedKeyRef.Version
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO peer_bindings(resource_id,generation,interface_id,interface_identity,public_key,address_ipv4,credential_revision,psk_ref_id,psk_ref_version,state) VALUES(?,?,?,?,?,?,?,?,?,'reserved')`, d.Envelope.ResourceID, d.Envelope.Generation, d.Peer.InterfaceID, identity[:], d.Peer.PublicKey[:], d.Peer.AddressIPv4.String(), d.Peer.CredentialRevision, refID, refVersion)
		if err != nil {
			return Reservation{}, peerStorageError(err)
		}
	}
	reservation, err := s.reserveTx(ctx, tx, d.Envelope, d.Digest[:])
	if err != nil {
		return Reservation{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO peer_command_bindings(command_id,resource_id,generation) VALUES(?,?,?) ON CONFLICT(command_id) DO NOTHING`, d.Envelope.ID, d.Envelope.ResourceID, d.Envelope.Generation); err != nil {
		return Reservation{}, peerStorageError(err)
	}
	if err := tx.Commit(); err != nil {
		return Reservation{}, err
	}
	return reservation, nil
}

func (s *Store) CompletePeer(ctx context.Context, c command.Command, identity [32]byte) (Receipt, error) {
	if s == nil || ctx == nil {
		return Receipt{}, command.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return Receipt{}, ErrClosed
	}
	d, err := s.validatePeer(c, identity)
	if err != nil {
		return Receipt{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Receipt{}, err
	}
	defer tx.Rollback()
	receipt, _, err := s.completePeerTx(ctx, tx, d, identity)
	if err != nil {
		return Receipt{}, err
	}
	if err := tx.Commit(); err != nil {
		return Receipt{}, err
	}
	return receipt, nil
}

func (s *Store) completePeerTx(ctx context.Context, tx *sql.Tx, d wireguard.DecodedCommand, identity [32]byte) (Receipt, bool, error) {
	lookup, err := s.lookupPeerTx(ctx, tx, d, identity)
	if err != nil {
		return Receipt{}, false, err
	}
	if lookup.Reservation == nil {
		return Receipt{}, false, ErrNotReserved
	}
	if lookup.Reservation.Receipt != nil {
		return *lookup.Reservation.Receipt, true, nil
	}
	if lookup.Binding == nil {
		return Receipt{}, false, ErrPeerBindingMissing
	}
	state := "active"
	if d.Envelope.Operation == "remove" {
		state = "retired"
	}
	result, err := tx.ExecContext(ctx, `UPDATE peer_bindings SET state=? WHERE resource_id=? AND generation=? AND state IN ('reserved','active') AND interface_identity=?`, state, d.Envelope.ResourceID, d.Envelope.Generation, identity[:])
	if err != nil {
		return Receipt{}, false, peerStorageError(err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return Receipt{}, false, err
	}
	if count != 1 {
		return Receipt{}, false, ErrPeerTargetConflict
	}
	receipt, err := s.completeTx(ctx, tx, d.Envelope, d.Digest[:])
	if err != nil {
		return Receipt{}, false, err
	}
	return receipt, false, nil
}

func peerStorageError(err error) error {
	var sqliteErr *sqlite.Error
	if errors.As(err, &sqliteErr) && (sqliteErr.Code() == 2067 || sqliteErr.Code() == 1555) {
		return ErrPeerOwnershipConflict
	}
	return err
}
