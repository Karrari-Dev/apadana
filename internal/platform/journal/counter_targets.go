package journal

import (
	"context"
	"database/sql"

	"apadana.local/apadana/internal/domain/wgepoch"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
)

type CounterTarget struct {
	Binding           CounterBinding
	PublicKey         [32]byte
	InterfaceIdentity [32]byte
}

func (s *Store) CounterTargets(ctx context.Context, interfaceID string) ([]CounterTarget, error) {
	if s == nil || ctx == nil || !command.ValidID(interfaceID) {
		return nil, accounting.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.counterReady(ctx); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT p.resource_id,p.generation,p.interface_id,p.interface_identity,p.public_key,
 c.lifetime,c.user_id,c.resource_id,c.generation,c.protocol,
 CASE WHEN c.lifetime IS NULL THEN EXISTS(SELECT 1 FROM counter_spool old WHERE old.resource_id=p.resource_id AND old.generation=p.generation AND old.latest_terminal=1) ELSE 0 END
 FROM peer_bindings p LEFT JOIN counter_spool c ON c.resource_id=p.resource_id AND c.generation=p.generation AND c.latest_terminal=0
 WHERE p.interface_id=? AND p.state='active' ORDER BY p.resource_id,p.generation,c.lifetime LIMIT 65535`, interfaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CounterTarget, 0)
	seen := make(map[string]bool)
	seenKeys := make(map[[32]byte]bool)
	for rows.Next() {
		if len(out) == wgepoch.MaxRecoveryPeers {
			return nil, ErrConflict
		}
		var resource, iface string
		var generation int64
		var stamp, key []byte
		var lifetime, user, cresource, protocol sql.NullString
		var cgeneration sql.NullInt64
		var terminalHistory bool
		if err := rows.Scan(&resource, &generation, &iface, &stamp, &key, &lifetime, &user, &cresource, &cgeneration, &protocol, &terminalHistory); err != nil {
			return nil, err
		}
		if !command.ValidID(resource) || generation <= 0 || iface != interfaceID || len(stamp) != 32 || len(key) != 32 {
			return nil, ErrConflict
		}
		if !lifetime.Valid {
			if terminalHistory {
				return nil, ErrConflict
			}
			return nil, ErrCounterMissing
		}
		if !user.Valid || !cresource.Valid || !cgeneration.Valid || !protocol.Valid || !command.ValidID(lifetime.String) || !command.ValidID(user.String) || cresource.String != resource || cgeneration.Int64 != generation || protocol.String != "wireguard" || seen[resource] {
			return nil, ErrConflict
		}
		target := CounterTarget{Binding: CounterBinding{Lifetime: lifetime.String, NodeID: s.nodeID, UserID: user.String, ResourceID: resource, Generation: generation, Protocol: protocol.String}}
		copy(target.PublicKey[:], key)
		copy(target.InterfaceIdentity[:], stamp)
		if target.PublicKey == ([32]byte{}) || target.InterfaceIdentity == ([32]byte{}) || seenKeys[target.PublicKey] {
			return nil, ErrConflict
		}
		seen[resource] = true
		seenKeys[target.PublicKey] = true
		out = append(out, target)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
