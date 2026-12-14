package journal

import (
	"bytes"
	"context"
	"database/sql"
	"strings"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/domain/wgpolicy"
)

func nativeColumns(alias, columns string) string {
	v := strings.Split(columns, ",")
	for i := range v {
		v[i] = alias + "." + v[i]
	}
	return strings.Join(v, ",")
}

type nativeMeta struct {
	r     wgepoch.Resource
	stamp [32]byte
}
type nativeMeter struct {
	epoch           string
	first, up, down int64
	event           *wgpolicy.FirstUseEvidence
}
type nativePolicyJoin struct {
	row                                                         interface{ Scan(...any) error }
	resource, operation, state, mappedResource, counterLifetime string
	generation, revision, mappedGeneration                      int64
	digest                                                      []byte
}

func (j *nativePolicyJoin) Scan(dest ...any) error {
	return j.row.Scan(append(dest, &j.resource, &j.generation, &j.revision, &j.operation, &j.digest, &j.state, &j.mappedResource, &j.mappedGeneration, &j.counterLifetime)...)
}

func (s *Store) nativeResourcesTx(ctx context.Context, tx *sql.Tx, iface string, epoch *wgepoch.NativeEpoch, state string) ([]wgepoch.Resource, error) {
	rows, err := tx.QueryContext(ctx, `SELECT p.resource_id,p.generation,p.interface_identity,p.public_key,p.address_ipv4,p.credential_revision,p.psk_ref_id,p.psk_ref_version,p.state,
 h.command_id,h.generation,h.revision,h.operation,h.digest,
 i.resource_id,i.generation,i.revision,i.operation,i.digest,i.state,
 pm.resource_id,pm.generation,ep.epoch_id
 FROM peer_bindings p LEFT JOIN resource_highwater h ON h.resource_id=p.resource_id
 LEFT JOIN inbox i ON i.command_id=h.command_id LEFT JOIN peer_command_bindings pm ON pm.command_id=h.command_id
 LEFT JOIN native_epoch_peers ep ON ep.resource_id=p.resource_id AND ep.generation=p.generation
 WHERE p.interface_id=? AND p.state IN('reserved','active') ORDER BY p.resource_id,p.generation LIMIT 65535`, iface)
	if err != nil {
		return nil, err
	}
	meta := make([]nativeMeta, 0)
	byResource := map[string]int{}
	seenKey := map[[32]byte]bool{}
	seenAddress := map[string]bool{}
	for rows.Next() {
		if len(meta) >= wgepoch.MaxRecoveryPeers {
			_ = rows.Close()
			return nil, ErrConflict
		}
		var x nativeMeta
		var stamp, key, highDigest, inboxDigest []byte
		var ref, mappedEpoch sql.NullString
		var refVersion sql.NullInt64
		var highID, highOp, inboxResource, inboxOp, inboxState, mappedResource sql.NullString
		var highGen, highRev, inboxGen, inboxRev, mappedGen sql.NullInt64
		err = rows.Scan(&x.r.ResourceID, &x.r.Generation, &stamp, &key, &x.r.AddressIPv4, &x.r.CredentialRevision, &ref, &refVersion, &x.r.PeerState,
			&highID, &highGen, &highRev, &highOp, &highDigest, &inboxResource, &inboxGen, &inboxRev, &inboxOp, &inboxDigest, &inboxState, &mappedResource, &mappedGen, &mappedEpoch)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		if len(stamp) != 32 || len(key) != 32 || ref.Valid != refVersion.Valid || !highID.Valid || !command.ValidID(highID.String) || !highGen.Valid || highGen.Int64 != x.r.Generation || !highRev.Valid || highRev.Int64 < 1 || !highOp.Valid || len(highDigest) != 32 || !inboxResource.Valid || inboxResource.String != x.r.ResourceID || !inboxGen.Valid || inboxGen.Int64 != x.r.Generation || !inboxRev.Valid || inboxRev.Int64 != highRev.Int64 || !inboxOp.Valid || inboxOp.String != highOp.String || !bytes.Equal(inboxDigest, highDigest) || !inboxState.Valid || !mappedResource.Valid || mappedResource.String != x.r.ResourceID || !mappedGen.Valid || mappedGen.Int64 != x.r.Generation {
			_ = rows.Close()
			return nil, ErrConflict
		}
		copy(x.stamp[:], stamp)
		copy(x.r.PublicKey[:], key)
		if epoch != nil && !mappedEpoch.Valid {
			_ = rows.Close()
			return nil, ErrNativeEpochUnknown
		}
		if epoch != nil && (state != "bound" || x.stamp != epoch.InterfaceIdentity) {
			_ = rows.Close()
			return nil, ErrConflict
		}
		if epoch == nil && mappedEpoch.Valid {
			_ = rows.Close()
			return nil, ErrConflict
		}
		if ref.Valid {
			x.r.PSKRefID, x.r.PSKRefVersion = ref.String, refVersion.Int64
		}
		x.r.Command = wgepoch.CommandProof{ID: highID.String, Revision: highRev.Int64, Operation: highOp.String, State: inboxState.String}
		copy(x.r.Command.Digest[:], highDigest)
		if _, ok := byResource[x.r.ResourceID]; ok || seenKey[x.r.PublicKey] || seenAddress[x.r.AddressIPv4] {
			_ = rows.Close()
			return nil, ErrConflict
		}
		byResource[x.r.ResourceID] = len(meta)
		seenKey[x.r.PublicKey], seenAddress[x.r.AddressIPv4] = true, true
		meta = append(meta, x)
	}
	if err = closeNativeRows(rows); err != nil {
		return nil, err
	}

	rows, err = tx.QueryContext(ctx, `SELECT `+nativeColumns("c", counterColumns)+` FROM counter_spool c JOIN peer_bindings p ON p.resource_id=c.resource_id AND p.generation=c.generation WHERE p.interface_id=? AND p.state IN('reserved','active') AND c.latest_terminal=0 ORDER BY c.resource_id,c.generation,c.lifetime LIMIT 65535`, iface)
	if err != nil {
		return nil, err
	}
	n := 0
	for rows.Next() {
		n++
		if n > wgepoch.MaxRecoveryPeers {
			_ = rows.Close()
			return nil, ErrConflict
		}
		c, e := s.scanCounter(rows)
		if e != nil {
			_ = rows.Close()
			return nil, e
		}
		index, ok := byResource[c.Binding.ResourceID]
		if !ok || meta[index].r.Generation != c.Binding.Generation || meta[index].r.Counter != nil {
			_ = rows.Close()
			return nil, ErrConflict
		}
		v := &wgepoch.CounterEvidence{UserID: c.Binding.UserID, Baseline: c.Baseline, Latest: c.latest, Acknowledged: c.ack}
		if c.flight != nil {
			f := *c.flight
			v.FrozenFlight = &f
		}
		meta[index].r.Counter = v
	}
	if err = closeNativeRows(rows); err != nil {
		return nil, err
	}

	rows, err = tx.QueryContext(ctx, `SELECT `+nativeColumns("w", policyColumns)+`,i.resource_id,i.generation,i.revision,i.operation,i.digest,i.state,pm.resource_id,pm.generation,cm.lifetime
 FROM wireguard_policy_commands w JOIN peer_bindings p ON p.resource_id=w.resource_id AND p.generation=w.generation
 LEFT JOIN inbox i ON i.command_id=w.command_id LEFT JOIN peer_command_bindings pm ON pm.command_id=w.command_id LEFT JOIN counter_command_bindings cm ON cm.command_id=w.command_id
 WHERE p.interface_id=? AND p.state IN('reserved','active') AND w.command_revision=(SELECT MAX(n.command_revision) FROM wireguard_policy_commands n WHERE n.resource_id=w.resource_id AND n.generation=w.generation)
 ORDER BY w.resource_id,w.generation LIMIT 65535`, iface)
	if err != nil {
		return nil, err
	}
	n = 0
	for rows.Next() {
		n++
		if n > wgepoch.MaxRecoveryPeers {
			_ = rows.Close()
			return nil, ErrConflict
		}
		j := &nativePolicyJoin{row: rows}
		p, e := scanPolicy(j)
		if e != nil {
			_ = rows.Close()
			return nil, e
		}
		index, ok := byResource[p.resource]
		if !ok || meta[index].r.Generation != p.generation || meta[index].stamp != p.state.InterfaceIdentity || meta[index].r.Policy != nil || j.resource != p.resource || j.generation != p.generation || j.revision != p.commandRevision || j.operation != "ensure" || !bytes.Equal(j.digest, p.state.CommandDigest[:]) || j.state != "pending" && j.state != "completed" || j.mappedResource != p.resource || j.mappedGeneration != p.generation || j.counterLifetime != p.lifetime {
			_ = rows.Close()
			return nil, ErrConflict
		}
		meta[index].r.Policy = &wgepoch.PolicyProof{CommandID: p.state.CommandID, CommandRevision: p.commandRevision, CommandDigest: p.state.CommandDigest, CanonicalPolicy: p.state.Snapshot.Canonical()}
	}
	if err = closeNativeRows(rows); err != nil {
		return nil, err
	}

	rows, err = tx.QueryContext(ctx, `SELECT DISTINCT t.user_id,t.upload_bytes,t.download_bytes,m.meter_epoch,m.first_observed,f.canonical_evidence
 FROM counter_spool c JOIN peer_bindings p ON p.resource_id=c.resource_id AND p.generation=c.generation
 JOIN observed_user_totals t ON t.user_id=c.user_id LEFT JOIN policy_user_meters m ON m.user_id=t.user_id LEFT JOIN first_use_evidence f ON f.user_id=t.user_id
 WHERE p.interface_id=? AND p.state IN('reserved','active') AND c.latest_terminal=0 ORDER BY t.user_id LIMIT 65535`, iface)
	if err != nil {
		return nil, err
	}
	meters := map[string]nativeMeter{}
	for rows.Next() {
		if len(meters) >= wgepoch.MaxRecoveryPeers {
			_ = rows.Close()
			return nil, ErrConflict
		}
		var user string
		var m nativeMeter
		var meter sql.NullString
		var first sql.NullInt64
		var raw []byte
		if err = rows.Scan(&user, &m.up, &m.down, &meter, &first, &raw); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if !command.ValidID(user) || m.up < 0 || m.down < 0 || meter.Valid != first.Valid {
			_ = rows.Close()
			return nil, ErrConflict
		}
		if meter.Valid {
			m.epoch, m.first = meter.String, first.Int64
			if !command.ValidID(m.epoch) || m.first < 0 || m.first > policyMaxUnix {
				_ = rows.Close()
				return nil, ErrConflict
			}
		}
		if m.first > 0 {
			f, e := wgpolicy.DecodeFirstUse(raw)
			if e != nil || f.UserID != user || f.NodeID != s.nodeID || f.MeterEpoch != m.epoch || f.ObservedUnix != m.first {
				_ = rows.Close()
				return nil, ErrConflict
			}
			m.event = &f
		} else if len(raw) != 0 {
			_ = rows.Close()
			return nil, ErrConflict
		}
		if _, ok := meters[user]; ok {
			_ = rows.Close()
			return nil, ErrConflict
		}
		meters[user] = m
	}
	if err = closeNativeRows(rows); err != nil {
		return nil, err
	}
	out := make([]wgepoch.Resource, 0, len(meta))
	for _, x := range meta {
		if x.r.Counter != nil {
			m, ok := meters[x.r.Counter.UserID]
			if !ok {
				return nil, ErrConflict
			}
			x.r.KnownUploadBytes, x.r.KnownDownloadBytes = m.up, m.down
			if x.r.Policy != nil {
				x.r.MeterEpoch, x.r.FirstObservedUnix = m.epoch, m.first
				if m.event != nil {
					event := *m.event
					x.r.FirstUse = &event
				}
			}
		}
		if _, err := wgepoch.CanonicalResource(s.nodeID, x.r); err != nil {
			return nil, ErrConflict
		}
		out = append(out, x.r)
	}
	return out, nil
}

func closeNativeRows(rows *sql.Rows) error {
	e := rows.Err()
	closeErr := rows.Close()
	if e != nil {
		return e
	}
	return closeErr
}
