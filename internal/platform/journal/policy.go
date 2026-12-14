package journal

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgpolicy"
)

var (
	ErrPolicyMissing = errors.New("journal wireguard policy is missing")
	ErrPolicyStorage = errors.New("journal wireguard policy storage unavailable")
)

const policyMaxUnix int64 = 253402300799

type PolicyState struct {
	Snapshot                                 wgpolicy.Snapshot
	CommandID                                string
	CommandDigest, InterfaceIdentity         [32]byte
	FirstObservedUnix, EffectiveDeadlineUnix int64
}
type ObservedTotal struct {
	NodeID, UserID, MeterEpoch string
	UploadBytes, DownloadBytes int64
}

func (PolicyState) String() string                 { return "journal.PolicyState[metadata]" }
func (p PolicyState) GoString() string             { return p.String() }
func (p PolicyState) Format(s fmt.State, _ rune)   { _, _ = io.WriteString(s, p.String()) }
func (ObservedTotal) String() string               { return "journal.ObservedTotal[metadata]" }
func (p ObservedTotal) GoString() string           { return p.String() }
func (p ObservedTotal) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, p.String()) }

const policySchemaSQL = `
CREATE TABLE observed_user_totals(
 user_id TEXT PRIMARY KEY NOT NULL CHECK(length(user_id)=36),
 upload_bytes INTEGER NOT NULL CHECK(upload_bytes>=0),
 download_bytes INTEGER NOT NULL CHECK(download_bytes>=0)
) STRICT;
INSERT INTO observed_user_totals(user_id,upload_bytes,download_bytes)
 SELECT user_id,SUM(latest_up-baseline_up),SUM(latest_down-baseline_down) FROM counter_spool GROUP BY user_id;
CREATE TABLE policy_user_meters(
 user_id TEXT PRIMARY KEY NOT NULL REFERENCES observed_user_totals(user_id),
 meter_epoch TEXT UNIQUE NOT NULL CHECK(length(meter_epoch)=36),
 first_observed INTEGER NOT NULL DEFAULT 0 CHECK(first_observed BETWEEN 0 AND 253402300799)
) STRICT;
CREATE TRIGGER policy_meter_immutable BEFORE UPDATE ON policy_user_meters
WHEN NEW.user_id IS NOT OLD.user_id OR NEW.meter_epoch IS NOT OLD.meter_epoch
 OR (OLD.first_observed<>0 AND NEW.first_observed<>OLD.first_observed)
BEGIN SELECT RAISE(ABORT,'journal policy meter conflict'); END;
CREATE TRIGGER policy_meter_no_delete BEFORE DELETE ON policy_user_meters
BEGIN SELECT RAISE(ABORT,'journal policy meter cannot be deleted'); END;
CREATE TABLE wireguard_policy_commands(
 command_id TEXT PRIMARY KEY NOT NULL REFERENCES inbox(command_id),
 resource_id TEXT NOT NULL,
 generation INTEGER NOT NULL CHECK(generation>0),
 command_revision INTEGER NOT NULL CHECK(command_revision>0),
 policy_revision INTEGER NOT NULL CHECK(policy_revision>0),
 user_id TEXT NOT NULL REFERENCES policy_user_meters(user_id),
 lifetime TEXT NOT NULL REFERENCES counter_spool(lifetime),
 canonical_policy BLOB NOT NULL CHECK(length(canonical_policy) BETWEEN 1 AND 4096),
 policy_digest BLOB NOT NULL CHECK(length(policy_digest)=32),
 command_digest BLOB NOT NULL CHECK(length(command_digest)=32),
 interface_identity BLOB NOT NULL CHECK(length(interface_identity)=32),
 FOREIGN KEY(resource_id,generation) REFERENCES peer_bindings(resource_id,generation),
 UNIQUE(resource_id,generation,command_revision)
) STRICT;
CREATE INDEX wireguard_policy_current ON wireguard_policy_commands(resource_id,generation,command_revision DESC);
CREATE INDEX wireguard_policy_lifetime ON wireguard_policy_commands(lifetime,command_revision DESC);
CREATE TRIGGER policy_command_immutable BEFORE UPDATE ON wireguard_policy_commands
BEGIN SELECT RAISE(ABORT,'journal policy command is immutable'); END;
CREATE TRIGGER policy_command_no_delete BEFORE DELETE ON wireguard_policy_commands
BEGIN SELECT RAISE(ABORT,'journal policy command cannot be deleted'); END;
`

func policyError(ctx context.Context, e error) error {
	if e == nil {
		return nil
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	for _, v := range []error{context.Canceled, context.DeadlineExceeded, ErrClosed, ErrWrongNode, ErrConflict, ErrStale, ErrNotReserved, ErrPolicyMissing, ErrCounterMissing, ErrCounterOverflow, ErrPeerTargetConflict, accounting.ErrInvalid, accounting.ErrConflict, accounting.ErrRegression, accounting.ErrClosed, wgpolicy.ErrInvalid} {
		if errors.Is(e, v) {
			return v
		}
	}
	return ErrPolicyStorage
}
func (s *Store) policyTotalTx(ctx context.Context, tx *sql.Tx, user, epoch string) (ObservedTotal, int64, error) {
	var v ObservedTotal
	var first int64
	var causalFirst sql.NullInt64
	var causalEpoch sql.NullString
	v.NodeID = s.nodeID
	v.UserID = user
	e := tx.QueryRowContext(ctx, `SELECT t.upload_bytes,t.download_bytes,m.meter_epoch,m.first_observed,e.observed_unix,e.meter_epoch FROM observed_user_totals t JOIN policy_user_meters m USING(user_id) LEFT JOIN first_use_evidence e USING(user_id) WHERE t.user_id=?`, user).Scan(&v.UploadBytes, &v.DownloadBytes, &v.MeterEpoch, &first, &causalFirst, &causalEpoch)
	if errors.Is(e, sql.ErrNoRows) {
		return ObservedTotal{}, 0, ErrPolicyMissing
	}
	if e != nil {
		return ObservedTotal{}, 0, e
	}
	if !command.ValidID(v.MeterEpoch) || v.MeterEpoch != epoch || v.UploadBytes < 0 || v.DownloadBytes < 0 || first < 0 || first > policyMaxUnix {
		return ObservedTotal{}, 0, ErrConflict
	}
	if first != 0 && (!causalFirst.Valid || !causalEpoch.Valid || causalFirst.Int64 != first || causalEpoch.String != epoch) || first == 0 && (causalFirst.Valid || causalEpoch.Valid) {
		return ObservedTotal{}, 0, ErrConflict
	}
	return v, first, nil
}
func (s *Store) ReadObservedTotal(ctx context.Context, user, epoch string) (out ObservedTotal, err error) {
	defer func() {
		if err != nil {
			out = ObservedTotal{}
			err = policyError(ctx, err)
		}
	}()
	if s == nil || ctx == nil || !command.ValidID(user) || !command.ValidID(epoch) {
		return out, accounting.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err = s.counterReady(ctx); err != nil {
		return out, err
	}
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	out, _, e = s.policyTotalTx(ctx, tx, user, epoch)
	if e != nil {
		return ObservedTotal{}, e
	}
	return out, tx.Commit()
}

type policyRow struct {
	state                                       PolicyState
	resource, user, lifetime                    string
	generation, commandRevision, policyRevision int64
}

const policyColumns = `command_id,resource_id,generation,command_revision,policy_revision,user_id,lifetime,canonical_policy,policy_digest,command_digest,interface_identity`

func scanPolicy(row interface{ Scan(...any) error }) (policyRow, error) {
	var r policyRow
	var raw, pd, cd, stamp []byte
	e := row.Scan(&r.state.CommandID, &r.resource, &r.generation, &r.commandRevision, &r.policyRevision, &r.user, &r.lifetime, &raw, &pd, &cd, &stamp)
	if errors.Is(e, sql.ErrNoRows) {
		return r, ErrPolicyMissing
	}
	if e != nil {
		return r, e
	}
	p, e := wgpolicy.Decode(raw)
	if e != nil || len(pd) != 32 || len(cd) != 32 || len(stamp) != 32 || !command.ValidID(r.state.CommandID) || r.commandRevision < 1 {
		return policyRow{}, ErrConflict
	}
	spec := p.Spec()
	sum := p.Digest()
	if !bytes.Equal(raw, p.Canonical()) || !bytes.Equal(pd, sum[:]) || spec.ResourceID != r.resource || spec.Generation != r.generation || spec.Revision != r.policyRevision || spec.UserID != r.user || spec.Lifetime != r.lifetime {
		return policyRow{}, ErrConflict
	}
	r.state.Snapshot = p
	copy(r.state.CommandDigest[:], cd)
	copy(r.state.InterfaceIdentity[:], stamp)
	if r.state.InterfaceIdentity == ([32]byte{}) {
		return policyRow{}, ErrConflict
	}
	return r, nil
}
func (s *Store) policyStateTx(ctx context.Context, tx *sql.Tx, r policyRow) (PolicyState, error) {
	spec := r.state.Snapshot.Spec()
	if spec.NodeID != s.nodeID {
		return PolicyState{}, ErrConflict
	}
	total, first, e := s.policyTotalTx(ctx, tx, spec.UserID, spec.MeterEpoch)
	if e != nil {
		return PolicyState{}, e
	}
	if total.UploadBytes < spec.KnownSpentUpload || total.DownloadBytes < spec.KnownSpentDownload {
		return PolicyState{}, ErrConflict
	}
	if spec.ExpiryMode != "first_connection" {
		first = 0
	} else if spec.FirstObservedUnix != 0 && first != spec.FirstObservedUnix {
		return PolicyState{}, ErrConflict
	}
	deadline, e := r.state.Snapshot.EffectiveDeadline(first)
	if e != nil {
		return PolicyState{}, ErrConflict
	}
	r.state.FirstObservedUnix = first
	r.state.EffectiveDeadlineUnix = deadline
	return r.state, nil
}
func (s *Store) readPolicyTx(ctx context.Context, tx *sql.Tx, resource string, generation int64) (policyRow, error) {
	return scanPolicy(tx.QueryRowContext(ctx, `SELECT `+policyColumns+` FROM wireguard_policy_commands WHERE resource_id=? AND generation=? ORDER BY command_revision DESC LIMIT 1`, resource, generation))
}
func (s *Store) ReadPolicy(ctx context.Context, resource string, generation int64) (out PolicyState, err error) {
	defer func() {
		if err != nil {
			out = PolicyState{}
			err = policyError(ctx, err)
		}
	}()
	if s == nil || ctx == nil || !command.ValidID(resource) || generation < 1 {
		return out, accounting.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err = s.counterReady(ctx); err != nil {
		return out, err
	}
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	r, e := s.readPolicyTx(ctx, tx, resource, generation)
	if e != nil {
		return out, e
	}
	out, e = s.policyStateTx(ctx, tx, r)
	if e != nil {
		return PolicyState{}, e
	}
	return out, tx.Commit()
}

func (s *Store) RegisterPolicy(ctx context.Context, c command.Command, identity [32]byte, b CounterBinding, p wgpolicy.Snapshot) (out PolicyState, err error) {
	defer func() {
		if err != nil {
			out = PolicyState{}
			err = policyError(ctx, err)
		}
	}()
	if s == nil || ctx == nil || !p.Valid() || identity == ([32]byte{}) {
		return out, accounting.ErrInvalid
	}
	spec := p.Spec()
	if spec.NodeID != s.nodeID {
		return out, ErrWrongNode
	}
	if b.NodeID != spec.NodeID || b.UserID != spec.UserID || b.ResourceID != spec.ResourceID || b.Generation != spec.Generation || b.Lifetime != spec.Lifetime || b.Protocol != "wireguard" {
		return out, ErrConflict
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err = s.counterReady(ctx); err != nil {
		return out, err
	}
	c, d, e := s.validate(c)
	if e != nil {
		return out, e
	}
	if c.ResourceID != spec.ResourceID || c.Generation != spec.Generation {
		return out, ErrConflict
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(c.Payload, &fields) != nil {
		return out, ErrConflict
	}
	actual, e := wgpolicy.Decode(fields["policy"])
	if e != nil || actual.Digest() != p.Digest() {
		return out, ErrConflict
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	if _, e = s.checkCounterTx(ctx, tx, b); e != nil {
		return out, e
	}
	if e = counterCommandAssociation(ctx, tx, c.ID, b.Lifetime); e != nil {
		return out, e
	}
	rec, e := readRecord(ctx, tx, c.ID)
	if errors.Is(e, sql.ErrNoRows) {
		return out, ErrNotReserved
	}
	if e != nil {
		return out, e
	}
	if !sameRecord(rec, c, d) {
		return out, ErrConflict
	}
	var targetStamp []byte
	var peerState string
	e = tx.QueryRowContext(ctx, `SELECT p.interface_identity,p.state FROM peer_command_bindings m JOIN peer_bindings p ON p.resource_id=m.resource_id AND p.generation=m.generation WHERE m.command_id=? AND m.resource_id=? AND m.generation=?`, c.ID, c.ResourceID, c.Generation).Scan(&targetStamp, &peerState)
	if errors.Is(e, sql.ErrNoRows) {
		return out, ErrConflict
	}
	if e != nil {
		return out, e
	}
	if !bytes.Equal(targetStamp, identity[:]) {
		return out, ErrPeerTargetConflict
	}
	old, e := scanPolicy(tx.QueryRowContext(ctx, `SELECT `+policyColumns+` FROM wireguard_policy_commands WHERE command_id=?`, c.ID))
	if e == nil {
		if old.state.Snapshot.Digest() != p.Digest() || !bytes.Equal(old.state.CommandDigest[:], d) || old.state.InterfaceIdentity != identity {
			return out, ErrConflict
		}
		out, e = s.policyStateTx(ctx, tx, old)
		if e != nil {
			return PolicyState{}, e
		}
		return out, tx.Commit()
	}
	if !errors.Is(e, ErrPolicyMissing) {
		return out, e
	}
	if rec.state != "pending" || peerState == "retired" {
		return out, ErrConflict
	}
	if e = checkCurrent(ctx, tx, c, d); e != nil {
		return out, e
	}
	current, e := s.readPolicyTx(ctx, tx, c.ResourceID, c.Generation)
	if e == nil {
		if spec.Revision < current.policyRevision {
			return out, ErrStale
		}
		if spec.Revision == current.policyRevision && p.Digest() != current.state.Snapshot.Digest() {
			return out, ErrConflict
		}
		if c.Revision <= current.commandRevision {
			return out, ErrStale
		}
	} else if !errors.Is(e, ErrPolicyMissing) {
		return out, e
	}
	var epoch string
	var first int64
	e = tx.QueryRowContext(ctx, `SELECT meter_epoch,first_observed FROM policy_user_meters WHERE user_id=?`, spec.UserID).Scan(&epoch, &first)
	if errors.Is(e, sql.ErrNoRows) {
		if _, e = tx.ExecContext(ctx, `INSERT INTO policy_user_meters(user_id,meter_epoch,first_observed) VALUES(?,?,0)`, spec.UserID, spec.MeterEpoch); e != nil {
			return out, e
		}
	} else if e != nil {
		return out, e
	} else if epoch != spec.MeterEpoch {
		return out, ErrConflict
	}
	if spec.FirstObservedUnix != 0 {
		if first != 0 && first != spec.FirstObservedUnix {
			return out, ErrConflict
		}
		if first == 0 {

			return out, ErrConflict
		}
	}
	sum := p.Digest()
	if _, e = tx.ExecContext(ctx, `INSERT INTO wireguard_policy_commands(command_id,resource_id,generation,command_revision,policy_revision,user_id,lifetime,canonical_policy,policy_digest,command_digest,interface_identity) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, c.ID, c.ResourceID, c.Generation, c.Revision, spec.Revision, spec.UserID, spec.Lifetime, p.Canonical(), sum[:], d, identity[:]); e != nil {
		return out, e
	}
	r := policyRow{state: PolicyState{Snapshot: p, CommandID: c.ID, InterfaceIdentity: identity}, resource: spec.ResourceID, user: spec.UserID, lifetime: spec.Lifetime, generation: spec.Generation, commandRevision: c.Revision, policyRevision: spec.Revision}
	copy(r.state.CommandDigest[:], d)
	out, e = s.policyStateTx(ctx, tx, r)
	if e != nil {
		return PolicyState{}, e
	}
	return out, tx.Commit()
}

func (s *Store) ObservePolicyFirstUse(ctx context.Context, resource string, generation, revision, observed int64) (out PolicyState, err error) {
	defer func() {
		if err != nil {
			out = PolicyState{}
			err = policyError(ctx, err)
		}
	}()
	if s == nil || ctx == nil || !command.ValidID(resource) || generation < 1 || revision < 1 || observed < 1 || observed > policyMaxUnix {
		return out, accounting.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err = s.counterReady(ctx); err != nil {
		return out, err
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	r, e := s.readPolicyTx(ctx, tx, resource, generation)
	if e != nil {
		return out, e
	}
	if r.policyRevision != revision || r.state.Snapshot.Spec().ExpiryMode != "first_connection" {
		return out, ErrConflict
	}
	c, e := s.readCounter(ctx, tx, r.lifetime)
	if e != nil {
		return out, e
	}
	if c.latest.UploadBytes <= c.Baseline.UploadBytes && c.latest.DownloadBytes <= c.Baseline.DownloadBytes {
		return out, ErrConflict
	}
	if e = s.firstUseTx(ctx, tx, r, observed, c.latest); e != nil {
		return out, e
	}
	out, e = s.policyStateTx(ctx, tx, r)
	if e != nil {
		return PolicyState{}, e
	}
	return out, tx.Commit()
}
func (s *Store) firstUseTx(ctx context.Context, tx *sql.Tx, r policyRow, observed int64, sample accounting.Sample) error {
	spec := r.state.Snapshot.Spec()
	_, first, e := s.policyTotalTx(ctx, tx, spec.UserID, spec.MeterEpoch)
	if e != nil {
		return e
	}
	if first != 0 {
		return nil
	}
	if _, e = r.state.Snapshot.EffectiveDeadline(observed); e != nil {
		return ErrConflict
	}
	if e := s.insertFirstUseTx(ctx, tx, r, observed, sample); e != nil {
		return e
	}
	result, e := tx.ExecContext(ctx, `UPDATE policy_user_meters SET first_observed=? WHERE user_id=? AND meter_epoch=? AND first_observed=0`, observed, spec.UserID, spec.MeterEpoch)
	if e != nil {
		return e
	}
	n, e := result.RowsAffected()
	if e != nil {
		return e
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}

func registerObservedUserTx(ctx context.Context, tx *sql.Tx, user string) error {
	_, e := tx.ExecContext(ctx, `INSERT INTO observed_user_totals(user_id,upload_bytes,download_bytes) VALUES(?,0,0) ON CONFLICT(user_id) DO NOTHING`, user)
	return e
}
func (s *Store) advanceObservedTx(ctx context.Context, tx *sql.Tx, c localCounter, next accounting.Sample, observed int64) error {
	up, down := next.UploadBytes-c.latest.UploadBytes, next.DownloadBytes-c.latest.DownloadBytes
	if up == 0 && down == 0 {
		return nil
	}
	var oldUp, oldDown int64
	if e := tx.QueryRowContext(ctx, `SELECT upload_bytes,download_bytes FROM observed_user_totals WHERE user_id=?`, c.Binding.UserID).Scan(&oldUp, &oldDown); e != nil {
		return e
	}
	if oldUp < 0 || oldDown < 0 || up < 0 || down < 0 || oldUp > math.MaxInt64-up || oldDown > math.MaxInt64-down {
		return ErrCounterOverflow
	}
	if _, e := tx.ExecContext(ctx, `UPDATE observed_user_totals SET upload_bytes=?,download_bytes=? WHERE user_id=?`, oldUp+up, oldDown+down, c.Binding.UserID); e != nil {
		return e
	}
	if e := s.noteLateTx(ctx, tx, c.Binding.UserID, c.Binding.Lifetime, c.latest, next); e != nil {
		return e
	}
	if observed == 0 {
		return nil
	}
	return s.observeFirstForLifetimeTx(ctx, tx, c.Binding.Lifetime, observed, next)
}

func (s *Store) observeFirstForLifetimeTx(ctx context.Context, tx *sql.Tx, lifetime string, observed int64, sample accounting.Sample) error {
	r, e := scanPolicy(tx.QueryRowContext(ctx, `SELECT `+policyColumns+` FROM wireguard_policy_commands WHERE lifetime=? ORDER BY command_revision DESC LIMIT 1`, lifetime))
	if errors.Is(e, ErrPolicyMissing) {
		return nil
	}
	if e != nil {
		return e
	}
	if r.state.Snapshot.Spec().ExpiryMode != "first_connection" {
		return nil
	}
	return s.firstUseTx(ctx, tx, r, observed, sample)
}

func (s *Store) RecordCounterBatchObserved(ctx context.Context, points []CounterPoint, observed int64) error {
	if observed < 1 || observed > policyMaxUnix {
		return accounting.ErrInvalid
	}
	return policyError(ctx, s.recordCounterBatch(ctx, points, observed))
}
