package journal

import (
	"context"
	"database/sql"
	"errors"
	"math"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"modernc.org/sqlite"
)

var (
	ErrCounterMissing  = errors.New("counter lifetime is not registered locally")
	ErrCounterOverflow = errors.New("counter sequence exhausted")
)

type CounterBinding struct {
	Lifetime, NodeID, UserID, ResourceID, Protocol string
	Generation                                     int64
}
type CounterPoint struct {
	Lifetime                   string
	UploadBytes, DownloadBytes int64
	Terminal                   bool
}
type CounterFrame struct {
	Binding          CounterBinding
	Baseline, Sample accounting.Sample
}

const counterSchemaSQL = `
CREATE TABLE counter_spool (
 lifetime TEXT PRIMARY KEY NOT NULL CHECK(length(lifetime)=36),
 user_id TEXT NOT NULL CHECK(length(user_id)=36),
 resource_id TEXT NOT NULL CHECK(length(resource_id)=36),
 generation INTEGER NOT NULL CHECK(generation>0),
 protocol TEXT NOT NULL CHECK(protocol='wireguard'),
 baseline_up INTEGER NOT NULL CHECK(baseline_up>=0),
 baseline_down INTEGER NOT NULL CHECK(baseline_down>=0),
 latest_sequence INTEGER NOT NULL CHECK(latest_sequence>0),
 latest_up INTEGER NOT NULL CHECK(latest_up>=baseline_up),
 latest_down INTEGER NOT NULL CHECK(latest_down>=baseline_down),
 latest_terminal INTEGER NOT NULL CHECK(latest_terminal IN(0,1)),
 ack_sequence INTEGER NOT NULL CHECK(ack_sequence>0 AND ack_sequence<=latest_sequence),
 ack_up INTEGER NOT NULL CHECK(ack_up>=baseline_up AND ack_up<=latest_up),
 ack_down INTEGER NOT NULL CHECK(ack_down>=baseline_down AND ack_down<=latest_down),
 ack_terminal INTEGER NOT NULL CHECK(ack_terminal IN(0,1)),
 flight_sequence INTEGER, flight_up INTEGER, flight_down INTEGER, flight_terminal INTEGER,
 ready_order INTEGER NOT NULL CHECK(ready_order>=0),
 CHECK((flight_sequence IS NULL AND flight_up IS NULL AND flight_down IS NULL AND flight_terminal IS NULL)
 OR (flight_sequence IS NOT NULL AND flight_up IS NOT NULL AND flight_down IS NOT NULL AND flight_terminal IS NOT NULL
 AND flight_sequence>ack_sequence AND flight_sequence<=latest_sequence
 AND flight_up>=ack_up AND flight_up<=latest_up AND flight_down>=ack_down AND flight_down<=latest_down AND flight_terminal IN(0,1))),
 CHECK(ack_terminal=0 OR (latest_terminal=1 AND ack_sequence=latest_sequence)),
 CHECK((ready_order=0)=(ack_sequence=latest_sequence))
) STRICT;
CREATE INDEX counter_spool_ready ON counter_spool(ready_order,lifetime) WHERE ready_order>0;
CREATE TABLE counter_spool_order(singleton INTEGER PRIMARY KEY CHECK(singleton=1),value INTEGER NOT NULL CHECK(value>=0)) STRICT;
INSERT INTO counter_spool_order VALUES(1,0);
`

const counterUniqueSQL = `CREATE UNIQUE INDEX counter_spool_live_resource ON counter_spool(resource_id,generation) WHERE latest_terminal=0;`

const counterCommandSQL = `CREATE TABLE counter_command_bindings(
 command_id TEXT PRIMARY KEY NOT NULL REFERENCES inbox(command_id) CHECK(length(command_id)=36),
 lifetime TEXT NOT NULL REFERENCES counter_spool(lifetime) CHECK(length(lifetime)=36)
) STRICT;`

func validCounterBase(b CounterBinding, v accounting.Sample, node string) bool {
	return command.ValidID(b.Lifetime) && b.NodeID == node && command.ValidID(b.UserID) && command.ValidID(b.ResourceID) && b.Generation > 0 && b.Protocol == "wireguard" && v.Lifetime == b.Lifetime && v.Sequence == 1 && !v.Terminal && v.UploadBytes >= 0 && v.DownloadBytes >= 0
}
func validCounterPoint(v CounterPoint) bool {
	return command.ValidID(v.Lifetime) && v.UploadBytes >= 0 && v.DownloadBytes >= 0
}
func (s *Store) counterReady(ctx context.Context) error {
	if s == nil || ctx == nil {
		return accounting.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed || s.db == nil {
		return ErrClosed
	}
	return nil
}

func (s *Store) RegisterCounter(ctx context.Context, b CounterBinding, base accounting.Sample) error {
	if s == nil || ctx == nil {
		return accounting.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.counterReady(ctx); err != nil {
		return err
	}
	if !validCounterBase(b, base, s.nodeID) {
		return accounting.ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	old, err := s.readCounter(ctx, tx, b.Lifetime)
	if err == nil {
		if old.Binding != b || old.Baseline != base {
			return ErrConflict
		}
		return tx.Commit()
	}
	if !errors.Is(err, ErrCounterMissing) {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO counter_spool(lifetime,user_id,resource_id,generation,protocol,baseline_up,baseline_down,latest_sequence,latest_up,latest_down,latest_terminal,ack_sequence,ack_up,ack_down,ack_terminal,ready_order) VALUES(?,?,?,?,?,?,?,1,?,?,0,1,?,?,0,0)`, b.Lifetime, b.UserID, b.ResourceID, b.Generation, b.Protocol, base.UploadBytes, base.DownloadBytes, base.UploadBytes, base.DownloadBytes, base.UploadBytes, base.DownloadBytes)
	if err != nil {
		var constraint *sqlite.Error
		if errors.As(err, &constraint) && (constraint.Code() == 2067 || constraint.Code() == 1555) {
			return ErrConflict
		}
		return err
	}
	if err := registerObservedUserTx(ctx, tx, b.UserID); err != nil {
		return err
	}
	return tx.Commit()
}

type localCounter struct {
	CounterFrame
	latest, ack accounting.Sample
	flight      *accounting.Sample
	order       int64
}

const counterColumns = `lifetime,user_id,resource_id,generation,protocol,baseline_up,baseline_down,latest_sequence,latest_up,latest_down,latest_terminal,ack_sequence,ack_up,ack_down,ack_terminal,flight_sequence,flight_up,flight_down,flight_terminal,ready_order`

func (s *Store) scanCounter(row interface{ Scan(...any) error }) (localCounter, error) {
	var c localCounter
	var fs, fu, fd, ft sql.NullInt64
	err := row.Scan(&c.Binding.Lifetime, &c.Binding.UserID, &c.Binding.ResourceID, &c.Binding.Generation, &c.Binding.Protocol, &c.Baseline.UploadBytes, &c.Baseline.DownloadBytes, &c.latest.Sequence, &c.latest.UploadBytes, &c.latest.DownloadBytes, &c.latest.Terminal, &c.ack.Sequence, &c.ack.UploadBytes, &c.ack.DownloadBytes, &c.ack.Terminal, &fs, &fu, &fd, &ft, &c.order)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrCounterMissing
	}
	if err != nil {
		return c, err
	}
	c.Binding.NodeID = s.nodeID
	c.Baseline.Lifetime = c.Binding.Lifetime
	c.Baseline.Sequence = 1
	c.latest.Lifetime = c.Binding.Lifetime
	c.ack.Lifetime = c.Binding.Lifetime
	if !validCounterBase(c.Binding, c.Baseline, s.nodeID) {
		return c, ErrConflict
	}
	if fs.Valid || fu.Valid || fd.Valid || ft.Valid {
		if !fs.Valid || !fu.Valid || !fd.Valid || !ft.Valid || (ft.Int64 != 0 && ft.Int64 != 1) {
			return c, ErrConflict
		}
		c.flight = &accounting.Sample{Lifetime: c.Binding.Lifetime, Sequence: fs.Int64, UploadBytes: fu.Int64, DownloadBytes: fd.Int64, Terminal: ft.Int64 == 1}
	}

	if _, err := accounting.Advance(&c.Baseline, c.ack); err != nil {
		return c, ErrConflict
	}
	if c.ack.Sequence > c.latest.Sequence {
		return c, ErrConflict
	}
	if _, err := accounting.Advance(&c.ack, c.latest); err != nil {
		return c, ErrConflict
	}
	if (c.order == 0) != (c.ack.Sequence == c.latest.Sequence) {
		return c, ErrConflict
	}
	if c.flight != nil {
		if c.flight.Sequence <= c.ack.Sequence || c.flight.Sequence > c.latest.Sequence {
			return c, ErrConflict
		}
		if _, err := accounting.Advance(&c.ack, *c.flight); err != nil {
			return c, ErrConflict
		}
		if _, err := accounting.Advance(c.flight, c.latest); err != nil {
			return c, ErrConflict
		}
	}
	return c, nil
}
func (s *Store) readCounter(ctx context.Context, tx *sql.Tx, id string) (localCounter, error) {
	return s.scanCounter(tx.QueryRowContext(ctx, `SELECT `+counterColumns+` FROM counter_spool WHERE lifetime=?`, id))
}
func nextCounterOrder(ctx context.Context, tx *sql.Tx) (int64, error) {
	var v int64
	if err := tx.QueryRowContext(ctx, `SELECT value FROM counter_spool_order WHERE singleton=1`).Scan(&v); err != nil {
		return 0, err
	}
	if v == math.MaxInt64 {
		return 0, ErrCounterOverflow
	}
	v++
	_, err := tx.ExecContext(ctx, `UPDATE counter_spool_order SET value=? WHERE singleton=1`, v)
	return v, err
}

func (s *Store) RecordCounterBatch(ctx context.Context, points []CounterPoint) error {
	return s.recordCounterBatch(ctx, points, 0)
}

func (s *Store) recordCounterBatch(ctx context.Context, points []CounterPoint, observedUnix int64) error {
	if s == nil || ctx == nil || len(points) == 0 || len(points) > 256 {
		return accounting.ErrInvalid
	}
	seen := make(map[string]bool, len(points))
	for _, p := range points {
		if !validCounterPoint(p) || seen[p.Lifetime] {
			return accounting.ErrInvalid
		}
		seen[p.Lifetime] = true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.counterReady(ctx); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, p := range points {
		c, err := s.readCounter(ctx, tx, p.Lifetime)
		if err != nil {
			return err
		}
		if c.latest.UploadBytes == p.UploadBytes && c.latest.DownloadBytes == p.DownloadBytes && c.latest.Terminal == p.Terminal {
			if observedUnix != 0 && (c.latest.UploadBytes > c.Baseline.UploadBytes || c.latest.DownloadBytes > c.Baseline.DownloadBytes) {
				if err := s.observeFirstForLifetimeTx(ctx, tx, c.Binding.Lifetime, observedUnix, c.latest); err != nil {
					return err
				}
			}
			continue
		}
		if c.latest.Terminal {
			return accounting.ErrClosed
		}
		if c.latest.Sequence == math.MaxInt64 {
			return ErrCounterOverflow
		}
		next := accounting.Sample{Lifetime: p.Lifetime, Sequence: c.latest.Sequence + 1, UploadBytes: p.UploadBytes, DownloadBytes: p.DownloadBytes, Terminal: p.Terminal}
		if _, err = accounting.Advance(&c.latest, next); err != nil {
			return err
		}
		if err := s.advanceObservedTx(ctx, tx, c, next, observedUnix); err != nil {
			return err
		}
		order := c.order
		if order == 0 {
			order, err = nextCounterOrder(ctx, tx)
			if err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE counter_spool SET latest_sequence=?,latest_up=?,latest_down=?,latest_terminal=?,ready_order=? WHERE lifetime=?`, next.Sequence, next.UploadBytes, next.DownloadBytes, next.Terminal, order, p.Lifetime)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) PendingCounterBatch(ctx context.Context, limit int) ([]CounterFrame, error) {
	if s == nil || ctx == nil || limit < 1 || limit > 256 {
		return nil, accounting.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.counterReady(ctx); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT `+counterColumns+` FROM counter_spool WHERE ready_order>0 ORDER BY ready_order,lifetime LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	var counters []localCounter
	for rows.Next() {
		c, err := s.scanCounter(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		counters = append(counters, c)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	frames := make([]CounterFrame, 0, len(counters))
	for _, c := range counters {
		sample := c.flight
		if sample == nil {
			sample = &c.latest
			_, err = tx.ExecContext(ctx, `UPDATE counter_spool SET flight_sequence=?,flight_up=?,flight_down=?,flight_terminal=? WHERE lifetime=?`, sample.Sequence, sample.UploadBytes, sample.DownloadBytes, sample.Terminal, c.Binding.Lifetime)
			if err != nil {
				return nil, err
			}
		}
		c.Sample = *sample
		frames = append(frames, c.CounterFrame)
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return frames, nil
}

func (s *Store) AcknowledgeCounterBatch(ctx context.Context, samples []accounting.Sample) error {
	if s == nil || ctx == nil || len(samples) == 0 || len(samples) > 256 {
		return accounting.ErrInvalid
	}
	seen := make(map[string]bool, len(samples))
	for _, v := range samples {
		if !command.ValidID(v.Lifetime) || seen[v.Lifetime] {
			return accounting.ErrInvalid
		}
		if _, err := accounting.Advance(nil, v); err != nil {
			return err
		}
		seen[v.Lifetime] = true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.counterReady(ctx); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, v := range samples {
		c, err := s.readCounter(ctx, tx, v.Lifetime)
		if err != nil {
			return err
		}
		if v.Sequence < c.ack.Sequence {
			continue
		}
		if v.Sequence == c.ack.Sequence {
			if v != c.ack {
				return ErrConflict
			}
			continue
		}
		if c.flight == nil || *c.flight != v {
			return ErrConflict
		}
		order := int64(0)
		if c.latest.Sequence > v.Sequence {
			order, err = nextCounterOrder(ctx, tx)
			if err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE counter_spool SET ack_sequence=?,ack_up=?,ack_down=?,ack_terminal=?,flight_sequence=NULL,flight_up=NULL,flight_down=NULL,flight_terminal=NULL,ready_order=? WHERE lifetime=?`, v.Sequence, v.UploadBytes, v.DownloadBytes, v.Terminal, order, v.Lifetime)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}
