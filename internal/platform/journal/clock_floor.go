package journal

import (
	"context"
	"database/sql"
	"time"
)

const clockMaxUnix int64 = 253402300799
const clockFloorSQL = `CREATE TABLE operational_clock_floor(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 node_id TEXT NOT NULL CHECK(length(node_id)=36),
 floor INTEGER NOT NULL CHECK(floor BETWEEN 0 AND 253402300799)
) STRICT;
CREATE TRIGGER operational_clock_monotonic BEFORE UPDATE ON operational_clock_floor
WHEN NEW.singleton IS NOT OLD.singleton OR NEW.node_id IS NOT OLD.node_id OR NEW.floor<OLD.floor
BEGIN SELECT RAISE(ABORT,'journal clock floor conflict'); END;
CREATE TRIGGER operational_clock_no_delete BEFORE DELETE ON operational_clock_floor
BEGIN SELECT RAISE(ABORT,'journal clock floor cannot be deleted'); END;`

func (s *Store) ReadClockFloor(ctx context.Context) (int64, error) {
	if s == nil || ctx == nil {
		return 0, ErrConflict
	}
	if e := ctx.Err(); e != nil {
		return 0, e
	}
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ctx = short
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.db == nil {
		return 0, ErrClosed
	}
	floor, e := s.queryClockFloor(ctx, s.db)
	if e != nil {
		return 0, e
	}
	return floor, nil
}

func (s *Store) ObserveClockFloor(ctx context.Context, floor int64) (int64, error) {
	if s == nil || ctx == nil || floor < 1 || floor > clockMaxUnix {
		return 0, ErrConflict
	}
	if e := ctx.Err(); e != nil {
		return 0, e
	}
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ctx = short
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.db == nil {
		return 0, ErrClosed
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return 0, clockFloorError(ctx)
	}
	defer tx.Rollback()
	old, e := s.queryClockFloor(ctx, tx)
	if e != nil {
		return 0, e
	}
	if floor < old {
		return 0, ErrConflict
	}
	if floor != old {
		if _, e = tx.ExecContext(ctx, `UPDATE operational_clock_floor SET floor=? WHERE singleton=1`, floor); e != nil {
			return 0, ErrConflict
		}
	}
	if e = tx.Commit(); e != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, clockFloorError(ctx)
	}
	return floor, nil
}

func clockFloorError(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return ErrConflict
}

func (s *Store) BoundNodeID() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.db == nil {
		return ""
	}
	return s.nodeID
}

type clockQuery interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func (s *Store) queryClockFloor(ctx context.Context, q clockQuery) (int64, error) {
	rows, e := q.QueryContext(ctx, `SELECT singleton,node_id,floor FROM operational_clock_floor LIMIT 2`)
	if e != nil {
		return 0, clockFloorError(ctx)
	}
	defer rows.Close()
	n := 0
	var result int64
	for rows.Next() {
		var id int
		var node string
		var floor int64
		if rows.Scan(&id, &node, &floor) != nil {
			return 0, clockFloorError(ctx)
		}
		n++
		if n != 1 || id != 1 || node != s.nodeID || floor < 0 || floor > clockMaxUnix {
			return 0, ErrNodeBinding
		}
		result = floor
	}
	if rows.Err() != nil {
		return 0, clockFloorError(ctx)
	}
	if n != 1 {
		return 0, ErrConflict
	}
	return result, nil
}
