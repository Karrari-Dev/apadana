package journal

import (
	"context"
	"errors"
	"testing"
)

func TestOperationalClockFloorMonotonic(t *testing.T) {
	s := openTest(t, privateTempDir(t))
	ctx := context.Background()
	if n, e := s.ReadClockFloor(ctx); e != nil || n != 0 {
		t.Fatal("fresh operational floor")
	}
	for _, n := range []int64{100, 100, 101} {
		if got, e := s.ObserveClockFloor(ctx, n); e != nil || got != n {
			t.Fatal("clock observation")
		}
	}
	if _, e := s.ObserveClockFloor(ctx, 100); e == nil {
		t.Fatal("clock rollback accepted")
	}
	if n, e := s.ReadClockFloor(ctx); e != nil || n != 101 {
		t.Fatal("clock floor changed after rejection")
	}
}

func TestOperationalClockFloorInvalidClosedAndCommitFailure(t *testing.T) {
	ctx := context.Background()
	s := openTest(t, privateTempDir(t))
	for _, v := range []int64{-1, 0, clockMaxUnix + 1} {
		if _, e := s.ObserveClockFloor(ctx, v); e == nil {
			t.Fatal("invalid floor")
		}
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	if _, e := s.ReadClockFloor(c); !errors.Is(e, context.Canceled) {
		t.Fatal("read cancel")
	}
	if _, e := s.ObserveClockFloor(c, 100); !errors.Is(e, context.Canceled) {
		t.Fatal("write cancel")
	}
	if _, e := s.ObserveClockFloor(ctx, 100); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec(`CREATE TABLE clock_parent(id INTEGER PRIMARY KEY);CREATE TABLE clock_child(id INTEGER REFERENCES clock_parent(id) DEFERRABLE INITIALLY DEFERRED);CREATE TRIGGER clock_fail AFTER UPDATE ON operational_clock_floor BEGIN INSERT INTO clock_child VALUES(1);END`); e != nil {
		t.Fatal(e)
	}
	if _, e := s.ObserveClockFloor(ctx, 101); e == nil {
		t.Fatal("unknown commit accepted")
	}
	if floor, e := s.ReadClockFloor(ctx); e != nil || floor != 100 {
		t.Fatal("failed commit changed floor")
	}
	_ = s.Close()
	if s.BoundNodeID() != "" {
		t.Fatal("closed identity")
	}
	if _, e := s.ReadClockFloor(ctx); e != ErrClosed {
		t.Fatal("closed read")
	}
	if _, e := (*Store)(nil).ReadClockFloor(ctx); e == nil {
		t.Fatal("nil read")
	}
}
