package journal

import (
	"context"
	"database/sql"
	"errors"
	"math"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
)

func (s *Store) checkCounterTx(ctx context.Context, tx *sql.Tx, b CounterBinding) (localCounter, error) {
	c, err := s.readCounter(ctx, tx, b.Lifetime)
	if err != nil {
		return c, err
	}
	if c.Binding != b {
		return localCounter{}, ErrConflict
	}
	return c, nil
}

func (s *Store) BindCounterCommand(ctx context.Context, c command.Command, identity [32]byte, b CounterBinding) error {
	if s == nil || ctx == nil {
		return accounting.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.counterReady(ctx); err != nil {
		return err
	}
	d, err := s.validatePeer(c, identity)
	if err != nil {
		return err
	}
	if !counterCommandMetadata(b, c, s.nodeID) {
		return accounting.ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := s.checkCounterTx(ctx, tx, b); err != nil {
		return err
	}
	lookup, err := s.lookupPeerTx(ctx, tx, d, identity)
	if err != nil {
		return err
	}
	if lookup.Reservation == nil {
		return ErrNotReserved
	}
	var lifetime string
	err = tx.QueryRowContext(ctx, `SELECT lifetime FROM counter_command_bindings WHERE command_id=?`, c.ID).Scan(&lifetime)
	if err == nil {
		if lifetime != b.Lifetime {
			return ErrConflict
		}
		return tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if lookup.Reservation.Receipt != nil {
		return ErrConflict
	}
	if lookup.Binding == nil {
		return ErrPeerBindingMissing
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO counter_command_bindings(command_id,lifetime) VALUES(?,?)`, c.ID, b.Lifetime); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) CheckCounterCommand(ctx context.Context, c command.Command, identity [32]byte, b CounterBinding) (bool, error) {
	if s == nil || ctx == nil {
		return false, accounting.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.counterReady(ctx); err != nil {
		return false, err
	}
	d, err := s.validatePeer(c, identity)
	if err != nil {
		return false, err
	}
	if !counterCommandMetadata(b, c, s.nodeID) {
		return false, accounting.ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	counter, err := s.checkCounterTx(ctx, tx, b)
	if err != nil {
		return false, err
	}
	lookup, err := s.lookupPeerTx(ctx, tx, d, identity)
	if err != nil {
		return false, err
	}
	if lookup.Reservation == nil {
		return false, ErrNotReserved
	}
	if err := counterCommandAssociation(ctx, tx, c.ID, b.Lifetime); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return counter.latest.Terminal, nil
}

func counterCommandMetadata(b CounterBinding, c command.Command, node string) bool {
	return b.NodeID == c.NodeID && b.ResourceID == c.ResourceID && b.Generation == c.Generation && validCounterBase(b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1}, node)
}

func counterCommandAssociation(ctx context.Context, tx *sql.Tx, id, lifetime string) error {
	var actual string
	err := tx.QueryRowContext(ctx, `SELECT lifetime FROM counter_command_bindings WHERE command_id=?`, id).Scan(&actual)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if actual != lifetime {
		return ErrConflict
	}
	return nil
}

func (s *Store) CheckCounterBinding(ctx context.Context, b CounterBinding) (bool, error) {
	if s == nil || ctx == nil {
		return false, accounting.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.counterReady(ctx); err != nil {
		return false, err
	}
	if !validCounterBase(b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1}, s.nodeID) {
		return false, accounting.ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	c, err := s.checkCounterTx(ctx, tx, b)
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return c.latest.Terminal, nil
}

func (s *Store) CompletePeerAndCounter(ctx context.Context, c command.Command, identity [32]byte, b CounterBinding) (Receipt, error) {
	if s == nil || ctx == nil {
		return Receipt{}, accounting.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.counterReady(ctx); err != nil {
		return Receipt{}, err
	}
	d, err := s.validatePeer(c, identity)
	if err != nil {
		return Receipt{}, err
	}
	if c.Operation != "remove" || b.NodeID != c.NodeID || b.ResourceID != c.ResourceID || b.Generation != c.Generation || !validCounterBase(b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1}, s.nodeID) {
		return Receipt{}, accounting.ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Receipt{}, err
	}
	defer tx.Rollback()
	counter, err := s.checkCounterTx(ctx, tx, b)
	if err != nil {
		return Receipt{}, err
	}
	if err := counterCommandAssociation(ctx, tx, c.ID, b.Lifetime); err != nil {
		return Receipt{}, err
	}
	receipt, replayed, err := s.completePeerTx(ctx, tx, d, identity)
	if err != nil {
		return Receipt{}, err
	}
	if replayed && !counter.latest.Terminal {
		return Receipt{}, ErrConflict
	}
	if !replayed {

		if counter.latest.Terminal {
			var others int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM counter_spool WHERE resource_id=? AND generation=? AND latest_terminal=0 AND lifetime<>?`, b.ResourceID, b.Generation, b.Lifetime).Scan(&others); err != nil {
				return Receipt{}, err
			}
			if others != 0 {
				return Receipt{}, ErrConflict
			}
		}
		if err := closeCounterTx(ctx, tx, counter); err != nil {
			return Receipt{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return Receipt{}, err
	}
	return receipt, nil
}

func closeCounterTx(ctx context.Context, tx *sql.Tx, c localCounter) error {
	if c.latest.Terminal {
		return nil
	}
	if c.latest.Sequence == math.MaxInt64 {
		return ErrCounterOverflow
	}
	closed := c.latest
	closed.Sequence++
	closed.Terminal = true
	if _, err := accounting.Advance(&c.latest, closed); err != nil {
		return err
	}
	order := c.order
	if order == 0 {
		var err error
		order, err = nextCounterOrder(ctx, tx)
		if err != nil {
			return err
		}
	}
	result, err := tx.ExecContext(ctx, `UPDATE counter_spool SET latest_sequence=?,latest_terminal=1,ready_order=? WHERE lifetime=?`, closed.Sequence, order, closed.Lifetime)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}
