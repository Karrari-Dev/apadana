package journal

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"apadana.local/apadana/internal/domain/command"
	_ "modernc.org/sqlite"
)

const (
	databaseName  = "journal.sqlite"
	lockName      = "journal.lock"
	schemaVersion = 13
	applicationID = 0x4150444a
)

var (
	ErrClosed           = errors.New("journal is closed")
	ErrLocked           = errors.New("journal is owned by another store")
	ErrUnsafePath       = errors.New("journal path is not private or is unsafe")
	ErrUnknownSchema    = errors.New("unsupported journal schema")
	ErrNodeBinding      = errors.New("journal belongs to another node")
	ErrWrongNode        = errors.New("command belongs to another node")
	ErrConflict         = errors.New("immutable journal command conflict")
	ErrStale            = errors.New("journal command is stale or superseded")
	ErrNotReserved      = errors.New("journal command was not reserved")
	ErrCoordinatorOwned = errors.New("journal has a live peer coordinator")
)

type Receipt struct {
	CommandID   string
	NodeID      string
	ResourceID  string
	Generation  int64
	Revision    int64
	Operation   string
	Digest      []byte
	CompletedAt time.Time
}

type Reservation struct {
	CommandID      string
	Digest         []byte
	NeedsReconcile bool
	Receipt        *Receipt
}

type Store struct {
	mu                     sync.RWMutex
	db                     *sql.DB
	lock                   *os.File
	nodeID                 string
	closed                 bool
	peerCoordinatorClaimed bool
}

func Open(ctx context.Context, absolutePrivateDirectory, nodeID string) (_ *Store, err error) {
	if !command.ValidID(nodeID) {
		return nil, command.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := prepareDirectory(absolutePrivateDirectory)
	if err != nil {
		return nil, err
	}
	lock, err := openPrivateFile(filepath.Join(dir, lockName))
	if err != nil {
		return nil, err
	}
	if err := lockOwner(lock); err != nil {
		_ = lock.Close()
		return nil, err
	}
	s := &Store{lock: lock, nodeID: nodeID}
	defer func() {
		if err != nil {
			_ = s.Close()
		}
	}()
	if err := checkStoreFiles(dir); err != nil {
		return nil, err
	}
	file, err := openPrivateFile(filepath.Join(dir, databaseName))
	if err != nil {
		return nil, err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	if err := syncDirectory(dir); err != nil {
		return nil, err
	}

	path := filepath.ToSlash(filepath.Join(dir, databaseName))
	if filepath.VolumeName(dir) != "" {
		path = "/" + path
	}
	u := url.URL{Scheme: "file", Path: path}
	options := url.Values{"mode": {"rw"}}
	for _, pragma := range []string{"busy_timeout(5000)", "foreign_keys(ON)", "synchronous(FULL)", "wal_autocheckpoint(1000)", "journal_size_limit(4194304)", "cache_size(-2048)", "temp_store(MEMORY)"} {
		options.Add("_pragma", pragma)
	}
	u.RawQuery = options.Encode()
	s.db, err = sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	s.db.SetMaxOpenConns(1)
	s.db.SetMaxIdleConns(1)
	if err := s.db.PingContext(ctx); err != nil {
		return nil, err
	}

	if err := s.preflightSchema(ctx); err != nil {
		return nil, err
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA journal_mode=WAL"); err != nil {
		return nil, err
	}
	if err := s.verifyPragmas(ctx); err != nil {
		return nil, err
	}
	if err := s.migrate(ctx); err != nil {
		return nil, err
	}
	if err := checkStoreFiles(dir); err != nil {
		return nil, err
	}
	if err := syncDirectory(dir); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}

	if s.peerCoordinatorClaimed {
		return ErrCoordinatorOwned
	}
	s.closed = true
	var dbErr, lockErr error
	if s.db != nil {
		dbErr = s.db.Close()
	}
	if s.lock != nil {
		lockErr = errors.Join(unlockOwner(s.lock), s.lock.Close())
	}
	return errors.Join(dbErr, lockErr)
}

func (s *Store) verifyPragmas(ctx context.Context) error {

	for pragma, want := range map[string]string{"journal_mode": "wal", "synchronous": "2", "foreign_keys": "1", "busy_timeout": "5000", "wal_autocheckpoint": "1000"} {
		var got string
		if err := s.db.QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&got); err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("journal requires %s=%s", pragma, want)
		}
	}
	return nil
}

func (s *Store) migrate(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version, app int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app); err != nil {
		return err
	}
	if version == 0 && app == 0 {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return ErrUnknownSchema
		}
		for _, ddl := range []string{schemaSQL + peerSchemaSQL + counterSchemaSQL + counterUniqueSQL + counterCommandSQL, "CREATE INDEX policy_counter_users ON counter_spool(user_id,lifetime)", policySchemaSQL, firstUseSchemaSQL, nativeEpochSQL, clockFloorSQL, billingSchemaSQL, compactionSchemaSQL} {
			if _, err := tx.ExecContext(ctx, ddl); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO journal_meta (singleton,node_id) VALUES (1,?)", s.nodeID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO operational_clock_floor(singleton,node_id,floor) VALUES(1,?,0)", s.nodeID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id=%d", applicationID)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version=%d", schemaVersion)); err != nil {
			return err
		}
	} else if version != schemaVersion || app != applicationID {
		return ErrUnknownSchema
	}
	var binding string
	if err := tx.QueryRowContext(ctx, "SELECT node_id FROM journal_meta WHERE singleton=1").Scan(&binding); err != nil {
		return err
	}
	if binding != s.nodeID {
		return ErrNodeBinding
	}
	return tx.Commit()
}

func (s *Store) preflightSchema(ctx context.Context) error {
	var version, app int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if err := s.db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app); err != nil {
		return err
	}
	if version == 0 && app == 0 {
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return ErrUnknownSchema
		}
		return nil
	}
	if version != schemaVersion || app != applicationID {
		return ErrUnknownSchema
	}
	var binding string
	if err := s.db.QueryRowContext(ctx, "SELECT node_id FROM journal_meta WHERE singleton=1").Scan(&binding); err != nil {
		return err
	}
	if binding != s.nodeID {
		return ErrNodeBinding
	}
	return nil
}

type record struct {
	commandID, resourceID, operation, state string
	generation, revision                    int64
	digest                                  []byte
	completed                               sql.NullInt64
}

func readRecord(ctx context.Context, tx *sql.Tx, id string) (record, error) {
	var r record
	err := tx.QueryRowContext(ctx, `SELECT command_id,resource_id,generation,revision,operation,digest,state,completed_at FROM inbox WHERE command_id=?`, id).
		Scan(&r.commandID, &r.resourceID, &r.generation, &r.revision, &r.operation, &r.digest, &r.state, &r.completed)
	return r, err
}

func (r record) receipt(nodeID string) Receipt {
	return Receipt{CommandID: r.commandID, NodeID: nodeID, ResourceID: r.resourceID, Generation: r.generation, Revision: r.revision, Operation: r.operation, Digest: bytes.Clone(r.digest), CompletedAt: time.UnixMicro(r.completed.Int64).UTC()}
}

func sameRecord(r record, c command.Command, digest []byte) bool {
	return r.commandID == c.ID && r.resourceID == c.ResourceID && r.generation == c.Generation && r.revision == c.Revision && r.operation == c.Operation && bytes.Equal(r.digest, digest)
}

func (s *Store) validate(c command.Command) (command.Command, []byte, error) {
	c, digest, err := command.Canonicalize(c)
	if err != nil {
		return command.Command{}, nil, err
	}
	if c.NodeID != s.nodeID {
		return command.Command{}, nil, ErrWrongNode
	}
	return c, digest, nil
}

func (s *Store) Reserve(ctx context.Context, incoming command.Command) (Reservation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return Reservation{}, ErrClosed
	}
	c, digest, err := s.validate(incoming)
	if err != nil {
		return Reservation{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Reservation{}, err
	}
	defer tx.Rollback()
	if err := requireGenericAPI(ctx, tx, c); err != nil {
		return Reservation{}, err
	}
	reservation, err := s.reserveTx(ctx, tx, c, digest)
	if err != nil {
		return Reservation{}, err
	}
	if err := tx.Commit(); err != nil {
		return Reservation{}, err
	}
	return reservation, nil
}

func (s *Store) reserveTx(ctx context.Context, tx *sql.Tx, c command.Command, digest []byte) (Reservation, error) {
	prior, err := readRecord(ctx, tx, c.ID)
	if err == nil {
		if !sameRecord(prior, c, digest) {
			return Reservation{}, ErrConflict
		}
		switch prior.state {
		case "completed":
			receipt := prior.receipt(s.nodeID)
			return Reservation{CommandID: c.ID, Digest: bytes.Clone(digest), Receipt: &receipt}, nil
		case "superseded":
			return Reservation{}, ErrStale
		case "pending":
			if err := checkCurrent(ctx, tx, c, digest); err != nil {
				return Reservation{}, err
			}
			return Reservation{CommandID: c.ID, Digest: bytes.Clone(digest), NeedsReconcile: true}, nil
		default:
			return Reservation{}, ErrUnknownSchema
		}
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Reservation{}, err
	}
	var generation, revision int64
	err = tx.QueryRowContext(ctx, "SELECT generation,revision FROM resource_highwater WHERE resource_id=?", c.ResourceID).Scan(&generation, &revision)
	if err == nil {
		if c.Generation < generation || (c.Generation == generation && c.Revision < revision) {
			return Reservation{}, ErrStale
		}
		if c.Generation == generation && c.Revision == revision {
			return Reservation{}, ErrConflict
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return Reservation{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO inbox(command_id,resource_id,generation,revision,operation,digest,state) VALUES(?,?,?,?,?,?,'pending')`, c.ID, c.ResourceID, c.Generation, c.Revision, c.Operation, digest); err != nil {
		return Reservation{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE inbox SET state='superseded' WHERE resource_id=? AND command_id<>? AND state='pending'`, c.ResourceID, c.ID); err != nil {
		return Reservation{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO resource_highwater(resource_id,generation,revision,command_id,operation,digest) VALUES(?,?,?,?,?,?) ON CONFLICT(resource_id) DO UPDATE SET generation=excluded.generation,revision=excluded.revision,command_id=excluded.command_id,operation=excluded.operation,digest=excluded.digest`, c.ResourceID, c.Generation, c.Revision, c.ID, c.Operation, digest); err != nil {
		return Reservation{}, err
	}
	return Reservation{CommandID: c.ID, Digest: bytes.Clone(digest)}, nil
}

func checkCurrent(ctx context.Context, tx *sql.Tx, c command.Command, digest []byte) error {
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM resource_highwater WHERE resource_id=? AND command_id=? AND generation=? AND revision=? AND operation=? AND digest=?`, c.ResourceID, c.ID, c.Generation, c.Revision, c.Operation, digest).Scan(&count); err != nil {
		return err
	}
	if count != 1 {
		return ErrStale
	}
	return nil
}

func (s *Store) Complete(ctx context.Context, incoming command.Command) (Receipt, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return Receipt{}, ErrClosed
	}
	c, digest, err := s.validate(incoming)
	if err != nil {
		return Receipt{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Receipt{}, err
	}
	defer tx.Rollback()
	if err := requireGenericAPI(ctx, tx, c); err != nil {
		return Receipt{}, err
	}
	receipt, err := s.completeTx(ctx, tx, c, digest)
	if err != nil {
		return Receipt{}, err
	}
	if err := tx.Commit(); err != nil {
		return Receipt{}, err
	}
	return receipt, nil
}

func (s *Store) completeTx(ctx context.Context, tx *sql.Tx, c command.Command, digest []byte) (Receipt, error) {
	prior, err := readRecord(ctx, tx, c.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return Receipt{}, ErrNotReserved
	}
	if err != nil {
		return Receipt{}, err
	}
	if !sameRecord(prior, c, digest) {
		return Receipt{}, ErrConflict
	}
	if prior.state == "completed" {
		return prior.receipt(s.nodeID), nil
	}
	if prior.state != "pending" {
		return Receipt{}, ErrStale
	}
	if err := checkCurrent(ctx, tx, c, digest); err != nil {
		return Receipt{}, err
	}
	completed := time.Now().UTC().UnixMicro()
	result, err := tx.ExecContext(ctx, `UPDATE inbox SET state='completed',completed_at=? WHERE command_id=? AND digest=? AND state='pending' AND EXISTS(SELECT 1 FROM resource_highwater WHERE resource_id=? AND command_id=? AND generation=? AND revision=? AND operation=? AND digest=?)`, completed, c.ID, digest, c.ResourceID, c.ID, c.Generation, c.Revision, c.Operation, digest)
	if err != nil {
		return Receipt{}, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return Receipt{}, err
	}
	if count != 1 {
		return Receipt{}, ErrStale
	}
	prior.state = "completed"
	prior.completed = sql.NullInt64{Int64: completed, Valid: true}
	return prior.receipt(s.nodeID), nil
}
