package users

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"apadana.local/apadana/db/migrations"
	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func usersDatabase(t *testing.T) (*Store, *pgxpool.Pool, context.Context, int64) {
	t.Helper()
	return usersDatabaseBefore(t, "")
}

func usersDatabaseBefore(t *testing.T, before string) (*Store, *pgxpool.Pool, context.Context, int64) {
	t.Helper()
	file := os.Getenv("APADANA_TEST_DATABASE_URL_FILE")
	if file == "" {
		t.Skip("private PostgreSQL DSN file not configured; users PG NOT_RUN")
	}
	if !filepath.IsAbs(file) || filepath.Clean(file) != file {
		t.Fatal("unsafe private DSN path")
	}
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > 4096 {
		t.Fatal("invalid private DSN file")
	}
	if runtime.GOOS == "linux" && info.Mode().Perm() != 0600 {
		t.Fatal("private DSN permissions invalid")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal("cannot read private DSN file")
	}
	defer clear(data)
	cfg, err := pgxpool.ParseConfig(strings.TrimSpace(string(data)))
	if err != nil || !regexp.MustCompile(`^apadana_go_test[A-Za-z0-9_]*$`).MatchString(cfg.ConnConfig.Database) {
		t.Fatal("users fixture requires an isolated test database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	cfg.MaxConns = 8
	control, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		cancel()
		t.Fatal("cannot open private users database")
	}
	var entropy [16]byte
	if _, err = rand.Read(entropy[:]); err != nil {
		control.Close()
		cancel()
		t.Fatal("cannot name private users schema")
	}
	schema := "users_test_" + hex.EncodeToString(entropy[:])
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err = control.Exec(ctx, `CREATE SCHEMA `+quoted); err != nil {
		control.Close()
		cancel()
		t.Fatal("cannot create private users schema")
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		cleanup, done := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = control.Exec(cleanup, `DROP SCHEMA `+quoted+` CASCADE`)
		done()
		control.Close()
		cancel()
		t.Fatal("cannot open private schema pool")
	}
	t.Cleanup(func() {
		pool.Close()
		cleanup, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		if regexp.MustCompile(`^users_test_[0-9a-f]{32}$`).MatchString(schema) {
			if _, err := control.Exec(cleanup, `DROP SCHEMA `+quoted+` CASCADE`); err != nil {
				t.Error("private users schema cleanup failed")
			}
		} else {
			t.Error("refused unknown users schema cleanup")
		}
		control.Close()
		cancel()
	})
	if before == "" {
		if err := postgres.Migrate(ctx, pool); err != nil {
			t.Fatal("users schema migration failed")
		}
	} else {
		usersOldSchema(t, pool, ctx, before)
	}
	ids, err := identity.NewStore(pool)
	if err != nil {
		t.Fatal("cannot create fixture identity store")
	}

	hash := "$argon2id$v=19$m=65536,t=3,p=4$" + base64.RawStdEncoding.EncodeToString(make([]byte, 16)) + "$" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	admin, err := ids.Setup(ctx, "UsersFixtureOwner", hash, [32]byte{1}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal("cannot create private attribution fixture")
	}
	s, err := NewStore(pool)
	if err != nil {
		t.Fatal("cannot construct users store")
	}
	return s, pool, ctx, admin.ID
}

func usersOldSchema(t *testing.T, pool *pgxpool.Pool, ctx context.Context, before string) {
	t.Helper()
	names, err := fs.Glob(migrations.Files, "*.sql")
	if err != nil {
		t.Fatal("cannot enumerate immutable users migration fixture")
	}
	sort.Strings(names)
	found := false
	for _, name := range names {
		if name == before {
			found = true
		}
	}
	if !found {
		t.Fatal("unknown previous users migration fixture boundary")
	}
	if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations(name text PRIMARY KEY,sha256 text NOT NULL,applied_at timestamptz NOT NULL DEFAULT clock_timestamp())`); err != nil {
		t.Fatal("cannot initialize previous users migration provenance")
	}
	for _, name := range names {
		if name >= before {
			break
		}
		body, err := migrations.Files.ReadFile(name)
		if err != nil {
			t.Fatal("cannot read immutable users migration fixture")
		}
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(body)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations(name,sha256) VALUES($1,$2)`, name, fmt.Sprintf("%x", sha256.Sum256(body)))
			return err
		}); err != nil {
			t.Fatal("cannot establish previous users migration fixture")
		}
	}
}
func usersTx(t *testing.T, pool *pgxpool.Pool, ctx context.Context, fn func(pgx.Tx) error) error {
	t.Helper()
	return pgx.BeginFunc(ctx, pool, fn)
}
func registerUsersLocations(t *testing.T, s *Store, p *pgxpool.Pool, ctx context.Context) {
	t.Helper()
	err := usersTx(t, p, ctx, func(tx pgx.Tx) error {
		if err := s.RegisterLocationTx(ctx, tx, Location{1, testNode, "Main", true}); err != nil {
			return err
		}
		return s.RegisterLocationTx(ctx, tx, Location{2, secondNode, "Additional", false})
	})
	if err != nil {
		t.Fatal("cannot register synthetic actual locations")
	}
}
func createUser(t *testing.T, s *Store, p *pgxpool.Pool, ctx context.Context, intent Intent) Plan {
	t.Helper()
	var plan Plan
	err := usersTx(t, p, ctx, func(tx pgx.Tx) error { var err error; plan, err = s.CreateTx(ctx, tx, intent); return err })
	if err != nil {
		t.Fatal("cannot create private synthetic user")
	}
	return plan
}
func changeUser(t *testing.T, s *Store, p *pgxpool.Pool, ctx context.Context, id, revision int64, c Change) Plan {
	t.Helper()
	var plan Plan
	err := usersTx(t, p, ctx, func(tx pgx.Tx) error { var err error; plan, err = s.ChangeTx(ctx, tx, id, revision, c); return err })
	if err != nil {
		t.Fatal("cannot change private synthetic user")
	}
	return plan
}
func usersCount(t *testing.T, p *pgxpool.Pool, ctx context.Context, query string, args ...any) int {
	t.Helper()
	var count int
	if err := p.QueryRow(ctx, query, args...).Scan(&count); err != nil {
		t.Fatal("cannot read private fixture count")
	}
	return count
}

func TestUsersPGMainLocationMappingAndImmutableRegistration(t *testing.T) {
	s, p, ctx, _ := usersDatabase(t)
	locations, err := s.ListLocations(ctx, 200, 0)
	if err != nil || len(locations) != 0 {
		t.Fatal("phantom default location was created")
	}
	registerUsersLocations(t, s, p, ctx)
	main, err := s.GetLocation(ctx, 1)
	if err != nil || main.NodeID != testNode || !main.Main {
		t.Fatal("main public1 is not actual registered identity")
	}
	var before, after string
	if p.QueryRow(ctx, `SELECT xmin::text FROM user_locations WHERE id=1`).Scan(&before) != nil {
		t.Fatal("cannot inspect location revision")
	}
	if err := usersTx(t, p, ctx, func(tx pgx.Tx) error { return s.RegisterLocationTx(ctx, tx, main) }); err != nil {
		t.Fatal("exact location replay rejected")
	}
	if p.QueryRow(ctx, `SELECT xmin::text FROM user_locations WHERE id=1`).Scan(&after) != nil || before != after {
		t.Fatal("exact registration updated immutable row")
	}
	for _, l := range []Location{{1, secondNode, "Main", true}, {3, testNode, "Another", false}, {1, testNode, "Changed", true}} {
		if err := usersTx(t, p, ctx, func(tx pgx.Tx) error { return s.RegisterLocationTx(ctx, tx, l) }); err != ErrConflict {
			t.Fatal("location ID/node/metadata conflict accepted")
		}
	}
}

func TestUsersPGCreateNullPolicyAndNoImplicitPlacement(t *testing.T) {
	s, p, ctx, owner := usersDatabase(t)
	registerUsersLocations(t, s, p, ctx)
	intent := userIntent()
	intent.OwnerID = owner
	zero := int64(0)
	intent.Policy.VolumeBytes = &zero
	intent.Policy.SpeedKbps = &zero
	intent.Tags = []string{"", "duplicate", "duplicate", strings.Repeat("long", 40)}
	plan := createUser(t, s, p, ctx, intent)
	if plan.Replay || plan.Before != nil || plan.After.ID < 1 || plan.After.Revision != 1 || plan.After.Policy.VolumeBytes != nil || plan.After.Policy.SpeedKbps == nil || *plan.After.Policy.SpeedKbps != 0 || len(plan.After.NodeIDs) != 1 || plan.After.NodeIDs[0] != testNode || len(plan.After.Tags) != 4 {
		t.Fatal("create did not preserve actual desired semantics")
	}
	if usersCount(t, p, ctx, `SELECT count(*) FROM user_assignments`) != 1 {
		t.Fatal("unrequested location assigned")
	}
	unknown := intent
	unknown.ResourceID = operationOne
	unknown.Username = "UnknownNodeUser"
	unknown.NodeIDs = []string{operationTwo}
	if err := usersTx(t, p, ctx, func(tx pgx.Tx) error { _, err := s.CreateTx(ctx, tx, unknown); return err }); err != ErrNotFound {
		t.Fatal("unregistered node was accepted")
	}
	missingOwner := intent
	missingOwner.ResourceID = operationOne
	missingOwner.Username = "MissingOwnerUser"
	missingOwner.OwnerID = maxPublicID
	if err := usersTx(t, p, ctx, func(tx pgx.Tx) error { _, err := s.CreateTx(ctx, tx, missingOwner); return err }); err != ErrInvalid {
		t.Fatal("nonexistent immutable owner was accepted")
	}
}

func TestUsersPGCreateAndOperationReplayReturnCurrentReadOnly(t *testing.T) {
	s, p, ctx, owner := usersDatabase(t)
	registerUsersLocations(t, s, p, ctx)
	intent := userIntent()
	intent.OwnerID = owner
	created := createUser(t, s, p, ctx, intent)
	changed := changeUser(t, s, p, ctx, created.After.ID, 1, Change{OperationID: operationOne, Username: Field[string]{true, "RenamedUser"}, NodeIDs: Field[[]string]{true, []string{secondNode}}})
	if len(changed.Added) != 1 || changed.Added[0] != secondNode || len(changed.Removed) != 1 || changed.Removed[0] != testNode {
		t.Fatal("assignment diff is wrong")
	}
	for _, kind := range []string{"create", "change"} {
		t.Run(kind, func(t *testing.T) {
			tx, err := p.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
			if err != nil {
				t.Fatal("cannot start read-only replay fixture")
			}
			defer tx.Rollback(ctx)
			var plan Plan
			if kind == "create" {
				plan, err = s.CreateTx(ctx, tx, intent)
			} else {
				plan, err = s.ChangeTx(ctx, tx, created.After.ID, 1, Change{OperationID: operationOne, Username: Field[string]{true, "RenamedUser"}, NodeIDs: Field[[]string]{true, []string{secondNode}}})
			}
			if err != nil || !plan.Replay || plan.After.Revision != 2 || plan.After.Username != "RenamedUser" || len(plan.Added) != 0 || len(plan.Removed) != 0 {
				t.Fatal("old replay did not return current read-only state")
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal("exact replay performed a write")
			}
		})
	}
	conflict := intent
	conflict.Active = false
	if err := usersTx(t, p, ctx, func(tx pgx.Tx) error { _, err := s.CreateTx(ctx, tx, conflict); return err }); err != ErrConflict {
		t.Fatal("same resource accepted conflicting original intent")
	}
	if usersCount(t, p, ctx, `SELECT count(*) FROM user_assignments WHERE resource_id=$1 AND NOT desired`, testResource) != 1 {
		t.Fatal("removed assignment history was lost")
	}
}

func TestUsersPGPatchPresenceNullAndRestoreAssignments(t *testing.T) {
	s, p, ctx, owner := usersDatabase(t)
	registerUsersLocations(t, s, p, ctx)
	intent := userIntent()
	intent.OwnerID = owner
	note := "memo"
	volume := int64(900)
	speed := int64(1000)
	connections := int64(2)
	intent.Note = &note
	intent.Policy.VolumeBytes = &volume
	intent.Policy.SpeedKbps = &speed
	intent.Policy.MaxConnections = &connections
	created := createUser(t, s, p, ctx, intent)
	changed := changeUser(t, s, p, ctx, created.After.ID, 1, Change{OperationID: operationOne, Note: Field[*string]{Present: true}, Policy: PolicyChange{VolumeBytes: Field[*int64]{Present: true}}, NodeIDs: Field[[]string]{true, []string{secondNode}}})
	if changed.After.Note != nil || changed.After.Policy.VolumeBytes != nil || changed.After.Policy.SpeedKbps == nil || *changed.After.Policy.SpeedKbps != 1000 || changed.After.Policy.MaxConnections == nil {
		t.Fatal("omitted and explicit null were conflated")
	}
	restored := changeUser(t, s, p, ctx, created.After.ID, 2, Change{OperationID: operationTwo, NodeIDs: Field[[]string]{true, []string{testNode, secondNode}}})
	if len(restored.Added) != 1 || restored.Added[0] != testNode || usersCount(t, p, ctx, `SELECT count(*) FROM user_assignments WHERE resource_id=$1`, testResource) != 2 {
		t.Fatal("restored assignment changed identity or lost relation")
	}
}

func TestUsersPGDeleteTombstoneReplayAndNoReuse(t *testing.T) {
	s, p, ctx, owner := usersDatabase(t)
	registerUsersLocations(t, s, p, ctx)
	intent := userIntent()
	intent.OwnerID = owner
	created := createUser(t, s, p, ctx, intent)
	var deleted Plan
	if err := usersTx(t, p, ctx, func(tx pgx.Tx) error {
		var err error
		deleted, err = s.DeleteTx(ctx, tx, created.After.ID, 1, operationOne)
		return err
	}); err != nil {
		t.Fatal("delete intent failed")
	}
	if !deleted.After.Deleted || deleted.After.Active || deleted.After.Revision != 2 || len(deleted.Removed) != 1 || len(deleted.After.NodeIDs) != 0 || usersCount(t, p, ctx, `SELECT count(*) FROM user_assignments WHERE resource_id=$1 AND NOT desired`, testResource) != 1 {
		t.Fatal("delete lost tombstone/assignment history")
	}
	tx, err := p.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal("cannot begin delete replay")
	}
	defer tx.Rollback(ctx)
	replay, err := s.DeleteTx(ctx, tx, created.After.ID, 1, operationOne)
	if err != nil || !replay.Replay || !replay.After.Deleted || replay.After.Revision != 2 {
		t.Fatal("delete replay changed tombstone")
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("delete replay wrote state")
	}
	replayed := createUser(t, s, p, ctx, intent)
	if !replayed.Replay || !replayed.After.Deleted {
		t.Fatal("old create resurrected deleted account")
	}
	intent.ResourceID = operationTwo
	if err := usersTx(t, p, ctx, func(tx pgx.Tx) error { _, err := s.CreateTx(ctx, tx, intent); return err }); err != ErrNameTaken {
		t.Fatal("deleted username was reused")
	}
	if err := usersTx(t, p, ctx, func(tx pgx.Tx) error {
		_, err := s.ChangeTx(ctx, tx, created.After.ID, 2, Change{OperationID: operationTwo, Active: Field[bool]{true, true}})
		return err
	}); err != ErrConflict {
		t.Fatal("tombstoned account was reactivated")
	}
}

func TestUsersPGListTotalsPaginationLiteralSearchAndFilters(t *testing.T) {
	s, p, ctx, owner := usersDatabase(t)
	registerUsersLocations(t, s, p, ctx)
	for i, name := range []string{"alpha_one", "alphaTwo", "other-name", "disabledUser", "deletedUser"} {
		intent := userIntent()
		intent.ResourceID = fmt.Sprintf("77777777-7777-4777-8777-%012x", i+1)
		intent.Username = name
		intent.OwnerID = owner
		intent.Active = i != 3
		if i == 2 {
			intent.Policy.WireGuardEnabled = false
			intent.Policy.OpenVPNEnabled = true
			intent.NodeIDs = []string{secondNode}
		}
		plan := createUser(t, s, p, ctx, intent)
		if i == 4 {
			if err := usersTx(t, p, ctx, func(tx pgx.Tx) error { _, err := s.DeleteTx(ctx, tx, plan.After.ID, 1, operationOne); return err }); err != nil {
				t.Fatal("cannot prepare deleted list fixture")
			}
		}
	}
	for name, tc := range map[string]struct {
		filter Filter
		total  int64
		items  int
	}{
		"full-total": {Filter{Limit: 2}, 4, 2}, "offset": {Filter{Limit: 2, Offset: 2}, 4, 2}, "empty-page-total": {Filter{Limit: 2, Offset: 100}, 4, 0},
		"case-search": {Filter{Limit: 10, Search: "ALPHA"}, 2, 2}, "literal-underscore": {Filter{Limit: 10, Search: "_"}, 1, 1}, "literal-percent": {Filter{Limit: 10, Search: "%"}, 0, 0},
		"disabled": {Filter{Limit: 10, Status: []string{"disabled"}}, 1, 1}, "deleted": {Filter{Limit: 10, Status: []string{"deleted"}}, 1, 1},
		"expired":  {Filter{Limit: 10, Status: []string{"expired"}}, 0, 0},
		"protocol": {Filter{Limit: 10, Protocols: []string{"openvpn"}}, 1, 1}, "node": {Filter{Limit: 10, NodeIDs: []string{secondNode}}, 1, 1},
	} {
		t.Run(name, func(t *testing.T) {
			page, err := s.List(ctx, tc.filter)
			if err != nil || page.Total != tc.total || len(page.Items) != tc.items {
				t.Fatal("list filter, full total or stable pagination incorrect")
			}
			for i := 1; i < len(page.Items); i++ {
				if page.Items[i-1].ID >= page.Items[i].ID {
					t.Fatal("list ID order is unstable")
				}
			}
		})
	}
}

func TestUsersPGConcurrentCreateUsernameAndCAS(t *testing.T) {
	for _, kind := range []string{"same-request", "same-username", "change-cas"} {
		t.Run(kind, func(t *testing.T) {
			s, p, ctx, owner := usersDatabase(t)
			registerUsersLocations(t, s, p, ctx)
			intent := userIntent()
			intent.OwnerID = owner
			var created Plan
			if kind == "change-cas" {
				created = createUser(t, s, p, ctx, intent)
			}
			var wg sync.WaitGroup
			results := make(chan error, 8)
			replays := make(chan bool, 8)
			for i := range 8 {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					candidate := intent
					if kind == "same-username" {
						candidate.ResourceID = fmt.Sprintf("88888888-8888-4888-8888-%012x", i+1)
					}
					var plan Plan
					err := pgx.BeginFunc(ctx, p, func(tx pgx.Tx) error {
						var err error
						if kind == "change-cas" {
							plan, err = s.ChangeTx(ctx, tx, created.After.ID, 1, Change{OperationID: fmt.Sprintf("99999999-9999-4999-8999-%012x", i+1), Active: Field[bool]{true, false}})
						} else {
							plan, err = s.CreateTx(ctx, tx, candidate)
						}
						return err
					})
					results <- err
					replays <- plan.Replay
				}(i)
			}
			wg.Wait()
			close(results)
			close(replays)
			success, conflicts, replayCount := 0, 0, 0
			for err := range results {
				if err == nil {
					success++
				} else if err == ErrNameTaken || err == ErrConflict {
					conflicts++
				} else {
					t.Fatalf("unexpected concurrent user outcome: %v", err)
				}
			}
			for replay := range replays {
				if replay {
					replayCount++
				}
			}
			if kind == "same-request" {
				if success != 8 || replayCount != 7 {
					t.Fatalf("exact request race did not converge: success=%d conflicts=%d replays=%d", success, conflicts, replayCount)
				}
			} else if success != 1 || conflicts != 7 {
				t.Fatal("username/CAS race admitted multiple winners")
			}
			if usersCount(t, p, ctx, `SELECT count(*) FROM user_accounts`) != 1 {
				t.Fatal("concurrent user request duplicated account")
			}
		})
	}
}

func TestUsersPGWaitedAccountLockReadsFreshAssignments(t *testing.T) {
	s, p, parent, owner := usersDatabase(t)
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	registerUsersLocations(t, s, p, ctx)
	intent := userIntent()
	intent.OwnerID = owner
	created := createUser(t, s, p, ctx, intent)
	first, err := p.Begin(ctx)
	if err != nil {
		t.Fatal("cannot begin private lock fixture")
	}
	defer first.Rollback(ctx)
	if _, err = s.ChangeTx(ctx, first, created.After.ID, 1, Change{OperationID: operationOne, NodeIDs: Field[[]string]{true, []string{secondNode}}}); err != nil {
		t.Fatal("cannot hold synthetic placement change")
	}
	second, err := p.Begin(ctx)
	if err != nil {
		t.Fatal("cannot begin private lock waiter")
	}
	pid := int32(second.Conn().PgConn().PID())
	type result struct {
		plan Plan
		err  error
	}
	done := make(chan result, 1)
	go func() {
		defer second.Rollback(ctx)
		plan, err := s.ChangeTx(ctx, second, created.After.ID, 2, Change{OperationID: operationTwo, Active: Field[bool]{true, false}})
		if err == nil {
			err = second.Commit(ctx)
		}
		done <- result{plan, err}
	}()

	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	blocked := false
	for !blocked && err == nil {
		err = p.QueryRow(ctx, `SELECT cardinality(pg_blocking_pids($1::integer))>0`, pid).Scan(&blocked)
		if blocked || err != nil {
			break
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			err = errors.New("private lock waiter deadline")
		case <-ctx.Done():
			err = ctx.Err()
		}
	}
	commitErr := first.Commit(ctx)
	var outcome result
	select {
	case outcome = <-done:
	case <-ctx.Done():
		t.Fatal("private lock waiter did not finish")
	}
	if err != nil || commitErr != nil || outcome.err != nil || !blocked {
		t.Fatal("private database lock coordination failed")
	}
	if outcome.plan.After.Revision != 3 || outcome.plan.After.Active || len(outcome.plan.Before.NodeIDs) != 1 || outcome.plan.Before.NodeIDs[0] != secondNode || len(outcome.plan.After.NodeIDs) != 1 || outcome.plan.After.NodeIDs[0] != secondNode || len(outcome.plan.Added) != 0 || len(outcome.plan.Removed) != 0 {
		t.Fatal("waited account lock restored stale assignment snapshot")
	}
}

func TestUsersPGRollbackCoversDomainAndCallerOutbox(t *testing.T) {
	s, p, ctx, owner := usersDatabase(t)
	registerUsersLocations(t, s, p, ctx)
	intent := userIntent()
	intent.OwnerID = owner
	if _, err := p.Exec(ctx, `CREATE TABLE users_test_outbox(id uuid PRIMARY KEY)`); err != nil {
		t.Fatal("cannot create private atomicity fixture")
	}
	stop := errors.New("synthetic rollback")
	err := usersTx(t, p, ctx, func(tx pgx.Tx) error {
		if _, err := s.CreateTx(ctx, tx, intent); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO users_test_outbox(id) VALUES($1)`, operationOne); err != nil {
			return err
		}
		return stop
	})
	if !errors.Is(err, stop) || usersCount(t, p, ctx, `SELECT count(*) FROM user_accounts`) != 0 || usersCount(t, p, ctx, `SELECT count(*) FROM user_assignments`) != 0 || usersCount(t, p, ctx, `SELECT count(*) FROM users_test_outbox`) != 0 {
		t.Fatal("caller rollback left partial desired/outbox state")
	}

}

func TestUsersPGCorruptCreateAndOperationHistoryFailsClosed(t *testing.T) {
	for _, kind := range []string{"create-digest", "create-json", "operation-digest", "operation-json"} {
		t.Run(kind, func(t *testing.T) {
			s, p, ctx, owner := usersDatabase(t)
			registerUsersLocations(t, s, p, ctx)
			intent := userIntent()
			intent.OwnerID = owner
			created := createUser(t, s, p, ctx, intent)
			change := Change{OperationID: operationOne, Active: Field[bool]{true, false}}
			if strings.HasPrefix(kind, "operation") {
				changeUser(t, s, p, ctx, created.After.ID, 1, change)
			}
			if strings.HasSuffix(kind, "digest") {
				query := `UPDATE user_accounts SET create_digest=$1 WHERE id=$2`
				if strings.HasPrefix(kind, "operation") {
					query = `UPDATE user_operations SET request_digest=$1 WHERE user_id=$2`
				}
				if _, err := p.Exec(ctx, query, make([]byte, 32), created.After.ID); err != nil {
					t.Fatal("cannot install private digest corruption")
				}
			} else {
				raw := []byte(`{"unknown":"synthetic"}`)
				sum := sha256.Sum256(raw)
				query := `UPDATE user_accounts SET create_input=$1,create_digest=$2 WHERE id=$3`
				if strings.HasPrefix(kind, "operation") {
					query = `UPDATE user_operations SET request_json=$1,request_digest=$2 WHERE user_id=$3`
				}
				if _, err := p.Exec(ctx, query, raw, sum[:], created.After.ID); err != nil {
					t.Fatal("cannot install private JSON history corruption")
				}
			}
			err := usersTx(t, p, ctx, func(tx pgx.Tx) error {
				if strings.HasPrefix(kind, "create") {
					_, err := s.CreateTx(ctx, tx, intent)
					return err
				}
				_, err := s.ChangeTx(ctx, tx, created.After.ID, 1, change)
				return err
			})
			if err != ErrStorage {
				t.Fatal("corrupt immutable history became success/conflict instead of storage failure")
			}
		})
	}
}

func TestUsersPGRevisionOverflowAndDatabaseFailure(t *testing.T) {
	s, p, ctx, owner := usersDatabase(t)
	registerUsersLocations(t, s, p, ctx)
	intent := userIntent()
	intent.OwnerID = owner
	created := createUser(t, s, p, ctx, intent)
	if _, err := p.Exec(ctx, `UPDATE user_accounts SET revision=$1 WHERE id=$2`, int64(math.MaxInt64), created.After.ID); err != nil {
		t.Fatal("cannot set private revision boundary")
	}
	for _, kind := range []string{"change", "delete"} {
		if err := usersTx(t, p, ctx, func(tx pgx.Tx) error {
			if kind == "change" {
				_, err := s.ChangeTx(ctx, tx, created.After.ID, math.MaxInt64, Change{OperationID: operationOne, Active: Field[bool]{true, false}})
				return err
			}
			_, err := s.DeleteTx(ctx, tx, created.After.ID, math.MaxInt64, operationOne)
			return err
		}); err != ErrConflict {
			t.Fatal("revision overflow accepted")
		}
	}
	p.Close()
	if _, err := s.Get(ctx, created.After.ID); err != ErrStorage {
		t.Fatal("closed database became missing account")
	}
}

func TestUsersPGDirectConstraintsAndUpgrade(t *testing.T) {
	s, p, ctx, _ := usersDatabase(t)
	for _, args := range [][]any{{0, testNode, "Main", false}, {1, testNode, "Main", false}, {2, testNode, "Additional", true}, {1, "00000000-0000-0000-0000-000000000000", "Main", true}} {
		_, err := p.Exec(ctx, `INSERT INTO user_locations(id,node_id,name,is_main) VALUES($1,$2,$3,$4)`, args...)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatal("direct SQL bypassed public location identity constraint")
		}
	}

	s, p, ctx, _ = usersDatabaseBefore(t, "0008_users.sql")
	if _, err := p.Exec(ctx, `CREATE TABLE users_test_prior(id integer PRIMARY KEY); INSERT INTO users_test_prior(id) VALUES(1)`); err != nil {
		t.Fatal("cannot write previous users fixture sentinel")
	}
	var oldBoundary bool
	if err := p.QueryRow(ctx, `SELECT to_regclass('user_accounts') IS NULL AND to_regclass('wireguard_cancellations') IS NULL AND to_regclass('user_wireguard_action_cancellations') IS NULL AND NOT EXISTS(SELECT 1 FROM schema_migrations WHERE name>='0008_users.sql')`).Scan(&oldBoundary); err != nil || !oldBoundary {
		t.Fatal("previous users migration fixture is not the actual old schema")
	}
	if err := postgres.Migrate(ctx, p); err != nil {
		t.Fatal("users upgrade failed")
	}
	if err := postgres.Migrate(ctx, p); err != nil {
		t.Fatal("users migration replay failed")
	}
	if usersCount(t, p, ctx, `SELECT count(*) FROM users_test_prior`) != 1 {
		t.Fatal("users upgrade removed prior unrelated data")
	}
	if locations, err := s.ListLocations(ctx, 200, 0); err != nil || len(locations) != 0 {
		t.Fatal("upgrade introduced phantom locations")
	}
}

func TestUsersPGNameOfAnAdminIsTaken(t *testing.T) {
	s, p, ctx, owner := usersDatabase(t)
	registerUsersLocations(t, s, p, ctx)
	var admin string
	if err := p.QueryRow(ctx, `SELECT username FROM identity_admins WHERE id=$1`, owner).Scan(&admin); err != nil {
		t.Fatal(err)
	}
	intent := userIntent()
	intent.OwnerID = owner
	intent.Username = admin
	if err := usersTx(t, p, ctx, func(tx pgx.Tx) error { _, err := s.CreateTx(ctx, tx, intent); return err }); err != ErrNameTaken {
		t.Fatal("a VPN user took an admin name")
	}
	intent.Username = strings.ToUpper(admin)
	if strings.ToUpper(admin) == admin {
		intent.Username = strings.ToLower(admin)
	}
	plan := createUser(t, s, p, ctx, intent)
	if plan.After.Username != intent.Username {
		t.Fatal("a name that differs from an admin only in case was refused")
	}
	rename := Change{OperationID: "7a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d", Username: Field[string]{Present: true, Value: admin}}
	if err := usersTx(t, p, ctx, func(tx pgx.Tx) error {
		_, err := s.ChangeTx(ctx, tx, plan.After.ID, plan.After.Revision, rename)
		return err
	}); err != ErrNameTaken {
		t.Fatal("a VPN user was renamed to an admin name")
	}
}

func TestUsersPGActiveFilterLeavesOutTimeExpiredAccountsOfEveryExpiryType(t *testing.T) {
	s, p, ctx, owner := usersDatabase(t)
	registerUsersLocations(t, s, p, ctx)
	now := time.Now().Unix()
	cases := []struct {
		name, policy string
	}{
		{"fixed_past", fmt.Sprintf(`{"expiry_type":"fixed","expiry_at":"%s"}`, time.Unix(now-3600, 0).UTC().Format(time.RFC3339))},
		{"fixed_future", fmt.Sprintf(`{"expiry_type":"fixed","expiry_at":"%s"}`, time.Unix(now+86400, 0).UTC().Format(time.RFC3339))},
		{"first_spent", fmt.Sprintf(`{"expiry_type":"first_connection","expiry_days":1,"node_first_unix":%d}`, now-3*86400)},
		{"first_running", fmt.Sprintf(`{"expiry_type":"first_connection","expiry_days":30,"node_first_unix":%d}`, now-86400)},
		{"first_waiting", `{"expiry_type":"first_connection","expiry_days":1}`},
		{"no_expiry", `{"expiry_type":"none"}`},
	}
	for i, tc := range cases {
		intent := userIntent()
		intent.ResourceID = fmt.Sprintf("88888888-8888-4888-8888-%012x", i+1)
		intent.Username = tc.name
		intent.OwnerID = owner
		plan := createUser(t, s, p, ctx, intent)
		if _, err := p.Exec(ctx, `UPDATE user_accounts SET policy = policy || $2::jsonb WHERE id=$1`, plan.After.ID, tc.policy); err != nil {
			t.Fatal(err)
		}
	}
	names := func(page Page) string {
		out := []string{}
		for _, item := range page.Items {
			out = append(out, item.Username)
		}
		return strings.Join(out, ",")
	}
	page, err := s.List(ctx, Filter{Limit: 50, Status: []string{"active"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := names(page); got != "fixed_future,first_running,first_waiting,no_expiry" || page.Total != 4 {
		t.Fatalf("active list became %s (%d)", got, page.Total)
	}
	page, err = s.List(ctx, Filter{Limit: 50})
	if err != nil || page.Total != 6 {
		t.Fatalf("unfiltered list lost accounts: %d %v", page.Total, err)
	}
	expired, err := s.BulkScopeIDs(ctx, owner, "expired", 50)
	if err != nil || len(expired) != 2 {
		t.Fatalf("expired scope became %v %v", expired, err)
	}
	active, err := s.BulkScopeIDs(ctx, owner, "active", 50)
	if err != nil || len(active) != 4 {
		t.Fatalf("active scope became %v %v", active, err)
	}
}
