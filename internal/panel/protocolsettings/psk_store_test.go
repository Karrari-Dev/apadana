package protocolsettings

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPSKRotationSurvivesRestart(t *testing.T) {
	pool, ctx := pskDatabase(t)
	prevNodes, prevPanel, prevEnqueue := PSKNodes, PSKPanel, EnqueuePSK
	UsePSKStore(pool)
	t.Cleanup(func() {
		UsePSKStore(nil)
		PSKNodes, PSKPanel, EnqueuePSK = prevNodes, prevPanel, prevEnqueue
		pskState.Lock()
		pskState.current = nil
		pskState.Unlock()
	})
	PSKPanel = func() (int64, string) { return 4, "Core" }
	PSKNodes = func() []PSKNode { return []PSKNode{{ID: 1, Name: "remote", Online: false}} }
	var enqueued []string
	EnqueuePSK = func(nodeID int64, rotationID, key string) error {
		if nodeID != 1 {
			t.Errorf("node %d", nodeID)
		}
		enqueued = append(enqueued, rotationID)
		return nil
	}
	progress, err := BeginPSK()
	if err != nil || progress == nil || progress.ID == "" || progress.Hosts[0].NodeID != 4 || progress.Hosts[1].NodeID != 1 {
		t.Fatal(progress)
	}
	pskState.Lock()
	pskState.current = nil
	pskState.Unlock()
	again := CurrentPSK()
	if again == nil || again.ID != progress.ID {
		t.Fatal(again)
	}
	AdvancePSK()
	var status, last string
	var tries int
	if err := pool.QueryRow(ctx, `SELECT status, last_error, tries FROM l2tp_psk_targets WHERE rotation_id=$1 AND node_id=1`, progress.ID).Scan(&status, &last, &tries); err != nil || status != "failed" || last != "offline" || tries != 1 || len(enqueued) != 0 {
		t.Fatal(status, last, tries, enqueued, err)
	}
	NoteApplied(1, "not-this")
	if err := pool.QueryRow(ctx, `SELECT status FROM l2tp_psk_targets WHERE rotation_id=$1 AND node_id=1`, progress.ID).Scan(&status); err != nil || status != "failed" {
		t.Fatal(status, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE l2tp_psk_targets SET next_at=clock_timestamp() - interval '1 second' WHERE rotation_id=$1 AND node_id=1`, progress.ID); err != nil {
		t.Fatal(err)
	}
	AdvancePSK()
	if len(enqueued) != 1 || enqueued[0] != progress.ID {
		t.Fatal(enqueued)
	}
	NoteApplied(1, progress.ID)
	if err := pool.QueryRow(ctx, `SELECT status, last_error FROM l2tp_psk_targets WHERE rotation_id=$1 AND node_id=1`, progress.ID).Scan(&status, &last); err != nil || status != "applied" || last != "" {
		t.Fatal(status, last, err)
	}
}

func TestBeginPSKFailureStillPublishesTheKey(t *testing.T) {
	pool, ctx := pskDatabase(t)
	cfg := pool.Config().Copy()
	bad, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	bad.Close()
	prevAfter := AfterSharedKey
	UsePSKStore(bad)
	t.Cleanup(func() {
		UsePSKStore(nil)
		AfterSharedKey = prevAfter
	})
	var gotKey, gotID string
	var calls int
	AfterSharedKey = func(key, id string) {
		calls++
		gotKey, gotID = key, id
	}
	progress, beginErr := PublishSharedKey("SharedKey99")
	if progress != nil || calls != 1 || gotKey != "SharedKey99" || gotID != "" || beginErr == nil {
		t.Fatal(progress, calls, gotKey, gotID, beginErr)
	}
	result := noteRotation(Result{Message: "Settings saved", FailedHosts: []string{}}, nil, beginErr)
	if result.Message != "the shared key was saved; the rotation was not recorded" || len(result.FailedHosts) != 1 || result.FailedHosts[0] != "rotation" {
		t.Fatal(result)
	}
}

func TestOnlinePSKFailureRetriesOnce(t *testing.T) {
	pool, ctx := pskDatabase(t)
	prevNodes, prevPanel, prevEnqueue := PSKNodes, PSKPanel, EnqueuePSK
	UsePSKStore(pool)
	t.Cleanup(func() {
		UsePSKStore(nil)
		PSKNodes, PSKPanel, EnqueuePSK = prevNodes, prevPanel, prevEnqueue
	})
	PSKPanel = func() (int64, string) { return 4, "Core" }
	PSKNodes = func() []PSKNode { return []PSKNode{{ID: 1, Name: "remote", Online: true}} }
	var enqueued int
	var want string
	EnqueuePSK = func(nodeID int64, rotationID, key string) error {
		if nodeID != 1 || rotationID != want {
			t.Errorf("enqueue %d %s", nodeID, rotationID)
		}
		enqueued++
		return nil
	}
	progress, err := BeginPSK()
	if progress != nil {
		want = progress.ID
	}
	if err != nil || progress == nil {
		t.Fatal(err)
	}
	NoteFailed(1, progress.ID, "ipsec did not restart")
	var status, last string
	var tries int
	if err := pool.QueryRow(ctx, `SELECT status, last_error, tries FROM l2tp_psk_targets WHERE rotation_id=$1 AND node_id=1`, progress.ID).Scan(&status, &last, &tries); err != nil || status != "failed" || last != "ipsec did not restart" || tries != 1 || enqueued != 0 {
		t.Fatal(status, last, tries, enqueued, err)
	}
	AdvancePSK()
	if enqueued != 0 {
		t.Fatal(enqueued)
	}
	if _, err := pool.Exec(ctx, `UPDATE l2tp_psk_targets SET next_at=clock_timestamp() - interval '1 second' WHERE rotation_id=$1 AND node_id=1`, progress.ID); err != nil {
		t.Fatal(err)
	}
	AdvancePSK()
	if enqueued != 1 {
		t.Fatal(enqueued)
	}
	AdvancePSK()
	if enqueued != 1 {
		t.Fatal(enqueued)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM l2tp_psk_targets WHERE rotation_id=$1 AND node_id=1 AND status='failed' AND last_error='ipsec did not restart'`, progress.ID).Scan(&tries); err != nil || tries != 1 {
		t.Fatal(tries, err)
	}
}

func pskDatabase(t *testing.T) (*pgxpool.Pool, context.Context) {
	t.Helper()
	file := os.Getenv("APADANA_TEST_DATABASE_URL_FILE")
	if file == "" {
		t.Skip("private PostgreSQL DSN file absent")
	}
	if !filepath.IsAbs(file) || filepath.Clean(file) != file {
		t.Fatal("unsafe private DSN path")
	}
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatal("invalid private DSN file")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(strings.TrimSpace(string(data)))
	if err != nil || !regexp.MustCompile(`^apadana_go_test[A-Za-z0-9_]*$`).MatchString(cfg.ConnConfig.Database) {
		t.Fatal("proof database is not isolated")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	control, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	var entropy [4]byte
	_, _ = rand.Read(entropy[:])
	name := "apadana_go_test_psk" + hex.EncodeToString(entropy[:])
	if _, err = control.Exec(ctx, `CREATE DATABASE `+pgx.Identifier{name}.Sanitize()); err != nil {
		control.Close()
		cancel()
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		_, _ = control.Exec(context.Background(), `DROP DATABASE `+pgx.Identifier{name}.Sanitize())
		control.Close()
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		drop, done := context.WithTimeout(context.Background(), 20*time.Second)
		_, _ = control.Exec(drop, `DROP DATABASE `+pgx.Identifier{name}.Sanitize())
		done()
		control.Close()
		cancel()
	})
	if err = postgres.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return pool, ctx
}
