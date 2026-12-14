package nodesvc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func proofPool(t testing.TB) (*pgxpool.Pool, context.Context) {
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
	cfg, err := pgxpool.ParseConfig(string(trimSpace(data)))
	if err != nil || !regexp.MustCompile(`^apadana_go_test[A-Za-z0-9_]*$`).MatchString(cfg.ConnConfig.Database) {
		t.Fatal("proof database is not isolated")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	cfg.MaxConns = 4
	control, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	var entropy [8]byte
	_, _ = rand.Read(entropy[:])
	schema := "node_proof_" + hex.EncodeToString(entropy[:])
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err = control.Exec(ctx, `CREATE SCHEMA `+quoted); err != nil {
		control.Close()
		cancel()
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		control.Close()
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		cleanup, done := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = control.Exec(cleanup, `DROP SCHEMA `+quoted+` CASCADE`)
		done()
		control.Close()
		cancel()
	})
	if err = postgres.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "linux" {
		t.Fatal("proof expects linux")
	}
	return pool, ctx
}

func trimSpace(in []byte) string {
	start, end := 0, len(in)
	for start < end && (in[start] == ' ' || in[start] == '\n' || in[start] == '\r') {
		start++
	}
	for end > start && (in[end-1] == ' ' || in[end-1] == '\n' || in[end-1] == '\r') {
		end--
	}
	return string(in[start:end])
}

func TestHeartbeatDegradedFiresOnceAndProbeDenyDropsTheRuntime(t *testing.T) {
	pool, ctx := proofPool(t)
	_, err := pool.Exec(ctx, `INSERT INTO user_locations(id, node_id, name, is_main) VALUES
		(1, '11111111-1111-4111-8111-111111111111', 'panel', true),
		(2, '22222222-2222-4222-8222-222222222222', 'edge', false),
		(3, '33333333-3333-4333-8333-333333333333', 'live', false)`)
	if err != nil {
		t.Fatal(err)
	}
	secret := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	other := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	sum := HashSecret(secret)
	otherSum := HashSecret(other)
	live, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = live.Close() })
	livePort := live.Addr().(*net.TCPAddr).Port
	_, err = pool.Exec(ctx, `INSERT INTO remote_nodes(id, address, ssh_port, region, status, protocols, credential_hash)
		VALUES (2, '127.0.0.1', 9, 'a', 'provisioning', '{l2tp}', $1),
		       (3, '127.0.0.1', $3, 'b', 'active', '{l2tp}', $2)`, sum[:], otherSum[:], livePort)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `UPDATE remote_nodes SET created_at = clock_timestamp() - interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
	svc, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		svc.ProbeSweep(ctx)
	}
	var deadAllowed, liveAllowed bool
	if err = pool.QueryRow(ctx, `SELECT probe_allowed FROM remote_nodes WHERE id=2`).Scan(&deadAllowed); err != nil || deadAllowed {
		t.Fatal("probe deny", deadAllowed, err)
	}
	if err = pool.QueryRow(ctx, `SELECT probe_allowed FROM remote_nodes WHERE id=3`).Scan(&liveAllowed); err != nil || !liveAllowed {
		t.Fatal("live probe", liveAllowed, err)
	}
	beat, err := svc.Heartbeat(ctx, secret, Heartbeat{Version: "test", Services: []UnitStatus{{ID: "l2tp", Unit: "apadana-node-l2tp", Status: "active"}}})
	if err != nil || beat.RuntimeAllowed || beat.NodeID != 2 {
		t.Fatal("first heartbeat", beat, err)
	}
	prevDegraded, prevStatus := OnDegraded, OnStatus
	t.Cleanup(func() { OnDegraded, OnStatus = prevDegraded, prevStatus })
	var degraded [][]string
	var recovered int
	OnDegraded = func(id int64, name string, units []string) {
		if id != 2 || name != "edge" {
			t.Errorf("degraded %d %s", id, name)
		}
		degraded = append(degraded, units)
	}
	OnStatus = func(kind string, id int64, _, _, _ string) {
		if kind == "recovered" && id == 2 {
			recovered++
		}
	}
	healthy := Heartbeat{Version: "test", Services: []UnitStatus{{ID: "l2tp", Unit: "apadana-node-l2tp", Status: "active"}}}
	if _, err = svc.Heartbeat(ctx, secret, healthy); err != nil || len(degraded) != 0 {
		t.Fatal("healthy heartbeat alerted", err, degraded)
	}
	failing := Heartbeat{Version: "test", Services: []UnitStatus{{ID: "l2tp", Unit: "apadana-node-l2tp", Status: "failed"}}}
	if _, err = svc.Heartbeat(ctx, secret, failing); err != nil || len(degraded) != 1 || degraded[0][0] != "apadana-node-l2tp (failed)" {
		t.Fatal("transition", err, degraded)
	}
	if _, err = svc.Heartbeat(ctx, secret, failing); err != nil || len(degraded) != 1 {
		t.Fatal("repeat", err, degraded)
	}
	if _, err = svc.Heartbeat(ctx, secret, healthy); err != nil || recovered != 1 {
		t.Fatal("recovery", err, recovered)
	}
	denied, err := svc.Heartbeat(ctx, secret, Heartbeat{Version: "test", Light: true})
	if err != nil || denied.RuntimeAllowed {
		t.Fatal("denied runtime", denied, err)
	}
	allowedBeat, err := svc.Heartbeat(ctx, other, Heartbeat{Version: "test", Light: true})
	if err != nil || !allowedBeat.RuntimeAllowed || allowedBeat.NodeID != 3 {
		t.Fatal("live runtime", allowedBeat, err)
	}
	if err = svc.Enqueue(ctx, 3, "psk", []byte(`{"psk":"proof-key","rotation_id":"rotation-old"}`)); err != nil {
		t.Fatal(err)
	}
	cmds, err := svc.Commands(ctx, other)
	if err != nil || len(cmds) != 1 || cmds[0].Kind != "psk" {
		t.Fatal(cmds, err)
	}
	prevAck := OnCommandAck
	t.Cleanup(func() { OnCommandAck = prevAck })
	var ackedKind, ackedRotation string
	var ackedID int64
	OnCommandAck = func(id int64, kind, rotation, note string) {
		ackedID, ackedKind, ackedRotation = id, kind, rotation
		if note != "" {
			t.Errorf("note %s", note)
		}
	}
	if err = svc.AckCommands(ctx, other, []int64{cmds[0].ID}, nil); err != nil || ackedID != 3 || ackedKind != "psk" || ackedRotation != "rotation-old" {
		t.Fatal(err, ackedID, ackedKind, ackedRotation)
	}
}

func TestHeartbeatAfterQuietDoesNotInventAFailure(t *testing.T) {
	pool, ctx := proofPool(t)
	_, err := pool.Exec(ctx, `INSERT INTO user_locations(id, node_id, name, is_main) VALUES
		(1, '11111111-1111-4111-8111-111111111111', 'panel', true),
		(2, '22222222-2222-4222-8222-222222222222', 'edge', false)`)
	if err != nil {
		t.Fatal(err)
	}
	secret := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	sum := HashSecret(secret)
	if _, err = pool.Exec(ctx, `INSERT INTO remote_nodes(id, address, ssh_port, region, status, protocols, credential_hash)
		VALUES (2, '127.0.0.1', 9, 'a', 'active', '{l2tp}', $1)`, sum[:]); err != nil {
		t.Fatal(err)
	}
	report := `{"services":[{"id":"l2tp","unit":"apadana-node-l2tp","status":"active"}]}`
	if _, err = pool.Exec(ctx, `UPDATE remote_nodes SET last_heartbeat_at=clock_timestamp() - interval '11 minutes', report=$1::jsonb WHERE id=2`, report); err != nil {
		t.Fatal(err)
	}
	svc, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	prev := OnDegraded
	t.Cleanup(func() {
		OnDegraded = prev
		takeQuietAlert(2)
	})
	var got []string
	OnDegraded = func(id int64, name string, units []string) {
		if id != 2 || name != "edge" {
			t.Errorf("degraded %d %s", id, name)
		}
		got = append(got, units...)
	}
	failing := Heartbeat{Version: "test", Services: []UnitStatus{
		{ID: "l2tp", Unit: "apadana-node-l2tp", Status: "failed"},
		{ID: "openvpn", Unit: "apadana-node-openvpn", Status: "failed"},
	}}
	if _, err = svc.Heartbeat(ctx, secret, failing); err != nil || len(got) != 0 {
		t.Fatal(err, got)
	}
	var raw string
	if err = pool.QueryRow(ctx, `SELECT report::text FROM remote_nodes WHERE id=2`).Scan(&raw); err != nil || !strings.Contains(raw, `"status": "failed"`) || !strings.Contains(raw, "apadana-node-l2tp") || strings.Contains(raw, "openvpn") {
		t.Fatal(err, raw)
	}
	if _, err = svc.Heartbeat(ctx, secret, failing); err != nil || len(got) != 1 || got[0] != "apadana-node-l2tp (failed)" {
		t.Fatal(err, got)
	}
	if _, err = svc.Heartbeat(ctx, secret, failing); err != nil || len(got) != 1 {
		t.Fatal(err, got)
	}
	prevStatus := OnStatus
	t.Cleanup(func() { OnStatus = prevStatus })
	var recovered int
	OnStatus = func(kind string, id int64, name, region, address string) {
		if kind == "recovered" && id == 2 {
			recovered++
		}
	}
	healthy := Heartbeat{Version: "test", Services: []UnitStatus{{ID: "l2tp", Unit: "apadana-node-l2tp", Status: "active"}}}
	if _, err = svc.Heartbeat(ctx, secret, healthy); err != nil || recovered != 1 {
		t.Fatal(err, recovered)
	}
}

func TestPSKEnqueueReplacesThePendingCommand(t *testing.T) {
	pool, ctx := proofPool(t)
	_, err := pool.Exec(ctx, `INSERT INTO user_locations(id, node_id, name, is_main) VALUES
		(1, '11111111-1111-4111-8111-111111111111', 'panel', true),
		(2, '22222222-2222-4222-8222-222222222222', 'edge', false)`)
	if err != nil {
		t.Fatal(err)
	}
	secret := "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	sum := HashSecret(secret)
	if _, err = pool.Exec(ctx, `INSERT INTO remote_nodes(id, address, ssh_port, region, status, protocols, credential_hash)
		VALUES (2, '127.0.0.1', 9, 'a', 'active', '{l2tp}', $1)`, sum[:]); err != nil {
		t.Fatal(err)
	}
	svc, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.Enqueue(ctx, 2, "psk", []byte(`{"psk":"one","rotation_id":"a"}`)); err != nil {
		t.Fatal(err)
	}
	if err = svc.Enqueue(ctx, 2, "psk", []byte(`{"psk":"two","rotation_id":"b"}`)); err != nil {
		t.Fatal(err)
	}
	if err = svc.Enqueue(ctx, 2, "disconnect", []byte(`{"user":"a"}`)); err != nil {
		t.Fatal(err)
	}
	if err = svc.Enqueue(ctx, 2, "disconnect", []byte(`{"user":"b"}`)); err != nil {
		t.Fatal(err)
	}
	rows, err := svc.Commands(ctx, secret)
	if err != nil || len(rows) != 3 {
		t.Fatal(err, rows)
	}
	psk := 0
	for _, row := range rows {
		if row.Kind == "psk" {
			psk++
			if !strings.Contains(string(row.Payload), `"b"`) || strings.Contains(string(row.Payload), `"a"`) {
				t.Fatal(string(row.Payload))
			}
		}
	}
	if psk != 1 {
		t.Fatal(rows)
	}
	prev := OnCommandFail
	t.Cleanup(func() { OnCommandFail = prev })
	var gotID int64
	var gotKind, gotRotation, gotReason string
	OnCommandFail = func(nodeID int64, kind, rotation, reason string) {
		gotID, gotKind, gotRotation, gotReason = nodeID, kind, rotation, reason
	}
	var commandID int64
	for _, row := range rows {
		if row.Kind == "psk" {
			commandID = row.ID
		}
	}
	if err = svc.FailCommands(ctx, secret, []CommandFailure{{ID: commandID, Error: "ipsec did not restart", Rotation: "b"}}); err != nil {
		t.Fatal(err)
	}
	if gotID != 2 || gotKind != "psk" || gotRotation != "b" || gotReason != "ipsec did not restart" {
		t.Fatal(gotID, gotKind, gotRotation, gotReason)
	}
	left, err := svc.Commands(ctx, secret)
	if err != nil || len(left) != 2 {
		t.Fatal(err, left)
	}
	for _, row := range left {
		if row.Kind == "psk" {
			t.Fatal(row)
		}
	}
}

func TestPlainPSKDoesNotReplaceARotation(t *testing.T) {
	pool, ctx := proofPool(t)
	_, err := pool.Exec(ctx, `INSERT INTO user_locations(id, node_id, name, is_main) VALUES
		(1, '11111111-1111-4111-8111-111111111111', 'panel', true),
		(2, '22222222-2222-4222-8222-222222222222', 'edge', false)`)
	if err != nil {
		t.Fatal(err)
	}
	secret := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	sum := HashSecret(secret)
	if _, err = pool.Exec(ctx, `INSERT INTO remote_nodes(id, address, ssh_port, region, status, protocols, credential_hash)
		VALUES (2, '127.0.0.1', 9, 'a', 'active', '{l2tp}', $1)`, sum[:]); err != nil {
		t.Fatal(err)
	}
	rotation := "0123456789abcdef0123456789abcdef"
	if _, err = pool.Exec(ctx, `INSERT INTO l2tp_psk_rotations(id, sequence, status) VALUES ($1, 1, 'pending')`, rotation); err != nil {
		t.Fatal(err)
	}
	svc, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.Enqueue(ctx, 2, "psk", []byte(`{"psk":"one","rotation_id":"0123456789abcdef0123456789abcdef"}`)); err != nil {
		t.Fatal(err)
	}
	if err = svc.Enqueue(ctx, 2, "psk", []byte(`{"psk":"install"}`)); err != nil {
		t.Fatal(err)
	}
	rows, err := svc.Commands(ctx, secret)
	if err != nil || len(rows) != 1 || !strings.Contains(string(rows[0].Payload), rotation) || strings.Contains(string(rows[0].Payload), "install") {
		t.Fatal(err, rows)
	}
	svc.queueSharedKey(ctx, 2)
	rows, err = svc.Commands(ctx, secret)
	if err != nil || len(rows) != 1 || !strings.Contains(string(rows[0].Payload), rotation) {
		t.Fatal(err, rows)
	}
	if !strings.Contains(string(rows[0].Payload), "apadana") && !strings.Contains(string(rows[0].Payload), "psk") {
		t.Fatal(string(rows[0].Payload))
	}
	prevAck := OnCommandAck
	t.Cleanup(func() { OnCommandAck = prevAck })
	var noted string
	OnCommandAck = func(id int64, kind, gotRotation, note string) {
		if id != 2 || kind != "psk" || gotRotation != rotation {
			t.Errorf("ack %d %s %s", id, kind, gotRotation)
		}
		noted = note
	}
	if err = svc.AckCommands(ctx, secret, []int64{rows[0].ID}, map[int64]string{rows[0].ID: "sync held accounts"}); err != nil || noted != "sync held accounts" {
		t.Fatal(err, noted)
	}
}

func TestHeartbeatReopensADeniedNodeAsSoonAsItIsReachable(t *testing.T) {
	pool, ctx := proofPool(t)
	if _, err := pool.Exec(ctx, `INSERT INTO user_locations(id, node_id, name, is_main) VALUES
		(1, '11111111-1111-4111-8111-111111111111', 'panel', true),
		(2, '22222222-2222-4222-8222-222222222222', 'edge', false),
		(3, '33333333-3333-4333-8333-333333333333', 'live', false)`); err != nil {
		t.Fatal(err)
	}
	secret := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	sum := HashSecret(secret)
	live, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := live.Addr().(*net.TCPAddr).Port
	_ = live.Close()
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	otherSum := HashSecret("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd")
	if _, err = pool.Exec(ctx, `INSERT INTO remote_nodes(id, address, ssh_port, region, status, protocols, credential_hash, created_at)
		VALUES (2, '127.0.0.1', $2, 'a', 'active', '{l2tp}', $1, clock_timestamp() - interval '1 hour'),
		       (3, '127.0.0.1', $4, 'b', 'active', '{l2tp}', $3, clock_timestamp() - interval '1 hour')`, sum[:], port, otherSum[:], other.Addr().(*net.TCPAddr).Port); err != nil {
		t.Fatal(err)
	}
	svc, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < ProbeFailLimit; i++ {
		svc.ProbeSweep(ctx)
	}
	beat := Heartbeat{Version: "test", Light: true}
	got, err := svc.Heartbeat(ctx, secret, beat)
	if err != nil || got.RuntimeAllowed {
		t.Fatal("an unreachable node was allowed", got.RuntimeAllowed, err)
	}
	back, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Skip("port taken again", err)
	}
	t.Cleanup(func() { _ = back.Close() })
	recoveryProbes.Lock()
	delete(recoveryProbes.last, 2)
	recoveryProbes.Unlock()
	started := time.Now()
	got, err = svc.Heartbeat(ctx, secret, beat)
	if err != nil || !got.RuntimeAllowed {
		t.Fatal("a reachable node stayed denied", got.RuntimeAllowed, err)
	}
	if took := time.Since(started); took > 3*time.Second {
		t.Fatal("recovery took", took)
	}
	var fail, success int
	var allowed bool
	if err = pool.QueryRow(ctx, `SELECT probe_fail_streak, probe_success_streak, probe_allowed FROM remote_nodes WHERE id=2`).Scan(&fail, &success, &allowed); err != nil || fail != 0 || success != ProbeRecover || !allowed {
		t.Fatal("stored probe state", fail, success, allowed, err)
	}
	stale := ProbeInput{Allowed: false, FailStreak: ProbeFailLimit, SuccessStreak: 0}
	if svc.saveProbe(ctx, 2, stale, ProbeInput{Allowed: false, FailStreak: 0, SuccessStreak: 1}) {
		t.Fatal("a sweep that read the old state overwrote the recovery")
	}
	if err = pool.QueryRow(ctx, `SELECT probe_allowed FROM remote_nodes WHERE id=2`).Scan(&allowed); err != nil || !allowed {
		t.Fatal("recovery lost", allowed, err)
	}
}
