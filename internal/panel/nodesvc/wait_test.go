package nodesvc

import (
	"context"
	"testing"
	"time"
)

func TestWaitingCommandPullSeesACommandQueuedDuringTheWait(t *testing.T) {
	pool, ctx := proofPool(t)
	secret := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	sum := HashSecret(secret)
	if _, err := pool.Exec(ctx, `INSERT INTO user_locations(id, node_id, name, is_main) VALUES
		(1, '11111111-1111-4111-8111-111111111111', 'panel', true),
		(3, '33333333-3333-4333-8333-333333333333', 'edge', false)`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO remote_nodes(id, address, ssh_port, region, status, protocols, credential_hash)
		VALUES (3, '127.0.0.1', 9, 'a', 'active', '{l2tp}', $1)`, sum[:]); err != nil {
		t.Fatal(err)
	}
	svc, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	rows, err := svc.WaitCommands(ctx, secret, 0)
	if err != nil || len(rows) != 0 || time.Since(start) > time.Second {
		t.Fatalf("no wait: %v %d rows in %v", err, len(rows), time.Since(start))
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = svc.Enqueue(context.Background(), 3, "disconnect", []byte(`{"user":"a"}`))
	}()
	start = time.Now()
	rows, err = svc.WaitCommands(ctx, secret, 2*time.Second)
	took := time.Since(start)
	t.Logf("command queued 300 ms into the wait was returned after %v", took)
	if err != nil || len(rows) != 1 || took < 300*time.Millisecond || took > 900*time.Millisecond {
		t.Fatalf("wait: %v %d rows after %v", err, len(rows), took)
	}
	if _, err = pool.Exec(ctx, `UPDATE node_commands SET acked_at=now() WHERE node_id=3`); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	rows, err = svc.WaitCommands(ctx, secret, 10*time.Second)
	took = time.Since(start)
	if err != nil || len(rows) != 0 || took < 1500*time.Millisecond || took > 2500*time.Millisecond {
		t.Fatalf("empty wait: %v %d rows after %v, want about 2 s", err, len(rows), took)
	}
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	start = time.Now()
	if _, err = svc.WaitCommands(short, secret, 2*time.Second); time.Since(start) > time.Second {
		t.Fatalf("a cancelled wait held %v (%v)", time.Since(start), err)
	}
}
