package protocolsettings

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var pskPool *pgxpool.Pool

func UsePSKStore(pool *pgxpool.Pool) { pskPool = pool }

func beginPSKDB() (*PSKProgress, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	rotation := hex.EncodeToString(raw[:])
	hosts := rotationHosts()
	err := pgx.BeginFunc(ctx, pskPool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE l2tp_psk_rotations SET status='superseded' WHERE status IN ('pending','partial')`); err != nil {
			return err
		}
		var seq int
		if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(sequence),0)+1 FROM l2tp_psk_rotations`).Scan(&seq); err != nil {
			return err
		}
		progress := summarizePSK(rotation, seq, hosts)
		if _, err := tx.Exec(ctx, `INSERT INTO l2tp_psk_rotations (id, sequence, status) VALUES ($1,$2,$3)`, rotation, seq, progress.Status); err != nil {
			return err
		}
		for i, host := range hosts {
			if _, err := tx.Exec(ctx, `INSERT INTO l2tp_psk_targets (rotation_id, node_id, name, status, next_at, ordinal) VALUES ($1,$2,$3,$4, clock_timestamp(), $5)`, rotation, host.NodeID, host.Name, host.Status, i); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	progress := currentPSKDB()
	if progress == nil {
		return nil, errors.New("rotation was not recorded")
	}
	return progress, nil
}

func currentPSKDB() *PSKProgress {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var id string
	var seq int
	err := pskPool.QueryRow(ctx, `SELECT id, sequence FROM l2tp_psk_rotations ORDER BY sequence DESC LIMIT 1`).Scan(&id, &seq)
	if err != nil {
		return nil
	}
	rows, err := pskPool.Query(ctx, `SELECT node_id, name, status, last_error FROM l2tp_psk_targets WHERE rotation_id=$1 ORDER BY ordinal`, id)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var hosts []PSKHost
	for rows.Next() {
		var host PSKHost
		if err = rows.Scan(&host.NodeID, &host.Name, &host.Status, &host.Error); err != nil {
			return nil
		}
		hosts = append(hosts, host)
	}
	if rows.Err() != nil {
		return nil
	}
	return summarizePSK(id, seq, hosts)
}

func advancePSKDB() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	current := currentPSKDB()
	if current == nil {
		return
	}
	online := map[int64]bool{}
	if PSKNodes != nil {
		for _, node := range PSKNodes() {
			online[node.ID] = node.Online
		}
	}
	for _, host := range current.Hosts {
		if host.Status != "pending" && host.Status != "failed" {
			continue
		}
		if host.Status == "pending" && online[host.NodeID] {
			continue
		}
		reason := "offline"
		if online[host.NodeID] && host.Error != "" {
			reason = host.Error
		}
		var tries int
		err := pskPool.QueryRow(ctx, `UPDATE l2tp_psk_targets SET status='failed', last_error=$3, tries=tries+1, next_at=clock_timestamp() WHERE rotation_id=$1 AND node_id=$2 AND status IN ('pending','failed') AND (next_at IS NULL OR next_at <= clock_timestamp()) RETURNING tries`, current.ID, host.NodeID, reason).Scan(&tries)
		if err != nil {
			continue
		}
		wait := 15 * time.Second
		for n := 1; n < tries && wait < 5*time.Minute; n++ {
			wait *= 2
		}
		_, _ = pskPool.Exec(ctx, `UPDATE l2tp_psk_targets SET next_at=clock_timestamp() + make_interval(secs => $3) WHERE rotation_id=$1 AND node_id=$2`, current.ID, host.NodeID, int(wait.Seconds()))
		if tries > 1 && EnqueuePSK != nil {
			key, _ := currentSharedKey()
			_ = EnqueuePSK(host.NodeID, current.ID, key)
		}
	}
}

func noteFailedDB(nodeID int64, rotationID, reason string) {
	if rotationID == "" || pskPool == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	reason = clipReason(reason)
	var tries int
	err := pskPool.QueryRow(ctx, `UPDATE l2tp_psk_targets SET status='failed', last_error=$3, tries=tries+1, next_at=clock_timestamp() WHERE rotation_id=$1 AND node_id=$2 AND status IN ('pending','failed') AND rotation_id=(SELECT id FROM l2tp_psk_rotations ORDER BY sequence DESC LIMIT 1) RETURNING tries`, rotationID, nodeID, reason).Scan(&tries)
	if err != nil {
		return
	}
	wait := 15 * time.Second
	for n := 1; n < tries && wait < 5*time.Minute; n++ {
		wait *= 2
	}
	_, _ = pskPool.Exec(ctx, `UPDATE l2tp_psk_targets SET next_at=clock_timestamp() + make_interval(secs => $3) WHERE rotation_id=$1 AND node_id=$2`, rotationID, nodeID, int(wait.Seconds()))
}

func noteAppliedDetailDB(nodeID int64, rotationID, detail string) {
	if rotationID == "" || pskPool == nil || strings.TrimSpace(detail) == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = pskPool.Exec(ctx, `UPDATE l2tp_psk_targets SET last_error=$3 WHERE rotation_id=$1 AND node_id=$2 AND status='applied' AND rotation_id=(SELECT id FROM l2tp_psk_rotations ORDER BY sequence DESC LIMIT 1)`, rotationID, nodeID, detail)
}

func noteAppliedDB(nodeID int64, rotationID string) {
	if rotationID == "" || pskPool == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = pskPool.Exec(ctx, `UPDATE l2tp_psk_targets SET status='applied', last_error='' WHERE rotation_id=$1 AND node_id=$2 AND status IN ('pending','failed') AND rotation_id=(SELECT id FROM l2tp_psk_rotations ORDER BY sequence DESC LIMIT 1)`, rotationID, nodeID)
}
