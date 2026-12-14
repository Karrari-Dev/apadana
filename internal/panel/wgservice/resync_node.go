package wgservice

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"apadana.local/apadana/internal/panel/users"
	"github.com/jackc/pgx/v5"
)

type NodeResync struct {
	UserID    int64  `json:"user_id"`
	NodeID    int64  `json:"node_id"`
	Queued    bool   `json:"queued"`
	SyncState string `json:"sync_state"`
	LastError string `json:"last_error"`
	Message   string `json:"message"`
}

var resyncSeen struct {
	sync.Mutex
	at map[string]time.Time
}

func allowResync(userID, nodeID int64, now time.Time) bool {
	key := strings.Join([]string{itoa(userID), itoa(nodeID)}, ":")
	resyncSeen.Lock()
	defer resyncSeen.Unlock()
	if resyncSeen.at == nil {
		resyncSeen.at = map[string]time.Time{}
	}
	if until, ok := resyncSeen.at[key]; ok && now.Before(until) {
		return false
	}
	for seen, until := range resyncSeen.at {
		if !now.Before(until) {
			delete(resyncSeen.at, seen)
		}
	}
	resyncSeen.at[key] = now.Add(30 * time.Second)
	return true
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func (s *Service) ResyncNode(ctx context.Context, hash [32]byte, userID, nodeID int64) (NodeResync, error) {
	if !publicID(userID) || !publicID(nodeID) {
		return NodeResync{}, ErrInvalid
	}
	account, err := s.Get(ctx, hash, userID)
	if err != nil {
		return NodeResync{}, err
	}
	if !allowResync(userID, nodeID, time.Now()) {
		return NodeResync{}, ErrRateLimited
	}
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return s.resyncAssigned(ctx, tx, account, nodeID)
	})
	if err != nil {
		return NodeResync{}, serviceError(ctx, err)
	}
	if nodeID == 1 {
		if _, err = s.RequeueDeadCreates(ctx, hash, []int64{userID}, map[string]struct{}{}); err != nil && !errors.Is(err, ErrForbidden) {
			return NodeResync{}, err
		}
		account, err = s.Get(ctx, hash, userID)
		if err != nil {
			return NodeResync{}, err
		}
		op, opErr := randomUUID()
		if opErr != nil {
			return NodeResync{}, opErr
		}
		_, err = s.Change(ctx, hash, op, userID, account.Revision, ChangeInput{Active: users.Field[bool]{Present: true, Value: account.Active}})
		if err != nil {
			return NodeResync{}, err
		}
		keys, keyErr := s.mainPeerKeys(ctx, account.ResourceID)
		if keyErr != nil {
			s.NoteWireGuardRestore()
		} else {
			s.NoteWireGuardRestorePeers(keys)
		}
	}
	return NodeResync{UserID: userID, NodeID: nodeID, Queued: true, SyncState: "pending", Message: "sync queued"}, nil
}

func (s *Service) resyncAssigned(ctx context.Context, tx pgx.Tx, account users.Account, nodeID int64) error {
	if nodeID == 1 {
		var assigned bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(
SELECT 1 FROM user_assignments g
JOIN user_locations l ON l.node_id = g.node_id
WHERE g.resource_id=$1 AND g.desired AND l.is_main AND l.id=1)`, account.ResourceID).Scan(&assigned)
		if err != nil {
			return err
		}
		if !assigned {
			return ErrNotFound
		}
		return nil
	}
	var status string
	var assigned bool
	err := tx.QueryRow(ctx, `SELECT n.status, EXISTS(SELECT 1 FROM remote_assignments a WHERE a.node_id=n.id AND a.user_id=$2)
FROM remote_nodes n WHERE n.id=$1`, nodeID, account.ID).Scan(&status, &assigned)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !assigned {
		return ErrNotFound
	}
	if strings.EqualFold(status, "offline") {
		return ErrOffline
	}
	var revision int64
	if err = tx.QueryRow(ctx, `UPDATE remote_nodes SET desired_revision=desired_revision+1, updated_at=clock_timestamp() WHERE id=$1 RETURNING desired_revision`, nodeID).Scan(&revision); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE remote_assignments SET revision=$3, username=$4 WHERE node_id=$1 AND user_id=$2`, nodeID, account.ID, revision, account.Username)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Service) mainPeerKeys(ctx context.Context, resource string) (map[[32]byte]bool, error) {
	rows, err := s.pool.Query(ctx, `SELECT p.public_key FROM user_wireguard_bindings b
JOIN wireguard_placements p ON p.node_id=b.node_id AND p.resource_id=b.peer_resource_id
JOIN user_locations l ON l.node_id=b.node_id
WHERE b.user_resource_id=$1::uuid AND b.is_current AND l.is_main`, resource)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := map[[32]byte]bool{}
	for rows.Next() {
		var raw []byte
		if err = rows.Scan(&raw); err != nil {
			return nil, err
		}
		if len(raw) != 32 {
			return nil, ErrStorage
		}
		keys[[32]byte(raw)] = true
	}
	return keys, rows.Err()
}
