package wgservice

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	wire "apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/identity"
	"github.com/jackc/pgx/v5"
)

type ObservedSession struct {
	Name      string
	ClientID  string
	RealHost  string
	Upload    int64
	Download  int64
	Connected int64
}

func (ObservedSession) String() string   { return "wgservice.Session[redacted]" }
func (ObservedSession) GoString() string { return "wgservice.Session[redacted]" }
func (ObservedSession) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "wgservice.Session[redacted]")
}

type PublicSession struct {
	SessionID   string `json:"session_id"`
	Username    string `json:"username"`
	UserID      int64  `json:"user_id"`
	Protocol    string `json:"protocol"`
	NodeID      int64  `json:"node_id"`
	NodeName    string `json:"node_name"`
	PanelHost   bool   `json:"is_panel_host"`
	ConnectedAt string `json:"connected_at"`
	LastSeen    string `json:"last_seen"`
	BytesUp     int64  `json:"bytes_up"`
	BytesDown   int64  `json:"bytes_down"`
	Active      bool   `json:"active"`
	ClientIP    string `json:"client_ip,omitempty"`
}

func (PublicSession) String() string   { return "wgservice.Session[redacted]" }
func (PublicSession) GoString() string { return "wgservice.Session[redacted]" }
func (PublicSession) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "wgservice.Session[redacted]")
}

func sessionOwner(actor identity.Admin) int64 {
	if actor.Role == "reseller" {
		return actor.ID
	}
	return 0
}

type sessionIdentity struct {
	id       int64
	username string
	nodeID   int64
	nodeName string
}

func (s *Service) OpenVPNSessions(ctx context.Context, hash [32]byte, observed []ObservedSession) ([]PublicSession, error) {
	if err := s.ready(ctx, hash); err != nil {
		return nil, err
	}
	found := map[string]sessionIdentity{}
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		names, err := observedNames(observed)
		if err != nil {
			return err
		}
		if len(names) == 0 {
			return nil
		}
		db, err := tx.Query(ctx, `SELECT DISTINCT ON (a.resource_id) a.id, a.username, a.resource_id::text, l.id, l.name
FROM user_accounts a
JOIN user_assignments g ON g.resource_id = a.resource_id AND g.desired
JOIN user_locations l ON l.node_id = g.node_id
WHERE NOT a.deleted AND a.resource_id = ANY($1::uuid[]) AND ($2::bigint=0 OR a.owner_id=$2)
ORDER BY a.resource_id, l.is_main DESC, l.id`, names, sessionOwner(actor))
		if err != nil {
			return err
		}
		defer db.Close()
		for db.Next() {
			var id, nodeID int64
			var username, resource, nodeName string
			if err = db.Scan(&id, &username, &resource, &nodeID, &nodeName); err != nil {
				return err
			}
			if !publicID(id) || !publicID(nodeID) || !validSessionUsername(username) || !wire.ValidID(resource) || !validNodeName(nodeName) {
				return ErrStorage
			}
			found[resource] = sessionIdentity{id: id, username: username, nodeID: nodeID, nodeName: nodeName}
		}
		return db.Err()
	})
	if err != nil {
		return nil, serviceError(ctx, err)
	}
	return projectOpenVPNSessions(observed, found)
}

type LiveObserved struct {
	Protocol, ID, Subject, IP string
	Up, Down, Connected       int64
}

func (LiveObserved) String() string   { return "wgservice.Session[redacted]" }
func (LiveObserved) GoString() string { return "wgservice.Session[redacted]" }
func (LiveObserved) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "wgservice.Session[redacted]")
}

func (s *Service) LiveSessions(ctx context.Context, hash [32]byte, observed []LiveObserved) ([]PublicSession, error) {
	if err := s.ready(ctx, hash); err != nil {
		return nil, err
	}
	if len(observed) > 1<<18 {
		return nil, ErrInvalid
	}
	var resources, names []string
	seenResource := map[string]bool{}
	seenName := map[string]bool{}
	for _, row := range observed {
		if row.Protocol == "openvpn" {
			if !wire.ValidID(row.Subject) || seenResource[row.Subject] {
				continue
			}
			seenResource[row.Subject] = true
			resources = append(resources, row.Subject)
			continue
		}
		if !validSessionUsername(row.Subject) || seenName[row.Subject] {
			continue
		}
		seenName[row.Subject] = true
		names = append(names, row.Subject)
	}
	byResource := map[string]sessionIdentity{}
	byName := map[string]sessionIdentity{}
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		owner := sessionOwner(actor)
		if len(resources) > 0 {
			db, err := tx.Query(ctx, `SELECT DISTINCT ON (a.resource_id) a.id, a.username, a.resource_id::text, l.id, l.name
FROM user_accounts a
JOIN user_assignments g ON g.resource_id = a.resource_id AND g.desired
JOIN user_locations l ON l.node_id = g.node_id
WHERE NOT a.deleted AND a.resource_id::text = ANY($1::text[]) AND ($2::bigint=0 OR a.owner_id=$2)
ORDER BY a.resource_id, l.is_main DESC, l.id`, resources, owner)
			if err != nil {
				return err
			}
			defer db.Close()
			for db.Next() {
				var id, nodeID int64
				var username, resource, nodeName string
				if err = db.Scan(&id, &username, &resource, &nodeID, &nodeName); err != nil {
					return err
				}
				if !publicID(id) || !publicID(nodeID) || !validSessionUsername(username) || !wire.ValidID(resource) || !validNodeName(nodeName) {
					return ErrStorage
				}
				byResource[resource] = sessionIdentity{id: id, username: username, nodeID: nodeID, nodeName: nodeName}
			}
			if err = db.Err(); err != nil {
				return err
			}
		}
		if len(names) == 0 {
			return nil
		}
		db, err := tx.Query(ctx, `SELECT DISTINCT ON (a.username) a.id, a.username, l.id, l.name
FROM user_accounts a
JOIN user_assignments g ON g.resource_id = a.resource_id AND g.desired
JOIN user_locations l ON l.node_id = g.node_id AND l.is_main
WHERE NOT a.deleted AND a.username = ANY($1::text[]) AND ($2::bigint=0 OR a.owner_id=$2)
ORDER BY a.username, l.id`, names, owner)
		if err != nil {
			return err
		}
		defer db.Close()
		for db.Next() {
			var id, nodeID int64
			var username, nodeName string
			if err = db.Scan(&id, &username, &nodeID, &nodeName); err != nil {
				return err
			}
			if !publicID(id) || !publicID(nodeID) || !validSessionUsername(username) || !validNodeName(nodeName) {
				return ErrStorage
			}
			byName[username] = sessionIdentity{id: id, username: username, nodeID: nodeID, nodeName: nodeName}
		}
		return db.Err()
	})
	if err != nil {
		return nil, serviceError(ctx, err)
	}
	return projectLive(observed, byResource, byName), nil
}

func projectLive(observed []LiveObserved, byResource, byName map[string]sessionIdentity) []PublicSession {
	out := make([]PublicSession, 0, len(observed))
	seen := map[string]bool{}
	for _, row := range observed {
		user, ok := byName[row.Subject]
		if row.Protocol == "openvpn" {
			user, ok = byResource[row.Subject]
		}
		if !ok {
			continue
		}
		sessionID := row.Protocol + ":" + row.ID
		if seen[sessionID] {
			continue
		}
		seen[sessionID] = true
		when := time.Unix(row.Connected, 0).UTC()
		if row.Connected < 1 {
			when = time.Now().UTC()
		}
		stamp := when.Format(time.RFC3339)
		seen := time.Now().UTC().Format(time.RFC3339)
		ip := ""
		if canonicalIPv4(row.IP) {
			ip = row.IP
		}
		out = append(out, PublicSession{
			SessionID: sessionID, Username: user.username, UserID: user.id, Protocol: row.Protocol,
			NodeID: user.nodeID, NodeName: user.nodeName, PanelHost: true, ConnectedAt: stamp, LastSeen: seen,
			BytesUp: row.Up, BytesDown: row.Down, Active: true, ClientIP: ip,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ConnectedAt == out[j].ConnectedAt {
			return out[i].SessionID < out[j].SessionID
		}
		return out[i].ConnectedAt < out[j].ConnectedAt
	})
	return out
}

func observedNames(observed []ObservedSession) ([]string, error) {
	if len(observed) > 1<<16 {
		return nil, ErrInvalid
	}
	names := make([]string, 0, len(observed))
	seenName := map[string]bool{}
	seenID := map[string]bool{}
	for _, row := range observed {
		if !validObserved(row) || seenID[row.ClientID] {
			return nil, ErrInvalid
		}
		seenID[row.ClientID] = true
		if seenName[row.Name] {
			continue
		}
		seenName[row.Name] = true
		names = append(names, row.Name)
	}
	return names, nil
}

func projectOpenVPNSessions(observed []ObservedSession, users map[string]sessionIdentity) ([]PublicSession, error) {
	if _, err := observedNames(observed); err != nil {
		return nil, err
	}
	out := make([]PublicSession, 0, len(observed))
	for _, row := range observed {
		user, ok := users[row.Name]
		if !ok {
			continue
		}
		when := time.Unix(row.Connected, 0).UTC().Format(time.RFC3339)
		out = append(out, PublicSession{
			SessionID: "openvpn:" + row.ClientID, Username: user.username, UserID: user.id, Protocol: "openvpn",
			NodeID: user.nodeID, NodeName: user.nodeName, PanelHost: true, ConnectedAt: when, LastSeen: time.Now().UTC().Format(time.RFC3339),
			BytesUp: row.Upload, BytesDown: row.Download, Active: true, ClientIP: row.RealHost,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ConnectedAt == out[j].ConnectedAt {
			return out[i].SessionID < out[j].SessionID
		}
		return out[i].ConnectedAt < out[j].ConnectedAt
	})
	return out, nil
}

func (s *Service) RemoteLive(ctx context.Context, hash [32]byte) ([]PublicSession, error) {
	return s.remoteLive(ctx, hash, false)
}

func (s *Service) ActiveRemoteLive(ctx context.Context, hash [32]byte) ([]PublicSession, error) {
	return s.remoteLive(ctx, hash, true)
}

func (s *Service) remoteLive(ctx context.Context, hash [32]byte, activeOnly bool) ([]PublicSession, error) {
	if err := s.ready(ctx, hash); err != nil {
		return nil, err
	}
	var out []PublicSession
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT s.protocol, s.session_id, s.username, u.id, s.node_id, l.name, s.client_ip, s.connected_at, s.rx_bytes, s.tx_bytes, n.last_heartbeat_at
FROM remote_live_sessions s
JOIN user_accounts u ON NOT u.deleted AND ((s.resource_id IS NOT NULL AND u.resource_id=s.resource_id) OR (s.resource_id IS NULL AND u.username=s.username))
JOIN user_locations l ON l.id=s.node_id
JOIN remote_nodes n ON n.id=s.node_id
WHERE ($1::bigint=0 OR u.owner_id=$1)
  AND (NOT $2::boolean OR (n.status='active' AND n.last_heartbeat_at >= clock_timestamp() - interval '2 minutes'))
ORDER BY s.connected_at, s.session_id`, sessionOwner(actor), activeOnly)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var protocol, sessionID, username, nodeName, clientIP string
			var userID, nodeID, rx, tx int64
			var connected time.Time
			var seen *time.Time
			if err = rows.Scan(&protocol, &sessionID, &username, &userID, &nodeID, &nodeName, &clientIP, &connected, &rx, &tx, &seen); err != nil {
				return err
			}
			last := ""
			if seen != nil {
				last = seen.UTC().Format(time.RFC3339)
			}
			out = append(out, PublicSession{
				SessionID: protocol + ":" + sessionID, Username: username, UserID: userID, Protocol: protocol,
				NodeID: nodeID, NodeName: nodeName, PanelHost: false, ConnectedAt: connected.UTC().Format(time.RFC3339),
				LastSeen: last, BytesUp: rx, BytesDown: tx, Active: true, ClientIP: clientIP,
			})
		}
		return rows.Err()
	})
	if err != nil {
		return nil, serviceError(ctx, err)
	}
	if out == nil {
		out = []PublicSession{}
	}
	return out, nil
}

func (s *Service) QueueNodeDisconnect(ctx context.Context, hash [32]byte, nodeID int64, protocol, sessionID, username string) error {
	if nodeID < 2 || sessionID == "" || strings.Contains(sessionID, ":") {
		return ErrInvalid
	}
	return s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		var owner int64
		err = tx.QueryRow(ctx, `SELECT u.owner_id FROM remote_live_sessions s JOIN user_accounts u ON NOT u.deleted AND ((s.resource_id IS NOT NULL AND u.resource_id=s.resource_id) OR (s.resource_id IS NULL AND u.username=s.username)) WHERE s.node_id=$1 AND s.protocol=$2 AND s.session_id=$3 AND s.username=$4`, nodeID, protocol, sessionID, username).Scan(&owner)
		if err != nil {
			return ErrNotFound
		}
		if sessionOwner(actor) != 0 && owner != sessionOwner(actor) {
			return ErrForbidden
		}
		body, err := json.Marshal(map[string]string{"protocol": protocol, "session_id": sessionID, "username": username})
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO node_commands(node_id, kind, payload) VALUES($1,'disconnect',$2::jsonb)`, nodeID, string(body))
		return err
	})
}

func validObserved(row ObservedSession) bool {
	return wire.ValidID(row.Name) && canonicalDecimal(row.ClientID) && canonicalIPv4(row.RealHost) && row.Upload >= 0 && row.Download >= 0 && row.Connected >= 1 && row.Connected <= 253402300799
}

func canonicalDecimal(id string) bool {
	if id == "0" {
		return true
	}
	if id == "" || id[0] < '1' || id[0] > '9' || len(id) > 18 {
		return false
	}
	for i := 1; i < len(id); i++ {
		if id[i] < '0' || id[i] > '9' {
			return false
		}
	}
	return true
}

func canonicalIPv4(host string) bool {
	ip := net.ParseIP(host).To4()
	return ip != nil && ip.String() == host && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.Equal(net.IPv4bcast)
}

func validSessionUsername(name string) bool {
	if len(name) < 3 || len(name) > 96 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func validNodeName(name string) bool {
	return len(name) >= 1 && len(name) <= 16384 && strings.IndexByte(name, 0) < 0 && utf8.ValidString(name)
}
