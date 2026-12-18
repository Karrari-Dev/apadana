package nodesvc

import (
	"context"
	"errors"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/clientprofile"
	"github.com/jackc/pgx/v5"
)

type DesiredAccount struct {
	Username           string   `json:"username"`
	ResourceID         string   `json:"resource_id,omitempty"`
	AssignmentRevision int64    `json:"assignment_revision,omitempty"`
	Protocols          []string `json:"protocols"`
	OpenVPNPassword    string   `json:"openvpn_password,omitempty"`
	AnyConnectPassword string   `json:"anyconnect_password,omitempty"`
	L2TPPassword       string   `json:"l2tp_password,omitempty"`
	WireGuardProfiles  int      `json:"wireguard_profiles"`
	SpeedKbps          int64    `json:"speed_kbps"`
	Open               bool     `json:"open"`
	MaxConnections     int      `json:"max_connections"`
	ConnectionMode     string   `json:"connection_mode"`
	SessionsElsewhere  int      `json:"sessions_elsewhere"`
	VolumeRemaining    int64    `json:"volume_remaining"`
	ExpiryUnix         int64    `json:"expiry_unix"`
	Unchanged          bool     `json:"unchanged,omitempty"`
}

type DesiredPage struct {
	Revision  int64
	Cursor    int64
	Complete  bool
	Unchanged bool
	Accounts  []DesiredAccount
}

type ClientConfig struct {
	Username string
	Protocol string
	Filename string
	Content  string
	Secret   string
	Extra    string
}

func (s *Service) PanelHost(ctx context.Context) (Node, error) {
	var n Node
	err := s.pool.QueryRow(ctx, `SELECT id, name FROM user_locations WHERE id=1 AND is_main`).Scan(&n.ID, &n.Name)
	if errors.Is(err, pgx.ErrNoRows) {
		return Node{}, ErrNotFound
	}
	if err != nil {
		return Node{}, ErrStorage
	}
	n.Status = "active"
	n.Region = "panel"
	n.CreatedAt = time.Now().UTC()
	n.UpdatedAt = n.CreatedAt
	n.Protocols = []string{"openvpn", "wireguard", "anyconnect", "l2tp"}
	return n, nil
}

func (s *Service) SaveSessions(ctx context.Context, nodeID int64, sessions map[string]int) error {
	names := make([]string, 0, len(sessions))
	counts := make([]int32, 0, len(sessions))
	for username, count := range sessions {
		if username == "" || len(username) > 96 || count < 0 || count > 1<<20 {
			continue
		}
		names = append(names, username)
		counts = append(counts, int32(count))
	}
	if len(names) == 0 {
		return nil
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO remote_sessions(node_id, username, sessions)
SELECT $1, n, c FROM unnest($2::text[], $3::int[]) AS t(n, c)
ON CONFLICT (node_id, username) DO UPDATE SET sessions=EXCLUDED.sessions WHERE remote_sessions.sessions IS DISTINCT FROM EXCLUDED.sessions`, nodeID, names, counts); err != nil {
		return ErrStorage
	}
	return nil
}

func (s *Service) SaveConfigs(ctx context.Context, credential string, rows []ClientConfig) error {
	if len(credential) != 64 || len(rows) > 1<<16 {
		return ErrInvalid
	}
	sum := HashSecret(credential)
	var id int64
	err := s.pool.QueryRow(ctx, `SELECT id FROM remote_nodes WHERE credential_hash=$1`, sum[:]).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return ErrStorage
	}
	rows, ok := storageConfigs(rows)
	if !ok {
		return ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ErrStorage
	}
	defer tx.Rollback(ctx)
	seen := map[string]bool{}
	for _, row := range rows {
		key := row.Username + "\n" + row.Protocol
		if seen[key] {
			continue
		}
		seen[key] = true
		if _, err = tx.Exec(ctx, `DELETE FROM remote_client_configs WHERE node_id=$1 AND username=$2 AND protocol=$3`, id, row.Username, row.Protocol); err != nil {
			return ErrStorage
		}
	}
	for _, row := range rows {
		if _, err = tx.Exec(ctx, `INSERT INTO remote_client_configs(node_id, username, protocol, filename, content, secret, extra) VALUES($1,$2,$3,$4,$5,$6,$7)`, id, row.Username, row.Protocol, row.Filename, row.Content, row.Secret, row.Extra); err != nil {
			return ErrStorage
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return ErrStorage
	}
	return nil
}

func validConfig(row ClientConfig) bool {
	switch row.Protocol {
	case "openvpn", "wireguard", "anyconnect", "l2tp":
	default:
		return false
	}
	if row.Username == "" || len(row.Username) > 96 || len(row.Filename) < 1 || len(row.Content) < 1 || len(row.Content) > 65536 || len(row.Secret) > 128 || len(row.Extra) > 256 {
		return false
	}
	if strings.Contains(row.Filename, "/") || strings.Contains(row.Filename, "\\") {
		return false
	}
	switch row.Protocol {
	case "openvpn":
		return clientprofile.ValidStorageName(row.Username, clientprofile.OpenVPNExtension, row.Filename)
	case "l2tp":
		return clientprofile.ValidStorageName(row.Username, clientprofile.L2TPExtension, row.Filename)
	default:
		return len(row.Filename) <= 80
	}
}

func storageConfigs(rows []ClientConfig) ([]ClientConfig, bool) {
	normalized := append([]ClientConfig(nil), rows...)
	seen := map[string]bool{}
	for i, row := range normalized {
		if !validConfig(row) {
			return nil, false
		}
		var ext string
		switch row.Protocol {
		case "openvpn":
			ext = clientprofile.OpenVPNExtension
		case "l2tp":
			ext = clientprofile.L2TPExtension
		}
		if ext != "" {
			key := row.Username + ext
			if seen[key] {
				return nil, false
			}
			seen[key] = true
			normalized[i].Filename = clientprofile.StorageName(row.Username, ext)
		}
	}
	return normalized, true
}
