package wgservice

import (
	"context"
	"strings"

	"apadana.local/apadana/internal/domain/clientprofile"
	"apadana.local/apadana/internal/panel/protocolsettings"
	"github.com/jackc/pgx/v5"
)

type storedConfig struct {
	username, filename, content, secret, extra, address, nodeName, openvpnTransport string
	openvpnPort, openvpnTCPPort, wireguardPort, anyconnectPort                      int
}

const storedConfigSelect = `SELECT c.username, c.filename, c.content, c.secret, c.extra, n.address, COALESCE(l.name,''), COALESCE(n.openvpn_port,0), COALESCE(n.openvpn_tcp_port,0), COALESCE(n.openvpn_transport,''), COALESCE(n.wireguard_port,0), COALESCE(n.anyconnect_port,0) FROM remote_client_configs c JOIN remote_nodes n ON n.id=c.node_id JOIN user_locations l ON l.id=n.id WHERE c.node_id=$1 AND c.username=$2 AND c.protocol=$3 ORDER BY c.filename`

func scanStoredConfig(rows pgx.Rows) (storedConfig, error) {
	var item storedConfig
	err := rows.Scan(&item.username, &item.filename, &item.content, &item.secret, &item.extra, &item.address, &item.nodeName, &item.openvpnPort, &item.openvpnTCPPort, &item.openvpnTransport, &item.wireguardPort, &item.anyconnectPort)
	return item, err
}

func (s *Service) storedConfigs(ctx context.Context, token [32]byte, userID, nodeID int64, protocol string) ([]storedConfig, error) {
	if !publicID(userID) || nodeID < 2 {
		return nil, ErrInvalid
	}
	var out []storedConfig
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, token)
		if err != nil {
			return err
		}
		account, err := s.users.GetTx(ctx, tx, userID)
		if err != nil {
			return err
		}
		if err = s.ownAccount(actor, account.OwnerID); err != nil {
			return err
		}
		location, err := s.users.GetLocationTx(ctx, tx, nodeID)
		if err != nil {
			return err
		}
		if account.Deleted || !contains(account.NodeIDs, location.NodeID) || protocol == "openvpn" && !protocolEnabled(account, protocol) {
			return ErrNotFound
		}
		rows, err := tx.Query(ctx, storedConfigSelect, nodeID, account.Username, protocol)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item, scanErr := scanStoredConfig(rows)
			if scanErr != nil {
				return scanErr
			}
			out = append(out, item)
		}
		if err = rows.Err(); err != nil {
			return err
		}
		if len(out) == 0 {
			return ErrNotReady
		}
		return nil
	})
	if err != nil {
		return nil, serviceError(ctx, err)
	}
	return out, nil
}

func (s *Service) exportStoredOpenVPN(ctx context.Context, token [32]byte, userID, nodeID int64, requestedTransport string) (OpenVPNExport, error) {
	rows, err := s.storedConfigs(ctx, token, userID, nodeID, "openvpn")
	if err != nil {
		return OpenVPNExport{}, err
	}
	row, err := singleStoredOpenVPN(rows)
	if err != nil {
		return OpenVPNExport{}, err
	}
	baseName := clientprofile.RenderOpenVPN(protocolsettings.ConfigName("openvpn"), row.username, row.nodeName)
	content, filename, err := applyRemoteOpenVPNTransport(row, baseName, requestedTransport)
	if err != nil {
		return OpenVPNExport{}, err
	}
	return OpenVPNExport{Username: row.username, Filename: filename, Content: content, Password: row.secret, NodeID: nodeID}, nil
}

func singleStoredOpenVPN(rows []storedConfig) (storedConfig, error) {
	if len(rows) != 1 || !clientprofile.ValidStorageName(rows[0].username, clientprofile.OpenVPNExtension, rows[0].filename) {
		return storedConfig{}, ErrNotReady
	}
	return rows[0], nil
}

func (s *Service) exportStoredAnyConnect(ctx context.Context, token [32]byte, userID, nodeID int64) (AnyConnectExport, error) {
	rows, err := s.storedConfigs(ctx, token, userID, nodeID, "anyconnect")
	if err != nil {
		return AnyConnectExport{}, err
	}
	row := rows[0]
	file, server, err := applyRemoteAnyConnect(row.content, row.address, row.anyconnectPort)
	if err != nil {
		return AnyConnectExport{}, err
	}
	return AnyConnectExport{Username: row.username, Password: row.secret, Profile: file, Config: file, Filename: row.filename, Server: server, NodeID: nodeID}, nil
}

func (s *Service) exportStoredL2TP(ctx context.Context, token [32]byte, userID, nodeID int64) (L2TPExport, error) {
	rows, err := s.storedConfigs(ctx, token, userID, nodeID, "l2tp")
	if err != nil {
		return L2TPExport{}, err
	}
	row := rows[0]
	psk, pskErr := appliedL2TPSecret(row.extra)
	if pskErr != nil {
		return L2TPExport{}, pskErr
	}
	row.extra = psk
	file, server, err := applyRemoteL2TP(row.content, row.address)
	if err != nil {
		return L2TPExport{}, err
	}
	return L2TPExport{Username: row.username, Password: row.secret, Config: file, Filename: row.filename, Server: server, IpsecPSK: row.extra, NodeID: nodeID}, nil
}

func appliedL2TPSecret(extra string) (string, error) {
	psk := strings.TrimSpace(extra)
	if psk == "" {
		return "", ErrNotReady
	}
	return psk, nil
}

func (s *Service) exportStoredWireGuard(ctx context.Context, token [32]byte, userID, nodeID int64) (ExportResult, error) {
	rows, err := s.storedConfigs(ctx, token, userID, nodeID, "wireguard")
	if err != nil {
		return ExportResult{}, err
	}
	tpl := protocolsettings.ConfigName("wireguard")
	profiles := make([]ExportProfile, 0, len(rows))
	for i, row := range rows {
		name := row.filename
		if tpl != "" {
			name = clientprofile.RenderWireGuard(tpl, row.username, row.nodeName, i+1, len(rows))
		}
		payload := row.extra
		if payload == "" {
			payload = row.content
		}
		profiles = append(profiles, ExportProfile{Filename: name, Content: row.content, QRPayload: payload})
	}
	first := rows[0].extra
	if first == "" {
		first = rows[0].content
	}
	return applyRemoteWireGuard(ExportResult{Username: rows[0].username, NodeID: nodeID, Filename: profiles[0].Filename, Content: rows[0].content, QRPayload: first, Profiles: profiles}, rows[0].address, rows[0].wireguardPort)
}
