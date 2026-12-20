package wgservice

import (
	"context"
	"errors"
	"math"
	"time"

	"apadana.local/apadana/internal/domain/clientprofile"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/protocolsettings"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/protocols/l2tp"
	"apadana.local/apadana/internal/protocols/sessionview"
	"github.com/jackc/pgx/v5"
)

type portalSeat struct {
	sessions int
	first    int64
	last     int64
}

func (s *Service) assemblePortal(ctx context.Context, tx pgx.Tx, account users.Account, live []sessionview.Row, now time.Time) (SubscriptionPage, error) {
	facts, err := s.portalFacts(ctx, tx, account)
	if err != nil {
		return SubscriptionPage{}, err
	}
	status, reason, days, downloads := portalDecision(account.Active, facts.hold, facts.used, account.Policy.VolumeBytes, facts.expiry, facts.waiting, now)
	nodes, err := s.subscriptionNodes(ctx, tx, account)
	if err != nil {
		return SubscriptionPage{}, err
	}
	remote, err := portalRemoteRows(ctx, tx, account.Username, account.ResourceID)
	if err != nil {
		return SubscriptionPage{}, err
	}
	seats := portalSeats(account, append(append([]sessionview.Row{}, live...), remote...))
	page := SubscriptionPage{
		Username: account.Username, Status: status, Reason: reason, Days: days,
		Used: facts.used, Rx: facts.rx, Tx: facts.tx, Limit: account.Policy.VolumeBytes,
		Expiry: facts.expiry, Downloads: downloads, Nodes: nodes, Protocols: []SubscriptionProtocol{},
		OnlineProtocols: []string{},
	}
	if len(nodes) > 0 {
		page.NodeID = nodes[0].ID
		page.NodeName = nodes[0].Name
		page.Address = nodes[0].Address
	}
	storedSeen, last, err := portalStoredPresence(ctx, tx, account.ResourceID)
	if err != nil {
		return SubscriptionPage{}, err
	}
	for _, item := range portalProtocolList(account) {
		seat := seats[item.protocol]
		filename := account.Username + item.file
		if item.protocol == "openvpn" {
			filename = clientprofile.RenderOpenVPN(protocolsettings.ConfigName("openvpn"), account.Username, page.NodeName)
		} else if item.protocol == "wireguard" {
			filename = clientprofile.RenderWireGuard(protocolsettings.ConfigName("wireguard"), account.Username, page.NodeName, 1, 1)
		}
		row := SubscriptionProtocol{
			Protocol: item.protocol, Label: item.label, Filename: filename,
			Downloadable: downloads && len(nodes) > 0 && (item.protocol == "openvpn" || item.protocol == "wireguard"),
			Sessions:     seat.sessions, Online: seat.sessions > 0,
		}
		if seat.first > 0 {
			connected := time.Unix(seat.first, 0).UTC()
			row.Connected = &connected
		}
		protocol := item.protocol
		if protocol == "l2tp" {
			protocol = "l2tp_ipsec"
		}
		if seen := max(seat.last, storedSeen[protocol]); seen > 0 {
			at := time.Unix(seen, 0).UTC()
			row.Seen = &at
			last = max(last, seen)
		}
		if row.Online {
			page.Online = true
			page.Sessions += seat.sessions
			page.OnlineProtocols = append(page.OnlineProtocols, item.protocol)
		}
		page.Protocols = append(page.Protocols, row)
	}
	if last > 0 {
		seen := time.Unix(last, 0).UTC()
		page.LastOnline = &seen
	}
	return page, nil
}

func portalStoredPresence(ctx context.Context, tx pgx.Tx, resource string) (map[string]int64, int64, error) {
	rows, err := tx.Query(ctx, `SELECT protocol, max(seen_at) FROM subscription_presence WHERE resource_id=$1::uuid GROUP BY protocol`, resource)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	byProtocol := make(map[string]int64, 4)
	var latest int64
	for rows.Next() {
		var protocol string
		var seen time.Time
		if err := rows.Scan(&protocol, &seen); err != nil {
			return nil, 0, err
		}
		byProtocol[protocol] = seen.Unix()
		latest = max(latest, seen.Unix())
	}
	return byProtocol, latest, rows.Err()
}
func (s *Service) portalClosed(ctx context.Context, tx pgx.Tx, account users.Account) (bool, error) {
	facts, err := s.portalFacts(ctx, tx, account)
	if err != nil {
		return false, err
	}
	_, _, _, downloads := portalDecision(account.Active, facts.hold, facts.used, account.Policy.VolumeBytes, facts.expiry, facts.waiting, time.Now().UTC())
	return !downloads, nil
}

type portalFacts struct {
	hold, waiting bool
	rx, tx, used  int64
	expiry        *time.Time
}

func (s *Service) portalFacts(ctx context.Context, tx pgx.Tx, account users.Account) (portalFacts, error) {
	var facts portalFacts
	var upload, download, openUp, openDown int64
	var cutUp, cutDown, lateUp, lateDown *int64
	var policy policyProjectionRow
	err := tx.QueryRow(ctx, `SELECT s.reseller_hold, COALESCE(ut.upload_bytes,0), COALESCE(ut.download_bytes,0),
 COALESCE(ot.upload_bytes,0), COALESCE(ot.download_bytes,0),
 bp.cutoff_upload_bytes,bp.cutoff_download_bytes,bp.late_upload_bytes,bp.late_download_bytes,
 d.account_revision, d.expiry_mode, d.expiry_days, d.expiry_at, d.duration_anchor, d.deadline_unix, m.meter_epoch::text, m.first_observed_unix,
 COALESCE(d.expiry_mode IS NOT DISTINCT FROM s.policy->>'expiry_type'
 AND COALESCE(to_jsonb(d.expiry_days),'null'::jsonb) IS NOT DISTINCT FROM s.policy->'expiry_days'
 AND (d.expiry_at IS NULL) IS NOT DISTINCT FROM ((s.policy->>'expiry_at') IS NULL)
 AND (d.expiry_at IS NULL OR d.expiry_at=(s.policy->>'expiry_at')::timestamptz), false)
 FROM user_accounts s
 LEFT JOIN accounting_user_totals ut ON ut.user_id=s.resource_id
 LEFT JOIN accounting_protocol_totals ot ON ot.user_id=s.resource_id AND ot.protocol='openvpn'
 LEFT JOIN accounting_billing_periods bp ON bp.user_id=s.resource_id AND bp.closed_at IS NULL
 LEFT JOIN wireguard_user_policy_intents d ON d.user_id=s.resource_id
 LEFT JOIN wireguard_user_meters m ON m.user_id=s.resource_id
 WHERE s.id=$1`, account.ID).Scan(
		&facts.hold, &upload, &download, &openUp, &openDown, &cutUp, &cutDown, &lateUp, &lateDown, &policy.revision, &policy.mode, &policy.days, &policy.at, &policy.anchor, &policy.deadline, &policy.epoch, &policy.first, &policy.matches)
	if errors.Is(err, pgx.ErrNoRows) {
		return portalFacts{}, ErrNotFound
	}
	if err != nil {
		return portalFacts{}, err
	}
	if upload < 0 {
		upload = 0
	}
	if download < 0 {
		download = 0
	}
	var nodeFirst int64
	_ = tx.QueryRow(ctx, `SELECT COALESCE(NULLIF(policy->>'node_first_unix','')::bigint,0) FROM user_accounts WHERE id=$1`, account.ID).Scan(&nodeFirst)
	seen := policy.first
	if nodeFirst > 0 && (seen == nil || *seen == 0) {
		seen = &nodeFirst
	}
	observeNodeFirst(&policy, nodeFirst)
	projected := projectWireGuardPolicy(account.Revision, account.Deleted, policy)
	facts.expiry, facts.waiting = portalClock(account, projected, seen)
	upload, download, ok := s.periodVolume(account.ResourceID, upload, download, openUp, openDown, cutUp, cutDown, lateUp, lateDown)
	if !ok {
		return portalFacts{}, ErrStorage
	}
	now := time.Now().UTC()
	view := UserProjection{Usage: WireGuardUsage{State: "accounted", UploadBytes: &upload, DownloadBytes: &download, AccountedAt: &now}}
	view, err = s.addRemoteUsageChecked(ctx, tx, account.ResourceID, s.addOcserv(view, account.ResourceID), false)
	if err != nil {
		return portalFacts{}, err
	}
	if view.Usage.State == "unknown" {
		return portalFacts{}, ErrStorage
	}
	if view.Usage.UploadBytes != nil && view.Usage.DownloadBytes != nil {
		upload, download = *view.Usage.UploadBytes, *view.Usage.DownloadBytes
	}
	facts.tx, facts.rx = upload, download
	facts.used = portalUsed(facts.rx, facts.tx)
	return facts, nil
}

func portalClock(account users.Account, projected *WireGuardPolicy, first *int64) (*time.Time, bool) {
	if projected != nil {
		if projected.State == "waiting_first_use" {
			return nil, true
		}
		return projected.EffectiveExpiresAt, false
	}
	switch account.Policy.ExpiryType {
	case "fixed":
		return account.Policy.ExpiryAt, false
	case "first_connection":
		if account.Policy.ExpiryDays == nil || first == nil || *first <= 0 {
			return nil, true
		}
		const maxUnix int64 = 253402300799
		if *first > maxUnix-*account.Policy.ExpiryDays*86400 {
			return nil, false
		}
		at := time.Unix(*first+*account.Policy.ExpiryDays*86400, 0).UTC()
		return &at, false
	default:
		return nil, false
	}
}

func portalDecision(active, hold bool, used int64, limit *int64, expiry *time.Time, waiting bool, now time.Time) (string, string, *int, bool) {
	var days *int
	if expiry != nil {
		left := int(expiry.Sub(now) / (24 * time.Hour))
		if expiry.After(now) && expiry.Sub(now)%(24*time.Hour) != 0 {
			left++
		}
		if left < 0 {
			left = 0
		}
		days = &left
	}
	timeExpired := expiry != nil && !expiry.After(now)
	trafficExpired := limit != nil && used >= *limit
	switch {
	case hold:
		return "disabled", "reseller_unavailable", days, false
	case timeExpired && trafficExpired:
		return "expired", "time_and_traffic_expired", days, false
	case timeExpired:
		return "expired", "time_expired", days, false
	case trafficExpired:
		return "expired", "traffic_expired", days, false
	case !active:
		return "disabled", "user_disabled", days, false
	case waiting:
		return "pending", "pending_first_connection", days, true
	default:
		return "active", "active", days, true
	}
}

func portalUsed(rx, tx int64) int64 {
	if rx < 0 {
		rx = 0
	}
	if tx < 0 {
		tx = 0
	}
	if rx > math.MaxInt64-tx {
		return math.MaxInt64
	}
	return rx + tx
}

type portalProtocol struct {
	protocol, label, file string
}

func portalProtocolList(account users.Account) []portalProtocol {
	all := []portalProtocol{
		{"openvpn", "OpenVPN", ".ovpn"},
		{"wireguard", "WireGuard", ".conf"},
		{"anyconnect", "Cisco", ".anyconnect"},
		{"l2tp", "L2TP", ".l2tp"},
	}
	out := make([]portalProtocol, 0, len(all))
	for _, item := range all {
		if protocolEnabled(account, item.protocol) {
			out = append(out, item)
		}
	}
	return out
}

func protocolEnabled(account users.Account, protocol string) bool {
	switch protocol {
	case "openvpn":
		return account.Policy.OpenVPNEnabled
	case "wireguard":
		return account.Policy.WireGuardEnabled
	case "anyconnect":
		return account.Policy.AnyConnectEnabled
	case "l2tp":
		return account.Policy.L2TPEnabled
	default:
		return false
	}
}

func portalRemoteRows(ctx context.Context, tx pgx.Tx, username, resource string) ([]sessionview.Row, error) {
	rows, err := tx.Query(ctx, `SELECT s.protocol,s.session_id,s.username,COALESCE(s.client_ip,''),EXTRACT(EPOCH FROM s.connected_at)::bigint
 FROM remote_live_sessions s JOIN remote_nodes n ON n.id=s.node_id
 WHERE n.status='active' AND n.last_heartbeat_at >= clock_timestamp()-interval '2 minutes'
 AND s.connected_at <= clock_timestamp()
 AND (s.resource_id=NULLIF($2,'')::uuid OR (s.resource_id IS NULL AND s.username=$1
 AND s.connected_at >= (SELECT date_trunc('second',u.created_at) FROM user_accounts u WHERE u.resource_id=NULLIF($2,'')::uuid)))`, username, resource)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sessionview.Row
	for rows.Next() {
		var row sessionview.Row
		if err = rows.Scan(&row.Protocol, &row.ID, &row.Subject, &row.IP, &row.Connected); err != nil {
			return nil, err
		}
		if row.Connected < 1 {
			continue
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func portalSeats(account users.Account, rows []sessionview.Row) map[string]portalSeat {
	out := map[string]portalSeat{}
	for _, row := range rows {
		key := row.Protocol
		if key == "l2tp_ipsec" {
			key = "l2tp"
		}
		if key != "openvpn" && key != "wireguard" && key != "anyconnect" && key != "l2tp" || row.Connected <= 0 {
			continue
		}
		if key == "openvpn" {
			if row.Subject != account.ResourceID && row.Subject != account.Username {
				continue
			}
		} else if row.Subject != account.Username {
			continue
		}
		seat := out[key]
		seat.sessions++
		if seat.first == 0 || row.Connected < seat.first {
			seat.first = row.Connected
		}
		if row.Connected > seat.last {
			seat.last = row.Connected
		}
		out[key] = seat
	}
	return out
}

func (s *Service) subscriptionNodes(ctx context.Context, tx pgx.Tx, account users.Account) ([]SubscriptionNode, error) {
	if len(account.NodeIDs) == 0 {
		return []SubscriptionNode{}, nil
	}
	rows, err := tx.Query(ctx, `SELECT l.id, l.name, l.node_id::text, COALESCE((SELECT i.endpoint FROM wireguard_interfaces i WHERE i.node_id=l.node_id ORDER BY i.id LIMIT 1), ''), COALESCE(rn.openvpn_transport, '') FROM user_locations l LEFT JOIN remote_nodes rn ON rn.id = l.id WHERE l.node_id = ANY($1::uuid[]) ORDER BY l.is_main DESC, l.id`, account.NodeIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SubscriptionNode
	for rows.Next() {
		var node SubscriptionNode
		var endpoint string
		if err = rows.Scan(&node.ID, &node.Name, &node.Node, &endpoint, &node.OpenVPNTransport); err != nil {
			return nil, err
		}
		if node.ID < 1 || !command.ValidID(node.Node) {
			return nil, ErrStorage
		}
		if endpoint != "" {
			if host, hostErr := openVPNClientHost(endpoint); hostErr == nil {
				node.Address = host
			}
		}
		if node.ID == 1 {
			node.OpenVPNTransport = localOpenVPNTransport()
		} else if node.OpenVPNTransport == "" {
			node.OpenVPNTransport = "udp"
		}
		out = append(out, node)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if out == nil {
		out = []SubscriptionNode{}
	}
	return out, nil
}

func (s *Service) portalNode(ctx context.Context, tx pgx.Tx, account users.Account, requested int64, nodeSet bool) (int64, error) {
	nodes, err := s.subscriptionNodes(ctx, tx, account)
	if err != nil {
		return 0, err
	}
	if len(nodes) == 0 {
		return 0, ErrNotFound
	}
	if !nodeSet {
		return nodes[0].ID, nil
	}
	for _, node := range nodes {
		if node.ID == requested {
			return node.ID, nil
		}
	}
	return 0, ErrNotFound
}

func (s *Service) openVPNLocation(ctx context.Context, tx pgx.Tx, account users.Account, node string, requested int64) (int64, string, string, error) {
	if !contains(account.NodeIDs, node) || !command.ValidID(node) {
		return 0, "", "", ErrNotFound
	}
	iface, ok := s.interfaces[node]
	if !ok || !command.ValidID(iface) {
		return 0, "", "", ErrStorage
	}
	var id int64
	var name, endpoint string
	err := tx.QueryRow(ctx, `SELECT l.id, l.name, i.endpoint FROM user_locations l JOIN wireguard_interfaces i ON i.node_id = l.node_id AND i.id = $2 WHERE l.node_id = $1`, node, iface).Scan(&id, &name, &endpoint)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, "", "", ErrStorage
	}
	if err != nil {
		return 0, "", "", err
	}
	host, err := openVPNClientHost(endpoint)
	if err != nil || id < 1 {
		return 0, "", "", ErrStorage
	}
	if requested != id {
		return 0, "", "", ErrNotFound
	}
	return id, name, host, nil
}

func (s *Service) portalUser(ctx context.Context, text, protocol string, nodeID int64, nodeSet bool) (int64, int64, error) {
	var userID, chosen int64
	err := s.withSubscription(ctx, text, func(tx pgx.Tx, account users.Account) error {
		if !protocolEnabled(account, protocol) {
			return ErrNotFound
		}
		closed, err := s.portalClosed(ctx, tx, account)
		if err != nil {
			return err
		}
		if closed {
			return ErrClosed
		}
		chosen, err = s.portalNode(ctx, tx, account, nodeID, nodeSet)
		if err != nil {
			return err
		}
		userID = account.ID
		return nil
	})
	return userID, chosen, err
}

func (s *Service) portalReadyTx(ctx context.Context, tx pgx.Tx, userID int64, protocol string, nodeID int64) (users.Account, error) {
	account, err := s.users.GetTx(ctx, tx, userID)
	if err != nil {
		return users.Account{}, err
	}
	if account.Deleted || !protocolEnabled(account, protocol) {
		return users.Account{}, ErrNotFound
	}
	closed, err := s.portalClosed(ctx, tx, account)
	if err != nil {
		return users.Account{}, err
	}
	if closed {
		return users.Account{}, ErrClosed
	}
	if _, err = s.portalNode(ctx, tx, account, nodeID, true); err != nil {
		return users.Account{}, err
	}
	return account, nil
}

func (s *Service) fillStoredOpenVPN(ctx context.Context, tx pgx.Tx, account users.Account, nodeID int64, requestedTransport string, result *OpenVPNSubscription) error {
	rows, err := s.portalStored(ctx, tx, account, nodeID, "openvpn")
	if err != nil {
		return err
	}
	row, err := singleStoredOpenVPN(rows)
	if err != nil {
		return err
	}
	baseName := clientprofile.RenderOpenVPN(protocolsettings.ConfigName("openvpn"), row.username, row.nodeName)
	content, filename, err := applyRemoteOpenVPNTransport(row, baseName, requestedTransport)
	if err != nil {
		return err
	}
	*result = OpenVPNSubscription{Username: row.username, NodeID: nodeID, Filename: filename, Content: content, Password: row.secret}
	return nil
}

func (s *Service) SubscriptionWireGuard(ctx context.Context, text string, nodeID int64, nodeSet bool) (ExportResult, error) {
	userID, chosen, err := s.portalUser(ctx, text, "wireguard", nodeID, nodeSet)
	if err != nil {
		return ExportResult{}, err
	}
	if chosen > 1 {
		return s.portalStoredWireGuard(ctx, userID, chosen)
	}
	var snapshots []exportSnapshot
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		account, err := s.portalReadyTx(ctx, tx, userID, "wireguard", chosen)
		if err != nil {
			return err
		}
		snapshots, err = s.accountExportSnapshots(ctx, tx, account, chosen)
		return err
	})
	if err != nil {
		return ExportResult{}, serviceError(ctx, err)
	}
	if err = ctx.Err(); err != nil {
		return ExportResult{}, err
	}
	contents := make([][]byte, len(snapshots))
	defer func() {
		for _, content := range contents {
			clear(content)
		}
	}()
	for i, snapshot := range snapshots {
		contents[i], err = s.renderExport(snapshot)
		if err != nil {
			return ExportResult{}, err
		}
	}
	var result ExportResult
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		account, err := s.portalReadyTx(ctx, tx, userID, "wireguard", chosen)
		if err != nil {
			return err
		}
		current, err := s.accountExportSnapshots(ctx, tx, account, chosen)
		if err != nil {
			return err
		}
		if !sameExportList(snapshots, current) {
			return ErrConflict
		}
		profiles := make([]ExportProfile, len(current))
		tpl := protocolsettings.ConfigName("wireguard")
		for i := range current {
			text := string(contents[i])
			name := clientprofile.RenderWireGuard(tpl, current[i].account.Username, current[i].nodeName, i+1, len(current))
			profiles[i] = ExportProfile{Filename: name, Content: text, QRPayload: text}
		}
		result = ExportResult{Username: current[0].account.Username, NodeID: chosen, Filename: profiles[0].Filename, Content: profiles[0].Content, QRPayload: profiles[0].QRPayload, Profiles: profiles}
		return ctx.Err()
	})
	if err != nil {
		return ExportResult{}, serviceError(ctx, err)
	}
	return applyLocalWireGuard(result)
}

func (s *Service) SubscriptionAnyConnect(ctx context.Context, text string, nodeID int64, nodeSet bool) (AnyConnectExport, error) {
	userID, chosen, err := s.portalUser(ctx, text, "anyconnect", nodeID, nodeSet)
	if err != nil {
		return AnyConnectExport{}, err
	}
	if chosen > 1 {
		return s.portalStoredAnyConnect(ctx, userID, chosen)
	}
	var snapshot anyConnectSnapshot
	var plain []byte
	defer func() {
		clear(plain)
		clear(snapshot.ciphertext)
	}()
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		account, err := s.portalReadyTx(ctx, tx, userID, "anyconnect", chosen)
		if err != nil {
			return err
		}
		snapshot, err = s.anyConnectAccountSnapshot(ctx, tx, account, chosen)
		return err
	})
	if err != nil {
		return AnyConnectExport{}, serviceError(ctx, err)
	}
	plain, err = s.openOcservPassword(snapshot.node, snapshot.resource, snapshot.passwordID, snapshot.keyID, snapshot.generation, snapshot.credential, snapshot.version, snapshot.issued, snapshot.nonce[:], snapshot.ciphertext)
	if err != nil {
		return AnyConnectExport{}, err
	}
	file, server, err := anyConnectClient(snapshot.host, snapshot.login, plain)
	if err != nil {
		return AnyConnectExport{}, err
	}
	var result AnyConnectExport
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		account, err := s.portalReadyTx(ctx, tx, userID, "anyconnect", chosen)
		if err != nil {
			return err
		}
		current, err := s.anyConnectAccountSnapshot(ctx, tx, account, chosen)
		if err != nil {
			return err
		}
		defer clear(current.ciphertext)
		if !sameAnyConnect(snapshot, current) {
			return ErrConflict
		}
		result = AnyConnectExport{Username: snapshot.login, NodeID: chosen, Server: server, Password: string(plain), Profile: file, Config: file, Filename: "anyconnect.txt"}
		return ctx.Err()
	})
	if err != nil {
		return AnyConnectExport{}, serviceError(ctx, err)
	}
	file, server, err = applyLocalAnyConnect(result.Config, result.Server)
	if err != nil {
		return AnyConnectExport{}, err
	}
	result.Config = file
	result.Profile = file
	result.Server = server
	return result, nil
}

func (s *Service) SubscriptionL2TP(ctx context.Context, text string, nodeID int64, nodeSet bool) (L2TPExport, error) {
	userID, chosen, err := s.portalUser(ctx, text, "l2tp", nodeID, nodeSet)
	if err != nil {
		return L2TPExport{}, err
	}
	if chosen > 1 {
		return s.portalStoredL2TP(ctx, userID, chosen)
	}
	var snapshot l2tpSnapshot
	var plain []byte
	defer func() {
		clear(plain)
		clear(snapshot.ciphertext)
	}()
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		account, err := s.portalReadyTx(ctx, tx, userID, "l2tp", chosen)
		if err != nil {
			return err
		}
		snapshot, err = s.l2tpAccountSnapshot(ctx, tx, account, chosen)
		return err
	})
	if err != nil {
		return L2TPExport{}, serviceError(ctx, err)
	}
	plain, err = s.openL2TPPassword(snapshot.node, snapshot.resource, snapshot.passwordID, snapshot.keyID, snapshot.generation, snapshot.credential, snapshot.version, snapshot.issued, snapshot.nonce[:], snapshot.ciphertext)
	if err != nil {
		return L2TPExport{}, err
	}
	file, server, psk, err := l2tpClient(snapshot.host, snapshot.login, plain)
	if err != nil {
		return L2TPExport{}, err
	}
	var result L2TPExport
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		account, err := s.portalReadyTx(ctx, tx, userID, "l2tp", chosen)
		if err != nil {
			return err
		}
		current, err := s.l2tpAccountSnapshot(ctx, tx, account, chosen)
		if err != nil {
			return err
		}
		defer clear(current.ciphertext)
		if !sameL2TP(snapshot, current) {
			return ErrConflict
		}
		result = L2TPExport{Username: snapshot.login, NodeID: chosen, Server: server, Password: string(plain), IpsecPSK: psk, Config: file, Filename: "l2tp.txt"}
		return ctx.Err()
	})
	if err != nil {
		return L2TPExport{}, serviceError(ctx, err)
	}
	host, hostErr := l2tp.HostPSK(l2tp.ProductDirectory)
	if hostErr != nil || !l2tp.HostPSKAccepted(host) {
		clear(host)
		return L2TPExport{}, ErrNotReady
	}
	result.IpsecPSK = string(host)
	clear(host)
	file, server, err = applyLocalL2TP(result.Config, result.Server)
	if err != nil {
		return L2TPExport{}, err
	}
	result.Config = file
	result.Server = server
	return result, nil
}

func (s *Service) portalStored(ctx context.Context, tx pgx.Tx, account users.Account, nodeID int64, protocol string) ([]storedConfig, error) {
	if nodeID < 2 || account.Deleted {
		return nil, ErrNotFound
	}
	location, err := s.users.GetLocationTx(ctx, tx, nodeID)
	if err != nil {
		return nil, err
	}
	if !contains(account.NodeIDs, location.NodeID) {
		return nil, ErrNotFound
	}
	rows, err := tx.Query(ctx, storedConfigSelect, nodeID, account.Username, protocol)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storedConfig
	for rows.Next() {
		item, scanErr := scanStoredConfig(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, item)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, ErrNotFound
	}
	return out, nil
}

func (s *Service) portalStoredWireGuard(ctx context.Context, userID, nodeID int64) (ExportResult, error) {
	var rows []storedConfig
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		account, err := s.portalReadyTx(ctx, tx, userID, "wireguard", nodeID)
		if err != nil {
			return err
		}
		rows, err = s.portalStored(ctx, tx, account, nodeID, "wireguard")
		return err
	})
	if err != nil {
		return ExportResult{}, serviceError(ctx, err)
	}
	tpl := protocolsettings.ConfigName("wireguard")
	profiles := make([]ExportProfile, 0, len(rows))
	for i, row := range rows {
		name := row.filename
		if tpl != "" {
			name = clientprofile.RenderWireGuard(tpl, row.username, row.nodeName, i+1, len(rows))
		} else if name == "" {
			name = "client.conf"
		}
		payload := row.extra
		if payload == "" {
			payload = row.content
		}
		profiles = append(profiles, ExportProfile{Filename: name, Content: row.content, QRPayload: payload})
	}
	return applyRemoteWireGuard(ExportResult{Username: rows[0].username, NodeID: nodeID, Filename: profiles[0].Filename, Content: profiles[0].Content, QRPayload: profiles[0].QRPayload, Profiles: profiles}, rows[0].address, rows[0].wireguardPort)
}

func (s *Service) portalStoredAnyConnect(ctx context.Context, userID, nodeID int64) (AnyConnectExport, error) {
	var rows []storedConfig
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		account, err := s.portalReadyTx(ctx, tx, userID, "anyconnect", nodeID)
		if err != nil {
			return err
		}
		rows, err = s.portalStored(ctx, tx, account, nodeID, "anyconnect")
		return err
	})
	if err != nil {
		return AnyConnectExport{}, serviceError(ctx, err)
	}
	row := rows[0]
	name := row.filename
	if name == "" {
		name = "anyconnect.txt"
	}
	file, server, err := applyRemoteAnyConnect(row.content, row.address, row.anyconnectPort)
	if err != nil {
		return AnyConnectExport{}, err
	}
	return AnyConnectExport{Username: row.username, Password: row.secret, Profile: file, Config: file, Filename: name, Server: server, NodeID: nodeID}, nil
}

func (s *Service) portalStoredL2TP(ctx context.Context, userID, nodeID int64) (L2TPExport, error) {
	var rows []storedConfig
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		account, err := s.portalReadyTx(ctx, tx, userID, "l2tp", nodeID)
		if err != nil {
			return err
		}
		rows, err = s.portalStored(ctx, tx, account, nodeID, "l2tp")
		return err
	})
	if err != nil {
		return L2TPExport{}, serviceError(ctx, err)
	}
	row := rows[0]
	psk, pskErr := appliedL2TPSecret(row.extra)
	if pskErr != nil {
		return L2TPExport{}, pskErr
	}
	row.extra = psk
	name := row.filename
	if name == "" {
		name = "l2tp.txt"
	}
	file, server, err := applyRemoteL2TP(row.content, row.address)
	if err != nil {
		return L2TPExport{}, err
	}
	return L2TPExport{Username: row.username, Password: row.secret, Config: file, Filename: name, Server: server, IpsecPSK: row.extra, NodeID: nodeID}, nil
}
