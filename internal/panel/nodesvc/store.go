package nodesvc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Node struct {
	ID               int64
	Name             string
	Region           string
	Address          string
	SSHPort          int
	Status           string
	Protocols        []string
	OpenVPNPort      *int
	OpenVPNTCPPort   *int
	OpenVPNTransport string
	WireGuardPort    *int
	AnyConnectPort   *int
	AnyConnectUDP    *int
	AgentVersion     string
	PanelURL         string
	LastHeartbeat    *time.Time
	CreatedAt        time.Time
	UpdatedAt        time.Time
	WireGuardPool    string
	Report           json.RawMessage
}

const remoteNodeColumns = `n.id,l.name,n.region,n.address,n.ssh_port,n.status,n.protocols,n.openvpn_port,n.openvpn_tcp_port,n.openvpn_transport,n.wireguard_port,n.anyconnect_port,n.anyconnect_port_udp,n.agent_version,n.panel_url,n.last_heartbeat_at,n.created_at,n.updated_at,COALESCE(n.wireguard_pool::text,''),n.report`

type Usage struct {
	Username string
	Upload   int64
	Download int64
}

type Job struct {
	ID        string
	NodeID    *int64
	Kind      string
	Status    string
	Log       string
	Error     string
	CreatedAt time.Time
	UpdatedAt time.Time
}

type Service struct {
	pool *pgxpool.Pool
	jobs jobControl
	pin  string
}

func New(pool *pgxpool.Pool) (*Service, error) {
	if pool == nil {
		return nil, ErrInvalid
	}
	return &Service{pool: pool, jobs: jobControl{cancel: map[string]context.CancelFunc{}}}, nil
}

func (s *Service) TrustCertificate(path string) {
	body, err := os.ReadFile(path)
	if err != nil {
		return
	}
	block, _ := pem.Decode(body)
	if block == nil || block.Type != "CERTIFICATE" {
		return
	}
	sum := sha256.Sum256(block.Bytes)
	s.pin = hex.EncodeToString(sum[:])
}

func (s *Service) Pin() string { return s.pin }

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%s-%s-%s-%s-%s", hex.EncodeToString(b[0:4]), hex.EncodeToString(b[4:6]), hex.EncodeToString(b[6:8]), hex.EncodeToString(b[8:10]), hex.EncodeToString(b[10:16])), nil
}

func (s *Service) insertNode(ctx context.Context, tx pgx.Tx, name, region, address string, sshPort int, protocols []string, ovpn, ovpnTCP, wg, ac, acUDP int, transport, panelURL string) (int64, string, error) {
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM user_locations WHERE name=$1`, name).Scan(&count); err != nil {
		return 0, "", err
	}
	if count != 0 {
		return 0, "", ErrConflict
	}
	nodeUUID, err := newUUID()
	if err != nil {
		return 0, "", err
	}
	var id int64
	if err = tx.QueryRow(ctx, `INSERT INTO user_locations(id,node_id,name,is_main) SELECT COALESCE(MAX(id),0)+1,$1,$2,false FROM user_locations RETURNING id`, nodeUUID, name).Scan(&id); err != nil {
		return 0, "", err
	}
	ovpnP, ovpnTCPP, wgP, acP, acU := portPtr(ovpn), portPtr(ovpnTCP), portPtr(wg), portPtr(ac), portPtr(acUDP)
	pool, err := s.allocateWireGuardPool(ctx, tx)
	if err != nil {
		return 0, "", err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO remote_nodes(id,address,ssh_port,region,status,protocols,openvpn_port,openvpn_tcp_port,openvpn_transport,wireguard_port,anyconnect_port,anyconnect_port_udp,panel_url,wireguard_pool) VALUES($1,$2,$3,$4,'provisioning',$5,$6,$7,$8,$9,$10,$11,$12,$13)`, id, address, sshPort, region, protocols, ovpnP, ovpnTCPP, transport, wgP, acP, acU, panelURL, pool.String()); err != nil {
		return 0, "", err
	}
	token, sum, err := NewSecret()
	if err != nil {
		return 0, "", err
	}
	enrollID, err := newUUID()
	if err != nil {
		return 0, "", err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO node_enrollments(id,node_id,token_hash,expires_at) VALUES($1,$2,$3,$4)`, enrollID, id, sum[:], time.Now().Add(EnrollmentTTL)); err != nil {
		return 0, "", err
	}
	return id, token, nil
}

func portPtr(v int) *int {
	if v == 0 {
		return nil
	}
	return &v
}

func (s *Service) CreateManual(ctx context.Context, name, region, address, panelURL string, protocols []string, ovpn, ovpnTCP int, transport string, wg, ac, acUDP int) (int64, string, error) {
	p, err := NormalizeProvision(Provision{Name: name, Region: region, Address: address, Protocols: protocols, OpenVPNPort: ovpn, OpenVPNTCPPort: ovpnTCP, OpenVPNTransport: transport, WireGuardPort: wg, AnyConnectPort: ac, AnyConnectUDP: acUDP, PanelURL: panelURL, SSH: SSH{Host: address, Password: "manual", Fingerprint: "manual"}})
	if err != nil {
		return 0, "", err
	}
	var id int64
	var token string
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE user_locations IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		id, token, err = s.insertNode(ctx, tx, p.Name, p.Region, p.Address, 22, p.Protocols, p.OpenVPNPort, p.OpenVPNTCPPort, p.WireGuardPort, p.AnyConnectPort, p.AnyConnectUDP, p.OpenVPNTransport, p.PanelURL)
		return err
	})
	return id, token, err
}

func (s *Service) List(ctx context.Context) ([]Node, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+remoteNodeColumns+` FROM remote_nodes n JOIN user_locations l ON l.id=n.id ORDER BY n.id`)
	if err != nil {
		return nil, ErrStorage
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		item, err := scanNode(rows)
		if err != nil {
			return nil, ErrStorage
		}
		out = append(out, item)
	}
	if rows.Err() != nil {
		return nil, ErrStorage
	}
	return out, nil
}

type scanner interface{ Scan(dest ...any) error }

func scanNode(row scanner) (Node, error) {
	var n Node
	err := row.Scan(&n.ID, &n.Name, &n.Region, &n.Address, &n.SSHPort, &n.Status, &n.Protocols, &n.OpenVPNPort, &n.OpenVPNTCPPort, &n.OpenVPNTransport, &n.WireGuardPort, &n.AnyConnectPort, &n.AnyConnectUDP, &n.AgentVersion, &n.PanelURL, &n.LastHeartbeat, &n.CreatedAt, &n.UpdatedAt, &n.WireGuardPool, &n.Report)
	return n, err
}

func (s *Service) Get(ctx context.Context, id int64) (Node, error) {
	n, err := scanNode(s.pool.QueryRow(ctx, `SELECT `+remoteNodeColumns+` FROM remote_nodes n JOIN user_locations l ON l.id=n.id WHERE n.id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Node{}, ErrNotFound
	}
	if err != nil {
		return Node{}, ErrStorage
	}
	return n, nil
}

func (s *Service) RemoveFromPanel(ctx context.Context, id int64) error {
	if id < 2 {
		return ErrNotFound
	}
	if _, err := s.Get(ctx, id); err != nil {
		return err
	}
	if err := s.deleteNode(ctx, id); err != nil {
		return ErrStorage
	}
	return nil
}

func (s *Service) Usage(ctx context.Context, id int64) ([]Usage, error) {
	rows, err := s.pool.Query(ctx, `SELECT username,upload_bytes,download_bytes FROM remote_usage WHERE node_id=$1 ORDER BY username`, id)
	if err != nil {
		return nil, ErrStorage
	}
	defer rows.Close()
	var out []Usage
	for rows.Next() {
		var item Usage
		if err := rows.Scan(&item.Username, &item.Upload, &item.Download); err != nil {
			return nil, ErrStorage
		}
		out = append(out, item)
	}
	if rows.Err() != nil {
		return nil, ErrStorage
	}
	return out, nil
}

func (s *Service) addJob(ctx context.Context, nodeID *int64, kind string) (string, error) {
	var running int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM node_jobs WHERE status='running'`).Scan(&running); err != nil {
		return "", ErrStorage
	}
	if running != 0 {
		return "", ErrConflict
	}
	id, err := newUUID()
	if err != nil {
		return "", err
	}
	if _, err = s.pool.Exec(ctx, `INSERT INTO node_jobs(id,node_id,kind,status) VALUES($1,$2,$3,'running')`, id, nodeID, kind); err != nil {
		return "", ErrStorage
	}
	return id, nil
}

func (s *Service) Job(ctx context.Context, id string) (Job, error) {
	var job Job
	var nodeID *int64
	var errText *string
	err := s.pool.QueryRow(ctx, `SELECT id,node_id,kind,status,log,error,created_at,updated_at FROM node_jobs WHERE id=$1`, id).Scan(&job.ID, &nodeID, &job.Kind, &job.Status, &job.Log, &errText, &job.CreatedAt, &job.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Job{}, ErrNotFound
	}
	if err != nil {
		return Job{}, ErrStorage
	}
	job.NodeID = nodeID
	if errText != nil {
		job.Error = *errText
	}
	return job, nil
}

func (s *Service) RunningJobs(ctx context.Context) ([]Job, error) {
	rows, err := s.pool.Query(ctx, `SELECT id,node_id,kind,status,log,error,created_at,updated_at FROM node_jobs WHERE status='running' ORDER BY created_at`)
	if err != nil {
		return nil, ErrStorage
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		var job Job
		var errText *string
		if err := rows.Scan(&job.ID, &job.NodeID, &job.Kind, &job.Status, &job.Log, &errText, &job.CreatedAt, &job.UpdatedAt); err != nil {
			return nil, ErrStorage
		}
		if errText != nil {
			job.Error = *errText
		}
		out = append(out, job)
	}
	if rows.Err() != nil {
		return nil, ErrStorage
	}
	return out, nil
}

func (s *Service) appendLog(ctx context.Context, id, line string) {
	line = strings.TrimSpace(line)
	if line == "" || secretLine(line) {
		return
	}
	if len(line) > 240 {
		line = line[:240]
	}
	_, _ = s.pool.Exec(ctx, `UPDATE node_jobs SET log=right(log || E'\n' || $2, 16000), updated_at=clock_timestamp() WHERE id=$1 AND status='running'`, id, line)
}

func secretLine(line string) bool {
	low := strings.ToLower(line)
	return strings.Contains(low, "password") || strings.Contains(low, "token") || strings.Contains(low, "private") || strings.Contains(low, "begin ")
}

func (s *Service) finishJob(ctx context.Context, id, status, message string) {
	if len(message) > 400 {
		message = message[:400]
	}
	if secretLine(message) {
		message = "node operation failed"
	}
	var errText *string
	if status == "failed" && message != "" {
		errText = &message
	}
	_, _ = s.pool.Exec(ctx, `UPDATE node_jobs SET status=$2, error=$3, updated_at=clock_timestamp() WHERE id=$1 AND status='running'`, id, status, errText)
}

func (s *Service) SyncUsers(ctx context.Context, id int64) (int, error) {
	if _, err := s.Get(ctx, id); err != nil {
		return 0, err
	}
	var count int
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var revision int64
		if err := tx.QueryRow(ctx, `UPDATE remote_nodes SET desired_revision=desired_revision+1, sync_error=NULL, updated_at=clock_timestamp() WHERE id=$1 RETURNING desired_revision`, id).Scan(&revision); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO user_assignments(resource_id, node_id, desired)
SELECT u.resource_id, l.node_id, true
FROM user_accounts u
JOIN user_locations l ON l.id=$1
WHERE NOT u.deleted
AND NOT EXISTS (SELECT 1 FROM resellers r WHERE r.id=u.owner_id)
ON CONFLICT (resource_id, node_id) DO UPDATE SET desired=true`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM remote_assignments a
WHERE a.node_id=$1
AND NOT EXISTS (
  SELECT 1 FROM user_assignments g
  JOIN user_locations l ON l.node_id=g.node_id AND l.id=$1
  JOIN user_accounts u ON u.resource_id=g.resource_id AND u.id=a.user_id
  WHERE g.desired
)`, id); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO remote_assignments(node_id,user_id,username,revision)
SELECT $1, u.id, u.username, $2
FROM user_accounts u
JOIN user_assignments g ON g.resource_id=u.resource_id AND g.desired
JOIN user_locations l ON l.node_id=g.node_id AND l.id=$1
WHERE NOT u.deleted
AND NOT EXISTS (SELECT 1 FROM resellers r WHERE r.id=u.owner_id)
ON CONFLICT (node_id, user_id) DO UPDATE SET revision=EXCLUDED.revision, username=EXCLUDED.username`, id, revision)
		if err != nil {
			return err
		}
		count = int(tag.RowsAffected())
		return nil
	})
	if err != nil {
		return 0, ErrStorage
	}
	return count, nil
}

func (s *Service) UpdatePorts(ctx context.Context, id int64, ovpn, ovpnTCP *int, transport string, wg, ac, acUDP *int) error {
	n, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	selected := map[string]bool{}
	for _, item := range n.Protocols {
		selected[item] = true
	}
	if ovpn != nil && (!selected["openvpn"] || !validPort(*ovpn)) {
		return ErrInvalid
	}
	if wg != nil && (!selected["wireguard"] || !validPort(*wg)) {
		return ErrInvalid
	}
	if (ac != nil || acUDP != nil) && !selected["anyconnect"] {
		return ErrInvalid
	}
	if ac != nil && !validPort(*ac) || acUDP != nil && !validPort(*acUDP) {
		return ErrInvalid
	}
	if ovpnTCP != nil && (!selected["openvpn"] || !validPort(*ovpnTCP)) {
		return ErrInvalid
	}
	if transport != "" && transport != "udp" && transport != "tcp" && transport != "both" {
		return ErrInvalid
	}
	if transport == "" {
		transport = n.OpenVPNTransport
	}
	clearTCP := transport != "both"
	if transport == "both" && ovpnTCP == nil && n.OpenVPNTCPPort == nil {
		d := DefaultOpenVPNTCPPort
		ovpnTCP = &d
	}
	_, err = s.pool.Exec(ctx, `UPDATE remote_nodes SET openvpn_port=COALESCE($2,openvpn_port), openvpn_tcp_port=CASE WHEN $8 THEN NULL ELSE COALESCE($3,openvpn_tcp_port) END, openvpn_transport=$4, wireguard_port=COALESCE($5,wireguard_port), anyconnect_port=COALESCE($6,anyconnect_port), anyconnect_port_udp=COALESCE($7,anyconnect_port_udp), updated_at=clock_timestamp() WHERE id=$1`, id, ovpn, ovpnTCP, transport, wg, ac, acUDP, clearTCP)
	if err != nil {
		return ErrStorage
	}
	return nil
}

var OnStatus func(kind string, id int64, name, region, address string)

var OnDegraded func(id int64, name string, units []string)

func (s *Service) Sweep(ctx context.Context) {
	rows, err := s.pool.Query(ctx, `UPDATE remote_nodes n SET status='offline', updated_at=clock_timestamp() FROM user_locations l WHERE l.id=n.id AND n.status='active' AND n.last_heartbeat_at IS NOT NULL AND n.last_heartbeat_at < clock_timestamp() - interval '2 minutes' RETURNING n.id, l.name, n.region, n.address`)
	if err != nil {
		return
	}
	for rows.Next() {
		var id int64
		var name, region, address string
		if rows.Scan(&id, &name, &region, &address) != nil {
			continue
		}
		if OnStatus != nil {
			OnStatus("offline", id, name, region, address)
		}
	}
	rows.Close()
}

func (s *Service) Enroll(ctx context.Context, token string) (string, error) {
	if len(token) != 64 {
		return "", ErrInvalid
	}
	sum := HashSecret(token)
	var nodeID int64
	var expires time.Time
	var used *time.Time
	err := s.pool.QueryRow(ctx, `SELECT node_id,expires_at,used_at FROM node_enrollments WHERE token_hash=$1`, sum[:]).Scan(&nodeID, &expires, &used)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", ErrStorage
	}
	if EnrollmentOpen(used != nil, expires, time.Now()) != nil {
		return "", ErrConflict
	}
	credential, credHash, err := NewSecret()
	if err != nil {
		return "", ErrStorage
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE node_enrollments SET used_at=clock_timestamp() WHERE token_hash=$1 AND used_at IS NULL AND expires_at>clock_timestamp()`, sum[:])
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		_, err = tx.Exec(ctx, `UPDATE remote_nodes SET credential_hash=$2, updated_at=clock_timestamp() WHERE id=$1`, nodeID, credHash[:])
		return err
	})
	if errors.Is(err, ErrConflict) {
		return "", ErrConflict
	}
	if err != nil {
		return "", ErrStorage
	}
	return credential, nil
}

func validResource(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

var RecordUsage func(context.Context, string, int64)

type Heartbeat struct {
	Version       string
	Upload        map[string][2]int64
	Sessions      map[string]int
	Ports         map[string]int
	Transport     string
	Load          float64
	Uptime        int64
	Host          json.RawMessage
	Services      []UnitStatus
	Journal       json.RawMessage
	Live          *[]LiveSession
	Files         map[string]string
	Reliable      []string
	Light         bool
	UsageOwners   map[string]string
	ProtocolUsage ProtocolUsageSnapshot
}

type HeartbeatResult struct {
	NodeID         int64
	RuntimeAllowed bool
	Users          []string
	Ports          map[string]int
	Transport      string
}

func cleanFiles(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := map[string]string{}
	for _, id := range []string{"openvpn", "wireguard", "anyconnect", "l2tp", "l2tp-ipsec"} {
		text := in[id]
		if text == "" || len(text) > 512000 || !utf8.ValidString(text) {
			continue
		}
		out[id] = text
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func keptFiles(raw []byte) map[string]string {
	var stored struct {
		Files map[string]string `json:"files"`
	}
	if json.Unmarshal(raw, &stored) != nil {
		return nil
	}
	return stored.Files
}

func (s *Service) KnownCredential(ctx context.Context, credential string) error {
	if len(credential) != 64 {
		return ErrInvalid
	}
	sum := HashSecret(credential)
	var found bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM remote_nodes WHERE credential_hash=$1)`, sum[:]).Scan(&found); err != nil {
		return ErrStorage
	}
	if !found {
		return ErrNotFound
	}
	return nil
}

func (s *Service) Heartbeat(ctx context.Context, credential string, beat Heartbeat) (HeartbeatResult, error) {
	if len(credential) != 64 {
		return HeartbeatResult{}, ErrInvalid
	}
	sum := HashSecret(credential)
	n, err := scanNode(s.pool.QueryRow(ctx, `SELECT `+remoteNodeColumns+` FROM remote_nodes n JOIN user_locations l ON l.id=n.id WHERE n.credential_hash=$1`, sum[:]))
	if errors.Is(err, pgx.ErrNoRows) {
		return HeartbeatResult{}, ErrNotFound
	}
	if err != nil {
		return HeartbeatResult{}, ErrStorage
	}
	version := strings.TrimSpace(beat.Version)
	if len(version) > 32 {
		version = version[:32]
	}
	if version == "" {
		version = n.AgentVersion
	}
	report := n.Report
	quiet := false
	if !beat.Light && (beat.Live != nil || len(beat.Services) > 0 || len(beat.Host) > 0 || len(beat.Journal) > 0) {
		if beat.Services == nil {
			beat.Services = []UnitStatus{}
		}
		quiet = n.LastHeartbeat != nil && time.Since(*n.LastHeartbeat) >= 10*time.Minute
		beat.Services = combineUnits(beat.Services)
		beat.Services = unitsThatShouldRun(beat.Services, n.Protocols)
		files := cleanFiles(beat.Files)
		if len(files) == 0 {
			files = cleanFiles(keptFiles(n.Report))
		}
		body, err := json.Marshal(map[string]any{
			"host": json.RawMessage(emptyObject(beat.Host)), "services": beat.Services,
			"journal": json.RawMessage(emptyObject(beat.Journal)), "protocols": protocolCounts(beat.Live),
			"files": files,
		})
		if err != nil {
			return HeartbeatResult{}, ErrStorage
		}
		report = body
	}
	if beat.Light {
		_, err = s.pool.Exec(ctx, `UPDATE remote_nodes SET status='active', last_heartbeat_at=clock_timestamp(), updated_at=clock_timestamp() WHERE id=$1`, n.ID)
	} else {
		_, err = s.pool.Exec(ctx, `UPDATE remote_nodes SET status='active', agent_version=$2, last_heartbeat_at=clock_timestamp(), report=$3::jsonb, updated_at=clock_timestamp() WHERE id=$1`, n.ID, version, string(report))
	}
	if err != nil {
		return HeartbeatResult{}, ErrStorage
	}
	if !beat.Light && n.LastHeartbeat != nil && n.Status != "provisioning" {
		nowFailing := failingUnits(beat.Services)
		wasFailing := failingUnits(unitsThatShouldRun(reportUnits(n.Report), n.Protocols))
		if quiet {
			if len(nowFailing) > 0 {
				deferQuietAlert(n.ID)
			} else {
				takeQuietAlert(n.ID)
			}
			wasFailing = nowFailing
		} else if takeQuietAlert(n.ID) {
			if len(nowFailing) > 0 && OnDegraded != nil {
				OnDegraded(n.ID, n.Name, nowFailing)
			}
			wasFailing = nowFailing
		}
		if len(nowFailing) > 0 && len(wasFailing) == 0 && OnDegraded != nil {
			OnDegraded(n.ID, n.Name, nowFailing)
		}
		if len(nowFailing) == 0 && len(wasFailing) > 0 && n.Status != "offline" && OnStatus != nil {
			OnStatus("recovered", n.ID, n.Name, n.Region, n.Address)
		}
	}
	if n.Status == "offline" && OnStatus != nil {
		OnStatus("recovered", n.ID, n.Name, n.Region, n.Address)
	}
	if err = s.recordHeartbeatUsage(ctx, n.ID, beat); err != nil {
		return HeartbeatResult{}, ErrStorage
	}
	if beat.Live != nil {
		if err = s.replaceLive(ctx, n.ID, *beat.Live, beat.Reliable); err != nil {
			return HeartbeatResult{}, ErrStorage
		}
	} else {
		_ = s.SaveSessions(ctx, n.ID, beat.Sessions)
	}
	fresh, err := s.Get(ctx, n.ID)
	if err != nil {
		return HeartbeatResult{}, err
	}
	rows, err := s.pool.Query(ctx, `SELECT username FROM remote_assignments WHERE node_id=$1 ORDER BY username`, n.ID)
	if err != nil {
		return HeartbeatResult{}, ErrStorage
	}
	defer rows.Close()
	users := []string{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return HeartbeatResult{}, ErrStorage
		}
		users = append(users, name)
	}
	if rows.Err() != nil {
		return HeartbeatResult{}, ErrStorage
	}
	if CloseRemote != nil {
		CloseRemote(ctx, n.ID, users)
	}
	allowed := s.runtimeAllowed(ctx, n)
	return HeartbeatResult{NodeID: n.ID, RuntimeAllowed: allowed, Users: users, Ports: portMap(fresh), Transport: fresh.OpenVPNTransport}, nil
}

func (s *Service) ProbeSweep(ctx context.Context) {
	rows, err := s.pool.Query(ctx, `SELECT id, address, ssh_port, created_at, probe_fail_streak, probe_success_streak, probe_allowed FROM remote_nodes ORDER BY id`)
	if err != nil {
		return
	}
	type probeRow struct {
		id      int64
		address string
		port    int
		created time.Time
		prev    ProbeInput
	}
	var items []probeRow
	for rows.Next() {
		var item probeRow
		if rows.Scan(&item.id, &item.address, &item.port, &item.created, &item.prev.FailStreak, &item.prev.SuccessStreak, &item.prev.Allowed) != nil {
			continue
		}
		item.prev.CreatedAt = item.created
		items = append(items, item)
	}
	rows.Close()
	if rows.Err() != nil || len(items) == 0 {
		return
	}
	ok := make([]bool, len(items))
	for i, item := range items {
		ok[i] = Reachable(ctx, item.address, item.port)
	}
	fault := EgressFault(ok)
	now := time.Now()
	for i, item := range items {
		next := NextProbe(item.prev, ok[i], now, fault)
		_ = s.saveProbe(ctx, item.id, item.prev, next)
	}
}

func (s *Service) saveProbe(ctx context.Context, id int64, prev, next ProbeInput) bool {
	if next.FailStreak == prev.FailStreak && next.SuccessStreak == prev.SuccessStreak && next.Allowed == prev.Allowed {
		return true
	}
	tag, err := s.pool.Exec(ctx, `UPDATE remote_nodes SET probe_fail_streak=$2, probe_success_streak=$3, probe_allowed=$4, updated_at=clock_timestamp() WHERE id=$1 AND probe_fail_streak=$5 AND probe_success_streak=$6 AND probe_allowed=$7`, id, next.FailStreak, next.SuccessStreak, next.Allowed, prev.FailStreak, prev.SuccessStreak, prev.Allowed)
	return err == nil && tag.RowsAffected() == 1
}

func (s *Service) runtimeAllowed(ctx context.Context, n Node) bool {
	var prev ProbeInput
	if s.pool.QueryRow(ctx, `SELECT probe_fail_streak, probe_success_streak, probe_allowed FROM remote_nodes WHERE id=$1`, n.ID).Scan(&prev.FailStreak, &prev.SuccessStreak, &prev.Allowed) != nil {
		return true
	}
	if prev.Allowed || !takeRecoveryProbe(n.ID, time.Now()) {
		return prev.Allowed
	}
	prev.CreatedAt = n.CreatedAt
	next := prev
	for i := 0; i < ProbeRecover && !next.Allowed; i++ {
		if i > 0 && !waitProbe(ctx, RecoveryProbeGap) {
			break
		}
		ok := Reachable(ctx, n.Address, n.SSHPort)
		next = NextProbe(next, ok, time.Now(), false)
		if !ok {
			break
		}
	}
	if s.saveProbe(ctx, n.ID, prev, next) {
		return next.Allowed
	}
	allowed := false
	if s.pool.QueryRow(ctx, `SELECT probe_allowed FROM remote_nodes WHERE id=$1`, n.ID).Scan(&allowed) != nil {
		return true
	}
	return allowed
}

func recordRemoteUsage(ctx context.Context, tx pgx.Tx, nodeID int64, username, owner, epoch string, rawUp, rawDown int64) (int64, error) {
	var upDelta, downDelta int64
	var accountedUp, accountedDown, markUp, markDown int64
	var newUp, newDown, newMarkUp, newMarkDown int64
	var storedOwner, storedEpoch string
	err := tx.QueryRow(ctx, `SELECT upload_bytes, download_bytes, upload_mark, download_mark, COALESCE(owner_id::text,''), protocol_epoch FROM remote_usage WHERE node_id=$1 AND username=$2 FOR UPDATE`, nodeID, username).Scan(&accountedUp, &accountedDown, &markUp, &markDown, &storedOwner, &storedEpoch)
	if errors.Is(err, pgx.ErrNoRows) {
		newUp, newMarkUp, upDelta = foldRemoteCounter(0, 0, rawUp)
		newDown, newMarkDown, downDelta = foldRemoteCounter(0, 0, rawDown)
		_, err = tx.Exec(ctx, `INSERT INTO remote_usage(node_id,username,upload_bytes,download_bytes,owner_id,upload_mark,download_mark,protocol_epoch) VALUES($1,$2,$3,$4,NULLIF($5,'')::uuid,$6,$7,$8)`, nodeID, username, newUp, newDown, owner, newMarkUp, newMarkDown, epoch)
	} else if err != nil {
		return 0, err
	} else {
		if storedOwner != "" && storedOwner == owner && storedEpoch == resourceUsageEpoch(storedOwner) && epoch != storedEpoch {
			return 0, nil
		}
		if storedOwner != "" && storedOwner != owner {
			var current bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_accounts
 WHERE username=$1 AND NOT deleted AND resource_id=NULLIF($2,'')::uuid)`, username, owner).Scan(&current); err != nil || !current {
				return 0, err
			}
		}
		if owner != "" && epoch == resourceUsageEpoch(owner) && storedOwner != owner {
			markUp, markDown = 0, 0
		}
		sameEpoch := epoch != "" && storedEpoch == epoch
		newUp, newMarkUp, upDelta = foldRemoteReport(accountedUp, markUp, rawUp, sameEpoch)
		newDown, newMarkDown, downDelta = foldRemoteReport(accountedDown, markDown, rawDown, sameEpoch)
		same := usageRow{found: true, up: accountedUp, down: accountedDown, markUp: markUp, markDown: markDown, owner: storedOwner, protocolEpoch: storedEpoch}
		if same.unchangedByEpoch(owner, epoch, rawUp, rawDown) {
			return 0, nil
		}
		_, err = tx.Exec(ctx, `UPDATE remote_usage SET upload_bytes=$3, download_bytes=$4, upload_mark=$5, download_mark=$6, owner_id=COALESCE(NULLIF($7,'')::uuid, owner_id), protocol_epoch=$8 WHERE node_id=$1 AND username=$2`, nodeID, username, newUp, newDown, newMarkUp, newMarkDown, owner, epoch)
	}
	if err != nil || (upDelta == 0 && downDelta == 0) || owner == "" {
		return 0, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO accounting_traffic_days(user_id,bucket_date,rx_bytes,tx_bytes)
SELECT u.resource_id,(clock_timestamp() AT TIME ZONE 'UTC')::date,$2,$3
FROM user_accounts u WHERE u.resource_id=NULLIF($1,'')::uuid AND NOT u.deleted
ON CONFLICT (user_id,bucket_date) DO UPDATE SET rx_bytes=accounting_traffic_days.rx_bytes+EXCLUDED.rx_bytes, tx_bytes=accounting_traffic_days.tx_bytes+EXCLUDED.tx_bytes`, owner, downDelta, upDelta)
	return upDelta + downDelta, err
}

func combineUnits(items []UnitStatus) []UnitStatus {
	l2tp, ipsec := "", ""
	for _, item := range items {
		if item.ID == "l2tp" {
			l2tp = item.Status
		}
		if item.ID == "ipsec" {
			ipsec = item.Status
		}
	}
	if l2tp == "" || ipsec == "" {
		return items
	}
	status := "active"
	if l2tp == "failed" || ipsec == "failed" {
		status = "failed"
	} else if l2tp != "active" || ipsec != "active" {
		if ipsec != "active" {
			status = ipsec
		} else {
			status = l2tp
		}
	}
	out := append([]UnitStatus(nil), items...)
	for i := range out {
		if out[i].ID == "l2tp" {
			out[i].Status = status
		}
	}
	return out
}

func protocolCounts(live *[]LiveSession) map[string]map[string]int {
	out := map[string]map[string]int{}
	if live == nil {
		return out
	}
	for _, row := range *live {
		id := row.Protocol
		if id == "l2tp_ipsec" {
			id = "l2tp"
		}
		if id == "" {
			continue
		}
		if out[id] == nil {
			out[id] = map[string]int{}
		}
		out[id]["sessions"]++
	}
	return out
}

func emptyObject(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || !json.Valid(raw) {
		return json.RawMessage("{}")
	}
	return raw
}

func cleanSync(message string) string {
	message = strings.TrimSpace(message)
	low := strings.ToLower(message)
	if message == "" || len(message) > 160 || strings.Contains(low, "password") || strings.Contains(low, "private") || strings.Contains(low, "secret") || strings.Contains(low, "token") || strings.Contains(low, "psk") || strings.Contains(low, "begin ") {
		return "node apply failed"
	}
	return message
}

func (s *Service) MarkApplied(ctx context.Context, credential string, revision int64, problem string) error {
	if len(credential) != 64 || revision < 0 {
		return ErrInvalid
	}
	sum := HashSecret(credential)
	if strings.TrimSpace(problem) != "" {
		_, err := s.pool.Exec(ctx, `UPDATE remote_nodes SET sync_error=$2, updated_at=clock_timestamp() WHERE credential_hash=$1`, sum[:], cleanSync(problem))
		if err != nil {
			return ErrStorage
		}
		return nil
	}
	tag, err := s.pool.Exec(ctx, `UPDATE remote_nodes SET applied_revision=$2, sync_error=NULL, updated_at=clock_timestamp() WHERE credential_hash=$1 AND desired_revision=$2 AND $2>0`, sum[:], revision)
	if err != nil {
		return ErrStorage
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	return nil
}

func (s *Service) NoteSyncError(ctx context.Context, id int64, message string) {
	if id < 1 {
		return
	}
	_, _ = s.pool.Exec(ctx, `UPDATE remote_nodes SET sync_error=$2, updated_at=clock_timestamp() WHERE id=$1`, id, cleanSync(message))
}

func (s *Service) SetAgentPorts(ctx context.Context, credential string, beat Heartbeat) error {
	if len(credential) != 64 {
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
	n, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	return s.applyReportedPorts(ctx, n, beat)
}

func (s *Service) applyReportedPorts(ctx context.Context, n Node, beat Heartbeat) error {
	if len(beat.Ports) == 0 {
		return nil
	}
	selected := map[string]bool{}
	for _, item := range n.Protocols {
		selected[item] = true
	}
	var ovpn, wg, ac, acUDP *int
	if selected["openvpn"] && validPort(beat.Ports["openvpn"]) {
		value := beat.Ports["openvpn"]
		ovpn = &value
	}
	if selected["wireguard"] && validPort(beat.Ports["wireguard"]) {
		value := beat.Ports["wireguard"]
		wg = &value
	}
	if selected["anyconnect"] && validPort(beat.Ports["anyconnect"]) {
		value := beat.Ports["anyconnect"]
		ac = &value
	}
	if selected["anyconnect"] && validPort(beat.Ports["anyconnect_udp"]) {
		value := beat.Ports["anyconnect_udp"]
		acUDP = &value
	}
	var ovpnTCP *int
	if beat.Ports["openvpn_tcp"] > 0 {
		value := beat.Ports["openvpn_tcp"]
		ovpnTCP = &value
	}
	transport := n.OpenVPNTransport
	if beat.Transport == "udp" || beat.Transport == "tcp" || beat.Transport == "both" {
		transport = beat.Transport
	}
	return s.UpdatePorts(ctx, n.ID, ovpn, ovpnTCP, transport, wg, ac, acUDP)
}

func portMap(n Node) map[string]int {
	out := map[string]int{}
	if n.OpenVPNPort != nil {
		out["openvpn"] = *n.OpenVPNPort
	}
	if n.OpenVPNTCPPort != nil {
		out["openvpn_tcp"] = *n.OpenVPNTCPPort
	}
	if n.WireGuardPort != nil {
		out["wireguard"] = *n.WireGuardPort
	}
	if n.AnyConnectPort != nil {
		out["anyconnect"] = *n.AnyConnectPort
	}
	if n.AnyConnectUDP != nil {
		out["anyconnect_udp"] = *n.AnyConnectUDP
	}
	return out
}

func (s *Service) UpdateAddress(ctx context.Context, id int64, address string) error {
	address = strings.TrimSpace(address)
	if address == "" || len(address) > 255 || strings.ContainsAny(address, " \n\r\t") {
		return ErrInvalid
	}
	tag, err := s.pool.Exec(ctx, `UPDATE remote_nodes SET address=$2, updated_at=clock_timestamp() WHERE id=$1`, id, address)
	if err != nil {
		return ErrStorage
	}
	if tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Service) AssignUser(ctx context.Context, nodeID int64, username string) error {
	username = strings.TrimSpace(username)
	if username == "" || len(username) > 96 {
		return ErrInvalid
	}
	if _, err := s.Get(ctx, nodeID); err != nil {
		return err
	}
	var userID int64
	err := s.pool.QueryRow(ctx, `SELECT id FROM user_accounts WHERE username=$1 AND NOT deleted`, username).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return ErrStorage
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var revision int64
		if err := tx.QueryRow(ctx, `UPDATE remote_nodes SET desired_revision=desired_revision+1, sync_error=NULL, updated_at=clock_timestamp() WHERE id=$1 RETURNING desired_revision`, nodeID).Scan(&revision); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO remote_assignments(node_id,user_id,username,revision) VALUES($1,$2,$3,$4)
ON CONFLICT (node_id, user_id) DO UPDATE SET revision=EXCLUDED.revision, username=EXCLUDED.username`, nodeID, userID, username, revision)
		return err
	})
	if err != nil {
		return ErrStorage
	}
	return nil
}

func (s *Service) detachJob(ctx context.Context, jobID string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE node_jobs SET node_id=NULL, updated_at=clock_timestamp() WHERE id=$1 AND status='running'`, jobID)
	if err != nil || tag.RowsAffected() != 1 {
		return ErrStorage
	}
	return nil
}

func (s *Service) deleteNode(ctx context.Context, id int64) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE node_jobs SET status='cancelled', error='node removed', updated_at=clock_timestamp() WHERE node_id=$1 AND status='running'`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM remote_nodes WHERE id=$1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM session_seats WHERE node_id=$1`, id); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `WITH target AS (
  SELECT node_id FROM user_locations WHERE id=$1 AND NOT is_main
), gone AS (
  DELETE FROM user_assignments
  WHERE node_id=(SELECT node_id FROM target)
  RETURNING resource_id
), closed AS (
  UPDATE user_accounts u SET active=false, revision=revision+1, updated_at=clock_timestamp()
  WHERE u.resource_id IN (SELECT resource_id FROM gone)
  AND NOT u.deleted AND u.active
  AND NOT EXISTS (
    SELECT 1 FROM user_assignments g
    WHERE g.resource_id=u.resource_id AND g.desired
    AND g.node_id IS DISTINCT FROM (SELECT node_id FROM target)
  )
  RETURNING u.resource_id
)
SELECT resource_id::text FROM closed`, id)
		if err != nil {
			return err
		}
		var closed []string
		for rows.Next() {
			var resource string
			if err = rows.Scan(&resource); err != nil {
				rows.Close()
				return err
			}
			closed = append(closed, resource)
		}
		if err = rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if len(closed) > 0 {
			if _, err = tx.Exec(ctx, `UPDATE wireguard_user_policy_intents p SET account_revision=u.revision FROM user_accounts u WHERE p.user_id=u.resource_id AND u.resource_id=ANY($1::uuid[])`, closed); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `DELETE FROM user_locations WHERE id=$1 AND NOT is_main`, id)
		return err
	})
}
