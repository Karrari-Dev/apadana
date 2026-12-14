//go:build linux

package panelapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sys/unix"
)

var managedExpectedStages = []string{
	"managed_roles_empty_admission_and_real_http_setup",
	"managed_two_way_speed_10MiB_with_exact_native_accounting",
	"managed_fixed_expiry_closes_existing_peer",
	"managed_first_use_once_from_positive_native_bytes",
	"managed_native_quota_cutoff",
	"managed_policy_and_accounting_survive_api_eof",
	"joined_managed_product_shutdown",
}

type managedStageLog struct{ apiStageLog }

func (s *managedStageLog) finish() {
	seen := map[string]bool{}
	for i := range s.stages {
		seen[s.stages[i].Name] = true
		if s.stages[i].Status == "RUNNING" {
			s.stages[i].Status = "FAIL"
			s.stages[i].Finished = time.Now().UTC().Format(time.RFC3339Nano)
		}
	}
	for _, name := range managedExpectedStages {
		if !seen[name] {
			s.stages = append(s.stages, apiStage{Name: name, Status: "NOT_RUN"})
		}
	}
	raw, e := json.Marshal(map[string]any{"scope": "same-product-managed-WireGuard-policy", "product_sha256": s.productSHA, "version": "1.0.0", "stages": s.stages, "failed": s.t.Failed(), "not_covered": []string{"other protocols", "internet routing/NAT", "capacity/performance SLA", "full1-day elapsed first-use expiry", "installer/systemd/reboot", "global device/connection admission"}})
	if e != nil || os.WriteFile(s.path, raw, 0600) != nil {
		s.t.Error("cannot persist private managed product stage receipt")
	}
}

type managedFixture struct {
	t                                                               *testing.T
	ctx                                                             context.Context
	f                                                               apiNativeFixture
	fixture, private, dir, apiDir, rootDir                          string
	binary, apiConfig, rootConfig, policyDir, journalDir, namespace string
	uid, gid                                                        uint32
	pool                                                            *pgxpool.Pool
	wg                                                              *postgres.WireGuardStore
	driver                                                          *wgnative.Driver
	browser                                                         *apiBrowser
	children                                                        []*apiProcess
	api, root                                                       *apiProcess
}

func setupManagedFixture(t *testing.T, ctx context.Context, stages *managedStageLog) *managedFixture {
	t.Helper()
	f, fixture, private, uid, gid := apiFixtureGuard(t)
	m := &managedFixture{t: t, ctx: ctx, f: f, fixture: fixture, private: private, uid: uid, gid: gid}
	dir, e := os.MkdirTemp("/run", "apd-mgd-")
	if e != nil || os.Chmod(dir, 0755) != nil {
		t.Fatal("cannot create short isolated managed fixture")
	}
	m.dir = dir
	t.Cleanup(func() {
		for _, child := range m.children {
			if !child.joined.Load() {
				t.Error("managed fixture preserved because child exit is unconfirmed")
				return
			}
		}
		if filepath.Dir(dir) != "/run" || !strings.HasPrefix(filepath.Base(dir), "apd-mgd-") {
			t.Error("unsafe managed cleanup path")
			return
		}
		if os.RemoveAll(dir) != nil {
			t.Error("managed owned fixture cleanup failed")
		}
	})
	apiDir, rootDir := filepath.Join(dir, "api"), filepath.Join(dir, "root")
	for _, d := range []string{apiDir, rootDir} {
		if os.Mkdir(d, 0700) != nil {
			t.Fatal("cannot create managed role directories")
		}
	}
	if os.Chown(apiDir, int(uid), int(gid)) != nil {
		t.Fatal("cannot own nonroot managed role directory")
	}
	var binary, apiConfig, rootConfig, namespace, policyDir string
	var pool *pgxpool.Pool
	var driver *wgnative.Driver
	var wg *postgres.WireGuardStore
	var browser *apiBrowser
	binary, stages.productSHA = apiCopyProduct(t, fixture, dir)
	pool = apiFixturePool(t, ctx, fixture)
	var err error
	driver, err = wgnative.New()
	if err != nil {
		t.Fatal("native fixture driver unavailable")
	}
	rows, err := driver.ReadCounters(ctx, f.Interface)
	if err != nil || len(rows) != 0 {
		t.Fatal("dedicated actual native interface must initially be peer-empty")
	}
	wg, err = postgres.NewWireGuardStore(pool)
	if err != nil {
		t.Fatal("cannot construct fixture metadata store")
	}
	us, err := users.NewStore(pool)
	if err != nil {
		t.Fatal("cannot construct fixture location store")
	}
	if pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := us.RegisterLocationTx(ctx, tx, users.Location{ID: 1, NodeID: testNode, Name: "Synthetic main node", Main: true}); err != nil {
			return err
		}
		return wg.RegisterInterfaceTx(ctx, tx, postgres.WGInterface{ID: testInterface, NodeID: testNode, Pool: f.Pool, ServerAddress: f.ServerAddress, PublicKey: f.Interface.PublicKey, Endpoint: "192.0.2.1:51900", DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}})
	}) != nil {
		t.Fatal("synthetic domain metadata setup failed")
	}
	cert, key, roots := apiTLS(t, apiDir, uid, gid)
	var protocol [32]byte
	if _, err := rand.Read(protocol[:]); err != nil {
		t.Fatal("cannot generate synthetic protocol encryption key")
	}
	defer clear(protocol[:])
	protocolID := apiUUID(t)
	protocolFile := filepath.Join(apiDir, "protocol.json")
	apiJSONFile(t, protocolFile, map[string]any{"format_version": 1, "active_key_id": protocolID, "keys": []map[string]string{{"id": protocolID, "key_base64": base64.StdEncoding.EncodeToString(protocol[:])}}}, uid, gid)
	runtimeDir, journalDir := filepath.Join(apiDir, "runtime"), filepath.Join(rootDir, "journal")
	if os.Mkdir(runtimeDir, 0700) != nil || os.Chown(runtimeDir, int(uid), int(gid)) != nil || os.Mkdir(journalDir, 0700) != nil {
		t.Fatal("cannot create private role state directories")
	}
	port, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal("cannot choose isolated API port")
	}
	listen := port.Addr().String()
	_ = port.Close()
	origin := "https://" + listen
	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, MaxConnsPerHost: 4, DisableKeepAlives: false}
	t.Cleanup(transport.CloseIdleConnections)
	browser = &apiBrowser{t: t, ctx: ctx, origin: origin, client: &http.Client{Transport: transport, Jar: jar, Timeout: 22 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	socket := filepath.Join(dir, "node.sock")
	namespace = apiUUID(t)
	policyDir = filepath.Join(rootDir, "policies")
	if os.Mkdir(policyDir, 0700) != nil || os.Mkdir(filepath.Join(policyDir, testInterface), 0700) != nil {
		t.Fatal("cannot prepare private managed policy directories")
	}
	apiConfig = filepath.Join(apiDir, "config.json")
	rootConfig = filepath.Join(rootDir, "config.json")
	apiJSONFile(t, apiConfig, map[string]any{"schema_version": 2, "node_id": testNode, "interface_id": testInterface, "origin": origin, "listen_address": listen, "tls_certificate_file": cert, "tls_private_key_file": key, "postgres": map[string]any{"socket_directory": "/run/postgresql", "database": os.Getenv("APADANA_PANEL_API_EXPECTED_DATABASE"), "user": "apd_go_lab", "max_conns": 8}, "local_node_socket": socket, "runtime_directory": runtimeDir, "secret_keyring_file": protocolFile}, uid, gid)
	apiJSONFile(t, rootConfig, map[string]any{"schema_version": 2, "node_id": testNode, "api_uid": uid, "api_gid": gid, "socket_path": socket, "journal_directory": journalDir, "namespace_id": namespace, "policy_directory": policyDir, "interfaces": []map[string]string{{"id": testInterface, "name": f.Interface.Name, "public_key": base64.StdEncoding.EncodeToString(f.Interface.PublicKey[:]), "pool": f.Pool.String(), "server_address": f.ServerAddress.String()}}}, 0, 0)
	m.binary, m.apiConfig, m.rootConfig, m.namespace, m.policyDir = binary, apiConfig, rootConfig, namespace, policyDir
	m.pool, m.wg, m.driver, m.browser = pool, wg, driver, browser
	m.apiDir, m.rootDir, m.journalDir = apiDir, rootDir, filepath.Join(rootDir, "journal")
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		public := base64.StdEncoding.EncodeToString(f.Interface.PublicKey[:])
		for _, args := range [][]string{{"/usr/bin/wg", "set", "apdtc0", "peer", public, "remove"}, {"/usr/bin/wg", "set", "apdtc0", "private-key", filepath.Join(private, "client.key"), "peer", public, "preshared-key", filepath.Join(private, "peer.psk"), "endpoint", "192.0.2.1:51900", "allowed-ips", "10.41.0.1/32", "persistent-keepalive", "0"}, {"/usr/sbin/ip", "address", "flush", "dev", "apdtc0"}, {"/usr/sbin/ip", "address", "add", "10.41.0.2/24", "dev", "apdtc0"}} {
			cmd := exec.CommandContext(cleanup, "/usr/sbin/ip", append([]string{"netns", "exec", "apdgo-client"}, args...)...)
			cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
			if cmd.Run() != nil {
				t.Error("managed synthetic client restoration failed")
				return
			}
		}
	})
	return m
}
func (m *managedFixture) start(role string) *apiProcess {
	config, home, uid, gid := m.apiConfig, m.apiDir, m.uid, m.gid
	if role == "local-node" {
		config, home, uid, gid = m.rootConfig, m.rootDir, 0, 0
	}
	child := apiStartProduct(m.t, m.ctx, m.binary, role, config, filepath.Join(m.private, fmt.Sprintf("managed-product-%s-%d.log", role, len(m.children))), home, uid, gid)
	m.children = append(m.children, child)
	if role == "serve" {
		m.api = child
	} else {
		m.root = child
	}
	return child
}
func (m *managedFixture) ready() {
	apiPoll(m.t, m.ctx, 20*time.Second, "managed HTTPS readiness", func() bool {
		req, _ := http.NewRequestWithContext(m.ctx, "GET", m.browser.origin+"/api/v1/auth/status", nil)
		resp, e := m.browser.client.Do(req)
		if e != nil {
			return false
		}
		defer resp.Body.Close()
		return resp.StatusCode == 200
	})
}
func (m *managedFixture) login(setup bool) {
	var auth struct {
		CSRF string `json:"csrf_token"`
	}
	credentials := map[string]string{"username": "NativeApiAdmin", "password": "Synthetic-Native-API-Passphrase-827!"}
	method, status := "/api/v1/auth/login", 200
	if setup {
		method, status = "/api/v1/auth/setup", 201
		credentials["token"] = apiSeedSetup(m.t, m.ctx, m.pool)
	}
	m.browser.request("POST", method, credentials, "", 0, status, &auth)
	if auth.CSRF == "" {
		m.t.Fatal("managed real auth returned no CSRF")
	}
	m.browser.csrf = auth.CSRF
}

type managedUser struct {
	apiUserResult
	resource, peer string
	placement      postgres.WGPlacement
	client         wireguard.ClientConfig
}

func (m *managedFixture) create(name string, extra map[string]any) *managedUser {
	m.t.Helper()
	body := map[string]any{"username": name, "node_ids": []int64{1}, "wireguard_enabled": true, "openvpn_enabled": false, "anyconnect_enabled": false, "l2tp_ipsec_enabled": false, "connection_limit_mode": "unlimited", "expiry_type": "none", "is_active": true}
	for k, v := range extra {
		body[k] = v
	}
	u := &managedUser{}
	m.browser.request("POST", "/api/v1/users", body, apiUUID(m.t), 0, 201, &u.apiUserResult)
	if u.ID < 1 || !u.Accepted {
		m.t.Fatal("managed user create was not durably accepted")
	}
	if m.pool.QueryRow(m.ctx, `SELECT u.resource_id::text,b.peer_resource_id::text FROM user_accounts u JOIN user_wireguard_bindings b ON b.user_resource_id=u.resource_id WHERE u.id=$1 AND b.node_id=$2 AND b.is_current`, u.ID, testNode).Scan(&u.resource, &u.peer) != nil {
		m.t.Fatal("managed peer lineage missing")
	}
	apiPoll(m.t, m.ctx, 25*time.Second, "managed native applied placement", func() bool {
		v, e := m.wg.Get(m.ctx, testNode, u.peer)
		if e != nil || v.State != "active" {
			return false
		}
		rows, e := m.driver.ReadCounters(m.ctx, m.f.Interface)
		if e != nil || len(rows) != 1 || rows[0].PublicKey != v.PublicKey {
			return false
		}
		u.placement = v
		return true
	})
	var state string
	var complete bool
	if m.pool.QueryRow(m.ctx, `SELECT state,completed_lease_token IS NOT NULL AND finished_at IS NOT NULL FROM sync_commands WHERE id=$1`, u.placement.Command.ID).Scan(&state, &complete) != nil || state != "applied" || !complete {
		m.t.Fatal("managed native effect lacks real central ACK")
	}
	u.client = apiExport(m.t, m.browser, u.ID, u.placement, m.f)
	m.t.Cleanup(u.client.Keys.Clear)
	return u
}
func (m *managedFixture) configure(u *managedUser) {
	apiConfigureClient(m.t, m.ctx, m.private, u.client)
}
func (m *managedFixture) remove(u *managedUser) {
	m.browser.request("DELETE", fmt.Sprintf("/api/v1/users/%d", u.ID), nil, apiUUID(m.t), u.Revision, 202, nil)
	apiPoll(m.t, m.ctx, 25*time.Second, "managed retirement and native absence", func() bool {
		p, e := m.wg.Get(m.ctx, testNode, u.peer)
		if e != nil || p.State != "retired" {
			return false
		}
		rows, e := m.driver.ReadCounters(m.ctx, m.f.Interface)
		return e == nil && len(rows) == 0
	})
	apiPoll(m.t, m.ctx, 12*time.Second, "managed terminal accounting", func() bool {
		var terminal bool
		return m.pool.QueryRow(m.ctx, `SELECT terminal FROM accounting_lifetimes WHERE lifetime=$1`, u.placement.Command.ID).Scan(&terminal) == nil && terminal
	})
}
func (m *managedFixture) peerPresent(u *managedUser) {
	if m.root == nil || m.root.joined.Load() {
		m.t.Fatal("managed root role exited instead of enforcing policy")
	}
	rows, e := m.driver.ReadCounters(m.ctx, m.f.Interface)
	if e != nil || len(rows) != 1 || rows[0].PublicKey != u.placement.PublicKey {
		m.t.Fatal("policy denial removed/replaced native peer")
	}
}
func (m *managedFixture) local(u *managedUser) (first, up, down, seq int64) {
	m.t.Helper()
	path := filepath.Join(m.journalDir, "journal.sqlite")
	uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(1000)"}
	db, e := sql.Open("sqlite", uri.String())
	if e != nil {
		m.t.Fatal("managed private journal read unavailable")
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(m.ctx, 2*time.Second)
	defer cancel()
	if db.QueryRowContext(ctx, `SELECT m.first_observed,t.upload_bytes,t.download_bytes,c.latest_sequence FROM policy_user_meters m JOIN observed_user_totals t USING(user_id) JOIN counter_spool c ON c.user_id=m.user_id AND c.lifetime=? WHERE m.user_id=?`, u.placement.Command.ID, u.resource).Scan(&first, &up, &down, &seq) != nil {
		m.t.Fatal("managed policy/counter snapshot unavailable")
	}
	return
}

func (m *managedFixture) firstEvidence(u *managedUser) (wgpolicy.FirstUseEvidence, [32]byte, bool, bool) {
	m.t.Helper()
	uri := url.URL{Scheme: "file", Path: filepath.Join(m.journalDir, "journal.sqlite"), RawQuery: "mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(1000)"}
	db, e := sql.Open("sqlite", uri.String())
	if e != nil {
		m.t.Fatal("managed first-use evidence read unavailable")
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(m.ctx, 2*time.Second)
	defer cancel()
	var raw, stored []byte
	var acked bool
	e = db.QueryRowContext(ctx, `SELECT e.canonical_evidence,e.digest,EXISTS(SELECT 1 FROM first_use_acknowledged a WHERE a.digest=e.digest) FROM first_use_evidence e WHERE e.user_id=?`, u.resource).Scan(&raw, &stored, &acked)
	defer clear(raw)
	defer clear(stored)
	if e == sql.ErrNoRows {
		return wgpolicy.FirstUseEvidence{}, [32]byte{}, false, false
	}
	if e != nil {
		m.t.Fatal("managed durable first-use evidence unavailable")
	}
	fact, e := wgpolicy.DecodeFirstUse(raw)
	canonical, digest, e2 := wgpolicy.CanonicalFirstUse(fact)
	defer clear(canonical)
	if e != nil || e2 != nil || !bytes.Equal(canonical, raw) || !bytes.Equal(stored, digest[:]) || fact.NodeID != testNode || fact.UserID != u.resource || fact.ResourceID != u.peer || fact.Lifetime != u.placement.Command.ID || fact.CommandID != u.placement.Command.ID || fact.Generation != u.placement.Generation {
		m.t.Fatal("managed first-use event lacks exact original command/sample binding")
	}
	return fact, digest, acked, true
}

func (m *managedFixture) centralFirst(u *managedUser) (string, int64) {
	m.t.Helper()
	var epoch string
	var first int64
	if m.pool.QueryRow(m.ctx, `SELECT meter_epoch::text,first_observed_unix FROM wireguard_user_meters WHERE user_id=$1`, u.resource).Scan(&epoch, &first) != nil || !command.ValidID(epoch) {
		m.t.Fatal("managed central first-use meter unavailable")
	}
	return epoch, first
}

func (m *managedFixture) firstDelivered(u *managedUser, want int64, prior [32]byte) [32]byte {
	m.t.Helper()
	var result [32]byte
	apiPoll(m.t, m.ctx, 15*time.Second, "exact ROOT first-use committed centrally before immutable event ACK", func() bool {
		epoch, first := m.centralFirst(u)
		fact, digest, acked, found := m.firstEvidence(u)
		if !found || !acked || fact.ObservedUnix != want || epoch != fact.MeterEpoch || first != want || prior != ([32]byte{}) && digest != prior {
			return false
		}
		result = digest
		return true
	})
	return result
}
func (m *managedFixture) accounting(u *managedUser) {
	apiPoll(m.t, m.ctx, 12*time.Second, "managed exact native/local/central cumulative sample", func() bool {
		rows, e := m.driver.ReadCounters(m.ctx, m.f.Interface)
		if e != nil || len(rows) != 1 || rows[0].PublicKey != u.placement.PublicKey {
			return false
		}
		var up, down int64
		var terminal bool
		if m.pool.QueryRow(m.ctx, `SELECT upload_bytes,download_bytes,terminal FROM accounting_lifetimes WHERE lifetime=$1 AND user_id=$2`, u.placement.Command.ID, u.resource).Scan(&up, &down, &terminal) != nil {
			return false
		}
		return !terminal && up >= 0 && down >= 0 && uint64(up) == rows[0].ReceiveBytes && uint64(down) == rows[0].TransmitBytes
	})
	var up, down, totalUp, totalDown int64
	if m.pool.QueryRow(m.ctx, `SELECT t.upload_bytes,t.download_bytes,l.upload_bytes-l.baseline_upload_bytes,l.download_bytes-l.baseline_download_bytes FROM accounting_user_totals t JOIN accounting_lifetimes l ON l.user_id=t.user_id WHERE l.lifetime=$1`, u.placement.Command.ID).Scan(&totalUp, &totalDown, &up, &down) != nil || up != totalUp || down != totalDown {
		m.t.Fatal("managed accounting lost/doubled actual observed deltas")
	}
}

type managedCapture struct {
	raw   []byte
	limit int
}

func (w *managedCapture) Write(p []byte) (int, error) {
	if len(w.raw)+len(p) > w.limit {
		return 0, io.ErrShortBuffer
	}
	w.raw = append(w.raw, p...)
	return len(p), nil
}
func (m *managedFixture) tool(tool string, args ...string) []byte {
	m.t.Helper()
	ctx, cancel := context.WithTimeout(m.ctx, 3*time.Second)
	defer cancel()
	if tool != "/usr/sbin/nft" && tool != "/usr/sbin/tc" && tool != "/usr/sbin/ip" {
		m.t.Fatal("unexpected read-only native inspector")
	}
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	cmd.WaitDelay = 500 * time.Millisecond
	out := &managedCapture{limit: 4 << 20}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	if cmd.Run() != nil {
		m.t.Fatal("managed read-only kernel inspection failed")
	}
	return out.raw
}

type managedKernel struct {
	admitted          map[netip.Addr]int64
	watch             map[string]int64
	table, ifb, owner string
}

func (m *managedFixture) kernel() managedKernel {
	sum := sha256.Sum256([]byte(testNode + "/" + m.namespace + "/" + testInterface))
	table, ifb := fmt.Sprintf("apd_%x", sum[:8]), fmt.Sprintf("apdi%x", sum[:5])
	ownerRaw, e := privateFile(filepath.Join(m.policyDir, testInterface, testInterface+".kernel", "owner.json"), 4096)
	if e != nil {
		m.t.Fatal("managed ownership marker missing")
	}
	defer clear(ownerRaw)
	var owner struct{ Owner string }
	if json.Unmarshal(ownerRaw, &owner) != nil || !command.ValidID(owner.Owner) {
		m.t.Fatal("managed owner marker invalid")
	}
	raw := m.tool("/usr/sbin/nft", "-j", "-y", "list", "table", "inet", table)
	defer clear(raw)
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		m.t.Fatal("managed NFT metadata invalid")
	}
	k := managedKernel{admitted: map[netip.Addr]int64{}, watch: map[string]int64{}, table: table, ifb: ifb, owner: owner.Owner}
	tables, sets, rules, chains := 0, 0, 0, 0
	for _, entry := range doc.Nftables {
		for kind, v := range entry {
			var value map[string]any
			d := json.NewDecoder(bytes.NewReader(v))
			d.UseNumber()
			if d.Decode(&value) != nil {
				m.t.Fatal("invalid managed NFT object")
			}
			switch kind {
			case "metainfo":
			case "table":
				if value["family"] != "inet" || value["name"] != table || value["comment"] != "apadana:"+owner.Owner {
					m.t.Fatal("managed NFT is not product-owned")
				}
				tables++
			case "set":
				if value["family"] != "inet" || value["table"] != table {
					m.t.Fatal("foreign NFT admission set")
				}
				sets++
				list, _ := value["elem"].([]any)
				if element, ok := value["elem"]; ok && list == nil {
					list = []any{element}
				}
				for _, element := range list {
					val, ttl := managedElement(m.t, element)
					if value["name"] == "admitted" {
						a, e := netip.ParseAddr(val)
						if e != nil || !m.f.Pool.Contains(a) {
							m.t.Fatal("unowned managed admission address")
						}
						k.admitted[a] = ttl
					} else if value["name"] == "watchdog" {
						if val != m.f.Interface.Name && val != ifb {
							m.t.Fatal("unowned managed watchdog")
						}
						k.watch[val] = ttl
					} else {
						m.t.Fatal("unknown managed NFT set")
					}
				}
			case "chain":
				chains++
			case "rule":
				rules++
			default:
				m.t.Fatal("unexpected object in managed NFT table")
			}
		}
	}
	if tables != 1 || sets != 2 || chains != 5 || rules != 10 {
		m.t.Fatal("incomplete managed NFT gate")
	}
	return k
}
func managedElement(t *testing.T, v any) (string, int64) {
	t.Helper()
	if s, ok := v.(string); ok {
		return s, -1
	}
	outer, ok := v.(map[string]any)
	if !ok {
		t.Fatal("invalid managed set element")
	}
	entry, ok := outer["elem"].(map[string]any)
	if !ok {
		t.Fatal("invalid managed timed element")
	}
	s, ok := entry["val"].(string)
	if !ok {
		t.Fatal("invalid managed element address")
	}
	n, ok := entry["expires"].(json.Number)
	if !ok {
		n, ok = entry["timeout"].(json.Number)
	}
	if !ok {
		t.Fatal("missing managed element TTL")
	}
	ttl, e := n.Int64()
	if e != nil || ttl < 0 {
		t.Fatal("invalid managed element TTL")
	}
	return s, ttl
}
func (k managedKernel) live() bool {
	for _, ttl := range k.watch {
		if ttl <= 0 {
			return false
		}
	}
	return len(k.watch) == 2
}
func (k managedKernel) closed() bool {

	return len(k.watch) == 0
}
func TestManagedKernelClosedPredicate(t *testing.T) {
	for _, tc := range []struct {
		name  string
		watch map[string]int64
		want  bool
	}{
		{"empty", map[string]int64{}, true},
		{"present-zero", map[string]int64{"wg": 0, "ifb": 0}, false},
		{"present-positive", map[string]int64{"wg": 2, "ifb": 2}, false},
		{"partial-zero", map[string]int64{"wg": 0}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if (managedKernel{watch: tc.watch}).closed() != tc.want {
				t.Fatal("present watchdog member was confused with closure")
			}
		})
	}
}
func (m *managedFixture) admission(u *managedUser, want bool) {
	apiPoll(m.t, m.ctx, 12*time.Second, "managed exact account admission", func() bool { k := m.kernel(); _, ok := k.admitted[u.client.AddressIPv4.Addr()]; return ok == want })
}
func (m *managedFixture) speed(u *managedUser, kbps int64) {
	k := m.kernel()
	a, b := u.client.AddressIPv4.Addr().As4(), m.f.Pool.Addr().As4()
	host := int(a[2]) - int(b[2])
	host = host*256 + int(a[3]) - int(b[3])
	if host < 1 || host >= 65535 || kbps < 1 || kbps > 100000000 {
		m.t.Fatal("invalid managed speed assertion target")
	}
	handle := uint32(0x10000 | host)
	for _, dev := range []string{m.f.Interface.Name, k.ifb} {
		var link []map[string]any
		if dev == k.ifb {
			if json.Unmarshal(m.tool("/usr/sbin/ip", "-j", "-d", "link", "show", "dev", dev), &link) != nil || len(link) != 1 || link[0]["ifalias"] != "apadana:"+k.owner {
				m.t.Fatal("upload IFB is not actual product-owned interface")
			}
		}
		classes, err := managedReadTCClasses(m.ctx, dev)
		if err != nil {
			m.t.Fatalf("invalid actual TC class inventory on %s: %v", dev, err)
		}
		found := false
		for _, class := range classes {
			if class.handle != handle {
				continue
			}
			if class.parent != ^uint32(0) || class.rate != uint64(kbps)*125 || class.ceil != class.rate {
				m.t.Fatal("actual two-way speed class mismatch")
			}
			found = true
		}
		if !found {
			m.t.Fatal("actual managed speed class missing")
		}
	}
}

type managedTCClass struct {
	handle, parent uint32
	rate, ceil     uint64
}

type managedTCAttr struct {
	kind uint16
	data []byte
}

func managedTCAttrs(raw []byte, maximum int) ([]managedTCAttr, error) {
	var out []managedTCAttr
	for len(raw) != 0 {
		if len(raw) < 4 || len(out) >= maximum {
			return nil, fmt.Errorf("invalid managed TC attributes")
		}
		n := int(binary.NativeEndian.Uint16(raw))
		kind := binary.NativeEndian.Uint16(raw[2:])
		if n < 4 || n > len(raw) || kind&0x4000 != 0 || (n+3)&^3 > len(raw) {
			return nil, fmt.Errorf("invalid managed TC attribute envelope")
		}
		for _, b := range raw[n : (n+3)&^3] {
			if b != 0 {
				return nil, fmt.Errorf("nonzero managed TC padding")
			}
		}
		out = append(out, managedTCAttr{kind & 0x3fff, raw[4:n]})
		raw = raw[(n+3)&^3:]
	}
	return out, nil
}

func managedDecodeTCClass(raw []byte, index int) (managedTCClass, error) {
	var c managedTCClass
	bad := func() (managedTCClass, error) {
		return managedTCClass{}, fmt.Errorf("invalid managed kernel HTB class")
	}
	if len(raw) < 20 || raw[0] != unix.AF_UNSPEC || raw[1] != 0 || binary.NativeEndian.Uint16(raw[2:]) != 0 || binary.NativeEndian.Uint32(raw[4:]) != uint32(index) {
		return bad()
	}
	c.handle, c.parent = binary.NativeEndian.Uint32(raw[8:]), binary.NativeEndian.Uint32(raw[12:])
	if c.handle>>16 != 1 || c.handle&65535 == 0 || c.handle&65535 == 65535 || c.parent != ^uint32(0) {
		return bad()
	}
	outer, err := managedTCAttrs(raw[20:], 32)
	if err != nil {
		return bad()
	}
	var kind, options []byte
	seen := map[uint16]bool{}
	for _, a := range outer {
		if a.kind == 9 && len(a.data) == 0 {
			continue
		}
		if seen[a.kind] {
			return bad()
		}
		seen[a.kind] = true
		switch a.kind {
		case 1:
			kind = a.data
		case 2:
			options = a.data
		case 3, 4, 5, 6, 7:
			if len(a.data) > 16384 {
				return bad()
			}
		case 12:
			if len(a.data) != 1 || a.data[0] != 0 {
				return bad()
			}
		default:
			return bad()
		}
	}
	if string(kind) != "htb\x00" || len(options) == 0 {
		return bad()
	}
	attrs, err := managedTCAttrs(options, 10)
	if err != nil {
		return bad()
	}
	var parameters, rate64, ceil64 []byte
	seen = map[uint16]bool{}
	for _, a := range attrs {
		if a.kind == 8 && len(a.data) == 0 {
			continue
		}
		if seen[a.kind] {
			return bad()
		}
		seen[a.kind] = true
		switch a.kind {
		case 1:
			parameters = a.data
		case 6:
			rate64 = a.data
		case 7:
			ceil64 = a.data
		default:
			return bad()
		}
	}
	if len(parameters) != 44 || rate64 != nil && len(rate64) != 8 || ceil64 != nil && len(ceil64) != 8 {
		return bad()
	}
	c.rate, c.ceil = uint64(binary.NativeEndian.Uint32(parameters[8:])), uint64(binary.NativeEndian.Uint32(parameters[20:]))
	if rate64 != nil {
		if c.rate != uint64(^uint32(0)) || binary.NativeEndian.Uint64(rate64) < 1<<32 {
			return bad()
		}
		c.rate = binary.NativeEndian.Uint64(rate64)
	}
	if ceil64 != nil {
		if c.ceil != uint64(^uint32(0)) || binary.NativeEndian.Uint64(ceil64) < 1<<32 {
			return bad()
		}
		c.ceil = binary.NativeEndian.Uint64(ceil64)
	}
	if c.rate == 0 || c.ceil < c.rate {
		return bad()
	}
	return c, nil
}

func managedTCMessages(raw []byte) ([]syscall.NetlinkMessage, error) {
	messages, err := syscall.ParseNetlinkMessage(raw)
	if err != nil || len(messages) == 0 {
		return nil, fmt.Errorf("managed TC messages invalid")
	}
	consumed := 0
	for _, m := range messages {
		n := int(m.Header.Len)
		aligned := (n + 3) &^ 3
		if n < 16 || consumed+aligned > len(raw) {
			return nil, fmt.Errorf("managed TC message alignment invalid")
		}
		for _, b := range raw[consumed+n : consumed+aligned] {
			if b != 0 {
				return nil, fmt.Errorf("managed TC message padding invalid")
			}
		}
		consumed += aligned
	}

	if consumed != len(raw) {
		return nil, fmt.Errorf("managed TC trailing fragment")
	}
	return messages, nil
}

func managedReadTCClasses(ctx context.Context, dev string) ([]managedTCClass, error) {
	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	before, err := net.InterfaceByName(dev)
	ns, nsErr := os.Stat("/proc/self/ns/net")
	if err != nil || nsErr != nil || before.Index < 1 || int64(before.Index) > 2147483647 {
		return nil, fmt.Errorf("managed TC interface identity unavailable")
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("managed TC socket unavailable")
	}
	defer unix.Close(fd)
	if unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) != nil {
		return nil, fmt.Errorf("managed TC socket bind failed")
	}
	address, err := unix.Getsockname(fd)
	port, ok := address.(*unix.SockaddrNetlink)
	if err != nil || !ok || port.Pid == 0 || port.Groups != 0 {
		return nil, fmt.Errorf("managed TC socket identity invalid")
	}
	var nonce [4]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("managed TC request identity unavailable")
	}
	seq := binary.NativeEndian.Uint32(nonce[:]) | 1
	request := make([]byte, 36)
	binary.NativeEndian.PutUint32(request, 36)
	binary.NativeEndian.PutUint16(request[4:], unix.RTM_GETTCLASS)
	binary.NativeEndian.PutUint16(request[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(request[8:], seq)
	binary.NativeEndian.PutUint32(request[12:], port.Pid)
	binary.NativeEndian.PutUint32(request[20:], uint32(before.Index))
	binary.NativeEndian.PutUint32(request[28:], 0x10000)
	if unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) != nil {
		return nil, fmt.Errorf("managed TC request failed")
	}
	buf := make([]byte, 256<<10)
	seen := map[uint32]bool{}
	var classes []managedTCClass
	total, packets := 0, 0
	for {
		if err = short.Err(); err != nil {
			return nil, err
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(poll, 20)
		if err == unix.EINTR || err == nil && n == 0 {
			continue
		}
		if err != nil || poll[0].Revents != unix.POLLIN {
			return nil, fmt.Errorf("managed TC poll failed")
		}
		n, _, flags, from, err := unix.Recvmsg(fd, buf, nil, 0)
		if err == unix.EAGAIN || err == unix.EINTR {
			continue
		}
		sender, ok := from.(*unix.SockaddrNetlink)
		if err != nil || !ok || sender.Pid != 0 || sender.Groups != 0 || n == 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
			return nil, fmt.Errorf("managed TC response envelope invalid")
		}
		total += n
		packets++
		if total > 16<<20 || packets > 1024 {
			return nil, fmt.Errorf("managed TC response exceeds bound")
		}
		messages, err := managedTCMessages(buf[:n])
		if err != nil {
			return nil, fmt.Errorf("managed TC messages invalid")
		}
		for i, message := range messages {
			h := message.Header
			if h.Seq != seq || h.Pid != port.Pid || h.Flags&unix.NLM_F_MULTI == 0 || h.Flags & ^uint16(unix.NLM_F_MULTI|unix.NLM_F_DUMP_FILTERED) != 0 {
				return nil, fmt.Errorf("managed TC multipart identity invalid")
			}
			switch h.Type {
			case unix.NLMSG_DONE:
				if i != len(messages)-1 || len(message.Data) != 0 && (len(message.Data) != 4 || binary.NativeEndian.Uint32(message.Data) != 0) {
					return nil, fmt.Errorf("managed TC incomplete dump")
				}
				after, e := net.InterfaceByName(dev)
				nsAfter, e2 := os.Stat("/proc/self/ns/net")
				if e != nil || e2 != nil || after.Index != before.Index || !os.SameFile(ns, nsAfter) {
					return nil, fmt.Errorf("managed TC interface changed")
				}
				return classes, nil
			case unix.RTM_NEWTCLASS:
				c, e := managedDecodeTCClass(message.Data, before.Index)
				if e != nil || seen[c.handle] || len(classes) >= 16384 {
					return nil, fmt.Errorf("managed TC class invalid or duplicated")
				}
				seen[c.handle] = true
				classes = append(classes, c)
			default:
				return nil, fmt.Errorf("managed TC unexpected response")
			}
		}
	}
}

func TestManagedTCObserverActualPublicFixture(t *testing.T) {

	const observed = "000000000200000002000100ffffffff0000058008000100687462003400020030000100000100000000000000a00f00000100000000000000a00f005a6202005f5f0000ea0500000000000000000000480007001400010000000000000000000000000000000000180003000000000000000000000000000000000000000000180004000000000000000000000000005a6202005f5f00002c00030000000000000000000000000000000000000000000000000000000000000000000000000000000000180004000000000000000000000000005a6202005f5f0000"
	for _, name := range []string{"actual", "wrong-parent", "foreign-index", "wrong-kind", "zero-rate", "truncated", "duplicate-kind"} {
		t.Run(name, func(t *testing.T) {
			raw, err := hex.DecodeString(observed)
			if err != nil || len(raw) != 220 {
				t.Fatal("public native fixture changed")
			}
			switch name {
			case "wrong-parent":
				binary.NativeEndian.PutUint32(raw[12:], 0x10000)
			case "foreign-index":
				binary.NativeEndian.PutUint32(raw[4:], 3)
			case "wrong-kind":
				raw[24] = 'x'
			case "zero-rate":
				binary.NativeEndian.PutUint32(raw[44:], 0)
			case "truncated":
				raw = raw[:len(raw)-1]
			case "duplicate-kind":
				raw = append(raw, raw[20:28]...)
			}
			c, err := managedDecodeTCClass(raw, 2)
			if name == "actual" {
				if err != nil || c.handle != 0x10002 || c.parent != ^uint32(0) || c.rate != 1024000 || c.ceil != c.rate {
					t.Fatal("actual kernel HTB identity/rate not observed")
				}
			} else if err == nil {
				t.Fatal("invalid independent HTB fixture accepted")
			}
		})
	}
}

type managedTraffic struct {
	Connected, Timeout                                         bool
	Error                                                      string
	ClientUpload, ClientDownload, ServerUpload, ServerDownload int64
	UploadNanos, DownloadNanos                                 int64
	UploadSHA, DownloadSHA                                     string
}

func TestPanelManagedTransferChild(t *testing.T) {
	if os.Getenv("APADANA_MANAGED_TRAFFIC_CHILD") != "1" {
		t.Skip("NOT_RUN: controlled managed tunnel child only")
	}
	target, mode := os.Getenv("APADANA_MANAGED_TRAFFIC_TARGET"), os.Getenv("APADANA_MANAGED_TRAFFIC_MODE")
	if os.Geteuid() != 0 || !regexp.MustCompile(`^10\.41\.0\.1:[0-9]{1,5}$`).MatchString(target) || (mode != "probe" && mode != "transfer") {
		t.Fatal("invalid managed tunnel child inputs")
	}
	self, e := os.Stat("/proc/self/ns/net")
	client, e2 := os.Stat("/run/netns/apdgo-client")
	if e != nil || e2 != nil || !os.SameFile(self, client) {
		t.Fatal("managed helper escaped generated client namespace")
	}
	count, e := strconv.ParseInt(os.Getenv("APADANA_MANAGED_TRAFFIC_BYTES"), 10, 64)
	if e != nil || count < 0 || count > apiTransferBytes || mode == "transfer" && count == 0 {
		t.Fatal("invalid managed payload bound")
	}
	result := managedTraffic{}
	defer func() {
		raw, e := json.Marshal(result)
		if e != nil {
			t.Fatal("cannot encode sanitized managed traffic result")
		}
		fmt.Printf("APD_MANAGED_TRAFFIC %s\n", raw)
	}()
	c, e := net.DialTimeout("tcp4", target, 1500*time.Millisecond)
	if e != nil {
		result.Error = "connect"
		if n, ok := e.(net.Error); ok {
			result.Timeout = n.Timeout()
		}
		return
	}
	result.Connected = true
	defer c.Close()
	if mode == "probe" {
		return
	}
	_ = c.SetDeadline(time.Now().Add(40 * time.Second))
	data := bytes.Repeat([]byte{0x5a}, int(count))
	defer clear(data)
	result.ClientUpload, e = io.Copy(c, bytes.NewReader(data))
	if e != nil {
		result.Error = "upload"
		return
	}
	if c.(*net.TCPConn).CloseWrite() != nil {
		result.Error = "upload-eof"
		return
	}
	ack := [1]byte{}
	if _, e = io.ReadFull(c, ack[:]); e != nil || ack[0] != 0x42 {
		result.Error = "upload-ack"
		return
	}
	start := time.Now()
	h := sha256.New()
	result.ClientDownload, e = io.Copy(h, io.LimitReader(c, count+1))
	result.DownloadNanos = time.Since(start).Nanoseconds()
	result.DownloadSHA = fmt.Sprintf("%x", h.Sum(nil))
	expected := sha256.Sum256(bytes.Repeat([]byte{0xa7}, int(count)))
	if e != nil || result.ClientDownload != count || result.DownloadSHA != fmt.Sprintf("%x", expected) {
		result.Error = "download-hash"
	}
}
func (m *managedFixture) traffic(u *managedUser, payloadBytes int64, probe bool) managedTraffic {
	m.t.Helper()
	listener, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP("10.41.0.1")})
	if e != nil {
		m.t.Fatal("cannot listen on managed isolated tunnel")
	}
	defer listener.Close()
	_ = listener.SetDeadline(time.Now().Add(45 * time.Second))
	ctx, cancel := context.WithTimeout(m.ctx, 45*time.Second)
	defer cancel()
	done := make(chan managedTraffic, 1)
	go func() {
		result := managedTraffic{}
		defer func() { done <- result }()
		c, e := listener.AcceptTCP()
		if e != nil {
			return
		}
		defer c.Close()
		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		defer stop()
		remote, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		if remote != u.client.AddressIPv4.Addr().String() {
			result.Error = "foreign-source"
			return
		}
		result.Connected = true
		if probe {
			return
		}
		_ = c.SetDeadline(time.Now().Add(42 * time.Second))
		start := time.Now()
		h := sha256.New()
		result.ServerUpload, e = io.Copy(h, io.LimitReader(c, payloadBytes+1))
		result.UploadNanos = time.Since(start).Nanoseconds()
		result.UploadSHA = fmt.Sprintf("%x", h.Sum(nil))
		if e != nil || result.ServerUpload != payloadBytes {
			result.Error = "upload-bytes"
			return
		}
		expected := sha256.Sum256(bytes.Repeat([]byte{0x5a}, int(payloadBytes)))
		if result.UploadSHA != fmt.Sprintf("%x", expected) {
			result.Error = "upload-hash"
			return
		}
		if _, e = c.Write([]byte{0x42}); e != nil {
			result.Error = "server-ack"
			return
		}
		data := bytes.Repeat([]byte{0xa7}, int(payloadBytes))
		defer clear(data)
		result.ServerDownload, e = io.Copy(c, bytes.NewReader(data))
		if e != nil || result.ServerDownload != payloadBytes {
			result.Error = "server-download"
		}
	}()
	self, e := os.Executable()
	if e != nil {
		m.t.Fatal("cannot locate managed test-only traffic helper")
	}
	mode := "transfer"
	if probe {
		mode = "probe"
	}
	cmd := exec.CommandContext(ctx, "/usr/sbin/ip", "netns", "exec", "apdgo-client", self, "-test.run=^TestPanelManagedTransferChild$", "-test.timeout=44s")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "APADANA_MANAGED_TRAFFIC_CHILD=1", "APADANA_MANAGED_TRAFFIC_TARGET=" + listener.Addr().String(), "APADANA_MANAGED_TRAFFIC_MODE=" + mode, "APADANA_MANAGED_TRAFFIC_BYTES=" + strconv.FormatInt(payloadBytes, 10)}
	out := &managedCapture{limit: 32768}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	childErr := cmd.Run()
	_ = listener.Close()
	cancel()
	var child managedTraffic
	found := 0
	for _, line := range strings.Split(string(out.raw), "\n") {
		if strings.HasPrefix(line, "APD_MANAGED_TRAFFIC ") {
			found++
			if json.Unmarshal([]byte(strings.TrimPrefix(line, "APD_MANAGED_TRAFFIC ")), &child) != nil {
				m.t.Fatal("invalid private managed helper result")
			}
		}
	}
	if childErr != nil || found != 1 {
		m.t.Fatal("managed test-only traffic helper failed (private output suppressed)")
	}
	var server managedTraffic
	select {
	case server = <-done:
	case <-time.After(2 * time.Second):
		m.t.Fatal("managed traffic listener did not join")
	}
	child.ServerUpload, child.ServerDownload, child.UploadNanos, child.UploadSHA = server.ServerUpload, server.ServerDownload, server.UploadNanos, server.UploadSHA
	if server.Error != "" && child.Error == "" {
		child.Error = server.Error
	}
	if child.Connected != server.Connected && child.Error == "" {
		child.Error = "server-connect"
	}
	return child
}

func (m *managedFixture) pass(u *managedUser, payloadBytes int64) managedTraffic {
	m.t.Helper()
	m.admission(u, true)
	apiPoll(m.t, m.ctx, 12*time.Second, "live native safety watchdog before control transfer", func() bool { return m.kernel().live() })
	r := m.traffic(u, payloadBytes, false)
	if r.Error != "" || !r.Connected || r.ClientUpload != payloadBytes || r.ClientDownload != payloadBytes || r.ServerUpload != payloadBytes || r.ServerDownload != payloadBytes {
		m.t.Fatal("actual managed tunnel transfer failed", r.Error)
	}
	m.t.Logf("managed_payload_up=%d down=%d upload_ns=%d download_ns=%d", r.ServerUpload, r.ClientDownload, r.UploadNanos, r.DownloadNanos)
	return r
}
func (m *managedFixture) blocked(u *managedUser) {
	m.t.Helper()
	m.peerPresent(u)
	r := m.traffic(u, 0, true)
	if r.Connected || !r.Timeout || r.Error != "connect" {
		m.t.Fatal("policy did not block fresh inner TCP connection while peer remained", r.Error)
	}
	m.peerPresent(u)
}
func managedWait(t *testing.T, ctx context.Context, d time.Duration) {
	t.Helper()
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("managed bounded fixture expired")
	}
}

func TestPanelAPIManagedPolicyEndToEnd(t *testing.T) {
	_, _, private, _, _ := apiFixtureGuard(t)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	stages := &managedStageLog{apiStageLog: apiStageLog{t: t, path: filepath.Join(private, "managed-product-stages.json"), start: time.Now()}}
	t.Cleanup(stages.finish)
	var m *managedFixture
	stages.stage(managedExpectedStages[0], func() {
		m = setupManagedFixture(t, ctx, stages)
		m.start("local-node")
		apiPoll(t, ctx, 25*time.Second, "actual managed ROOT ready", func() bool {
			info, e := os.Lstat(filepath.Join(m.dir, "node.sock"))
			return e == nil && info.Mode()&os.ModeSocket != 0 && !m.root.joined.Load()
		})
		k := m.kernel()
		if len(k.admitted) != 0 {
			t.Fatal("managed startup admitted an account before any authorized user policy")
		}
		m.start("serve")
		m.ready()
		m.login(true)
	})
	stages.stage(managedExpectedStages[1], func() {
		u := m.create("ManagedSpeed", map[string]any{"speed_limit_kbps": 8192})
		m.configure(u)
		m.admission(u, true)
		apiPoll(t, ctx, 12*time.Second, "managed watchdog live", func() bool { return m.kernel().live() })
		m.speed(u, 8192)
		r := m.pass(u, apiTransferBytes)
		expected := float64(apiTransferBytes*8) / float64(8192*1000)
		for _, elapsed := range []int64{r.UploadNanos, r.DownloadNanos} {
			if elapsed <= 0 || float64(elapsed)/float64(time.Second) < expected/1.25 {
				t.Fatal("actual tunnel exceeded configured sustained per-direction rate beyond bounded test tolerance")
			}
		}

		m.accounting(u)
		m.remove(u)
	})
	stages.stage(managedExpectedStages[2], func() {
		until := time.Now().UTC().Add(18 * time.Second).Truncate(time.Second)
		u := m.create("ManagedExpiry", map[string]any{"expiry_type": "fixed", "expiry_date": until.Format(time.RFC3339)})
		if time.Until(until) < 4*time.Second {
			t.Fatal("fixture exhausted fixed-expiry setup budget before valid control transfer")
		}
		m.configure(u)
		m.admission(u, true)
		m.pass(u, 128<<10)
		apiPoll(t, ctx, 25*time.Second, "actual fixed-expiry admission closure", func() bool { _, exists := m.kernel().admitted[u.client.AddressIPv4.Addr()]; return !exists })
		if !m.kernel().live() {
			t.Fatal("fixed account expiry was confused with a failed interface watchdog")
		}
		m.blocked(u)
		if time.Now().Before(until.Add(-3 * time.Second)) {
			t.Fatal("fixed expiry closed outside conservative kernel budget")
		}
		m.accounting(u)
		m.remove(u)
	})
	stages.stage(managedExpectedStages[3], func() {
		u := m.create("ManagedFirstUse", map[string]any{"expiry_type": "first_connection", "expiry_days": 1})
		first, _, _, _ := m.local(u)
		k := m.kernel()
		ttl, ok := k.admitted[u.client.AddressIPv4.Addr()]
		if first != 0 || !ok || ttl != -1 {
			t.Fatal("unused first-use account was pre-expired or pre-started")
		}
		m.configure(u)
		before := time.Now().Unix()
		m.pass(u, 128<<10)
		var observed int64
		apiPoll(t, ctx, 12*time.Second, "native-positive first-use once CAS and finite gate", func() bool {
			first, _, _, _ = m.local(u)
			k = m.kernel()
			ttl, ok = k.admitted[u.client.AddressIPv4.Addr()]
			observed = first
			return first > 0 && ok && ttl >= 86400-20 && ttl <= 86400
		})
		if observed < before-1 || observed > time.Now().Unix()+1 {
			t.Fatal("first-use timestamp did not come from actual observed native bytes")
		}
		eventDigest := m.firstDelivered(u, observed, [32]byte{})
		m.pass(u, 128<<10)
		managedWait(t, ctx, 2200*time.Millisecond)
		after, _, _, _ := m.local(u)
		if after != observed {
			t.Fatal("reconnect/continued use extended first-use deadline")
		}
		m.firstDelivered(u, observed, eventDigest)
		t.Logf("managed_first_observed_unix=%d derived_deadline_unix=%d", observed, observed+86400)
		m.accounting(u)
		m.remove(u)
	})
	stages.stage(managedExpectedStages[4], func() {
		const limit = int64(1 << 20)
		u := m.create("ManagedQuota", map[string]any{"data_limit_bytes": limit})
		m.configure(u)
		m.admission(u, true)
		apiPoll(t, ctx, 12*time.Second, "live native safety watchdog before quota traffic", func() bool { return m.kernel().live() })
		started := time.Now()
		r := m.traffic(u, 2<<20, false)

		if r.ServerUpload <= 0 {
			t.Fatal("quota test delivered no real payload before cutoff")
		}
		apiPoll(t, ctx, 12*time.Second, "native observed quota threshold", func() bool { _, up, down, _ := m.local(u); return up >= 0 && down >= 0 && up+down >= limit })
		observed := time.Now()
		m.admission(u, false)
		if !m.kernel().live() {
			t.Fatal("quota cutoff was confused with a failed interface watchdog")
		}
		m.blocked(u)
		t.Logf("managed_quota_limit_native_bytes=%d observation_to_verified_block_ms=%d transfer_to_verified_block_ms=%d delivered_app_up=%d delivered_app_down=%d", limit, time.Since(observed).Milliseconds(), time.Since(started).Milliseconds(), r.ServerUpload, r.ClientDownload)
		m.accounting(u)
		m.remove(u)
	})
	stages.stage(managedExpectedStages[5], func() {
		u := m.create("ManagedOfflinePolicy", map[string]any{"expiry_type": "first_connection", "expiry_days": 1})
		m.configure(u)
		m.admission(u, true)
		apiPoll(t, ctx, 12*time.Second, "healthy unused account native safety watchdog before API EOF", func() bool { return m.kernel().live() })
		firstBefore, up, down, _ := m.local(u)
		_, centralBefore := m.centralFirst(u)
		_, _, _, existingEvent := m.firstEvidence(u)
		if firstBefore != 0 || centralBefore != 0 || existingEvent {
			t.Fatal("offline first-use fixture was already started before API EOF")
		}
		before := up + down
		m.api.stop(t)
		managedWait(t, ctx, 7*time.Second)
		if !m.kernel().live() {
			t.Fatal("persisted user policy died with API EOF/5s management heartbeat")
		}
		m.pass(u, 128<<10)
		apiPoll(t, ctx, 10*time.Second, "independent offline native accounting", func() bool { _, a, b, _ := m.local(u); return a+b > before })
		var offlineFirst int64
		var offlineDigest [32]byte
		apiPoll(t, ctx, 10*time.Second, "offline first-use event durable without a central ACK", func() bool {
			fact, digest, acked, found := m.firstEvidence(u)
			first, _, _, _ := m.local(u)
			if !found || acked || first <= 0 || fact.ObservedUnix != first {
				return false
			}
			offlineFirst, offlineDigest = first, digest
			return true
		})
		if _, first := m.centralFirst(u); first != 0 {
			t.Fatal("ROOT fabricated a central first-use commit while API process was absent")
		}
		m.start("serve")
		m.ready()
		m.login(false)
		m.firstDelivered(u, offlineFirst, offlineDigest)
		apiPoll(t, ctx, 12*time.Second, "post-EOF native policy", func() bool { return m.kernel().live() })
		m.pass(u, 128<<10)
		m.accounting(u)
		m.firstDelivered(u, offlineFirst, offlineDigest)
		m.remove(u)
	})
	stages.stage(managedExpectedStages[6], func() { m.api.stop(t); m.root.stop(t) })
}
