package wgservice

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	wgServicePGNodeOne      = "11111111-1111-4111-8111-111111111111"
	wgServicePGNodeTwo      = "22222222-2222-4222-8222-222222222222"
	wgServicePGInterfaceOne = "33333333-3333-4333-8333-333333333333"
	wgServicePGInterfaceTwo = "44444444-4444-4444-8444-444444444444"
	wgServicePGOperation    = "55555555-5555-4555-8555-555555555555"
	wgServicePGChange       = "66666666-6666-4666-8666-666666666666"
	wgServicePGKeyID        = "77777777-7777-4777-8777-777777777777"
)

type wgServicePGFixture struct {
	ctx      context.Context
	pool     *pgxpool.Pool
	identity *identity.Store
	users    *users.Store
	wg       *postgres.WireGuardStore
	secrets  *postgres.SecretStore
	box      *secretbox.Box
	service  *Service
	adminID  int64
	token    [32]byte
}

func wgServicePGDatabase(t *testing.T) (*pgxpool.Pool, context.Context) {
	t.Helper()
	file := os.Getenv("APADANA_TEST_DATABASE_URL_FILE")
	if file == "" {
		t.Skip("private PostgreSQL DSN file not configured; wgservice PG NOT_RUN")
	}
	if !filepath.IsAbs(file) || filepath.Clean(file) != file {
		t.Fatal("unsafe private DSN path")
	}
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > 4096 {
		t.Fatal("invalid private DSN file")
	}
	if runtime.GOOS == "linux" && info.Mode().Perm() != 0600 {
		t.Fatal("private DSN permissions invalid")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal("cannot read private DSN file")
	}
	defer clear(data)
	cfg, err := pgxpool.ParseConfig(strings.TrimSpace(string(data)))
	if err != nil || !regexp.MustCompile(`^apadana_go_test[A-Za-z0-9_]*$`).MatchString(cfg.ConnConfig.Database) {
		t.Fatal("wgservice fixture requires an isolated test database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	cfg.MaxConns = 8
	control, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		cancel()
		t.Fatal("cannot open private wgservice database")
	}
	var entropy [16]byte
	if _, err = rand.Read(entropy[:]); err != nil {
		control.Close()
		cancel()
		t.Fatal("cannot name private wgservice schema")
	}
	schema := "wgservice_test_" + hex.EncodeToString(entropy[:])
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err = control.Exec(ctx, `CREATE SCHEMA `+quoted); err != nil {
		control.Close()
		cancel()
		t.Fatal("cannot create private wgservice schema")
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		cleanup, done := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = control.Exec(cleanup, `DROP SCHEMA `+quoted+` CASCADE`)
		done()
		control.Close()
		cancel()
		t.Fatal("cannot open private schema pool")
	}
	t.Cleanup(func() {
		pool.Close()
		cleanup, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		if !regexp.MustCompile(`^wgservice_test_[0-9a-f]{32}$`).MatchString(schema) {
			t.Error("refused unknown wgservice schema cleanup")
		} else if _, err := control.Exec(cleanup, `DROP SCHEMA `+quoted+` CASCADE`); err != nil {
			t.Error("private wgservice schema cleanup failed")
		}
		control.Close()
		cancel()
	})
	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatal("private wgservice schema migration failed")
	}
	return pool, ctx
}

func wgServicePGSetup(t *testing.T) *wgServicePGFixture {
	t.Helper()
	return wgServicePGSetupWithMainPool(t, netip.Prefix{})
}

func wgServicePGSetupWithMainPool(t *testing.T, mainPool netip.Prefix) *wgServicePGFixture {
	t.Helper()
	p, ctx := wgServicePGDatabase(t)
	f := &wgServicePGFixture{ctx: ctx, pool: p, token: [32]byte{1, 9}}
	var err error
	f.identity, err = identity.NewStore(p)
	if err != nil {
		t.Fatal("cannot construct fixture identity store")
	}

	phc := "$argon2id$v=19$m=65536,t=3,p=4$" + base64.RawStdEncoding.EncodeToString(make([]byte, 16)) + "$" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	admin, err := f.identity.Setup(ctx, "WGServiceFixture", phc, f.token, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal("cannot set up synthetic identity/session")
	}
	f.adminID = admin.ID
	f.users, err = users.NewStore(p)
	if err != nil {
		t.Fatal("cannot construct fixture users store")
	}
	f.wg, err = postgres.NewWireGuardStore(p)
	if err != nil {
		t.Fatal("cannot construct fixture WireGuard store")
	}
	f.secrets, err = postgres.NewSecretStore(p)
	if err != nil {
		t.Fatal("cannot construct fixture secret store")
	}
	f.box, err = secretbox.New(map[string][32]byte{wgServicePGKeyID: {19, 73, 21}}, wgServicePGKeyID)
	if err != nil {
		t.Fatal("cannot construct synthetic secret box")
	}
	err = pgx.BeginFunc(ctx, p, func(tx pgx.Tx) error {
		for _, l := range []users.Location{{ID: 1, NodeID: wgServicePGNodeOne, Name: "Main", Main: true}, {ID: 2, NodeID: wgServicePGNodeTwo, Name: "Additional"}} {
			if err := f.users.RegisterLocationTx(ctx, tx, l); err != nil {
				return err
			}
		}
		for _, v := range wgServicePGInterfaces() {
			if v.ID == wgServicePGInterfaceOne && mainPool.IsValid() {
				v.Pool = mainPool
			}
			if err := f.wg.RegisterInterfaceTx(ctx, tx, v); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal("cannot register trusted synthetic locations/interfaces")
	}
	f.service = f.newService(t)
	return f
}

func wgServicePGInterfaces() []postgres.WGInterface {
	return []postgres.WGInterface{
		{ID: wgServicePGInterfaceOne, NodeID: wgServicePGNodeOne, Pool: netip.MustParsePrefix("10.91.0.0/29"), ServerAddress: netip.MustParseAddr("10.91.0.1"), PublicKey: [32]byte{17, 4}, Endpoint: "vpn.example.test:51820", DNS: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		{ID: wgServicePGInterfaceTwo, NodeID: wgServicePGNodeTwo, Pool: netip.MustParsePrefix("10.91.1.0/29"), ServerAddress: netip.MustParseAddr("10.91.1.1"), PublicKey: [32]byte{18, 5}, Endpoint: "vpn2.example.test:51820", DNS: []netip.Addr{netip.MustParseAddr("8.8.8.8")}},
	}
}

func (f *wgServicePGFixture) newService(t *testing.T) *Service {
	t.Helper()
	s, err := New(Config{Pool: f.pool, Identity: f.identity, Users: f.users, WireGuard: f.wg, Secrets: f.secrets, Box: f.box, Interfaces: map[string]string{wgServicePGNodeOne: wgServicePGInterfaceOne}})
	if err != nil {
		t.Fatal("cannot construct fixture user service")
	}
	return s
}

func wgServicePGInput() CreateInput {
	return CreateInput{Username: "WGServiceUser", Tags: []string{"", "duplicate", "duplicate"}, Policy: users.Policy{ConnectionMode: "unlimited", WireGuardEnabled: true, ExpiryType: "none"}, Active: true, NodeIDs: []int64{1}}
}

func (f *wgServicePGFixture) create(t *testing.T, input CreateInput) CreateResult {
	t.Helper()
	r, err := f.service.Create(f.ctx, f.token, wgServicePGOperation, input)
	if err != nil {
		t.Fatalf("synthetic service create failed: %v", err)
	}
	return r
}

var wgServicePGProductTables = []string{"user_accounts", "user_assignments", "user_operations", "wireguard_placements", "wireguard_operations", "protocol_secrets", "sync_commands", "accounting_lifetimes", "accounting_user_totals", "accounting_protocol_totals", "user_wireguard_bindings", "user_wireguard_audit"}

func (f *wgServicePGFixture) snapshot(t *testing.T) map[string][32]byte {
	t.Helper()
	out := make(map[string][32]byte, len(wgServicePGProductTables))
	for _, table := range wgServicePGProductTables {

		var raw []byte
		query := `SELECT COALESCE(string_agg(row_text,E'\n' ORDER BY row_text),'') FROM (SELECT xmin::text || ':' || to_jsonb(t)::text AS row_text FROM ` + table + ` t) s`
		if err := f.pool.QueryRow(f.ctx, query).Scan(&raw); err != nil {
			t.Fatal("cannot snapshot private service records")
		}
		out[table] = sha256.Sum256(raw)
		clear(raw)
	}
	return out
}

func (f *wgServicePGFixture) unchanged(t *testing.T, before map[string][32]byte) {
	t.Helper()
	after := f.snapshot(t)
	for _, table := range wgServicePGProductTables {
		if before[table] != after[table] {
			t.Fatalf("read/replay/rejected request changed %s", table)
		}
	}
}

func (f *wgServicePGFixture) counts(t *testing.T, want map[string]int) {
	t.Helper()
	for table, expected := range want {
		var n int
		if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil || n != expected {
			t.Fatalf("unexpected private fixture count for %s: got %d want %d", table, n, expected)
		}
	}
}

func (f *wgServicePGFixture) peer(t *testing.T, user users.Account, node string) postgres.WGPlacement {
	t.Helper()
	var peer string
	if err := f.pool.QueryRow(f.ctx, `SELECT peer_resource_id::text FROM user_wireguard_bindings WHERE user_resource_id=$1 AND node_id=$2 AND is_current`, user.ResourceID, node).Scan(&peer); err != nil {
		t.Fatal("cannot read synthetic current peer relation")
	}
	v, err := f.wg.Get(f.ctx, node, peer)
	if err != nil {
		t.Fatal("cannot read synthetic placement")
	}
	return v
}

func (f *wgServicePGFixture) drain(t *testing.T, node string) int {
	t.Helper()
	n := 0
	for ; n < 16; n++ {
		deliveries, err := postgres.NewQueue(f.pool).Claim(f.ctx, node, 1, time.Minute)
		if err != nil {
			t.Fatal("synthetic queue lease failed", err)
		}
		if len(deliveries) == 0 {
			return n
		}
		err = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error { _, err := f.wg.CompleteTx(f.ctx, tx, deliveries[0]); return err })
		if err != nil {
			t.Fatal("synthetic trusted receipt failed")
		}
	}
	t.Fatal("the queue did not drain")
	return n
}

func (f *wgServicePGFixture) complete(t *testing.T, node string) {
	t.Helper()
	deliveries, err := postgres.NewQueue(f.pool).Claim(f.ctx, node, 1, time.Minute)
	if err != nil || len(deliveries) != 1 {
		t.Fatal("synthetic queue lease failed")
	}

	err = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error { _, err := f.wg.CompleteTx(f.ctx, tx, deliveries[0]); return err })
	if err != nil {
		t.Fatal("synthetic trusted receipt failed")
	}
}

func (f *wgServicePGFixture) change(t *testing.T, a users.Account, c users.Change) users.Account {
	t.Helper()
	var plan users.Plan
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		var err error
		if plan, err = f.users.ChangeTx(f.ctx, tx, a.ID, a.Revision, c); err != nil {
			return err
		}
		_, err = f.service.saveDesiredPolicy(f.ctx, tx, plan.After, &a)
		return err
	})
	if err != nil {
		t.Fatal("cannot mutate synthetic desired state", err)
	}
	return plan.After
}

func TestServicePGCreatePersistsAtomicPendingGraph(t *testing.T) {
	f := wgServicePGSetup(t)
	input := wgServicePGInput()
	input.NodeIDs = []int64{2, 1}
	r := f.create(t, input)
	a := r.Account
	if r.Replay || a.ID < 1 || a.OwnerID != f.adminID || a.ResourceID != wgServicePGOperation || a.Revision != 1 || !a.Active || a.Deleted || len(a.NodeIDs) != 2 || a.NodeIDs[0] != wgServicePGNodeOne || a.NodeIDs[1] != wgServicePGNodeTwo || len(a.Tags) != 3 {
		t.Fatal("create lost verified attribution or canonical desired state")
	}
	f.counts(t, map[string]int{"user_accounts": 1, "user_assignments": 2, "wireguard_placements": 1, "protocol_secrets": 2, "sync_commands": 1, "accounting_lifetimes": 1, "user_wireguard_bindings": 1, "user_wireguard_audit": 1})
	var remote bool
	if err := f.pool.QueryRow(f.ctx, `SELECT NOT EXISTS(SELECT 1 FROM wireguard_placements WHERE node_id=$1)`, wgServicePGNodeTwo).Scan(&remote); err != nil || !remote {
		t.Fatal("the main panel placed a peer for another location", err)
	}
	for _, node := range []string{wgServicePGNodeOne} {
		p := f.peer(t, a, node)
		if p.ResourceID == a.ResourceID || p.State != "pending" || p.Generation != 1 || p.Revision != 1 || p.CredentialRevision != 1 || p.PSKRef.ID == p.PrivateRef.ID {
			t.Fatal("peer identity/state/secret bindings are incorrect")
		}
		var correct bool
		err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM accounting_lifetimes l JOIN sync_commands c ON c.id::text=l.lifetime WHERE l.lifetime=$1 AND l.user_id=$2 AND l.node_id=$3 AND l.protocol='wireguard' AND l.baseline_sequence=1 AND l.sequence=1 AND l.baseline_upload_bytes=0 AND l.baseline_download_bytes=0 AND l.upload_bytes=0 AND l.download_bytes=0 AND NOT l.baseline_terminal AND NOT l.terminal AND c.resource_id=$4 AND c.state='queued')`, p.Command.ID, a.ResourceID, node, p.ResourceID).Scan(&correct)
		if err != nil || !correct {
			t.Fatal("counter baseline does not bind the user to its exact peer ensure command")
		}
	}
	var auditOK, envelopesOK bool
	if err := f.pool.QueryRow(f.ctx, `SELECT actor_id=$1 AND user_id=$2 AND kind='create' AND cardinality(command_ids)=1 AND cardinality(command_digests)=1 FROM user_wireguard_audit WHERE operation_id=$3`, f.adminID, a.ID, wgServicePGOperation).Scan(&auditOK); err != nil || !auditOK {
		t.Fatal("accepted intent audit is incomplete")
	}
	if err := f.pool.QueryRow(f.ctx, `SELECT bool_and(octet_length(ciphertext)=48 AND octet_length(nonce)=12 AND format=1 AND generation=1 AND credential_revision=1) FROM protocol_secrets`).Scan(&envelopesOK); err != nil || !envelopesOK {
		t.Fatal("client material was not stored as bound encrypted envelopes")
	}
}

func TestServicePGExportRequiresReceiptAndReusesExactStoredKeys(t *testing.T) {
	f := wgServicePGSetup(t)
	input := wgServicePGInput()
	a := f.create(t, input).Account
	if out, err := f.service.Export(f.ctx, f.token, a.ID, 1); !errors.Is(err, ErrNotReady) || out.Content != "" || out.QRPayload != "" {
		t.Fatal("pending intent produced a client export")
	}
	f.complete(t, wgServicePGNodeOne)
	p := f.peer(t, a, wgServicePGNodeOne)
	if p.State != "active" {
		t.Fatal("trusted synthetic receipt did not activate placement")
	}
	before := f.snapshot(t)
	out, err := f.service.Export(f.ctx, f.token, a.ID, 1)
	if err != nil || out.Username != a.Username || out.NodeID != 1 || out.Content == "" || out.QRPayload != out.Content || !strings.HasSuffix(out.Filename, ".conf") || strings.ContainsAny(out.Filename, `/\`) {
		t.Fatal("applied synthetic placement did not render a safe export")
	}
	binding := secretbox.Binding{SecretID: p.PrivateRef.ID, Version: p.PrivateRef.Version, NodeID: p.NodeID, ResourceID: p.ResourceID, Generation: p.Generation, CredentialRevision: p.CredentialRevision, Kind: secretbox.KindWireGuardPrivateKey}
	privateEnvelope, err := f.secrets.Get(f.ctx, binding)
	if err != nil {
		t.Fatal("cannot inspect synthetic private envelope")
	}
	private, err := f.box.Open(binding, privateEnvelope)
	defer clear(private[:])
	if err != nil {
		t.Fatal("synthetic private envelope did not authenticate")
	}
	binding.SecretID, binding.Version, binding.Kind = p.PSKRef.ID, p.PSKRef.Version, secretbox.KindWireGuardPSK
	pskEnvelope, err := f.secrets.Get(f.ctx, binding)
	if err != nil {
		t.Fatal("cannot inspect synthetic preshared envelope")
	}
	psk, err := f.box.Open(binding, pskEnvelope)
	defer clear(psk[:])
	if err != nil {
		t.Fatal("synthetic preshared envelope did not authenticate")
	}
	keys := wireguard.ClientKeys{PrivateKey: private, PublicKey: p.PublicKey, PresharedKey: psk}
	defer keys.Clear()
	if wireguard.ValidateClientKeys(keys) != nil {
		t.Fatal("stored synthetic public/private key pair is inconsistent")
	}
	v := wgServicePGInterfaces()[0]
	expected, err := wireguard.RenderClientConfig(wireguard.ClientConfig{Keys: keys, AddressIPv4: p.AddressIPv4, ServerPublicKey: v.PublicKey, Endpoint: v.Endpoint, DNS: v.DNS, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}, PersistentKeepalive: wireguard.ClientKeepalive})
	defer clear(expected)
	if err != nil || out.Content != string(expected) {
		t.Fatal("export differs from exact stored keys and trusted interface")
	}
	again, err := f.service.Export(f.ctx, f.token, a.ID, 1)
	if err != nil || again.Content != out.Content {
		t.Fatal("repeat export changed client material")
	}
	for _, value := range []any{out, &out} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			formatted := fmt.Sprintf(format, value)
			if strings.Contains(formatted, out.Content) || strings.Contains(formatted, base64.StdEncoding.EncodeToString(private[:])) || strings.Contains(formatted, base64.StdEncoding.EncodeToString(psk[:])) {
				t.Fatal("export formatting exposed sensitive material")
			}
		}
	}
	r, err := f.service.Create(f.ctx, f.token, wgServicePGOperation, input)
	if err != nil || !r.Replay || r.Account.ID != a.ID {
		t.Fatal("old create replay after receipt was not idempotent")
	}
	f.unchanged(t, before)
}

func TestServicePGCreateReplayReturnsCurrentDesiredStateReadOnly(t *testing.T) {
	for _, kind := range []string{"disabled", "deleted"} {
		t.Run(kind, func(t *testing.T) {
			f := wgServicePGSetup(t)
			input := wgServicePGInput()
			a := f.create(t, input).Account
			if kind == "disabled" {
				a = f.change(t, a, users.Change{OperationID: wgServicePGChange, Active: users.Field[bool]{Present: true, Value: false}})
			} else {
				err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
					var err error
					var plan users.Plan
					if plan, err = f.users.DeleteTx(f.ctx, tx, a.ID, a.Revision, wgServicePGChange); err != nil {
						return err
					}
					_, err = f.service.saveDesiredPolicy(f.ctx, tx, plan.After, &a)
					a = plan.After
					return err
				})
				if err != nil {
					t.Fatal("cannot tombstone synthetic desired state")
				}
			}
			before := f.snapshot(t)
			r, err := f.service.Create(f.ctx, f.token, wgServicePGOperation, input)
			if err != nil || !r.Replay || r.Account.ID != a.ID || r.Account.Revision != a.Revision || r.Account.Active || r.Account.Deleted != a.Deleted {
				t.Fatal("old create replay restored obsolete desired state")
			}
			f.unchanged(t, before)
			changed := input
			changed.Username = "ChangedIntentUser"
			if _, err := f.service.Create(f.ctx, f.token, wgServicePGOperation, changed); !errors.Is(err, ErrConflict) {
				t.Fatal("same operation accepted conflicting original input")
			}
			f.unchanged(t, before)
		})
	}
}

func TestServicePGInactiveCreateHasNoPeerOrExport(t *testing.T) {
	f := wgServicePGSetup(t)
	input := wgServicePGInput()
	input.Active = false
	a := f.create(t, input).Account
	if a.Active || len(a.NodeIDs) != 1 {
		t.Fatal("inactive desired assignment was lost")
	}
	f.counts(t, map[string]int{"user_accounts": 1, "user_assignments": 1, "wireguard_placements": 0, "protocol_secrets": 0, "sync_commands": 0, "accounting_lifetimes": 0, "user_wireguard_bindings": 0, "user_wireguard_audit": 1})
	before := f.snapshot(t)
	if out, err := f.service.Export(f.ctx, f.token, a.ID, 1); !errors.Is(err, ErrNotReady) || out.Content != "" || out.QRPayload != "" {
		t.Fatal("inactive user produced a fabricated export")
	}
	r, err := f.service.Create(f.ctx, f.token, wgServicePGOperation, input)
	if err != nil || !r.Replay || r.Account.ID != a.ID {
		t.Fatal("inactive create replay failed")
	}
	f.unchanged(t, before)
}

func TestServicePGConcurrentSameCreateHasOneDurableWinner(t *testing.T) {
	f := wgServicePGSetup(t)
	const requests = 8
	type response struct {
		result CreateResult
		err    error
	}
	results := make(chan response, requests)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range requests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			r, err := f.service.Create(f.ctx, f.token, wgServicePGOperation, wgServicePGInput())
			results <- response{r, err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	winners, replays := 0, 0
	var id int64
	for r := range results {
		if r.err != nil || r.result.Account.ID < 1 {
			t.Fatalf("concurrent exact create failed: %v; account=%d", r.err, r.result.Account.ID)
		}
		if id == 0 {
			id = r.result.Account.ID
		}
		if id != r.result.Account.ID {
			t.Fatal("same operation created multiple users")
		}
		if r.result.Replay {
			replays++
		} else {
			winners++
		}
	}
	if winners != 1 || replays != requests-1 {
		t.Fatal("concurrent create did not have one winner and exact replays")
	}
	f.counts(t, map[string]int{"user_accounts": 1, "user_assignments": 1, "wireguard_placements": 1, "protocol_secrets": 2, "sync_commands": 1, "accounting_lifetimes": 1, "user_wireguard_bindings": 1, "user_wireguard_audit": 1})
}

func TestServicePGCreateRejectsCurrentAuthorizationChanges(t *testing.T) {
	for _, kind := range []string{"unknown-session", "revoked-session", "expired-session", "disabled-admin"} {
		t.Run(kind, func(t *testing.T) {
			f := wgServicePGSetup(t)
			token := f.token
			want := ErrUnauthorized
			var query string
			switch kind {
			case "unknown-session":
				token = [32]byte{99}
			case "revoked-session":
				query = `UPDATE identity_sessions SET revoked_at=clock_timestamp()`
			case "expired-session":
				query = `UPDATE identity_sessions SET created_at=clock_timestamp()-interval '2 hours',expires_at=clock_timestamp()-interval '1 hour'`
			case "disabled-admin":
				query = `UPDATE identity_admins SET enabled=false`
			}
			if query != "" {
				if _, err := f.pool.Exec(f.ctx, query); err != nil {
					t.Fatal("cannot prepare synthetic rejection")
				}
			}
			before := f.snapshot(t)
			if _, err := f.service.Create(f.ctx, token, wgServicePGOperation, wgServicePGInput()); !errors.Is(err, want) {
				t.Fatal("unauthorized create was not rejected explicitly")
			}
			f.unchanged(t, before)
		})
	}
}

func TestServicePGCreateRejectsInvalidPolicyAndUnregisteredLocations(t *testing.T) {
	f := wgServicePGSetup(t)
	cases := []struct {
		name string
		edit func(*CreateInput)
		want error
	}{
		{"no-protocol", func(v *CreateInput) { v.Policy.WireGuardEnabled = false }, ErrInvalid},
		{"unknown-location", func(v *CreateInput) { v.NodeIDs = []int64{99} }, ErrNotFound},
		{"zero-location", func(v *CreateInput) { v.NodeIDs = []int64{0} }, ErrInvalid},
		{"empty-locations", func(v *CreateInput) { v.NodeIDs = []int64{} }, ErrInvalid},
		{"duplicate-locations", func(v *CreateInput) { v.NodeIDs = []int64{1, 1} }, ErrInvalid},
	}
	before := f.snapshot(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := wgServicePGInput()
			tc.edit(&input)
			if _, err := f.service.Create(f.ctx, f.token, wgServicePGOperation, input); !errors.Is(err, tc.want) {
				t.Fatal("unsupported policy or invalid location was not rejected explicitly", err)
			}
			f.unchanged(t, before)
		})
	}
}

func TestServicePGCreatePersistenceFailureRollsBackEntireGraph(t *testing.T) {
	for _, table := range []string{"user_wireguard_bindings", "user_wireguard_audit"} {
		t.Run(table, func(t *testing.T) {
			f := wgServicePGSetup(t)

			query := `CREATE FUNCTION wgservice_fixture_reject() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='synthetic service persistence failure'; END $$; CREATE TRIGGER wgservice_fixture_reject BEFORE INSERT ON ` + table + ` FOR EACH ROW EXECUTE FUNCTION wgservice_fixture_reject()`
			if _, err := f.pool.Exec(f.ctx, query); err != nil {
				t.Fatal("cannot install private persistence-failure fixture")
			}
			before := f.snapshot(t)
			if _, err := f.service.Create(f.ctx, f.token, wgServicePGOperation, wgServicePGInput()); err == nil {
				t.Fatal("injected persistence failure was accepted")
			}
			f.unchanged(t, before)
		})
	}
}

func TestServicePGExportRejectsCurrentStateAndBindingMismatch(t *testing.T) {
	for _, kind := range []string{"disabled", "deleted", "wireguard-disabled", "unassigned", "unknown-user", "other-node", "secret-binding", "revoked-session"} {
		t.Run(kind, func(t *testing.T) {
			f := wgServicePGSetup(t)
			a := f.create(t, wgServicePGInput()).Account
			f.complete(t, wgServicePGNodeOne)
			userID, nodeID := a.ID, int64(1)
			want := ErrNotReady
			var query string
			switch kind {
			case "disabled":
				f.change(t, a, users.Change{OperationID: wgServicePGChange, Active: users.Field[bool]{Present: true, Value: false}})
			case "deleted":
				err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
					plan, err := f.users.DeleteTx(f.ctx, tx, a.ID, a.Revision, wgServicePGChange)
					if err != nil {
						return err
					}
					_, err = f.service.saveDesiredPolicy(f.ctx, tx, plan.After, &a)
					return err
				})
				if err != nil {
					t.Fatal("cannot prepare synthetic tombstone")
				}
			case "wireguard-disabled":
				f.change(t, a, users.Change{OperationID: wgServicePGChange, Policy: users.PolicyChange{WireGuardEnabled: users.Field[bool]{Present: true, Value: false}, OpenVPNEnabled: users.Field[bool]{Present: true, Value: true}}})
			case "unassigned":
				f.change(t, a, users.Change{OperationID: wgServicePGChange, NodeIDs: users.Field[[]string]{Present: true, Value: []string{wgServicePGNodeTwo}}})
				want = ErrNotFound
			case "unknown-user":
				userID, want = 9007199254740991, ErrNotFound
			case "other-node":
				nodeID, want = 2, ErrNotFound
			case "secret-binding":
				query, want = `UPDATE protocol_secrets SET generation=generation+1 WHERE kind='wireguard.client-private.v1'`, ErrStorage
			case "revoked-session":
				query, want = `UPDATE identity_sessions SET revoked_at=clock_timestamp()`, ErrUnauthorized
			}
			if query != "" {
				if _, err := f.pool.Exec(f.ctx, query); err != nil {
					t.Fatal("cannot prepare synthetic export rejection")
				}
			}
			before := f.snapshot(t)
			out, err := f.service.Export(f.ctx, f.token, userID, nodeID)
			if !errors.Is(err, want) || out.Content != "" || out.QRPayload != "" {
				t.Fatal("unsafe current state/binding produced client material or wrong error")
			}
			f.unchanged(t, before)
		})
	}
}

func TestServicePGBindingHistoryRequiresRetiredPlacement(t *testing.T) {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	old := f.peer(t, a, wgServicePGNodeOne)
	location := users.Location{ID: 1, NodeID: wgServicePGNodeOne, Name: "Main", Main: true}
	fresh, err := f.service.prepare(target{location: location, interfaceID: wgServicePGInterfaceOne})
	if err != nil {
		t.Fatal("cannot prepare synthetic replacement material")
	}
	rejected := func(label string, fn func(pgx.Tx) error) {
		t.Helper()
		before := f.snapshot(t)
		err := pgx.BeginFunc(f.ctx, f.pool, fn)
		var p *pgconn.PgError
		if !errors.As(err, &p) || p.Code != "23514" {
			t.Fatalf("binding history did not reject %s through its invariant", label)
		}
		f.unchanged(t, before)
	}
	rejected("deletion", func(tx pgx.Tx) error {
		_, err := tx.Exec(f.ctx, `DELETE FROM user_wireguard_bindings WHERE user_resource_id=$1`, a.ResourceID)
		return err
	})
	rejected("identity rewrite", func(tx pgx.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE user_wireguard_bindings SET peer_resource_id=$2 WHERE user_resource_id=$1`, a.ResourceID, fresh.ResourceID)
		return err
	})
	rejected("clearing pending current mapping", func(tx pgx.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE user_wireguard_bindings SET is_current=false WHERE user_resource_id=$1`, a.ResourceID)
		return err
	})

	f.complete(t, wgServicePGNodeOne)
	err = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		_, err := f.wg.RemoveVersionTx(f.ctx, tx, old.NodeID, old.ResourceID, "88888888-8888-4888-8888-888888888888", old.Generation, old.Revision)
		return err
	})
	if err != nil {
		t.Fatal("cannot queue synthetic placement removal")
	}
	rejected("replacement before retirement", func(tx pgx.Tx) error {
		p, err := f.wg.ProvisionTx(f.ctx, tx, fresh)
		if err != nil {
			return err
		}
		_, err = tx.Exec(f.ctx, `INSERT INTO user_wireguard_bindings(user_resource_id,node_id,peer_resource_id,is_current) VALUES($1,$2,$3,true)`, a.ResourceID, p.NodeID, p.ResourceID)
		return err
	})
	f.complete(t, wgServicePGNodeOne)
	retired, err := f.wg.Get(f.ctx, old.NodeID, old.ResourceID)
	if err != nil || retired.State != "retired" {
		t.Fatal("synthetic removal receipt did not prove retirement")
	}
	err = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `UPDATE user_wireguard_bindings SET is_current=false WHERE user_resource_id=$1 AND node_id=$2 AND peer_resource_id=$3 AND is_current`, a.ResourceID, old.NodeID, old.ResourceID); err != nil {
			return err
		}
		p, err := f.wg.ProvisionTx(f.ctx, tx, fresh)
		if err != nil {
			return err
		}
		_, err = tx.Exec(f.ctx, `INSERT INTO user_wireguard_bindings(user_resource_id,node_id,peer_resource_id,is_current) VALUES($1,$2,$3,true)`, a.ResourceID, p.NodeID, p.ResourceID)
		return err
	})
	if err != nil {
		t.Fatal("retired placement did not permit a fresh current peer")
	}
	var retained bool
	if err := f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM user_wireguard_bindings WHERE user_resource_id=$1 AND peer_resource_id=$2)=0 AND (SELECT count(*) FROM user_wireguard_bindings WHERE user_resource_id=$1 AND peer_resource_id=$3 AND is_current)=1 AND (SELECT count(*) FROM wireguard_placements WHERE resource_id=$2)=0 AND (SELECT count(*) FROM protocol_secrets WHERE resource_id=$2)=0 AND (SELECT count(*) FROM sync_commands WHERE resource_id=$2)>0`, a.ResourceID, old.ResourceID, fresh.ResourceID).Scan(&retained); err != nil || !retained {
		t.Fatal("replacement dropped the current peer or a command identity")
	}
	if current := f.peer(t, a, old.NodeID); current.ResourceID != fresh.ResourceID || current.State != "pending" {
		t.Fatal("replacement did not use the new pending placement")
	}
}
