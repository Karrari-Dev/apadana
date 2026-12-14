//go:build linux

package install

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func maintenanceRequest() postgresRequest {
	phc := "$argon2id$v=19$m=65536,t=3,p=4$" + base64.RawStdEncoding.EncodeToString(make([]byte, 16)) + "$" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	return postgresRequest{Version: 1, NodeID: "11111111-1111-4111-8111-111111111111", InterfaceID: "22222222-2222-4222-8222-222222222222", RequestHash: strings.Repeat("a", 64), SystemID: "1234567890123456789", PublicKey: [32]byte{7}, WireGuard: syntheticRequest().WireGuard, Admin: bootstrapAdmin{Username: "MaintenanceFixture", PasswordHash: phc, TokenHash: [32]byte{9}}, Maintenance: true}
}

func TestInstallPostgresMaintenanceFreshWireCompatibility(t *testing.T) {
	r := maintenanceRequest()
	r.Maintenance = false

	legacy := struct {
		Version                                    int
		NodeID, InterfaceID, RequestHash, SystemID string
		PublicKey                                  [32]byte
		WireGuard                                  WireGuardSpec
		Admin                                      bootstrapAdmin
	}{r.Version, r.NodeID, r.InterfaceID, r.RequestHash, r.SystemID, r.PublicKey, r.WireGuard, r.Admin}
	if !bytes.Equal(mustJSON(r), mustJSON(legacy)) {
		t.Fatal("fresh-install canonical frame changed")
	}
	r.Maintenance = true
	raw := mustJSON(r)
	defer clear(raw)
	var parsed postgresRequest
	if decodeStrict(raw, maxInputBytes, &parsed) != nil || !parsed.Maintenance || !bytes.Equal(raw, mustJSON(parsed)) {
		t.Fatal("maintenance frame is not strict canonical")
	}
	if !bytes.Contains(raw, []byte(`"maintenance":true`)) {
		t.Fatal("maintenance mode omitted from authenticated frame")
	}
}

func maintenanceDatabase(t *testing.T, migrated bool) (*pgxpool.Pool, context.Context) {
	t.Helper()
	file := os.Getenv("APADANA_TEST_DATABASE_URL_FILE")
	if file == "" {
		t.Skip("NOT_RUN: private PostgreSQL fixture DSN not configured")
	}
	if !filepath.IsAbs(file) || filepath.Clean(file) != file {
		t.Fatal("unsafe fixture DSN path")
	}
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() <= 0 || info.Size() > 4096 {
		t.Fatal("unsafe fixture DSN file")
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal("cannot read fixture DSN")
	}
	defer clear(raw)
	cfg, err := pgxpool.ParseConfig(strings.TrimSpace(string(raw)))
	if err != nil || !regexp.MustCompile(`^apadana_go_test[A-Za-z0-9_]*$`).MatchString(cfg.ConnConfig.Database) {
		t.Fatal("refusing non-test PostgreSQL database")
	}
	cfg.MaxConns = 2
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	control, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		t.Fatal("fixture database unavailable")
	}
	t.Cleanup(control.Close)
	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		t.Fatal("fixture schema entropy unavailable")
	}
	schema := "maintenance_test_" + hex.EncodeToString(random[:])
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err = control.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		t.Fatal("cannot create isolated fixture schema")
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	p, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("cannot open isolated schema")
	}
	t.Cleanup(func() {
		p.Close()
		cleanup, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()

		if !regexp.MustCompile(`^maintenance_test_[0-9a-f]{32}$`).MatchString(schema) {
			t.Error("unsafe fixture cleanup")
			return
		}
		if _, err := control.Exec(cleanup, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Error("isolated fixture cleanup failed")
		}
	})
	if migrated && postgres.Migrate(ctx, p) != nil {
		t.Fatal("fixture migration failed")
	}
	return p, ctx
}

func seedMaintenance(t *testing.T, p *pgxpool.Pool, ctx context.Context) postgresRequest {
	t.Helper()
	r := maintenanceRequest()
	ids, err := identity.NewStore(p)
	if err != nil {
		t.Fatal("fixture identity store failed")
	}
	a, err := ids.Setup(ctx, r.Admin.Username, r.Admin.PasswordHash, r.Admin.TokenHash, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal("fixture administrator setup failed")
	}
	digest := sha256.Sum256([]byte(r.Admin.PasswordHash))
	_, err = p.Exec(ctx, `CREATE TABLE apadana_install_bootstrap(id integer PRIMARY KEY, node_id uuid NOT NULL,request_hash text NOT NULL,admin_verifier_hash bytea NOT NULL,phase text NOT NULL,admin_id bigint)`)
	if err != nil {
		t.Fatal("fixture bootstrap table failed")
	}
	_, err = p.Exec(ctx, `INSERT INTO apadana_install_bootstrap VALUES(1,$1,$2,$3,'complete',$4)`, r.NodeID, r.RequestHash, digest[:], a.ID)
	if err != nil {
		t.Fatal("fixture bootstrap witness failed")
	}
	return r
}

func maintenanceRows(t *testing.T, p *pgxpool.Pool, ctx context.Context) string {
	t.Helper()
	var out string
	err := p.QueryRow(ctx, `SELECT jsonb_build_object('admins',(SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM identity_admins t),'bootstrap',(SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM identity_bootstrap t),'install',(SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM apadana_install_bootstrap t),'sessions',(SELECT jsonb_agg(to_jsonb(t) ORDER BY token_hash) FROM identity_sessions t),'audit',(SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM identity_audit t),'users',(SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM user_accounts t),'assignments',(SELECT jsonb_agg(to_jsonb(t) ORDER BY resource_id,node_id) FROM user_assignments t),'locations',(SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM user_locations t),'totals',(SELECT jsonb_agg(to_jsonb(t) ORDER BY user_id) FROM accounting_user_totals t),'protocols',(SELECT jsonb_agg(to_jsonb(t) ORDER BY user_id,protocol) FROM accounting_protocol_totals t),'lifetimes',(SELECT jsonb_agg(to_jsonb(t) ORDER BY lifetime) FROM accounting_lifetimes t))::text`).Scan(&out)
	if err != nil {
		t.Fatal("cannot snapshot fixture identity state")
	}
	return out
}

func TestInstallPostgresMaintenancePGRejectsIncompleteProvenanceBeforeMigrate(t *testing.T) {
	for _, c := range []struct{ name, sql string }{
		{"missing-install-table", `DROP TABLE apadana_install_bootstrap`},
		{"missing-install-row", `DELETE FROM apadana_install_bootstrap`},
		{"planned", `UPDATE apadana_install_bootstrap SET phase='planned'`},
		{"foreign-node", `UPDATE apadana_install_bootstrap SET node_id='33333333-3333-4333-8333-333333333333'`},
		{"foreign-request", `UPDATE apadana_install_bootstrap SET request_hash=repeat('b',64)`},
		{"foreign-prepared-verifier", `UPDATE apadana_install_bootstrap SET admin_verifier_hash=decode(repeat('01',32),'hex')`},
		{"missing-admin-witness", `UPDATE apadana_install_bootstrap SET admin_id=NULL`},
		{"different-initial-admin", `UPDATE apadana_install_bootstrap SET admin_id=9007199254740991`},
		{"missing-identity-anchor", `DELETE FROM identity_bootstrap`},
		{"incomplete-identity", `UPDATE identity_bootstrap SET initial_admin_id=NULL,completed_at=NULL`},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, ctx := maintenanceDatabase(t, true)
			r := seedMaintenance(t, p, ctx)
			if _, err := p.Exec(ctx, c.sql); err != nil {
				t.Fatal("cannot alter synthetic witness")
			}

			if _, err := p.Exec(ctx, `DROP TABLE schema_migrations`); err != nil {
				t.Fatal("cannot arm migration sentinel")
			}
			if err := migrateBootstrapSchema(ctx, p, r); !errors.Is(err, ErrDrift) {
				t.Fatalf("invalid maintenance provenance accepted: %v", err)
			}
			var absent bool
			if p.QueryRow(ctx, `SELECT to_regclass('schema_migrations') IS NULL`).Scan(&absent) != nil || !absent {
				t.Fatal("maintenance migrated before verifying existing provenance")
			}
		})
	}
}

func TestInstallPostgresMaintenancePGEmptySchemaStaysEmpty(t *testing.T) {
	p, ctx := maintenanceDatabase(t, false)
	if err := migrateBootstrapSchema(ctx, p, maintenanceRequest()); !errors.Is(err, ErrDrift) {
		t.Fatal("empty database accepted for maintenance")
	}
	var n int
	if p.QueryRow(ctx, `SELECT count(*) FROM pg_tables WHERE schemaname=current_schema()`).Scan(&n) != nil || n != 0 {
		t.Fatal("maintenance created objects in empty schema")
	}
}

func TestInstallPostgresMaintenancePGPreservesChangedPasswordSessionsAndRegistration(t *testing.T) {
	p, ctx := maintenanceDatabase(t, true)
	r := seedMaintenance(t, p, ctx)

	changed := strings.Replace(r.Admin.PasswordHash, "$AAAAAAAAAAAAAAAAAAAAAA$", "$AQEBAQEBAQEBAQEBAQEBAQ$", 1)
	if changed == r.Admin.PasswordHash {
		t.Fatal("fixture password did not change")
	}
	if _, err := p.Exec(ctx, `UPDATE identity_admins SET password_hash=$1,security_epoch=security_epoch+1`, changed); err != nil {
		t.Fatal("cannot change synthetic administrator verifier")
	}
	var adminID int64
	if p.QueryRow(ctx, `SELECT admin_id FROM apadana_install_bootstrap WHERE id=1`).Scan(&adminID) != nil {
		t.Fatal("fixture administrator witness missing")
	}
	us, err := users.NewStore(p)
	if err != nil {
		t.Fatal("fixture users store failed")
	}
	const resource = "33333333-3333-4333-8333-333333333333"
	if pgx.BeginFunc(ctx, p, func(tx pgx.Tx) error {
		if err := us.RegisterLocationTx(ctx, tx, users.Location{ID: 1, NodeID: r.NodeID, Name: "Preserved customer main", Main: true}); err != nil {
			return err
		}
		_, err := us.CreateTx(ctx, tx, users.Intent{ResourceID: resource, Username: "PreservedCustomer", OwnerID: adminID, Active: true, NodeIDs: []string{r.NodeID}, Policy: users.Policy{WireGuardEnabled: true, ConnectionMode: "unlimited", ExpiryType: "none"}})
		return err
	}) != nil {
		t.Fatal("cannot seed actual desired user")
	}
	if pgx.BeginFunc(ctx, p, func(tx pgx.Tx) error {
		for i, q := range []string{
			`INSERT INTO accounting_user_totals(user_id,upload_bytes,download_bytes) VALUES($1,1701,3102)`,
			`INSERT INTO accounting_protocol_totals(user_id,protocol,upload_bytes,download_bytes) VALUES($1,'wireguard',1701,3102)`,
			`INSERT INTO accounting_lifetimes(lifetime,node_id,user_id,protocol,baseline_sequence,baseline_upload_bytes,baseline_download_bytes,baseline_terminal,sequence,upload_bytes,download_bytes,terminal) VALUES('maintenance-preserved-lifetime',$2,$1,'wireguard',1,0,0,false,2,1701,3102,false)`,
		} {
			args := []any{resource}
			if i == 2 {
				args = append(args, r.NodeID)
			}
			if _, err := tx.Exec(ctx, q, args...); err != nil {
				return err
			}
		}
		return nil
	}) != nil {
		t.Fatal("cannot seed actual known accounting")
	}
	before := maintenanceRows(t, p, ctx)
	for i := 0; i < 2; i++ {
		if err := migrateBootstrapSchema(ctx, p, r); err != nil {
			t.Fatalf("existing database maintenance failed: %v", err)
		}
		if err := finishBootstrapSchema(ctx, p, r); err != nil {
			t.Fatalf("maintenance attempted fresh setup: %v", err)
		}
		if got := maintenanceRows(t, p, ctx); got != before {
			t.Fatal("maintenance changed administrator, sessions, audit or bootstrap witness")
		}
		var registrations int
		if p.QueryRow(ctx, `SELECT (SELECT count(*) FROM user_locations)+(SELECT count(*) FROM wireguard_interfaces)`).Scan(&registrations) != nil || registrations != 1 {
			t.Fatal("maintenance registered a location or interface")
		}
	}
}

func TestInstallPostgresMaintenancePGCancelledAndClosedPool(t *testing.T) {
	for _, name := range []string{"cancelled", "closed-pool"} {
		t.Run(name, func(t *testing.T) {
			p, ctx := maintenanceDatabase(t, true)
			r := seedMaintenance(t, p, ctx)
			if name == "closed-pool" {
				p.Close()
			} else {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			err := migrateBootstrapSchema(ctx, p, r)
			if err == nil || strings.Contains(err.Error(), r.Admin.Username) || strings.Contains(err.Error(), r.Admin.PasswordHash) {
				t.Fatal("maintenance storage error accepted or leaked private material")
			}
		})
	}
}

func TestInstallPostgresMaintenanceFormattingIsRedacted(t *testing.T) {
	r := maintenanceRequest()
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if got := fmt.Sprintf(format, r); got != "install.PostgresRequest[redacted]" {
			t.Fatal("request formatting leaked private material")
		}
	}
}

func TestInstallPostgresMaintenancePGAcceptsCompletedSetupTokenInstall(t *testing.T) {
	p, ctx := maintenanceDatabase(t, true)
	r := seedMaintenance(t, p, ctx)
	r.Admin.SetupTokenHash = strings.Repeat("c", 64)
	digest := sha256.Sum256([]byte(r.Admin.SetupTokenHash))
	if _, err := p.Exec(ctx, `UPDATE apadana_install_bootstrap SET admin_id=NULL,admin_verifier_hash=$1`, digest[:]); err != nil {
		t.Fatal("cannot alter synthetic witness")
	}
	if err := migrateBootstrapSchema(ctx, p, r); err != nil {
		t.Fatalf("completed setup-token install rejected: %v", err)
	}
}
