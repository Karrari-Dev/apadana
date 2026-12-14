//go:build linux

package install

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sys/unix"
)

type postgresRequest struct {
	Version                                    int
	NodeID, InterfaceID, RequestHash, SystemID string
	PublicKey                                  [32]byte
	WireGuard                                  WireGuardSpec
	Admin                                      bootstrapAdmin
	Maintenance                                bool `json:"maintenance,omitempty"`
}

func (postgresRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "install.PostgresRequest[redacted]")
}

type postgresResponse struct {
	Version int  `json:"version"`
	OK      bool `json:"ok"`
}

func initializePostgres(ctx context.Context, s *installState) error {
	major, e := installedPostgresMajor()
	if e != nil {
		return e
	}
	expectedVersion := strconv.Itoa(major) + "\n"
	if _, e := os.Lstat(postgresData + "/PG_VERSION"); e == nil {
		b, e := readPGFile("PG_VERSION", s.own.PostgresUID, 16)
		if e != nil || string(b) != expectedVersion {
			return ErrDrift
		}

		return recordPGIdentity(ctx, s)
	} else if !errors.Is(e, os.ErrNotExist) {
		return ErrStorage
	}
	entries, e := os.ReadDir(postgresData)
	if e != nil {
		return ErrStorage
	}
	if len(entries) != 0 {
		return ErrPartial
	}
	out, e := runTool(ctx, toolInitdb, []string{"-D", postgresData, "--auth-local=peer", "--auth-host=reject", "--encoding=UTF8", "--locale=C", "--no-instructions"}, nil, s.own.PostgresUID, s.own.PostgresGID)
	clear(out)
	if e != nil {
		return e
	}
	b, e := readPGFile("PG_VERSION", s.own.PostgresUID, 16)
	if e != nil || string(b) != expectedVersion {
		return ErrDrift
	}
	return recordPGIdentity(ctx, s)
}
func readPGFile(name string, uid uint32, max int64) ([]byte, error) {

	if name != "PG_VERSION" {
		return nil, ErrInvalid
	}
	parent, e := openParent(postgresData)
	if e != nil {
		return nil, e
	}
	defer unix.Close(parent)
	dir, e := unix.Openat(parent, "postgresql", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrStorage
	}
	defer unix.Close(dir)
	var ds unix.Stat_t
	if unix.Fstat(dir, &ds) != nil || ds.Uid != uid || ds.Mode&07777 != 0700 {
		return nil, ErrDrift
	}
	fd, e := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrStorage
	}
	f := os.NewFile(uintptr(fd), "owned-pg-metadata")
	defer f.Close()
	var a, b unix.Stat_t
	if unix.Fstat(fd, &a) != nil || a.Mode&unix.S_IFMT != unix.S_IFREG || a.Uid != uid || a.Nlink != 1 || a.Mode&022 != 0 || a.Size > max {
		return nil, ErrDrift
	}
	raw, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(raw)) > max || unix.Fstat(fd, &b) != nil || fileIdentityOf(a) != fileIdentityOf(b) {
		clear(raw)
		return nil, ErrDrift
	}
	return raw, nil
}

func requestPostgresBootstrap(ctx context.Context, s installState, r Request) error {
	return requestPostgresBootstrapMode(ctx, s, r, false)
}

func requestPostgresBootstrapMode(ctx context.Context, s installState, r Request, maintenance bool) error {
	if e := s.verifyFile(productBinary); e != nil {
		return e
	}
	wg, err := registeredWireGuard(r.WireGuard, maintenance)
	if err != nil {
		return err
	}
	pair, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		return ErrStorage
	}
	parentFile := os.NewFile(uintptr(pair[0]), "bootstrap-parent")
	childFile := os.NewFile(uintptr(pair[1]), "bootstrap-child")
	defer childFile.Close()
	conn, e := net.FileConn(parentFile)
	parentFile.Close()
	if e != nil {
		return ErrStorage
	}
	defer conn.Close()
	bounded, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(bounded, productBinary, "postgres-bootstrap")
	cmd.ExtraFiles = []*os.File{childFile}
	cmd.Env = []string{"PATH=/usr/bin:/usr/sbin", "HOME=/nonexistent", "LANG=C", "LC_ALL=C"}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: &syscall.Credential{Uid: s.own.PostgresUID, Gid: s.own.PostgresGID, Groups: []uint32{s.own.PostgresGID, s.own.APIGID}}}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		e := unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
		if errors.Is(e, unix.ESRCH) {
			return os.ErrProcessDone
		}
		return e
	}
	cmd.WaitDelay = time.Second
	out, errout := &boundedOutput{max: 4096}, &boundedOutput{max: 4096}
	cmd.Stdout = out
	cmd.Stderr = errout
	defer clear(out.b)
	defer clear(errout.b)

	if e = s.verifyFile(productBinary); e != nil {
		return e
	}
	if e = cmd.Start(); e != nil {
		return ErrDependency
	}
	childFile.Close()
	joined := false
	defer func() {
		if !joined {
			_ = cmd.Cancel()
			_ = cmd.Wait()
		}
	}()
	_ = conn.SetDeadline(time.Now().Add(110 * time.Second))
	stop := context.AfterFunc(bounded, func() { _ = conn.Close() })
	defer stop()
	raw, e := json.Marshal(postgresRequest{Version: 1, NodeID: s.own.NodeID, InterfaceID: s.own.InterfaceID, RequestHash: s.own.RequestSHA256, SystemID: s.own.PostgresSystemID, PublicKey: s.material.WGPublic, WireGuard: wg, Admin: s.admin, Maintenance: maintenance})
	defer clear(raw)
	if e != nil || len(raw) > maxInputBytes {
		return ErrInvalid
	}
	if _, e = conn.Write(append(raw, '\n')); e != nil {
		return installError(bounded, e)
	}
	var response postgresResponse
	reply, e := readFrame(conn, 4096)
	defer clear(reply)
	if e != nil || decodeStrict(reply, 4096, &response) != nil || response.Version != 1 || !response.OK {
		return installError(bounded, ErrPartial)
	}
	e = cmd.Wait()
	joined = true
	if e != nil || out.overflow || errout.overflow || bounded.Err() != nil {
		return installError(bounded, ErrDependency)
	}
	return nil
}
func readFrame(r io.Reader, max int) ([]byte, error) {
	var raw []byte
	var b [1]byte
	for len(raw) <= max {
		n, e := r.Read(b[:])
		if n == 1 {
			if b[0] == '\n' {
				return raw, nil
			}
			raw = append(raw, b[0])
		}
		if e != nil {
			return nil, ErrStorage
		}
	}
	clear(raw)
	return nil, ErrInvalid
}

func PostgresBootstrap(ctx context.Context) error {
	if e := checkContext(ctx); e != nil {
		return e
	}
	u, e := user.Lookup("postgres")
	if e != nil {
		return ErrDenied
	}
	uid, _, e := numericIdentity(u)
	if e != nil || uint32(os.Geteuid()) != uid {
		return ErrDenied
	}
	if typ, e := unix.GetsockoptInt(3, unix.SOL_SOCKET, unix.SO_TYPE); e != nil || typ != unix.SOCK_STREAM {
		return ErrDenied
	}
	addr, e := unix.Getpeername(3)
	if e != nil {
		return ErrDenied
	}
	if _, ok := addr.(*unix.SockaddrUnix); !ok {
		return ErrDenied
	}
	peer, e := unix.GetsockoptUcred(3, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if e != nil || peer.Uid != 0 {
		return ErrDenied
	}
	f := os.NewFile(3, "root-bootstrap-channel")
	conn, e := net.FileConn(f)
	f.Close()
	if e != nil {
		return ErrDenied
	}
	defer conn.Close()
	bounded, cancel := context.WithTimeout(ctx, 110*time.Second)
	defer cancel()
	_ = conn.SetDeadline(time.Now().Add(105 * time.Second))
	stop := context.AfterFunc(bounded, func() { _ = conn.Close() })
	defer stop()
	raw, e := readFrame(conn, maxInputBytes)
	defer clear(raw)
	var req postgresRequest
	if e != nil || decodeStrict(raw, maxInputBytes, &req) != nil || !bytes.Equal(raw, mustJSON(req)) || req.Version != 1 || !uuid(req.NodeID) || !uuid(req.InterfaceID) || !hexLower(req.RequestHash, 64) || req.PublicKey == ([32]byte{}) || !validSystemID(req.SystemID) || !req.Admin.valid() {
		return ErrInvalid
	}
	defer req.Admin.clear()
	if e = bootstrapDatabase(bounded, req); e != nil {
		return installError(bounded, e)
	}
	_, e = conn.Write([]byte("{\"version\":1,\"ok\":true}\n"))
	return installError(bounded, e)
}

func bootstrapPool(ctx context.Context, database string) (*pgxpool.Pool, error) {
	if database != "postgres" && database != "apadana" {
		return nil, ErrInvalid
	}
	fd, e := unix.MemfdCreate("apadana-bootstrap-service", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if e != nil {
		return nil, ErrDependency
	}
	f := os.NewFile(uintptr(fd), "anonymous-pg-service")
	defer f.Close()
	if _, e = f.WriteString("[apadana-fixed-peer]\n"); e != nil {
		return nil, ErrStorage
	}
	const seals = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
	if _, e = unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, seals); e != nil {
		return nil, ErrStorage
	}
	dsn := "host=" + postgresSocket + " port=5432 user=postgres dbname=" + database + " password='' passfile=/dev/null service=apadana-fixed-peer servicefile=/proc/self/fd/" + strconv.Itoa(fd) + " application_name=apadana-installer connect_timeout=3 sslmode=disable sslkey='' sslcert='' sslrootcert='' sslpassword='' sslsni=1 sslnegotiation=postgres target_session_attrs=read-write timezone=UTC options='' min_protocol_version=3.0 max_protocol_version=3.0 channel_binding=disable require_auth=none"
	c, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		return nil, ErrStorage
	}
	c.MaxConns = 2
	c.MinConns = 0
	c.ConnConfig.Host = postgresSocket
	c.ConnConfig.Port = 5432
	c.ConnConfig.Database = database
	c.ConnConfig.User = "postgres"
	c.ConnConfig.Password = ""
	c.ConnConfig.TLSConfig = nil
	c.ConnConfig.Fallbacks = nil
	c.ConnConfig.RuntimeParams = map[string]string{"application_name": "apadana-installer", "search_path": "public", "timezone": "UTC"}
	p, e := pgxpool.NewWithConfig(ctx, c)
	if e != nil {
		return nil, ErrStorage
	}
	version, e := readPGFile("PG_VERSION", uint32(os.Geteuid()), 16)
	if e != nil {
		p.Close()
		return nil, e
	}
	major, e := postgresMajor(strings.TrimSuffix(string(version), "\n"))
	if e != nil {
		p.Close()
		return nil, e
	}
	var valid bool
	if e = p.QueryRow(ctx, `SELECT current_user='postgres' AND session_user='postgres' AND inet_server_addr() IS NULL AND current_setting('data_directory')=$1 AND current_setting('server_version_num')::integer / 10000 = $2`, postgresData, major).Scan(&valid); e != nil || !valid {
		p.Close()
		return nil, ErrConflict
	}
	return p, nil
}

func bootstrapDatabase(ctx context.Context, r postgresRequest) error {
	p, e := bootstrapPool(ctx, "postgres")
	if e != nil {
		return e
	}
	defer p.Close()
	var systemID string
	if e = p.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&systemID); e != nil || systemID != r.SystemID {
		return ErrDrift
	}
	marker := "apadana:" + r.NodeID
	var roleComment *string
	var unsafe bool
	e = p.QueryRow(ctx, `SELECT shobj_description(a.oid,'pg_authid'),a.rolsuper OR a.rolcreatedb OR a.rolcreaterole OR a.rolreplication OR a.rolbypassrls OR NOT a.rolcanlogin OR NOT a.rolinherit OR a.rolpassword IS NOT NULL OR a.rolvaliduntil IS NOT NULL OR a.rolconnlimit<>-1 OR EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=a.oid) FROM pg_authid a WHERE a.rolname='apadana'`).Scan(&roleComment, &unsafe)
	if errors.Is(e, pgx.ErrNoRows) {
		if r.Maintenance {
			return ErrDrift
		}
		if e = pgx.BeginFunc(ctx, p, func(tx pgx.Tx) error {
			_, e := tx.Exec(ctx, "CREATE ROLE apadana LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS; COMMENT ON ROLE apadana IS '"+marker+"'")
			return e
		}); e != nil {
			return ErrStorage
		}
	} else if e != nil || unsafe || roleComment == nil || *roleComment != marker {
		return ErrConflict
	}

	var dbComment *string
	var dbOwner string
	var canConnect bool
	e = p.QueryRow(ctx, `SELECT shobj_description(oid,'pg_database'),pg_get_userbyid(datdba),datallowconn FROM pg_database WHERE datname='apadana'`).Scan(&dbComment, &dbOwner, &canConnect)
	if errors.Is(e, pgx.ErrNoRows) {
		if r.Maintenance {
			return ErrDrift
		}
		if _, e = p.Exec(ctx, `CREATE DATABASE apadana OWNER postgres TEMPLATE template0 ENCODING 'UTF8'`); e != nil {
			return ErrStorage
		}
		if _, e = p.Exec(ctx, "COMMENT ON DATABASE apadana IS '"+marker+"'"); e != nil {
			return ErrStorage
		}
	} else if e != nil || dbComment == nil || *dbComment != marker || dbOwner != "postgres" || !canConnect {
		return ErrConflict
	}
	db, e := bootstrapPool(ctx, "apadana")
	if e != nil {
		return e
	}
	defer db.Close()
	if e = migrateBootstrapSchema(ctx, db, r); e != nil {
		return e
	}

	if e = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		_, e := tx.Exec(ctx, `REVOKE ALL ON DATABASE apadana FROM PUBLIC; GRANT CONNECT ON DATABASE apadana TO apadana; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT USAGE ON SCHEMA public TO apadana; GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO apadana; GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA public TO apadana; REVOKE INSERT,UPDATE,DELETE ON schema_migrations FROM apadana; GRANT SELECT ON schema_migrations TO apadana; DO $installer$ BEGIN IF to_regclass('public.apadana_install_bootstrap') IS NOT NULL THEN REVOKE ALL ON apadana_install_bootstrap FROM PUBLIC,apadana; END IF; END $installer$`)
		return e
	}); e != nil {
		return ErrStorage
	}
	return finishBootstrapSchema(ctx, db, r)
}

func migrateBootstrapSchema(ctx context.Context, db *pgxpool.Pool, r postgresRequest) error {
	if e := checkContext(ctx); e != nil {
		return e
	}
	if r.Maintenance {
		if e := verifyPreparedBootstrap(ctx, db, r); e != nil {
			return e
		}
	}
	if e := postgres.Migrate(ctx, db); e != nil {
		return installError(ctx, ErrStorage)
	}
	return nil
}

func verifyPreparedBootstrap(ctx context.Context, db *pgxpool.Pool, r postgresRequest) error {
	digest := sha256.Sum256([]byte(verifierMaterial(r.Admin)))
	var node, request, phase string
	var saved []byte
	defer func() { clear(saved) }()
	var adminID, initialID *int64
	var completedAt *time.Time
	var exists bool
	e := db.QueryRow(ctx, `SELECT i.node_id::text,i.request_hash,i.admin_verifier_hash,i.phase,i.admin_id,b.initial_admin_id,b.completed_at,EXISTS(SELECT 1 FROM identity_admins a WHERE a.id=b.initial_admin_id) FROM apadana_install_bootstrap i CROSS JOIN identity_bootstrap b WHERE i.id=1 AND b.id=1`).Scan(&node, &request, &saved, &phase, &adminID, &initialID, &completedAt, &exists)
	if e != nil || node != r.NodeID || request != r.RequestHash || !bytes.Equal(saved, digest[:]) || phase != "complete" {
		return installError(ctx, ErrDrift)
	}
	if adminID == nil {
		if r.Admin.SetupTokenHash != "" && initialID != nil && *initialID > 0 && completedAt != nil && exists {
			return nil
		}
		var admins int
		if db.QueryRow(ctx, `SELECT count(*) FROM identity_admins`).Scan(&admins) != nil || admins != 0 {
			return installError(ctx, ErrDrift)
		}
		return nil
	}
	if *adminID <= 0 || initialID == nil || *initialID != *adminID || completedAt == nil || !exists {
		return installError(ctx, ErrDrift)
	}
	return nil
}

func verifierMaterial(a bootstrapAdmin) string {
	if a.SetupTokenHash != "" {
		return a.SetupTokenHash
	}
	return a.PasswordHash
}

func finishBootstrapSchema(ctx context.Context, db *pgxpool.Pool, r postgresRequest) error {
	if r.Maintenance {

		return nil
	}
	us, e := users.NewStore(db)
	if e != nil {
		return ErrStorage
	}
	wg, e := postgres.NewWireGuardStore(db)
	if e != nil {
		return ErrStorage
	}
	if e = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if e := us.RegisterLocationTx(ctx, tx, users.Location{ID: 1, NodeID: r.NodeID, Name: "Panel server", Main: true}); e != nil {
			return e
		}
		return wg.RegisterInterfaceTx(ctx, tx, postgres.WGInterface{ID: r.InterfaceID, NodeID: r.NodeID, Pool: r.WireGuard.Pool, ServerAddress: r.WireGuard.ServerAddress, PublicKey: r.PublicKey, Endpoint: r.WireGuard.Endpoint, DNS: r.WireGuard.DNS})
	}); e != nil {
		return ErrStorage
	}
	return setupPreparedAdmin(ctx, db, r)
}

func setupPreparedAdmin(ctx context.Context, p *pgxpool.Pool, r postgresRequest) error {
	if _, e := p.Exec(ctx, `CREATE TABLE IF NOT EXISTS apadana_install_bootstrap(id integer PRIMARY KEY CHECK(id=1), node_id uuid NOT NULL,request_hash text NOT NULL,admin_verifier_hash bytea NOT NULL,phase text NOT NULL CHECK(phase IN ('planned','complete')),admin_id bigint); REVOKE ALL ON apadana_install_bootstrap FROM PUBLIC,apadana`); e != nil {
		return ErrStorage
	}
	digest := sha256.Sum256([]byte(verifierMaterial(r.Admin)))
	var node, request, phase string
	var saved []byte
	var adminID *int64
	e := p.QueryRow(ctx, `SELECT node_id::text,request_hash,admin_verifier_hash,phase,admin_id FROM apadana_install_bootstrap WHERE id=1`).Scan(&node, &request, &saved, &phase, &adminID)
	if errors.Is(e, pgx.ErrNoRows) {
		if _, e = p.Exec(ctx, `INSERT INTO apadana_install_bootstrap(id,node_id,request_hash,admin_verifier_hash,phase) VALUES(1,$1,$2,$3,'planned')`, r.NodeID, r.RequestHash, digest[:]); e != nil {
			return ErrStorage
		}
		phase = "planned"
	} else if e != nil || node != r.NodeID || request != r.RequestHash || !bytes.Equal(saved, digest[:]) {
		return ErrConflict
	}
	store, e := identity.NewStore(p)
	if e != nil {
		return ErrStorage
	}
	needed, e := store.Status(ctx)
	if e != nil {
		return ErrStorage
	}
	if phase == "complete" {
		if r.Admin.SetupTokenHash != "" && adminID == nil {
			return nil
		}
		var current *int64
		if e = p.QueryRow(ctx, `SELECT initial_admin_id FROM identity_bootstrap WHERE id=1`).Scan(&current); e != nil || needed || adminID == nil || current == nil || *current != *adminID {
			return ErrDrift
		}
		return nil
	}
	if r.Admin.SetupTokenHash != "" {
		raw, conv := hex.DecodeString(r.Admin.SetupTokenHash)
		if conv != nil || len(raw) != 32 {
			return ErrInvalid
		}
		if _, e = p.Exec(ctx, `INSERT INTO panel_setup(id, token_hash) VALUES(1,$1) ON CONFLICT (id) DO NOTHING`, raw); e != nil {
			return ErrStorage
		}
		if _, e = p.Exec(ctx, `UPDATE apadana_install_bootstrap SET phase='complete' WHERE id=1 AND phase='planned'`); e != nil {
			return ErrStorage
		}
		return nil
	}
	var admin identity.Admin
	if needed {
		admin, e = store.Setup(ctx, r.Admin.Username, r.Admin.PasswordHash, r.Admin.TokenHash, time.Now().UTC().Add(time.Hour))
		if e != nil {
			return ErrStorage
		}
	} else {
		c, e := store.Credential(ctx, r.Admin.Username)
		if e != nil || c.PasswordHash != r.Admin.PasswordHash || !c.Enabled || c.Role != "admin" {
			return ErrConflict
		}
		admin = c.Admin
	}
	if e = store.Logout(ctx, r.Admin.TokenHash); e != nil {
		return ErrStorage
	}
	if _, e = p.Exec(ctx, `UPDATE apadana_install_bootstrap SET phase='complete',admin_id=$1 WHERE id=1 AND phase='planned'`, admin.ID); e != nil {
		return ErrStorage
	}
	return nil
}
