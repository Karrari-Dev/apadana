package panelapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"apadana.local/apadana/internal/app/panelui"
	"apadana.local/apadana/internal/app/sslhost"
	"apadana.local/apadana/internal/panel/apikey"
	"apadana.local/apadana/internal/panel/backup"
	"apadana.local/apadana/internal/panel/httpapi"
	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/nodesvc"
	"apadana.local/apadana/internal/panel/panellog"
	"apadana.local/apadana/internal/panel/panelsettings"
	"apadana.local/apadana/internal/panel/protocolsettings"
	"apadana.local/apadana/internal/panel/resellersvc"
	"apadana.local/apadana/internal/panel/telegramalert"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/panel/wgservice"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/processowner"
	"apadana.local/apadana/internal/platform/secretbox"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func poolConfig(c PGConfig) (*pgxpool.Config, error) {
	if !pgSocket(c.SocketDirectory) || !pgName(c.Database) || !pgName(c.User) || c.MaxConns < 1 || c.MaxConns > 16 {
		return nil, ErrConfig
	}
	servicePin, closeService, err := fixedPGService()
	if err != nil {
		return nil, err
	}
	defer closeService()

	dsn := "host=" + c.SocketDirectory + " port=5432 user=" + c.User + " dbname=" + c.Database +
		" password='' passfile=/dev/null " + servicePin + " application_name=apadana-panel-serve connect_timeout=3" +
		" sslmode=disable sslkey='' sslcert='' sslrootcert='' sslpassword='' sslsni=1 sslnegotiation=postgres" +
		" target_session_attrs=read-write timezone=UTC options='' min_protocol_version=3.0 max_protocol_version=3.0 channel_binding=disable require_auth=none"
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, ErrConfig
	}
	cfg.MaxConns = c.MaxConns
	cfg.MinConns = 0
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.HealthCheckPeriod = 30 * time.Second
	cfg.ConnConfig.Host = c.SocketDirectory
	cfg.ConnConfig.Port = 5432
	cfg.ConnConfig.Database = c.Database
	cfg.ConnConfig.User = c.User
	cfg.ConnConfig.Password = ""
	cfg.ConnConfig.TLSConfig = nil
	cfg.ConnConfig.Fallbacks = nil
	cfg.ConnConfig.ConnectTimeout = 3 * time.Second
	cfg.ConnConfig.StatementCacheCapacity = 64
	cfg.ConnConfig.RuntimeParams = map[string]string{"application_name": "apadana-panel-serve", "search_path": "public", "timezone": "UTC", "jit": "off"}
	return cfg, nil
}

func OpenPool(ctx context.Context, c PGConfig) (*pgxpool.Pool, error) {
	return openPool(ctx, c)
}

func openPool(ctx context.Context, c PGConfig) (*pgxpool.Pool, error) {
	pool, err := dialPool(ctx, c)
	if err != nil {
		return nil, err
	}
	var sameUser, unixSocket bool
	if err = pool.QueryRow(ctx, `SELECT current_user=$1 AND session_user=$1,inet_server_addr() IS NULL`, c.User).Scan(&sameUser, &unixSocket); err != nil || !sameUser || !unixSocket {
		pool.Close()
		return nil, startupFailure("database identity")
	}
	if err = postgres.CheckMigrations(ctx, pool); err != nil {
		pool.Close()
		return nil, startupFailure("database migrations")
	}
	return pool, nil
}

func dialPool(ctx context.Context, c PGConfig) (*pgxpool.Pool, error) {
	wait := 250 * time.Millisecond
	for attempt := 1; ; attempt++ {
		cfg, err := poolConfig(c)
		if err != nil {
			return nil, err
		}
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err == nil {
			if err = pool.Ping(ctx); err == nil {
				return pool, nil
			}
			pool.Close()
		}
		if ctx.Err() != nil {
			return nil, startupFailure("database connect")
		}
		log.Printf("panel api startup: database not ready (attempt %d), retrying", attempt)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, startupFailure("database connect")
		case <-timer.C:
		}
		wait = min(wait*2, 2*time.Second)
	}
}

func startupStopped(stage string, err error) error {
	log.Printf("panel api stopped: startup: %s", stage)
	return err
}

type startupFailure string

func (e startupFailure) Error() string { return ErrStorage.Error() + ": " + string(e) }

func (e startupFailure) Unwrap() error { return ErrStorage }

func Run(parent context.Context, in Config) (result error) {
	if parent == nil {
		return ErrConfig
	}
	if err := parent.Err(); err != nil {
		return err
	}
	if err := platformAllowed(); err != nil {
		return startupStopped("platform", err)
	}
	c, err := validated(in)
	if err != nil {
		return startupStopped("config", err)
	}
	owner, err := processowner.Acquire(c.RuntimeDirectory)
	if err != nil {
		log.Printf("panel api stopped at run.go:123")
		return ErrRuntime
	}
	defer func() {
		if owner.Close() != nil && result == nil {
			log.Printf("panel api stopped at run.go:127")
			result = ErrRuntime
		}
	}()
	startup, cancelStartup := context.WithTimeout(parent, 30*time.Second)
	defer cancelStartup()
	tlsConfig, err := loadTLS(c)
	if err != nil {
		return startupStopped("tls", err)
	}
	box, openVPNKey, err := secretbox.LoadActive(c.SecretKeyringFile)
	if err != nil {
		return startupStopped("secret keyring", ErrConfig)
	}
	defer clear(openVPNKey[:])
	pool, err := openPool(startup, c.Postgres)
	if err != nil {
		var stage startupFailure
		if errors.As(err, &stage) {
			return startupStopped(string(stage), err)
		}
		return startupStopped("database", err)
	}
	defer pool.Close()
	ids, err := identity.NewStore(pool)
	if err != nil {
		return startupStopped("identity store", ErrStorage)
	}
	userStore, err := users.NewStore(pool)
	if err != nil {
		return startupStopped("user store", ErrStorage)
	}
	wg, err := postgres.NewWireGuardStore(pool)
	if err != nil {
		return startupStopped("wireguard store", ErrStorage)
	}
	location, err := userStore.GetLocation(startup, 1)
	if err != nil || !location.Main || location.NodeID != c.NodeID {
		return startupStopped("main location", ErrStorage)
	}
	if _, err = wg.GetInterface(startup, c.NodeID, c.InterfaceID); err != nil {
		return startupStopped("wireguard interface row", ErrStorage)
	}
	secrets, err := postgres.NewSecretStore(pool)
	if err != nil {
		return startupStopped("secret store", ErrStorage)
	}
	service, err := wgservice.New(wgservice.Config{Pool: pool, Identity: ids, Users: userStore, WireGuard: wg, Secrets: secrets, Box: box, Interfaces: map[string]string{c.NodeID: c.InterfaceID}, OpenVPNKeyID: box.ActiveID(), OpenVPNKey: openVPNKey})
	if err != nil {
		log.Printf("panel api stopped at run.go:171")
		return ErrRuntime
	}
	auth, err := httpapi.NewAuthHandler(ids, httpapi.AuthConfig{Origin: c.Origin, MaxInFlight: 16})
	if err != nil {
		log.Printf("panel api stopped at run.go:175")
		return ErrRuntime
	}
	export, err := httpapi.NewWireGuardExportHandler(service, c.Origin)
	if err != nil {
		log.Printf("panel api stopped at run.go:183")
		return ErrRuntime
	}
	anyconnect, err := httpapi.NewAnyConnectExportHandler(service, c.Origin)
	if err != nil {
		log.Printf("panel api stopped at run.go:187")
		return ErrRuntime
	}
	l2tpExport, err := httpapi.NewL2TPExportHandler(service, c.Origin)
	if err != nil {
		log.Printf("panel api stopped at run.go:191")
		return ErrRuntime
	}
	openvpnExport, err := httpapi.NewOpenVPNExportHandler(service, c.Origin)
	if err != nil {
		log.Printf("panel api stopped at run.go:195")
		return ErrRuntime
	}
	catalog, err := httpapi.NewCatalogHandler(service, c.Origin)
	if err != nil {
		log.Printf("panel api stopped at run.go:199")
		return ErrRuntime
	}
	nodeService, err := nodesvc.New(pool)
	if err != nil {
		log.Printf("panel api stopped at run.go:203")
		return ErrRuntime
	}
	nodeService.TrustCertificate(c.TLSCertificateFile)
	remoteNodes, err := httpapi.NewRemoteNodesHandler(nodeService, ids, c.Origin)
	if err != nil {
		log.Printf("panel api stopped at run.go:208")
		return ErrRuntime
	}
	httpapi.SetNodeAccounts(remoteNodes, service.NodeDesiredPage)
	httpapi.SetNodeLimits(remoteNodes, service.NodeLimits)
	nodesvc.CloseRemote = service.CloseRemoteUsers
	resellers, err := resellersvc.Open(pool, c.Origin)
	if err != nil {
		log.Printf("panel api stopped at run.go:215")
		return ErrRuntime
	}
	if err = resellers.Refresh(startup); err != nil {
		log.Printf("panel api stopped at run.go:218")
		return ErrRuntime
	}
	resellerHTTP, err := httpapi.NewResellersHandler(resellers, service, ids, c.Origin)
	if err != nil {
		log.Printf("panel api stopped at run.go:222")
		return ErrRuntime
	}
	httpapi.BindResellerNodes(remoteNodes)
	_, listenPortText, err := net.SplitHostPort(c.ListenAddress)
	listenPort, convErr := strconv.Atoi(listenPortText)
	if err != nil || convErr != nil {
		return startupStopped("listen address", ErrConfig)
	}
	originURL, err := url.Parse(c.Origin)
	if err != nil {
		return startupStopped("origin", ErrConfig)
	}
	subPort := c.SubscriptionPort
	if subPort == 0 {
		subPort = panelsettings.DefaultSubscriptionPort
	}
	settingsStore, err := panelsettings.OpenWithPorts(pool, listenPort, subPort, originURL.Hostname())
	if err == nil {
		httpapi.PanelHTTPSLocked = settingsStore.PanelLocked
	}
	if err != nil {
		log.Printf("panel api stopped at run.go:239")
		return ErrRuntime
	}
	nodesvc.PanelAddress = func() string { return settingsStore.NodeOrigin(c.Origin) }
	protocolsettings.PSKNodes = func() []protocolsettings.PSKNode {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		nodes, err := nodeService.List(ctx)
		if err != nil {
			return nil
		}
		out := make([]protocolsettings.PSKNode, 0, len(nodes))
		for _, node := range nodes {
			l2tp := false
			for _, name := range node.Protocols {
				if name == "l2tp" {
					l2tp = true
				}
			}
			if !l2tp {
				continue
			}
			online := node.Status == "active" && node.LastHeartbeat != nil && time.Since(*node.LastHeartbeat) < 2*time.Minute
			out = append(out, protocolsettings.PSKNode{ID: node.ID, Name: node.Name, Online: online})
		}
		return out
	}
	protocolsettings.UsePSKStore(pool)
	protocolsettings.PSKPanel = func() (int64, string) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var id int64
		var name string
		err := pool.QueryRow(ctx, `SELECT id, name FROM user_locations WHERE is_main LIMIT 1`).Scan(&id, &name)
		if err != nil || id <= 0 || strings.TrimSpace(name) == "" {
			return 1, "Panel server"
		}
		return id, strings.TrimSpace(name)
	}
	protocolsettings.EnqueuePSK = func(nodeID int64, rotationID, key string) error {
		payload, err := json.Marshal(map[string]string{"psk": key, "rotation_id": rotationID})
		if err != nil {
			return err
		}
		return nodeService.Enqueue(context.Background(), nodeID, "psk", payload)
	}
	nodesvc.OnCommandAck = func(nodeID int64, kind, rotation, note string) {
		if kind == "psk" {
			protocolsettings.NoteAppliedDetail(nodeID, rotation, note)
		}
	}
	nodesvc.OnCommandFail = func(nodeID int64, kind, rotation, reason string) {
		if kind == "psk" {
			protocolsettings.NoteFailed(nodeID, rotation, reason)
		}
	}
	protocolsettings.AfterSharedKey = func(key, rotation string) {
		payload, err := json.Marshal(map[string]string{"psk": key, "rotation_id": rotation})
		if err != nil {
			return
		}
		rows, err := pool.Query(context.Background(), `SELECT id FROM remote_nodes WHERE 'l2tp'=ANY(protocols)`)
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				_ = nodeService.Enqueue(context.Background(), id, "psk", payload)
			}
		}
	}
	wgservice.ExportHost = settingsStore.ExportHost
	wgservice.ExportListener = func(protocol string) (string, bool) {
		if protocol == "openvpn_tcp" {
			text, readErr := exchangeListener("openvpn", 0, 0, "", "secondary\n")
			if readErr != nil || strings.TrimSpace(text) == "" {
				return "", false
			}
			return text, true
		}
		text, readErr := exchangeListener(protocol, 0, 0, "", "")
		if readErr != nil || strings.TrimSpace(text) == "" {
			return "", false
		}
		return text, true
	}
	protocolsettings.Exchange = func(id string, port, udp int, transport, content string) (string, error) {
		return exchangeListener(id, port, udp, transport, content)
	}
	SetPanelListen(func() string {
		if port := settingsStore.PendingPort(); port > 0 {
			return strconv.Itoa(port)
		}
		return strconv.Itoa(settingsStore.ListenPort())
	})
	SetSubscriptionListen(func() string {
		v := settingsStore.Read()
		if !v.SubReady || v.SubPort <= 0 || strconv.Itoa(v.SubPort) == panelListen() {
			return ""
		}
		return strconv.Itoa(v.SubPort)
	})
	resellersvc.SetCurrentAdminHost(func() string {
		if panelListen == nil {
			return ""
		}
		port := panelListen()
		if port == "" {
			return ""
		}
		return net.JoinHostPort(originURL.Hostname(), port)
	})
	settingsHTTP, err := httpapi.NewPanelSettingsHandler(settingsStore, ids, c.Origin)
	if err != nil {
		log.Printf("panel api stopped at run.go:357")
		return ErrRuntime
	}
	httpapi.SetResellerNodes = resellers.Allowed
	resellerSurface := func(surface string, id int64, host string) panelsettings.ResellerSurface {
		return settingsStore.ResellerSurface(surface, id, host, originURL.Hostname())
	}
	resellerAccess := func(host string) (string, int64) {
		mode, owner, _ := resellerAuthority(host, resellers.DoorAddress, resellerSurface)
		return mode, owner
	}
	publicAccess := func(host string) string {
		if mode, _ := resellerAccess(host); mode != "" {
			return mode
		}
		return settingsStore.Access(host)
	}
	httpapi.SetResellerPanelLink(resellerHTTP, func(id int64, host, path string, port int) string {
		return settingsStore.ResellerPanelLink(id, host, path, port, originURL.Hostname())
	})
	plainPanel := func(host string) bool {
		return !strings.HasPrefix(c.Origin, "https://") && settingsStore.PlainPanelAuthority(host)
	}
	httpapi.SetExtraLoginOrigin(panelLoginOrigin(c.Origin, publicAccess, func(host string) bool {
		return resellers.ExtraHost(host) || plainPanel(host)
	}))
	mainLogin := panelLoginAdmit(publicAccess, func(host, role string, id int64) bool {
		if plainPanel(host) {
			return role == "admin"
		}
		return resellers.AdmitLogin(host, role, id)
	})
	httpapi.SetLoginAdmit(func(host, role string, id int64) bool {
		if mode, owner := resellerAccess(host); mode != "" {
			return (mode == "reseller-tls" || mode == "reseller-http") && role == "reseller" && id == owner
		}
		return mainLogin(host, role, id)
	})
	SetExtraAuthority(func(host string) bool {
		return resellers.ExtraHost(host) || settingsStore.PlainAuthority(host)
	})
	wgservice.AdmitReseller = func(ctx context.Context, tx pgx.Tx, in wgservice.ResellerUse) error {
		err := resellers.Admit(ctx, tx, resellersvc.Use{
			Owner: in.Owner, Volume: in.Volume, Previous: in.Previous, Speed: in.Speed,
			OpenVPN: in.OpenVPN, WireGuard: in.WireGuard, AnyConnect: in.AnyConnect, L2TP: in.L2TP,
			Nodes: in.Nodes, Creating: in.Creating, Deleting: in.Deleting, SpeedSet: in.SpeedSet,
			VolumeSet: in.VolumeSet, Reseller: in.Reseller, Activating: in.Activating,
		})
		if err == nil {
			return nil
		}
		if errors.Is(err, resellersvc.ErrLimit) {
			return wgservice.ErrResellerLimit
		}
		return wgservice.ErrInvalid
	}
	wgservice.ResolveResellerSpeed = func(ctx context.Context, owner int64, requested *int64) (*int64, error) {
		speed, err := resellers.ResolveSpeed(ctx, owner, requested)
		if err == nil {
			return speed, nil
		}
		if errors.Is(err, resellersvc.ErrLimit) {
			return nil, wgservice.ErrResellerLimit
		}
		return nil, wgservice.ErrInvalid
	}
	postgres.AfterResellerUsage = resellers.NoteCredits
	nodesvc.RecordUsage = resellers.NoteRemote
	view := &openVPNView{}
	sessions, err := httpapi.NewSessionsHandler(service, c.Origin, view)
	if err != nil {
		log.Printf("panel api stopped at run.go:398")
		return ErrRuntime
	}
	userHandler, err := httpapi.NewWireGuardUsersHandler(service, c.Origin, sessions)
	if err != nil {
		return err
	}
	speedTierHTTP, err := httpapi.NewSpeedTierPresetsHandler(service, c.Origin)
	if err != nil {
		log.Printf("panel api stopped at run.go:179")
		return ErrRuntime
	}
	subscription, err := httpapi.NewSubscriptionHandler(service, c.Origin)
	if err == nil {
		httpapi.SetSubscriptionResellerLook(subscription, func(ctx context.Context) (map[string]any, bool) {
			id, ok := wgservice.SubscriptionOwner(ctx)
			if !ok {
				return nil, false
			}
			view, err := resellers.SubAppearance(ctx, id)
			if err != nil {
				return nil, false
			}
			return view, true
		})
	}
	if err != nil {
		log.Printf("panel api stopped at run.go:415")
		return ErrRuntime
	}
	httpapi.SetSubscriptionPublisher(subscription, func(ctx context.Context, owner int64, token string) (string, string, error) {
		door, ok, err := resellers.SubscriptionDoor(ctx, owner)
		if err != nil {
			return "", "", err
		}
		if !ok {
			path, raw := settingsStore.PublicLink(token)
			return path, raw, nil
		}
		path, raw := settingsStore.ResellerLink(token, owner, door.Host, door.Path, door.SubPort, originURL.Hostname())
		return path, raw, nil
	})
	httpapi.SetSubscriptionAppearance(subscription, settingsStore.Appearance)
	httpapi.SetSubscriptionLogo(subscription, settingsStore.LogoBytes)
	ui, err := panelui.NewHandler()
	if err != nil {
		log.Printf("panel api stopped at run.go:422")
		return ErrRuntime
	}
	httpapi.RequestBackup = requestBackup
	backupHTTP, err := httpapi.NewBackupHandler(pool, ids, c.Origin, c.RuntimeDirectory, parent)
	if err != nil {
		log.Printf("panel api stopped at run.go:427")
		return ErrRuntime
	}
	trafficHTTP, err := httpapi.NewTrafficHandler(pool, ids, c.Origin)
	if err != nil {
		log.Printf("panel api stopped at run.go:431")
		return ErrRuntime
	}
	httpapi.SetTrafficLive(trafficHTTP, view)
	httpapi.SetTrafficProtocolUsage(trafficHTTP, service)
	logsHTTP, err := httpapi.NewLogsHandler(pool, ids, c.Origin)
	if err != nil {
		log.Printf("panel api stopped at run.go:436")
		return ErrRuntime
	}
	keyStore, err := apikey.New(pool)
	if err != nil {
		log.Printf("panel api stopped at run.go:440")
		return ErrRuntime
	}
	httpapi.UseAPIKeys(keyStore)
	apiKeysHTTP, err := httpapi.NewAPIKeysHandler(ids, keyStore, c.Origin)
	if err != nil {
		log.Printf("panel api stopped at run.go:445")
		return ErrRuntime
	}
	logStore := httpapi.LogsStore(logsHTTP)
	alerts := &telegramalert.Sender{Read: settingsStore.Read, Send: panelsettings.PostMessage, Keep: logStore}
	httpapi.WriteAudit = func(ctx context.Context, note panellog.Audit) { _ = logStore.RecordAudit(ctx, note) }
	httpapi.WriteEvent = func(ctx context.Context, note panellog.Event) { _ = logStore.RecordEvent(ctx, note) }
	httpapi.OnLoginFail = alerts.LoginFail
	resellersvc.OnResellerExpired = alerts.ResellerExpired
	wgservice.NotifyClosures = func(items []wgservice.ClosedNotice) {
		expired := make([]telegramalert.ExpiredEntry, 0, len(items))
		for _, item := range items {
			switch item.Kind {
			case "data":
				alerts.DataLimit(item.Username, telegramalert.FormatBytes(item.Used), telegramalert.FormatBytes(item.Limit), item.Owner)
			case "both":
				expired = append(expired, telegramalert.ExpiredEntry{Username: item.Username, Reason: item.Reason, Detail: telegramalert.FormatBytes(item.Used) + " of " + telegramalert.FormatBytes(item.Limit), Owner: item.Owner})
			default:
				detail := ""
				if item.Expiry > 0 {
					detail = "expired " + panelsettings.AlertTime(settingsStore.Read().Timezone, time.Unix(item.Expiry, 0))
				}
				expired = append(expired, telegramalert.ExpiredEntry{Username: item.Username, Reason: item.Reason, Detail: detail, Owner: item.Owner})
			}
		}
		alerts.UsersExpired(expired)
	}
	httpapi.OnLoginLock = alerts.LoginLocked
	httpapi.OnLoginOK = alerts.LoginOK
	httpapi.OnLoginWrong = alerts.LoginWrongDomain
	nodesvc.OnDegraded = func(id int64, name string, units []string) {
		alerts.NodeDegraded(id, name, units)
	}
	nodesvc.OnStatus = func(kind string, id int64, name, region, address string) {
		if kind == "offline" {
			alerts.NodeOffline(id, name, region, address)
			return
		}
		if kind == "recovered" {
			alerts.NodeRecovered(id, name, "active")
		}
	}
	router := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		privateHeaders(w)
		if r.URL.RawPath != "" || len(r.URL.Path) > 512 {
			jsonFailure(w, 404, "not found")
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v1/auth/"):
			auth.ServeHTTP(w, r)
		case r.URL.Path == "/api/v1/nodes" || strings.HasPrefix(r.URL.Path, "/api/v1/nodes/"):
			remoteNodes.ServeHTTP(w, r)
		case r.URL.Path == "/api/v1/capabilities" || strings.HasPrefix(r.URL.Path, "/api/v1/users/") && strings.HasSuffix(r.URL.Path, "/nodes"):
			catalog.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, "/api/v1/users/") && strings.HasSuffix(r.URL.Path, "/wireguard/config"):
			export.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, "/api/v1/users/") && strings.HasSuffix(r.URL.Path, "/anyconnect/export"):
			anyconnect.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, "/api/v1/users/") && strings.HasSuffix(r.URL.Path, "/l2tp/export"):
			l2tpExport.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, "/api/v1/users/") && strings.HasSuffix(r.URL.Path, "/openvpn/config"):
			openvpnExport.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, "/api/v1/users/") && (strings.HasSuffix(r.URL.Path, "/subscription") || strings.HasSuffix(r.URL.Path, "/subscription/regenerate")):
			subscription.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, "/api/v1/sub/"):
			subscription.ServeHTTP(w, r)
		case r.URL.Path == "/api/v1/users/openvpn/certificates/expiring" && r.Method == http.MethodGet:
			httpapi.ExpiringOpenVPN(service, ids, c.Origin, w, r)
		case r.URL.Path == "/api/v1/users" || strings.HasPrefix(r.URL.Path, "/api/v1/users/"):
			userHandler.ServeHTTP(w, r)
		case r.URL.Path == "/api/v1/resellers" || strings.HasPrefix(r.URL.Path, "/api/v1/resellers/"):
			resellerHTTP.ServeHTTP(w, r)
		case r.URL.Path == "/api/v1/sessions" || strings.HasPrefix(r.URL.Path, "/api/v1/sessions/"):
			sessions.ServeHTTP(w, r)
		case r.URL.Path == "/api/v1/settings/speed-tier-presets" || strings.HasPrefix(r.URL.Path, "/api/v1/settings/speed-tier-presets/"):
			speedTierHTTP.ServeHTTP(w, r)
		case r.URL.Path == "/api/v1/settings" || strings.HasPrefix(r.URL.Path, "/api/v1/settings/"):
			settingsHTTP.ServeHTTP(w, r)
		case r.URL.Path == "/api/v1/system/host":
			httpapi.HostStatus(settingsHTTP, w, r)
		case strings.HasPrefix(r.URL.Path, "/api/v1/system/services/") && strings.HasSuffix(r.URL.Path, "/journal") && r.Method == http.MethodGet:
			httpapi.HandleServiceJournal(settingsHTTP, w, r)
		case strings.HasPrefix(r.URL.Path, "/api/v1/system/services/") && strings.HasSuffix(r.URL.Path, "/restart"):
			httpapi.HandleServiceRestart(settingsHTTP, w, r)
		case strings.HasPrefix(r.URL.Path, "/api/v1/realtime/"):
			httpapi.LiveSocket(settingsHTTP, w, r)
		case strings.HasPrefix(r.URL.Path, "/api/v1/system/backups"):
			backupHTTP.ServeHTTP(w, r)
		case r.URL.Path == "/api/v1/traffic/summary" || r.URL.Path == "/api/v1/traffic/analytics" || r.URL.Path == "/api/v1/traffic/reseller-series" || r.URL.Path == "/api/v1/traffic/reseller-alerts" || r.URL.Path == "/api/v1/traffic/reseller-protocols" || r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/traffic/users/") && !strings.HasSuffix(r.URL.Path, "/reset"):
			trafficHTTP.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, "/api/v1/audit-logs"), strings.HasPrefix(r.URL.Path, "/api/v1/panel-events"):
			logsHTTP.ServeHTTP(w, r)
		case r.URL.Path == "/api/v1/api-keys" || strings.HasPrefix(r.URL.Path, "/api/v1/api-keys/"):
			apiKeysHTTP.ServeHTTP(w, r)
		case r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/"):
			jsonFailure(w, 404, "not found")
		default:
			page := r
			if settingsStore.Prefix() == "" {
				page = panelui.WithOpenLogin(r)
			}
			ui.ServeHTTP(w, page)
		}
	})
	prefixed := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if door, ok := resellers.DoorAddress(localPort(r)); ok {
			routeResellerDoor(w, r, door, router)
			return
		}
		webSettings := settingsStore.Read()
		if webSettings.SubPort != webSettings.UIPort {
			if localPort(r) == webSettings.SubPort {
				routeResellerDoor(w, r, resellersvc.DoorAddress{Subscription: true, Path: webSettings.SubPath}, router)
				return
			}
			if subscriptionRoute(r.URL.Path, webSettings.SubPath) {
				panelui.Missing(w, r)
				return
			}
		}
		prefix := settingsStore.Prefix()
		if prefix != "" {
			if next, ok := stripPanelPrefix(r, prefix); ok {
				router.ServeHTTP(w, panelui.WithPublicPrefix(next, prefix))
				return
			}
			if panelsettings.ClosedWithoutPrefix(r.URL.Path) {
				panelui.Missing(w, r)
				return
			}
		}
		if panelsettings.ClosedSubscription(r.URL.Path, settingsStore.Read().SubPath) {
			panelui.Missing(w, r)
			return
		}
		if alias, ok := panelsettings.PublicAlias(r.URL.Path, settingsStore.Read().SubPath); ok {
			router.ServeHTTP(w, withRoutePath(r, alias))
			return
		}
		router.ServeHTTP(w, r)
	})
	budget := &httpBudget{slots: make(chan struct{}, 64), next: guardResellerDoor(guardConfiguredTransport(c.Origin, prefixed), resellers.DoorAddress, resellerSurface)}
	if err := startup.Err(); err != nil {
		return startupStopped("startup deadline", err)
	}
	bindPort := settingsStore.ListenPort()
	host, _, _ := net.SplitHostPort(c.ListenAddress)
	resellers.SetPortProbe(func(port int) error {
		l, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			reason := "cannot be opened; check server permissions"
			if errors.Is(err, syscall.EADDRINUSE) {
				reason = "is already in use"
			}
			return resellersvc.PortError{Port: port, Reason: reason}
		}
		return l.Close()
	})
	listenAddr := net.JoinHostPort(host, strconv.Itoa(bindPort))
	listener, err := net.Listen("tcp", listenAddr)
	if err != nil && listenAddr != c.ListenAddress {
		listener, err = net.Listen("tcp", c.ListenAddress)
		bindPort = listenPort
		settingsStore.NoteActual(listenPort)
	}
	if err != nil {
		log.Printf("panel api stopped: listen: %v", err)
		return ErrRuntime
	}
	defer listener.Close()
	bounded := &connectionLimit{Listener: listener, slots: make(chan struct{}, 64)}
	panelTLS := func() (*tls.Config, bool) { return sharedPanelTransport(settingsStore) }
	subscriptionTLS := func() (*tls.Config, bool) { return certificateConfig(settingsStore, "subscription", 0), false }
	endpoint := liveTransport(bounded, tlsConfig, panelTLS)
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	nodeServer, nodeEndpoint, nodeBudget, err := openNodeDoor(ctx, host, c.Origin, tlsConfig, func() (*tls.Config, bool) {
		return certificateConfig(settingsStore, "panel", 0), true
	}, remoteNodes)
	if err != nil {
		return startupStopped("node API listener", err)
	}
	defer nodeEndpoint.Close()
	service.ResumeBulkJobs(ctx)
	if err := backup.FailOpen(ctx, pool); err != nil {
		return startupStopped("backup state", ErrStorage)
	}
	server := &http.Server{Handler: budget, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, TLSConfig: tlsConfig, TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}, ErrorLog: log.New(io.Discard, "", 0), BaseContext: func(net.Listener) context.Context { return ctx }}
	door := &panelDoor{}
	door.use(server)
	serveDone := make(chan error, 1)
	settingsStore.SetBinder(func(port int) (func(), func(), error) {
		if resellers.Ports()[port] || resellers.SubPorts()[port] {
			return nil, nil, panelsettings.PortUnavailable(port, "is already assigned to a reseller")
		}
		extra, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			if errors.Is(err, syscall.EADDRINUSE) {
				return nil, nil, panelsettings.PortUnavailable(port, "is already in use")
			}
			return nil, nil, panelsettings.PortUnavailable(port, "cannot be opened; check server permissions")
		}
		opened := liveTransport(extra, tlsConfig, panelTLS)
		var again *http.Server
		again = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, requestPort, _ := net.SplitHostPort(r.Host)
			if !door.current(again) && requestPort == strconv.Itoa(port) && configuredTransport(r, c.Origin) {
				if err := settingsStore.CommitPort(port); err != nil && settingsStore.ListenPort() != port {
					jsonFailure(w, http.StatusServiceUnavailable, "panel port change was not confirmed")
					return
				}
			}
			budget.ServeHTTP(w, r)
		}), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, TLSConfig: tlsConfig, TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}, ErrorLog: log.New(io.Discard, "", 0), BaseContext: func(net.Listener) context.Context { return ctx }}
		go func() {
			err := again.Serve(opened)
			if door.current(again) && ctx.Err() == nil {
				select {
				case serveDone <- err:
				default:
				}
			}
		}()
		go func() {
			<-ctx.Done()
			_ = again.Close()
		}()
		if !publicDoorOpen(originURL.Hostname(), port) {
			_ = again.Close()
			return nil, nil, panelsettings.PortUnavailable(port, "could not be reached; check the firewall")
		}
		commit := func() {
			old := door.replace(again)
			if old != nil && old != again {
				_ = old.Close()
			}
		}
		cancel := func() { _ = again.Close() }
		return commit, cancel, nil
	})
	subDoor := &panelDoor{}
	settingsStore.SetSubscriptionBinder(func(port int) error {
		if port == 0 {
			old := subDoor.replace(nil)
			if old != nil {
				go func() {
					time.Sleep(2 * time.Second)
					_ = old.Close()
				}()
			}
			return nil
		}
		if resellers.Ports()[port] || resellers.SubPorts()[port] {
			return panelsettings.PortUnavailable(port, "is already assigned to a reseller")
		}
		extra, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			if errors.Is(err, syscall.EADDRINUSE) {
				return panelsettings.PortUnavailable(port, "is already in use")
			}
			return panelsettings.PortUnavailable(port, "cannot be opened; check server permissions")
		}
		opened := liveTransport(extra, tlsConfig, subscriptionTLS)
		again := &http.Server{Handler: subscriptionDoor(budget), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, TLSConfig: tlsConfig, TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}, ErrorLog: log.New(io.Discard, "", 0), BaseContext: func(net.Listener) context.Context { return ctx }}
		go func() {
			err := again.Serve(opened)
			if subDoor.current(again) && ctx.Err() == nil {
				select {
				case serveDone <- err:
				default:
				}
			}
		}()
		go func() {
			<-ctx.Done()
			_ = again.Close()
		}()
		old := subDoor.replace(again)
		go func() {
			time.Sleep(2 * time.Second)
			if old != nil {
				_ = old.Close()
			}
		}()
		return nil
	})
	if err := settingsStore.EnsureSubscription(); err != nil {
		log.Printf("subscription listener not ready: %s", err)
	}
	settingsStore.SetCertificateIssuer(func(line string) error {
		_, err := exchangeListener("certificate", 0, 0, "", line)
		return err
	})
	settingsStore.SetCertificateImporter(func(line string) error {
		out, err := exchangeListener("certificate", 0, 0, "", line)
		if err != nil {
			return sslhost.ImportError("helper")
		}
		if out == "active" {
			return nil
		}
		code, _ := strings.CutPrefix(out, "error:")
		return sslhost.ImportError(code)
	})
	settingsStore.SetSSLChanged(resellers.RestartListeners)
	SetSSLAccess(publicAccess)
	httpapi.SetManagedTLSAccess(publicAccess)
	resellers.SetTLS(func(port int) *tls.Config {
		if id, ok := resellers.Owner(port); ok {
			return certificateConfig(settingsStore, "panel", id)
		}
		if id, ok := resellers.SubOwner(port); ok {
			return certificateConfig(settingsStore, "subscription", id)
		}
		return nil
	})
	settingsStore.SetSurfacePort(func(id int64, surface string) int {
		if surface == "panel" {
			return resellers.OwnerPort(id)
		}
		return resellers.SubscriptionPort(id)
	})
	go func() {
		err := server.Serve(endpoint)
		if door.current(server) {
			serveDone <- err
		}
	}()
	go func() {
		if err := nodeServer.Serve(nodeEndpoint); ctx.Err() == nil {
			select {
			case serveDone <- err:
			default:
			}
		}
	}()
	var joined sync.WaitGroup
	joined.Add(7)
	go func() {
		defer joined.Done()
		go resellers.ServeSubscriptions(ctx, c.ListenAddress, subscriptionDoor(budget))
		resellers.Serve(ctx, c.ListenAddress, budget)
	}()
	go func() { defer joined.Done(); bridgeLoop(ctx, c, pool, box, wg, service, view) }()
	go func() { defer joined.Done(); accessLoop(ctx, service) }()
	go func() {
		defer joined.Done()
		tick := time.NewTicker(nodesvc.ProbeInterval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				nodeService.ProbeSweep(ctx)
			}
		}
	}()
	go func() {
		defer joined.Done()
		tick := time.NewTicker(30 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				nodeService.Sweep(ctx)
				notePanelServices(alerts)
				protocolsettings.AdvancePSK()
				checkCtx, cancelCheck := context.WithTimeout(ctx, 8*time.Second)
				reconcileOpenProblems(checkCtx, pool, logStore)
				cancelCheck()
				settingsStore.SettleSSL()
				settingsStore.RenewDue()
			}
		}
	}()
	go func() {
		defer joined.Done()
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		retainAt := time.Now()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				httpapi.DeliverScheduledBackup(backupHTTP, logStore, settingsStore)
				if time.Since(retainAt) >= time.Hour {
					retainAt = time.Now()
					retainCtx, cancelRetain := context.WithTimeout(ctx, 20*time.Second)
					logStore.Retain(retainCtx)
					_, _ = postgres.RetainJobs(retainCtx, pool, time.Now())
					_, _ = postgres.CompactWireGuardHistory(retainCtx, pool, postgres.WireGuardHistoryKeep)
					cancelRetain()
				}
			}
		}
	}()
	go func() {
		defer joined.Done()
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			_ = wgservice.PublishSessionMap(ctx, pool)
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	cancelStartup()
	select {
	case <-parent.Done():
		result = parent.Err()
	case err := <-serveDone:
		log.Printf("panel api stopped: serve: %v", err)
		result = ErrRuntime
	}
	cancel()
	budget.stop()
	nodeBudget.stop()
	cleanup, cancelCleanup := context.WithTimeout(context.Background(), 5*time.Second)
	if server.Shutdown(cleanup) != nil {
		_ = server.Close()
	}
	if nodeServer.Shutdown(cleanup) != nil {
		_ = nodeServer.Close()
	}
	cancelCleanup()

	_ = listener.Close()
	budget.joined.Wait()
	nodeBudget.joined.Wait()
	joined.Wait()
	return result
}

type httpBudget struct {
	mu     sync.Mutex
	closed bool
	slots  chan struct{}
	joined sync.WaitGroup
	next   http.Handler
}

func (b *httpBudget) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	privateHeaders(w)
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		jsonFailure(w, 503, "panel API stopping")
		return
	}
	select {
	case b.slots <- struct{}{}:
		b.joined.Add(1)
	default:
		b.mu.Unlock()
		w.Header().Set("Retry-After", "1")
		jsonFailure(w, 503, "panel API busy")
		return
	}
	b.mu.Unlock()
	defer func() { <-b.slots; b.joined.Done() }()
	b.next.ServeHTTP(w, r)
}
func (b *httpBudget) stop() { b.mu.Lock(); b.closed = true; b.mu.Unlock() }

func withRoutePath(r *http.Request, path string) *http.Request {
	clone := r.Clone(r.Context())
	copied := *clone.URL
	copied.Path = path
	copied.RawPath = ""
	clone.URL = &copied
	return clone
}

func stripPanelPrefix(r *http.Request, base string) (*http.Request, bool) {
	if base == "" || base == "/" || !strings.HasPrefix(base, "/") || strings.Contains(base, "..") {
		return nil, false
	}
	if r.URL.Path != base && !strings.HasPrefix(r.URL.Path, base+"/") {
		return nil, false
	}
	rest := strings.TrimPrefix(r.URL.Path, base)
	if rest == "" {
		rest = "/"
	}
	return withRoutePath(r, rest), true
}

type connectionLimit struct {
	net.Listener
	slots chan struct{}
}
type limitedConnection struct {
	net.Conn
	once  sync.Once
	slots chan struct{}
}

func (c *limitedConnection) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { <-c.slots })
	return err
}
func (l *connectionLimit) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConnection{Conn: conn, slots: l.slots}, nil
		default:
			_ = conn.Close()
		}
	}
}
