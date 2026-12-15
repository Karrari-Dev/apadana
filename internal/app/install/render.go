package install

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strconv"

	"apadana.local/apadana/internal/app/localnode"
	"apadana.local/apadana/internal/app/panelapi"
)

const (
	productBinary      = "/opt/apadana/bin/apadana-panel"
	dataDirectory      = "/var/lib/apadana"
	stateDirectory     = "/var/lib/apadana/install"
	configDirectory    = "/etc/apadana"
	postgresData       = "/var/lib/apadana/postgresql"
	postgresSocket     = "/run/apadana/postgresql"
	interfaceNameOwned = "apdwg0"
)

type managedFile struct {
	path           string
	data           []byte
	mode, uid, gid uint32
}

func (managedFile) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "install.ManagedFile[redacted]")
}

func (f *managedFile) clear() {
	if f != nil {
		clear(f.data)
		f.data = nil
	}
}

type apiAlias panelapi.Config
type apiDisk struct {
	apiAlias
}

func (apiDisk) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "install.APIDisk[redacted]") }

type networkDisk struct {
	Schema      int           `json:"schema"`
	NodeID      string        `json:"node_id"`
	InterfaceID string        `json:"interface_id"`
	NamespaceID string        `json:"namespace_id"`
	PublicKey   string        `json:"public_key"`
	WireGuard   WireGuardSpec `json:"wireguard"`
}

func renderFiles(r Request, in inputs, m material, uid, gid uint32, pgMajor ...int) ([]managedFile, error) {
	if _, e := validateRequest(r); e != nil || !validInputLayout(r, in) || !validMaterial(m) || uid == 0 || gid == 0 {
		return nil, ErrInvalid
	}
	if _, e := parseRelease(mustJSON(in.release)); e != nil {
		return nil, ErrInvalid
	}
	units := renderUnits(pgMajor...)
	if len(units) != 5 {
		return nil, ErrInvalid
	}
	files := []managedFile{}
	fail := func() ([]managedFile, error) {
		for i := range files {
			files[i].clear()
		}
		return nil, ErrInvalid
	}
	add := func(path string, data []byte, mode, owner, group uint32) {
		files = append(files, managedFile{path, data, mode, owner, group})
	}
	protocol, e := protocolKeyring(m)
	if e != nil {
		return fail()
	}
	add(configDirectory+"/protocol-keyring.json", protocol, 0600, uid, gid)
	key := make([]byte, 45)
	base64.StdEncoding.Encode(key[:44], m.WGPrivate[:])
	key[44] = '\n'
	add(configDirectory+"/wireguard-server.key", key, 0600, 0, 0)
	wg, e := installedWireGuard(r.WireGuard)
	if e != nil {
		return fail()
	}
	r.WireGuard = wg
	public := base64.StdEncoding.EncodeToString(m.WGPublic[:])
	node := localnode.Config{PolicyDirectory: dataDirectory + "/policy", SchemaVersion: 2, NodeID: m.NodeID, APIUID: uid, APIGID: gid, SocketPath: "/run/apadana/local-node.sock", JournalDirectory: dataDirectory + "/local-node", NamespaceID: m.NamespaceID, Interfaces: []localnode.InterfaceConfig{{ID: m.InterfaceID, Name: interfaceNameOwned, PublicKey: public, Pool: r.WireGuard.Pool.String(), ServerAddress: r.WireGuard.ServerAddress.String()}}}
	nodeBytes, e := json.Marshal(node)
	if e != nil {
		return fail()
	}
	add(configDirectory+"/local-node.json", nodeBytes, 0600, 0, 0)
	certPath, keyPath := "", ""
	if panelHTTPS(r) {
		certPath, keyPath = configDirectory+"/tls-certificate.pem", configDirectory+"/tls-private.key"
	}
	api := panelapi.Config{SchemaVersion: 2, NodeID: m.NodeID, InterfaceID: m.InterfaceID, Origin: r.Origin, ListenAddress: r.ListenAddress.String(), SubscriptionPort: int(r.SubscriptionPort), TLSCertificateFile: certPath, TLSPrivateKeyFile: keyPath, Postgres: panelapi.PGConfig{SocketDirectory: postgresSocket, Database: "apadana", User: "apadana", MaxConns: 8}, LocalNodeSocket: "/run/apadana/local-node.sock", RuntimeDirectory: dataDirectory + "/api", SecretKeyringFile: configDirectory + "/protocol-keyring.json"}
	apiBytes, e := json.Marshal(apiDisk{apiAlias(api)})
	if e != nil {
		return fail()
	}
	add(configDirectory+"/panel-api.json", apiBytes, 0600, uid, gid)
	if panelHTTPS(r) {
		add(configDirectory+"/tls-certificate.pem", append([]byte(nil), in.files[0].data...), 0600, uid, gid)
		add(configDirectory+"/tls-private.key", append([]byte(nil), in.files[1].data...), 0600, uid, gid)
	}
	netBytes, e := json.Marshal(networkDisk{1, m.NodeID, m.InterfaceID, m.NamespaceID, public, r.WireGuard})
	if e != nil {
		return fail()
	}
	add(configDirectory+"/network.json", netBytes, 0600, 0, 0)

	pg := []byte("data_directory = '" + postgresData + "'\nlisten_addresses = ''\nport = 5432\nunix_socket_directories = '" + postgresSocket + "'\nunix_socket_group = 'apadana'\nunix_socket_permissions = 0660\nhba_file = '" + configDirectory + "/postgresql-pg_hba.conf'\nident_file = '" + configDirectory + "/postgresql-pg_ident.conf'\nmax_connections = 32\nshared_buffers = '128MB'\npassword_encryption = 'scram-sha-256'\nssl = off\nfsync = on\nfull_page_writes = on\nsynchronous_commit = on\nlog_statement = 'none'\nlog_min_error_statement = 'panic'\nlog_connections = off\nlog_disconnections = off\n")
	add(configDirectory+"/postgresql.conf", pg, 0644, 0, 0)
	add(configDirectory+"/postgresql-pg_hba.conf", []byte("local all postgres peer\nlocal apadana apadana peer\nlocal all all reject\nhost all all 0.0.0.0/0 reject\nhost all all ::0/0 reject\n"), 0644, 0, 0)
	add(configDirectory+"/postgresql-pg_ident.conf", []byte("# No user mapping: exact OS/PG peer identity only.\n"), 0644, 0, 0)
	for name, body := range units {
		add("/etc/systemd/system/"+name, []byte(body), 0644, 0, 0)
	}
	return files, nil
}

func renderUnits(pgMajor ...int) map[string]string {
	major := 16
	if len(pgMajor) == 1 {
		major = pgMajor[0]
	}
	if len(pgMajor) > 1 {
		return nil
	}
	if _, err := postgresMajor(strconv.Itoa(major)); err != nil {
		return nil
	}
	limits := "NoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=strict\nProtectHome=yes\nProtectKernelTunables=yes\nProtectControlGroups=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\nUMask=0077\nTasksMax=128\nTimeoutStartSec=60\nTimeoutStopSec=30\nKillMode=control-group\n"
	unit := "[Unit]\nStartLimitIntervalSec=60\nStartLimitBurst=5\n"
	return map[string]string{
		"apadana-postgresql.service": unit + "Description=APADANA dedicated PostgreSQL\nAfter=network.target\n[Service]\nType=notify\nUser=postgres\nGroup=postgres\nSupplementaryGroups=apadana\nRuntimeDirectory=apadana/postgresql\nRuntimeDirectoryMode=0755\nRuntimeDirectoryPreserve=yes\nExecStart=" + postgresBin(major, "postgres") + " -D " + postgresData + " --config-file=" + configDirectory + "/postgresql.conf\nRestart=on-failure\nRestartSec=2\nReadWritePaths=" + postgresData + " " + postgresSocket + "\nRestrictAddressFamilies=" + postgresFamilies(major) + "\nCapabilityBoundingSet=\nMemoryMax=768M\n" + limits + "[Install]\nWantedBy=multi-user.target\n",
		"apadana-network.service":    unit + "Description=APADANA owned WireGuard network\nAfter=network-online.target apadana-postgresql.service\nWants=network-online.target apadana-postgresql.service\nBefore=apadana-local-node.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\nUser=root\nExecStart=" + productBinary + " network-up\nRuntimeDirectory=apadana\nRuntimeDirectoryMode=0755\nRuntimeDirectoryPreserve=yes\nReadWritePaths=/proc/sys/net/ipv4/ip_forward " + dataDirectory + "/local-node " + dataDirectory + "/policy " + stateDirectory + "\nRestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET\nCapabilityBoundingSet=CAP_NET_ADMIN\nProtectKernelTunables=no\n" + limitsWithoutKernel(limits) + "[Install]\nWantedBy=multi-user.target\n",
		"apadana-local-node.socket":  unit + "Description=APADANA local node authenticated channel\n[Socket]\nListenStream=/run/apadana/local-node.sock\nRuntimeDirectory=apadana\nRuntimeDirectoryMode=0755\nRuntimeDirectoryPreserve=yes\nFileDescriptorName=apadana-local-node\nSocketUser=root\nSocketGroup=apadana\nSocketMode=0660\nDirectoryMode=0755\nAccept=no\nBacklog=16\nRemoveOnStop=yes\nService=apadana-local-node.service\n[Install]\nWantedBy=sockets.target\n",
		"apadana-local-node.service": unit + "Description=APADANA root local node\nAfter=apadana-network.service\nRequires=apadana-network.service apadana-local-node.socket\n[Service]\nType=simple\nUser=root\nExecStart=" + productBinary + " local-node --config " + configDirectory + "/local-node.json\nRestart=on-failure\nRestartSec=2\nReadWritePaths=" + dataDirectory + "/local-node " + dataDirectory + "/policy -" + dataDirectory + "/openvpn -" + dataDirectory + "/ocserv -" + dataDirectory + "/l2tp " + dataDirectory + "/wireguard -/etc/ppp\nRestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET\nCapabilityBoundingSet=CAP_NET_ADMIN CAP_SETGID CAP_SETUID\nAmbientCapabilities=CAP_SETUID\nMemoryMax=768M\n" + limits,
		"apadana-panel.service":      unit + "Description=APADANA non-root panel API\nAfter=apadana-postgresql.service\nRequires=apadana-postgresql.service\nWants=apadana-local-node.socket\nAfter=network-online.target\nWants=network-online.target\n[Service]\nType=simple\nUser=apadana\nGroup=apadana\nExecStart=" + productBinary + " serve --config " + configDirectory + "/panel-api.json\nRestart=on-failure\nRestartSec=2\nReadWritePaths=" + dataDirectory + "/api\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\nCapabilityBoundingSet=\nMemoryMax=1G\n" + limits + "[Install]\nWantedBy=multi-user.target\n",
	}
}
func postgresFamilies(major int) string {
	if major < 15 {
		return "AF_UNIX AF_INET AF_INET6"
	}
	return "AF_UNIX"
}

func limitsWithoutKernel(s string) string {
	const token = "ProtectKernelTunables=yes\n"
	for i := 0; i+len(token) <= len(s); i++ {
		if s[i:i+len(token)] == token {
			return s[:i] + s[i+len(token):]
		}
	}
	return s
}
