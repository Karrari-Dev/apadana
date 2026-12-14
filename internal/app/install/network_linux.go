//go:build linux

package install

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/nftmeta"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/platform/wgpolicykernel"
	"golang.org/x/sys/unix"
)

func ownedNetworkConfig(s *installState) (networkDisk, error) {
	var n networkDisk
	if e := s.verifyFile(configDirectory + "/network.json"); e != nil {
		return n, e
	}
	raw, e := privateInput(configDirectory+"/network.json", 8192)
	defer clear(raw)
	if e != nil || decodeStrict(raw, 8192, &n) != nil || n.Schema != 1 || n.NodeID != s.own.NodeID || n.InterfaceID != s.own.InterfaceID || n.NamespaceID != s.own.NamespaceID || n.PublicKey != s.own.WGPublicKey {
		return n, ErrDrift
	}
	if port, ok := savedListenPort(); ok {
		n.WireGuard.ListenPort = port
	}
	r := Request{OperationID: s.own.OperationID, Origin: "https://validation.invalid", ListenAddress: netip.MustParseAddrPort("127.0.0.1:8443"), SetupTokenHash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", TLSCertificateFile: "/root/d", TLSPrivateKeyFile: "/root/e", ReleaseProofFile: "/root/f", WireGuard: n.WireGuard}
	if _, e := validateRequest(r); e != nil {
		return n, ErrDrift
	}
	return n, nil
}
func savedListenPort() (uint16, bool) {
	raw, err := os.ReadFile("/var/lib/apadana/wireguard/listen-port")
	if err != nil || len(raw) == 0 || len(raw) > 8 {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return uint16(n), true
}

func readSmall(path string, max int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, ErrStorage
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, ErrStorage
	}
	return b, nil
}
func currentBoot() (string, error) {
	fd, e := unix.Open("/proc/sys/kernel/random/boot_id", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return "", ErrDependency
	}
	f := os.NewFile(uintptr(fd), "install boot identity")
	defer f.Close()
	var fs unix.Statfs_t
	if unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return "", ErrDependency
	}
	b, e := io.ReadAll(io.LimitReader(f, 38))
	if e != nil || len(b) != 37 || b[36] != '\n' || !uuid(string(b[:36])) {
		return "", ErrDependency
	}
	return string(b[:36]), nil
}
func loadNetworkState(s *installState) (networkState, *fileIdentity, error) {
	raw, e := privateInput(stateDirectory+"/network-state.json", 8192)
	defer clear(raw)
	if e != nil {
		return networkState{}, nil, e
	}
	n, e := openNetworkState(raw, s.seed)
	if e != nil {
		return n, nil, e
	}
	_, id, e := hashRegular(stateDirectory+"/network-state.json", 0, 0, 0600, 8192)
	return n, &id, e
}
func saveNetworkState(s *installState, n networkState, old *fileIdentity) (*fileIdentity, error) {
	raw, e := sealNetworkState(n, s.seed)
	defer clear(raw)
	if e != nil {
		return nil, e
	}
	id, e := atomicFile(stateDirectory+"/network-state.json", raw, 0600, 0, 0, old)
	return &id, e
}

type ownedLink struct {
	IfIndex  int      `json:"ifindex"`
	IfName   string   `json:"ifname"`
	IfAlias  string   `json:"ifalias"`
	Flags    []string `json:"flags"`
	LinkInfo struct {
		Kind string `json:"info_kind"`
	} `json:"linkinfo"`
}

func findOwnedLink(ctx context.Context) (ownedLink, bool, error) {
	raw, e := runTool(ctx, toolIP, []string{"-j", "-d", "link", "show"}, nil, 0, 0)
	if e != nil {
		return ownedLink{}, false, e
	}
	var list []ownedLink
	if json.Unmarshal(raw, &list) != nil {
		return ownedLink{}, false, ErrNetwork
	}
	var found ownedLink
	exists := false
	for _, v := range list {
		if v.IfName == interfaceNameOwned {
			if exists {
				return ownedLink{}, false, ErrConflict
			}
			found = v
			exists = true
		}
	}
	return found, exists, nil
}
func linkUp(v ownedLink) bool {
	for _, f := range v.Flags {
		if f == "UP" {
			return true
		}
	}
	return false
}
func verifyWG(ctx context.Context, s *installState, n networkDisk, link ownedLink, empty bool) error {
	if link.IfIndex < 1 || link.LinkInfo.Kind != "wireguard" || link.IfAlias != "apadana:"+n.NodeID+":"+n.InterfaceID {
		return ErrConflict
	}
	d, e := wgnative.New()
	if e != nil {
		return ErrDependency
	}
	if e = d.CheckIdentity(ctx, wgnative.Interface{Name: interfaceNameOwned, Index: link.IfIndex, PublicKey: s.material.WGPublic}); e != nil {
		return ErrDrift
	}
	raw, e := runTool(ctx, toolWG, []string{"show", interfaceNameOwned, "listen-port"}, nil, 0, 0)
	if e != nil || string(raw) != strconv.Itoa(int(n.WireGuard.ListenPort))+"\n" {
		return ErrDrift
	}
	if empty {
		raw, e = runTool(ctx, toolWG, []string{"show", interfaceNameOwned, "peers"}, nil, 0, 0)
		if e != nil || len(raw) != 0 {
			return ErrConflict
		}
	}
	return nil
}

func NetworkUp(ctx context.Context) (result error) {
	if e := checkContext(ctx); e != nil {
		return e
	}
	if os.Geteuid() != 0 {
		return ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	release, e := installLock("/run/apadana/network.lock")
	if e != nil {
		return e
	}
	defer release()
	s, e := readInstallState()
	if e != nil {
		return e
	}
	defer s.clear()
	if !completed(s.own, "database") {
		log.Printf("network-up partial at line 198: %v", e)
		return ErrPartial
	}
	if e = verifyPersistentDirectories(&s); e != nil {
		return e
	}
	n, e := ownedNetworkConfig(&s)
	if e != nil {
		return e
	}
	if e = s.verifyFile(configDirectory + "/wireguard-server.key"); e != nil {
		return e
	}
	boot, e := currentBoot()
	if e != nil {
		return e
	}
	link, exists, e := findOwnedLink(ctx)
	if e != nil {
		return e
	}
	var state networkState
	var old *fileIdentity
	if _, e = os.Lstat(stateDirectory + "/network-state.json"); errors.Is(e, os.ErrNotExist) {
		if exists {
			return ErrConflict
		}
		if _, e = os.Lstat(dataDirectory + "/local-node/journal.sqlite"); !errors.Is(e, os.ErrNotExist) {
			log.Printf("network-up partial at line 225: %v", e)
			return ErrPartial
		}
		state = networkState{Version: 1, NodeID: n.NodeID, InterfaceID: n.InterfaceID, BootID: boot, RequestHash: s.own.RequestSHA256, Phase: "planned"}
		forward, e := readSmall("/proc/sys/net/ipv4/ip_forward", 4)
		if e != nil {
			return e
		}
		if string(forward) != "0\n" && string(forward) != "1\n" {
			return ErrNetwork
		}
		state.ForwardWasEnabled = string(forward) == "1\n"
		old, e = saveNetworkState(&s, state, nil)
		if e != nil {
			return e
		}
	} else if e != nil {
		return ErrStorage
	} else {
		state, old, e = loadNetworkState(&s)
		if e != nil {
			return e
		}
		if state.NodeID != n.NodeID || state.InterfaceID != n.InterfaceID || state.RequestHash != s.own.RequestSHA256 {
			log.Printf("network-up partial at line 248: %v", e)
			return ErrPartial
		}
		if state.BootID == boot && state.Index > 0 && (!exists || state.Index != link.IfIndex) {
			log.Printf("network-up partial at line 251: %v", e)
			return ErrPartial
		}
	}
	if state.BootID != boot {
		if exists {
			return ErrConflict
		}
		next, er := reconstructionIntent(state, boot)
		if er != nil {
			return er
		}
		forward, er := readSmall("/proc/sys/net/ipv4/ip_forward", 4)
		if er != nil || (string(forward) != "0\n" && string(forward) != "1\n") {
			return ErrNetwork
		}
		next.ForwardWasEnabled = string(forward) == "1\n"

		old, e = saveNetworkState(&s, next, old)
		if e != nil {
			return e
		}
		state = next
	}
	previousRuntimeBoot := ""
	if state.Version == 2 {
		previousRuntimeBoot = state.PreviousBootID
	}
	if e = refreshRuntimeOwnership(&s, boot, previousRuntimeBoot); e != nil {
		return e
	}
	if e = preflightRoutes(ctx, n.WireGuard, exists); e != nil {
		return e
	}
	if state.Phase == "ready" {
		forward, readErr := readSmall("/proc/sys/net/ipv4/ip_forward", 4)
		if readErr != nil || string(forward) != "1\n" {
			return ErrDrift
		}
		if !exists || !linkUp(link) {
			return ErrDrift
		}
		if e = verifyWG(ctx, &s, n, link, false); e != nil {
			return e
		}
		if e = verifyAddress(ctx, n.WireGuard); e != nil {
			return e
		}
		return ensureNAT(ctx, n, false)
	}

	store, e := journal.Open(ctx, dataDirectory+"/local-node", s.own.NodeID)
	if e != nil {
		log.Printf("network-up partial at line 304: %v", e)
		return installError(ctx, ErrPartial)
	}
	defer func() {
		if store.Close() != nil && result == nil {
			result = ErrStorage
		}
	}()
	if state.Phase == "retiring" {
		if exists {
			return ErrConflict
		}

		natRaw, er := runTool(ctx, toolNFT, []string{"-j", "list", "tables"}, nil, 0, 0)
		if er != nil {
			return er
		}
		if er = validateNoOwnedNAT(natRaw, n); er != nil {
			return er
		}
		cfg := wgpolicykernel.Config{NodeID: n.NodeID, NamespaceID: n.NamespaceID, InterfaceID: n.InterfaceID, Native: wgnative.Interface{Name: interfaceNameOwned, Index: state.PreviousIndex, PublicKey: s.material.WGPublic}, Pool: n.WireGuard.Pool, ServerAddress: n.WireGuard.ServerAddress, OwnershipDirectory: dataDirectory + "/policy/" + n.InterfaceID}
		stamp, er := wireguardexec.InterfaceIdentity(n.NodeID, wireguardexec.OwnedInterface{ID: n.InterfaceID, NamespaceID: n.NamespaceID, Native: cfg.Native, Pool: cfg.Pool, ServerAddress: cfg.ServerAddress})
		if er != nil {
			log.Printf("network-up partial at line 327: %v", er)
			return ErrPartial
		}
		snapshot, er := store.ReadNativeRecovery(ctx, n.InterfaceID)
		if er != nil {
			log.Printf("network-up partial at line 331: %v", er)
			return installError(ctx, ErrPartial)
		}
		if er = recoveryJournalAssociation(snapshot, state, n.NodeID, stamp); er != nil {
			return er
		}
		guard := func(c context.Context) error {
			if e := checkContext(c); e != nil {
				return e
			}
			actualBoot, er := currentBoot()
			if os.Geteuid() != 0 || er != nil || actualBoot != state.BootID || state.Phase != "retiring" {
				return ErrDenied
			}
			return nil
		}
		if er = wgpolicykernel.RetireBootOwnership(ctx, cfg, state.PreviousBootID, state.BootID, guard); er != nil {
			return installError(ctx, ErrNetwork)
		}
		state.Phase = "planned"
		old, e = saveNetworkState(&s, state, old)
		if e != nil {
			return e
		}
	}
	if state.Phase == "planned" {

		if exists {
			log.Printf("network-up partial at line 359: %v", e)
			return ErrPartial
		}
		if e = runDiscard(ctx, toolIP, "link", "add", "name", interfaceNameOwned, "type", "wireguard"); e != nil {
			return e
		}
		if e = runDiscard(ctx, toolIP, "link", "set", "dev", interfaceNameOwned, "alias", "apadana:"+n.NodeID+":"+n.InterfaceID); e != nil {
			return e
		}
		if e = runDiscard(ctx, toolWG, "set", interfaceNameOwned, "private-key", configDirectory+"/wireguard-server.key", "listen-port", strconv.Itoa(int(n.WireGuard.ListenPort))); e != nil {
			return e
		}
		link, exists, e = findOwnedLink(ctx)
		if e != nil || !exists || linkUp(link) {
			return ErrDrift
		}
		if e = verifyWG(ctx, &s, n, link, true); e != nil {
			return e
		}
		state.Phase = "created"
		state.Index = link.IfIndex
		old, e = saveNetworkState(&s, state, old)
		if e != nil {
			return e
		}
	}
	if linkUp(link) {
		return ErrConflict
	}
	if e = verifyWG(ctx, &s, n, link, true); e != nil {
		return e
	}

	guard := func(c context.Context) error {
		if e := checkContext(c); e != nil {
			return e
		}
		if os.Geteuid() != 0 || state.Phase != "created" {
			return ErrDenied
		}
		return nil
	}
	policy, e := wgpolicykernel.New(ctx, wgpolicykernel.Config{NodeID: n.NodeID, NamespaceID: n.NamespaceID, InterfaceID: n.InterfaceID, Native: wgnative.Interface{Name: interfaceNameOwned, Index: link.IfIndex, PublicKey: s.material.WGPublic}, Pool: n.WireGuard.Pool, ServerAddress: n.WireGuard.ServerAddress, OwnershipDirectory: dataDirectory + "/policy/" + n.InterfaceID})
	if e != nil {
		return ErrNetwork
	}
	defer func() {
		if policy.Close() != nil && result == nil {
			result = ErrStorage
		}
	}()
	if e = policy.EnsureInterface(ctx, guard); e != nil {
		return ErrNetwork
	}
	observed, e := policy.ObserveInterface(ctx)
	if e != nil || !observed.Ready || observed.WatchdogLive || observed.PreparedPeers != 0 || observed.AdmittedPeers != 0 {
		return ErrNetwork
	}
	addr := netip.PrefixFrom(n.WireGuard.ServerAddress, n.WireGuard.Pool.Bits()).String()
	if e = runDiscard(ctx, toolIP, "address", "add", addr, "dev", interfaceNameOwned); e != nil {
		if e = verifyAssignedAddress(ctx, n.WireGuard, false); e != nil {
			return e
		}
	}

	if e = verifyAssignedAddress(ctx, n.WireGuard, false); e != nil {
		return e
	}
	if e = ensureNAT(ctx, n, true); e != nil {
		return e
	}
	if !state.ForwardWasEnabled {
		f, e := os.OpenFile("/proc/sys/net/ipv4/ip_forward", os.O_WRONLY, 0)
		if e != nil {
			return ErrNetwork
		}
		_, e = f.WriteString("1\n")
		ce := f.Close()
		if e != nil || ce != nil {
			return ErrNetwork
		}
	}
	if e = runDiscard(ctx, toolIP, "link", "set", "dev", interfaceNameOwned, "up"); e != nil {
		return e
	}
	link, exists, e = findOwnedLink(ctx)
	if e != nil || !exists || !linkUp(link) || link.IfIndex != state.Index {
		return ErrDrift
	}
	if e = verifyWG(ctx, &s, n, link, true); e != nil {
		return e
	}
	if e = verifyAddress(ctx, n.WireGuard); e != nil {
		return e
	}
	state.Phase = "ready"
	_, e = saveNetworkState(&s, state, old)
	return e
}

func preflightRoutes(ctx context.Context, s WireGuardSpec, owned bool) error {
	iface, e := net.InterfaceByName(s.EgressInterface)
	if e != nil || iface.Index < 1 || iface.Name == interfaceNameOwned || iface.Flags&net.FlagLoopback != 0 {
		return ErrNetwork
	}
	raw, e := runTool(ctx, toolIP, []string{"-j", "-4", "route", "show", "table", "all"}, nil, 0, 0)
	if e != nil {
		return e
	}
	return validateRoutes(raw, s, owned, false)
}
func verifyAddress(ctx context.Context, s WireGuardSpec) error {
	return verifyAssignedAddress(ctx, s, true)
}
func verifyAssignedAddress(ctx context.Context, s WireGuardSpec, requireConnected bool) error {
	raw, e := runTool(ctx, toolIP, []string{"-j", "address", "show", "dev", interfaceNameOwned}, nil, 0, 0)
	if e != nil {
		return e
	}
	var links []struct {
		Info []struct {
			Family, Local string
			PrefixLen     int `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if json.Unmarshal(raw, &links) != nil || len(links) != 1 {
		return ErrDrift
	}
	count := 0
	for _, a := range links[0].Info {
		if a.Family == "inet" {
			if a.Local != s.ServerAddress.String() || a.PrefixLen != s.Pool.Bits() {
				return ErrDrift
			}
			count++
		} else if a.Family == "inet6" {
			return ErrConflict
		}
	}
	if count != 1 {
		return ErrDrift
	}
	routes, e := runTool(ctx, toolIP, []string{"-j", "-4", "route", "show", "table", "all"}, nil, 0, 0)
	if e != nil {
		return e
	}
	return validateRoutes(routes, s, true, requireConnected)
}
func ensureNAT(ctx context.Context, n networkDisk, create bool) error {
	table, owner := natNames(n)
	raw, e := runTool(ctx, toolNFT, []string{"-j", "list", "tables"}, nil, 0, 0)
	if e != nil {
		return e
	}
	var list struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(raw, &list) != nil {
		return ErrNetwork
	}
	exists := false
	for _, item := range list.NFTables {
		if b := item["table"]; b != nil {
			var v struct{ Family, Name string }
			if json.Unmarshal(b, &v) != nil {
				return ErrNetwork
			}
			if v.Family == "ip" && v.Name == table {
				exists = true
			}
		}
	}
	if n.WireGuard.Routing == RoutingRouted {
		if exists {
			return ErrConflict
		}
		return nil
	}
	if !exists {
		if !create {
			return ErrDrift
		}
		program := natProgram(n.WireGuard, table, owner)
		raw, e = runTool(ctx, toolNFT, []string{"-f", "-"}, program, 0, 0)
		clear(raw)
		if e != nil {
			return e
		}
	}
	raw, e = runTool(ctx, toolNFT, []string{"-j", "list", "table", "ip", table}, nil, 0, 0)
	if e != nil {
		return e
	}
	return verifyNATContext(ctx, raw, n.WireGuard, table, owner)
}

func verifyNAT(raw []byte, s WireGuardSpec, table, owner string) error {
	return verifyNATContext(context.Background(), raw, s, table, owner)
}
func verifyNATContext(ctx context.Context, raw []byte, s WireGuardSpec, table, owner string) error {
	var doc struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return ErrDrift
	}
	tables, chains, rules := 0, 0, 0
	for _, item := range doc.NFTables {
		if len(item) != 1 {
			return ErrDrift
		}
		for kind, b := range item {
			switch kind {
			case "metainfo":
				continue
			case "table":
				if !nativeFields(b, "family", "name", "handle", "comment") {
					return ErrDrift
				}
				var fields map[string]json.RawMessage
				var v struct {
					Family string
					Name   string
					Handle uint64
				}
				if json.Unmarshal(b, &fields) != nil || json.Unmarshal(b, &v) != nil || v.Family != "ip" || v.Name != table || v.Handle == 0 {
					return ErrDrift
				}

				if rawComment, present := fields["comment"]; present {
					var comment string
					if json.Unmarshal(rawComment, &comment) != nil || comment != owner {
						return ErrDrift
					}
				} else {
					if ctx == nil {
						return ErrDrift
					}
					if e := ctx.Err(); e != nil {
						return e
					}
					got, e := nftmeta.TableComment(ctx, "ip", table, v.Handle)
					if e != nil {
						if ctx.Err() != nil {
							return ctx.Err()
						}
						return ErrDrift
					}
					if got != owner {
						return ErrDrift
					}
				}
				tables++
			case "chain":
				var v struct {
					Family, Table, Name, Type, Hook, Policy string
					Prio                                    int
				}
				if !nativeFields(b, "family", "table", "name", "handle", "type", "hook", "prio", "policy") || json.Unmarshal(b, &v) != nil || v.Family != "ip" || v.Table != table || v.Name != "postrouting" || v.Type != "nat" || v.Hook != "postrouting" || v.Policy != "accept" || v.Prio != 100 {
					return ErrDrift
				}
				chains++
			case "rule":
				var v struct {
					Family, Table, Chain, Comment string
					Expr                          []json.RawMessage
				}
				if !nativeFields(b, "family", "table", "chain", "handle", "comment", "expr") || json.Unmarshal(b, &v) != nil || v.Family != "ip" || v.Table != table || v.Chain != "postrouting" || v.Comment != owner || len(v.Expr) != 4 {
					return ErrDrift
				}
				expected := []any{map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"meta": map[string]any{"key": "iifname"}}, "right": interfaceNameOwned}}, map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"meta": map[string]any{"key": "oifname"}}, "right": s.EgressInterface}}, map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": "ip", "field": "saddr"}}, "right": map[string]any{"prefix": map[string]any{"addr": s.Pool.Addr().String(), "len": s.Pool.Bits()}}}}, map[string]any{"masquerade": nil}}
				for i, expr := range v.Expr {
					var got any
					if json.Unmarshal(expr, &got) != nil {
						return ErrDrift
					}
					a, _ := json.Marshal(got)
					b, _ := json.Marshal(expected[i])
					if !bytes.Equal(a, b) {
						return ErrDrift
					}
				}
				rules++
			default:
				return ErrDrift
			}
		}
	}
	if tables != 1 || chains != 1 || rules != 1 {
		return ErrDrift
	}
	return nil
}
