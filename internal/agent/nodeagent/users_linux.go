//go:build linux

package nodeagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"apadana.local/apadana/internal/domain/clientprofile"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/protocols/ocserv"
	"apadana.local/apadana/internal/protocols/sessioncount"
	"apadana.local/apadana/internal/protocols/sessionview"
)

type wirePeer struct {
	User    string `json:"user"`
	Private string `json:"private"`
	Public  string `json:"public"`
	Address string `json:"address"`
}

func syncAccounts(ctx context.Context, cfg Config, accounts []desiredAccount, address string) error {
	return syncAccountsFor(ctx, cfg, accounts, address, "")
}

func syncAccount(ctx context.Context, cfg Config, accounts []desiredAccount, address, username string) error {
	return syncAccountsFor(ctx, cfg, accounts, address, username)
}

func syncAccountsFor(ctx context.Context, cfg Config, accounts []desiredAccount, address, only string) error {
	if runtimeClosed() {
		if dropHeld != nil {
			dropHeld(ctx)
		}
		return nil
	}
	address = strings.TrimSpace(address)
	accounts = append([]desiredAccount(nil), accounts...)
	sort.SliceStable(accounts, func(i, j int) bool { return accounts[i].Username < accounts[j].Username })
	peers, err := loadPeers()
	if err != nil {
		return err
	}
	kept := map[string]bool{}
	counts := sessionCounts()
	keys := wireKeyCache{}
	reads := newToolReads()
	live := wireLive{reads: reads}
	book := newPeerBook(peers)
	view := newKillView(ctx, reads)
	var configs []postedConfig
	var limits []string
	var profileErr error
	var passwd [][2]string
	var chap, auth []string
	for _, account := range accounts {
		if account.Username == "" || strings.ContainsAny(account.Username, " \t\r\n:/") {
			continue
		}
		kept[account.Username] = true
		mine := only == "" || account.Username == only
		door := doorCap(account.ConnectionMode, account.MaxConnections)
		if mine {
			if err = writeAccountCap(account.Username, door, account.SessionsElsewhere); err != nil {
				return err
			}
		}
		room := door
		if room > 0 && account.SessionsElsewhere >= room {
			room = 0
		}
		open := account.Open && account.VolumeRemaining != 0 && !expiryPassed(account.ExpiryUnix)
		if mine && !open {
			_ = view.killAccount(ctx, account.Username)
		} else if mine {
			for _, protocol := range []string{"openvpn", "anyconnect", "l2tp", "wireguard"} {
				if !has(account.Protocols, protocol) {
					_ = view.kill(ctx, protocol, account.Username)
				}
			}
		}
		limits = append(limits, fmt.Sprintf("%s speed=%d cap=%d elsewhere=%d open=%t profiles=%d volume=%d", account.Username, account.SpeedKbps, account.MaxConnections, account.SessionsElsewhere, open, account.WireGuardProfiles, account.VolumeRemaining))
		if cfg.selected("wireguard") && has(account.Protocols, "wireguard") {
			if !mine {
				files, err := wireGuardFiles(ctx, cfg, account, book.of(account.Username), address, &keys)
				if err != nil {
					return err
				}
				book.set(account.Username, book.of(account.Username))
				configs = append(configs, files...)
			} else {
				name := account.Username
				next, files, err := wireGuardOwn(ctx, cfg, account, book.of(name), func() []wirePeer { return book.except(name) }, address, open, &keys, &live)
				if err != nil {
					return err
				}
				book.set(name, next)
				configs = append(configs, files...)
			}
		}
		if cfg.selected("openvpn") && has(account.Protocols, "openvpn") {
			if open {
				encoded := strings.NewReplacer("%", "%25", "\t", "%09").Replace(account.OpenVPNPassword)
				auth = append(auth, fmt.Sprintf("%s\t%s\t%d\t%d\tapv2", account.Username, encoded, door, account.SessionsElsewhere))
			}
			if publishClientFiles(address) {
				file, err := cachedOpenVPNClient(cfg, account, address, mine)
				if err != nil {
					profileErr = errString("openvpn client profile generation incomplete")
				} else {
					configs = append(configs, file)
				}
			}
		}
		if cfg.selected("anyconnect") && has(account.Protocols, "anyconnect") {
			if open {
				passwd = append(passwd, [2]string{account.Username, account.AnyConnectPassword})
				if mine {
					if err = writeOcservCap(account.Username, room, door); err != nil {
						return err
					}
				}
			}
			if publishClientFiles(address) {
				configs = append(configs, postedConfig{Username: account.Username, Protocol: "anyconnect", Filename: account.Username + ".cisco.txt", Content: anyConnectClientFile(address, cfg.AnyConnectPort, account.Username), Secret: account.AnyConnectPassword})
			}
		}
		if cfg.selected("l2tp") && has(account.Protocols, "l2tp") {
			if open {
				gated := door > 0 && counts[account.Username]+account.SessionsElsewhere >= door
				chap = append(chap, chapLine(account.Username, account.L2TPPassword, gated))
			}
			if publishClientFiles(address) {
				secret, _ := os.ReadFile(filepath.Join(stateDir, "l2tp", "ipsec.secret"))
				configs = append(configs, l2tpProfile(account, address, strings.TrimSpace(string(secret))))
			}
		}
		if open && mine {
			trimAccount(ctx, account)
		}
	}
	heldLock.Lock()
	var gone []string
	for name := range heldLive {
		if !kept[name] && (only == "" || name == only) {
			gone = append(gone, name)
		}
	}
	heldLock.Unlock()
	for _, name := range gone {
		_ = view.killAccount(ctx, name)
	}
	removeAbsentClients(kept)
	dropClientRenders(kept)
	if err = shapeRatesWith(ctx, reads, accounts); err != nil {
		return err
	}
	peers = dropMissingPeers(ctx, book.except(""), kept)
	if err = savePeers(peers); err != nil {
		return err
	}
	var writeOpenVPN, writeAnyConnect, writeL2TP func() error
	if cfg.selected("openvpn") {
		writeOpenVPN = func() error { return writeOpenVPNAuth(auth) }
	}
	if cfg.selected("anyconnect") {
		writeAnyConnect = func() error { return writeOcservPasswords(passwd) }
	}
	if cfg.selected("l2tp") {
		writeL2TP = func() error {
			body := ""
			if len(chap) > 0 {
				body = strings.Join(chap, "\n") + "\n"
			}
			return publishNodeChap(body)
		}
	}
	if err = refreshProtocolFiles(writeOpenVPN, writeAnyConnect, writeL2TP); err != nil {
		return err
	}
	_ = writeChanged(filepath.Join(stateDir, "limits.txt"), []byte(strings.Join(limits, "\n")+"\n"), 0644)
	enforceWireGuardWith(ctx, newToolReads())
	if profileErr != nil {
		return profileErr
	}
	if !publishClientFiles(address) {
		return nil
	}
	server := fileDigest(filepath.Join(stateDir, "openvpn", "server.crt"))
	digest := sha256.New()
	fmt.Fprintf(digest, "%v\n%s", configs, server)
	sum := digest.Sum(nil)
	stamp := filepath.Join(stateDir, "configs.sha")
	previous, _ := os.ReadFile(stamp)
	if hex.EncodeToString(sum[:]) != strings.TrimSpace(string(previous)) {
		send, groups := changedConfigs(configs, server)
		if err = postConfigs(ctx, cfg, send); err != nil {
			return err
		}
		postedMu.Lock()
		postedGroups, postedServer = groups, server
		postedMu.Unlock()
		_ = os.WriteFile(stamp, []byte(hex.EncodeToString(sum[:])), 0600)
	}
	return nil
}

var (
	postedMu     sync.Mutex
	postedGroups map[string][sha256.Size]byte
	postedServer string
)

func changedConfigs(configs []postedConfig, server string) ([]postedConfig, map[string][sha256.Size]byte) {
	hashes := map[string]hash.Hash{}
	var order []string
	for _, item := range configs {
		key := item.Username + "\n" + item.Protocol
		h, ok := hashes[key]
		if !ok {
			h = sha256.New()
			hashes[key] = h
			order = append(order, key)
		}
		fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00", item.Filename, item.Content, item.Secret, item.Extra)
	}
	groups := make(map[string][sha256.Size]byte, len(order))
	for _, key := range order {
		var sum [sha256.Size]byte
		hashes[key].Sum(sum[:0])
		groups[key] = sum
	}
	postedMu.Lock()
	defer postedMu.Unlock()
	if postedGroups == nil || postedServer != server {
		return configs, groups
	}
	send := make([]postedConfig, 0)
	for _, item := range configs {
		key := item.Username + "\n" + item.Protocol
		if have, ok := postedGroups[key]; !ok || have != groups[key] {
			send = append(send, item)
		}
	}
	return send, groups
}

func wireGuardShut(known, ready bool, account desiredAccount) bool {
	if !known {
		return ready
	}
	return accessClosed(true, account) || !has(account.Protocols, "wireguard")
}

func has(items []string, name string) bool {
	for _, item := range items {
		if item == name {
			return true
		}
	}
	return false
}

type wireKeyCache struct {
	key  string
	err  error
	done bool
}

func (c *wireKeyCache) get(ctx context.Context) (string, error) {
	if !c.done {
		c.key, c.err = serverPublic(ctx)
		c.done = true
	}
	return c.key, c.err
}

type wireLive struct {
	peers map[string]string
	done  bool
	reads *toolReads
}

func (l *wireLive) settled(ctx context.Context, peer wirePeer, open bool) bool {
	if l == nil {
		return false
	}
	if !l.done {
		l.done = true
		if out, err := l.reads.output(ctx, "wg", "show", "apnode0", "allowed-ips"); err == nil {
			l.peers = sessioncount.ParseAllowed(string(out))
		}
	}
	key, ok := sessioncount.CanonicalKey(peer.Public)
	if l.peers == nil || !ok {
		return false
	}
	have, present := l.peers[key]
	return open && have == peer.Address+"/32" || !open && !present
}

func wireGuardConfig(cfg Config, peer wirePeer, serverKey, address string, index int) postedConfig {
	body := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s/32\nDNS = 1.1.1.1, 8.8.8.8\n\n[Peer]\nPublicKey = %s\nEndpoint = %s:%d\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 10\n", peer.Private, peer.Address, serverKey, address, cfg.WireGuardPort)
	return postedConfig{Username: peer.User, Protocol: "wireguard", Filename: fmt.Sprintf("%s-%d.conf", peer.User, index+1), Content: body}
}

func wireGuardFiles(ctx context.Context, cfg Config, account desiredAccount, peers []wirePeer, address string, keys *wireKeyCache) ([]postedConfig, error) {
	if !publishClientFiles(address) {
		return nil, nil
	}
	var configs []postedConfig
	for _, peer := range peers {
		if peer.User != account.Username || len(configs) >= account.WireGuardProfiles {
			continue
		}
		serverKey, err := keys.get(ctx)
		if err != nil {
			return nil, err
		}
		configs = append(configs, wireGuardConfig(cfg, peer, serverKey, address, len(configs)))
	}
	return configs, nil
}

func wireGuardUsers(ctx context.Context, cfg Config, account desiredAccount, peers []wirePeer, address string, open bool) ([]wirePeer, []postedConfig, error) {
	return wireGuardUsersWith(ctx, cfg, account, peers, address, open, &wireKeyCache{}, nil)
}

type peerBook struct {
	base  []wirePeer
	own   map[string][]wirePeer
	moved map[string]bool
	order []string
}

func newPeerBook(peers []wirePeer) *peerBook {
	b := &peerBook{base: peers, own: map[string][]wirePeer{}, moved: map[string]bool{}}
	for _, peer := range peers {
		b.own[peer.User] = append(b.own[peer.User], peer)
	}
	return b
}

func (b *peerBook) of(user string) []wirePeer {
	return b.own[user]
}

func (b *peerBook) set(user string, mine []wirePeer) {
	b.own[user] = mine
	if b.moved[user] {
		for i, name := range b.order {
			if name == user {
				b.order = append(b.order[:i], b.order[i+1:]...)
				break
			}
		}
	}
	b.moved[user] = true
	b.order = append(b.order, user)
}

func (b *peerBook) except(user string) []wirePeer {
	out := make([]wirePeer, 0, len(b.base))
	for _, peer := range b.base {
		if !b.moved[peer.User] && peer.User != user {
			out = append(out, peer)
		}
	}
	for _, name := range b.order {
		if name != user {
			out = append(out, b.own[name]...)
		}
	}
	return out
}

func wireGuardUsersWith(ctx context.Context, cfg Config, account desiredAccount, peers []wirePeer, address string, open bool, keys *wireKeyCache, live *wireLive) ([]wirePeer, []postedConfig, error) {
	mine := []wirePeer{}
	rest := []wirePeer{}
	for _, peer := range peers {
		if peer.User == account.Username {
			mine = append(mine, peer)
		} else {
			rest = append(rest, peer)
		}
	}
	mine, configs, err := wireGuardOwn(ctx, cfg, account, mine, func() []wirePeer { return rest }, address, open, keys, live)
	if err != nil {
		return nil, nil, err
	}
	return append(rest, mine...), configs, nil
}

func wireGuardOwn(ctx context.Context, cfg Config, account desiredAccount, mine []wirePeer, others func() []wirePeer, address string, open bool, keys *wireKeyCache, live *wireLive) ([]wirePeer, []postedConfig, error) {
	want := account.WireGuardProfiles
	capped := doorCap(account.ConnectionMode, account.MaxConnections) > 0
	mine = append([]wirePeer{}, mine...)
	var rest []wirePeer
	for len(mine) > want {
		last := mine[len(mine)-1]
		noteWirePeerGone(last.Public)
		_ = exec.CommandContext(ctx, "wg", "set", "apnode0", "peer", last.Public, "remove").Run()
		mine = mine[:len(mine)-1]
	}
	serverKey, err := keys.get(ctx)
	if err != nil && want > 0 {
		return nil, nil, err
	}
	var configs []postedConfig
	for len(mine) < want {
		private, public, err := wireKey(ctx)
		if err != nil {
			return nil, nil, err
		}
		if rest == nil {
			rest = append([]wirePeer{}, others()...)
		}
		addr, err := nextAddress(cfg.WireGuardPool, append(append([]wirePeer{}, rest...), mine...))
		if err != nil {
			return nil, nil, err
		}
		first := addr + "/32"
		if capped {
			first = ""
		}
		if err = exec.CommandContext(ctx, "wg", "set", "apnode0", "peer", public, "allowed-ips", first).Run(); err != nil {
			return nil, nil, errString("wireguard peer failed")
		}
		mine = append(mine, wirePeer{User: account.Username, Private: private, Public: public, Address: addr})
	}
	for i, peer := range mine {
		if (!open || !capped) && !live.settled(ctx, peer, open) {
			if open {
				if !wireGuardBlockedPublic(peer.Public) {
					_ = exec.CommandContext(ctx, "wg", "set", "apnode0", "peer", peer.Public, "allowed-ips", peer.Address+"/32").Run()
				}
			} else {
				noteWirePeerGone(peer.Public)
				_ = exec.CommandContext(ctx, "wg", "set", "apnode0", "peer", peer.Public, "remove").Run()
			}
		}
		if publishClientFiles(address) {
			configs = append(configs, wireGuardConfig(cfg, peer, serverKey, address, i))
		}
	}
	return mine, configs, nil
}

func rotateWireGuard(ctx context.Context, cfg *Config, username string) error {
	if cfg == nil || !command.ValidLoginName(username) {
		return errString("node command failed")
	}
	wireSeat.Lock()
	defer wireSeat.Unlock()
	peers, err := loadPeers()
	if err != nil {
		return err
	}
	kept := make([]wirePeer, 0, len(peers))
	for _, peer := range peers {
		if peer.User != username {
			kept = append(kept, peer)
			continue
		}
		if peer.Public != "" {
			noteWirePeerGone(peer.Public)
			_ = exec.CommandContext(ctx, "wg", "set", "apnode0", "peer", peer.Public, "remove").Run()
		}
	}
	if err = savePeers(kept); err != nil {
		return err
	}
	account, ok := snapshotHeld()[username]
	if !ok || !cfg.selected("wireguard") || !has(account.Protocols, "wireguard") || account.WireGuardProfiles < 1 {
		return errString("node command waiting")
	}
	open := account.Open && account.VolumeRemaining != 0 && !expiryPassed(account.ExpiryUnix)
	next, files, err := wireGuardUsers(ctx, *cfg, account, kept, nodeAddress, open)
	if err != nil {
		return err
	}
	if err = savePeers(next); err != nil {
		return err
	}
	if len(files) == 0 {
		return nil
	}
	return postConfigs(ctx, *cfg, files)
}

var (
	publicMu   sync.Mutex
	publicFrom [sha256.Size]byte
	publicKey  string
)

func serverPublic(ctx context.Context) (string, error) {
	private, err := os.ReadFile(filepath.Join(stateDir, "wg.key"))
	if err != nil {
		out, runErr := exec.CommandContext(ctx, "wg", "pubkey").Output()
		if runErr != nil {
			return "", errString("wireguard public key failed")
		}
		return strings.TrimSpace(string(out)), nil
	}
	from := sha256.Sum256(private)
	publicMu.Lock()
	defer publicMu.Unlock()
	if publicKey != "" && publicFrom == from {
		return publicKey, nil
	}
	cmd := exec.CommandContext(ctx, "wg", "pubkey")
	cmd.Stdin = bytes.NewReader(private)
	out, err := cmd.Output()
	if err != nil {
		return "", errString("wireguard public key failed")
	}
	publicFrom, publicKey = from, strings.TrimSpace(string(out))
	return publicKey, nil
}

func wireKey(ctx context.Context) (string, string, error) {
	privateRaw, err := exec.CommandContext(ctx, "wg", "genkey").Output()
	if err != nil {
		return "", "", errString("wireguard key failed")
	}
	private := strings.TrimSpace(string(privateRaw))
	cmd := exec.CommandContext(ctx, "wg", "pubkey")
	cmd.Stdin = strings.NewReader(private + "\n")
	publicRaw, err := cmd.Output()
	if err != nil {
		return "", "", errString("wireguard public key failed")
	}
	return private, strings.TrimSpace(string(publicRaw)), nil
}

func nextAddress(pool string, peers []wirePeer) (string, error) {
	prefix, err := parseNodePool(pool)
	if err != nil {
		return "", err
	}
	used := map[string]bool{}
	for _, peer := range peers {
		used[peer.Address] = true
	}
	addr, err := nextClientAddress(prefix, used)
	if err != nil {
		return "", err
	}
	return addr.String(), nil
}

func dropMissingPeers(ctx context.Context, peers []wirePeer, kept map[string]bool) []wirePeer {
	out := make([]wirePeer, 0, len(peers))
	for _, peer := range peers {
		if kept[peer.User] {
			out = append(out, peer)
			continue
		}
		noteWirePeerGone(peer.Public)
		_ = exec.CommandContext(ctx, "wg", "set", "apnode0", "peer", peer.Public, "remove").Run()
	}
	return out
}

func loadPeers() ([]wirePeer, error) {
	body, err := os.ReadFile(filepath.Join(stateDir, "peers.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var peers []wirePeer
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil, nil
	}
	if err = json.Unmarshal(body, &peers); err != nil {
		return nil, err
	}
	return peers, nil
}

func savePeers(peers []wirePeer) error {
	body, err := json.Marshal(peers)
	if err != nil {
		return err
	}
	return writeChanged(filepath.Join(stateDir, "peers.json"), body, 0600)
}

func openVPNClient(cfg Config, account desiredAccount, address string) (postedConfig, error) {
	caPEM, certPEM, keyPEM, err := clientMaterial(account.Username)
	if err != nil {
		return postedConfig{}, err
	}
	proto := "udp"
	if cfg.OpenVPNTransport == "tcp" {
		proto = "tcp"
	}
	body, err := openVPNClientFile(proto, address, cfg.OpenVPNPort, caPEM, certPEM, keyPEM)
	if err != nil {
		return postedConfig{}, err
	}
	return postedConfig{Username: account.Username, Protocol: "openvpn", Filename: clientprofile.StorageName(account.Username, clientprofile.OpenVPNExtension), Content: body, Secret: account.OpenVPNPassword}, nil
}

type clientRender struct {
	input [sha256.Size]byte
	key   [sha256.Size]byte
	file  postedConfig
}

var (
	renderMu    sync.Mutex
	renderCache = map[string]clientRender{}
)

func clientRenderInput(cfg Config, account desiredAccount, address string) [sha256.Size]byte {
	var input [sha256.Size]byte
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%d\x00%s\x00", account.Username, account.OpenVPNPassword, cfg.OpenVPNTransport, address, cfg.OpenVPNPort, stateDir)
	h.Sum(input[:0])
	return input
}

func clientRenderKey(cfg Config, account desiredAccount, address string) [sha256.Size]byte {
	dir := filepath.Join(stateDir, "openvpn")
	input := clientRenderInput(cfg, account, address)
	h := sha256.New()
	h.Write(input[:])
	for _, path := range []string{filepath.Join(dir, "ca.crt"), filepath.Join(dir, "clients", account.Username+".crt"), filepath.Join(dir, "clients", account.Username+".key"), filepath.Join(dir, "clients", account.Username+".serial")} {
		info, err := os.Stat(path)
		if err != nil {
			h.Write([]byte("-\x00"))
			continue
		}
		var inode uint64
		if raw, ok := info.Sys().(*syscall.Stat_t); ok {
			inode = raw.Ino
		}
		fmt.Fprintf(h, "%d %d %d %v\x00", info.Size(), info.ModTime().UnixNano(), inode, info.Mode())
	}
	var key [sha256.Size]byte
	h.Sum(key[:0])
	return key
}

func cachedOpenVPNClient(cfg Config, account desiredAccount, address string, verify bool) (postedConfig, error) {
	input := clientRenderInput(cfg, account, address)
	renderMu.Lock()
	defer renderMu.Unlock()
	hit, ok := renderCache[account.Username]
	if ok && !verify && hit.input == input {
		return hit.file, nil
	}
	if ok && hit.key == clientRenderKey(cfg, account, address) {
		return hit.file, nil
	}
	file, err := openVPNClient(cfg, account, address)
	if err != nil {
		delete(renderCache, account.Username)
		return postedConfig{}, err
	}
	renderCache[account.Username] = clientRender{input: input, key: clientRenderKey(cfg, account, address), file: file}
	return file, nil
}

func dropClientRenders(kept map[string]bool) {
	renderMu.Lock()
	defer renderMu.Unlock()
	for name := range renderCache {
		if !kept[name] {
			delete(renderCache, name)
		}
	}
}

func clientMaterial(username string) (string, string, string, error) {
	dir := filepath.Join(stateDir, "openvpn")
	ca, caKey, err := loadCA(dir)
	if err != nil {
		return "", "", "", err
	}
	userDir := filepath.Join(dir, "clients")
	if err = os.MkdirAll(userDir, 0700); err != nil {
		return "", "", "", err
	}
	certPath := filepath.Join(userDir, username+".crt")
	keyPath := filepath.Join(userDir, username+".key")
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	if certErr != nil || keyErr != nil || !clientCertUsable(ca, certPEM, keyPEM, username) {
		certPEM, keyPEM, err = issueClientPair(ca, caKey, username)
		if err != nil {
			return "", "", "", err
		}
		if err = os.WriteFile(certPath, certPEM, 0644); err != nil {
			return "", "", "", err
		}
		if err = os.WriteFile(keyPath, keyPEM, 0600); err != nil {
			return "", "", "", err
		}
	}
	if err = writeClientSerial(filepath.Join(userDir, username+".serial"), certPEM); err != nil {
		return "", "", "", err
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return "", "", "", err
	}
	return string(caPEM), string(certPEM), string(keyPEM), nil
}

func removeAbsentClients(kept map[string]bool) {
	dir := filepath.Join(stateDir, "openvpn", "clients")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".crt") {
			continue
		}
		user := strings.TrimSuffix(name, ".crt")
		if kept[user] {
			continue
		}
		_ = os.Remove(filepath.Join(dir, user+".crt"))
		_ = os.Remove(filepath.Join(dir, user+".key"))
	}
}

func refreshProtocolFiles(openvpn, anyconnect, l2tp func() error) error {
	var failures []error
	for _, item := range []struct {
		name  string
		write func() error
	}{
		{"openvpn", openvpn},
		{"anyconnect", anyconnect},
		{"l2tp", l2tp},
	} {
		if item.write != nil && item.write() != nil {
			failures = append(failures, fmt.Errorf("%s account files could not be refreshed", item.name))
		}
	}
	return errors.Join(failures...)
}
func writeOpenVPNAuth(rows []string) error {
	dir := filepath.Join(stateDir, "openvpn")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	body := ""
	if len(rows) > 0 {
		body = strings.Join(rows, "\n") + "\n"
	}
	if err := writeChanged(filepath.Join(dir, "auth.sh"), []byte(nodeOpenVPNAuth), 0700); err != nil {
		return err
	}
	if err := writeChanged(filepath.Join(dir, "users"), []byte(body), 0600); err != nil {
		return err
	}
	if err := writeChanged(filepath.Join(dir, "connect.sh"), []byte(nodeOpenVPNConnect), 0700); err != nil {
		return err
	}
	return writeChanged(filepath.Join(dir, "disconnect.sh"), []byte(nodeOpenVPNDisconnect), 0700)
}

func writeOcservPasswords(rows [][2]string) error {
	path := filepath.Join(stateDir, "ocserv", "passwd")
	logins := make([]ocserv.Login, len(rows))
	for i, row := range rows {
		if row[0] == "" || strings.ContainsAny(row[0], " \t\r\n:") || row[1] == "" || strings.ContainsAny(row[1], "\r\n") {
			return errString("ocserv account rejected")
		}
		logins[i] = ocserv.Login{Name: row[0], Password: []byte(row[1])}
	}
	existing, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	body, err := ocserv.RenderPasswd(existing, logins)
	if err != nil {
		return err
	}
	if existing != nil && string(body) == string(existing) {
		return os.Chmod(path, 0600)
	}
	next := path + ".next"
	if err = os.WriteFile(next, body, 0600); err != nil {
		_ = os.Remove(next)
		return err
	}
	if err = os.Rename(next, path); err != nil {
		_ = os.Remove(next)
		return err
	}
	return nil
}

func writeOcservCap(username string, room, ceiling int) error {
	dir := filepath.Join(stateDir, "ocserv", "users")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if ceiling <= 0 {
		return removeOptional(filepath.Join(dir, username))
	}
	limit := room
	if limit < 0 {
		limit = 0
	}
	return writeChanged(filepath.Join(dir, username), []byte(fmt.Sprintf("max-same-clients = %d\n", limit)), 0600)
}

func shapeRatesWith(ctx context.Context, reads *toolReads, accounts []desiredAccount) error {
	shapeSeat.Lock()
	defer shapeSeat.Unlock()
	wanted, failed := tunnelRates(reads, accounts)
	shapedMu.Lock()
	next := planRates(shapedNow, wanted, failed)
	if !rateSwept && len(failed) == 0 {
		if sweepRates(ctx, next) == nil {
			rateSwept = true
		}
	}
	unchanged := sameRates(shapedNow, next)
	previous := append([]rateBinding(nil), shapedNow...)
	if unchanged {
		shapedMu.Unlock()
		devices := rateDevices(next)
		if !readyAt.IsZero() && sameRates(readyPlan, next) {
			since := time.Since(readyAt)
			if since < readyWindow || devices != nil && maps.Equal(devices, readyDevices) && since < repairEvery {
				return nil
			}
		}
		if ratesReady(next) {
			readyAt, readyPlan, readyDevices = time.Now(), next, devices
			return nil
		}
		shapedMu.Lock()
	}
	readyAt, readyPlan, readyDevices = time.Time{}, nil, nil
	shapedNow = next
	shapedMu.Unlock()
	if err := applyRatePlan(ctx, previous, next, !unchanged); err != nil {
		shapedMu.Lock()
		shapedNow = previous
		shapedMu.Unlock()
		return err
	}
	return nil
}

func shapeHeld(ctx context.Context) error {
	return shapeHeldWith(ctx, nil)
}

func shapeHeldWith(ctx context.Context, reads *toolReads) error {
	held := snapshotHeld()
	if len(held) == 0 {
		return nil
	}
	list := make([]desiredAccount, 0, len(held))
	for _, account := range held {
		list = append(list, account)
	}
	return shapeRatesWith(ctx, reads, list)
}

var (
	readyWindow  = 1500 * time.Millisecond
	repairEvery  = 20 * time.Second
	readyAt      time.Time
	readyPlan    []rateBinding
	readyDevices map[string]string
	rateNetRoot  = "/sys/class/net"
	shapeSeat    sync.Mutex
	shapedMu     sync.Mutex
	shapedNow    []rateBinding
	rateSwept    bool
)

func rateDevices(items []rateBinding) map[string]string {
	out := map[string]string{}
	for _, item := range items {
		for _, dev := range []string{item.Dev, ifbName(item.Dev)} {
			if _, ok := out[dev]; ok {
				continue
			}
			body, err := os.ReadFile(filepath.Join(rateNetRoot, dev, "ifindex"))
			index := strings.TrimSpace(string(body))
			if err != nil || index == "" {
				return nil
			}
			out[dev] = index
		}
	}
	return out
}

func trimAccount(ctx context.Context, account desiredAccount) {
	if account.MaxConnections <= 0 {
		return
	}
	room := account.MaxConnections - account.SessionsElsewhere
	if room < 0 {
		room = 0
	}
	var seats []seat
	if body, err := readOpenVPNStatus(); err == nil {
		for _, row := range openVPNLive(string(body)) {
			if row.Username == account.Username && row.SessionID != "" {
				seats = append(seats, seat{Protocol: "openvpn", ID: row.SessionID, Connected: row.Connected})
			}
		}
	}
	for _, row := range liveFiles("wireguard", sessioncount.NodeLiveDir) {
		if row.Username == account.Username && row.SessionID != "" {
			seats = append(seats, seat{Protocol: "wireguard", ID: row.SessionID, Connected: row.Connected})
		}
	}
	for _, row := range liveFiles("anyconnect", filepath.Join(stateDir, "ocserv", "live")) {
		if row.Username == account.Username && row.SessionID != "" {
			seats = append(seats, seat{Protocol: "anyconnect", ID: row.SessionID, Connected: row.Connected})
		}
	}
	for _, row := range liveFiles("l2tp", filepath.Join(stateDir, "l2tp", "live")) {
		if row.Username == account.Username && row.SessionID != "" {
			seats = append(seats, seat{Protocol: "l2tp", ID: row.SessionID, Connected: row.Connected})
		}
	}
	for _, extra := range overflowSeats(account.ConnectionMode, room, seats) {
		if extra.Protocol == "wireguard" && account.ConnectionMode != "soft" {
			continue
		}
		_ = killSession(ctx, extra.Protocol, account.Username, extra.ID)
	}
}

var (
	wireSeat    sync.Mutex
	wireSeats   = sessioncount.NewTracker()
	wgHoldMu    sync.Mutex
	wgHoldUntil = map[string]int64{}
	wgBlocked   = map[string]bool{}
	wgSeated    = map[string]bool{}
)

func clearWireGuardUser(username string, peers []wirePeer) {
	if username == "" {
		return
	}
	wgHoldMu.Lock()
	defer wgHoldMu.Unlock()
	for _, peer := range peers {
		if peer.User != username {
			continue
		}
		_, key, ok := wireGuardSessionID(peer.Public)
		if ok {
			delete(wgHoldUntil, key)
			delete(wgBlocked, key)
			delete(wgSeated, key)
		}
	}
}

func forgetGoneWireGuard(peers []wirePeer) {
	known := make(map[string]bool, len(peers))
	for _, peer := range peers {
		if key, ok := sessioncount.CanonicalKey(peer.Public); ok {
			known[key] = true
		}
	}
	wgHoldMu.Lock()
	defer wgHoldMu.Unlock()
	for key := range wgHoldUntil {
		if !known[key] {
			delete(wgHoldUntil, key)
		}
	}
	for key := range wgBlocked {
		if !known[key] {
			delete(wgBlocked, key)
		}
	}
	for key := range wgSeated {
		if !known[key] {
			delete(wgSeated, key)
		}
	}
}

func wireGuardSeatedKeys() map[string]bool {
	wgHoldMu.Lock()
	defer wgHoldMu.Unlock()
	out := make(map[string]bool, len(wgSeated))
	for key := range wgSeated {
		out[key] = true
	}
	return out
}

func wireGuardSeated(key string) bool {
	wgHoldMu.Lock()
	defer wgHoldMu.Unlock()
	return wgSeated[key]
}

func setWireGuardSeated(open []sessioncount.Peer, seated map[string]bool) {
	next := map[string]bool{}
	for _, peer := range open {
		if seated[peer.Key] {
			next[peer.Key] = true
		}
	}
	wgHoldMu.Lock()
	wgSeated = next
	wgHoldMu.Unlock()
}

func wireGuardBlocked(key string) bool {
	wgHoldMu.Lock()
	defer wgHoldMu.Unlock()
	return wgBlocked[key]
}

func setWireGuardBlocked(key string, blocked bool) {
	wgHoldMu.Lock()
	defer wgHoldMu.Unlock()
	if blocked {
		wgBlocked[key] = true
		return
	}
	delete(wgBlocked, key)
}

func wireGuardBlockedPublic(public string) bool {
	key, ok := sessioncount.CanonicalKey(public)
	return ok && wireGuardBlocked(key)
}

func noteWireGuardStop(key string, now int64) {
	if key == "" || now <= 0 {
		return
	}
	wgHoldMu.Lock()
	wgHoldUntil[key] = now
	wgHoldMu.Unlock()
}

func wireGuardStopped(key string, handshake int64, endpoint bool, now int64) bool {
	wgHoldMu.Lock()
	defer wgHoldMu.Unlock()
	stopped, ok := wgHoldUntil[key]
	if !ok {
		return false
	}
	if wireGuardStillHeld(stopped, handshake, endpoint, now, int64(sessioncount.ReleaseAfter/time.Second)) {
		return true
	}
	delete(wgHoldUntil, key)
	return false
}

func enforceWireGuard(ctx context.Context) {
	enforceWireGuardWith(ctx, nil)
}

var wireSeatReserve = func(ctx context.Context, user, instance string) int {
	call, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return ReserveSeat(call, user, "wireguard", instance)
}

var wireCapacityRecovery wireCapacityState

func enforceWireGuardWith(ctx context.Context, reads *toolReads) {
	if ctx == nil || ctx.Err() != nil {
		return
	}
	if runtimeClosed() {
		if dropHeld != nil {
			dropHeld(ctx)
		}
		return
	}
	wireSeat.Lock()
	defer wireSeat.Unlock()
	peers, err := loadPeers()
	if err != nil {
		return
	}
	forgetGoneWireGuard(peers)
	if len(peers) == 0 {
		wireCapacityRecovery = wireCapacityState{}
		_ = sessioncount.WriteLive(sessioncount.NodeLiveDir, nil)
		return
	}
	short, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := reads.output(short, "wg", "show", "apnode0", "dump")
	if err != nil {
		return
	}
	samples := sessioncount.ParseDump(string(out))
	now := time.Now()
	birth := map[string]int64{}
	for _, peer := range peers {
		key, ok := sessioncount.CanonicalKey(peer.Public)
		if !ok || !command.ValidLoginName(peer.User) {
			continue
		}
		started := wireSeatBirth(peer.User, key)
		if started <= 0 {
			continue
		}
		if current, seen := birth[peer.User]; !seen || started < current {
			birth[peer.User] = started
		}
	}
	rows := make([]sessioncount.Peer, 0, len(peers))
	others := map[string]int{}
	held := snapshotHeld()
	ready := heldReady()
	var shut []sessioncount.Peer
	for _, peer := range peers {
		key, ok := sessioncount.CanonicalKey(peer.Public)
		addr, addrErr := netip.ParseAddr(peer.Address)
		if !ok || addrErr != nil || !addr.Is4() || !command.ValidLoginName(peer.User) {
			continue
		}
		if account, known := held[peer.User]; wireGuardShut(known, ready, account) {
			shut = append(shut, sessioncount.Peer{Key: key, User: peer.User, Address: addr.String()})
			continue
		}
		cap, elsewhere := nodeCap(peer.User)
		if _, seen := others[peer.User]; !seen {
			local := nodeOther(peer.User)
			if until := birth[peer.User]; until > 0 {
				local = nodeOtherBefore(peer.User, until)
			}
			others[peer.User] = local + elsewhere
		}
		sample := samples[key]
		rows = append(rows, sessioncount.Peer{Key: key, User: peer.User, Address: addr.String(), Cap: cap, Handshake: sample.Handshake, RX: sample.RX, HaveRX: true, Endpoint: sample.Endpoint, Keepalive: sample.Keepalive})
	}
	nowUnix := now.Unix()
	prior := wireGuardSeatedKeys()
	recent := noteWireRX(rows, nowUnix)
	rows = wireSeats.Seat(rows, now)
	for i := range rows {
		sample := samples[rows[i].Key]
		if rows[i].Handshake == 0 && rows[i].Cap > 0 && prior[rows[i].Key] && recent[rows[i].Key] && sample.Endpoint && freshHandshake(sample.Handshake, nowUnix) {
			rows[i].Handshake = sample.Handshake
		}
	}
	free := make([]sessioncount.Peer, 0, len(rows))
	var blocked []sessioncount.Peer
	blockedKeys := map[string]bool{}
	for _, row := range rows {
		if row.Cap > 0 {
			if wireGuardBlocked(row.Key) {
				blockedKeys[row.Key] = true
				setWireGuardBlocked(row.Key, false)
			}
			free = append(free, row)
			continue
		}
		if wireGuardBlocked(row.Key) {
			blocked = append(blocked, row)
			continue
		}
		free = append(free, row)
	}
	open, stop, slots := sessioncount.Assign(free, others, nowUnix)
	slots, recovery := wireCapacityRecovery.recover(free, slots, samples, others, blockedKeys, nowUnix)
	seated := map[string]bool{}
	for _, peer := range slots {
		seated[peer.Key] = true
	}
	tried := map[string]bool{}
	deniedCapacity := map[string]bool{}
	for _, peer := range stop {
		if peer.Cap > 0 {
			deniedCapacity[peer.Key] = true
		}
	}
	var seatedNow []sessioncount.Peer
	admitted := make([]sessioncount.Peer, 0, len(open))
	for _, peer := range open {
		sample := samples[peer.Key]
		held := wireGuardStopped(peer.Key, sample.Handshake, sample.Endpoint, nowUnix)
		if !seated[peer.Key] {
			if held {
				stop = append(stop, peer)
				continue
			}
			admitted = append(admitted, peer)
			continue
		}
		verdict := 0
		if !seatWireGuardCandidate(peer, held, recovery[peer.Key], func(candidate sessioncount.Peer) int {
			tried[candidate.Key] = true
			verdict = wireSeatReserve(ctx, candidate.User, sessionview.WireGuardID(candidate.Key))
			return verdict
		}) {
			if tried[peer.Key] {
				if verdict == 1 {
					deniedCapacity[peer.Key] = true
				}
				noteWireGuardStop(peer.Key, nowUnix)
			}
			stop = append(stop, peer)
			continue
		}
		if recovery[peer.Key] {
			wgHoldMu.Lock()
			delete(wgHoldUntil, peer.Key)
			wgHoldMu.Unlock()
		}
		seatedNow = append(seatedNow, peer)
		admitted = append(admitted, peer)
	}
	wireCapacityRecovery.remember(free, seatedNow, samples, blockedKeys, deniedCapacity, nowUnix)
	open = admitted
	var withheld []sessioncount.Peer
	for _, peer := range blocked {
		if !freshHandshake(peer.Handshake, nowUnix) {
			setWireGuardBlocked(peer.Key, false)
			open = append(open, peer)
			continue
		}
		if wireSeatReserve(ctx, peer.User, sessionview.WireGuardID(peer.Key)) != 0 {
			withheld = append(withheld, peer)
			continue
		}
		setWireGuardBlocked(peer.Key, false)
		seated[peer.Key] = true
		open = append(open, peer)
	}
	setWireGuardSeated(open, seated)
	var lit, gate, gone, release []sessioncount.Peer
	for _, peer := range open {
		if peer.Cap > 0 && !seated[peer.Key] {
			gate = append(gate, peer)
			if prior[peer.Key] {
				release = append(release, peer)
			}
			continue
		}
		lit = append(lit, peer)
	}
	for _, peer := range stop {
		if peer.Cap > 0 {
			gate = append(gate, peer)
			if prior[peer.Key] || tried[peer.Key] {
				release = append(release, peer)
			}
			continue
		}
		setWireGuardBlocked(peer.Key, true)
		gone = append(gone, peer)
		release = append(release, peer)
	}
	release = append(release, shut...)
	for _, peer := range release {
		if command.ValidLoginName(peer.User) {
			_ = ReleaseSeat(short, peer.User, "wireguard", sessionview.WireGuardID(peer.Key))
		}
	}
	gone = append(gone, shut...)
	gone = append(gone, withheld...)
	current := map[string]string{}
	if allowed, allowedErr := reads.output(short, "wg", "show", "apnode0", "allowed-ips"); allowedErr == nil {
		current = sessioncount.ParseAllowed(string(allowed))
	}
	setNodePeers(short, lit, current, peerOpen)
	setNodePeers(short, gate, current, peerGate)
	setNodePeers(short, gone, current, peerRemove)
	_ = sessioncount.WriteLive(sessioncount.NodeLiveDir, liveSlots(slots, stop))
}

func freshHandshake(handshake, now int64) bool {
	return handshake > 0 && now >= handshake && now-handshake <= sessioncount.FreshSeconds
}

type wireRXMark struct {
	rx int64
	at int64
}

var wireRX = map[string]wireRXMark{}

func noteWireRX(rows []sessioncount.Peer, now int64) map[string]bool {
	window := int64(2 * sessioncount.ReleaseAfter / time.Second)
	recent := make(map[string]bool, len(rows))
	next := make(map[string]wireRXMark, len(rows))
	for _, row := range rows {
		mark, seen := wireRX[row.Key]
		if !seen || row.RX != mark.rx {
			mark = wireRXMark{rx: row.RX, at: now}
			if !seen && row.RX == 0 {
				mark.at = 0
			}
		}
		next[row.Key] = mark
		recent[row.Key] = mark.at > 0 && now-mark.at < window
	}
	wireRX = next
	return recent
}

const (
	peerOpen = iota
	peerGate
	peerRemove
)

func liveSlots(slots, stop []sessioncount.Peer) []sessioncount.Peer {
	stopped := make(map[string]bool, len(stop))
	for _, peer := range stop {
		stopped[peer.Key] = true
	}
	live := make([]sessioncount.Peer, 0, len(slots))
	for _, peer := range slots {
		if !stopped[peer.Key] {
			live = append(live, peer)
		}
	}
	return live
}

func setNodePeers(ctx context.Context, peers []sessioncount.Peer, current map[string]string, mode int) {
	var pending [][]string
	for _, peer := range peers {
		have, present := current[peer.Key]
		var args []string
		var ok bool
		if mode == peerGate {
			args, ok = sessioncount.GateArgs("apnode0", peer.Key, present, have)
		} else {
			args, ok = wireGuardPeerArgs("apnode0", peer.Key, peer.Address, mode == peerRemove, present, have)
		}
		if ok {
			pending = append(pending, args)
		}
	}
	for start := 0; start < len(pending); start += 100 {
		piece := pending[start:min(start+100, len(pending))]
		merged := []string{"set", "apnode0"}
		for _, args := range piece {
			merged = append(merged, args[2:]...)
		}
		if exec.CommandContext(ctx, "wg", merged...).Run() == nil {
			continue
		}
		for _, args := range piece {
			_ = exec.CommandContext(ctx, "wg", args...).Run()
		}
	}
}

func nodeCap(user string) (int, int) {
	body, err := os.ReadFile(filepath.Join(stateDir, "account-cap", user))
	if err != nil {
		return 0, 0
	}
	lines := strings.Split(string(body), "\n")
	cap, other := 0, 0
	if len(lines) > 0 {
		cap, _ = strconv.Atoi(strings.TrimSpace(lines[0]))
	}
	if len(lines) > 1 {
		other, _ = strconv.Atoi(strings.TrimSpace(lines[1]))
	}
	if cap < 1 {
		cap = 0
	}
	if other < 0 {
		other = 0
	}
	return cap, other
}

func nodeOther(name string) int {
	return nodeOtherBefore(name, 0)
}

func nodeOtherBefore(name string, until int64) int {
	n := 0
	body, err := readOpenVPNStatus()
	if err == nil {
		for _, row := range openVPNLive(string(body)) {
			if row.Username == name && (until <= 0 || row.Connected > 0 && row.Connected <= until) {
				n++
			}
		}
	}
	for _, row := range liveFiles("anyconnect", filepath.Join(stateDir, "ocserv", "live")) {
		if row.Username == name && (until <= 0 || row.Connected > 0 && row.Connected <= until) {
			n++
		}
	}
	for _, row := range liveFiles("l2tp", filepath.Join(stateDir, "l2tp", "live")) {
		if row.Username == name && (until <= 0 || row.Connected > 0 && row.Connected <= until) {
			n++
		}
	}
	return n
}

func wireSeatBirth(user, key string) int64 {
	if !command.ValidLoginName(user) {
		return 0
	}
	info, err := os.Stat(filepath.Join(sessioncount.NodeLiveDir, user, sessionview.WireGuardID(key)))
	if err != nil {
		return 0
	}
	started := info.ModTime().Unix()
	if started <= 0 {
		return 0
	}
	return started
}

func sessionCounts() map[string]int {
	out := map[string]int{}
	if body, err := readOpenVPNStatus(); err == nil {
		for _, row := range openVPNLive(string(body)) {
			out[row.Username]++
		}
	}
	for _, protocol := range []string{"ocserv", "l2tp", "wireguard"} {
		root := filepath.Join(stateDir, protocol, "live")
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				if n := countLiveFiles(filepath.Join(root, entry.Name())); n > 0 {
					out[entry.Name()] += n
				}
			}
		}
	}
	return out
}
