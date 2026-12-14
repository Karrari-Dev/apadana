//go:build linux

package localnode

import (
	"context"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/protocols/sessioncount"
	"apadana.local/apadana/internal/protocols/sessionview"
)

var wireSeats = sessioncount.NewTracker()

var missingPeers = map[string]time.Time{}

var quietDropped = map[string]bool{}

func superviseWireGuardSessions(ctx context.Context, iface string, uid, gid uint32) {
	if ctx == nil || uid == 0 || gid == 0 || !wireIface(iface) {
		return
	}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		refreshWireGuard(ctx, iface, uid, gid)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func refreshWireGuard(ctx context.Context, iface string, uid, gid uint32) {
	published := panelFileTime(ctx, uid, gid, filepath.Join(sessioncount.SessionDir, "peers"))
	body, err := readPanelFile(ctx, uid, gid, filepath.Join(sessioncount.SessionDir, "peers"))
	if err != nil {
		return
	}
	peers := sessioncount.ParsePeers(string(body))
	publishRemoteCounts(ctx, uid, gid, peers)
	short, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(short, "/usr/bin/wg", "show", iface, "dump").Output()
	if err != nil {
		return
	}
	samples := sessioncount.ParseDump(string(out))
	now := time.Now()
	forgetGoneWireGuard(peers, samples)
	noteMissingPeers(peers, samples, now)
	others := map[string]int{}
	for i := range peers {
		sample := samples[peers[i].Key]
		peers[i].Handshake = sample.Handshake
		peers[i].RX = sample.RX
		peers[i].HaveRX = true
		peers[i].Endpoint = sample.Endpoint
		peers[i].Keepalive = sample.Keepalive
		if _, seen := others[peers[i].User]; !seen {
			others[peers[i].User] = mainOtherSessions(peers[i].User)
		}
	}
	peers = wireSeats.Seat(peers, now)
	noteWireGuardSeats(peers)
	open, stop, slots := assignWireGuard(now, uid, gid, peers, others)
	rememberWireGuard(slots, string(out))
	inventory, cancelInventory := context.WithTimeout(ctx, 3*time.Second)
	defer cancelInventory()
	allowed, allowedErr := exec.CommandContext(inventory, "/usr/bin/wg", "show", iface, "allowed-ips").Output()
	psks, pskErr := exec.CommandContext(inventory, "/usr/bin/wg", "show", iface, "preshared-keys").Output()
	if allowedErr == nil && pskErr == nil {
		current := sessioncount.ParseAllowed(string(allowed))
		keyless := map[string]bool{}
		for _, line := range strings.Split(string(psks), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[1] == "(none)" {
				keyless[fields[0]] = true
			}
		}
		var restore []string
		present := open[:0:0]
		absent := map[string]time.Time{}
		for _, peer := range open {
			if _, ok := current[peer.Key]; !ok || keyless[peer.Key] {
				if ok {
					_ = exec.CommandContext(inventory, "/usr/bin/wg", "set", iface, "peer", peer.Key, "remove").Run()
				}
				if stillListed(absentBefore, absent, peer.Key, published) {
					restore = append(restore, peer.Key)
				}
				continue
			}
			present = append(present, peer)
		}
		absentBefore = absent
		if len(restore) > 0 {
			askRestore(ctx, uid, gid, restore, now)
		}
		setWireGuard(inventory, iface, present, current, false)
		setWireGuard(inventory, iface, stop, current, true)
	}
	if sessioncount.WriteLive(sessioncount.LiveDir, slots) == nil {
		sessioncount.WriteAll()
	}
}

var wireSeatCall = cachedSeat

func assignWireGuard(now time.Time, uid, gid uint32, peers []sessioncount.Peer, others map[string]int) (open, stop, slots []sessioncount.Peer) {
	open, stop, slots = sessioncount.Assign(peers, others, now.Unix())
	seated := map[string]bool{}
	for _, peer := range slots {
		seated[peer.Key] = true
	}
	admitted := make([]sessioncount.Peer, 0, len(open))
	var quiet []sessioncount.Peer
	for _, peer := range open {
		if !seated[peer.Key] {
			quiet = append(quiet, peer)
			admitted = append(admitted, peer)
			continue
		}
		if wireSeatCall(now, uid, gid, "hold", peer.User, sessionview.WireGuardID(peer.Key)) != 0 {
			stop = append(stop, peer)
			continue
		}
		delete(quietDropped, peer.Key)
		admitted = append(admitted, peer)
	}
	open = admitted
	for _, peer := range stop {
		if command.ValidLoginName(peer.User) {
			_ = wireSeatCall(now, uid, gid, "drop", peer.User, sessionview.WireGuardID(peer.Key))
			delete(quietDropped, peer.Key)
		}
	}
	for _, peer := range quiet {
		if quietDropped[peer.Key] || !command.ValidLoginName(peer.User) {
			continue
		}
		if wireSeatCall(now, uid, gid, "drop", peer.User, sessionview.WireGuardID(peer.Key)) == 0 {
			quietDropped[peer.Key] = true
		}
	}
	return open, stop, grantedSlots(slots, stop)
}

func grantedSlots(slots, stop []sessioncount.Peer) []sessioncount.Peer {
	stopped := make(map[string]bool, len(stop))
	for _, peer := range stop {
		stopped[peer.Key] = true
	}
	granted := make([]sessioncount.Peer, 0, len(slots))
	for _, peer := range slots {
		if !stopped[peer.Key] {
			granted = append(granted, peer)
		}
	}
	return granted
}

type seatMark struct {
	action string
	code   int
	at     time.Time
}

var seatMarks = map[string]seatMark{}

func cachedSeat(now time.Time, uid, gid uint32, action, user, instance string) int {
	key := user + "\n" + instance
	for k, mark := range seatMarks {
		if now.Sub(mark.at) > 5*time.Minute {
			delete(seatMarks, k)
		}
	}
	mark, ok := seatMarks[key]
	keep := time.Minute
	if mark.code != 0 {
		keep = 6 * time.Second
	}
	if ok && mark.action == action && now.Sub(mark.at) < keep {
		return mark.code
	}
	code := panelSeat(uid, gid, action, user, "wireguard", instance)
	if code == 2 {
		delete(seatMarks, key)
		return code
	}
	seatMarks[key] = seatMark{action: action, code: code, at: now}
	return code
}

func panelSeat(uid, gid uint32, action, user, protocol, instance string) int {
	if action != "hold" && action != "drop" || !command.ValidLoginName(user) || instance == "" || uid == 0 || gid == 0 {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/opt/apadana/bin/apadana-panel", "seat", action, "--config", "/etc/apadana/panel-api.json", user, protocol, instance)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid}}}
	if err := cmd.Run(); err != nil {
		if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() > 0 {
			return cmd.ProcessState.ExitCode()
		}
		return 2
	}
	return 0
}

func panelFileTime(ctx context.Context, uid, gid uint32, path string) time.Time {
	if ctx == nil || uid == 0 || gid == 0 || !panelFile(path) {
		return time.Time{}
	}
	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(short, "/usr/bin/stat", "-c", "%Y", path)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid}}}
	out, err := cmd.Output()
	if err != nil {
		return time.Time{}
	}
	seconds, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil || seconds <= 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0)
}

func readPanelFile(ctx context.Context, uid, gid uint32, path string) ([]byte, error) {
	if ctx == nil || uid == 0 || gid == 0 || !panelFile(path) {
		return nil, os.ErrInvalid
	}
	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(short, "/bin/cat", path)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid}}}
	out, err := cmd.Output()
	if err != nil || len(out) > 64<<20 {
		return nil, os.ErrInvalid
	}
	return out, nil
}

func publishRemoteCounts(ctx context.Context, uid, gid uint32, peers []sessioncount.Peer) {
	wanted := map[string]bool{}
	for _, peer := range peers {
		if command.ValidLoginName(peer.User) {
			wanted[peer.User] = true
		}
	}
	counts := map[string]int{}
	for name, n := range readPanelCounts(uid, sessioncount.SessionDir, "elsewhere") {
		if wanted[name] {
			counts[name] = n
		}
	}
	_ = sessioncount.WriteSessionFiles(sessioncount.CountDir, nil, counts)
}

func readPanelCounts(uid uint32, base, sub string) map[string]int {
	out := map[string]int{}
	if uid == 0 || !filepath.IsAbs(base) || filepath.Clean(base) != base || sub == "" || strings.ContainsRune(sub, '/') {
		return out
	}
	baseFD, err := unix.Open(base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return out
	}
	subFD, err := unix.Openat(baseFD, sub, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	_ = unix.Close(baseFD)
	if err != nil {
		return out
	}
	dir := os.NewFile(uintptr(subFD), filepath.Join(base, sub))
	defer dir.Close()
	var st unix.Stat_t
	if unix.Fstat(subFD, &st) != nil || st.Uid != uid {
		return out
	}
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return out
	}
	buf := make([]byte, 32)
	for _, name := range names {
		if !command.ValidLoginName(name) {
			continue
		}
		fd, openErr := unix.Openat(subFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if openErr != nil {
			continue
		}
		var fst unix.Stat_t
		if unix.Fstat(fd, &fst) != nil || fst.Mode&unix.S_IFMT != unix.S_IFREG || fst.Uid != uid || fst.Size > int64(len(buf)) {
			_ = unix.Close(fd)
			continue
		}
		n, readErr := unix.Read(fd, buf)
		_ = unix.Close(fd)
		if readErr != nil || n <= 0 {
			continue
		}
		value, convErr := strconv.Atoi(strings.TrimSpace(string(buf[:n])))
		if convErr != nil || value <= 0 || value > 100000 {
			continue
		}
		out[name] = value
	}
	return out
}

var absentBefore = map[string]time.Time{}

func stillListed(before, absent map[string]time.Time, key string, published time.Time) bool {
	first, seen := before[key]
	if !seen || first.IsZero() {
		seen = false
		first = published
	}
	absent[key] = first
	return seen && published.After(first)
}

var restoreAsked struct {
	at   time.Time
	keys string
}

func askRestore(ctx context.Context, uid, gid uint32, keys []string, now time.Time) {
	sort.Strings(keys)
	body := strings.Join(keys, "\n") + "\n"
	if body == restoreAsked.keys && now.Sub(restoreAsked.at) < 15*time.Second {
		return
	}
	restoreAsked.at, restoreAsked.keys = now, body
	log.Printf("wireguard sessions: %d open peers absent from the interface, asking for their restore", len(keys))
	_ = writePanelFile(ctx, uid, gid, sessioncount.RestoreKeys, []byte(body))
	_ = os.WriteFile(sessioncount.RestoreSignal, []byte("1\n"), 0o644)
}

func noteMissingPeers(peers []sessioncount.Peer, samples map[string]sessioncount.Sample, now time.Time) {
	next := map[string]time.Time{}
	due := false
	for _, peer := range peers {
		if _, present := samples[peer.Key]; present {
			continue
		}
		since := missingPeers[peer.Key]
		if since.IsZero() {
			since = now
		}
		next[peer.Key] = since
		if now.Sub(since) >= 10*time.Second {
			due = true
		}
	}
	missingPeers = next
	if !due {
		return
	}
	log.Printf("wireguard sessions: %d peers missing from the interface for 10s, asking for restore", len(next))
	_ = os.WriteFile(sessioncount.RestorePath, []byte("1\n"), 0o644)
	_ = os.WriteFile(sessioncount.RestoreSignal, []byte("1\n"), 0o644)
}

func setWireGuard(ctx context.Context, iface string, peers []sessioncount.Peer, current map[string]string, stop bool) {
	for _, peer := range peers {
		have, present := current[peer.Key]
		args, ok := sessioncount.PeerArgs(iface, peer.Key, peer.Address, stop, present, have)
		if !ok {
			continue
		}
		_ = exec.CommandContext(ctx, "/usr/bin/wg", args...).Run()
	}
}

func mainOtherSessions(name string) int {
	if !command.ValidLoginName(name) {
		return 0
	}
	total := readCount(filepath.Join(sessioncount.CountDir, "elsewhere", name))
	body, err := os.ReadFile("/var/lib/apadana/openvpn/names")
	if err == nil {
		for _, line := range strings.Split(string(body), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[1] == name && command.ValidID(fields[0]) {
				total += countDir(filepath.Join("/var/lib/apadana/openvpn/live", fields[0]))
			}
		}
	}
	total += countDir(filepath.Join("/var/lib/apadana/ocserv/live", name))
	total += countDir(filepath.Join("/var/lib/apadana/l2tp/live", name))
	return total
}

func countDir(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			n++
		}
	}
	return n
}

func readCount(path string) int {
	body, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(body)))
	if err != nil || n < 0 || n > 100000 {
		return 0
	}
	return n
}

func panelFile(path string) bool {
	if path != filepath.Clean(path) {
		return false
	}
	return strings.HasPrefix(path, sessioncount.SessionDir+"/") || strings.HasPrefix(path, sessionview.Directory+"/")
}

func wireIface(name string) bool {
	if len(name) < 2 || len(name) > 15 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func forgetGoneWireGuard(peers []sessioncount.Peer, samples map[string]sessioncount.Sample) {
	known := make(map[string]bool, len(peers))
	for _, peer := range peers {
		known[peer.Key] = true
	}
	gone := func(key string) bool {
		_, live := samples[key]
		return !known[key] && !live
	}
	for key := range quietDropped {
		if gone(key) {
			delete(quietDropped, key)
		}
	}
}
