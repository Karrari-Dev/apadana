package sessioncount

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"apadana.local/apadana/internal/domain/command"
)

const (
	FreshSeconds = 180

	SessionDir    = "/var/lib/apadana/api/wg-session"
	RestorePath   = SessionDir + "/restore"
	RestoreKeys   = SessionDir + "/restore-keys"
	RestoreSignal = "/var/lib/apadana/l2tp/wg-restore"

	LiveDir = "/var/lib/apadana/wireguard/live"

	CountDir = "/var/lib/apadana/wireguard/session"

	NodeLiveDir = "/var/lib/apadana/node/wireguard/live"
)

type Peer struct {
	Key       string
	User      string
	Address   string
	Cap       int
	Handshake int64
	RX        int64
	HaveRX    bool
	Endpoint  bool
	Keepalive int
}

func Assign(peers []Peer, others map[string]int, now int64) (open, stop, slots []Peer) {
	grouped := map[string][]Peer{}
	var users []string
	for _, peer := range peers {
		if _, ok := grouped[peer.User]; !ok {
			users = append(users, peer.User)
		}
		grouped[peer.User] = append(grouped[peer.User], peer)
	}
	for _, user := range users {
		group := grouped[user]
		var fresh, quiet []Peer
		for _, peer := range group {
			if peer.Handshake > 0 && now >= peer.Handshake && now-peer.Handshake <= FreshSeconds {
				fresh = append(fresh, peer)
				continue
			}
			quiet = append(quiet, peer)
		}
		for i := 1; i < len(fresh); i++ {
			for j := i; j > 0 && lessPeer(fresh[j], fresh[j-1]); j-- {
				fresh[j], fresh[j-1] = fresh[j-1], fresh[j]
			}
		}
		room := len(fresh)
		if cap := groupCap(group); cap > 0 {
			room = cap
			if others != nil {
				room -= others[user]
			}
			if room < 0 {
				room = 0
			}
		}
		if room > len(fresh) {
			room = len(fresh)
		}
		open = append(open, quiet...)
		open = append(open, fresh[:room]...)
		slots = append(slots, fresh[:room]...)
		stop = append(stop, fresh[room:]...)
	}
	return open, stop, slots
}

func lessPeer(a, b Peer) bool {
	if a.Handshake != b.Handshake {
		return a.Handshake < b.Handshake
	}
	return a.Key < b.Key
}

func groupCap(group []Peer) int {
	cap := 0
	for _, peer := range group {
		if peer.Cap < 1 {
			continue
		}
		if cap == 0 || peer.Cap < cap {
			cap = peer.Cap
		}
	}
	return cap
}

func CanonicalKey(raw string) (string, bool) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil || len(decoded) != 32 {
		return "", false
	}
	return base64.StdEncoding.EncodeToString(decoded), true
}

func ParseAllowed(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key, ok := CanonicalKey(fields[0])
		if !ok {
			continue
		}
		out[key] = fields[1]
	}
	return out
}

func ParseHandshakes(text string) map[string]int64 {
	out := map[string]int64{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		key, ok := CanonicalKey(fields[0])
		if !ok {
			continue
		}
		stamp, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || stamp <= 0 {
			continue
		}
		out[key] = stamp
	}
	return out
}

func ParsePeers(text string) []Peer {
	var out []Peer
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 4 || !command.ValidLoginName(fields[1]) {
			continue
		}
		key, ok := CanonicalKey(fields[0])
		if !ok {
			continue
		}
		addr, err := netip.ParseAddr(fields[2])
		if err != nil || !addr.Is4() {
			continue
		}
		cap, err := strconv.Atoi(fields[3])
		if err != nil || cap < 0 || fields[3] != strconv.Itoa(cap) {
			continue
		}
		out = append(out, Peer{Key: key, User: fields[1], Address: addr.String(), Cap: cap})
	}
	return out
}

func WriteSessionFiles(dir string, peers []Peer, elsewhere map[string]int) error {
	if err := os.MkdirAll(filepath.Join(dir, "elsewhere"), 0755); err != nil {
		return err
	}
	var lines []string
	for _, peer := range peers {
		key, ok := CanonicalKey(peer.Key)
		addr, err := netip.ParseAddr(peer.Address)
		if !ok || err != nil || !addr.Is4() || !command.ValidLoginName(peer.User) || peer.Cap < 0 {
			continue
		}
		lines = append(lines, key+" "+peer.User+" "+addr.String()+" "+strconv.Itoa(peer.Cap))
	}
	body := ""
	if len(lines) > 0 {
		body = strings.Join(lines, "\n") + "\n"
	}
	if err := writeFile(filepath.Join(dir, "peers"), []byte(body)); err != nil {
		return err
	}
	keep := map[string]bool{}
	for name, total := range elsewhere {
		if !command.ValidLoginName(name) || total <= 0 {
			continue
		}
		if total > 100000 {
			total = 100000
		}
		keep[name] = true
		if err := writeFile(filepath.Join(dir, "elsewhere", name), []byte(strconv.Itoa(total)+"\n")); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(filepath.Join(dir, "elsewhere"))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !keep[entry.Name()] {
			_ = os.Remove(filepath.Join(dir, "elsewhere", entry.Name()))
		}
	}
	return nil
}

func WriteLive(dir string, slots []Peer) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	keep := map[string]map[string]bool{}
	for _, peer := range slots {
		key, ok := CanonicalKey(peer.Key)
		if !ok || !command.ValidLoginName(peer.User) {
			continue
		}
		userDir := filepath.Join(dir, peer.User)
		if err := os.MkdirAll(userDir, 0700); err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(key))
		name := hex.EncodeToString(sum[:8])
		if keep[peer.User] == nil {
			keep[peer.User] = map[string]bool{}
		}
		keep[peer.User][name] = true
		target := filepath.Join(userDir, name)
		if _, statErr := os.Stat(target); statErr != nil {
			if err := writeFile(target, []byte("1\n")); err != nil {
				return err
			}
		}
	}
	users, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, user := range users {
		userDir := filepath.Join(dir, user.Name())
		if !user.IsDir() || keep[user.Name()] == nil {
			_ = os.RemoveAll(userDir)
			continue
		}
		files, readErr := os.ReadDir(userDir)
		if readErr != nil {
			return readErr
		}
		for _, file := range files {
			if !keep[user.Name()][file.Name()] {
				_ = os.Remove(filepath.Join(userDir, file.Name()))
			}
		}
	}
	return nil
}

func writeFile(path string, body []byte) error {
	temp := path + ".tmp"
	if err := os.WriteFile(temp, body, 0600); err != nil {
		return err
	}
	return os.Rename(temp, path)
}
