//go:build linux

package nodeagent

import (
	"bufio"
	"context"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

const fakeTool = `#!/bin/sh
name=$(basename "$0")
echo "$name $*" >> "$RIG/exec.log"
if [ -n "$RIG_SLEEP" ]; then sleep "$RIG_SLEEP"; fi
case "$name $1" in
"wg genkey")
  n=$(cat "$RIG/keys" 2>/dev/null || echo 0); n=$((n+1)); echo "$n" > "$RIG/keys"
  printf '%032d' "$n" | base64 ;;
"wg pubkey")
  printf '%s' "$(cat)" | sha256sum | cut -c1-32 | tr -d '\n' | base64 ;;
"occtl -n")
  echo "[]" ;;
"wg set")
  shift 2
  while [ $# -gt 0 ]; do
    if [ "$1" = peer ]; then
      p=$2; shift 2
      awk -v p="$p" '$1!=p' "$RIG/wg" > "$RIG/wg.n" 2>/dev/null; mv "$RIG/wg.n" "$RIG/wg"
      if [ "$1" = allowed-ips ]; then a=$2; [ -z "$a" ] && a="(none)"; printf '%s\t%s\n' "$p" "$a" >> "$RIG/wg"; shift 2; elif [ "$1" = remove ]; then shift; fi
    else
      shift
    fi
  done ;;
"wg show")
  if [ "$3" = allowed-ips ]; then cat "$RIG/wg" 2>/dev/null; fi
  if [ "$3" = transfer ]; then awk -F'\t' '{print $1"\t0\t0"}' "$RIG/wg" 2>/dev/null; fi
  if [ "$3" = dump ]; then printf 'priv\tpub\t51820\toff\n'; awk -F'\t' '{print $1"\t(none)\t(none)\t"$2"\t0\t0\t0\toff"}' "$RIG/wg" 2>/dev/null; fi ;;
"tc -batch"|"tc -force")
  awk '$1=="class"&&$2=="replace"{d="";c="";r="";for(i=1;i<=NF;i++){if($i=="dev")d=$(i+1);if($i=="classid")c=$(i+1);if($i=="rate")r=$(i+1)};print d" "c" "r}' > "$RIG/tc.add"
  touch "$RIG/tc"; cat "$RIG/tc.add" | while read d c r; do awk -v d="$d" -v c="$c" '!($1==d&&$2==c)' "$RIG/tc" > "$RIG/tc.n"; mv "$RIG/tc.n" "$RIG/tc"; echo "$d $c $r" >> "$RIG/tc"; done ;;
"tc class")
  if [ "$2" = show ]; then awk -v d="$4" '$1==d{print "class htb "$2" parent 1:1 prio 0 rate "$3" ceil "$3" burst 1600b cburst 1600b"}' "$RIG/tc" 2>/dev/null; fi ;;
esac
exit 0
`

type syncRig struct {
	root  string
	cfg   Config
	panel *fakePanel
}

func newSyncRig(t testing.TB, sleep string) *syncRig {
	t.Helper()
	readyAt, readyPlan = time.Time{}, nil
	root, err := os.MkdirTemp("", "rig")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	bin := filepath.Join(root, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"wg", "occtl", "tc", "ip", "nft", "sysctl", "systemctl", "ipsec"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(fakeTool), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("RIG", root)
	t.Setenv("RIG_SLEEP", sleep)
	state := filepath.Join(root, "state")
	prev := []string{stateDir, nodeL2TPDir, nodeChapCopy, nodeChapPath}
	stateDir = state
	nodeL2TPDir = filepath.Join(state, "l2tp")
	nodeChapCopy = filepath.Join(state, "l2tp", "chap-secrets")
	nodeChapPath = filepath.Join(root, "ppp", "chap-secrets")
	heldLock.Lock()
	prevHeld, prevReady := heldLive, accountsReady
	heldLive, accountsReady = map[string]desiredAccount{}, true
	heldLock.Unlock()
	shapedMu.Lock()
	prevShaped := shapedNow
	shapedNow = nil
	shapedMu.Unlock()
	prevAddress := nodeAddress
	nodeAddress = ""
	t.Cleanup(func() {
		stateDir, nodeL2TPDir, nodeChapCopy, nodeChapPath = prev[0], prev[1], prev[2], prev[3]
		heldLock.Lock()
		heldLive, accountsReady = prevHeld, prevReady
		heldLock.Unlock()
		shapedMu.Lock()
		shapedNow = prevShaped
		shapedMu.Unlock()
		nodeAddress = prevAddress
	})
	if err := os.MkdirAll(filepath.Join(state, "openvpn"), 0o700); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", filepath.Join(state, "openvpn", "mgmt"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go serveFakeManagement(listener, root, sleep)
	return &syncRig{root: root, cfg: Config{Protocols: []string{"wireguard", "openvpn", "anyconnect", "l2tp"}, WireGuardPool: "10.66.0.0/16"}}
}

func serveFakeManagement(listener net.Listener, root, sleep string) {
	pause, _ := time.ParseDuration(sleep + "s")
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			_, _ = conn.Write([]byte(">INFO:OpenVPN Management Interface\r\n"))
			line, _ := bufio.NewReader(conn).ReadString('\n')
			if file, err := os.OpenFile(filepath.Join(root, "exec.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
				_, _ = file.WriteString("openvpn-mgmt " + strings.TrimSpace(line) + "\n")
				_ = file.Close()
			}
			time.Sleep(pause)
			_, _ = conn.Write([]byte("ERROR: common name not found\r\n"))
		}()
	}
}

func (r *syncRig) hold(list []desiredAccount) {
	held := map[string]desiredAccount{}
	for _, item := range list {
		held[item.Username] = item
	}
	heldLock.Lock()
	heldLive = held
	heldLock.Unlock()
}

func (r *syncRig) full(t testing.TB, list []desiredAccount) {
	t.Helper()
	r.hold(list)
	if err := syncAccounts(context.Background(), r.cfg, list, ""); err != nil {
		t.Fatal("full sync failed", err)
	}
}

func (r *syncRig) execs(t *testing.T) []string {
	t.Helper()
	body, _ := os.ReadFile(filepath.Join(r.root, "exec.log"))
	return strings.Split(strings.TrimSpace(string(body)), "\n")
}

func (r *syncRig) clearExecs() { _ = os.Remove(filepath.Join(r.root, "exec.log")) }

func (r *syncRig) snapshot(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, top := range []string{"state", "ppp"} {
		base := filepath.Join(r.root, top)
		_ = filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			rel, _ := filepath.Rel(r.root, path)
			if rel == filepath.Join("state", "usage.json") {
				return nil
			}
			body, _ := os.ReadFile(path)
			text := string(body)
			switch filepath.Base(path) {
			case "passwd":
				lines := strings.Split(strings.TrimSpace(text), "\n")
				for i, line := range lines {
					if cut := strings.LastIndex(line, ":"); cut > 0 {
						lines[i] = line[:cut]
					}
				}
				text = strings.Join(lines, "\n")
			}
			out[rel] = text
			return nil
		})
	}
	shapedMu.Lock()
	rates := append([]rateBinding(nil), shapedNow...)
	shapedMu.Unlock()
	sort.Slice(rates, func(i, j int) bool { return rateKey(rates[i]) < rateKey(rates[j]) })
	out["#rates"] = fmt.Sprintf("%v", rates)
	return out
}

func rigAccount(name string, profiles int) desiredAccount {
	return desiredAccount{Username: name, Protocols: []string{"wireguard", "openvpn", "anyconnect", "l2tp"}, OpenVPNPassword: name + "-ovpn", AnyConnectPassword: name + "-cisco", L2TPPassword: name + "-l2tp", WireGuardProfiles: profiles, SpeedKbps: 2048, Open: true, MaxConnections: 2, ConnectionMode: "strict", VolumeRemaining: -1}
}

func rigBase() []desiredAccount {
	return []desiredAccount{rigAccount("alice", 1), rigAccount("bob", 2), rigAccount("carol", 1)}
}

func rigChange(base []desiredAccount, name string, edit func(*desiredAccount)) []desiredAccount {
	out := make([]desiredAccount, 0, len(base)+1)
	found := false
	for _, item := range base {
		if item.Username == name {
			found = true
			if edit == nil {
				continue
			}
			edit(&item)
		}
		out = append(out, item)
	}
	if !found && edit != nil {
		item := rigAccount(name, 1)
		edit(&item)
		out = append(out, item)
	}
	return out
}

type rigCase struct {
	name string
	user string
	edit func(*desiredAccount)
	base func() []desiredAccount
}

func rigCases() []rigCase {
	disabled := func() []desiredAccount {
		return rigChange(rigBase(), "bob", func(a *desiredAccount) { a.Open = false })
	}
	return []rigCase{
		{"add", "dave", func(a *desiredAccount) {}, rigBase},
		{"edit", "bob", func(a *desiredAccount) {
			a.OpenVPNPassword, a.AnyConnectPassword, a.L2TPPassword, a.SpeedKbps, a.WireGuardProfiles = "n1-ovpn", "n2-cisco", "n3-l2tp", 4096, 3
		}, rigBase},
		{"protocols", "bob", func(a *desiredAccount) { a.Protocols = []string{"openvpn"} }, rigBase},
		{"disable", "bob", func(a *desiredAccount) { a.Open = false }, rigBase},
		{"enable", "bob", func(a *desiredAccount) { a.Open = true }, disabled},
		{"cap", "bob", func(a *desiredAccount) { a.MaxConnections = 1 }, rigBase},
		{"uncapped", "bob", func(a *desiredAccount) { a.ConnectionMode = "unlimited" }, rigBase},
		{"delete", "bob", nil, rigBase},
	}
}

func applyRigChange(t *testing.T, r *syncRig, c rigCase, next []desiredAccount) {
	t.Helper()
	var err error
	if c.edit == nil {
		err = dropUser(context.Background(), &r.cfg, c.user, "")
	} else {
		for _, item := range next {
			if item.Username == c.user {
				err = applyOneAccount(context.Background(), &r.cfg, item)
			}
		}
	}
	if err != nil {
		t.Fatal("partial apply failed", err)
	}
}

func TestPartialApplyMatchesAFullSyncForEachChange(t *testing.T) {
	for _, c := range rigCases() {
		t.Run(c.name, func(t *testing.T) {
			next := rigChange(c.base(), c.user, c.edit)
			fullRig := newSyncRig(t, "")
			fullRig.full(t, c.base())
			fullRig.full(t, next)
			want := fullRig.snapshot(t)
			partRig := newSyncRig(t, "")
			partRig.full(t, c.base())
			applyRigChange(t, partRig, c, next)
			got := partRig.snapshot(t)
			if !reflect.DeepEqual(want, got) {
				for key := range mergeKeys(want, got) {
					if want[key] != got[key] {
						t.Errorf("%s differs:\nfull:\n%s\npartial:\n%s", key, want[key], got[key])
					}
				}
			}
		})
	}
}

func mergeKeys(a, b map[string]string) map[string]bool {
	out := map[string]bool{}
	for key := range a {
		out[key] = true
	}
	for key := range b {
		out[key] = true
	}
	return out
}

func TestPartialApplyLeavesOtherUsersUntouched(t *testing.T) {
	for _, c := range rigCases() {
		t.Run(c.name, func(t *testing.T) {
			r := newSyncRig(t, "")
			r.full(t, c.base())
			peers, _ := loadPeers()
			before := r.snapshot(t)
			r.clearExecs()
			applyRigChange(t, r, c, rigChange(c.base(), c.user, c.edit))
			after := r.snapshot(t)
			for key, body := range before {
				if strings.Contains(key, "/"+c.user) || !perUserFile(key) {
					continue
				}
				if after[key] != body {
					t.Errorf("another user's file %s changed", key)
				}
			}
			for _, line := range r.execs(t) {
				for _, other := range []string{"alice", "carol"} {
					if strings.Contains(line, other) {
						t.Errorf("a command touched %s: %s", other, line)
					}
				}
				for _, peer := range peers {
					if peer.User != c.user && strings.Contains(line, peer.Public) {
						t.Errorf("a command touched %s's peer: %s", peer.User, line)
					}
				}
			}
		})
	}
}

func perUserFile(key string) bool {
	for _, dir := range []string{"account-cap/", "ocserv/users/", "openvpn/clients/"} {
		if strings.Contains(key, dir) {
			return true
		}
	}
	return false
}

func TestPartialDeleteRemovesEverythingForTheUser(t *testing.T) {
	r := newSyncRig(t, "")
	r.full(t, rigBase())
	if err := dropUser(context.Background(), &r.cfg, "bob", ""); err != nil {
		t.Fatal(err)
	}
	peers, _ := loadPeers()
	for _, peer := range peers {
		if peer.User == "bob" {
			t.Fatal("a deleted user's WireGuard peer stayed")
		}
	}
	for key, body := range r.snapshot(t) {
		if key == "#rates" {
			if strings.Contains(body, "bob") {
				t.Fatal("a deleted user kept a rate", body)
			}
			continue
		}
		if strings.Contains(key, "bob") && !strings.Contains(key, "account-cap/") && !strings.Contains(key, "ocserv/users/") {
			t.Errorf("a deleted user's file %s stayed", key)
		}
		if strings.Contains(body, "bob-") || strings.Contains(body, "bob ") || strings.Contains(body, "bob\t") {
			t.Errorf("%s still names the deleted user", key)
		}
	}
}

func TestPartialCapDecreaseKillsTheExcessSessions(t *testing.T) {
	r := newSyncRig(t, "")
	base := rigBase()
	r.full(t, base)
	live := filepath.Join(stateDir, "ocserv", "live", "bob")
	if err := os.MkdirAll(live, 0o700); err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"101", "102", "103"} {
		path := filepath.Join(live, id)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		stamp := time.Now().Add(time.Duration(i-10) * time.Minute)
		_ = os.Chtimes(path, stamp, stamp)
	}
	r.clearExecs()
	capped := rigChange(base, "bob", func(a *desiredAccount) { a.MaxConnections = 1 })
	for _, item := range capped {
		if item.Username == "bob" {
			if err := applyOneAccount(context.Background(), &r.cfg, item); err != nil {
				t.Fatal(err)
			}
		}
	}
	var killed []string
	for _, line := range r.execs(t) {
		if strings.Contains(line, "disconnect id") {
			killed = append(killed, line[strings.LastIndex(line, " ")+1:])
		}
	}
	sort.Strings(killed)
	if !reflect.DeepEqual(killed, []string{"102", "103"}) {
		t.Fatal("a cap decrease did not kill the newest excess sessions", killed)
	}
}

func TestPartialApplyAndAHeartbeatFullSyncSerialize(t *testing.T) {
	r := newSyncRig(t, "0.002")
	base := rigBase()
	r.full(t, base)
	next := rigChange(base, "dave", func(a *desiredAccount) {})
	var lock sync.Mutex
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		lock.Lock()
		defer lock.Unlock()
		r.hold(next)
		errs <- syncAccounts(context.Background(), r.cfg, next, "")
	}()
	go func() {
		defer wg.Done()
		lock.Lock()
		defer lock.Unlock()
		errs <- applyOneAccount(context.Background(), &r.cfg, next[len(next)-1])
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	got := r.snapshot(t)
	ref := newSyncRig(t, "")
	ref.full(t, base)
	ref.full(t, next)
	ref.full(t, next)
	want := ref.snapshot(t)
	if !reflect.DeepEqual(want, got) {
		for key := range mergeKeys(want, got) {
			if want[key] != got[key] {
				t.Errorf("%s differs:\nfull:\n%s\nraced:\n%s", key, want[key], got[key])
			}
		}
	}
}

func TestSyncCostBreakdown(t *testing.T) {
	if os.Getenv("APADANA_SYNC_COST") == "" {
		t.Skip("set APADANA_SYNC_COST=<users> to measure")
	}
	users := 200
	_, _ = fmt.Sscan(os.Getenv("APADANA_SYNC_COST"), &users)
	r := newSyncRig(t, os.Getenv("APADANA_SYNC_EXEC"))
	var list []desiredAccount
	for i := range users {
		account := rigAccount(fmt.Sprintf("u%04d", i), 1)
		switch i % 4 {
		case 1:
			account.Protocols = []string{"openvpn"}
		case 2:
			account.Protocols = []string{"wireguard", "anyconnect"}
		case 3:
			account.Open = false
		}
		list = append(list, account)
	}
	r.full(t, list)
	count := func() map[string]int {
		out := map[string]int{}
		for _, line := range r.execs(t) {
			fields := strings.Fields(line)
			if len(fields) > 1 {
				out[fields[0]+" "+fields[len(fields)-2]]++
				out["total"]++
			}
		}
		return out
	}
	r.clearExecs()
	start := time.Now()
	r.full(t, list)
	fullTook, fullCount := time.Since(start), count()
	r.clearExecs()
	edited := list[0]
	edited.SpeedKbps = 4096
	start = time.Now()
	if err := applyOneAccount(context.Background(), &r.cfg, edited); err != nil {
		t.Fatal(err)
	}
	partTook, partCount := time.Since(start), count()
	t.Logf("users=%d full=%v execs=%v", users, fullTook, fullCount)
	t.Logf("users=%d partial=%v execs=%v", users, partTook, partCount)
}

func TestSharedFilesAreNotRewrittenWhenTheirBytesStay(t *testing.T) {
	for _, c := range rigCases() {
		t.Run(c.name, func(t *testing.T) {
			r := newSyncRig(t, "")
			next := rigChange(c.base(), c.user, c.edit)
			r.full(t, c.base())
			applyRigChange(t, r, c, next)
			paths := []string{filepath.Join(stateDir, "peers.json"), nodeChapCopy, nodeChapPath, filepath.Join(stateDir, "limits.txt"), filepath.Join(stateDir, "openvpn", "users"), filepath.Join(stateDir, "ocserv", "passwd")}
			entries, _ := os.ReadDir(filepath.Join(stateDir, "account-cap"))
			for _, entry := range entries {
				paths = append(paths, filepath.Join(stateDir, "account-cap", entry.Name()))
			}
			old := time.Unix(1_000_000_000, 0)
			for _, path := range paths {
				if err := os.Chtimes(path, old, old); err != nil {
					t.Fatal(err)
				}
			}
			if err := syncAccounts(context.Background(), r.cfg, next, ""); err != nil {
				t.Fatal(err)
			}
			for _, path := range paths {
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if !info.ModTime().Equal(old) {
					t.Errorf("%s rewritten by the full sync that follows a partial apply", path)
				}
			}
		})
	}
}
