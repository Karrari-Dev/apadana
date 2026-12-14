//go:build linux

package nodeagent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/pprof"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func newRealRig(tb testing.TB, users int) (*syncRig, []desiredAccount) {
	tb.Helper()
	list := make([]desiredAccount, 0, users)
	for i := range users {
		list = append(list, rigAccount(fmt.Sprintf("u%04d", i), 1))
	}
	return realRigFor(tb, list), list
}

func realRigFor(tb testing.TB, list []desiredAccount) *syncRig {
	tb.Helper()
	r := newSyncRig(tb, "")
	renderMu.Lock()
	renderCache = map[string]clientRender{}
	renderMu.Unlock()
	postedMu.Lock()
	postedGroups, postedServer = nil, ""
	postedMu.Unlock()
	r.panel = &fakePanel{table: map[string][]postedConfig{}}
	panel := httptest.NewServer(r.panel)
	tb.Cleanup(panel.Close)
	if err := os.WriteFile(filepath.Join(stateDir, "wg.key"), []byte("rig-private\n"), 0600); err != nil {
		tb.Fatal(err)
	}
	if _, err := newCA(filepath.Join(stateDir, "openvpn")); err != nil {
		tb.Fatal(err)
	}
	r.cfg.PanelURL = panel.URL
	r.cfg.OpenVPNPort, r.cfg.AnyConnectPort, r.cfg.WireGuardPort = 1194, 443, 51820
	nodeAddress = "203.0.113.7"
	r.hold(list)
	if err := syncAccounts(context.Background(), r.cfg, list, nodeAddress); err != nil {
		tb.Fatal(err)
	}
	return r
}

func BenchmarkFullSync400(b *testing.B) {
	r, list := newRealRig(b, 400)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := syncAccounts(context.Background(), r.cfg, list, nodeAddress); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSingleUserCommand400(b *testing.B) {
	r, list := newRealRig(b, 400)
	account := list[200]
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		account.SpeedKbps = int64(2048 + i%2)
		if err := applyOneAccount(context.Background(), &r.cfg, account); err != nil {
			b.Fatal(err)
		}
	}
}

func TestSyncExecCount400(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	r, list := newRealRig(t, 400)
	_ = os.Remove(filepath.Join(r.root, "exec.log"))
	if err := syncAccounts(context.Background(), r.cfg, list, nodeAddress); err != nil {
		t.Fatal(err)
	}
	full, _ := os.ReadFile(filepath.Join(r.root, "exec.log"))
	_ = os.Remove(filepath.Join(r.root, "exec.log"))
	account := list[200]
	account.SpeedKbps = 4096
	if err := applyOneAccount(context.Background(), &r.cfg, account); err != nil {
		t.Fatal(err)
	}
	one, _ := os.ReadFile(filepath.Join(r.root, "exec.log"))
	wgState, _ := os.ReadFile(filepath.Join(r.root, "wg"))
	t.Logf("wg state %d bytes: %.300s", len(wgState), wgState)
	t.Logf("full sync execs: %d, single-user execs: %d", strings.Count(string(full), "\n"), strings.Count(string(one), "\n"))
	t.Logf("full:\n%s", execSummary(string(full)))
	t.Logf("single:\n%s", execSummary(string(one)))
}

func execSummary(log string) string {
	counts := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 1 {
			counts[fields[0]+" "+fields[1]]++
		}
	}
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out strings.Builder
	for _, key := range keys {
		fmt.Fprintf(&out, "%s=%d\n", key, counts[key])
	}
	return out.String()
}

func TestSyncProfile400(t *testing.T) {
	dir := os.Getenv("SYNC_PROFILE")
	if dir == "" {
		t.Skip("set SYNC_PROFILE to a directory")
	}
	r, list := newRealRig(t, 400)
	run := func(name string, rounds int, step func(int)) {
		out, err := os.Create(filepath.Join(dir, name+".cpu"))
		if err != nil {
			t.Fatal(err)
		}
		defer out.Close()
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		if err = pprof.StartCPUProfile(out); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		for i := range rounds {
			step(i)
		}
		elapsed := time.Since(start)
		pprof.StopCPUProfile()
		runtime.ReadMemStats(&after)
		t.Logf("%s: %v per run, %d B/run, %d allocs/run", name, elapsed/time.Duration(rounds), (after.TotalAlloc-before.TotalAlloc)/uint64(rounds), (after.Mallocs-before.Mallocs)/uint64(rounds))
	}
	run("full", 20, func(int) {
		if err := syncAccounts(context.Background(), r.cfg, list, nodeAddress); err != nil {
			t.Fatal(err)
		}
	})
	account := list[200]
	run("single", 50, func(i int) {
		account.SpeedKbps = int64(2048 + i%2)
		if err := applyOneAccount(context.Background(), &r.cfg, account); err != nil {
			t.Fatal(err)
		}
	})
}

func TestClientRenderCacheFollowsInputs(t *testing.T) {
	r, list := newRealRig(t, 3)
	name := list[1].Username
	first, ok := renderCache[name]
	if !ok || first.file.Content == "" {
		t.Fatal("no cached render after a full sync")
	}
	fresh, err := openVPNClient(r.cfg, list[1], nodeAddress)
	if err != nil || fresh != first.file {
		t.Fatalf("cached render differs from a fresh render: %v", err)
	}
	changed := append([]desiredAccount(nil), list...)
	changed[1].OpenVPNPassword = "rotated-secret"
	r.hold(changed)
	if err = applyOneAccount(context.Background(), &r.cfg, changed[1]); err != nil {
		t.Fatal(err)
	}
	second := renderCache[name]
	if second.key == first.key || second.file.Secret != "rotated-secret" {
		t.Fatal("password change did not invalidate the cached render")
	}
	clients := filepath.Join(stateDir, "openvpn", "clients")
	_ = os.Remove(filepath.Join(clients, name+".crt"))
	_ = os.Remove(filepath.Join(clients, name+".key"))
	if err = syncAccounts(context.Background(), r.cfg, changed, nodeAddress); err != nil {
		t.Fatal(err)
	}
	third := renderCache[name]
	if third.key == second.key || third.file.Content == second.file.Content {
		t.Fatal("reissued client cert did not invalidate the cached render")
	}
	if _, err = os.Stat(filepath.Join(clients, name+".crt")); err != nil {
		t.Fatal("client cert was not reissued")
	}
	other := renderCache[list[0].Username]
	if other.key != clientRenderKey(r.cfg, list[0], nodeAddress) {
		t.Fatal("an unchanged account's cache entry went stale")
	}
	r.cfg.OpenVPNPort = 1195
	if err = syncAccounts(context.Background(), r.cfg, changed, nodeAddress); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(renderCache[list[0].Username].file.Content, "1195") {
		t.Fatal("port change did not invalidate the cached render")
	}
}

func TestClientRenderCacheDropsDeletedAccounts(t *testing.T) {
	r, list := newRealRig(t, 3)
	gone := list[2].Username
	if _, ok := renderCache[gone]; !ok {
		t.Fatal("no cached render after a full sync")
	}
	if err := dropUser(context.Background(), &r.cfg, gone, ""); err != nil {
		t.Fatal(err)
	}
	if _, ok := renderCache[gone]; ok {
		t.Fatal("single-user delete kept the cache entry")
	}
	if _, ok := renderCache[list[0].Username]; !ok {
		t.Fatal("single-user delete dropped another account's entry")
	}
	if err := syncAccounts(context.Background(), r.cfg, list[:1], nodeAddress); err != nil {
		t.Fatal(err)
	}
	if len(renderCache) != 1 {
		t.Fatalf("full sync kept %d entries for 1 account", len(renderCache))
	}
}

func TestCachedSyncPostsTheSameConfigsAsAColdFullSync(t *testing.T) {
	for _, c := range rigCases() {
		t.Run(c.name, func(t *testing.T) {
			next := rigChange(c.base(), c.user, c.edit)
			r := realRigFor(t, c.base())
			stamp := filepath.Join(stateDir, "configs.sha")
			applyRigChange(t, r, c, next)
			warm, _ := os.ReadFile(stamp)
			renderMu.Lock()
			renderCache = map[string]clientRender{}
			renderMu.Unlock()
			_ = os.Remove(stamp)
			if err := syncAccounts(context.Background(), r.cfg, next, nodeAddress); err != nil {
				t.Fatal(err)
			}
			cold, _ := os.ReadFile(stamp)
			if len(warm) == 0 || string(warm) != string(cold) {
				t.Fatalf("posted configs differ: warm %q cold %q", warm, cold)
			}
		})
	}
}

func TestPeerBookKeepsTheRepeatedSplitOrder(t *testing.T) {
	var peers []wirePeer
	for i, user := range []string{"b", "a", "c", "b", "d", "a", "e", "c", "b"} {
		peers = append(peers, wirePeer{User: user, Public: fmt.Sprintf("k%d", i)})
	}
	for _, steps := range [][]string{{"a", "b", "c", "d", "e"}, {"c"}, {"b", "x", "a"}, {"a", "a"}, {}} {
		want := append([]wirePeer(nil), peers...)
		book := newPeerBook(peers)
		for _, user := range steps {
			var mine, rest []wirePeer
			for _, peer := range want {
				if peer.User == user {
					mine = append(mine, peer)
				} else {
					rest = append(rest, peer)
				}
			}
			mine = append(mine, wirePeer{User: user, Public: "new-" + user})
			want = append(rest, mine...)
			book.set(user, append(append([]wirePeer{}, book.of(user)...), wirePeer{User: user, Public: "new-" + user}))
		}
		if got := book.except(""); !reflect.DeepEqual(got, want) {
			t.Fatalf("steps %v:\nwant %v\ngot  %v", steps, want, got)
		}
	}
}

type fakePanel struct {
	mu    sync.Mutex
	table map[string][]postedConfig
	rows  int
}

func (p *fakePanel) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Configs []postedConfig `json:"configs"`
	}
	_ = json.NewDecoder(req.Body).Decode(&body)
	p.mu.Lock()
	cleared := map[string]bool{}
	for _, item := range body.Configs {
		key := item.Username + "\n" + item.Protocol
		if !cleared[key] {
			cleared[key] = true
			p.table[key] = nil
		}
		p.table[key] = append(p.table[key], item)
	}
	p.rows += len(body.Configs)
	p.mu.Unlock()
	_, _ = w.Write([]byte("{}"))
}

func (p *fakePanel) take() (map[string][]postedConfig, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	table := make(map[string][]postedConfig, len(p.table))
	for key, rows := range p.table {
		table[key] = append([]postedConfig(nil), rows...)
	}
	rows := p.rows
	p.rows = 0
	return table, rows
}

func TestOnlyChangedConfigGroupsArePosted(t *testing.T) {
	for _, c := range rigCases() {
		t.Run(c.name, func(t *testing.T) {
			next := rigChange(c.base(), c.user, c.edit)
			r := realRigFor(t, c.base())
			_, initial := r.panel.take()
			if initial == 0 {
				t.Fatal("first sync posted nothing")
			}
			applyRigChange(t, r, c, next)
			warm, sent := r.panel.take()
			if sent >= initial {
				t.Fatalf("posted %d rows for one user's change, a full post is %d", sent, initial)
			}
			postedMu.Lock()
			postedGroups = nil
			postedMu.Unlock()
			_ = os.Remove(filepath.Join(stateDir, "configs.sha"))
			if err := syncAccounts(context.Background(), r.cfg, next, nodeAddress); err != nil {
				t.Fatal(err)
			}
			cold, all := r.panel.take()
			if all < initial-8 {
				t.Fatalf("cold sync posted %d rows", all)
			}
			if !reflect.DeepEqual(warm, cold) {
				t.Fatal("panel rows after the changed-only post differ from a full post")
			}
		})
	}
}

func TestConfigPostSendsOnlyTheChangedUser(t *testing.T) {
	r, list := newRealRig(t, 20)
	_, _ = r.panel.take()
	account := list[7]
	account.OpenVPNPassword = "rotated-ovpn"
	if err := applyOneAccount(context.Background(), &r.cfg, account); err != nil {
		t.Fatal(err)
	}
	if _, sent := r.panel.take(); sent != 1 {
		t.Fatalf("an OpenVPN password change posted %d rows, want 1", sent)
	}
	if err := syncAccounts(context.Background(), r.cfg, snapshotList(), nodeAddress); err != nil {
		t.Fatal(err)
	}
	if _, sent := r.panel.take(); sent != 0 {
		t.Fatalf("an unchanged full sync posted %d rows", sent)
	}
}

func snapshotList() []desiredAccount {
	held := snapshotHeld()
	out := make([]desiredAccount, 0, len(held))
	for _, account := range held {
		out = append(out, account)
	}
	return out
}

func loopExecs(t *testing.T, r *syncRig, run func()) map[string]int {
	t.Helper()
	r.clearExecs()
	run()
	counts := map[string]int{}
	for _, line := range r.execs(t) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := fields[0] + " " + fields[1]
		if len(fields) > 2 && (fields[1] == "show" || fields[1] == "-n" || fields[1] == "-s" || fields[1] == "class") {
			key = strings.Join(fields[:min(len(fields), 3)], " ")
			if fields[0] == "occtl" {
				key = "occtl " + strings.Join(fields[len(fields)-2:], " ")
				if fields[1] == "-n" {
					key += " --json"
				}
			}
			if fields[0] == "wg" && len(fields) > 3 {
				key = "wg show " + fields[3]
			}
			if fields[0] == "tc" && len(fields) > 2 {
				key = "tc " + fields[1] + " " + fields[2]
			}
		}
		counts[key]++
	}
	return counts
}

func total(counts map[string]int) int {
	n := 0
	for _, v := range counts {
		n += v
	}
	return n
}

func TestLoopToolRuns(t *testing.T) {
	r, list := newRealRig(t, 40)
	ctx := context.Background()
	for range 2 {
		_ = syncAccounts(ctx, r.cfg, list, nodeAddress)
		enforcePass(ctx, 0)
	}
	slotPrune.Lock()
	slotPrune.at = time.Time{}
	slotPrune.Unlock()
	readyAt = time.Time{}
	pass := loopExecs(t, r, func() { enforcePass(ctx, 0) })
	reads := newToolReads()
	beat := loopExecs(t, r, func() { _, _, _, _ = beatReads(r.cfg, reads) })
	fast := loopExecs(t, r, func() { applyFastWith(ctx, reads, list, false) })
	readyAt = time.Time{}
	full := loopExecs(t, r, func() { _ = syncAccounts(ctx, r.cfg, list, nodeAddress) })
	t.Logf("enforce pass (with slot prune): %d %v", total(pass), pass)
	t.Logf("heartbeat reads: %d %v", total(beat), beat)
	t.Logf("heartbeat applyFast right after a pass: %d %v", total(fast), fast)
	t.Logf("unchanged full sync: %d %v", total(full), full)
	if total(pass) > 4 || total(beat) > 2 || total(fast) > 0 || total(full) > 5 {
		t.Fatal("tool runs per loop above the shared-read budget")
	}
}
