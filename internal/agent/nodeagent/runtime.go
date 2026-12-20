package nodeagent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var nodeAddress string

const rebuildStamp = "traffic-rebuild"

var configLock sync.Mutex

var commandsAhead atomic.Int64

func lockBehindCommands() {
	for i := 0; commandsAhead.Load() > 0 && i < 1500; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	configLock.Lock()
}

func stampLive(rows []liveReport) []liveReport {
	owners := postedOwners()
	if len(owners) == 0 {
		return rows
	}
	for i := range rows {
		if id := owners[rows[i].Username]; id != "" {
			rows[i].ResourceID = id
		}
	}
	return rows
}

func postedOwners() map[string]string {
	held := snapshotHeld()
	out := map[string]string{}
	for name, account := range held {
		if account.ResourceID != "" {
			out[name] = account.ResourceID
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func heldUserNames() []string {
	held := snapshotHeld()
	names := make([]string, 0, len(held))
	for name := range held {
		names = append(names, name)
	}
	return names
}

func snapshotHeld() map[string]desiredAccount {
	held, _ := snapshotHeldState()
	return held
}

func snapshotHeldState() (map[string]desiredAccount, bool) {
	heldLock.Lock()
	defer heldLock.Unlock()
	out := make(map[string]desiredAccount, len(heldLive))
	for name, account := range heldLive {
		out[name] = account
	}
	return out, accountsReady
}

func storeHeld(held map[string]desiredAccount) {
	list := make([]desiredAccount, 0, len(held))
	for _, account := range held {
		list = append(list, account)
	}
	_ = saveHeld(list)
	rememberHeld(held)
}

func heldReady() bool {
	heldLock.Lock()
	defer heldLock.Unlock()
	return accountsReady
}

func rememberHeld(held map[string]desiredAccount) {
	setHeld(held, len(held) > 0)
}

func setHeld(held map[string]desiredAccount, known bool) {
	heldLock.Lock()
	heldLive = held
	if known {
		accountsReady = true
	}
	heldLock.Unlock()
}

var (
	heldLock      sync.Mutex
	heldLive      map[string]desiredAccount
	accountsReady bool
)

func rebuildHeld(ctx context.Context, cfg Config, held map[string]desiredAccount, address string) error {
	if len(held) == 0 {
		return os.WriteFile(filepath.Join(stateDir, rebuildStamp), []byte("1\n"), 0600)
	}
	list := make([]desiredAccount, 0, len(held))
	for _, item := range held {
		list = append(list, item)
	}
	if err := syncAccounts(ctx, cfg, list, address); err != nil {
		return err
	}
	rememberHeld(held)
	return os.WriteFile(filepath.Join(stateDir, rebuildStamp), []byte("1\n"), 0600)
}

func after(seconds int) <-chan time.Time {
	return time.After(time.Duration(seconds) * time.Second)
}

const panelQuiet = 10 * time.Minute

var panelSeen struct {
	sync.Mutex
	at   time.Time
	down bool
	miss bool
}

var wantListeners bool

var listenerControl = setListeners

func notePanel(ctx context.Context, ok bool) {
	panelSeen.Lock()
	stop := false
	if ok {
		panelSeen.at = time.Now()
		panelSeen.miss = false
		if panelSeen.down {
			panelSeen.down = false
			wantListeners = true
		}
	} else {
		panelSeen.miss = true
		if panelSeen.at.IsZero() {
			panelSeen.at = time.Now()
		}
		if !panelSeen.down && time.Since(panelSeen.at) >= panelQuiet {
			panelSeen.down = true
			wantListeners = false
			stop = true
		}
	}
	panelSeen.Unlock()
	if stop {
		if err := listenerControl(ctx, false); err != nil {
			panelSeen.Lock()
			panelSeen.down = false
			panelSeen.Unlock()
		}
	}
}

func openListeners(ctx context.Context) {
	panelSeen.Lock()
	open := wantListeners
	panelSeen.Unlock()
	if !open {
		return
	}
	if setListeners(ctx, true) != nil {
		return
	}
	panelSeen.Lock()
	wantListeners = false
	panelSeen.Unlock()
}

func runtimeChoice(flag *bool) bool {
	if flag == nil {
		return true
	}
	return *flag
}

func noteRuntime(ctx context.Context, allowed bool) {
	path := filepath.Join(stateDir, "runtime.deny")
	if allowed {
		if os.Remove(path) == nil {
			select {
			case runtimeReopened <- struct{}{}:
			default:
			}
		}
		return
	}
	_ = os.WriteFile(path, []byte("1\n"), 0600)
	if dropHeld != nil {
		dropHeld(ctx)
	}
}

func runtimeClosed() bool {
	_, err := os.Stat(filepath.Join(stateDir, "runtime.deny"))
	return err == nil
}

var dropHeld func(context.Context)

var runtimeReopened = make(chan struct{}, 1)

func panelContactLost() bool {
	panelSeen.Lock()
	defer panelSeen.Unlock()
	return panelSeen.miss || panelSeen.down
}

func applyDesired(ctx context.Context, cfg Config, result beatResult) Config {
	changed := false
	if cfg.selected("openvpn") {
		if port := result.Ports["openvpn"]; port > 0 && port != cfg.OpenVPNPort {
			cfg.OpenVPNPort = port
			changed = true
		}
		if tcpPort := result.Ports["openvpn_tcp"]; tcpPort > 0 && tcpPort != cfg.OpenVPNTCPPort {
			cfg.OpenVPNTCPPort = tcpPort
			changed = true
		}
		if result.Transport == "udp" || result.Transport == "tcp" || result.Transport == "both" {
			if result.Transport != cfg.OpenVPNTransport {
				cfg.OpenVPNTransport = result.Transport
				if result.Transport != "both" {
					cfg.OpenVPNTCPPort = 0
				}
				changed = true
			}
		}
	}
	if cfg.selected("wireguard") {
		if port := result.Ports["wireguard"]; port > 0 && port != cfg.WireGuardPort {
			cfg.WireGuardPort = port
			changed = true
		}
		if result.WireGuardPool != "" && result.WireGuardPool != cfg.WireGuardPool {
			cfg.WireGuardPool = result.WireGuardPool
			changed = true
		}
	}
	if cfg.selected("anyconnect") {
		if port := result.Ports["anyconnect"]; port > 0 && port != cfg.AnyConnectPort {
			cfg.AnyConnectPort = port
			changed = true
		}
		if port := result.Ports["anyconnect_udp"]; port > 0 && port != cfg.AnyConnectUDP {
			cfg.AnyConnectUDP = port
			changed = true
		}
	}
	if changed {
		next, err := normalize(cfg)
		if err == nil {
			cfg = next
			_ = saveConfig(cfg)
		}
	}
	if strings.TrimSpace(result.Address) != "" {
		nodeAddress = strings.TrimSpace(result.Address)
	}
	_ = reconcile(ctx, cfg, nodeAddress)
	return cfg
}
