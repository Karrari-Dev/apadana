package nodeagent

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/nodeendpoint"
)

func Install(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if panelHost() {
		return errString("this server is the panel")
	}
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	nonInteractive := fs.Bool("non-interactive", false, "")
	panel := fs.String("panel", "", "")
	protocols := fs.String("protocols", "", "")
	ovpn := fs.Int("openvpn-port", 0, "")
	ovpnTCP := fs.Int("openvpn-tcp-port", 0, "")
	transport := fs.String("openvpn-transport", "", "")
	wg := fs.Int("wireguard-port", 0, "")
	pool := fs.String("wireguard-pool", "", "")
	ac := fs.Int("anyconnect-port", 0, "")
	acUDP := fs.Int("anyconnect-udp", 0, "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg := Config{PanelURL: *panel, Protocols: splitList(*protocols), OpenVPNPort: *ovpn, OpenVPNTCPPort: *ovpnTCP, OpenVPNTransport: *transport, WireGuardPort: *wg, WireGuardPool: *pool, AnyConnectPort: *ac, AnyConnectUDP: *acUDP}
	token := os.Getenv("APADANA_ENROLL_TOKEN")
	if !*nonInteractive {
		cfg, token = prompt(in, out, cfg, token)
	}
	cfg.PanelURL = nodeendpoint.Origin(cfg.PanelURL)
	if cfg.PanelURL == "" {
		return errString("invalid panel address")
	}
	var err error
	cfg, err = normalize(cfg)
	if err != nil {
		return err
	}
	if len(token) != 64 {
		return errString("enrollment token is required")
	}
	credential, err := enroll(ctx, cfg.PanelURL, token)
	token = ""
	if err != nil {
		return err
	}
	cfg.Credential = credential
	cfg.Pin = pin()
	cfg.L2TPPSK = strings.TrimSpace(os.Getenv("APADANA_L2TP_PSK"))
	_ = os.Unsetenv("APADANA_L2TP_PSK")
	if err = saveConfig(cfg); err != nil {
		return err
	}
	if err = apply(ctx, cfg); err != nil {
		return err
	}
	if err = installService(); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(out, "node install finished")
	return nil
}

func prompt(in io.Reader, out io.Writer, cfg Config, token string) (Config, string) {
	read := bufio.NewReader(in)
	ask := func(label, current string) string {
		_, _ = fmt.Fprintf(out, "%s [%s]: ", label, current)
		line, _ := read.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return current
		}
		return line
	}
	cfg.PanelURL = ask("panel address", cfg.PanelURL)
	if token == "" {
		token = ask("one-time token", "")
	}
	cfg.Protocols = splitList(ask("protocols", strings.Join(cfg.Protocols, ",")))
	cfg.OpenVPNPort = atoiDefault(ask("openvpn port", itoa(cfg.OpenVPNPort)), cfg.OpenVPNPort)
	cfg.OpenVPNTransport = ask("openvpn transport", orDefault(cfg.OpenVPNTransport, "udp"))
	cfg.WireGuardPort = atoiDefault(ask("wireguard port", itoa(cfg.WireGuardPort)), cfg.WireGuardPort)
	cfg.WireGuardPool = ask("wireguard pool", cfg.WireGuardPool)
	cfg.AnyConnectPort = atoiDefault(ask("cisco tcp port", itoa(cfg.AnyConnectPort)), cfg.AnyConnectPort)
	cfg.AnyConnectUDP = atoiDefault(ask("cisco udp port", itoa(cfg.AnyConnectUDP)), cfg.AnyConnectUDP)
	return cfg, token
}

func splitList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return strings.Split(raw, ",")
}

func orDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func atoiDefault(raw string, fallback int) int {
	n := 0
	for _, c := range raw {
		if c < '0' || c > '9' {
			return fallback
		}
		n = n*10 + int(c-'0')
	}
	if n == 0 {
		return fallback
	}
	return n
}

func itoa(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprint(n)
}

func Ports(ctx context.Context, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("ports", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	ovpn := fs.Int("openvpn-port", cfg.OpenVPNPort, "")
	ovpnTCP := fs.Int("openvpn-tcp-port", cfg.OpenVPNTCPPort, "")
	transport := fs.String("openvpn-transport", cfg.OpenVPNTransport, "")
	wg := fs.Int("wireguard-port", cfg.WireGuardPort, "")
	ac := fs.Int("anyconnect-port", cfg.AnyConnectPort, "")
	acUDP := fs.Int("anyconnect-udp", cfg.AnyConnectUDP, "")
	if err = fs.Parse(args); err != nil {
		return err
	}
	cfg.OpenVPNPort, cfg.OpenVPNTCPPort, cfg.OpenVPNTransport, cfg.WireGuardPort, cfg.AnyConnectPort, cfg.AnyConnectUDP = *ovpn, *ovpnTCP, *transport, *wg, *ac, *acUDP
	cfg, err = normalize(cfg)
	if err != nil {
		return err
	}
	if err = apply(ctx, cfg); err != nil {
		return err
	}
	if err = saveConfig(cfg); err != nil {
		return err
	}
	return publishPorts(ctx, cfg)
}

func Reconnect(panel string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	cfg.PanelURL = nodeendpoint.Origin(panel)
	if cfg.PanelURL == "" {
		return errString("invalid panel address")
	}
	cfg, err = normalize(cfg)
	if err != nil {
		return err
	}
	if err = saveConfig(cfg); err != nil {
		return err
	}
	return restartAgent()
}

func Run(ctx context.Context) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if cfg.selected("openvpn") {
		if err = upgradeOpenVPNTimers(ctx); err != nil {
			return fmt.Errorf("openvpn session timer upgrade: %w", err)
		}
	}
	users := []string{}
	applied := loadApplied()
	heldAccounts, known := loadHeldState()
	setHeld(heldAccounts, known)
	_ = shapeHeld(ctx)
	notePanel(ctx, true)
	var batch batchState
	go func() {
		for ctx.Err() == nil {
			configLock.Lock()
			current := cfg
			configLock.Unlock()
			reads := newToolReads()
			usage, live, reliable, ok := beatReads(current, reads)
			var result beatResult
			var err error
			if ok {
				result, err = heartbeatLight(ctx, current, usage, live, reliable)
			} else {
				err = errString("node report unavailable")
			}
			if err != nil {
				notePanel(ctx, false)
			} else {
				notePanel(ctx, true)
				noteRuntime(ctx, runtimeChoice(result.RuntimeAllowed))
				if result.Limits != nil {
					applyFastWith(ctx, reads, result.Limits, result.LimitsPartial)
					openListeners(ctx)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-after(2):
			}
		}
	}()
	go func() {
		pass := 0
		for ctx.Err() == nil {
			enforcePass(ctx, pass)
			pass++
			select {
			case <-ctx.Done():
				return
			case <-after(2):
			}
		}
	}()
	go func() {
		for ctx.Err() == nil {
			configLock.Lock()
			current := cfg
			closeExpired(ctx, &cfg)
			configLock.Unlock()
			started := time.Now()
			commands, err := pullCommands(ctx, current)
			drained := false
			if err == nil && len(commands) > 0 {
				commandsAhead.Add(1)
				var done []int64
				var notes []commandNote
				var failed []commandFailure
				for _, command := range commands {
					if commandSeen(command.ID) {
						done = append(done, command.ID)
						continue
					}
					asked := time.Now()
					configLock.Lock()
					locked := time.Now()
					err = applyCommand(ctx, &cfg, command)
					configLock.Unlock()
					fmt.Fprintf(os.Stderr, "node command id=%d kind=%s lock_wait_ms=%d apply_ms=%d\n", command.ID, command.Kind, locked.Sub(asked).Milliseconds(), time.Since(locked).Milliseconds())
					ack, fail, note := commandOutcome(command, err)
					if ack {
						rememberCommand(command.ID)
						done = append(done, command.ID)
						if note != "" {
							notes = append(notes, commandNote{ID: command.ID, Error: note})
						}
						continue
					}
					if fail != nil {
						failed = append(failed, *fail)
					}
				}
				commandsAhead.Add(-1)
				if len(done) > 0 || len(failed) > 0 {
					drained = ackCommands(ctx, current, done, notes, failed) == nil && len(done)+len(failed) == len(commands)
				}
			}
			if drained {
				continue
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(commandPause(started)):
			}
		}
	}()
	_, rebuiltErr := os.Stat(filepath.Join(stateDir, rebuildStamp))
	rebuilt := rebuiltErr == nil
	for ctx.Err() == nil {
		usage := postedUsage(users)
		counts := sessionCounts()
		sessions := make(map[string]int, len(users))
		for _, name := range users {
			sessions[name] = counts[name]
		}
		configLock.Lock()
		current := cfg
		configLock.Unlock()
		report := collectReport(current)
		result, err := heartbeat(ctx, current, usage, sessions, applied, batch.cursor, batch.revision, report)
		if err != nil {
			notePanel(ctx, false)
		} else {
			notePanel(ctx, true)
			noteRuntime(ctx, runtimeChoice(result.RuntimeAllowed))
			if result.Users != nil {
				users = result.Users
			}
			lockBehindCommands()
			cfg = applyDesired(ctx, cfg, result)
			ready, done := batch.add(result)
			if done {
				full, applyErr := materialize(ready, snapshotHeld())
				started := time.Now()
				if applyErr == nil {
					applyErr = syncAccounts(ctx, cfg, full, result.Address)
					fmt.Fprintf(os.Stderr, "node full sync accounts=%d ms=%d\n", len(full), time.Since(started).Milliseconds())
				}
				if applyErr != nil {
					batch.commit()
					_ = reportApplied(ctx, cfg, 0, "node apply failed")
				} else {
					_ = saveHeld(full)
					heldAccounts = accountsByName(full)
					setHeld(heldAccounts, true)
					cleanupErr := pruneInstalledProtocolUsage()
					batch.commit()
					if cleanupErr != nil {
						_ = reportApplied(ctx, cfg, 0, "node accounting cleanup failed")
					} else {
						if reportApplied(ctx, cfg, result.Revision, "") == nil {
							applied = result.Revision
							_ = saveApplied(applied)
						}
						openListeners(ctx)
					}
				}
			} else if !rebuilt && result.Address != "" {
				if rebuildHeld(ctx, cfg, heldAccounts, result.Address) == nil {
					rebuilt = true
				}
			}
			configLock.Unlock()
		}
		if err == nil && !result.Unchanged && !result.Complete && result.Accounts != nil {
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case <-runtimeReopened:
			rebuilt = false
		case <-after(20):
		}
	}
	return nil
}

func beatReads(cfg Config, reads *toolReads) (usageReport, []liveReport, []string, bool) {
	usage := postedUsageWith(heldUserNames(), reads)
	live, reliable, ok := collectLiveWith(cfg, reads)
	return usage, live, reliable, ok
}

func enforcePass(ctx context.Context, pass int) {
	reads := newToolReads()
	_ = shapeHeldWith(ctx, reads)
	enforceWireGuardWith(ctx, reads)
	pruneLiveSlotsWith(reads)
	refreshL2TPGates()
	if pass%15 == 14 {
		reviveListeners(ctx)
	}
}
