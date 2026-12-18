package panelapi

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"apadana.local/apadana/internal/agent/telemetry"
	"apadana.local/apadana/internal/agent/wgipc"
	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/panel/l2tpaccess"
	"apadana.local/apadana/internal/panel/ocservaccess"
	"apadana.local/apadana/internal/panel/ovpnaccess"
	"apadana.local/apadana/internal/panel/wgdispatch"
	"apadana.local/apadana/internal/panel/wgservice"
	"apadana.local/apadana/internal/platform/localipc"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/openvpn"
	"apadana.local/apadana/internal/protocols/sessioncount"
	"apadana.local/apadana/internal/protocols/sessionview"
	"github.com/jackc/pgx/v5/pgxpool"
)

func mainOpenVPNSeatFacts(rows []wgipc.OpenVPNSession) (tokens, resources, uncertain []string) {
	for _, row := range rows {
		token, ok := openvpn.SeatToken(row.Virtual)
		if !ok {
			uncertain = append(uncertain, row.Name)
			continue
		}
		tokens = append(tokens, token)
		resources = append(resources, row.Name)
	}
	if tokens == nil {
		tokens = []string{}
	}
	if resources == nil {
		resources = []string{}
	}
	if uncertain == nil {
		uncertain = []string{}
	}
	return tokens, resources, uncertain
}

func wireGuardRestoreFile() bool {
	return restoreSignal(sessioncount.RestorePath) || restoreSignal(sessioncount.RestoreSignal)
}

type restoreAsk struct {
	keys   map[[32]byte]bool
	signal time.Time
}

var handledRestore time.Time

func pendingRestore() (restoreAsk, bool) {
	if restoreSignal(sessioncount.RestorePath) {
		return restoreAsk{signal: signalTime(sessioncount.RestoreSignal)}, true
	}
	if !restoreSignal(sessioncount.RestoreSignal) {
		return restoreAsk{}, false
	}
	at := signalTime(sessioncount.RestoreSignal)
	if !at.After(handledRestore) {
		return restoreAsk{}, false
	}
	return restoreAsk{keys: restoreKeys(at), signal: at}, true
}

func signalTime(path string) time.Time {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return time.Time{}
	}
	return info.ModTime()
}

func restoreKeys(signal time.Time) map[[32]byte]bool {
	info, err := os.Lstat(sessioncount.RestoreKeys)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 45 || info.Size() > 4<<20 {
		return nil
	}
	if at := info.ModTime(); at.After(signal.Add(time.Second)) || at.Before(signal.Add(-5*time.Second)) {
		return nil
	}
	body, err := os.ReadFile(sessioncount.RestoreKeys)
	if err != nil {
		return nil
	}
	return parseRestoreKeys(body)
}

func parseRestoreKeys(body []byte) map[[32]byte]bool {
	keys := map[[32]byte]bool{}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		raw, decodeErr := base64.StdEncoding.DecodeString(line)
		if decodeErr != nil || len(raw) != 32 {
			return nil
		}
		keys[[32]byte(raw)] = true
	}
	if len(keys) == 0 {
		return nil
	}
	return keys
}

func finishRestore(ask restoreAsk) {
	if ask.signal.After(handledRestore) {
		handledRestore = ask.signal
	}
	_ = os.Remove(sessioncount.RestorePath)
	_ = os.Remove(sessioncount.RestoreSignal)
	_ = os.Remove(sessioncount.RestoreKeys)
}

func restoreSignal(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 1 || info.Size() >= 16 {
		return false
	}
	return time.Since(info.ModTime()) < 15*time.Second
}

func usagePeriodOpener(client *wgipc.Client) func(context.Context, string, string) ([]postgres.BillingFence, error) {
	return func(ctx context.Context, user, period string) ([]postgres.BillingFence, error) {
		fences, err := client.OpenBillingPeriod(ctx, user, period)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			switch {
			case errors.Is(err, wireguardexec.ErrInvalid), errors.Is(err, wgipc.ErrProtocol):
				return nil, wgservice.ErrInvalid
			case errors.Is(err, wireguardexec.ErrForeign):
				return nil, wgservice.ErrConflict
			default:
				return nil, wgservice.ErrStorage
			}
		}
		out := make([]postgres.BillingFence, len(fences))
		for i, fence := range fences {
			out[i] = postgres.BillingFence{Lifetime: fence.Lifetime, Fence: accounting.Fence{Sequence: fence.Sequence, UploadBytes: fence.UploadBytes, DownloadBytes: fence.DownloadBytes}}
		}
		return out, nil
	}
}

func wait(ctx context.Context, d time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}

type centralSink struct {
	node  string
	store *postgres.AccountingStore
}

func (s *centralSink) Deliver(ctx context.Context, node string, samples []accounting.Sample) ([]telemetry.DeliveryReceipt, error) {
	if s == nil || s.store == nil || ctx == nil || node != s.node || len(samples) < 1 || len(samples) > counterDeliveryLimit {
		return nil, ErrRuntime
	}
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	receipts, err := s.store.IngestBatch(short, s.node, samples)
	if err != nil {
		return nil, ErrStorage
	}
	out := make([]telemetry.DeliveryReceipt, len(receipts))
	for i, r := range receipts {
		out[i] = telemetry.DeliveryReceipt{Sample: r.Sample}
	}
	return out, nil
}

func accessLoop(ctx context.Context, service *wgservice.Service) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if !service.BatchHeld() {
			_ = service.ConvergeDeferred(ctx)
			_ = service.EnforceAccess(ctx)
			_ = service.EnforceShop(ctx)
			_ = service.EraseReady(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func bridgeLoop(ctx context.Context, c Config, pool *pgxpool.Pool, box *secretbox.Box, wg *postgres.WireGuardStore, service *wgservice.Service, view *openVPNView) {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		bridgeConnection(ctx, c, pool, box, wg, service, view)
		if time.Since(start) > 30*time.Second {
			backoff = time.Second
		}
		if !wait(ctx, backoff) {
			return
		}
		backoff *= 2
		if backoff > 2*time.Second {
			backoff = 2 * time.Second
		}
	}
}

func bridgeConnection(parent context.Context, c Config, pool *pgxpool.Pool, box *secretbox.Box, wg *postgres.WireGuardStore, service *wgservice.Service, view *openVPNView) {
	scope := newEnforceScope()
	connect, cancelConnect := context.WithTimeout(parent, 10*time.Second)
	ch, err := localipc.Dial(connect, c.LocalNodeSocket)
	if err != nil {
		cancelConnect()
		return
	}
	client, err := wgipc.NewClient(connect, ch, c.NodeID)
	cancelConnect()
	if err != nil {
		_ = ch.Close()
		return
	}
	defer client.Close()
	defer setListenerClient(nil)
	setListenerClient(client)
	defer view.clear()
	service.SetUsagePeriodOpener(usagePeriodOpener(client))
	defer service.SetUsagePeriodOpener(nil)
	worker, err := wgdispatch.NewWorker(wgdispatch.WorkerConfig{Pool: pool, Queue: postgres.NewQueue(pool), WireGuard: wg, Box: box, Client: client, NodeID: c.NodeID, Concurrency: 4, OnWireGuardReload: func() { service.NoteProtocolReload("wireguard") }})
	if err != nil {
		return
	}
	pump, err := telemetry.New(c.NodeID, client, &centralSink{node: c.NodeID, store: postgres.NewAccountingStore(pool)}, counterDeliveryLimit)
	if err != nil {
		return
	}
	firstUse, err := wgdispatch.NewFirstUsePump(pool, wg, client, c.NodeID)
	if err != nil {
		return
	}
	recovery, err := wgdispatch.NewEpochRecoveryPump(pool, wg, service, client, c.NodeID)
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	var joined sync.WaitGroup
	initialMetadataAttempted := make(chan struct{})
	var initialMetadata sync.Once
	run := func(fn func()) {
		joined.Add(1)
		go func() { defer joined.Done(); defer cancel(); defer client.Close(); fn() }()
	}
	run(func() { _ = client.RunControl(ctx) })
	run(func() {

		if service.TakeWireGuardRestore() || wireGuardRestoreFile() {
			started := time.Now()
			ask := restoreAsk{signal: signalTime(sessioncount.RestoreSignal)}
			for {
				err := worker.RestoreApplied(ctx)
				if err == nil {
					log.Printf("wireguard restore at connect finished %s after connect", time.Since(started).Round(time.Millisecond))
					finishRestore(ask)
					break
				}
				if time.Since(started) > 30*time.Second {
					log.Printf("wireguard restore at connect node=%s still failing: %v", c.NodeID, err)
					break
				}
				if !wait(ctx, 250*time.Millisecond) {
					return
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-initialMetadataAttempted:
		}
		var rebasedAt time.Time
		for ctx.Err() == nil {
			if service.BatchHeld() {
				if !wait(ctx, 200*time.Millisecond) {
					return
				}
				continue
			}
			if service.TakeWireGuardRestore() {
				service.TakeWireGuardRestorePeers()
				ask := restoreAsk{signal: signalTime(sessioncount.RestoreSignal)}
				if worker.RestoreApplied(ctx) == nil {
					finishRestore(ask)
				}
			} else if keys := service.TakeWireGuardRestorePeers(); keys != nil {
				if worker.RestorePeers(ctx, keys) != nil {
					service.NoteWireGuardRestorePeers(keys)
				}
			} else if ask, ok := pendingRestore(); ok {
				var err error
				if ask.keys != nil {
					err = worker.RestorePeers(ctx, ask.keys)
				} else {
					err = worker.RestoreApplied(ctx)
				}
				if err == nil {
					finishRestore(ask)
				}
			}
			if time.Since(rebasedAt) >= rebaseEvery {
				rebaseLocalPolicies(ctx, client, service, c.NodeID)
				rebasedAt = time.Now()
			}
			_, workErr := worker.RunWork(ctx)
			noteChange(&wireGuardWorkState, "wireguard worker", workErr)
			if client.AuthenticatedNode() != c.NodeID || !wait(ctx, time.Second) {
				return
			}
		}
	})
	run(func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		var liveSeatsAt, presenceAt time.Time
		gate := newPushGate()
		for ctx.Err() == nil {
			if service.BatchHeld() {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
				continue
			}
			pass := newPassClock()
			_, _ = drainTelemetryCounters(ctx, pump)

			_, _ = firstUse.Flush(ctx)

			_, _ = recovery.Flush(ctx)

			if service.TakeProtocolWake() {
				gate.stampAt = time.Time{}
			}
			if now := time.Now(); presenceAt.IsZero() || now.Sub(presenceAt) >= 5*time.Second {
				presenceAt = now
				if live, fresh := sessionview.ReadLive(now); fresh && len(live) > 0 {
					short, stop := context.WithTimeout(ctx, 2*time.Second)
					if err := service.RecordLocalPresence(short, live, now); err != nil {
						log.Printf("apadana local presence recording failed (%T)", err)
					}
					stop()
				}
			}
			pass.mark("flush")
			if view != nil {
				short, stop := context.WithTimeout(ctx, 3*time.Second)
				rows, usage, err := client.OpenVPNSessions(short)
				stop()
				switch {
				case err == nil:
					view.store(rows)
					tokens, resources, uncertain := mainOpenVPNSeatFacts(rows)
					_ = service.ReconcileMainOpenVPN(ctx, tokens, resources, uncertain)
					credits := make(map[string]accounting.Credit, len(usage))
					for _, item := range usage {
						credits[item.Name] = accounting.Credit{UploadBytes: item.Upload, DownloadBytes: item.Download}
					}
					service.SetOpenVPNLive(credits)
					names := make([]string, 0, len(rows))
					for _, item := range rows {
						names = append(names, item.Name)
					}
					_ = service.NoteFirstConnection(ctx, names)
					scope.observe(names, time.Now())
				case errors.Is(err, wgipc.ErrOpenVPNAbsent):
					view.store(nil)
					service.SetOpenVPNLive(nil)
					_ = service.ReconcileMainOpenVPN(ctx, nil, nil, nil)
				case errors.Is(err, wgipc.ErrProtocol), errors.Is(err, wireguardexec.ErrInvalid):
					view.store(nil)
					service.SetOpenVPNLive(nil)
				}
			}
			pass.mark("openvpn-sessions")
			if time.Since(liveSeatsAt) >= 5*time.Second {
				liveSeatsAt = time.Now()
				if rows, fresh := sessionview.ReadLive(liveSeatsAt); fresh {
					keys := make([]string, 0, len(rows))
					for _, row := range rows {
						keys = append(keys, row.Protocol+":"+row.ID)
					}
					_ = service.ReconcileMainLive(ctx, keys)
				}
			}
			liveNames := service.LiveLoginNames()
			_ = service.NoteFirstConnection(ctx, liveNames)
			scope.observe(liveNames, time.Now())

			pass.mark("live")
			openVPNErr := ovpnaccess.EnforceRemote(ctx, pool, func(ctx context.Context, accounts []ovpnaccess.Account) error {
				cisco := service.CiscoLive()
				for i := range accounts {
					credit := cisco[accounts[i].Name]
					accounts[i].Limit.OtherUpload += credit.UploadBytes
					accounts[i].Limit.OtherDownload += credit.DownloadBytes
				}
				limits := openVPNDecision(accounts)
				plan := scope.plan("openvpn", openVPNKeys(limits), openVPNDigests(limits), time.Now())
				var err error
				if plan.full {
					err = client.EnforceOpenVPN(ctx, limits)
				} else {
					err = client.EnforceOpenVPNPartial(ctx, pick(limits, plan.keep))
				}
				if err == nil {
					scope.commit(plan)
				}
				return err
			})

			noteChange(&openVPNEnforceState, "openvpn enforce", openVPNErr)
			pass.mark("openvpn-enforce")
			ocservLive := service.LiveByLogin(ctx, false)
			scope.observe(creditNames(ocservLive), time.Now())
			ocservErr := ocservaccess.EnforceRemote(ctx, pool, ocservLive, func(ctx context.Context, accounts []ocservaccess.Account) error {
				limits := ocservDecision(accounts)
				plan := scope.plan("ocserv", ocservKeys(limits), ocservDigests(limits), time.Now())
				var err error
				if plan.full {
					err = client.EnforceOcserv(ctx, limits)
				} else {
					err = client.EnforceOcservPartial(ctx, pick(limits, plan.keep))
				}
				if err == nil {
					scope.commit(plan)
				}
				return err
			})
			noteChange(&ocservEnforceState, "anyconnect enforce", ocservErr)
			pass.mark("ocserv-enforce")
			ciscoCtx, ciscoStop := context.WithTimeout(ctx, 3*time.Second)
			sampledAfter := time.Now()
			if cisco, ciscoErr := client.OcservUsage(ciscoCtx); ciscoErr == nil {
				samples := make([]wgservice.OcservSample, len(cisco))
				for i, item := range cisco {
					samples[i] = wgservice.OcservSample{Name: item.Name, Upload: item.Upload, Download: item.Download}
				}
				_ = service.RememberOcserv(ctx, sampledAfter, samples)
			}
			ciscoStop()

			pass.mark("ocserv-usage")
			l2tpLive := service.LiveByLogin(ctx, true)
			scope.observe(creditNames(l2tpLive), time.Now())
			l2tpErr := l2tpaccess.EnforceRemote(ctx, pool, l2tpLive, func(ctx context.Context, accounts []l2tpaccess.Account) error {
				limits := l2tpDecision(accounts)
				plan := scope.plan("l2tp", l2tpKeys(limits), l2tpDigests(limits), time.Now())
				usage, err := client.EnforceL2TP(ctx, pick(limits, plan.keep))
				if err != nil {
					return err
				}
				scope.commit(plan)
				samples := make([]wgservice.L2TPSample, len(usage))
				for i, item := range usage {
					samples[i] = wgservice.L2TPSample{Name: item.Name, Upload: item.Upload, Download: item.Download, Sequence: item.Sequence}
				}
				if err = service.CreditL2TP(ctx, c.NodeID, samples); err != nil {
					return fmt.Errorf("credit: %w", err)
				}
				return nil
			})
			noteChange(&l2tpEnforceState, "l2tp enforce", l2tpErr)
			pass.mark("l2tp")
			noteChange(&localRevocationState, "local session revocation", closeShopSessions(ctx, service, client, c.NodeID))
			gate.run(ctx, time.Now(), func(ctx context.Context) (wgservice.ProtocolStamps, error) {
				short, stop := context.WithTimeout(ctx, 3*time.Second)
				defer stop()
				return service.ProtocolStamps(short, c.NodeID)
			}, func(ctx context.Context, protocol string) error {
				switch protocol {
				case "anyconnect":
					return pushOcservLogins(ctx, service, client, c.NodeID)
				case "l2tp":
					return pushL2TPLogins(ctx, service, client, c.NodeID)
				default:
					return pushOpenVPNTrust(ctx, service, client, c.NodeID)
				}
			})
			pass.mark("pushes")
			initialMetadata.Do(func() { close(initialMetadataAttempted) })
			pass.report(c.NodeID, 3*time.Second)
			if client.AuthenticatedNode() != c.NodeID {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	})
	joined.Wait()
}

var errProtocolNotReady = errors.New("protocol input not ready")

func pushOpenVPNTrust(ctx context.Context, service *wgservice.Service, client *wgipc.Client, nodeID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	short, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	leaf, logins, ok, err := service.OpenVPNServiceTrust(short, nodeID)
	if err == nil && !ok {
		if err = service.EnsureOpenVPNService(short, nodeID); err == nil {
			leaf, logins, ok, err = service.OpenVPNServiceTrust(short, nodeID)
		}
	}
	if err != nil || !ok {
		wgservice.ClearOpenVPNLogins(logins)
		if err == nil {
			return errProtocolNotReady
		}
		return err
	}
	defer wgservice.ClearOpenVPNLogins(logins)
	key, err := x509.MarshalPKCS8PrivateKey(leaf.Key)
	if err != nil {
		return err
	}
	defer clear(key)
	trust := wgipc.OpenVPNTrust{CA: append([]byte(nil), leaf.CA.Raw...), Certificate: append([]byte(nil), leaf.Cert.Raw...), Key: key}
	if len(logins) > 0 {
		trust.Logins = make([]wgipc.OpenVPNLogin, len(logins))
		for i, login := range logins {
			trust.Logins[i] = wgipc.OpenVPNLogin{Name: login.Name, Username: login.Username, Password: append([]byte(nil), login.Password...), Serial: login.Serial}
		}
	}
	defer trust.Clear()
	err = client.ApplyOpenVPNTrust(short, trust)
	if err == nil {
		service.NoteProtocolReload("openvpn")
	}
	return err
}

func pushOcservLogins(ctx context.Context, service *wgservice.Service, client *wgipc.Client, nodeID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	short, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	logins, ok, err := service.OcservServiceLogins(short, nodeID)
	if err != nil || !ok {
		wgservice.ClearOcservLogins(logins)
		if err == nil {
			return errProtocolNotReady
		}
		return err
	}
	defer wgservice.ClearOcservLogins(logins)
	host, err := service.OcservClientHost(short, nodeID)
	if err != nil {
		return err
	}
	trust := wgipc.OcservTrust{Host: host}
	if len(logins) > 0 {
		trust.Logins = make([]wgipc.OcservLogin, len(logins))
		for i, login := range logins {
			trust.Logins[i] = wgipc.OcservLogin{Name: login.Name, Password: append([]byte(nil), login.Password...)}
		}
	}
	defer trust.Clear()
	err = client.ApplyOcservTrust(short, trust)
	if err == nil {
		service.NoteProtocolReload("anyconnect")
	}
	return err
}

func pushL2TPLogins(ctx context.Context, service *wgservice.Service, client *wgipc.Client, nodeID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	short, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	logins, ok, err := service.L2TPServiceLogins(short, nodeID)
	if err != nil || !ok {
		wgservice.ClearL2TPLogins(logins)
		if err == nil {
			return errProtocolNotReady
		}
		return err
	}
	defer wgservice.ClearL2TPLogins(logins)
	trust := wgipc.L2TPTrust{}
	if len(logins) > 0 {
		trust.Logins = make([]wgipc.L2TPLogin, len(logins))
		for i, login := range logins {
			trust.Logins[i] = wgipc.L2TPLogin{Name: login.Name, Password: append([]byte(nil), login.Password...)}
		}
	}
	defer trust.Clear()
	err = client.ApplyL2TPTrust(short, trust)
	if err == nil {
		service.NoteProtocolReload("l2tp")
	}
	return err
}

func openVPNDecision(accounts []ovpnaccess.Account) []wgipc.OpenVPNLimit {
	out := make([]wgipc.OpenVPNLimit, 0, len(accounts))
	for _, account := range accounts {
		if account.Deleted || !account.Active || !account.Enabled {
			continue
		}
		out = append(out, wgipc.OpenVPNLimit{
			Name: account.Name, Volume: account.Limit.Volume, Speed: account.Speed, Connections: account.Limit.Connections, Deadline: account.Limit.Deadline, Now: account.Limit.Now,
			OtherUpload: account.Limit.OtherUpload, OtherDownload: account.Limit.OtherDownload,
			CutoffUpload: account.Limit.CutoffUpload, CutoffDownload: account.Limit.CutoffDownload,
			LateUpload: account.Limit.LateUpload, LateDownload: account.Limit.LateDownload,
		})
	}
	return out
}

func ocservDecision(accounts []ocservaccess.Account) []wgipc.OcservLimit {
	out := make([]wgipc.OcservLimit, 0, len(accounts))
	for _, account := range accounts {
		if account.Deleted || !account.Active || !account.Enabled {
			continue
		}
		out = append(out, wgipc.OcservLimit{
			Name: account.Name, Volume: account.Limit.Volume, Speed: account.Speed, Connections: account.Limit.Connections, Deadline: account.Limit.Deadline, Now: account.Limit.Now,
			OtherUpload: account.Limit.OtherUpload, OtherDownload: account.Limit.OtherDownload,
			CutoffUpload: account.Limit.CutoffUpload, CutoffDownload: account.Limit.CutoffDownload,
			LateUpload: account.Limit.LateUpload, LateDownload: account.Limit.LateDownload,
		})
	}
	return out
}

func l2tpDecision(accounts []l2tpaccess.Account) []wgipc.L2TPLimit {
	out := make([]wgipc.L2TPLimit, 0, len(accounts))
	for _, account := range accounts {
		if account.Deleted || !account.Active || !account.Enabled {
			continue
		}
		out = append(out, wgipc.L2TPLimit{
			Name: account.Name, Volume: account.Limit.Volume, Speed: account.Speed, Connections: account.Limit.Connections, Deadline: account.Limit.Deadline, Now: account.Limit.Now,
			OtherUpload: account.Limit.OtherUpload, OtherDownload: account.Limit.OtherDownload,
			CutoffUpload: account.Limit.CutoffUpload, CutoffDownload: account.Limit.CutoffDownload,
			LateUpload: account.Limit.LateUpload, LateDownload: account.Limit.LateDownload,
		})
	}
	return out
}

func closeShopSessions(ctx context.Context, service *wgservice.Service, client *wgipc.Client, nodeID string) error {
	if service == nil || client == nil {
		return nil
	}
	for page := 0; page < 20; page++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		rows, err := service.ShopSessions(ctx)
		if err != nil || len(rows) == 0 {
			return err
		}
		openvpn := make([]wgipc.OpenVPNLimit, 0, len(rows))
		cisco := make([]wgipc.OcservLimit, 0, len(rows))
		l2tp := make([]wgipc.L2TPLimit, 0, len(rows))
		for _, row := range rows {
			if row.OpenVPN != "" {
				openvpn = append(openvpn, wgipc.OpenVPNLimit{Name: row.OpenVPN, Deadline: 1, Now: 2})
			}
			if row.Cisco != "" {
				cisco = append(cisco, wgipc.OcservLimit{Name: row.Cisco, Deadline: 1, Now: 2, Retire: row.Pending})
			}
			if row.L2TP != "" {
				l2tp = append(l2tp, wgipc.L2TPLimit{Name: row.L2TP, Deadline: 1, Now: 2, Retire: row.Pending})
			}
		}
		pendingOpenVPN, pendingCisco, pendingL2TP := false, false, false
		for _, row := range rows {
			if row.Pending {
				pendingOpenVPN = pendingOpenVPN || row.OpenVPN != ""
				pendingCisco = pendingCisco || row.Cisco != ""
				pendingL2TP = pendingL2TP || row.L2TP != ""
			}
		}
		run := func(closeSessions func(context.Context) error, publish func(context.Context) error, pending bool) error {
			// Publish revoked credentials before dropping sessions and retiring
			// accounting keyed by a login name that may be reused.
			if pending {
				if err := publish(ctx); err != nil {
					return fmt.Errorf("publish revoked logins: %w", err)
				}
			}
			short, stop := context.WithTimeout(ctx, 5*time.Second)
			defer stop()
			return closeSessions(short)
		}
		var ovErr, csErr, lErr error
		if len(openvpn) > 0 {
			ovErr = run(func(c context.Context) error { return client.EnforceOpenVPNPartial(c, openvpn) }, func(c context.Context) error { return pushOpenVPNTrust(c, service, client, nodeID) }, pendingOpenVPN)
		}
		if len(cisco) > 0 {
			csErr = run(func(c context.Context) error { return client.EnforceOcservPartial(c, cisco) }, func(c context.Context) error { return pushOcservLogins(c, service, client, nodeID) }, pendingCisco)
		}
		if len(l2tp) > 0 {
			lErr = run(func(c context.Context) error { _, err := client.EnforceL2TP(c, l2tp); return err }, func(c context.Context) error { return pushL2TPLogins(c, service, client, nodeID) }, pendingL2TP)
		}
		var confirmed []int64
		for _, row := range rows {
			if row.Pending && (row.OpenVPN == "" || ovErr == nil) && (row.Cisco == "" || csErr == nil) && (row.L2TP == "" || lErr == nil) {
				confirmed = append(confirmed, row.ID)
			}
		}
		if err := service.ConfirmLocalRevocations(ctx, confirmed); err != nil {
			return err
		}
		if err := errors.Join(ovErr, csErr, lErr); err != nil {
			return fmt.Errorf("revoke local sessions (openvpn=%v, anyconnect=%v, l2tp=%v)", ovErr, csErr, lErr)
		}
		if len(rows) < 64 {
			return nil
		}
	}
	return nil
}

var localRevocationState, wireGuardWorkState, openVPNEnforceState, ocservEnforceState struct {
	sync.Mutex
	last string
}

var l2tpEnforceState struct {
	sync.Mutex
	last string
}

func noteChange(state *struct {
	sync.Mutex
	last string
}, what string, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	text := ""
	if err != nil {
		text = err.Error()
	}
	state.Lock()
	defer state.Unlock()
	if text == state.last {
		return
	}
	if text == "" {
		log.Printf("%s recovered", what)
	} else {
		log.Printf("%s failed: %s", what, text)
	}
	state.last = text
}

type passClock struct {
	started, last time.Time
	stages        []string
}

func newPassClock() *passClock {
	now := time.Now()
	return &passClock{started: now, last: now}
}

func (p *passClock) mark(stage string) {
	now := time.Now()
	p.stages = append(p.stages, stage+"="+now.Sub(p.last).Round(time.Millisecond).String())
	p.last = now
}

func (p *passClock) report(node string, over time.Duration) {
	if took := time.Since(p.started); took > over {
		log.Printf("enforce pass node=%s took=%s %s", node, took.Round(time.Millisecond), strings.Join(p.stages, " "))
	}
}

const rebaseEvery = 30 * time.Second

func rebaseLocalPolicies(ctx context.Context, client *wgipc.Client, service *wgservice.Service, node string) {
	short, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	marks, err := client.Highwaters(short)
	if err != nil {
		log.Printf("wireguard rebase node=%s highwater read: %v", node, err)
		return
	}
	_, _ = service.RebaseLocalPolicies(short, node, marks)
}
