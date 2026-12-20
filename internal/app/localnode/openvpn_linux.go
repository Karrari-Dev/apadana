//go:build linux

package localnode

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"time"

	"apadana.local/apadana/internal/agent/wgipc"
	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/panel/ovpnaccess"
	"apadana.local/apadana/internal/panel/ovpnservice"
	"apadana.local/apadana/internal/protocols/openvpn"
	"apadana.local/apadana/internal/protocols/sessioncount"
)

func superviseOpenVPN(ctx context.Context, journal string) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 {
		return
	}
	dir, ok := openVPNDir(journal)
	if !ok {
		return
	}
	if _, err := exec.LookPath("openvpn"); err != nil {
		return
	}
	for !openVPNReady(dir) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
	_ = openvpn.EnsureClientInternet(dir)
	if err := openvpn.UpgradeManagedSessionTimers(filepath.Join(dir, "server.conf"), nil); err != nil {
		log.Printf("openvpn session timer upgrade failed: %v", err)
	}
	if openvpn.HasTCPConfig(dir) {
		_ = openvpn.UpgradeManagedSessionTimers(filepath.Join(dir, openvpn.TCPServerConfigFile), nil)
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		return
	}
	var service *ovpnservice.Service
	defer func() {
		if service != nil {
			service.Stop()
		}
		openVPNState.set("no")
	}()
	failures := 0
	lastErr := ""
	start := func() error {
		next, startErr := ovpnservice.Start(bin, dir)
		if startErr != nil {
			openVPNState.set("failed")
			if startErr.Error() != lastErr {
				log.Printf("openvpn start failed: %v", startErr)
				lastErr = startErr.Error()
			}
			return startErr
		}
		service = next
		failures = 0
		lastErr = ""
		openVPNState.set("yes")
		return nil
	}
	_ = start()
	go shapeFreshOpenVPN(ctx)
	for {
		var exited <-chan struct{}
		var retry <-chan time.Time
		var timer *time.Timer
		if service != nil {
			exited = service.Done()
		} else {
			timer = superviseWait(failures)
			failures++
			retry = timer.C
		}
		select {
		case <-ctx.Done():
			stopTimer(timer)
			return
		case <-exited:
			service.Stop()
			service = nil
			openVPNState.set("failed")
			log.Printf("openvpn exited; restarting")
		case <-retry:
			_ = start()
		case done := <-syncOpenVPNSecondary:
			var syncErr error
			if service != nil {
				syncErr = service.SyncSecondary()
			} else {
				syncErr = start()
			}
			if done != nil {
				done <- syncErr
			}
		case done := <-restartOpenVPN:
			stopTimer(timer)
			if service != nil {
				service.Stop()
				service = nil
			}
			failures = 0
			startErr := start()
			if done != nil {
				done <- startErr
			}
		}
	}
}

func shapeFreshOpenVPN(ctx context.Context) {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if shaper, ok := ovpnservice.Attached().(openvpn.FreshShaper); ok {
			_ = shaper.ShapeFresh()
		}
	}
}

var restartOpenVPN = make(chan chan error)
var syncOpenVPNSecondary = make(chan chan error)

func signalOpenVPNSecondarySync() error {
	return signalRestart(syncOpenVPNSecondary, false, 15*time.Second)
}

func signalOpenVPNRestart() error {
	return signalRestart(restartOpenVPN, false, 8*time.Second)
}

func signalOpenVPNRestartStrict() error {
	return signalRestart(restartOpenVPN, true, 8*time.Second)
}

func signalRestart(ch chan chan error, required bool, wait time.Duration) error {
	done := make(chan error, 1)
	select {
	case ch <- done:
	default:
		if required {
			return wgipc.ErrProtocol
		}
		return nil
	}
	select {
	case err := <-done:
		return err
	case <-time.After(wait):
		return wgipc.ErrProtocol
	}
}

func enforceSupervisedOpenVPN(ctx context.Context, limits []wgipc.OpenVPNLimit, partial bool) error {
	defer sessioncount.WriteAll()
	session := ovpnservice.Attached()
	if session == nil {
		if len(limits) == 0 {
			return nil
		}
		return wgipc.ErrOpenVPNAbsent
	}
	accounts := make([]ovpnaccess.Account, len(limits))
	for i, limit := range limits {
		accounts[i] = ovpnaccess.Account{Name: limit.Name, Enabled: true, Active: true, Speed: limit.Speed, Limit: openvpn.Limit{
			Volume: limit.Volume, Connections: limit.Connections, Deadline: limit.Deadline, Now: limit.Now,
			OtherUpload: limit.OtherUpload, OtherDownload: limit.OtherDownload,
			CutoffUpload: limit.CutoffUpload, CutoffDownload: limit.CutoffDownload,
			LateUpload: limit.LateUpload, LateDownload: limit.LateDownload,
		}}
	}
	err := ovpnaccess.Enforce(ctx, session, accounts)
	if speeds, ok := session.(openvpn.SpeedLimiter); ok && ctx.Err() == nil && !closeOnlyOpenVPN(limits) {
		rates := make([]openvpn.SpeedLimit, len(accounts))
		for i, account := range accounts {
			rates[i] = openvpn.SpeedLimit{Name: account.Name, Kbps: account.Speed}
		}
		apply := speeds.ApplySpeeds
		if partial {
			apply = speeds.MergeSpeeds
		}
		if speedErr := apply(rates); err == nil {
			err = speedErr
		}
	}
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if errors.Is(err, openvpn.ErrInvalid) {
		return wireguardexec.ErrInvalid
	}
	return wgipc.ErrUnavailable
}

func applySupervisedOpenVPNTrust(ctx context.Context, trust wgipc.OpenVPNTrust) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	leaf, logins, ok := openVPNLeaf(trust)
	for i := range logins {
		defer clear(logins[i].Password)
	}
	if !ok {
		return wireguardexec.ErrInvalid
	}
	if !openVPNReady(ovpnservice.Directory) {
		if err := openvpn.WriteService(ovpnservice.Directory, leaf, logins, ovpnservice.Listen()); err != nil {
			return wgipc.ErrOpenVPNAbsent
		}
		return nil
	}
	err := openvpn.ApplyTrust(ovpnservice.Directory, leaf, logins)
	if err == nil || errors.Is(err, context.Canceled) {
		return err
	}
	if errors.Is(err, openvpn.ErrInvalid) {
		return wireguardexec.ErrInvalid
	}
	return wgipc.ErrUnavailable
}

func openVPNLeaf(trust wgipc.OpenVPNTrust) (openvpn.Leaf, []openvpn.Login, bool) {
	ca, err := x509.ParseCertificate(trust.CA)
	if err != nil {
		return openvpn.Leaf{}, nil, false
	}
	cert, err := x509.ParseCertificate(trust.Certificate)
	if err != nil {
		return openvpn.Leaf{}, nil, false
	}
	parsed, err := x509.ParsePKCS8PrivateKey(trust.Key)
	if err != nil {
		return openvpn.Leaf{}, nil, false
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key == nil {
		return openvpn.Leaf{}, nil, false
	}
	logins := make([]openvpn.Login, len(trust.Logins))
	for i, login := range trust.Logins {
		logins[i] = openvpn.Login{Name: login.Name, Username: login.Username, Password: append([]byte(nil), login.Password...), Serial: login.Serial}
	}
	return openvpn.Leaf{CA: ca, Cert: cert, Key: key}, logins, true
}

func listSupervisedOpenVPN(ctx context.Context) ([]wgipc.OpenVPNSession, error) {
	if ctx == nil {
		return nil, wireguardexec.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	session := ovpnservice.Attached()
	reader, ok := session.(interface {
		Sessions() ([]openvpn.LiveSession, error)
	})
	if !ok || reader == nil {
		return nil, wgipc.ErrOpenVPNAbsent
	}
	live, err := reader.Sessions()
	if err != nil {
		if errors.Is(err, openvpn.ErrInvalid) {
			return nil, wireguardexec.ErrInvalid
		}
		return nil, wgipc.ErrUnavailable
	}
	out := make([]wgipc.OpenVPNSession, len(live))
	for i, row := range live {
		out[i] = wgipc.OpenVPNSession{Name: row.Name, ClientID: row.ClientID, RealHost: row.RealHost, Virtual: row.Virtual, Upload: row.Upload, Download: row.Download, Connected: row.Connected}
	}
	return out, nil
}

func reportSupervisedOpenVPN(ctx context.Context) ([]wgipc.OpenVPNUsage, error) {
	if ctx == nil {
		return nil, wireguardexec.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	session := ovpnservice.Attached()
	reader, ok := session.(interface {
		AccountTotals() (map[string]openvpn.Traffic, error)
	})
	if !ok || reader == nil {
		return nil, wgipc.ErrOpenVPNAbsent
	}
	totals, err := reader.AccountTotals()
	if err != nil {
		if errors.Is(err, openvpn.ErrInvalid) {
			return nil, wireguardexec.ErrInvalid
		}
		return nil, wgipc.ErrUnavailable
	}
	out := make([]wgipc.OpenVPNUsage, 0, len(totals))
	for name, traffic := range totals {
		out = append(out, wgipc.OpenVPNUsage{Name: name, Upload: traffic.UploadBytes, Download: traffic.DownloadBytes})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Upload != out[j].Upload {
			return out[i].Upload > out[j].Upload
		}
		if out[i].Download != out[j].Download {
			return out[i].Download > out[j].Download
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func openVPNReady(dir string) bool {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	conf, err := os.Stat(filepath.Join(dir, "server.conf"))
	return err == nil && conf.Mode().IsRegular()
}

func closeOnlyOpenVPN(limits []wgipc.OpenVPNLimit) bool {
	if len(limits) == 0 {
		return false
	}
	for _, limit := range limits {
		if limit.Deadline < 1 || limit.Deadline > limit.Now {
			return false
		}
	}
	return true
}
