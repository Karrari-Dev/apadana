//go:build linux

package localnode

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"sync"
	"time"

	"apadana.local/apadana/internal/agent/wgipc"
	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/protocols/l2tp"
	"apadana.local/apadana/internal/protocols/sessioncount"
)

func superviseL2TP(ctx context.Context, journal string) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 {
		return
	}
	dir, ok := l2tpDir(journal)
	if !ok {
		return
	}
	if _, err := exec.LookPath("xl2tpd"); err != nil {
		return
	}
	var service *l2tp.Running
	var ipsec *l2tp.IPsec
	stop := func() {
		if service != nil {
			service.Stop()
			service = nil
		}
		if ipsec != nil {
			ipsec.Stop()
			ipsec = nil
		}
	}
	defer func() {
		stop()
		l2tpState.set("no")
	}()
	failures := 0
	lastErr := ""
	start := func() error {
		err := startL2TP(dir, &service, &ipsec)
		if err != nil {
			l2tpState.set("failed")
			if err.Error() != lastErr {
				log.Printf("l2tp start failed: %v", err)
				lastErr = err.Error()
			}
			return err
		}
		failures = 0
		lastErr = ""
		l2tpState.set("yes")
		return nil
	}
	_ = start()
	for {
		var exited <-chan struct{}
		var retry <-chan time.Time
		var timer *time.Timer
		if service != nil && ipsec != nil {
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
			l2tpState.set("failed")
			log.Printf("xl2tpd exited; restarting")
		case <-retry:
			_ = start()
		case done := <-restartL2TP:
			stopTimer(timer)
			stop()
			failures = 0
			err := start()
			if done != nil {
				select {
				case done <- err:
				default:
				}
			}
		case done := <-reloadL2TPIPsec:
			stopTimer(timer)
			if ipsec != nil {
				ipsec.Stop()
				ipsec = nil
			}
			err := start()
			if done != nil {
				select {
				case done <- err:
				default:
				}
			}
		}
	}
}

func startL2TP(dir string, service **l2tp.Running, ipsec **l2tp.IPsec) error {
	if err := l2tp.PrepareProduct(dir); err != nil {
		return fmt.Errorf("prepare: %w", err)
	}
	if err := l2tp.ShareHostPSK(dir); err != nil {
		return fmt.Errorf("psk: %w", err)
	}
	if *service == nil {
		started, err := l2tp.Start(dir)
		if err != nil {
			return fmt.Errorf("xl2tpd: %w", err)
		}
		*service = started
	}
	if *ipsec == nil {
		started, err := l2tp.StartIPsec(dir)
		if err != nil {
			return fmt.Errorf("ipsec: %w", err)
		}
		*ipsec = started
	}
	return nil
}

var restartL2TP = make(chan chan error)

var reloadL2TPIPsec = make(chan chan error)

func reloadL2TPKey() error {
	return signalRestart(reloadL2TPIPsec, false, 15*time.Second)
}

func charonActive() bool {
	return exec.Command("/usr/bin/systemctl", "is-active", "--quiet", "apadana-charon").Run() == nil
}

func signalL2TPRestart() error {
	return signalRestart(restartL2TP, true, 15*time.Second)
}

func applySupervisedL2TPLogins(ctx context.Context, trust wgipc.L2TPTrust) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for i := range trust.Logins {
		defer clear(trust.Logins[i].Password)
	}
	dir := l2tp.ProductDirectory
	if !l2tp.Ready(dir) {
		return wgipc.ErrL2TPAbsent
	}
	logins := make([]l2tp.Login, len(trust.Logins))
	for i, login := range trust.Logins {
		logins[i] = l2tp.Login{Name: login.Name, Password: append([]byte(nil), login.Password...)}
		defer clear(logins[i].Password)
	}
	err := l2tp.ApplyLogins(dir, logins)
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if errors.Is(err, l2tp.ErrInvalid) {
		return wireguardexec.ErrInvalid
	}
	return wgipc.ErrUnavailable
}

func enforceSupervisedL2TP(ctx context.Context, limits []wgipc.L2TPLimit) ([]wgipc.L2TPUsage, error) {
	defer sessioncount.WriteAll()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !l2tp.Ready(l2tp.ProductDirectory) {
		if len(limits) == 0 {
			return nil, nil
		}
		return nil, wgipc.ErrL2TPAbsent
	}
	var first error
	usage := make([]wgipc.L2TPUsage, 0, len(limits))
	for _, limit := range limits {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if limit.Retire {
			err := l2tp.RetireLogin(l2tp.ProductDirectory, limit.Name)
			noteL2TPEnforce(limit.Name, err)
			if err != nil && first == nil {
				first = err
			}
			continue
		}
		sample, _, err := l2tp.EnforceLimit(l2tp.ProductDirectory, limit.Name, l2tp.Limit{
			Volume: limit.Volume, Connections: limit.Connections, Deadline: limit.Deadline, Now: limit.Now,
			OtherUpload: limit.OtherUpload, OtherDownload: limit.OtherDownload,
			CutoffUpload: limit.CutoffUpload, CutoffDownload: limit.CutoffDownload,
			LateUpload: limit.LateUpload, LateDownload: limit.LateDownload,
		})
		if err == nil && (sample.UploadBytes > 0 || sample.DownloadBytes > 0) && sample.Sequence >= 1 {
			usage = append(usage, wgipc.L2TPUsage{Name: limit.Name, Upload: sample.UploadBytes, Download: sample.DownloadBytes, Sequence: sample.Sequence})
		}
		if err == nil {
			err = l2tp.ApplySpeed(l2tp.ProductDirectory, limit.Name, limit.Speed)
			if err != nil {
				err = fmt.Errorf("speed: %w", err)
			}
		}
		noteL2TPEnforce(limit.Name, err)
		if err != nil && first == nil {
			first = err
		}
	}
	if first == nil || errors.Is(first, context.Canceled) || errors.Is(first, context.DeadlineExceeded) {
		return usage, first
	}
	if errors.Is(first, l2tp.ErrInvalid) {
		return nil, wireguardexec.ErrInvalid
	}
	return nil, wgipc.ErrUnavailable
}

var l2tpEnforceErrors = struct {
	sync.Mutex
	last map[string]string
}{last: map[string]string{}}

func noteL2TPEnforce(name string, err error) {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return
	}
	text := ""
	if err != nil {
		text = err.Error()
	}
	l2tpEnforceErrors.Lock()
	defer l2tpEnforceErrors.Unlock()
	if l2tpEnforceErrors.last[name] == text {
		return
	}
	if text == "" {
		log.Printf("l2tp enforce user=%s recovered", name)
		delete(l2tpEnforceErrors.last, name)
		return
	}
	log.Printf("l2tp enforce user=%s failed: %s", name, text)
	l2tpEnforceErrors.last[name] = text
}
