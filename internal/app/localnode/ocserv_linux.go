//go:build linux

package localnode

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"apadana.local/apadana/internal/agent/wgipc"
	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/panel/ocservaccess"
	"apadana.local/apadana/internal/panel/ocservservice"
	"apadana.local/apadana/internal/protocols/ocserv"
	"apadana.local/apadana/internal/protocols/sessioncount"
)

var ocservLifecycleMu sync.Mutex

func superviseOcserv(ctx context.Context, journal string) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 {
		return
	}
	dir, ok := ocservDir(journal)
	if !ok || !ocservReady(dir) {
		return
	}
	var service *ocservservice.Service
	defer func() {
		if service != nil {
			service.Stop()
		}
		ocservState.set("no")
	}()
	failures := 0
	lastErr := ""
	start := func() error {
		ocservLifecycleMu.Lock()
		defer ocservLifecycleMu.Unlock()
		next, err := ocservservice.Start(dir)
		if err != nil {
			ocservState.set("failed")
			if err.Error() != lastErr {
				log.Printf("ocserv start failed: %v", err)
				lastErr = err.Error()
			}
			return err
		}
		service = next
		failures = 0
		lastErr = ""
		ocservState.set("yes")
		return nil
	}
	_ = start()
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
			ocservState.set("failed")
			log.Printf("ocserv exited; restarting")
		case <-retry:
			_ = start()
		case done := <-restartOcserv:
			stopTimer(timer)
			if service != nil {
				service.Stop()
				service = nil
			}
			failures = 0
			err := start()
			if done != nil {
				done <- err
			}
		}
	}
}

var restartOcserv = make(chan chan error)

func signalOcservRestart() error {
	return signalRestart(restartOcserv, false, 12*time.Second)
}

func signalOcservRestartStrict() error {
	return signalRestart(restartOcserv, true, 12*time.Second)
}

func reportSupervisedOcserv(ctx context.Context) ([]wgipc.OcservUsage, error) {
	if ctx == nil {
		return nil, wireguardexec.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	totals, err := ocserv.StoredTotals(ocservservice.Directory)
	if err != nil {
		return nil, wgipc.ErrUnavailable
	}
	out := make([]wgipc.OcservUsage, 0, len(totals))
	for _, sample := range totals {
		out = append(out, wgipc.OcservUsage{Name: sample.Lifetime, Upload: sample.UploadBytes, Download: sample.DownloadBytes, Sequence: sample.Sequence})
	}
	return out, nil
}

func enforceSupervisedOcserv(ctx context.Context, limits []wgipc.OcservLimit, partial bool) error {
	defer sessioncount.WriteAll()
	if err := ctx.Err(); err != nil {
		return err
	}
	session := ocservservice.Attached()
	if session == nil {
		if len(limits) == 0 {
			return nil
		}
		return wgipc.ErrOcservAbsent
	}
	accounts := make([]ocservaccess.Account, 0, len(limits))
	var retirementErr error
	for _, limit := range limits {
		if limit.Retire {
			retirer, ok := session.(interface{ RetireLogin(string) error })
			if !ok {
				retirementErr = wgipc.ErrUnavailable
			} else if err := retirer.RetireLogin(limit.Name); err != nil {
				retirementErr = err
			}
			continue
		}
		accounts = append(accounts, ocservaccess.Account{Name: limit.Name, Enabled: true, Active: true, Speed: limit.Speed, Limit: ocserv.Limit{
			Volume: limit.Volume, Connections: limit.Connections, Deadline: limit.Deadline, Now: limit.Now,
			OtherUpload: limit.OtherUpload, OtherDownload: limit.OtherDownload,
			CutoffUpload: limit.CutoffUpload, CutoffDownload: limit.CutoffDownload,
			LateUpload: limit.LateUpload, LateDownload: limit.LateDownload,
		}})
	}
	err := ocservaccess.Enforce(ctx, session, accounts)
	if err == nil {
		err = retirementErr
	}
	if speeds, ok := session.(ocserv.SpeedLimiter); ok && ctx.Err() == nil && !closeOnlyOcserv(limits) {
		rates := make([]ocserv.SpeedLimit, len(accounts))
		for i, account := range accounts {
			rates[i] = ocserv.SpeedLimit{Name: account.Name, Kbps: account.Speed}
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
	if errors.Is(err, ocserv.ErrInvalid) {
		return wireguardexec.ErrInvalid
	}
	return wgipc.ErrUnavailable
}

func applySupervisedOcservLogins(ctx context.Context, trust wgipc.OcservTrust) error {
	for i := range trust.Logins {
		defer clear(trust.Logins[i].Password)
	}
	ocservLifecycleMu.Lock()
	defer ocservLifecycleMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if !ocservReady(ocservservice.Directory) {
		return wgipc.ErrOcservAbsent
	}
	if _, err := ocserv.AlignProduct(ocservservice.Directory, trust.Host); err != nil {
		if errors.Is(err, ocserv.ErrInvalid) {
			return wireguardexec.ErrInvalid
		}
		return wgipc.ErrUnavailable
	}
	logins := make([]ocserv.Login, len(trust.Logins))
	for i, login := range trust.Logins {
		logins[i] = ocserv.Login{Name: login.Name, Password: append([]byte(nil), login.Password...)}
		defer clear(logins[i].Password)
	}
	err := ocserv.ApplyLogins(ocservservice.Directory, logins)
	if err == nil {
		running, ok := ocservservice.Attached().(interface{ ReloadIfStale() error })
		if !ok || running == nil {
			return wgipc.ErrUnavailable
		}
		err = running.ReloadIfStale()
	}
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if errors.Is(err, ocserv.ErrInvalid) {
		return wireguardexec.ErrInvalid
	}
	return wgipc.ErrUnavailable
}

func ocservReady(dir string) bool {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	conf, err := os.Lstat(filepath.Join(dir, "ocserv.conf"))
	return err == nil && conf.Mode().IsRegular() && conf.Mode()&os.ModeSymlink == 0
}

func closeOnlyOcserv(limits []wgipc.OcservLimit) bool {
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
