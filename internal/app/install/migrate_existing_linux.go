//go:build linux

package install

import (
	"context"
	"os"
	"time"
)

func MigrateExisting(ctx context.Context) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	unlock, err := installLock("/run/apadana-install.lock")
	if err != nil {
		return err
	}
	defer unlock()
	if err := upgradeRolesStopped(ctx); err != nil {
		return err
	}
	s, err := readInstallState()
	if err != nil {
		return err
	}
	defer s.clear()
	if !completed(s.own, "database") {
		return ErrConflict
	}
	if n := len(s.own.ReleaseRefreshes); n > 0 && s.own.ReleaseRefreshes[n-1].State != "complete" {
		return ErrConflict
	}
	u, err := readUpgradeState()
	if err != nil {
		return err
	}
	defer u.clear()
	if err = verifyReleaseRefreshFiles(ctx, &u); err != nil {
		return err
	}
	actual, err := runningProductHash()
	if err != nil || hexBytes(actual[:]) != s.own.Release.SHA256 {
		return ErrDrift
	}
	if err := verifyPersistentDirectories(&s); err != nil {
		return err
	}
	n, err := ownedNetworkConfig(&s)
	if err != nil {
		return err
	}

	return requestPostgresBootstrapMode(ctx, s, Request{WireGuard: n.WireGuard}, true)
}
