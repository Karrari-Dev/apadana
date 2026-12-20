//go:build linux

package ovpnservice

import (
	"context"

	"apadana.local/apadana/internal/panel/ovpnaccess"
	"apadana.local/apadana/internal/protocols/openvpn"
)

type Service struct {
	running *openvpn.Running
}

func Start(bin, dir string) (*Service, error) {
	if !Owned(dir) {
		return nil, openvpn.ErrInvalid
	}
	running, err := openvpn.Start(bin, dir)
	if err != nil {
		return nil, err
	}
	setAttached(running)
	return &Service{running: running}, nil
}

func (s *Service) Done() <-chan struct{} {
	if s == nil || s.running == nil {
		return nil
	}
	return s.running.Done()
}

func (s *Service) Stop() {
	if s == nil || s.running == nil {
		return
	}
	clearAttached(s.running)
	s.running.Stop()
}

func (s *Service) Enforce(ctx context.Context, accounts []ovpnaccess.Account) error {
	if s == nil {
		return ovpnaccess.Enforce(ctx, nil, accounts)
	}
	return ovpnaccess.Enforce(ctx, s.running, accounts)
}

func (s *Service) SyncSecondary() error {
	if s == nil || s.running == nil {
		return openvpn.ErrDaemon
	}
	return s.running.SyncSecondary()
}
