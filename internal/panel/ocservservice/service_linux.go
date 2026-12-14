//go:build linux

package ocservservice

import "apadana.local/apadana/internal/protocols/ocserv"

type Service struct {
	running *ocserv.Running
}

func Start(dir string) (*Service, error) {
	if !Owned(dir) {
		return nil, ocserv.ErrInvalid
	}
	port, err := ocserv.ProductPort(dir)
	if err != nil {
		return nil, err
	}
	running, err := ocserv.Start(dir, port)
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
