package resellersvc

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strconv"
	"time"

	"apadana.local/apadana/internal/panel/wgservice"
)

func (s *Store) Owner(port int) (int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.owners[port]
	return id, ok
}

func (s *Store) OwnerPort(id int64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	for port, owner := range s.owners {
		if owner == id {
			return port
		}
	}
	return 0
}

func (s *Store) SubscriptionPort(id int64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	for port, owner := range s.subOwners {
		if owner == id {
			return port
		}
	}
	return 0
}

func (s *Store) SubPorts() map[int]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[int]bool{}
	for port := range s.subPorts {
		out[port] = true
	}
	return out
}

func (s *Store) SubOwner(port int) (int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.subOwners[port]
	return id, ok
}

func (s *Store) Ports() map[int]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[int]bool{}
	for port := range s.ports {
		out[port] = true
	}
	return out
}

func (s *Store) SetTLS(fn func(int) *tls.Config) {
	s.mu.Lock()
	s.tlsFor = fn
	s.mu.Unlock()
}

func (s *Store) RestartListeners() {
	s.mu.Lock()
	s.tlsEpoch++
	s.mu.Unlock()
}

func (s *Store) listenerTLS(port int) *tls.Config {
	s.mu.Lock()
	fn := s.tlsFor
	s.mu.Unlock()
	if fn == nil {
		return nil
	}
	return fn(port)
}

func (s *Store) NoteListen(port int, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed == nil {
		s.failed = map[int]bool{}
	}
	if ok {
		delete(s.failed, port)
		return
	}
	s.failed[port] = true
}

func (s *Store) Listening(port int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.failed[port]
}

func (s *Store) withListen(item Item) Item {
	item.PanelListening = true
	if item.PanelPort != nil {
		item.PanelListening = s.Listening(*item.PanelPort)
	}
	return item
}

func listenAddress(base string, port int) string {
	host, _, err := net.SplitHostPort(base)
	if err != nil {
		host = ""
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func (s *Store) Serve(ctx context.Context, listen string, handler http.Handler) {
	open := map[int]*http.Server{}
	var seen uint64
	stop := func() {
		for _, server := range open {
			_ = server.Close()
		}
	}
	defer stop()
	sync := func() {
		_ = s.Refresh(ctx)
		s.mu.Lock()
		epoch := s.tlsEpoch
		s.mu.Unlock()
		if epoch != seen {
			for port, server := range open {
				_ = server.Close()
				delete(open, port)
			}
			seen = epoch
		}
		want := s.Ports()
		for port, server := range open {
			if !want[port] {
				_ = server.Close()
				delete(open, port)
			}
		}
		for port := range want {
			if _, ok := open[port]; ok {
				continue
			}
			listener, err := net.Listen("tcp", listenAddress(listen, port))
			if err != nil {
				s.NoteListen(port, false)
				continue
			}
			served := net.Listener(listener)
			cfg := s.listenerTLS(port)
			if cfg != nil {
				served = tls.NewListener(listener, cfg)
			}
			s.NoteListen(port, true)
			server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, TLSConfig: cfg}
			open[port] = server
			go func() { _ = server.Serve(served) }()
		}
	}
	sync()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.Settle(ctx)
			sync()
		}
	}
}

func (s *Store) ServeSubscriptions(ctx context.Context, listen string, handler http.Handler) {
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		port := 0
		if addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
			_, text, err := net.SplitHostPort(addr.String())
			if err == nil {
				port, _ = strconv.Atoi(text)
			}
		}
		id, ok := s.SubOwner(port)
		if !ok {
			http.NotFound(w, r)
			return
		}
		handler.ServeHTTP(w, r.WithContext(wgservice.WithSubscriptionOwner(r.Context(), id)))
	})
	open := map[int]*http.Server{}
	var seen uint64
	stop := func() {
		for _, server := range open {
			_ = server.Close()
		}
	}
	defer stop()
	sync := func() {
		_ = s.Refresh(ctx)
		s.mu.Lock()
		epoch := s.tlsEpoch
		s.mu.Unlock()
		if epoch != seen {
			for port, server := range open {
				_ = server.Close()
				delete(open, port)
			}
			seen = epoch
		}
		want := s.SubPorts()
		for port, server := range open {
			if !want[port] {
				_ = server.Close()
				delete(open, port)
			}
		}
		for port := range want {
			if _, ok := open[port]; ok {
				continue
			}
			listener, err := net.Listen("tcp", listenAddress(listen, port))
			if err != nil {
				continue
			}
			served := net.Listener(listener)
			if cfg := s.listenerTLS(port); cfg != nil {
				served = tls.NewListener(listener, cfg)
			}
			server := &http.Server{Handler: wrapped, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
			open[port] = server
			go func() { _ = server.Serve(served) }()
		}
	}
	sync()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			sync()
		}
	}
}
