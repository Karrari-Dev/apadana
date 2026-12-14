package panelapi

import (
	"bufio"
	"crypto/tls"
	"net"
	"sync"
	"time"

	"apadana.local/apadana/internal/panel/panelsettings"
)

type switchTLSListener struct {
	net.Listener
	config  func() (*tls.Config, bool)
	once    sync.Once
	stop    sync.Once
	done    chan struct{}
	results chan net.Conn
	slots   chan struct{}
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func (l *switchTLSListener) Accept() (net.Conn, error) {
	l.once.Do(func() { go l.accept() })
	select {
	case conn := <-l.results:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *switchTLSListener) Close() error {
	l.stop.Do(func() { close(l.done) })
	return l.Listener.Close()
}

func (l *switchTLSListener) send(conn net.Conn) {
	select {
	case l.results <- conn:
	case <-l.done:
		_ = conn.Close()
	}
}

func (l *switchTLSListener) accept() {
	delay := 5 * time.Millisecond
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			if temporary, ok := err.(net.Error); ok && temporary.Temporary() {
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
					delay = min(2*delay, time.Second)
					continue
				case <-l.done:
					timer.Stop()
					return
				}
			}
			_ = l.Close()
			return
		}
		delay = 5 * time.Millisecond
		cfg, mixed := l.config()
		if cfg == nil {
			l.send(conn)
			continue
		}
		if !mixed {
			l.send(tls.Server(conn, cfg))
			continue
		}
		select {
		case l.slots <- struct{}{}:
			go func() {
				defer func() { <-l.slots }()
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				reader := bufio.NewReaderSize(conn, 512)
				head, err := reader.Peek(1)
				if err != nil {
					_ = conn.Close()
					return
				}
				_ = conn.SetReadDeadline(time.Time{})
				var wrapped net.Conn = &bufferedConn{Conn: conn, reader: reader}
				if head[0] == 0x16 {
					wrapped = tls.Server(wrapped, cfg)
				}
				l.send(wrapped)
			}()
		default:
			_ = conn.Close()
		}
	}
}

func liveTransport(l net.Listener, fallback *tls.Config, config func() (*tls.Config, bool)) net.Listener {
	return &switchTLSListener{
		Listener: l, done: make(chan struct{}), results: make(chan net.Conn), slots: make(chan struct{}, 16),
		config: func() (*tls.Config, bool) {
			if cfg, mixed := config(); cfg != nil {
				return cfg, mixed && fallback == nil
			}
			return fallback, false
		},
	}
}

func sharedPanelTransport(store *panelsettings.Store) (*tls.Config, bool) {
	panel := certificateConfig(store, "panel", 0)
	v := store.Read()
	if v.SubPort != v.UIPort {
		return panel, false
	}
	sub := certificateConfig(store, "subscription", 0)
	if sub == nil {
		return panel, false
	}
	if panel == nil {
		return sub, true
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if cert, err := panel.GetCertificate(hello); err == nil {
			return cert, nil
		}
		return sub.GetCertificate(hello)
	}}, false
}

func certificateConfig(store *panelsettings.Store, surface string, reseller int64) *tls.Config {
	if store == nil || !store.HTTPS(surface, reseller) {
		return nil
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		name := ""
		if hello != nil {
			name = hello.ServerName
		}
		return store.Certificate(surface, reseller, name)
	}}
}
