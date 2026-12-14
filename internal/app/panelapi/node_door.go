package panelapi

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/nodeendpoint"
)

func nodeDoor(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		privateHeaders(w)
		if r.URL.RawPath != "" || len(r.URL.Path) > 512 || !strings.HasPrefix(r.URL.Path, nodeendpoint.RoutePrefix) || path.Clean(r.URL.Path) != r.URL.Path {
			jsonFailure(w, http.StatusNotFound, "not found")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func openNodeDoor(ctx context.Context, bindHost, origin string, cfg *tls.Config, managed func() (*tls.Config, bool), handler http.Handler) (*http.Server, net.Listener, *httpBudget, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort(bindHost, strconv.Itoa(nodeendpoint.Port)))
	if err != nil {
		return nil, nil, nil, err
	}
	bounded := &connectionLimit{Listener: ln, slots: make(chan struct{}, 64)}
	endpoint, err := configuredListener(origin, bounded, cfg)
	if err != nil {
		_ = ln.Close()
		return nil, nil, nil, err
	}
	if cfg == nil && managed != nil {
		endpoint = liveTransport(bounded, nil, managed)
		next := handler
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == nodeendpoint.RoutePrefix+"enroll" && r.TLS == nil {
				if cfg, _ := managed(); cfg != nil {
					jsonFailure(w, http.StatusUpgradeRequired, "HTTPS required for node enrollment")
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
	budget := &httpBudget{slots: make(chan struct{}, 64), next: nodeDoor(handler)}
	server := &http.Server{
		Handler: budget, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second,
		WriteTimeout: 25 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
		TLSConfig: cfg, TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ErrorLog: log.New(io.Discard, "", 0), BaseContext: func(net.Listener) context.Context { return ctx },
	}
	return server, endpoint, budget, nil
}
