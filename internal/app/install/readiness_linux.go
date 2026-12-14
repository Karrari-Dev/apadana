//go:build linux

package install

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

func installedReadiness(ctx context.Context, r Request, in inputs) error {
	for _, unit := range []string{"apadana-postgresql.service", "apadana-network.service", "apadana-local-node.socket", "apadana-panel.service"} {
		raw, e := runTool(ctx, toolSystemctl, []string{"show", unit, "--property=ActiveState", "--value"}, nil, 0, 0)
		if e != nil || string(raw) != "active\n" {
			return ErrPartial
		}
	}
	return waitAPIReadiness(ctx, r, in)
}

func readinessClient(r Request, in inputs) (*http.Client, *http.Transport, error) {
	if _, e := validateRequest(r); e != nil || !validInputLayout(r, in) {
		return nil, nil, ErrInvalid
	}
	origin, e := url.Parse(r.Origin)
	if e != nil {
		return nil, nil, ErrInvalid
	}
	var tlsConfig *tls.Config
	if panelHTTPS(r) {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(in.files[0].data) {
			return nil, nil, ErrInvalid
		}
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: origin.Hostname()}
	}
	addr := r.ListenAddress.Addr()
	if addr.IsUnspecified() {
		if addr.Is4() {
			addr = netip.MustParseAddr("127.0.0.1")
		} else {
			addr = netip.MustParseAddr("::1")
		}
	}
	dest := netip.AddrPortFrom(addr, r.ListenAddress.Port()).String()
	dialer := net.Dialer{Timeout: time.Second}
	tr := &http.Transport{Proxy: nil, DialContext: func(c context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(c, network, dest)
	}, TLSClientConfig: tlsConfig, DisableKeepAlives: true, ResponseHeaderTimeout: time.Second}
	client := &http.Client{Transport: tr, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return client, tr, nil
}

func waitAPIReadiness(ctx context.Context, r Request, in inputs) error {
	if e := checkContext(ctx); e != nil {
		return e
	}
	client, tr, e := readinessClient(r, in)
	if e != nil {
		return ErrInvalid
	}
	defer tr.CloseIdleConnections()
	deadline, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		req, e := http.NewRequestWithContext(deadline, "GET", r.Origin+"/api/v1/auth/status", nil)
		if e != nil {
			return ErrInvalid
		}
		response, e := client.Do(req)
		if e == nil {
			raw, re := io.ReadAll(io.LimitReader(response.Body, 4097))
			response.Body.Close()
			var status struct {
				Setup bool `json:"setup_required"`
			}
			if re == nil && response.StatusCode == 200 && len(raw) <= 4096 && requiredObject(raw, "setup_required") && decodeStrict(raw, 4096, &status) == nil && status.Setup {
				return nil
			}
		}
		select {
		case <-deadline.Done():
			return installError(ctx, ErrPartial)
		case <-ticker.C:
		}
	}
}
