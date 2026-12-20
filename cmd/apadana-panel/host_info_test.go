package main

import "testing"

func TestResolvePanelEndpoints(t *testing.T) {
	cases := []struct {
		name         string
		origin       string
		address      string
		subAddress   string
		prefix       string
		panelSSLHost string
		subSSLHost   string
		port         int
		sub          int
		wantPanel    string
		wantSub      string
		wantOrigin   string
	}{
		{
			name:       "http plain",
			origin:     "http://203.0.113.10:8443",
			address:    "203.0.113.10",
			port:       8443,
			sub:        2099,
			wantPanel:  "http://203.0.113.10:8443",
			wantSub:    "http://203.0.113.10:2099",
			wantOrigin: "http://203.0.113.10:8443",
		},
		{
			name:         "https panel binding with domain lock",
			origin:       "http://203.0.113.10:8443",
			address:      "203.0.113.10",
			panelSSLHost: "fncvpn.freenetcity.top",
			port:         8443,
			sub:          2099,
			wantPanel:    "https://fncvpn.freenetcity.top:8443",
			wantSub:      "http://203.0.113.10:2099",
			wantOrigin:   "https://fncvpn.freenetcity.top:8443",
		},
		{
			name:         "https panel and subscription bindings with prefix",
			origin:       "http://203.0.113.10:8443",
			address:      "203.0.113.10",
			prefix:       "/adm",
			panelSSLHost: "panel.example.com",
			subSSLHost:   "sub.example.com",
			port:         8443,
			sub:          2099,
			wantPanel:    "https://panel.example.com:8443/adm",
			wantSub:      "https://sub.example.com:2099",
			wantOrigin:   "https://panel.example.com:8443",
		},
		{
			name:         "https shared panel and subscription port",
			origin:       "http://203.0.113.10:8443",
			address:      "203.0.113.10",
			panelSSLHost: "panel.example.com",
			port:         8443,
			sub:          8443,
			wantPanel:    "https://panel.example.com:8443",
			wantSub:      "https://panel.example.com:8443",
			wantOrigin:   "https://panel.example.com:8443",
		},
		{
			name:       "static https origin without bindings",
			origin:     "https://panel.example.com:8443",
			address:    "panel.example.com",
			subAddress: "sub.example.com",
			port:       8443,
			sub:        2099,
			wantPanel:  "https://panel.example.com:8443",
			wantSub:    "http://sub.example.com:2099",
			wantOrigin: "https://panel.example.com:8443",
		},
		{
			name:       "http with raw database prefix without leading slash",
			origin:     "http://198.51.100.10:3636",
			address:    "198.51.100.10",
			prefix:     "admin",
			port:       3636,
			sub:        2099,
			wantPanel:  "http://198.51.100.10:3636/admin",
			wantSub:    "http://198.51.100.10:2099",
			wantOrigin: "http://198.51.100.10:3636",
		},
		{
			name:         "https panel prefers database port over stale origin port and trims prefix",
			origin:       "http://198.51.100.10:8443",
			address:      "198.51.100.10",
			prefix:       " /admin/ ",
			panelSSLHost: "panel.example.com",
			port:         3636,
			sub:          2099,
			wantPanel:    "https://panel.example.com:3636/admin",
			wantSub:      "http://198.51.100.10:2099",
			wantOrigin:   "https://panel.example.com:3636",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := resolvePanelEndpoints(tc.origin, tc.address, tc.subAddress, tc.prefix, tc.panelSSLHost, tc.subSSLHost, tc.port, tc.sub)
			if got.PanelURL != tc.wantPanel || got.SubURL != tc.wantSub || got.Origin != tc.wantOrigin {
				t.Fatalf("got %+v, want panel=%s sub=%s origin=%s", got, tc.wantPanel, tc.wantSub, tc.wantOrigin)
			}
		})
	}
}
