package panelapi

import (
	"sync"
	"time"

	"apadana.local/apadana/internal/agent/wgipc"
	"apadana.local/apadana/internal/panel/wgservice"
)

const openVPNViewTTL = 15 * time.Second

type openVPNView struct {
	mu   sync.Mutex
	rows []wgservice.ObservedSession
	at   time.Time
}

func (v *openVPNView) Current() []wgservice.ObservedSession {
	if v == nil {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.at.IsZero() || time.Since(v.at) > openVPNViewTTL {
		return nil
	}
	return append([]wgservice.ObservedSession(nil), v.rows...)
}

func (v *openVPNView) store(rows []wgipc.OpenVPNSession) {
	if v == nil {
		return
	}
	out := make([]wgservice.ObservedSession, len(rows))
	for i, row := range rows {
		out[i] = wgservice.ObservedSession{Name: row.Name, ClientID: row.ClientID, RealHost: row.RealHost, Upload: row.Upload, Download: row.Download, Connected: row.Connected}
	}
	v.mu.Lock()
	v.rows = out
	v.at = time.Now()
	v.mu.Unlock()
}

func (v *openVPNView) clear() {
	if v == nil {
		return
	}
	v.mu.Lock()
	v.rows = nil
	v.at = time.Time{}
	v.mu.Unlock()
}
