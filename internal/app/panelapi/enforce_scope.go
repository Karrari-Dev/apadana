package panelapi

import (
	"encoding/json"
	"sync"
	"time"

	"apadana.local/apadana/internal/agent/wgipc"
	"apadana.local/apadana/internal/domain/accounting"
)

const (
	enforceSweep  = 25 * time.Second
	enforceRecent = 30 * time.Second
)

type enforceScope struct {
	mu       sync.Mutex
	lastFull map[string]time.Time
	seen     map[string]time.Time
	sent     map[string]map[string]string
}

func newEnforceScope() *enforceScope {
	return &enforceScope{lastFull: map[string]time.Time{}, seen: map[string]time.Time{}, sent: map[string]map[string]string{}}
}

func (s *enforceScope) observe(names []string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, name := range names {
		s.seen[name] = now
	}
	for name, at := range s.seen {
		if now.Sub(at) >= enforceRecent {
			delete(s.seen, name)
		}
	}
}

type enforcePlan struct {
	protocol string
	full     bool
	now      time.Time
	names    []string
	digests  []string
	keep     []int
}

func (s *enforceScope) plan(protocol string, names, digests []string, now time.Time) enforcePlan {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := enforcePlan{protocol: protocol, now: now, names: names, digests: digests}
	last, ok := s.lastFull[protocol]
	if !ok || now.Sub(last) >= enforceSweep || now.Before(last) {
		p.full = true
		p.keep = make([]int, len(names))
		for i := range names {
			p.keep[i] = i
		}
		return p
	}
	sent := s.sent[protocol]
	for i, name := range names {
		at, recent := s.seen[name]
		if recent && now.Sub(at) < enforceRecent || sent[name] != digests[i] {
			p.keep = append(p.keep, i)
		}
	}
	return p
}

func (s *enforceScope) commit(p enforcePlan) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.full {
		s.lastFull[p.protocol] = p.now
		next := make(map[string]string, len(p.names))
		for i, name := range p.names {
			next[name] = p.digests[i]
		}
		s.sent[p.protocol] = next
		return
	}
	sent := s.sent[p.protocol]
	if sent == nil {
		sent = map[string]string{}
		s.sent[p.protocol] = sent
	}
	for _, i := range p.keep {
		sent[p.names[i]] = p.digests[i]
	}
}

func limitDigest(limit any) string {
	raw, err := json.Marshal(limit)
	if err != nil {
		return ""
	}
	return string(raw)
}

func pick[T any](items []T, keep []int) []T {
	out := make([]T, 0, len(keep))
	for _, i := range keep {
		out = append(out, items[i])
	}
	return out
}

func creditNames(live map[string]accounting.Credit) []string {
	out := make([]string, 0, len(live))
	for name := range live {
		out = append(out, name)
	}
	return out
}

func openVPNKeys(limits []wgipc.OpenVPNLimit) []string {
	out := make([]string, len(limits))
	for i, limit := range limits {
		out[i] = limit.Name
	}
	return out
}

func openVPNDigests(limits []wgipc.OpenVPNLimit) []string {
	out := make([]string, len(limits))
	for i, limit := range limits {
		limit.Now = 0
		out[i] = limitDigest(limit)
	}
	return out
}

func ocservKeys(limits []wgipc.OcservLimit) []string {
	out := make([]string, len(limits))
	for i, limit := range limits {
		out[i] = limit.Name
	}
	return out
}

func ocservDigests(limits []wgipc.OcservLimit) []string {
	out := make([]string, len(limits))
	for i, limit := range limits {
		limit.Now = 0
		out[i] = limitDigest(limit)
	}
	return out
}

func l2tpKeys(limits []wgipc.L2TPLimit) []string {
	out := make([]string, len(limits))
	for i, limit := range limits {
		out[i] = limit.Name
	}
	return out
}

func l2tpDigests(limits []wgipc.L2TPLimit) []string {
	out := make([]string, len(limits))
	for i, limit := range limits {
		limit.Now = 0
		out[i] = limitDigest(limit)
	}
	return out
}
