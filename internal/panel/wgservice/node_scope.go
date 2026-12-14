package wgservice

import (
	"sync"
	"time"
)

const (
	nodeSweep  = 25 * time.Second
	nodeRecent = 30 * time.Second
)

type nodeScope struct {
	mu       sync.Mutex
	lastFull time.Time
	seen     map[int64]time.Time
	revision map[int64]sentAccount
}

type sentAccount struct {
	revision  int64
	elsewhere int
}

type nodeScopeSet struct {
	mu    sync.Mutex
	nodes map[int64]*nodeScope
}

var nodeScopes = &nodeScopeSet{nodes: map[int64]*nodeScope{}}

func (s *nodeScopeSet) of(node int64) *nodeScope {
	s.mu.Lock()
	defer s.mu.Unlock()
	scope := s.nodes[node]
	if scope == nil {
		scope = &nodeScope{seen: map[int64]time.Time{}, revision: map[int64]sentAccount{}}
		s.nodes[node] = scope
	}
	return scope
}

func (n *nodeScope) fullDue(now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.lastFull.IsZero() || now.Sub(n.lastFull) >= nodeSweep || now.Before(n.lastFull)
}

func (n *nodeScope) see(user int64, now time.Time) {
	n.mu.Lock()
	n.seen[user] = now
	n.mu.Unlock()
}

func (n *nodeScope) wanted(user, revision int64, elsewhere int, now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if at, ok := n.seen[user]; ok && now.Sub(at) < nodeRecent {
		return true
	}
	sent, ok := n.revision[user]
	return !ok || sent.revision != revision || sent.elsewhere != elsewhere
}

func (n *nodeScope) sent(picked map[int64]sentAccount, full bool, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if full {
		n.lastFull = now
		n.revision = make(map[int64]sentAccount, len(picked))
	}
	for user, account := range picked {
		n.revision[user] = account
	}
	for user, at := range n.seen {
		if now.Sub(at) >= nodeRecent {
			delete(n.seen, user)
		}
	}
}
