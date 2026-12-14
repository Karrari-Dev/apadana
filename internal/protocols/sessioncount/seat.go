package sessioncount

import (
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	OnlineSeconds = 10

	ReleaseAfter = 10 * time.Second
)

type Sample struct {
	Handshake int64
	RX        int64
	Endpoint  bool
	Keepalive int
}

type Tracker struct {
	mu    sync.Mutex
	peers map[string]latch
}

type latch struct {
	rx      int64
	seen    bool
	changed time.Time
	on      bool
}

func NewTracker() *Tracker {
	return &Tracker{peers: map[string]latch{}}
}

func (t *Tracker) Seat(peers []Peer, now time.Time) []Peer {
	if t == nil {
		return peers
	}
	out := append([]Peer(nil), peers...)
	seen := map[string]bool{}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.peers == nil {
		t.peers = map[string]latch{}
	}
	for i := range out {
		seen[out[i].Key] = true
		if !t.holds(out[i], now) {
			out[i].Handshake = 0
		}
	}
	for key := range t.peers {
		if !seen[key] {
			delete(t.peers, key)
		}
	}
	return out
}

func (t *Tracker) holds(p Peer, now time.Time) bool {
	state := t.peers[p.Key]
	fresh := p.Handshake > 0 && now.Unix() >= p.Handshake && now.Unix()-p.Handshake <= FreshSeconds
	if !fresh {
		state.on = false
		if p.HaveRX {
			state.rx = p.RX
			state.seen = true
		}
		t.peers[p.Key] = state
		return false
	}
	bumped := state.seen && p.HaveRX && p.RX > state.rx
	first := !state.seen && p.HaveRX && p.RX > 0
	if bumped || first {
		state.rx = p.RX
		state.seen = true
		state.changed = now
		state.on = true
	} else if p.HaveRX {
		state.rx = p.RX
		state.seen = true
	}
	if state.on {
		if !p.Endpoint || !state.changed.IsZero() && now.Sub(state.changed) >= ReleaseAfter {
			state.on = false
		}
	} else if bumped || first || now.Unix()-p.Handshake <= OnlineSeconds || p.Endpoint && now.Unix()-p.Handshake <= int64(slotCutoff(p.Keepalive)) {
		state.on = true
		state.changed = now
	}
	t.peers[p.Key] = state
	return state.on
}

func slotCutoff(serverKeepalive int) int {
	keepalive := serverKeepalive
	if keepalive <= 0 {
		keepalive = OnlineSeconds
	}
	limit := keepalive + 2
	if limit > FreshSeconds {
		return FreshSeconds
	}
	return limit
}

func ParseDump(text string) map[string]Sample {
	out := map[string]Sample{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		key, ok := CanonicalKey(fields[0])
		if !ok {
			continue
		}
		stamp, err := strconv.ParseInt(fields[4], 10, 64)
		if err != nil || stamp < 0 {
			continue
		}
		rx, err := strconv.ParseInt(fields[5], 10, 64)
		if err != nil || rx < 0 {
			continue
		}
		keepalive, err := strconv.Atoi(fields[7])
		if err != nil || keepalive < 0 {
			keepalive = 0
		}
		endpoint := fields[2] != "" && fields[2] != "(none)" && fields[2] != "(empty)" && fields[2] != "none"
		out[key] = Sample{Handshake: stamp, RX: rx, Endpoint: endpoint, Keepalive: keepalive}
	}
	return out
}
