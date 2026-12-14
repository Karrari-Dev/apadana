package localnode

import (
	"sync"
	"time"
)

type protocolState struct {
	mu    sync.Mutex
	state string
}

func (p *protocolState) set(state string) {
	p.mu.Lock()
	p.state = state
	p.mu.Unlock()
}

func (p *protocolState) get() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state == "" {
		return "no"
	}
	return p.state
}

var (
	openVPNState protocolState
	ocservState  protocolState
	l2tpState    protocolState
)

func superviseWait(failures int) *time.Timer {
	return time.NewTimer(superviseBackoff[min(failures, len(superviseBackoff)-1)])
}

func stopTimer(timer *time.Timer) {
	if timer != nil {
		timer.Stop()
	}
}
