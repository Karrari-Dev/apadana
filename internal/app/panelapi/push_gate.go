package panelapi

import (
	"context"
	"time"

	"apadana.local/apadana/internal/panel/wgservice"
)

const (
	pushStampEvery  = 2 * time.Second
	pushRepairEvery = 30 * time.Second
)

var pushProtocols = [...]string{"anyconnect", "l2tp", "openvpn"}

type pushGate struct {
	stampAt   time.Time
	delivered map[string]string
	pushedAt  map[string]time.Time
}

func newPushGate() *pushGate {
	return &pushGate{delivered: map[string]string{}, pushedAt: map[string]time.Time{}}
}

func stampFor(s wgservice.ProtocolStamps, protocol string) string {
	switch protocol {
	case "anyconnect":
		return s.Ocserv
	case "l2tp":
		return s.L2TP
	default:
		return s.OpenVPN
	}
}

func (g *pushGate) run(ctx context.Context, now time.Time, read func(context.Context) (wgservice.ProtocolStamps, error), push func(context.Context, string) error) {
	var stamps wgservice.ProtocolStamps
	haveStamp := false
	if g.stampAt.IsZero() || now.Sub(g.stampAt) >= pushStampEvery || now.Before(g.stampAt) {
		g.stampAt = now
		var err error
		stamps, err = read(ctx)
		haveStamp = err == nil
		if !haveStamp {
			clear(g.delivered)
		}
	}
	for _, protocol := range pushProtocols {
		at, pushed := g.pushedAt[protocol]
		due := !pushed || now.Sub(at) >= pushRepairEvery || now.Before(at)
		if g.stampAt.Equal(now) {
			if !haveStamp {
				due = true
			} else if last, ok := g.delivered[protocol]; !ok || last != stampFor(stamps, protocol) {
				due = true
			}
		}
		if !due || ctx.Err() != nil {
			continue
		}
		if err := push(ctx, protocol); err != nil {
			delete(g.delivered, protocol)
			delete(g.pushedAt, protocol)
			continue
		}
		g.pushedAt[protocol] = now
		if haveStamp {
			g.delivered[protocol] = stampFor(stamps, protocol)
		} else {
			delete(g.delivered, protocol)
		}
	}
}
