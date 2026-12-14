package panelapi

import (
	"context"
	"log"
	"time"

	"apadana.local/apadana/internal/panel/wgservice"
)

const (
	pushStampEvery  = 2 * time.Second
	pushRepairEvery = 30 * time.Second
)

var pushProtocols = [...]string{"anyconnect", "l2tp", "openvpn"}

type pushGate struct {
	stampAt    time.Time
	latest     wgservice.ProtocolStamps
	haveLatest bool
	delivered  map[string]string
	pushedAt   map[string]time.Time
	failed     map[string]pushFailure
}

type pushFailure struct {
	stamp    string
	at       time.Time
	attempts uint
}

func newPushGate() *pushGate {
	return &pushGate{delivered: map[string]string{}, pushedAt: map[string]time.Time{}, failed: map[string]pushFailure{}}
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
	checked := g.stampAt.IsZero() || now.Sub(g.stampAt) >= pushStampEvery || now.Before(g.stampAt)
	if checked {
		g.stampAt = now
		var err error
		g.latest, err = read(ctx)
		g.haveLatest = err == nil
		if !g.haveLatest {
			clear(g.delivered)
		}
	}
	stamps, haveStamp := g.latest, g.haveLatest
	for _, protocol := range pushProtocols {
		at, pushed := g.pushedAt[protocol]
		due := !pushed || now.Sub(at) >= pushRepairEvery || now.Before(at)
		if checked {
			if !haveStamp {
				due = true
			} else if last, ok := g.delivered[protocol]; !ok || last != stampFor(stamps, protocol) {
				due = true
			}
		}
		if !due || ctx.Err() != nil {
			continue
		}
		failure := g.failed[protocol]
		stamp := failure.stamp
		if haveStamp {
			stamp = stampFor(stamps, protocol)
			if failure.stamp != stamp {
				failure = pushFailure{}
			}
		}
		if failure.attempts > 0 && !now.Before(failure.at) && now.Sub(failure.at) < (time.Second<<min(failure.attempts-1, 4)) {
			continue
		}
		if err := push(ctx, protocol); err != nil {
			delete(g.delivered, protocol)
			delete(g.pushedAt, protocol)
			failure = pushFailure{stamp: stamp, at: now, attempts: min(failure.attempts+1, 5)}
			g.failed[protocol] = failure
			log.Printf("apadana protocol apply unsuccessful: protocol=%s attempt=%d error_type=%T", protocol, failure.attempts, err)
			continue
		}
		delete(g.failed, protocol)
		g.pushedAt[protocol] = now
		if haveStamp {
			g.delivered[protocol] = stampFor(stamps, protocol)
		} else {
			delete(g.delivered, protocol)
		}
	}
}
