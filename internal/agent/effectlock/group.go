package effectlock

import (
	"context"
	"errors"
	"sync"
)

var (
	ErrInvalid = errors.New("invalid effect lock request")
	ErrBusy    = errors.New("effect lock capacity reached")
)

type Group struct {
	mu       sync.Mutex
	capacity int
	active   int
	entries  map[string]*entry
}

type entry struct {
	holder *ticket
	urgent []*ticket
	normal []*ticket
}

type ticket struct {
	ctx   context.Context
	ready chan struct{}
	state ticketState
}

type ticketState uint8

const (
	waiting ticketState = iota
	held
	released
	cancelled
)

func New(capacity int) (*Group, error) {
	if capacity < 1 || capacity > 128 {
		return nil, ErrInvalid
	}
	return &Group{capacity: capacity, entries: make(map[string]*entry)}, nil
}

func (g *Group) Acquire(ctx context.Context, key string, urgent bool) (func(), error) {
	if g == nil || ctx == nil || len(key) == 0 || len(key) > 128 {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g.mu.Lock()
	if g.capacity < 1 || g.capacity > 128 || g.entries == nil {
		g.mu.Unlock()
		return nil, ErrInvalid
	}

	if err := ctx.Err(); err != nil {
		g.mu.Unlock()
		return nil, err
	}
	if g.active >= g.capacity {
		g.mu.Unlock()
		return nil, ErrBusy
	}
	e := g.entries[key]
	t := &ticket{ctx: ctx, ready: make(chan struct{}), state: waiting}
	g.active++
	if e == nil {
		e = &entry{holder: t}
		g.entries[key] = e
		t.state = held
		g.mu.Unlock()
		return g.releaser(key, e, t), nil
	}
	if urgent {
		e.urgent = append(e.urgent, t)
	} else {
		e.normal = append(e.normal, t)
	}
	g.mu.Unlock()

	select {
	case <-t.ready:
	case <-ctx.Done():
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if err := ctx.Err(); err != nil {
		switch t.state {
		case waiting:
			if urgent {
				e.urgent = remove(e.urgent, t)
			} else {
				e.normal = remove(e.normal, t)
			}
			t.state = cancelled
			g.active--
		case held:

			g.releaseLocked(key, e, t)
		}
		return nil, err
	}
	return g.releaser(key, e, t), nil
}

func (g *Group) releaser(key string, e *entry, t *ticket) func() {
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.releaseLocked(key, e, t)
	}
}

func (g *Group) releaseLocked(key string, e *entry, t *ticket) {
	if t.state != held {
		return
	}
	t.state = released
	g.active--
	e.holder = nil
	for {
		var next *ticket
		if len(e.urgent) != 0 {
			next, e.urgent = pop(e.urgent)
		} else if len(e.normal) != 0 {
			next, e.normal = pop(e.normal)
		} else {
			delete(g.entries, key)
			return
		}
		if next.ctx.Err() != nil {
			next.state = cancelled
			g.active--
			close(next.ready)
			continue
		}
		next.state = held
		e.holder = next
		close(next.ready)
		return
	}
}

func pop(queue []*ticket) (*ticket, []*ticket) {
	first := queue[0]
	queue[0] = nil
	return first, queue[1:]
}

func remove(queue []*ticket, target *ticket) []*ticket {
	for i, t := range queue {
		if t == target {
			copy(queue[i:], queue[i+1:])
			queue[len(queue)-1] = nil
			return queue[:len(queue)-1]
		}
	}
	return queue
}
