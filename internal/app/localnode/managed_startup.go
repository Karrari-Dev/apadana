package localnode

import (
	"context"
	"sync"
)

type managedStartupContext struct {
	ctx      context.Context
	startup  context.Context
	cancel   context.CancelFunc
	finished chan struct{}
	joined   chan struct{}
	once     sync.Once
}

func newManagedStartupContext(role, startup context.Context) (*managedStartupContext, error) {
	if role == nil || startup == nil {
		return nil, ErrConfig
	}
	if err := role.Err(); err != nil {
		return nil, err
	}
	if err := startup.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(role)
	m := &managedStartupContext{ctx: ctx, startup: startup, cancel: cancel, finished: make(chan struct{}), joined: make(chan struct{})}
	go func() {
		defer close(m.joined)
		select {
		case <-startup.Done():
			cancel()
		case <-m.finished:
		}
	}()
	return m, nil
}

func (m *managedStartupContext) commit() error {
	if m == nil {
		return ErrConfig
	}
	m.once.Do(func() { close(m.finished) })
	<-m.joined

	if err := m.startup.Err(); err != nil {
		m.cancel()
		return err
	}
	return m.ctx.Err()
}

func (m *managedStartupContext) close() {
	if m == nil {
		return
	}
	m.cancel()
	m.once.Do(func() { close(m.finished) })
	<-m.joined
}
