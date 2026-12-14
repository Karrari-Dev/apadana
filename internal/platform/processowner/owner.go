package processowner

import (
	"errors"
	"fmt"
	"io"
	"sync"
)

var ErrOwner = errors.New("API process ownership unavailable")

type Owner struct{ state *ownerState }

type ownerState struct {
	mu     sync.Mutex
	close  func() error
	closed bool
	err    error
}

func (Owner) String() string               { return "processowner.Owner[redacted]" }
func (Owner) GoString() string             { return "processowner.Owner[redacted]" }
func (v Owner) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, v.String()) }

func (o *Owner) Close() error {
	if o == nil || o.state == nil {
		return nil
	}
	s := o.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		if s.close != nil && s.close() != nil {
			s.err = ErrOwner
		}
		s.close = nil
	}
	return s.err
}
