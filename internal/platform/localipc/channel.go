package localipc

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

var (
	ErrInvalid     = errors.New("invalid local channel input")
	ErrUnsupported = errors.New("local channel is unsupported")
	ErrDenied      = errors.New("local channel peer denied")
	ErrBusy        = errors.New("local channel direction busy")
	ErrProtocol    = errors.New("invalid local channel frame")
	ErrIO          = errors.New("local channel unavailable")
)

const maxFragment = 65536
const maxMessage = 128 << 20
const moreFragments = uint32(1) << 31
const operationLimit = 5 * time.Second

type Peer struct {
	verified bool
	uid, gid uint32
	pid      int32
}

func (p Peer) UID() uint32 {
	if !p.verified {
		return 0
	}
	return p.uid
}
func (p Peer) GID() uint32 {
	if !p.verified {
		return 0
	}
	return p.gid
}
func (p Peer) PID() int32 {
	if !p.verified {
		return 0
	}
	return p.pid
}
func (Peer) String() string                  { return "localipc.Peer[redacted]" }
func (p Peer) GoString() string              { return p.String() }
func (p Peer) Format(s fmt.State, _ rune)    { _, _ = io.WriteString(s, p.String()) }
func (Channel) String() string               { return "localipc.Channel[redacted]" }
func (c Channel) GoString() string           { return c.String() }
func (c Channel) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

type Channel struct{ state *channelState }
type channelState struct {
	mu                       sync.Mutex
	conn                     net.Conn
	peer                     Peer
	closed, reading, writing bool
}

func newVerifiedChannel(conn net.Conn, peer Peer) (*Channel, error) {
	if conn == nil || !peer.verified || peer.pid <= 0 || peer.uid == ^uint32(0) || peer.gid == ^uint32(0) {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, ErrInvalid
	}
	return &Channel{state: &channelState{conn: conn, peer: peer}}, nil
}

func (c *Channel) local(ctx context.Context) (*channelState, error) {
	if c == nil || c.state == nil || ctx == nil {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := c.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrIO
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s, nil
}

func (c *Channel) Check(ctx context.Context) error {
	_, err := c.local(ctx)
	return err
}
func (c *Channel) Peer(ctx context.Context) (Peer, error) {
	s, err := c.local(ctx)
	if err != nil {
		return Peer{}, err
	}
	return s.peer, nil
}
func (c *Channel) Close() error {
	if c == nil || c.state == nil {
		return nil
	}
	s := c.state
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	if err := s.conn.Close(); err != nil {
		return ErrIO
	}
	return nil
}

func (c *Channel) acquire(ctx context.Context, write bool) (*channelState, error) {
	if c == nil || c.state == nil || ctx == nil {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := c.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.closed {
		return nil, ErrIO
	}
	active := &s.reading
	if write {
		active = &s.writing
	}
	if *active {
		return nil, ErrBusy
	}
	*active = true
	return s, nil
}

func (c *Channel) operate(ctx context.Context, write bool, body func(net.Conn) error) (err error) {
	s, err := c.acquire(ctx, write)
	if err != nil {
		return err
	}
	defer func() {
		s.mu.Lock()
		if write {
			s.writing = false
		} else {
			s.reading = false
		}
		s.mu.Unlock()
	}()
	op, cancel := context.WithTimeout(ctx, operationLimit)
	defer cancel()
	deadline, _ := op.Deadline()
	set := s.conn.SetReadDeadline
	if write {
		set = s.conn.SetWriteDeadline
	}
	if err = set(deadline); err != nil {
		_ = c.Close()
		if op.Err() != nil {
			return op.Err()
		}
		return ErrIO
	}
	callbackDone := make(chan struct{})
	stop := context.AfterFunc(op, func() {
		_ = set(time.Now())
		close(callbackDone)
	})
	defer func() {

		if !stop() {
			<-callbackDone
		}
		if resetErr := set(time.Time{}); resetErr != nil && err == nil {
			err = ErrIO
			_ = c.Close()
		}
	}()
	err = body(s.conn)
	if op.Err() != nil {
		err = op.Err()
	} else if err != nil {
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() && !time.Now().Before(deadline) {
			err = context.DeadlineExceeded
		} else if !errors.Is(err, ErrProtocol) {
			err = ErrIO
		}
	}
	if err != nil {
		_ = c.Close()
	}
	return err
}

func writeFull(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if n < 0 || n > len(data) || n == 0 && err == nil {
			return ErrIO
		}
		data = data[n:]
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *Channel) Send(ctx context.Context, data []byte) error {
	if ctx == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(data) == 0 || len(data) > maxMessage {
		return ErrInvalid
	}
	return c.operate(ctx, true, func(conn net.Conn) error {
		var header [4]byte
		for rest := data; len(rest) > 0; {
			size := len(rest)
			flag := uint32(0)
			if size > maxFragment {
				size = maxFragment
				flag = moreFragments
			}
			binary.BigEndian.PutUint32(header[:], uint32(size)|flag)
			if err := writeFull(conn, header[:]); err != nil {
				return err
			}
			if err := writeFull(conn, rest[:size]); err != nil {
				return err
			}
			rest = rest[size:]
		}
		return nil
	})
}

func (c *Channel) Receive(ctx context.Context) ([]byte, error) {
	return c.ReceiveBounded(ctx, maxMessage)
}

func (c *Channel) ReceiveBounded(ctx context.Context, maxBytes int) ([]byte, error) {
	if maxBytes < 1 || maxBytes > maxMessage {
		return nil, ErrInvalid
	}
	var data []byte
	err := c.operate(ctx, false, func(conn net.Conn) error {
		for {
			var header [4]byte
			if n, err := io.ReadFull(conn, header[:]); err != nil {
				if (n > 0 || len(data) > 0) && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
					return ErrProtocol
				}
				return err
			}
			word := binary.BigEndian.Uint32(header[:])
			more := word&moreFragments != 0
			size := int(word &^ moreFragments)
			if size == 0 || size > maxFragment || more && size != maxFragment || len(data)+size > maxBytes {
				return ErrProtocol
			}
			start := len(data)
			data = append(data, make([]byte, size)...)
			if _, err := io.ReadFull(conn, data[start:]); err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					return ErrProtocol
				}
				return err
			}
			if !more {
				return nil
			}
		}
	})
	if err != nil {
		clear(data)
		return nil, err
	}
	return data, nil
}
