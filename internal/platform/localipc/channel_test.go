package localipc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func testChannel(t *testing.T, conn net.Conn) *Channel {
	t.Helper()
	c, err := newVerifiedChannel(conn, Peer{verified: true, uid: 42, gid: 43, pid: 44})
	if err != nil {
		t.Fatal("private framing fixture unavailable")
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}
func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	return ctx
}
func waitTest(t *testing.T, ctx context.Context, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-ctx.Done():
		t.Fatal("bounded framing fixture did not reach its I/O boundary")
	}
}
func frame(data []byte) []byte {
	out := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(out, uint32(len(data)))
	copy(out[4:], data)
	return out
}

func TestChannelRoundTripBoundsAndCallerOwnership(t *testing.T) {
	for _, size := range []int{1, 65536, 65537, 3*65536 + 5} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			a, b := net.Pipe()
			left, right := testChannel(t, a), testChannel(t, b)
			ctx := testContext(t)
			input := bytes.Repeat([]byte{0x5a}, size)
			original := bytes.Clone(input)
			done := make(chan error, 1)
			go func() { done <- left.Send(ctx, input) }()
			got, err := right.Receive(ctx)
			if err != nil || !bytes.Equal(got, original) || <-done != nil || !bytes.Equal(input, original) {
				t.Fatal("bounded frame or caller-owned input changed")
			}
			clear(got)
			if !bytes.Equal(input, original) {
				t.Fatal("receive buffer aliases the sender's input")
			}
			go func() { done <- left.Send(ctx, input) }()
			again, err := right.Receive(ctx)
			if err != nil || !bytes.Equal(again, original) || <-done != nil {
				t.Fatal("channel retained a previously cleared receive buffer")
			}
			clear(again)
		})
	}
}

func TestChannelInvalidOutgoingAndPreCancelledHaveNoIO(t *testing.T) {
	for _, kind := range []string{"empty", "oversized", "nil-context", "cancelled-send", "cancelled-receive"} {
		t.Run(kind, func(t *testing.T) {
			s := &shortConn{}
			c := testChannel(t, s)
			ctx := context.Background()
			input := []byte("synthetic-private-message")
			want := ErrInvalid
			if kind == "empty" {
				input = nil
			}
			if kind == "oversized" {
				input = make([]byte, maxMessage+1)
			}
			if kind == "nil-context" {
				ctx = nil
			}
			if kind == "cancelled-send" || kind == "cancelled-receive" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				want = context.Canceled
			}
			var err error
			if kind == "cancelled-receive" {
				_, err = c.Receive(ctx)
			} else {
				err = c.Send(ctx, input)
			}
			if !errors.Is(err, want) || s.writes != 0 || s.reads != 0 || c.Check(context.Background()) != nil {
				t.Fatal("invalid request performed I/O or poisoned a reusable channel")
			}
		})
	}
}

func TestChannelInvalidOrPartialFramesCloseSharedState(t *testing.T) {
	for _, kind := range []string{"empty", "oversized", "partial-header", "partial-payload", "eof", "short-continued", "missing-tail"} {
		t.Run(kind, func(t *testing.T) {
			a, b := net.Pipe()
			c := testChannel(t, a)
			ctx := testContext(t)
			wire := []byte{0, 0, 0, 0}
			want := ErrProtocol
			switch kind {
			case "oversized":
				binary.BigEndian.PutUint32(wire, ^uint32(0))
			case "partial-header":
				wire = wire[:2]
			case "partial-payload":
				wire = []byte{0, 0, 0, 3, 7}
			case "eof":
				wire, want = nil, ErrIO
			case "short-continued":
				wire = []byte{0x80, 0, 0, 3, 1, 2, 3}
			case "missing-tail":
				wire = append([]byte{0x80, 1, 0, 0}, make([]byte, 65536)...)
			}
			done := make(chan struct{})
			go func() { _, _ = b.Write(wire); _ = b.Close(); close(done) }()
			out, err := c.Receive(ctx)
			if out != nil || !errors.Is(err, want) || !errors.Is(c.Check(ctx), ErrIO) {
				t.Fatal("invalid frame was accepted or left the channel usable")
			}
			if _, err = c.Peer(ctx); !errors.Is(err, ErrIO) {
				t.Fatal("closed framing state still exposed a peer as usable")
			}
			waitTest(t, ctx, done)
		})
	}
}

type observedConn struct {
	net.Conn
	read, write chan struct{}
	r, w        sync.Once
}

func (c *observedConn) Read(p []byte) (int, error) {
	c.r.Do(func() { close(c.read) })
	return c.Conn.Read(p)
}
func (c *observedConn) Write(p []byte) (int, error) {
	c.w.Do(func() { close(c.write) })
	return c.Conn.Write(p)
}

func TestChannelSameDirectionBusyButOppositeDirectionConcurrent(t *testing.T) {
	a, b := net.Pipe()
	raw := &observedConn{Conn: a, read: make(chan struct{}), write: make(chan struct{})}
	c := testChannel(t, raw)
	defer b.Close()
	ctx := testContext(t)
	readResult := make(chan error, 1)
	go func() { _, err := c.Receive(ctx); readResult <- err }()
	waitTest(t, ctx, raw.read)
	if _, err := c.Receive(ctx); !errors.Is(err, ErrBusy) {
		t.Fatal("second reader queued or bypassed admission")
	}
	writeResult := make(chan error, 1)
	go func() { writeResult <- c.Send(ctx, []byte("outgoing")) }()
	waitTest(t, ctx, raw.write)
	if err := c.Send(ctx, []byte("second")); !errors.Is(err, ErrBusy) {
		t.Fatal("second writer queued or bypassed admission")
	}
	peerRead := make(chan error, 1)
	go func() {
		got := make([]byte, len(frame([]byte("outgoing"))))
		_, err := io.ReadFull(b, got)
		peerRead <- err
	}()
	if _, err := b.Write(frame([]byte("incoming"))); err != nil {
		t.Fatal("independent read direction did not progress")
	}
	if <-readResult != nil || <-writeResult != nil || <-peerRead != nil {
		t.Fatal("opposite directions could not complete concurrently")
	}
}

func TestChannelCancellationDeadlineAndCloseUnblockIO(t *testing.T) {
	for _, kind := range []string{"cancel-read", "cancel-write", "deadline-read", "close-both"} {
		t.Run(kind, func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close()
			raw := &observedConn{Conn: a, read: make(chan struct{}), write: make(chan struct{})}
			c := testChannel(t, raw)
			ctx := testContext(t)
			op, cancel := context.WithCancel(ctx)
			defer cancel()
			if kind == "deadline-read" {
				op, cancel = context.WithTimeout(ctx, 20*time.Millisecond)
				defer cancel()
			}
			done := make(chan error, 2)
			if kind == "cancel-write" {
				go func() { done <- c.Send(op, []byte("synthetic-private-message")) }()
				waitTest(t, ctx, raw.write)
			} else {
				go func() { _, err := c.Receive(op); done <- err }()
				waitTest(t, ctx, raw.read)
			}
			count, want := 1, error(context.Canceled)
			if kind == "close-both" {
				go func() { done <- c.Send(op, []byte("opposite")) }()
				waitTest(t, ctx, raw.write)
				copyChannel := *c
				if err := copyChannel.Close(); err != nil || c.Close() != nil {
					t.Fatal("copied channel close was not idempotent")
				}
				count, want = 2, ErrIO
			} else if kind == "deadline-read" {
				want = context.DeadlineExceeded
			} else {
				cancel()
			}
			for range count {
				select {
				case err := <-done:
					if !errors.Is(err, want) {
						t.Fatal("blocking I/O returned unsanitized or wrong cancellation result")
					}
				case <-ctx.Done():
					t.Fatal("blocking I/O survived cancellation/Close")
				}
			}
			if !errors.Is(c.Check(ctx), ErrIO) {
				t.Fatal("failed I/O left shared channel state open")
			}
		})
	}
}

type shortConn struct {
	buf            bytes.Buffer
	writes, reads  int
	closed         bool
	limit          int
	zero           bool
	writeErr       error
	readDeadlines  []time.Time
	writeDeadlines []time.Time
}

func (c *shortConn) Read([]byte) (int, error) { c.reads++; return 0, io.EOF }
func (c *shortConn) Write(p []byte) (int, error) {
	c.writes++
	if c.zero {
		return 0, nil
	}
	if c.limit > 0 && len(p) > c.limit {
		p = p[:c.limit]
	}
	n, _ := c.buf.Write(p)
	return n, c.writeErr
}
func (c *shortConn) Close() error              { c.closed = true; return nil }
func (*shortConn) LocalAddr() net.Addr         { return &net.UnixAddr{Net: "unix"} }
func (*shortConn) RemoteAddr() net.Addr        { return &net.UnixAddr{Net: "unix"} }
func (*shortConn) SetDeadline(time.Time) error { return nil }
func (c *shortConn) SetReadDeadline(v time.Time) error {
	c.readDeadlines = append(c.readDeadlines, v)
	return nil
}
func (c *shortConn) SetWriteDeadline(v time.Time) error {
	c.writeDeadlines = append(c.writeDeadlines, v)
	return nil
}

func TestChannelShortWritesZeroProgressAndSanitizedFailure(t *testing.T) {
	for _, kind := range []string{"short-success", "zero-progress", "write-error"} {
		t.Run(kind, func(t *testing.T) {
			raw := &shortConn{limit: 2}
			if kind == "zero-progress" {
				raw.zero = true
			}
			if kind == "write-error" {
				raw.writeErr = errors.New("private-path-peer-secret")
			}
			c := testChannel(t, raw)
			input := []byte("synthetic-private-message")
			original := bytes.Clone(input)
			err := c.Send(context.Background(), input)
			if !bytes.Equal(input, original) {
				t.Fatal("Send cleared or modified caller-owned bytes")
			}
			if kind == "short-success" {
				if err != nil || !bytes.Equal(raw.buf.Bytes(), frame(input)) || raw.closed {
					t.Fatal("short successful writes did not complete one bounded frame")
				}
			} else if !errors.Is(err, ErrIO) || !raw.closed || raw.writes != 1 {
				t.Fatal("failed/no-progress write looped or leaked an error")
			}
			if len(raw.writeDeadlines) != 2 || raw.writeDeadlines[0].IsZero() || time.Until(raw.writeDeadlines[0]) > 5*time.Second || !raw.writeDeadlines[1].IsZero() {
				t.Fatal("operation did not clear its bounded direction deadline before release")
			}
		})
	}
}

func TestChannelPeerSnapshotAndRedaction(t *testing.T) {
	raw := &shortConn{}
	c := testChannel(t, raw)
	p, err := c.Peer(context.Background())
	if err != nil || p.UID() != 42 || p.GID() != 43 || p.PID() != 44 {
		t.Fatal("private fixture peer snapshot differs")
	}
	if (Peer{}).UID() != 0 || (Peer{}).GID() != 0 || (Peer{}).PID() != 0 {
		t.Fatal("zero Peer exposed unverified metadata")
	}
	for _, v := range []any{*c, c, p, &p} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d"} {
			out := fmt.Sprintf(verb, v)
			if out != "localipc.Channel[redacted]" && out != "localipc.Peer[redacted]" {
				t.Fatal("formatting exposed peer metadata or internal connection state")
			}
		}
	}
	var zero Channel
	for _, v := range []*Channel{nil, &zero} {
		if v.Check(context.Background()) == nil || v.Send(context.Background(), []byte{1}) == nil {
			t.Fatal("zero channel accepted I/O")
		}
		if _, err := v.Receive(context.Background()); err == nil {
			t.Fatal("zero channel accepted a receive")
		}
		if err := v.Close(); err != nil {
			t.Fatal("zero Close not idempotent")
		}
	}
}

type callbackDeadlineConn struct {
	net.Conn
	entered, resume chan struct{}
	once            sync.Once
	calls           int
}

func (c *callbackDeadlineConn) SetWriteDeadline(v time.Time) error {
	if !v.IsZero() {
		c.calls++
		if c.calls > 1 {
			c.once.Do(func() { close(c.entered) })
			<-c.resume
		}
	}
	return c.Conn.SetWriteDeadline(v)
}

func TestChannelJoinsCancellationCallbackBeforeOperationReturns(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	observed := &observedConn{Conn: a, read: make(chan struct{}), write: make(chan struct{})}
	raw := &callbackDeadlineConn{Conn: observed, entered: make(chan struct{}), resume: make(chan struct{})}
	var unblock sync.Once
	t.Cleanup(func() { unblock.Do(func() { close(raw.resume) }) })
	c := testChannel(t, raw)
	ctx := testContext(t)
	op, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Send(op, []byte("synthetic")) }()
	waitTest(t, ctx, observed.write)
	cancel()
	waitTest(t, ctx, raw.entered)

	_ = c.Close()
	select {
	case <-done:
		t.Fatal("operation returned with a stale deadline callback still running")
	default:
	}
	unblock.Do(func() { close(raw.resume) })
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("joined cancellation returned an incorrect error")
		}
	case <-ctx.Done():
		t.Fatal("operation did not finish after its callback completed")
	}
}

func TestChannelCheckIsLocalStateNotRemoteLiveness(t *testing.T) {
	a, b := net.Pipe()
	c := testChannel(t, a)
	_ = b.Close()
	ctx := testContext(t)
	if err := c.Check(ctx); err != nil {
		t.Fatal("Check unexpectedly performed remote I/O")
	}
	if _, err := c.Receive(ctx); !errors.Is(err, ErrIO) || !errors.Is(c.Check(ctx), ErrIO) {
		t.Fatal("actual remote I/O failure did not close local state")
	}
}
