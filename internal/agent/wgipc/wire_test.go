package wgipc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"apadana.local/apadana/internal/agent/wireguardexec"
)

const fixtureID = "11111111-1111-4111-8111-111111111111"

func TestListenerReplyKeepsTheFileBody(t *testing.T) {
	body := "port 41194\nkeepalive 10 30\n"
	got := frame{Version: 2, Kind: "reply", ID: fixtureID, Nonce: fixtureID, Code: "ok", Body: body}
	base := frame{Version: 2, Kind: "reply", ID: fixtureID, Nonce: fixtureID, Code: "ok"}
	if equalShape(got, base) || !replyAllowsBody(got) {
		t.Fatal("plain file reply")
	}
	base.Body = body
	if !equalShape(got, base) {
		t.Fatal("listener reply dropped the file")
	}
	got.Counters = &wireguardexec.CounterResult{}
	if replyAllowsBody(got) {
		t.Fatal("counter reply accepted a file body")
	}
}

func TestWireCanonicalClosedFrame(t *testing.T) {
	f := frame{Version: 2, Kind: "ping", ID: fixtureID, Nonce: fixtureID}
	b, err := encode(f)
	if err != nil {
		t.Fatal("encode")
	}
	got, err := decode(b)
	if err != nil || !equalShape(got, f) {
		t.Fatal("roundtrip")
	}
	for name, raw := range map[string][]byte{
		"unknown":    []byte(strings.TrimSuffix(string(b), "}") + `,"extra":1}`),
		"duplicate":  []byte(strings.TrimSuffix(string(b), "}") + `,"v":1}`),
		"whitespace": append([]byte(" "), b...),
		"trailing":   append(append([]byte(nil), b...), []byte("{}")...),
		"oversize":   bytes.Repeat([]byte(" "), maxFrame+1),
		"null":       []byte("null"), "empty": nil,
		"wrong-version": bytes.Replace(b, []byte(`"v":2`), []byte(`"v":1`), 1),
		"invalid-uuid":  bytes.Replace(b, []byte(fixtureID), []byte(strings.ToUpper("abcdefab-1111-4111-8111-111111111111")), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decode(raw); !errors.Is(err, ErrProtocol) {
				t.Fatal("noncanonical/unknown frame accepted")
			}
		})
	}
	if equalShape(frame{Version: 2, Kind: "ping", ID: fixtureID, Nonce: fixtureID, Epoch: 1}, f) {
		t.Fatal("unrelated field accepted")
	}
}

func TestClientControlAdmissionFailFastPreservesSequence(t *testing.T) {
	s := &clientState{done: make(chan struct{}), pending: make(map[string]chan frame), seq: 7}
	c := &Client{state: s}
	s.control.Lock()
	defer s.control.Unlock()
	var wg sync.WaitGroup
	errs := make(chan error, 128)
	for range 128 {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- c.Heartbeat(context.Background(), 1) }()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("control admission blocked outside bounded lane")
	}
	close(errs)
	for err := range errs {
		if err != wireguardexec.ErrBusy {
			t.Fatal("busy control changed error")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.Heartbeat(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled control waited or consumed sequence")
	}
	if s.seq != 7 || s.closed || len(s.pending) != 0 {
		t.Fatal("rejected admission consumed sequence or closed connection")
	}
}

func TestCommitReplyKeepsDoneAndFailed(t *testing.T) {
	f := frame{Version: 2, Kind: "reply", ID: fixtureID, Nonce: fixtureID, Code: "ok", Done: []string{fixtureID}, Failed: []string{fixtureID}}
	if !equalShape(f, acceptedReply(f)) || responseError(f.Code) == ErrProtocol {
		t.Fatal("grouped commit reply was rejected")
	}
}

func TestHeartbeatBusySendDoesNotClose(t *testing.T) {
	s := &clientState{done: make(chan struct{}), pending: make(map[string]chan frame), seq: 4}
	c := &Client{state: s}
	s.send.Lock()
	defer s.send.Unlock()
	if err := c.Heartbeat(context.Background(), 1); err != wireguardexec.ErrBusy {
		t.Fatal("busy send")
	}
	if s.seq != 4 || s.closed || len(s.pending) != 0 {
		t.Fatal("busy send consumed sequence or closed connection")
	}
}
func TestWireSensitiveFormattingAndClear(t *testing.T) {
	key := []byte("SYNTHETIC-ONLY-SECRET")
	f := frame{Version: 2, Kind: "apply", ID: fixtureID, Nonce: fixtureID, PSK: append([]byte(nil), key...)}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if text := fmt.Sprintf(format, f); strings.Contains(text, "SYNTHETIC") {
			t.Fatal("format leaked")
		}
	}
	p := f.PSK
	f.clear()
	if !bytes.Equal(p, make([]byte, len(p))) {
		t.Fatal("sensitive frame buffers not cleared")
	}
}
func TestWireFixedErrorMapping(t *testing.T) {
	for _, err := range []error{nil, wireguardexec.ErrBusy, wireguardexec.ErrDenied, wireguardexec.ErrInvalid, wireguardexec.ErrSecret, wireguardexec.ErrStorage, wireguardexec.ErrForeign, wireguardexec.ErrNative} {
		if got := responseError(errorCode(err)); got != err {
			t.Fatal("error contract")
		}
	}
	if errorCode(errors.New("synthetic SQL secret")) != "unavailable" || responseError("synthetic arbitrary server detail") != ErrProtocol {
		t.Fatal("arbitrary details exposed")
	}
}
func TestClientZeroInvalidAndClose(t *testing.T) {
	var c *Client
	if c.Close() != nil || c.AuthenticatedNode() != "" {
		t.Fatal("zero handle")
	}
	if _, err := NewClient(context.Background(), nil, fixtureID); err != wireguardexec.ErrInvalid {
		t.Fatal("nil channel accepted")
	}
	if err := c.Heartbeat(context.Background(), 1); err != wireguardexec.ErrInvalid {
		t.Fatal("zero client heartbeat")
	}
	if _, err := c.PendingCounterBatch(context.Background(), 129); err != wireguardexec.ErrInvalid {
		t.Fatal("unbounded frame count")
	}
	if _, err := c.call(nil, frame{}); err != wireguardexec.ErrInvalid {
		t.Fatal("nil context")
	}
}

func TestClientOperationalIdentityHasNoPublicGrant(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]*Client{"nil": nil, "zero": {}, "partial": {state: &clientState{node: fixtureID, nonce: fixtureID, epoch: 1, lastAck: time.Now()}}} {
		t.Run(name, func(t *testing.T) {
			if id, e := c.Session(ctx); id != (LocalSessionIdentity{}) || e == nil {
				t.Fatal("zero or unauthenticated client created session")
			}
			if c.CheckSession(ctx, LocalSessionIdentity{}) == nil {
				t.Fatal("zero identity admitted")
			}
		})
	}
	id := LocalSessionIdentity{node: "PRIVATE", nonce: "PRIVATE", epoch: 1}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if strings.Contains(fmt.Sprintf(verb, id), "PRIVATE") {
			t.Fatal("opaque identity formatting")
		}
	}
	raw, e := json.Marshal(id)
	if e != nil || string(raw) != `"[redacted]"` {
		t.Fatal("opaque identity JSON")
	}
}

func TestBillingOpenFrameRejectsExtraFields(t *testing.T) {
	id := fixtureID
	f := frame{Version: 2, Kind: "billing_open", ID: id, Nonce: id, User: "33333333-3333-4333-8333-333333333333", Period: "55555555-5555-4555-8555-555555555555"}
	b, err := encode(f)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decode(b)
	if err != nil || !equalShape(got, f) {
		t.Fatal("billing open roundtrip", err)
	}
	extra := f
	extra.Limit = 1
	if equalShape(f, extra) {
		t.Fatal("billing open accepted an unrelated field")
	}
}
