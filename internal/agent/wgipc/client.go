package wgipc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"time"

	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/localipc"
)

var errIncompleteLoginSet = errors.New("incomplete protocol login set")

type Client struct{ state *clientState }
type clientState struct {
	mu          sync.Mutex
	send        sync.Mutex
	control     sync.Mutex
	ch          *localipc.Channel
	node, nonce string
	seq         uint64
	epoch       uint64
	lastAck     time.Time
	pending     map[string]chan frame
	closed      bool
	done        chan struct{}
}

func NewClient(ctx context.Context, ch *localipc.Channel, expectedNode string) (*Client, error) {
	if ctx == nil || ch == nil || !command.ValidID(expectedNode) {
		return nil, wireguardexec.ErrInvalid
	}
	peer, err := ch.Peer(ctx)
	if err != nil || peer.UID() != 0 {
		return nil, wireguardexec.ErrDenied
	}
	raw, err := ch.Receive(ctx)
	if err != nil {
		clear(raw)
		return nil, ErrUnavailable
	}
	f, err := decode(raw)
	clear(raw)
	defer f.clear()
	if err != nil || f.Kind != "hello" || f.Node != expectedNode || f.Epoch == 0 || !equalShape(f, frame{Version: 2, Kind: "hello", ID: f.ID, Nonce: f.Nonce, Node: expectedNode, Epoch: f.Epoch}) {
		return nil, ErrProtocol
	}
	s := &clientState{ch: ch, node: expectedNode, nonce: f.Nonce, epoch: f.Epoch, pending: make(map[string]chan frame, maxCalls), done: make(chan struct{})}
	c := &Client{state: s}
	go c.read()
	return c, nil
}
func (c *Client) AuthenticatedNode() string {
	if c == nil || c.state == nil {
		return ""
	}
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if c.state.closed {
		return ""
	}
	return c.state.node
}
func (c *Client) Close() error {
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
	close(s.done)
	s.mu.Unlock()
	return s.ch.Close()
}
func (c *Client) read() {
	s := c.state
	defer c.Close()
	for {
		raw, err := s.ch.Receive(context.Background())
		if err != nil {
			clear(raw)
			return
		}
		f, err := decode(raw)
		clear(raw)
		if err != nil || f.Kind != "reply" || f.Nonce != s.nonce || f.Code == "" {
			f.clear()
			return
		}
		if !equalShape(f, acceptedReply(f)) || responseError(f.Code) == ErrProtocol {
			f.clear()
			return
		}
		s.mu.Lock()
		wait := s.pending[f.ID]
		s.mu.Unlock()
		if wait != nil {
			select {
			case wait <- f:
			default:
			}
		}
	}
}
func acceptedReply(f frame) frame {
	base := frame{Version: 2, Kind: "reply", ID: f.ID, Nonce: f.Nonce, Code: f.Code, Receipt: f.Receipt, Counters: f.Counters, Frames: f.Frames, FirstUses: f.FirstUses, EpochLosses: f.EpochLosses, Digests: f.Digests, Fences: f.Fences, OpenVPNSessions: f.OpenVPNSessions, OpenVPNUsage: f.OpenVPNUsage, L2TPUsage: f.L2TPUsage, OcservUsage: f.OcservUsage, Done: f.Done, Failed: f.Failed, Highwaters: f.Highwaters}

	if f.Body != "" && replyAllowsBody(f) {
		base.Body = f.Body
	}
	return base
}

func (c *Client) Backup(ctx context.Context, body string) error {
	reply, err := c.call(ctx, frame{Kind: "backup", Body: body})
	if err != nil {
		return err
	}
	defer reply.clear()
	if reply.Code != "ok" {
		return ErrProtocol
	}
	return nil
}

func (c *Client) Listener(ctx context.Context, name string, port, udp int, body string) (string, error) {
	reply, err := c.call(ctx, frame{Kind: "listener", Listener: name, Limit: port, UDP: udp, Body: body})
	if err != nil {
		return "", err
	}
	defer reply.clear()
	if reply.Code == "busy" {
		return "", ErrPortBusy
	}
	if reply.Code == "reserved" {
		return "", ErrPortReserved
	}
	if reply.Code != "ok" {
		return "", ErrProtocol
	}
	return reply.Body, nil
}

func (c *Client) call(ctx context.Context, f frame) (frame, error) {
	if c == nil || c.state == nil || ctx == nil {
		return frame{}, wireguardexec.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return frame{}, err
	}
	s := c.state
	id, err := newID()
	if err != nil {
		return frame{}, err
	}
	f.Version = 2
	f.ID = id
	f.Nonce = s.nonce
	b, err := encode(f)
	if err != nil {
		return frame{}, err
	}
	defer clear(b)
	wait := make(chan frame, 1)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return frame{}, ErrUnavailable
	}
	if len(s.pending) >= maxCalls {
		s.mu.Unlock()
		return frame{}, wireguardexec.ErrBusy
	}

	control := f.Kind == "heartbeat" || f.Kind == "ping"
	if !control && (len(s.pending) >= 60 || (f.Kind == "apply" || f.Kind == "apply_recovery" || f.Kind == "apply_restore") && f.Command != nil && f.Command.Operation == "ensure" && len(s.pending) >= 48) {
		s.mu.Unlock()
		return frame{}, wireguardexec.ErrBusy
	}
	s.pending[id] = wait
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.pending, id); s.mu.Unlock() }()

	if err = lockSend(ctx, &s.send); err != nil {
		return frame{}, frameNotWritten(err)
	}
	err = s.ch.Send(ctx, b)
	s.send.Unlock()
	if err != nil {
		if s.ch.Check(context.Background()) == nil {
			if ctx.Err() != nil {
				return frame{}, frameNotWritten(ctx.Err())
			}
			return frame{}, err
		}
		_ = c.Close()
		return frame{}, ErrUnavailable
	}
	select {
	case r := <-wait:
		s.mu.Lock()
		if !s.closed && !s.lastAck.IsZero() {
			s.lastAck = time.Now()
		}
		s.mu.Unlock()
		return r, responseError(r.Code)
	case <-ctx.Done():
		return frame{}, ctx.Err()
	case <-s.done:
		return frame{}, ErrUnavailable
	}
}

var errNotWritten = errors.New("wgipc: frame was not written")

func frameNotWritten(err error) error {
	return fmt.Errorf("%w: %w", errNotWritten, err)
}

func lockSend(ctx context.Context, mu *sync.Mutex) error {
	for {
		if mu.TryLock() {
			return nil
		}
		timer := time.NewTimer(5 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
func (c *Client) controlCall(ctx context.Context, f frame) error {
	if c == nil || c.state == nil || ctx == nil {
		return wireguardexec.ErrInvalid
	}
	short, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ctx = short
	s := c.state
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.control.TryLock() {
		return wireguardexec.ErrBusy
	}
	defer s.control.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.send.TryLock() {
		return wireguardexec.ErrBusy
	}
	s.send.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.seq == math.MaxUint64 {
		_ = c.Close()
		return wireguardexec.ErrDenied
	}
	s.seq++
	f.Sequence = s.seq
	r, err := c.call(ctx, f)
	if err == nil && (r.Receipt != nil || r.Counters != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0) {
		err = ErrProtocol
	}

	if errors.Is(err, errNotWritten) {
		s.seq--
		return wireguardexec.ErrBusy
	}
	if (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) && s.ch != nil && s.ch.Check(context.Background()) == nil && !s.closed {
		return wireguardexec.ErrBusy
	}
	if err != nil {
		_ = c.Close()
	}
	return err
}

type LocalSessionIdentity struct {
	owner       *clientState
	node, nonce string
	epoch       uint64
}

func (LocalSessionIdentity) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "wgipc.LocalSessionIdentity[redacted]")
}
func (LocalSessionIdentity) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }
func (v LocalSessionIdentity) NodeID() string             { return v.node }
func (v LocalSessionIdentity) ID() string                 { return v.nonce }
func (v LocalSessionIdentity) Epoch() uint64              { return v.epoch }
func (c *Client) Session(ctx context.Context) (LocalSessionIdentity, error) {
	if c == nil || c.state == nil || ctx == nil {
		return LocalSessionIdentity{}, wireguardexec.ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return LocalSessionIdentity{}, e
	}
	s := c.state
	s.mu.Lock()
	defer s.mu.Unlock()
	age := time.Since(s.lastAck)
	if s.closed || s.ch == nil || !command.ValidID(s.node) || !command.ValidID(s.nonce) || s.epoch == 0 || s.lastAck.IsZero() || age < 0 || age >= 5*time.Second || s.ch.Check(ctx) != nil {
		return LocalSessionIdentity{}, wireguardexec.ErrDenied
	}
	return LocalSessionIdentity{s, s.node, s.nonce, s.epoch}, nil
}
func (c *Client) CheckSession(ctx context.Context, id LocalSessionIdentity) error {
	now, e := c.Session(ctx)
	if e != nil {
		return e
	}
	if id != now {
		return wireguardexec.ErrDenied
	}
	return nil
}
func (c *Client) Heartbeat(ctx context.Context, epoch uint64) error {
	sent := time.Now()
	e := c.controlCall(ctx, frame{Kind: "heartbeat", Epoch: epoch})
	if e == nil {
		c.state.mu.Lock()
		if !c.state.closed {
			c.state.lastAck = sent
		}
		c.state.mu.Unlock()
	}
	return e
}
func (c *Client) RunControl(ctx context.Context) error {
	if c == nil || c.state == nil || ctx == nil {
		return wireguardexec.ErrInvalid
	}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		if e := c.Heartbeat(ctx, c.state.epoch); e != nil && !errors.Is(e, wireguardexec.ErrBusy) {
			return e
		}
		select {
		case <-ctx.Done():
			_ = c.Close()
			return ctx.Err()
		case <-c.state.done:
			return ErrUnavailable
		case <-tick.C:
		}
	}
}
func (c *Client) ApplyAccounted(ctx context.Context, cmd command.Command, binding journal.CounterBinding, psk [32]byte) (journal.Receipt, error) {
	defer clear(psk[:])
	return c.applyAccounted(ctx, "apply", cmd, binding, psk)
}

func (c *Client) ApplyAccountedRecovery(ctx context.Context, cmd command.Command, binding journal.CounterBinding, psk [32]byte) (journal.Receipt, error) {
	defer clear(psk[:])
	if cmd.Operation != "ensure" || cmd.Generation != 1 || cmd.Revision != 1 {
		return journal.Receipt{}, wireguardexec.ErrInvalid
	}
	return c.applyAccounted(ctx, "apply_recovery", cmd, binding, psk)
}

func (c *Client) ApplyAccountedRestore(ctx context.Context, cmd command.Command, binding journal.CounterBinding, psk [32]byte) (journal.Receipt, error) {
	defer clear(psk[:])
	if cmd.Operation != "ensure" {
		return journal.Receipt{}, wireguardexec.ErrInvalid
	}
	return c.applyAccounted(ctx, "apply_restore", cmd, binding, psk)
}

func (c *Client) StageEnsure(ctx context.Context, batch string, cmd command.Command, binding journal.CounterBinding, psk [32]byte) error {
	defer clear(psk[:])
	if c == nil || !command.ValidID(batch) || cmd.Operation != "ensure" || cmd.NodeID != c.AuthenticatedNode() {
		return wireguardexec.ErrInvalid
	}
	material := append([]byte(nil), psk[:]...)
	clear(psk[:])
	defer clear(material)
	r, err := c.call(ctx, frame{Kind: "stage_ensure", Batch: batch, Command: &cmd, Binding: &binding, PSK: material})
	if err != nil {
		return err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Done) != 0 || len(r.Failed) != 0 || len(r.Frames) != 0 {
		return ErrProtocol
	}
	return nil
}

func (c *Client) CommitEnsures(ctx context.Context, batch string) ([]string, []string, error) {
	return c.commit(ctx, "commit_ensures", batch)
}

func (c *Client) CommitRestores(ctx context.Context, batch string) ([]string, []string, error) {
	return c.commit(ctx, "commit_restores", batch)
}

func (c *Client) commit(ctx context.Context, kind, batch string) ([]string, []string, error) {
	if c == nil || !command.ValidID(batch) {
		return nil, nil, wireguardexec.ErrInvalid
	}
	r, err := c.call(ctx, frame{Kind: kind, Batch: batch})
	if err != nil {
		return nil, nil, err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 {
		return nil, nil, ErrProtocol
	}
	return append([]string(nil), r.Done...), append([]string(nil), r.Failed...), nil
}

func (c *Client) applyAccounted(ctx context.Context, kind string, cmd command.Command, binding journal.CounterBinding, psk [32]byte) (journal.Receipt, error) {
	defer clear(psk[:])
	if cmd.NodeID != c.AuthenticatedNode() {
		return journal.Receipt{}, wireguardexec.ErrDenied
	}
	var material []byte
	if cmd.Operation == "ensure" {
		material = append([]byte(nil), psk[:]...)
	}
	clear(psk[:])
	defer clear(material)
	r, err := c.call(ctx, frame{Kind: kind, Command: &cmd, Binding: &binding, PSK: material})
	if err != nil {
		return journal.Receipt{}, err
	}
	if r.Receipt == nil || r.Counters != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0 {
		return journal.Receipt{}, ErrProtocol
	}
	return *r.Receipt, nil
}
func (c *Client) SampleCounters(ctx context.Context, id string) (wireguardexec.CounterResult, error) {
	r, err := c.call(ctx, frame{Kind: "counters", Interface: id})
	if err != nil {
		return wireguardexec.CounterResult{}, err
	}
	if r.Counters == nil || r.Receipt != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0 {
		return wireguardexec.CounterResult{}, ErrProtocol
	}
	return *r.Counters, nil
}

func (c *Client) PendingCounterBatch(ctx context.Context, limit int) ([]journal.CounterFrame, error) {
	if limit < 1 || limit > 128 {
		return nil, wireguardexec.ErrInvalid
	}
	r, err := c.call(ctx, frame{Kind: "pending", Limit: limit})
	if err != nil {
		return nil, err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Frames) > limit || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0 {
		return nil, ErrProtocol
	}
	return r.Frames, nil
}
func (c *Client) AcknowledgeCounterBatch(ctx context.Context, samples []accounting.Sample) error {
	if len(samples) < 1 || len(samples) > 128 {
		return wireguardexec.ErrInvalid
	}
	r, err := c.call(ctx, frame{Kind: "ack", Samples: samples})
	if err != nil {
		return err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0 {
		return ErrProtocol
	}
	return nil
}

func (c *Client) PendingFirstUseBatch(ctx context.Context, limit int) ([]wgpolicy.FirstUseEvidence, error) {
	if limit < 1 || limit > wgpolicy.MaxFirstUseBatch {
		return nil, wireguardexec.ErrInvalid
	}
	r, err := c.call(ctx, frame{Kind: "first_pending", Limit: limit})
	if err != nil {
		return nil, err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Frames) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0 || len(r.FirstUses) > limit || len(r.EpochLosses) != 0 {
		return nil, ErrProtocol
	}
	seen := make(map[[32]byte]bool, len(r.FirstUses))
	for _, e := range r.FirstUses {
		_, digest, err := wgpolicy.CanonicalFirstUse(e)
		if err != nil || e.NodeID != c.AuthenticatedNode() || seen[digest] {
			return nil, ErrProtocol
		}
		seen[digest] = true
	}
	return r.FirstUses, nil
}

func (c *Client) AcknowledgeFirstUseBatch(ctx context.Context, digests [][32]byte) error {
	if len(digests) < 1 || len(digests) > wgpolicy.MaxFirstUseBatch {
		return wireguardexec.ErrInvalid
	}
	seen := make(map[[32]byte]bool, len(digests))
	for _, d := range digests {
		if d == ([32]byte{}) || seen[d] {
			return wireguardexec.ErrInvalid
		}
		seen[d] = true
	}
	r, err := c.call(ctx, frame{Kind: "first_ack", Digests: append([][32]byte(nil), digests...)})
	if err != nil {
		return err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0 {
		return ErrProtocol
	}
	return nil
}

func (c *Client) PendingNativeEpochLossBatch(ctx context.Context, limit int) ([]wgepoch.EpochLoss, error) {
	if limit < 1 || limit > wgepoch.MaxLossBatch {
		return nil, wireguardexec.ErrInvalid
	}
	r, err := c.call(ctx, frame{Kind: "epoch_pending", Limit: limit})
	if err != nil {
		return nil, err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0 || len(r.EpochLosses) > limit {
		return nil, ErrProtocol
	}
	seen := make(map[[32]byte]bool, len(r.EpochLosses))
	for _, e := range r.EpochLosses {
		_, digest, err := wgepoch.CanonicalLoss(e)
		if err != nil || e.OldEpoch.NodeID != c.AuthenticatedNode() || seen[digest] {
			return nil, ErrProtocol
		}
		seen[digest] = true
	}
	return r.EpochLosses, nil
}

func (c *Client) AcknowledgeNativeEpochLossBatch(ctx context.Context, digests [][32]byte) error {
	if len(digests) < 1 || len(digests) > wgepoch.MaxLossBatch {
		return wireguardexec.ErrInvalid
	}
	seen := make(map[[32]byte]bool, len(digests))
	for _, d := range digests {
		if d == ([32]byte{}) || seen[d] {
			return wireguardexec.ErrInvalid
		}
		seen[d] = true
	}
	r, err := c.call(ctx, frame{Kind: "epoch_ack", Digests: append([][32]byte(nil), digests...)})
	if err != nil {
		return err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0 {
		return ErrProtocol
	}
	return nil
}

func (c *Client) OpenBillingPeriod(ctx context.Context, user, period string) ([]journal.BillingFence, error) {
	if !command.ValidID(user) || !command.ValidID(period) {
		return nil, wireguardexec.ErrInvalid
	}
	r, err := c.call(ctx, frame{Kind: "billing_open", User: user, Period: period})
	if err != nil {
		return nil, err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.OpenVPN) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0 {
		return nil, ErrProtocol
	}
	seen := make(map[string]bool, len(r.Fences))
	for _, fence := range r.Fences {
		if !command.ValidID(fence.Lifetime) || fence.Sequence < 1 || fence.UploadBytes < 0 || fence.DownloadBytes < 0 || seen[fence.Lifetime] {
			return nil, ErrProtocol
		}
		seen[fence.Lifetime] = true
	}
	return append([]journal.BillingFence(nil), r.Fences...), nil
}

func (c *Client) EnforceOpenVPN(ctx context.Context, limits []OpenVPNLimit) error {
	return c.enforceOpenVPN(ctx, limits, false)
}

func (c *Client) EnforceOpenVPNPartial(ctx context.Context, limits []OpenVPNLimit) error {
	return c.enforceOpenVPN(ctx, limits, true)
}

func (c *Client) enforceOpenVPN(ctx context.Context, limits []OpenVPNLimit, partial bool) error {
	if validOpenVPNLimits(limits) != nil {
		return wireguardexec.ErrInvalid
	}
	r, err := c.call(ctx, frame{Kind: "openvpn_limit", OpenVPN: append([]OpenVPNLimit(nil), limits...), Partial: partial})
	if err != nil {
		return err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0 || len(r.OpenVPN) != 0 || len(r.Ocserv) != 0 || len(r.L2TP) != 0 || r.OpenVPNTrust != nil || r.OcservTrust != nil || r.L2TPTrust != nil {
		return ErrProtocol
	}
	return nil
}

func (c *Client) OcservUsage(ctx context.Context) ([]OcservUsage, error) {
	r, err := c.call(ctx, frame{Kind: "ocserv_usage"})
	if err != nil {
		return nil, err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0 || len(r.OpenVPN) != 0 || len(r.Ocserv) != 0 || len(r.L2TP) != 0 || len(r.L2TPUsage) != 0 || r.OpenVPNTrust != nil || r.OcservTrust != nil || r.L2TPTrust != nil || validOcservUsage(r.OcservUsage) != nil {
		return nil, ErrProtocol
	}
	return append([]OcservUsage(nil), r.OcservUsage...), nil
}

func (c *Client) EnforceOcserv(ctx context.Context, limits []OcservLimit) error {
	return c.enforceOcserv(ctx, limits, false)
}

func (c *Client) EnforceOcservPartial(ctx context.Context, limits []OcservLimit) error {
	return c.enforceOcserv(ctx, limits, true)
}

func (c *Client) enforceOcserv(ctx context.Context, limits []OcservLimit, partial bool) error {
	if validOcservLimits(limits) != nil {
		return wireguardexec.ErrInvalid
	}
	r, err := c.call(ctx, frame{Kind: "ocserv_limit", Ocserv: append([]OcservLimit(nil), limits...), Partial: partial})
	if err != nil {
		return err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0 || len(r.OpenVPN) != 0 || len(r.Ocserv) != 0 || len(r.L2TP) != 0 || r.OpenVPNTrust != nil || r.OcservTrust != nil || r.L2TPTrust != nil {
		return ErrProtocol
	}
	return nil
}

func (c *Client) EnforceL2TP(ctx context.Context, limits []L2TPLimit) ([]L2TPUsage, error) {
	if validL2TPLimits(limits) != nil {
		return nil, wireguardexec.ErrInvalid
	}
	r, err := c.call(ctx, frame{Kind: "l2tp_limit", L2TP: append([]L2TPLimit(nil), limits...)})
	if err != nil {
		return nil, err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0 || len(r.OpenVPN) != 0 || len(r.Ocserv) != 0 || len(r.L2TP) != 0 || r.OpenVPNTrust != nil || r.OcservTrust != nil || r.L2TPTrust != nil || validL2TPUsage(r.L2TPUsage) != nil {
		return nil, ErrProtocol
	}
	return append([]L2TPUsage(nil), r.L2TPUsage...), nil
}

func (c *Client) ApplyOcservTrust(ctx context.Context, trust OcservTrust) error {
	requested := len(trust.Logins)
	trust.Logins = keepOcservLogins(append([]OcservLogin(nil), trust.Logins...))
	partial := requested != len(trust.Logins)
	if partial && len(trust.Logins) == 0 {
		return errIncompleteLoginSet
	}
	if validOcservTrust(&trust) != nil {
		return wireguardexec.ErrInvalid
	}
	if len(trust.Logins) == 0 {
		trust.Logins = nil
	}
	r, err := c.call(ctx, frame{Kind: "ocserv_trust", OcservTrust: &trust})
	if err != nil {
		return err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0 || len(r.OpenVPN) != 0 || len(r.Ocserv) != 0 || len(r.L2TP) != 0 || r.OpenVPNTrust != nil || r.OcservTrust != nil || r.L2TPTrust != nil {
		return ErrProtocol
	}
	if partial {
		return errIncompleteLoginSet
	}
	return nil
}

func (c *Client) ApplyL2TPTrust(ctx context.Context, trust L2TPTrust) error {
	requested := len(trust.Logins)
	trust.Logins = keepL2TPLogins(append([]L2TPLogin(nil), trust.Logins...))
	partial := requested != len(trust.Logins)
	if partial && len(trust.Logins) == 0 {
		return errIncompleteLoginSet
	}
	if validL2TPTrust(&trust) != nil {
		return wireguardexec.ErrInvalid
	}
	if len(trust.Logins) == 0 {
		trust.Logins = nil
	}
	r, err := c.call(ctx, frame{Kind: "l2tp_trust", L2TPTrust: &trust})
	if err != nil {
		return err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0 || len(r.OpenVPN) != 0 || len(r.Ocserv) != 0 || len(r.L2TP) != 0 || r.OpenVPNTrust != nil || r.OcservTrust != nil || r.L2TPTrust != nil {
		return ErrProtocol
	}
	if partial {
		return errIncompleteLoginSet
	}
	return nil
}

func (c *Client) ApplyOpenVPNTrust(ctx context.Context, trust OpenVPNTrust) error {
	requested := len(trust.Logins)
	trust.Logins = keepOpenVPNLogins(append([]OpenVPNLogin(nil), trust.Logins...))
	partial := requested != len(trust.Logins)
	if partial && len(trust.Logins) == 0 {
		return errIncompleteLoginSet
	}
	if validOpenVPNTrust(&trust) != nil {
		return wireguardexec.ErrInvalid
	}
	if len(trust.Logins) == 0 {
		trust.Logins = nil
	}
	r, err := c.call(ctx, frame{Kind: "openvpn_trust", OpenVPNTrust: &trust})
	if err != nil {
		return err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0 || len(r.OpenVPN) != 0 || len(r.L2TP) != 0 || r.OpenVPNTrust != nil || r.OcservTrust != nil || r.L2TPTrust != nil {
		return ErrProtocol
	}
	if partial {
		return errIncompleteLoginSet
	}
	return nil
}

func (c *Client) OpenVPNSessions(ctx context.Context) ([]OpenVPNSession, []OpenVPNUsage, error) {
	r, err := c.call(ctx, frame{Kind: "openvpn_sessions"})
	if err != nil {
		return nil, nil, err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPN) != 0 || len(r.L2TP) != 0 || r.OpenVPNTrust != nil || r.OcservTrust != nil || r.L2TPTrust != nil || validOpenVPNSessions(r.OpenVPNSessions) != nil || validOpenVPNUsage(r.OpenVPNUsage) != nil {
		return nil, nil, ErrProtocol
	}
	return append([]OpenVPNSession(nil), r.OpenVPNSessions...), append([]OpenVPNUsage(nil), r.OpenVPNUsage...), nil
}

func (c *Client) Highwaters(ctx context.Context) ([]journal.Highwater, error) {
	r, err := c.call(ctx, frame{Kind: "highwater"})
	if err != nil {
		return nil, err
	}
	if r.Receipt != nil || r.Counters != nil || len(r.Frames) != 0 || len(r.FirstUses) != 0 || len(r.EpochLosses) != 0 || len(r.Digests) != 0 || len(r.Fences) != 0 || len(r.OpenVPNSessions) != 0 || len(r.OpenVPNUsage) != 0 || len(r.L2TPUsage) != 0 || len(r.OcservUsage) != 0 || len(r.Highwaters) > maxListed {
		return nil, ErrProtocol
	}
	seen := make(map[string]bool, len(r.Highwaters))
	for _, h := range r.Highwaters {
		if !command.ValidID(h.ResourceID) || !command.ValidID(h.CommandID) || seen[h.ResourceID] || h.Generation < 1 || h.Revision < 1 || h.PolicyRevision < 0 {
			return nil, ErrProtocol
		}
		seen[h.ResourceID] = true
	}
	return append([]journal.Highwater(nil), r.Highwaters...), nil
}
