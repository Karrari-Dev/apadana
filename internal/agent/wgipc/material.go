package wgipc

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync"
	"time"

	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/protocols/wireguard"
)

const materialCapacity = 1024
const materialLifetime = 30 * time.Second

type MaterialStore struct{ state *materialState }
type materialState struct {
	mu      sync.Mutex
	nodeID  string
	entries map[[32]byte]*materialEntry
	closed  bool
}
type materialEntry struct {
	commandID, nodeID, resourceID  string
	generation, credentialRevision int64
	ref                            wireguard.SecretRef
	digest                         [32]byte
	psk                            [32]byte
	expires                        time.Time
	cancelled                      <-chan struct{}
	timer                          *time.Timer
}

var _ wireguardexec.Secrets = (*MaterialStore)(nil)

func (MaterialStore) String() string                   { return "wgipc.MaterialStore[redacted]" }
func (MaterialStore) GoString() string                 { return "wgipc.MaterialStore[redacted]" }
func (s MaterialStore) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, s.String()) }
func (MaterialStore) MarshalJSON() ([]byte, error)     { return []byte(`"[redacted]"`), nil }

func NewMaterialStore(nodeID string) (*MaterialStore, error) {
	if !command.ValidID(nodeID) {
		return nil, wireguardexec.ErrInvalid
	}
	return &MaterialStore{state: &materialState{nodeID: nodeID, entries: make(map[[32]byte]*materialEntry, materialCapacity)}}, nil
}

func materialCommand(c command.Command, nodeID string) (wireguard.DecodedCommand, bool) {
	d, err := wireguard.DecodePeerCommand(c)
	return d, err == nil && d.Envelope.NodeID == nodeID && d.Envelope.Operation == "ensure" && d.Peer.PresharedKeyRef != nil && bytes.Equal(c.Payload, d.Envelope.Payload)
}
func (e *materialEntry) expired(now time.Time) bool {
	if !now.Before(e.expires) {
		return true
	}
	select {
	case <-e.cancelled:
		return true
	default:
		return false
	}
}
func (s *materialState) eraseLocked(digest [32]byte, entry *materialEntry) {
	if s.entries[digest] != entry {
		return
	}
	if entry.timer != nil {
		entry.timer.Stop()
	}
	clear(entry.psk[:])
	delete(s.entries, digest)
}
func (s *materialState) reapLocked(now time.Time) {

	for digest, entry := range s.entries {
		if entry.expired(now) {
			s.eraseLocked(digest, entry)
		}
	}
}

func (s *MaterialStore) Put(ctx context.Context, c command.Command, psk [32]byte) (func(), error) {
	defer clear(psk[:])
	if s == nil || s.state == nil {
		return nil, wireguardexec.ErrClosed
	}
	if ctx == nil {
		return nil, wireguardexec.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	state := s.state
	d, valid := materialCommand(c, state.nodeID)
	if !valid || psk == ([32]byte{}) {
		return nil, wireguardexec.ErrInvalid
	}
	digest := d.Digest
	now := time.Now()
	expires := now.Add(materialLifetime)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(expires) {

		expires = now.Add(deadline.Sub(now))
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed {
		return nil, wireguardexec.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now = time.Now()
	if !now.Before(expires) {
		return nil, context.DeadlineExceeded
	}
	state.reapLocked(now)
	if state.entries[digest] != nil {
		return nil, wireguardexec.ErrBusy
	}
	for _, entry := range state.entries {
		if entry.commandID == d.Envelope.ID {
			return nil, wireguardexec.ErrBusy
		}
	}
	if len(state.entries) >= materialCapacity {
		return nil, wireguardexec.ErrBusy
	}
	entry := &materialEntry{commandID: d.Envelope.ID, nodeID: d.Envelope.NodeID, resourceID: d.Envelope.ResourceID, generation: d.Envelope.Generation, credentialRevision: d.Peer.CredentialRevision, ref: *d.Peer.PresharedKeyRef, digest: d.Digest, psk: psk, expires: expires, cancelled: ctx.Done()}
	state.entries[digest] = entry

	entry.timer = time.AfterFunc(time.Until(expires), func() { state.mu.Lock(); defer state.mu.Unlock(); state.eraseLocked(digest, entry) })
	var once sync.Once
	release := func() {
		once.Do(func() { state.mu.Lock(); defer state.mu.Unlock(); state.eraseLocked(digest, entry) })
	}

	if err := ctx.Err(); err != nil {
		state.eraseLocked(digest, entry)
		return nil, err
	}
	return release, nil
}

func (s *MaterialStore) ResolvePSK(ctx context.Context, c command.Command, ref wireguard.SecretRef) ([32]byte, error) {
	if s == nil || s.state == nil {
		return [32]byte{}, wireguardexec.ErrClosed
	}
	if ctx == nil {
		return [32]byte{}, wireguardexec.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return [32]byte{}, err
	}
	state := s.state
	d, valid := materialCommand(c, state.nodeID)
	if !valid || *d.Peer.PresharedKeyRef != ref {
		return [32]byte{}, wireguardexec.ErrSecret
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed {
		return [32]byte{}, wireguardexec.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return [32]byte{}, err
	}
	entry := state.entries[d.Digest]
	if entry == nil {
		return [32]byte{}, wireguardexec.ErrSecret
	}
	if entry.expired(time.Now()) {
		state.eraseLocked(d.Digest, entry)
		return [32]byte{}, wireguardexec.ErrSecret
	}
	if entry.digest != d.Digest || entry.commandID != d.Envelope.ID || entry.nodeID != d.Envelope.NodeID || entry.resourceID != d.Envelope.ResourceID || entry.generation != d.Envelope.Generation || entry.credentialRevision != d.Peer.CredentialRevision || entry.ref != ref || entry.psk == ([32]byte{}) {
		return [32]byte{}, wireguardexec.ErrSecret
	}
	if err := ctx.Err(); err != nil {
		return [32]byte{}, err
	}
	return entry.psk, nil
}

func (s *MaterialStore) Close() error {
	if s == nil || s.state == nil {
		return nil
	}
	state := s.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed {
		return nil
	}
	state.closed = true
	for digest, entry := range state.entries {
		state.eraseLocked(digest, entry)
	}
	return nil
}
