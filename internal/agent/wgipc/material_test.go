package wgipc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/protocols/wireguard"
)

const materialNode = "11111111-1111-4111-8111-111111111111"
const materialOther = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

func materialFixture(t *testing.T, n int) (command.Command, wireguard.SecretRef, [32]byte) {
	t.Helper()
	key := [32]byte{17, 31, 71}
	ref := wireguard.SecretRef{ID: "33333333-3333-4333-8333-333333333333", Version: 1}
	payload := map[string]any{"kind": wireguard.PeerKind, "interface_id": "44444444-4444-4444-8444-444444444444", "public_key": base64.StdEncoding.EncodeToString(key[:]), "address_ipv4": "10.99.0.2/32", "credential_revision": int64(1), "preshared_key_ref": ref}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal("synthetic material payload unavailable")
	}
	c, _, err := command.Canonicalize(command.Command{ID: fmt.Sprintf("22222222-2222-4222-8222-%012d", n), NodeID: materialNode, ResourceID: "55555555-5555-4555-8555-555555555555", Generation: 1, Revision: 1, Operation: "ensure", Payload: body})
	if err != nil {
		t.Fatal("synthetic material command invalid")
	}
	return c, ref, [32]byte{7, 9, 11}
}
func newMaterialFixture(t *testing.T) *MaterialStore {
	t.Helper()
	s, err := NewMaterialStore(materialNode)
	if err != nil {
		t.Fatal("material store unavailable")
	}
	t.Cleanup(func() {
		if s.Close() != nil {
			t.Error("material cleanup failed")
		}
	})
	return s
}

func TestMaterialValidationAndBinding(t *testing.T) {
	for _, node := range []string{"", "bad", "00000000-0000-0000-0000-000000000000", strings.ToUpper(materialOther)} {
		if s, err := NewMaterialStore(node); s != nil || err != wireguardexec.ErrInvalid {
			t.Fatal("invalid node accepted")
		}
	}
	s := newMaterialFixture(t)
	ctx := context.Background()
	c, ref, key := materialFixture(t, 1)
	if release, err := s.Put(nil, c, key); release != nil || err != wireguardexec.ErrInvalid {
		t.Fatal("nil Put context accepted")
	}
	if release, err := s.Put(ctx, c, [32]byte{}); release != nil || err != wireguardexec.ErrInvalid {
		t.Fatal("zero PSK accepted")
	}
	for _, tc := range []struct {
		name   string
		change func(*command.Command)
	}{
		{"bad-id", func(c *command.Command) { c.ID = "DO-NOT-ECHO" }},
		{"wrong-node", func(c *command.Command) { c.NodeID = materialOther }},
		{"bad-resource", func(c *command.Command) { c.ResourceID = "DO-NOT-ECHO" }},
		{"zero-generation", func(c *command.Command) { c.Generation = 0 }},
		{"zero-revision", func(c *command.Command) { c.Revision = 0 }},
		{"remove", func(c *command.Command) {
			c.Operation = "remove"
			var p map[string]any
			_ = json.Unmarshal(c.Payload, &p)
			delete(p, "preshared_key_ref")
			c.Payload, _ = json.Marshal(p)
		}},
		{"noncanonical", func(c *command.Command) { c.Payload = append([]byte(" "), c.Payload...) }},
		{"duplicate", func(c *command.Command) { c.Payload = append([]byte(`{"kind":"wireguard.peer.v1",`), c.Payload[1:]...) }},
		{"bad-kind", func(c *command.Command) {
			c.Payload = bytes.Replace(c.Payload, []byte(wireguard.PeerKind), []byte("openvpn.peer.v1"), 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := c
			bad.Payload = bytes.Clone(c.Payload)
			tc.change(&bad)
			if release, err := s.Put(ctx, bad, key); release != nil || err != wireguardexec.ErrInvalid {
				t.Fatal("invalid material admission accepted")
			}
		})
	}
	release, err := s.Put(ctx, c, key)
	if err != nil {
		t.Fatal("valid material admission failed")
	}
	defer release()
	if got, err := s.ResolvePSK(ctx, c, ref); err != nil || got != key {
		t.Fatal("bound PSK unavailable")
	}
	for _, tc := range []struct {
		name   string
		change func(*command.Command, *wireguard.SecretRef)
	}{
		{"command-id", func(c *command.Command, _ *wireguard.SecretRef) { c.ID = materialOther }},
		{"node", func(c *command.Command, _ *wireguard.SecretRef) { c.NodeID = materialOther }},
		{"resource", func(c *command.Command, _ *wireguard.SecretRef) { c.ResourceID = materialOther }},
		{"generation", func(c *command.Command, _ *wireguard.SecretRef) { c.Generation++ }},
		{"revision", func(c *command.Command, _ *wireguard.SecretRef) { c.Revision++ }},
		{"reference-id", func(_ *command.Command, r *wireguard.SecretRef) { r.ID = materialOther }},
		{"reference-version", func(_ *command.Command, r *wireguard.SecretRef) { r.Version++ }},
		{"credential-revision", func(c *command.Command, _ *wireguard.SecretRef) {
			c.Payload = bytes.Replace(c.Payload, []byte(`"credential_revision":1`), []byte(`"credential_revision":2`), 1)
		}},
		{"payload-key", func(c *command.Command, _ *wireguard.SecretRef) {
			c.Payload = bytes.Replace(c.Payload, []byte(`10.99.0.2/32`), []byte(`10.99.0.3/32`), 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad, wrong := c, ref
			bad.Payload = bytes.Clone(c.Payload)
			tc.change(&bad, &wrong)
			if got, err := s.ResolvePSK(ctx, bad, wrong); got != ([32]byte{}) || err != wireguardexec.ErrSecret {
				t.Fatal("wrong binding returned material")
			}
		})
	}
	if got, err := s.ResolvePSK(nil, c, ref); got != ([32]byte{}) || err != wireguardexec.ErrInvalid {
		t.Fatal("nil resolve context accepted")
	}
}

func TestMaterialDeadlineCancellationAndExactEntryRelease(t *testing.T) {
	s := newMaterialFixture(t)
	c, ref, key := materialFixture(t, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	before := time.Now()
	release, err := s.Put(ctx, c, key)
	if err != nil {
		t.Fatal("Put failed")
	}
	d := materialDigestForTest(t, c)
	s.state.mu.Lock()
	entry := s.state.entries[d]
	limit := entry.expires
	s.state.mu.Unlock()
	deadline, _ := ctx.Deadline()
	if limit.After(deadline) || limit.After(before.Add(30*time.Second)) {
		t.Fatal("material lifetime exceeds original deadline/30 seconds")
	}
	if next, err := s.Put(context.Background(), c, key); next != nil || err != wireguardexec.ErrBusy {
		t.Fatal("duplicate active command overwrote or extended material")
	}
	changed := c
	changed.Payload = bytes.Replace(c.Payload, []byte(`"credential_revision":1`), []byte(`"credential_revision":2`), 1)
	if next, err := s.Put(context.Background(), changed, key); next != nil || err != wireguardexec.ErrBusy {
		t.Fatal("same command ID with another digest admitted concurrently")
	}
	cancel()
	if got, err := s.ResolvePSK(context.Background(), c, ref); got != ([32]byte{}) || err != wireguardexec.ErrSecret {
		t.Fatal("cancelled original operation retained material")
	}
	if entry.psk != ([32]byte{}) {
		t.Fatal("cancelled entry not cleared")
	}
	replacement, err := s.Put(context.Background(), c, key)
	if err != nil {
		t.Fatal("replacement not admitted")
	}
	defer replacement()
	release()
	release()
	if got, err := s.ResolvePSK(context.Background(), c, ref); err != nil || got != key {
		t.Fatal("old release erased replacement")
	}
	s.state.mu.Lock()
	current := s.state.entries[d]
	current.expires = time.Now().Add(-time.Nanosecond)
	s.state.mu.Unlock()
	if got, err := s.ResolvePSK(context.Background(), c, ref); got != ([32]byte{}) || err != wireguardexec.ErrSecret || current.psk != ([32]byte{}) {
		t.Fatal("expired material returned or not cleared")
	}
}

func materialDigestForTest(t *testing.T, c command.Command) [32]byte {
	t.Helper()
	d, err := wireguard.DecodePeerCommand(c)
	if err != nil {
		t.Fatal("fixture digest invalid")
	}
	return d.Digest
}

func TestMaterialCapacityExpiredReclamationAndCopies(t *testing.T) {
	s := newMaterialFixture(t)
	copyStore := *s
	ctx := context.Background()
	var releases []func()
	var first *materialEntry
	for i := range materialCapacity {
		c, _, key := materialFixture(t, i+1)
		release, err := s.Put(ctx, c, key)
		if err != nil {
			t.Fatal("bounded slot unavailable")
		}
		releases = append(releases, release)
		if i == 0 {
			s.state.mu.Lock()
			first = s.state.entries[materialDigestForTest(t, c)]
			s.state.mu.Unlock()
		}
	}
	c, ref, key := materialFixture(t, materialCapacity+1)
	if release, err := s.Put(ctx, c, key); release != nil || err != wireguardexec.ErrBusy {
		t.Fatal("capacity exceeded")
	}
	s.state.mu.Lock()
	first.expires = time.Now().Add(-time.Nanosecond)
	s.state.mu.Unlock()
	release, err := copyStore.Put(ctx, c, key)
	if err != nil || first.psk != ([32]byte{}) {
		t.Fatal("expired slot not reclaimed/cleared")
	}
	defer release()
	if err := copyStore.Close(); err != nil {
		t.Fatal("copy close failed")
	}
	if err := s.Close(); err != nil {
		t.Fatal("repeated close failed")
	}
	if got, err := s.ResolvePSK(ctx, c, ref); got != ([32]byte{}) || err != wireguardexec.ErrClosed {
		t.Fatal("copy close left original usable")
	}
	if next, err := copyStore.Put(ctx, c, key); next != nil || err != wireguardexec.ErrClosed {
		t.Fatal("closed store accepted material")
	}
	for _, fn := range releases {
		fn()
		fn()
	}
}

func TestMaterialCopiesCancellationCloseAndRedaction(t *testing.T) {
	s := newMaterialFixture(t)
	c, ref, key := materialFixture(t, 1)
	original := key
	payload := bytes.Clone(c.Payload)
	release, err := s.Put(context.Background(), c, key)
	if err != nil {
		t.Fatal("Put failed")
	}
	defer release()
	key[0] ^= 1
	got, err := s.ResolvePSK(context.Background(), c, ref)
	if err != nil || got != original || !bytes.Equal(payload, c.Payload) {
		t.Fatal("material not copied or command mutated")
	}
	got[0] ^= 1
	if next, err := s.ResolvePSK(context.Background(), c, ref); err != nil || next != original {
		t.Fatal("returned array aliases material")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if release, err := s.Put(ctx, c, key); release != nil || err != context.Canceled {
		t.Fatal("cancelled Put accepted")
	}
	if got, err := s.ResolvePSK(ctx, c, ref); got != ([32]byte{}) || err != context.Canceled {
		t.Fatal("cancelled Resolve accepted")
	}
	for _, value := range []any{s, *s} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			out := fmt.Sprintf(verb, value)
			if !strings.Contains(out, "[redacted]") || strings.Contains(out, base64.StdEncoding.EncodeToString(original[:])) || strings.Contains(out, c.ResourceID) {
				t.Fatal("material formatting leaks")
			}
		}
		encoded, err := json.Marshal(value)
		if err != nil || !bytes.Equal(encoded, []byte(`"[redacted]"`)) {
			t.Fatal("implicit material JSON exposes internal state")
		}
	}
	d := materialDigestForTest(t, c)
	s.state.mu.Lock()
	entry := s.state.entries[d]
	s.state.mu.Unlock()
	if err := s.Close(); err != nil || entry.psk != ([32]byte{}) {
		t.Fatal("Close did not erase material")
	}
	var nilStore *MaterialStore
	var zero MaterialStore
	for _, store := range []*MaterialStore{nilStore, &zero} {
		if release, err := store.Put(context.Background(), c, key); release != nil || !errors.Is(err, wireguardexec.ErrClosed) {
			t.Fatal("nil/zero Put accepted")
		}
		if got, err := store.ResolvePSK(context.Background(), c, ref); got != ([32]byte{}) || err != wireguardexec.ErrClosed {
			t.Fatal("nil/zero Resolve accepted")
		}
		if store.Close() != nil {
			t.Fatal("empty Close not idempotent")
		}
	}
}

func TestMaterialConcurrentDuplicateAdmissionAndRelease(t *testing.T) {
	s := newMaterialFixture(t)
	c, ref, key := materialFixture(t, 1)
	var wg sync.WaitGroup
	releases := make(chan func(), 32)
	results := make(chan error, 32)
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := s.Put(context.Background(), c, key)
			if err == nil {
				releases <- release
			}
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	close(releases)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		} else if err != wireguardexec.ErrBusy {
			t.Fatal("unexpected concurrent admission error")
		}
	}
	if wins != 1 {
		t.Fatal("duplicate admission was not exclusive")
	}
	for release := range releases {
		for range 32 {
			wg.Add(1)
			go func() { defer wg.Done(); release() }()
		}
	}
	wg.Wait()
	if got, err := s.ResolvePSK(context.Background(), c, ref); got != ([32]byte{}) || err != wireguardexec.ErrSecret {
		t.Fatal("concurrent exact release retained secret")
	}
}

func TestMaterialAbandonedSlotTimerClearsWithoutResolve(t *testing.T) {
	s := newMaterialFixture(t)
	c, _, key := materialFixture(t, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	release, err := s.Put(ctx, c, key)
	if err != nil {
		t.Fatal("short-lived material not admitted")
	}
	defer release()
	d := materialDigestForTest(t, c)
	s.state.mu.Lock()
	entry := s.state.entries[d]
	s.state.mu.Unlock()
	<-ctx.Done()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	bound := time.NewTimer(time.Second)
	defer bound.Stop()
	for {
		s.state.mu.Lock()
		erased := s.state.entries[d] == nil && entry.psk == ([32]byte{})
		s.state.mu.Unlock()
		if erased {
			return
		}
		select {
		case <-tick.C:
		case <-bound.C:
			t.Fatal("abandoned material timer did not erase key")
		}
	}
}
