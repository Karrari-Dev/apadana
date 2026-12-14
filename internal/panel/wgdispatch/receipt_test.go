package wgdispatch

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/postgres"
)

const receiptNode = "22222222-2222-4222-8222-222222222222"
const otherReceiptID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

func receiptFixture(t *testing.T, operation string) (postgres.Delivery, journal.Receipt) {
	t.Helper()
	key := [32]byte{9}
	payload := map[string]any{
		"kind": "wireguard.peer.v1", "interface_id": "44444444-4444-4444-8444-444444444444",
		"public_key": base64.StdEncoding.EncodeToString(key[:]), "address_ipv4": "10.77.0.2/32", "credential_revision": int64(1),
	}
	if operation == "ensure" {
		payload["preshared_key_ref"] = map[string]any{"id": "55555555-5555-4555-8555-555555555555", "version": int64(1)}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal("synthetic payload unavailable")
	}
	c, digest, err := command.Canonicalize(command.Command{
		ID: "11111111-1111-4111-8111-111111111111", NodeID: receiptNode, ResourceID: "33333333-3333-4333-8333-333333333333",
		Generation: 1, Revision: 1, Operation: operation, Payload: body,
	})
	if err != nil {
		t.Fatal("synthetic command unavailable")
	}
	completed := time.Date(2026, 11, 10, 12, 0, 0, 123456000, time.UTC)
	d := postgres.Delivery{Command: c, Digest: bytes.Clone(digest), LeaseToken: "66666666-6666-4666-8666-666666666666", LeaseUntil: completed.Add(time.Minute), Attempts: 1}
	r := journal.Receipt{CommandID: c.ID, NodeID: c.NodeID, ResourceID: c.ResourceID, Generation: c.Generation, Revision: c.Revision, Operation: c.Operation, Digest: bytes.Clone(digest), CompletedAt: completed}
	return d, r
}

func rejectReceipt(t *testing.T, d postgres.Delivery, node string, r journal.Receipt) {
	t.Helper()
	err := ValidateReceipt(d, node, r)
	if err != ErrReceipt || !errors.Is(err, ErrReceipt) {
		t.Fatal("invalid receipt did not return only the fixed sentinel")
	}
	for _, verb := range []string{"%s", "%v", "%+v", "%#v", "%q"} {
		if strings.Contains(fmt.Sprintf(verb, err), "DO-NOT-ECHO") {
			t.Fatal("input leaked through error formatting")
		}
	}
}

func TestValidateReceiptValidAndHistoricalReplacementLease(t *testing.T) {
	for _, operation := range []string{"ensure", "remove"} {
		t.Run(operation, func(t *testing.T) {
			d, r := receiptFixture(t, operation)
			if err := ValidateReceipt(d, receiptNode, r); err != nil {
				t.Fatal("matching receipt rejected")
			}
		})
	}
	t.Run("historical-result-new-lease", func(t *testing.T) {
		d, r := receiptFixture(t, "ensure")
		d.LeaseToken = otherReceiptID
		d.LeaseUntil = r.CompletedAt.AddDate(1, 0, 0)
		d.Attempts = 17
		if err := ValidateReceipt(d, receiptNode, r); err != nil {
			t.Fatal("valid historic completion rejected under replacement lease")
		}
	})
	t.Run("lease-expiry-left-to-atomic-cas", func(t *testing.T) {
		d, r := receiptFixture(t, "remove")
		d.LeaseUntil = time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
		if err := ValidateReceipt(d, receiptNode, r); err != nil {
			t.Fatal("pure matcher inferred lease freshness instead of leaving CAS to database")
		}
	})
	for _, year := range []int{1, 9999} {
		t.Run(fmt.Sprintf("supported-year-%d", year), func(t *testing.T) {
			d, r := receiptFixture(t, "ensure")
			r.CompletedAt = time.Date(year, 6, 1, 0, 0, 0, 0, time.UTC)
			d.LeaseUntil = r.CompletedAt
			if err := ValidateReceipt(d, receiptNode, r); err != nil {
				t.Fatal("supported informational timestamp rejected")
			}
		})
	}
	t.Run("maximum-stored-attempts", func(t *testing.T) {
		d, r := receiptFixture(t, "ensure")
		d.Attempts = math.MaxInt32
		if err := ValidateReceipt(d, receiptNode, r); err != nil {
			t.Fatal("valid PostgreSQL integer attempts rejected")
		}
	})
}

func TestValidateReceiptRejectsAuthenticationAndClaimMetadata(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*postgres.Delivery, *string)
	}{
		{"empty-node", func(_ *postgres.Delivery, n *string) { *n = "" }},
		{"zero-node", func(_ *postgres.Delivery, n *string) { *n = "00000000-0000-0000-0000-000000000000" }},
		{"malformed-node", func(_ *postgres.Delivery, n *string) { *n = "DO-NOT-ECHO" }},
		{"wrong-node", func(_ *postgres.Delivery, n *string) { *n = otherReceiptID }},
		{"noncanonical-node", func(_ *postgres.Delivery, n *string) { *n = strings.ToUpper(otherReceiptID) }},
		{"empty-lease", func(d *postgres.Delivery, _ *string) { d.LeaseToken = "" }},
		{"zero-lease", func(d *postgres.Delivery, _ *string) { d.LeaseToken = "00000000-0000-0000-0000-000000000000" }},
		{"malformed-lease", func(d *postgres.Delivery, _ *string) { d.LeaseToken = "DO-NOT-ECHO" }},
		{"noncanonical-lease", func(d *postgres.Delivery, _ *string) { d.LeaseToken = strings.ToUpper(otherReceiptID) }},
		{"zero-lease-time", func(d *postgres.Delivery, _ *string) { d.LeaseUntil = time.Time{} }},
		{"lease-year-zero", func(d *postgres.Delivery, _ *string) { d.LeaseUntil = time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{"lease-year-overflow", func(d *postgres.Delivery, _ *string) { d.LeaseUntil = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{"zero-attempts", func(d *postgres.Delivery, _ *string) { d.Attempts = 0 }},
		{"negative-attempts", func(d *postgres.Delivery, _ *string) { d.Attempts = -1 }},
		{"attempts-outside-db-integer", func(d *postgres.Delivery, _ *string) { n := int64(math.MaxInt32) + 1; d.Attempts = int(n) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, r := receiptFixture(t, "ensure")
			n := receiptNode
			tc.mutate(&d, &n)
			rejectReceipt(t, d, n, r)
		})
	}
}

func TestValidateReceiptRejectsCommandAndStoredDigest(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*postgres.Delivery)
	}{
		{"zero-command", func(d *postgres.Delivery) { d.Command = command.Command{} }},
		{"empty-command-id", func(d *postgres.Delivery) { d.ID = "" }},
		{"malformed-command-id", func(d *postgres.Delivery) { d.ID = "DO-NOT-ECHO" }},
		{"zero-command-node", func(d *postgres.Delivery) { d.NodeID = "00000000-0000-0000-0000-000000000000" }},
		{"wrong-command-node", func(d *postgres.Delivery) { d.NodeID = otherReceiptID }},
		{"empty-resource", func(d *postgres.Delivery) { d.ResourceID = "" }},
		{"zero-resource", func(d *postgres.Delivery) { d.ResourceID = "00000000-0000-0000-0000-000000000000" }},
		{"malformed-resource", func(d *postgres.Delivery) { d.ResourceID = "DO-NOT-ECHO" }},
		{"zero-generation", func(d *postgres.Delivery) { d.Generation = 0 }},
		{"negative-generation", func(d *postgres.Delivery) { d.Generation = -1 }},
		{"zero-revision", func(d *postgres.Delivery) { d.Revision = 0 }},
		{"negative-revision", func(d *postgres.Delivery) { d.Revision = -1 }},
		{"unsupported-operation", func(d *postgres.Delivery) { d.Operation = "restart" }},
		{"nil-payload", func(d *postgres.Delivery) { d.Payload = nil }},
		{"array-payload", func(d *postgres.Delivery) { d.Payload = []byte(`[]`) }},
		{"duplicate-payload-key", func(d *postgres.Delivery) {
			d.Payload = append([]byte(`{"kind":"wireguard.peer.v1",`), d.Payload[1:]...)
		}},
		{"noncanonical-whitespace", func(d *postgres.Delivery) { d.Payload = append([]byte(" "), d.Payload...) }},
		{"noncanonical-escape", func(d *postgres.Delivery) {
			d.Payload = bytes.Replace(d.Payload, []byte(`wireguard.peer.v1`), []byte(`wireguard.peer.v\u0031`), 1)
		}},
		{"unsupported-protocol", func(d *postgres.Delivery) {
			d.Payload = bytes.Replace(d.Payload, []byte("wireguard.peer.v1"), []byte("openvpn.peer.v1"), 1)
		}},
		{"unknown-peer-field", func(d *postgres.Delivery) {
			d.Payload = append([]byte(`{"DO-NOT-ECHO":"DO-NOT-ECHO",`), d.Payload[1:]...)
		}},
		{"oversized-payload", func(d *postgres.Delivery) { d.Payload = []byte(strings.Repeat("x", command.MaxPayloadBytes+1)) }},
		{"nil-stored-digest", func(d *postgres.Delivery) { d.Digest = nil }},
		{"short-stored-digest", func(d *postgres.Delivery) { d.Digest = d.Digest[:31] }},
		{"long-stored-digest", func(d *postgres.Delivery) { d.Digest = append(d.Digest, 0) }},
		{"corrupt-stored-digest", func(d *postgres.Delivery) { d.Digest[0] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, r := receiptFixture(t, "ensure")
			tc.mutate(&d)
			rejectReceipt(t, d, receiptNode, r)
		})
	}
	t.Run("stored-and-receipt-corrupt-in-same-way", func(t *testing.T) {
		d, r := receiptFixture(t, "ensure")
		d.Digest[0] ^= 1
		r.Digest = bytes.Clone(d.Digest)
		rejectReceipt(t, d, receiptNode, r)
	})
	t.Run("canonical-digest-but-unsupported-peer", func(t *testing.T) {
		d, r := receiptFixture(t, "ensure")
		d.Payload = bytes.Replace(d.Payload, []byte("wireguard.peer.v1"), []byte("openvpn.peer.v1"), 1)
		var err error
		d.Command, d.Digest, err = command.Canonicalize(d.Command)
		if err != nil {
			t.Fatal("generic command fixture unavailable")
		}
		r.Digest = bytes.Clone(d.Digest)
		rejectReceipt(t, d, receiptNode, r)
	})
}

func TestValidateReceiptRejectsEveryReceiptMismatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*journal.Receipt)
	}{
		{"zero-receipt", func(r *journal.Receipt) { *r = journal.Receipt{} }},
		{"empty-command-id", func(r *journal.Receipt) { r.CommandID = "" }},
		{"wrong-command-id", func(r *journal.Receipt) { r.CommandID = otherReceiptID }},
		{"empty-node", func(r *journal.Receipt) { r.NodeID = "" }},
		{"wrong-node", func(r *journal.Receipt) { r.NodeID = otherReceiptID }},
		{"empty-resource", func(r *journal.Receipt) { r.ResourceID = "" }},
		{"wrong-resource", func(r *journal.Receipt) { r.ResourceID = otherReceiptID }},
		{"zero-generation", func(r *journal.Receipt) { r.Generation = 0 }},
		{"wrong-generation", func(r *journal.Receipt) { r.Generation++ }},
		{"zero-revision", func(r *journal.Receipt) { r.Revision = 0 }},
		{"wrong-revision", func(r *journal.Receipt) { r.Revision++ }},
		{"empty-operation", func(r *journal.Receipt) { r.Operation = "" }},
		{"wrong-operation", func(r *journal.Receipt) { r.Operation = "remove" }},
		{"nil-digest", func(r *journal.Receipt) { r.Digest = nil }},
		{"short-digest", func(r *journal.Receipt) { r.Digest = r.Digest[:31] }},
		{"long-digest", func(r *journal.Receipt) { r.Digest = append(r.Digest, 0) }},
		{"wrong-digest", func(r *journal.Receipt) { r.Digest[31] ^= 1 }},
		{"zero-completed", func(r *journal.Receipt) { r.CompletedAt = time.Time{} }},
		{"completed-year-zero", func(r *journal.Receipt) { r.CompletedAt = time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{"completed-year-overflow", func(r *journal.Receipt) { r.CompletedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, r := receiptFixture(t, "ensure")
			tc.mutate(&r)
			rejectReceipt(t, d, receiptNode, r)
		})
	}
}

func TestValidateReceiptDoesNotMutateInputAndHasNoRetainedState(t *testing.T) {
	d, r := receiptFixture(t, "ensure")
	payload, digest, proof := bytes.Clone(d.Payload), bytes.Clone(d.Digest), bytes.Clone(r.Digest)
	if err := ValidateReceipt(d, receiptNode, r); err != nil {
		t.Fatal("valid receipt rejected")
	}
	if !bytes.Equal(payload, d.Payload) || !bytes.Equal(digest, d.Digest) || !bytes.Equal(proof, r.Digest) {
		t.Fatal("validation mutated caller-owned buffers")
	}
	d.Payload[0] = '!'
	if err := ValidateReceipt(d, receiptNode, r); err != ErrReceipt {
		t.Fatal("mutated input reused a retained successful result")
	}
	if !bytes.Equal(digest, d.Digest) || !bytes.Equal(proof, r.Digest) {
		t.Fatal("failure mutated digest buffers")
	}
	d, r = receiptFixture(t, "ensure")
	if err := ValidateReceipt(d, receiptNode, r); err != nil {
		t.Fatal("prior invalid call poisoned later exact validation")
	}
}

func TestValidateReceiptConcurrentIndependentCalls(t *testing.T) {
	d, r := receiptFixture(t, "ensure")
	var wg sync.WaitGroup
	results := make(chan error, 32)
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- ValidateReceipt(d, receiptNode, r)
		}()
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal("parallel immutable validation rejected a valid result")
		}
	}
}
