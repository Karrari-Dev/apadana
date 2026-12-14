package users

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const testResource = "11111111-1111-4111-8111-111111111111"
const testNode = "22222222-2222-4222-8222-222222222222"
const secondNode = "33333333-3333-4333-8333-333333333333"
const operationOne = "44444444-4444-4444-8444-444444444444"
const operationTwo = "55555555-5555-4555-8555-555555555555"

func userIntent() Intent {
	return Intent{ResourceID: testResource, Username: "SyntheticUser", OwnerID: 1, Policy: Policy{ConnectionMode: "strict", WireGuardEnabled: true, ExpiryType: "none"}, Active: true, NodeIDs: []string{testNode}}
}

type forbiddenUserTx struct{ pgx.Tx }

func TestUsersInvalidInputsBeforeDatabase(t *testing.T) {
	if s, err := NewStore(nil); err != ErrInvalid || s != nil {
		t.Fatal("nil pool accepted")
	}
	s, _ := NewStore(new(pgxpool.Pool))
	ctx := context.Background()
	for name, mutate := range map[string]func(*Intent){
		"resource": func(i *Intent) { i.ResourceID = "invalid" }, "owner": func(i *Intent) { i.OwnerID = 0 }, "username": func(i *Intent) { i.Username = "bad name" }, "no-protocol": func(i *Intent) { i.Policy.WireGuardEnabled = false },
		"nodes-empty": func(i *Intent) { i.NodeIDs = nil }, "nodes-duplicate": func(i *Intent) { i.NodeIDs = append(i.NodeIDs, testNode) }, "nodes-upper": func(i *Intent) { i.NodeIDs = []string{"AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"} },
		"note-nul": func(i *Intent) { v := "bad\x00note"; i.Note = &v }, "note-overflow": func(i *Intent) { v := strings.Repeat("x", 4001); i.Note = &v }, "tags-count": func(i *Intent) { i.Tags = make([]string, 33) },
		"tags-nul": func(i *Intent) { i.Tags = []string{"bad\x00tag"} }, "volume": func(i *Intent) { v := int64(-1); i.Policy.VolumeBytes = &v }, "speed": func(i *Intent) { v := int64(100000001); i.Policy.SpeedKbps = &v },
		"connections": func(i *Intent) { v := int64(0); i.Policy.MaxConnections = &v }, "mode": func(i *Intent) { i.Policy.ConnectionMode = "per_node" }, "expiry": func(i *Intent) { i.Policy.ExpiryType = "unknown" },
		"days-required": func(i *Intent) { i.Policy.ExpiryType = "duration_days" }, "days-overflow": func(i *Intent) { v := int64(3651); i.Policy.ExpiryType = "first_connection"; i.Policy.ExpiryDays = &v },
		"fixed-required": func(i *Intent) { i.Policy.ExpiryType = "fixed" }, "incompatible-date": func(i *Intent) { v := time.Now(); i.Policy.ExpiryAt = &v }, "immutable-json-bound": func(i *Intent) { i.Tags = []string{strings.Repeat("x", 16384)} },
	} {
		t.Run(name, func(t *testing.T) {
			intent := userIntent()
			mutate(&intent)
			if _, err := s.CreateTx(ctx, forbiddenUserTx{}, intent); err != ErrInvalid {
				t.Fatal("invalid intent reached database")
			}
		})
	}
	for _, call := range []func() error{
		func() error { _, err := s.Get(ctx, 0); return err }, func() error { _, err := s.List(ctx, Filter{Limit: 201}); return err },
		func() error { _, err := s.ChangeTx(ctx, forbiddenUserTx{}, 1, 1, Change{}); return err }, func() error { _, err := s.DeleteTx(ctx, forbiddenUserTx{}, 1, 1, "invalid"); return err },
		func() error {
			var tx *pgxpool.Tx
			_, err := s.CreateTx(ctx, tx, userIntent())
			return err
		},
		func() error {
			at := time.Unix(0, 0)
			_, err := s.ChangeTx(ctx, forbiddenUserTx{}, 1, 1, Change{OperationID: operationOne, Policy: PolicyChange{ExpiryAt: Field[*time.Time]{true, &at}}})
			return err
		},
		func() error {
			return s.RegisterLocationTx(ctx, forbiddenUserTx{}, Location{ID: 1, NodeID: testNode, Name: "Main", Main: false})
		},
	} {
		if err := call(); err != ErrInvalid {
			t.Fatal("invalid operation reached database")
		}
	}
}

func TestUsersCanonicalRawIntentVersusEffectivePolicy(t *testing.T) {
	intent := userIntent()
	zero := int64(0)
	intent.Policy.VolumeBytes = &zero
	intent.Policy.SpeedKbps = &zero
	intent.Tags = []string{"", strings.Repeat("long", 40), "duplicate", "duplicate"}
	intent.NodeIDs = []string{secondNode, testNode}
	raw, effective, err := canonicalIntent(intent)
	if err != nil || effective.Policy.VolumeBytes != nil || effective.Policy.SpeedKbps == nil || *effective.Policy.SpeedKbps != 0 || len(effective.Tags) != 4 {
		t.Fatal("actual volume/tag normalization changed")
	}
	intent.Policy.VolumeBytes = nil
	other, _, err := canonicalIntent(intent)
	if err != nil || string(raw) == string(other) {
		t.Fatal("raw zero and null lost distinct idempotency digests")
	}
	intent.Policy.VolumeBytes = &zero
	intent.NodeIDs = []string{testNode, secondNode}
	ordered, _, err := canonicalIntent(intent)
	if err != nil || string(raw) != string(ordered) {
		t.Fatal("node set order changed canonical intent")
	}
}

func TestUsersInactiveAccountMayHaveNoNodes(t *testing.T) {
	body := func(active string) []byte {
		return []byte(`{"id":1,"resource_id":"11111111-1111-4111-8111-111111111111","username":"SyntheticUser","owner_id":1,"note":null,"tags":[],"policy":{"volume_bytes":null,"speed_kbps":null,"max_connections":null,"connection_mode":"strict","openvpn_enabled":true,"wireguard_enabled":false,"anyconnect_enabled":false,"l2tp_enabled":false,"expiry_type":"none","expiry_days":null,"expiry_at":null},"active":` + active + `,"deleted":false,"revision":2,"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z","node_ids":[]}`)
	}
	account, err := decodeAccount(body("false"))
	if err != nil || account.Active || len(account.NodeIDs) != 0 {
		t.Fatal("inactive account without a node was rejected")
	}
	if _, err = decodeAccount(body("true")); err != ErrStorage {
		t.Fatal("active account without a node was accepted")
	}
}

func TestUsersCancellationBeforeDatabase(t *testing.T) {
	s, _ := NewStore(new(pgxpool.Pool))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, call := range []func() error{
		func() error { _, err := s.Get(ctx, 1); return err }, func() error { _, err := s.List(ctx, Filter{Limit: 1}); return err },
		func() error { _, err := s.CreateTx(ctx, forbiddenUserTx{}, userIntent()); return err }, func() error {
			return s.RegisterLocationTx(ctx, forbiddenUserTx{}, Location{ID: 1, NodeID: testNode, Name: "Main", Main: true})
		},
	} {
		if err := call(); !errors.Is(err, context.Canceled) {
			t.Fatal("cancellation not preserved")
		}
	}
}

func TestUsersCredentialOnlyChangeIsAChangeWithItsOwnDigest(t *testing.T) {
	op := "11111111-1111-4111-8111-111111111111"
	if _, _, err := CanonicalChange(Change{OperationID: op}); err == nil {
		t.Fatal("an empty change was accepted")
	}
	plain, rawPlain, err := CanonicalChange(Change{OperationID: op, Active: Field[bool]{true, true}})
	if err != nil || plain.Credentials != nil || strings.Contains(string(rawPlain), "credentials") {
		t.Fatal("a change without credentials changed its canonical bytes")
	}
	c, raw, err := CanonicalChange(Change{OperationID: op, Credentials: []string{"openvpn", "anyconnect"}})
	if err != nil || len(c.Credentials) != 2 || c.Credentials[0] != "anyconnect" || c.Credentials[1] != "openvpn" {
		t.Fatal("a credential-only change was refused or not ordered", err)
	}
	_, reordered, err := CanonicalChange(Change{OperationID: op, Credentials: []string{"anyconnect", "openvpn"}})
	if err != nil || string(raw) != string(reordered) {
		t.Fatal("credential order changed the canonical bytes")
	}
	_, other, err := CanonicalChange(Change{OperationID: op, Credentials: []string{"l2tp"}})
	if err != nil || string(raw) == string(other) {
		t.Fatal("different credential sets share one digest")
	}
	for _, bad := range [][]string{{"wireguard"}, {"openvpn", "openvpn"}, {""}} {
		if _, _, err := CanonicalChange(Change{OperationID: op, Credentials: bad}); err == nil {
			t.Fatal("invalid credential set accepted", bad)
		}
	}
	before := Account{Intent: userIntent()}
	effective, err := PreviewChange(before, Change{OperationID: op, Credentials: []string{"l2tp"}})
	same, sameErr := PreviewChange(before, Change{OperationID: op, Active: Field[bool]{true, before.Active}})
	if err != nil || sameErr != nil || !reflect.DeepEqual(effective, same) {
		t.Fatal("a credential-only change altered the intent")
	}
}
