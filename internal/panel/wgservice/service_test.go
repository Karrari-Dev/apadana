package wgservice

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	wire "apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const unitNode = "11111111-1111-4111-8111-111111111111"
const unitInterface = "22222222-2222-4222-8222-222222222222"
const unitOperation = "33333333-3333-4333-8333-333333333333"
const unitKeyID = "44444444-4444-4444-8444-444444444444"

func unitConfig(t *testing.T) Config {
	t.Helper()
	p := new(pgxpool.Pool)
	ids, _ := identity.NewStore(p)
	us, _ := users.NewStore(p)
	wg, _ := postgres.NewWireGuardStore(p)
	secrets, _ := postgres.NewSecretStore(p)
	box, err := secretbox.New(map[string][32]byte{unitKeyID: {9}}, unitKeyID)
	if err != nil {
		t.Fatal("synthetic box fixture failed")
	}
	return Config{Pool: p, Identity: ids, Users: us, WireGuard: wg, Secrets: secrets, Box: box, Interfaces: map[string]string{unitNode: unitInterface}}
}
func unitService(t *testing.T) *Service {
	t.Helper()
	s, err := New(unitConfig(t))
	if err != nil {
		t.Fatal("unit service fixture failed")
	}
	return s
}
func unitInput() CreateInput {
	return CreateInput{Username: "SyntheticUser", Policy: users.Policy{WireGuardEnabled: true, ConnectionMode: "strict", ExpiryType: "none"}, Active: true, NodeIDs: []int64{1}}
}

func TestWGServiceConstructorRequiresTrustedDependencies(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"pool": func(c *Config) { c.Pool = nil }, "identity": func(c *Config) { c.Identity = nil }, "users": func(c *Config) { c.Users = nil }, "wireguard": func(c *Config) { c.WireGuard = nil }, "secrets": func(c *Config) { c.Secrets = nil }, "box": func(c *Config) { c.Box = nil }, "empty-catalog": func(c *Config) { c.Interfaces = nil }, "bad-node": func(c *Config) { c.Interfaces = map[string]string{"bad": unitInterface} }, "bad-interface": func(c *Config) { c.Interfaces[unitNode] = "bad" },
	} {
		t.Run(name, func(t *testing.T) {
			c := unitConfig(t)
			mutate(&c)
			if s, err := New(c); err != ErrInvalid || s != nil {
				t.Fatal("invalid dependency accepted")
			}
		})
	}
	c := unitConfig(t)
	s, err := New(c)
	if err != nil {
		t.Fatal("valid service rejected")
	}
	c.Interfaces[unitNode] = "changed"
	delete(c.Interfaces, unitNode)
	if s.interfaces[unitNode] != unitInterface {
		t.Fatal("caller can mutate trusted interface catalog")
	}
}

func TestWGServiceInvalidOrCancelledInputNeverTouchesDatabase(t *testing.T) {
	s := unitService(t)
	hash := [32]byte{1}
	ctx := context.Background()
	for name, call := range map[string]func() error{
		"nil-service": func() error {
			var nilService *Service
			_, err := nilService.Create(ctx, hash, unitOperation, unitInput())
			return err
		},
		"nil-context":   func() error { _, err := s.Create(nil, hash, unitOperation, unitInput()); return err },
		"bad-operation": func() error { _, err := s.Create(ctx, hash, "not-uuid", unitInput()); return err },
		"empty-nodes": func() error {
			in := unitInput()
			in.NodeIDs = nil
			_, err := s.Create(ctx, hash, unitOperation, in)
			return err
		},
		"duplicate-nodes": func() error {
			in := unitInput()
			in.NodeIDs = []int64{1, 1}
			_, err := s.Create(ctx, hash, unitOperation, in)
			return err
		},
		"invalid-node": func() error {
			in := unitInput()
			in.NodeIDs = []int64{0}
			_, err := s.Create(ctx, hash, unitOperation, in)
			return err
		},
		"large-node-batch": func() error {
			in := unitInput()
			in.NodeIDs = make([]int64, 51)
			_, err := s.Create(ctx, hash, unitOperation, in)
			return err
		},
		"invalid-export-user": func() error { _, err := s.Export(ctx, hash, 0, 1); return err },
		"invalid-export-node": func() error { _, err := s.Export(ctx, hash, 1, 9007199254740992); return err },
	} {
		t.Run(name, func(t *testing.T) {
			if err := call(); err != ErrInvalid {
				t.Fatal("invalid input reached database")
			}
		})
	}
	if _, err := s.Create(ctx, [32]byte{}, unitOperation, unitInput()); err != ErrUnauthorized {
		t.Fatal("missing token accepted")
	}
	for name, cancelled := range map[string]context.Context{"cancel": func() context.Context { c, cancel := context.WithCancel(ctx); cancel(); return c }(), "deadline": func() context.Context {
		c, cancel := context.WithDeadline(ctx, time.Unix(1, 0))
		defer cancel()
		return c
	}()} {
		t.Run(name, func(t *testing.T) {
			if _, err := s.Create(cancelled, hash, unitOperation, unitInput()); !errors.Is(err, cancelled.Err()) {
				t.Fatal("create context error changed")
			}
			if _, err := s.Export(cancelled, hash, 1, 1); !errors.Is(err, cancelled.Err()) {
				t.Fatal("export context error changed")
			}
		})
	}

}

func TestWGServiceRejectsAZeroConnectionCap(t *testing.T) {
	zero := int64(0)
	i := unitInput()
	i.Policy.MaxConnections = &zero
	if users.ValidateIntent(users.Intent{ResourceID: unitOperation, Username: i.Username, OwnerID: 1, Policy: i.Policy, Active: i.Active, NodeIDs: []string{unitNode}}) != users.ErrInvalid {
		t.Fatal("domain zero connection cap was silently normalized")
	}
}

func TestWGServicePreparationBindsFreshNodeSpecificMaterial(t *testing.T) {
	s := unitService(t)
	target := target{users.Location{ID: 1, NodeID: unitNode, Name: "Main", Main: true}, unitInterface}
	first, err := s.prepare(target)
	if err != nil {
		t.Fatal("synthetic preparation failed")
	}
	second, err := s.prepare(target)
	if err != nil {
		t.Fatal("second preparation failed")
	}
	if !wire.ValidID(first.ResourceID) || first.ResourceID == unitOperation || first.ResourceID == second.ResourceID || first.CommandID == second.CommandID || first.PublicKey == second.PublicKey || first.PSKBinding.SecretID == first.PrivateBinding.SecretID {
		t.Fatal("new placement reused identity or material")
	}
	if first.Generation != 1 || first.Revision != 1 || first.CredentialRevision != 1 || first.NodeID != unitNode || first.InterfaceID != unitInterface {
		t.Fatal("preparation changed initial lifecycle")
	}
	private, err := s.box.Open(first.PrivateBinding, first.PrivateEnvelope)
	if err != nil {
		t.Fatal("private synthetic envelope failed")
	}
	defer clear(private[:])
	psk, err := s.box.Open(first.PSKBinding, first.PSKEnvelope)
	if err != nil {
		t.Fatal("PSK synthetic envelope failed")
	}
	defer clear(psk[:])
	keys := wireguard.ClientKeys{PrivateKey: private, PublicKey: first.PublicKey, PresharedKey: psk}
	defer keys.Clear()
	if wireguard.ValidateClientKeys(keys) != nil {
		t.Fatal("stored material and public key mismatch")
	}
	if first.PSKBinding.ResourceID != first.ResourceID || first.PrivateBinding.ResourceID != first.ResourceID || first.PSKBinding.Kind != secretbox.KindWireGuardPSK || first.PrivateBinding.Kind != secretbox.KindWireGuardPrivateKey || first.PrivateBinding.NodeID != unitNode || first.PSKBinding.Generation != 1 || first.PrivateBinding.CredentialRevision != 1 {
		t.Fatal("material binding is not exact")
	}
	wrong := first.PrivateBinding
	wrong.ResourceID = unitOperation
	if _, err := s.box.Open(wrong, first.PrivateEnvelope); err == nil {
		t.Fatal("synthetic envelope accepted wrong peer owner")
	}
}

func TestExportFilenameKeepsTheFirstProfileUnnumbered(t *testing.T) {
	if exportFilename("user", 0, 1) != "user.conf" || exportFilename("user", 0, 4) != "user.conf" || exportFilename("user", 1, 4) != "user-2.conf" || exportFilename("user", 3, 4) != "user-4.conf" || strings.ContainsAny(exportFilename("user", 2, 4), `/\`) {
		t.Fatal("profile filename is not a safe distinct download name")
	}
}

func TestWGServiceExportFormattingAndSanitizedErrors(t *testing.T) {
	export := ExportResult{Username: "private-marker", NodeID: 1, Filename: "private-marker", Content: "private-marker", QRPayload: "private-marker", Profiles: []ExportProfile{{Filename: "private-marker", Content: "private-marker", QRPayload: "private-marker"}}}
	profile := export.Profiles[0]
	for _, value := range []any{export, &export, profile, &profile} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
			if text := fmt.Sprintf(verb, value); strings.Contains(text, "private-marker") || !strings.Contains(text, "REDACTED") {
				t.Fatal("export formatting disclosed content")
			}
		}
	}
	ctx := context.Background()
	if serviceError(ctx, &pgconn.PgError{Code: "23514", Message: "private-marker"}) != ErrStorage {
		t.Fatal("SQL detail escaped service boundary")
	}
	if serviceError(ctx, &pgconn.PgError{Code: "23505", Message: "private-marker"}) != ErrConflict {
		t.Fatal("SQL conflict lost typed result")
	}
	if serviceError(ctx, postgres.ErrWGExhausted) != ErrExhausted {
		t.Fatal("a full address book was reported as a name conflict")
	}
	for _, role := range []string{"reseller", "", "ADMIN"} {
		if adminRole(identity.Admin{Role: role}) != ErrForbidden {
			t.Fatal("unsupported role inherited administrator permission")
		}
	}
}

func TestWGServiceCopiesRequestBeforePreparation(t *testing.T) {
	in := unitInput()
	note := "kept"
	limit := int64(0)
	at := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	in.Note = &note
	in.Tags = []string{"", "same", "same"}
	in.Policy.VolumeBytes = &limit
	in.Policy.ExpiryAt = &at
	out := copyInput(in)
	note = "changed"
	limit = 9
	at = time.Unix(0, 0)
	in.Tags[0] = "changed"
	in.NodeIDs[0] = 2
	if *out.Note != "kept" || *out.Policy.VolumeBytes != 0 || out.Policy.ExpiryAt.Year() != 2030 || out.Tags[0] != "" || out.NodeIDs[0] != 1 || len(out.Tags) != 3 {
		t.Fatal("request aliases caller mutable data or loses raw intent")
	}
}
