package wgservice

import (
	"errors"
	"testing"
)

func TestWGServicePGWithoutCommercialGateRetainsAuthenticationAndRoles(t *testing.T) {
	f := wgServicePGSetup(t)
	s, err := New(Config{
		Pool: f.pool, Identity: f.identity, Users: f.users, WireGuard: f.wg,
		Secrets: f.secrets, Box: f.box,
		Interfaces: map[string]string{wgServicePGNodeOne: wgServicePGInterfaceOne},
	})
	if err != nil {
		t.Fatal("complete service configuration without a commercial licence gate was rejected")
	}
	if _, err := s.Catalog(f.ctx, [32]byte{81, 99}, 0); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("unknown session was accepted without commercial licensing")
	}
	catalog, err := s.Catalog(f.ctx, f.token, 0)
	if err != nil || catalog.Version != "1.0.0" || len(catalog.Nodes) != 1 || catalog.Nodes[0].ID != 1 {
		t.Fatal("real administrator could not read the configured catalog without a licence")
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE identity_admins SET role='reseller' WHERE id=$1`, f.adminID); err != nil {
		t.Fatal("synthetic role change failed")
	}
	if _, err := s.Catalog(f.ctx, f.token, 0); !errors.Is(err, ErrForbidden) {
		t.Fatal("fresh database role was ignored after commercial gate removal")
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE identity_admins SET role='admin' WHERE id=$1`, f.adminID); err != nil {
		t.Fatal("synthetic administrator restoration failed")
	}
	if err := f.identity.Logout(f.ctx, f.token); err != nil {
		t.Fatal("synthetic session revocation failed")
	}
	if _, err := s.Catalog(f.ctx, f.token, 0); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("revoked session was accepted after commercial gate removal")
	}
}
