package httpapi

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/panel/wgservice"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
)

func TestExpiringOpenVPNRequiresARealSettingsReader(t *testing.T) {
	e := authDatabase(t)
	token, _ := authSetup(t, e)
	us, err := users.NewStore(e.pool)
	if err != nil {
		t.Fatal(err)
	}
	wg, err := postgres.NewWireGuardStore(e.pool)
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := postgres.NewSecretStore(e.pool)
	if err != nil {
		t.Fatal(err)
	}
	master := sha256.Sum256([]byte("expiring synthetic master"))
	box, err := secretbox.New(map[string][32]byte{"99999999-9999-4999-8999-999999999999": master}, "99999999-9999-4999-8999-999999999999")
	clear(master[:])
	if err != nil {
		t.Fatal(err)
	}
	keys, err := wireguard.GenerateClientKeys()
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Clear()
	const node = "11111111-1111-4111-8111-111111111111"
	const iface = "22222222-2222-4222-8222-222222222222"
	err = pgx.BeginFunc(e.ctx, e.pool, func(tx pgx.Tx) error {
		if err := us.RegisterLocationTx(e.ctx, tx, users.Location{ID: 1, NodeID: node, Name: "Synthetic main", Main: true}); err != nil {
			return err
		}
		return wg.RegisterInterfaceTx(e.ctx, tx, postgres.WGInterface{ID: iface, NodeID: node, Pool: netip.MustParsePrefix("10.95.0.0/24"), ServerAddress: netip.MustParseAddr("10.95.0.1"), PublicKey: keys.PublicKey, Endpoint: "192.0.2.1:51820", DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}})
	})
	if err != nil {
		t.Fatal(err)
	}
	service, err := wgservice.New(wgservice.Config{Pool: e.pool, Identity: e.store, Users: us, WireGuard: wg, Secrets: secrets, Box: box, Interfaces: map[string]string{node: iface}})
	if err != nil {
		t.Fatal(err)
	}
	origin := "http://127.0.0.1:18443"
	var forged [32]byte
	forged[0] = 9
	req := httptest.NewRequest(http.MethodGet, "/api/v1/users/openvpn/certificates/expiring", nil)
	req.Host = "127.0.0.1:18443"
	req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(forged[:]))
	rec := httptest.NewRecorder()
	ExpiringOpenVPN(service, e.store, origin, rec, req)
	if rec.Code != 401 || strings.Contains(rec.Body.String(), "certificate_days") {
		t.Fatal(rec.Code, rec.Body.String())
	}
	good := httptest.NewRequest(http.MethodGet, "/api/v1/users/openvpn/certificates/expiring", nil)
	good.Host = "127.0.0.1:18443"
	good.Header.Set("Authorization", "Bearer "+token)
	okRec := httptest.NewRecorder()
	ExpiringOpenVPN(service, e.store, origin, okRec, good)
	if okRec.Code != 200 || !strings.Contains(okRec.Body.String(), `"certificate_days":730`) {
		t.Fatal(okRec.Code, okRec.Body.String())
	}
	tokenProof, err := parseAuthToken(good)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(tokenProof.raw[:])
	tokenHash := tokenProof.hash
	if rows, err := service.NodeTraffic(e.ctx, tokenHash); err != nil || len(rows) != 1 || rows[0].NodeID != 1 {
		t.Fatalf("admin node traffic unavailable: %v", err)
	}
	if _, err = e.pool.Exec(e.ctx, `UPDATE identity_admins SET role='reseller' WHERE username='SyntheticAdmin'`); err != nil {
		t.Fatal(err)
	}
	if rows, err := service.NodeTraffic(e.ctx, tokenHash); err != wgservice.ErrForbidden || len(rows) != 0 {
		t.Fatalf("reseller received global node traffic: %v", err)
	}
	again := httptest.NewRequest(http.MethodGet, "/api/v1/users/openvpn/certificates/expiring", nil)
	again.Host = "127.0.0.1:18443"
	again.Header.Set("Authorization", "Bearer "+token)
	denied := httptest.NewRecorder()
	ExpiringOpenVPN(service, e.store, origin, denied, again)
	if denied.Code != 403 {
		t.Fatal(denied.Code, denied.Body.String())
	}
}
