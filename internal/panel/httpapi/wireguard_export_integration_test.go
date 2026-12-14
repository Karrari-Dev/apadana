package httpapi

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/panel/wgservice"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
)

func TestWireGuardExportHTTPPGTLSStages(t *testing.T) {
	wireGuardExportHTTPPGStages(t, false)
}

func wireGuardExportHTTPPGStages(t *testing.T, plaintext bool) {
	e := authDatabase(t, plaintext)
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal("synthetic session entropy")
	}
	defer clear(raw[:])
	hash := hashSession(raw)
	text := base64.RawURLEncoding.EncodeToString(raw[:])
	phc := "$argon2id$v=19$m=65536,t=3,p=4$" + base64.RawStdEncoding.EncodeToString(make([]byte, 16)) + "$" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	if _, err := e.store.Setup(e.ctx, "ExportFixtureAdmin", phc, hash, time.Now().Add(time.Hour)); err != nil {
		t.Fatal("synthetic stored identity unavailable")
	}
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
	master := sha256.Sum256([]byte("independent synthetic HTTP config master"))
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
		t.Fatal("synthetic placement metadata unavailable")
	}
	service, err := wgservice.New(wgservice.Config{Pool: e.pool, Identity: e.store, Users: us, WireGuard: wg, Secrets: secrets, Box: box, Interfaces: map[string]string{node: iface}})
	if err != nil {
		t.Fatal(err)
	}
	created, err := service.Create(e.ctx, hash, "33333333-3333-4333-8333-333333333333", wgservice.CreateInput{Username: "http_export_user", Policy: users.Policy{WireGuardEnabled: true, ConnectionMode: "unlimited", ExpiryType: "none"}, Active: true, NodeIDs: []int64{1}})
	if err != nil {
		t.Fatal("real desired user create failed")
	}
	var delegate atomic.Value
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { delegate.Load().(http.Handler).ServeHTTP(w, r) }))
	if plaintext {
		server.Start()
	} else {
		server.StartTLS()
	}
	t.Cleanup(server.Close)
	h, err := NewWireGuardExportHandler(service, server.URL)
	if err != nil {
		t.Fatal(err)
	}
	delegate.Store(h)
	client := server.Client()
	client.Timeout = 8 * time.Second
	path := fmt.Sprintf("/api/v1/users/%d/wireguard/config?node_id=1", created.Account.ID)
	call := func(cookie bool) (int, map[string]json.RawMessage, http.Header) {
		t.Helper()
		req, err := http.NewRequestWithContext(e.ctx, http.MethodGet, server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if cookie {
			req.AddCookie(&http.Cookie{Name: "apadana_session", Value: text})
		} else {
			req.Header.Set("Authorization", "Bearer "+text)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal("real TLS export request failed")
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 16385))
		if err != nil || len(body) > 16384 {
			t.Fatal("export response bounds")
		}
		defer clear(body)
		var dto map[string]json.RawMessage
		if json.Unmarshal(body, &dto) != nil {
			t.Fatal("export response JSON")
		}
		if resp.StatusCode != 200 && (strings.Contains(string(body), "PrivateKey") || strings.Contains(string(body), "PresharedKey")) {
			t.Fatal("sensitive error response")
		}
		return resp.StatusCode, dto, resp.Header
	}
	t.Run("before_applied_receipt", func(t *testing.T) {
		if code, _, _ := call(false); code != 409 {
			t.Fatal("export allowed before applied proof")
		}
	})

	queue := postgres.NewQueue(e.pool)
	deliveries, err := queue.Claim(e.ctx, node, 1, time.Minute)
	if err != nil || len(deliveries) != 1 {
		t.Fatal("synthetic worker claim unavailable")
	}
	if err = pgx.BeginFunc(e.ctx, e.pool, func(tx pgx.Tx) error { _, err := wg.CompleteTx(e.ctx, tx, deliveries[0]); return err }); err != nil {
		t.Fatal("synthetic applied fixture unavailable")
	}
	var expectedContent string
	t.Run("exact_private_response", func(t *testing.T) {
		code, dto, headers := call(false)
		if code != 200 || len(dto) != 6 {
			t.Fatal("existing UI response contract changed")
		}
		var profiles []struct {
			Filename  string `json:"filename"`
			Content   string `json:"content"`
			QRPayload string `json:"qr_payload"`
		}
		if json.Unmarshal(dto["profiles"], &profiles) != nil || len(profiles) != 1 {
			t.Fatal("a single-profile user does not list exactly one profile download")
		}
		var content, qr, username, filename string
		var nodeID int64
		if json.Unmarshal(dto["content"], &content) != nil || json.Unmarshal(dto["qr_payload"], &qr) != nil || json.Unmarshal(dto["username"], &username) != nil || json.Unmarshal(dto["filename"], &filename) != nil || json.Unmarshal(dto["node_id"], &nodeID) != nil {
			t.Fatal("typed export response")
		}
		if qr != content || !strings.Contains(content, "PrivateKey = ") || !strings.Contains(content, "PresharedKey = ") || username != "http_export_user" || nodeID != 1 || !strings.HasSuffix(filename, ".conf") {
			t.Fatal("export body contract")
		}
		if profiles[0].Content != content || profiles[0].QRPayload != content || profiles[0].Filename != filename {
			t.Fatal("the single profile download differs from the main config")
		}
		if !strings.Contains(headers.Get("Cache-Control"), "private") || !strings.Contains(headers.Get("Cache-Control"), "no-store") || headers.Get("Referrer-Policy") != "no-referrer" {
			t.Fatal("private response policy")
		}
		expectedContent = content
	})
	t.Run("cookie_same_config", func(t *testing.T) {
		code, dto, _ := call(true)
		var got string
		_ = json.Unmarshal(dto["content"], &got)
		if code != 200 || got != expectedContent {
			t.Fatal("cookie export changed identity or keys")
		}
	})
	t.Run("disabled_account", func(t *testing.T) {
		_, err := service.Change(e.ctx, hash, "44444444-4444-4444-8444-444444444444", created.Account.ID, created.Account.Revision, wgservice.ChangeInput{Active: users.Field[bool]{Present: true, Value: false}})
		if err != nil {
			t.Fatal("synthetic disable intent failed")
		}
		if code, _, _ := call(false); code != 409 {
			t.Fatal("disabled account exported config")
		}
	})
	t.Run("current_session_revoked", func(t *testing.T) {
		if err := e.store.Logout(e.ctx, hash); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := call(false); code != 401 {
			t.Fatal("revoked session exported config")
		}
	})
}
