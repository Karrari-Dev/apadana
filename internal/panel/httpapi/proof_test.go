package httpapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"apadana.local/apadana/internal/app/sslhost"
	"apadana.local/apadana/internal/panel/nodesvc"
	"apadana.local/apadana/internal/panel/panelsettings"
	"apadana.local/apadana/internal/panel/protocolsettings"
	"apadana.local/apadana/internal/panel/resellersvc"
	"apadana.local/apadana/internal/panel/wgservice"
)

func TestProofResellerSessionAppearanceAllocationAndHTTPS(t *testing.T) {
	e := authDatabase(t)
	_, csrf := authSetup(t, e)
	store, err := resellersvc.Open(e.pool, e.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	users := &wgservice.Service{}
	handler, err := NewResellersHandler(store, users, e.store, e.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := nodesvc.New(e.pool)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := NewRemoteNodesHandler(nodes, e.store, e.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.pool.Exec(e.ctx, `INSERT INTO user_locations(id, node_id, name, is_main) VALUES
		(1, '11111111-1111-4111-8111-111111111111', 'panel', true),
		(2, '22222222-2222-4222-8222-222222222222', 'edge', false),
		(3, '33333333-3333-4333-8333-333333333333', 'far', false)`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.pool.Exec(e.ctx, `INSERT INTO remote_nodes(id, address, ssh_port, region, status, protocols) VALUES
		(2, '203.0.113.10', 22, 'a', 'active', '{wireguard}'),
		(3, '203.0.113.11', 22, 'b', 'active', '{wireguard}')`)
	if err != nil {
		t.Fatal(err)
	}
	BindResellerNodes(remote)
	prevNodes := SetResellerNodes
	SetResellerNodes = store.Allowed
	t.Cleanup(func() { SetResellerNodes = prevNodes })
	adminHost := mustHost(t, e.server.URL)
	panel, sub := 15021, 15022
	created := proofResellerCall(t, handler, http.MethodPost, "/api/v1/resellers", e, adminHost, csrf, true, map[string]any{
		"username": "capshop", "password": "Shoppass1", "allowed_protocols": []string{"wireguard"},
		"panel_port": panel, "sub_port": sub, "cap_allocation": true, "traffic_pool_bytes": 0,
	})
	if created.Code != 400 || !strings.Contains(created.Body.String(), "ALLOCATION_CAP_REQUIRES_POOL") {
		t.Fatal(created.Code, created.Body.String())
	}
	omitted := proofResellerCall(t, handler, http.MethodPost, "/api/v1/resellers", e, adminHost, csrf, true, map[string]any{
		"username": "omitshop", "password": "Shoppass1", "allowed_protocols": []string{"wireguard"},
		"panel_port": 15051, "sub_port": 15052, "cap_allocation": true,
	})
	if omitted.Code != 400 || !strings.Contains(omitted.Body.String(), "ALLOCATION_CAP_REQUIRES_POOL") {
		t.Fatal(omitted.Code, omitted.Body.String())
	}
	created = proofResellerCall(t, handler, http.MethodPost, "/api/v1/resellers", e, adminHost, csrf, true, map[string]any{
		"username": "capshop", "password": "Shoppass1", "allowed_protocols": []string{"wireguard"},
		"panel_port": panel, "sub_port": sub, "allowed_node_ids": []int64{2},
	})
	if created.Code != 201 {
		t.Fatal(created.Code, created.Body.String())
	}
	var item map[string]any
	if json.Unmarshal(created.Body.Bytes(), &item) != nil {
		t.Fatal(created.Body.String())
	}
	id := int64(item["id"].(float64))
	if _, err = e.pool.Exec(e.ctx, `INSERT INTO user_accounts(resource_id, username, owner_id, tags, policy, active, deleted, revision, create_input, create_digest)
		VALUES (gen_random_uuid(), 'unlimitedone', $1, '{}', '{"volume_bytes":null}', true, false, 1, '\x01', decode(repeat('ab',32),'hex'))`, id); err != nil {
		t.Fatal(err)
	}
	poolSmall := int64(1000)
	updated := proofResellerCall(t, handler, http.MethodPatch, "/api/v1/resellers/"+strconv.FormatInt(id, 10), e, adminHost, csrf, true, map[string]any{
		"cap_allocation": true, "traffic_pool_bytes": poolSmall,
	})
	if updated.Code != 400 || !strings.Contains(updated.Body.String(), "ALLOCATION_CAP_UNLIMITED_EXISTING") {
		t.Fatal(updated.Code, updated.Body.String())
	}
	if _, err = e.pool.Exec(e.ctx, `UPDATE user_accounts SET policy='{"volume_bytes":80}' WHERE username='unlimitedone'`); err != nil {
		t.Fatal(err)
	}
	updated = proofResellerCall(t, handler, http.MethodPatch, "/api/v1/resellers/"+strconv.FormatInt(id, 10), e, adminHost, csrf, true, map[string]any{
		"cap_allocation": true, "traffic_pool_bytes": 50,
	})
	if updated.Code != 400 || !strings.Contains(updated.Body.String(), "ALLOCATION_CAP_POOL_TOO_SMALL") {
		t.Fatal(updated.Code, updated.Body.String())
	}
	updated = proofResellerCall(t, handler, http.MethodPatch, "/api/v1/resellers/"+strconv.FormatInt(id, 10), e, adminHost, csrf, true, map[string]any{
		"cap_allocation": true, "traffic_pool_bytes": 80,
	})
	if updated.Code != 200 || !strings.Contains(updated.Body.String(), `"allocated_bytes":80`) {
		t.Fatal(updated.Code, updated.Body.String())
	}
	var allocated int64
	if err = e.pool.QueryRow(e.ctx, `SELECT allocated_bytes FROM resellers WHERE id=$1`, id).Scan(&allocated); err != nil || allocated != 80 {
		t.Fatal(allocated, err)
	}
	if _, err = e.pool.Exec(e.ctx, `INSERT INTO user_accounts(resource_id, username, owner_id, tags, policy, active, deleted, revision, create_input, create_digest)
		VALUES (gen_random_uuid(), 'zerovolume', $1, '{}', '{"volume_bytes":0}', true, false, 1, '\x01', decode(repeat('ab',32),'hex'))`, id); err != nil {
		t.Fatal(err)
	}
	listed := proofResellerCall(t, handler, http.MethodGet, "/api/v1/resellers", e, adminHost, csrf, true, nil)
	if listed.Code != 200 || !strings.Contains(listed.Body.String(), `"unlimited_user_count":1`) {
		t.Fatal(listed.Code, listed.Body.String())
	}
	cleared := proofResellerCall(t, handler, http.MethodPatch, "/api/v1/resellers/"+strconv.FormatInt(id, 10), e, adminHost, csrf, true, map[string]any{
		"clear_traffic_pool": true,
	})
	if cleared.Code != 200 || !strings.Contains(cleared.Body.String(), `"cap_allocation":false`) {
		t.Fatal(cleared.Code, cleared.Body.String())
	}
	clash := proofResellerCall(t, handler, http.MethodPost, "/api/v1/resellers", e, adminHost, csrf, true, map[string]any{
		"username": "clashshop", "password": "Shoppass1", "allowed_protocols": []string{"wireguard"},
		"panel_port": 15041, "sub_port": sub,
	})
	if clash.Code != 409 || !strings.Contains(clash.Body.String(), "already assigned to another reseller") {
		t.Fatal("shared sub port", clash.Code, clash.Body.String())
	}
	panelPort := proofResellerCall(t, handler, http.MethodPost, "/api/v1/resellers", e, adminHost, csrf, true, map[string]any{
		"username": "panelport", "password": "Shoppass1", "allowed_protocols": []string{"wireguard"},
		"panel_port": 15061, "sub_port": 8443,
	})
	if panelPort.Code != 409 || !strings.Contains(panelPort.Body.String(), "already assigned to the main panel") {
		t.Fatal("panel port collision", panelPort.Code, panelPort.Body.String())
	}
	otherPanel, otherSub := 15031, 15032
	other := proofResellerCall(t, handler, http.MethodPost, "/api/v1/resellers", e, adminHost, csrf, true, map[string]any{
		"username": "othershop", "password": "Shoppass1", "allowed_protocols": []string{"wireguard"},
		"panel_port": otherPanel, "sub_port": otherSub, "allowed_node_ids": []int64{3},
	})
	if other.Code != 201 {
		t.Fatal(other.Code, other.Body.String())
	}
	if err = store.Refresh(e.ctx); err != nil {
		t.Fatal(err)
	}
	var expired int
	prevExpired := resellersvc.OnResellerExpired
	resellersvc.OnResellerExpired = func(name string, at time.Time) {
		if name == "capshop" {
			expired++
			if !at.Equal(time.Date(2020, 1, 2, 3, 4, 0, 0, time.UTC)) {
				t.Errorf("expiry format %s", at)
			}
		}
	}
	t.Cleanup(func() { resellersvc.OnResellerExpired = prevExpired })
	if _, err = e.pool.Exec(e.ctx, `UPDATE resellers SET expires_at='2020-01-02 03:04:00+00', expiry_alerted=false WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	store.Settle(e.ctx)
	store.Settle(e.ctx)
	if expired != 1 {
		t.Fatal(expired)
	}
	proofSubscriptionReload(t, store, sub)
	prevAdmit, prevExtra := loginAdmit, extraLoginOrigin
	SetLoginAdmit(store.AdmitLogin)
	SetExtraLoginOrigin(func(value string) bool {
		parsed, parseErr := url.Parse(value)
		return parseErr == nil && store.ExtraHost(parsed.Host)
	})
	t.Cleanup(func() {
		SetLoginAdmit(prevAdmit)
		SetExtraLoginOrigin(prevExtra)
	})
	auth := e.server.Config.Handler
	resellerHost := "127.0.0.1:" + strconv.Itoa(panel)
	adminLogin := proofAuth(t, auth, e.server.URL, resellerHost, "SyntheticAdmin", "SyntheticPassword7", false)
	if adminLogin.Code != 401 {
		t.Fatal("admin on reseller door", adminLogin.Code, adminLogin.Body.String())
	}
	shopLogin := proofAuth(t, auth, e.server.URL, adminHost, "capshop", "Shoppass1", true)
	if shopLogin.Code != 401 {
		t.Fatal("reseller on admin door", shopLogin.Code, shopLogin.Body.String())
	}
	shopLogin = proofAuth(t, auth, e.server.URL, resellerHost, "capshop", "Shoppass1", false)
	if shopLogin.Code != 200 {
		t.Fatal("reseller login", shopLogin.Code, shopLogin.Body.String())
	}
	shopCookie := shopLogin.Result().Cookies()
	otherHost := "127.0.0.1:" + strconv.Itoa(otherPanel)
	otherLogin := proofAuth(t, auth, e.server.URL, otherHost, "othershop", "Shoppass1", false)
	if otherLogin.Code != 200 {
		t.Fatal("other login", otherLogin.Code, otherLogin.Body.String())
	}
	if _, err := e.pool.Exec(e.ctx, `INSERT INTO remote_usage(node_id, username, upload_bytes, download_bytes)
		VALUES (2, 'otherownersfixture', 7654, 3210)`); err != nil {
		t.Fatal(err)
	}
	for _, request := range []struct {
		handler http.Handler
		path    string
	}{
		{handler, "/api/v1/resellers/me/nodes"},
		{remote, "/api/v1/nodes?assignable=true"},
	} {
		got := proofSessionCall(t, request.handler, http.MethodGet, request.path, resellerHost, shopCookie, nil, false)
		if got.Code != 200 || !strings.Contains(got.Body.String(), `"id":2`) ||
			strings.Contains(got.Body.String(), `"id":3`) || strings.Contains(got.Body.String(), `"usage"`) ||
			strings.Contains(got.Body.String(), "otherownersfixture") {
			t.Fatalf("unexpected reseller node payload (%d)", got.Code)
		}
	}
	fullNodes := proofResellerCall(t, remote, http.MethodGet, "/api/v1/nodes", e, adminHost, csrf, true, nil)
	if fullNodes.Code != 200 || !strings.Contains(fullNodes.Body.String(), "otherownersfixture") {
		t.Fatalf("admin node report missing expected usage (%d)", fullNodes.Code)
	}
	me := proofSessionCall(t, handler, http.MethodGet, "/api/v1/resellers/me/nodes", resellerHost, shopCookie, nil, false)
	if me.Code != 200 || !strings.Contains(me.Body.String(), `"id":2`) || strings.Contains(me.Body.String(), `"id":3`) {
		t.Fatal(me.Code, me.Body.String())
	}
	foreign := proofSessionCall(t, handler, http.MethodGet, "/api/v1/resellers/me/nodes", otherHost, otherLogin.Result().Cookies(), nil, false)
	if foreign.Code != 200 || strings.Contains(foreign.Body.String(), `"id":2`) || !strings.Contains(foreign.Body.String(), `"id":3`) {
		t.Fatal(foreign.Code, foreign.Body.String())
	}
	adminNodes := proofResellerCall(t, handler, http.MethodGet, "/api/v1/resellers/me/nodes", e, adminHost, csrf, true, nil)
	if adminNodes.Code != 404 {
		t.Fatal("admin self", adminNodes.Code, adminNodes.Body.String())
	}
	adminList := proofSessionCall(t, handler, http.MethodGet, "/api/v1/resellers", resellerHost, shopCookie, nil, false)
	if adminList.Code != 403 {
		t.Fatal("reseller admin list", adminList.Code, adminList.Body.String())
	}
	const visibilityPath = "/api/v1/resellers/me/sub-appearance/app-visibility"
	visibility := proofSessionCall(t, handler, http.MethodPut, visibilityPath, resellerHost, shopCookie, []byte(`{"wireguard":{"ios":true,"linux":false}}`), false)
	if visibility.Code != 200 || !strings.Contains(visibility.Body.String(), `"app_visibility":{"wireguard":{"ios":true}}`) || !strings.Contains(visibility.Body.String(), `"inherit":true`) {
		t.Fatal("reseller visibility", visibility.Code, visibility.Body.String())
	}
	for _, raw := range []string{
		`null`, `{"wireguard":null}`, `{"wireguard":{"ios":null}}`,
		`{"wireguard":{"unknown":true}}`, `{"unknown":{"linux":true}}`,
		`{"wireguard":{"linux":"https://example.test/x"}}`,
	} {
		got := proofSessionCall(t, handler, http.MethodPut, visibilityPath, resellerHost, shopCookie, []byte(raw), false)
		if got.Code != 400 {
			t.Fatal("invalid visibility", got.Code, got.Body.String())
		}
	}
	ownLook := proofSessionCall(t, handler, http.MethodGet, "/api/v1/resellers/me/sub-appearance", resellerHost, shopCookie, nil, false)
	foreignLook := proofSessionCall(t, handler, http.MethodGet, "/api/v1/resellers/me/sub-appearance", otherHost, otherLogin.Result().Cookies(), nil, false)
	if ownLook.Code != 200 || !strings.Contains(ownLook.Body.String(), `"wireguard":{"ios":true}`) ||
		foreignLook.Code != 200 || !strings.Contains(foreignLook.Body.String(), `"app_visibility":{}`) {
		t.Fatal("reseller visibility isolation", ownLook.Code, ownLook.Body.String(), foreignLook.Code, foreignLook.Body.String())
	}
	if got := proofResellerCall(t, handler, http.MethodPut, visibilityPath, e, adminHost, csrf, true, map[string]any{}); got.Code != 404 {
		t.Fatal("admin cannot mutate reseller self visibility", got.Code)
	}
	theme := []byte(`{"kind":"apadana-theme","version":1}`)
	for _, step := range []struct {
		method, path string
		body         []byte
		want         string
	}{
		{http.MethodGet, "/api/v1/resellers/me/panel-appearance", nil, `"kind":"apadana-theme"`},
		{http.MethodPut, "/api/v1/resellers/me/panel-appearance/theme", theme, `"kind":"apadana-theme"`},
		{http.MethodPost, "/api/v1/resellers/me/panel-appearance/theme/reset", nil, `"kind":"apadana-theme"`},
		{http.MethodGet, "/api/v1/resellers/me/sub-appearance", nil, `"inherit":true`},
		{http.MethodPut, "/api/v1/resellers/me/sub-appearance/inherit", []byte(`{"inherit":false}`), `"inherit":false`},
		{http.MethodPut, "/api/v1/resellers/me/sub-appearance/theme", theme, `"kind":"apadana-theme"`},
		{http.MethodPost, "/api/v1/resellers/me/sub-appearance/theme/reset", nil, `"kind":"apadana-theme"`},
		{http.MethodPut, "/api/v1/resellers/me/sub-appearance/brand", []byte(`{"name":"Shop Brand","welcome_text":"hello","support_contact":"help","channel_url":"https://example.com"}`), `"name":"Shop Brand"`},
		{http.MethodPut, "/api/v1/resellers/me/sub-appearance/brand", []byte(`{"name":"Shop Brand","welcome_text":"` + strings.Repeat("x", 281) + `","support_contact":"help","channel_url":"https://example.com"}`), ""},
	} {
		got := proofSessionCall(t, handler, step.method, step.path, resellerHost, shopCookie, step.body, false)
		if step.want == "" {
			if got.Code != 400 {
				t.Fatal(step.path, got.Code, got.Body.String())
			}
			continue
		}
		if got.Code != 200 || !strings.Contains(got.Body.String(), step.want) {
			t.Fatal(step.path, got.Code, got.Body.String())
		}
	}
	naked := httptest.NewRequest(http.MethodPut, "/api/v1/resellers/me/sub-appearance/brand", bytes.NewReader([]byte(`{"name":"Shop Brand","welcome_text":"hello","support_contact":"help","channel_url":"https://example.com"}`)))
	naked.Host = resellerHost
	naked.Header.Set("Content-Type", "application/json")
	for _, cookie := range shopCookie {
		naked.AddCookie(cookie)
	}
	rejected := httptest.NewRecorder()
	handler.ServeHTTP(rejected, naked)
	if rejected.Code != 403 {
		t.Fatal("missing origin", rejected.Code, rejected.Body.String())
	}
	png := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xde, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41, 0x54, 0x08, 0xd7, 0x63, 0xf8, 0xcf, 0xc0, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x18, 0xdd, 0x8d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82}
	var logoBody bytes.Buffer
	form := multipart.NewWriter(&logoBody)
	part, err := form.CreateFormFile("file", "logo.png")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = part.Write(png); err != nil {
		t.Fatal(err)
	}
	_ = form.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/resellers/me/sub-appearance/brand/logo", &logoBody)
	req.Host = resellerHost
	req.Header.Set("Content-Type", form.FormDataContentType())
	req.Header.Set("Origin", "http://"+resellerHost)
	for _, cookie := range shopCookie {
		req.AddCookie(cookie)
		if strings.Contains(cookie.Name, "csrf") {
			req.Header.Set("X-CSRF-Token", cookie.Value)
		}
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"has_logo":true`) || !strings.Contains(rec.Body.String(), `"logo_rev":"`) {
		t.Fatal(rec.Code, rec.Body.String())
	}
	bad := httptest.NewRequest(http.MethodPost, "/api/v1/resellers/me/sub-appearance/brand/logo", strings.NewReader("not-multipart"))
	bad.Host = resellerHost
	bad.Header.Set("Content-Type", "text/plain")
	bad.Header.Set("Origin", "http://"+resellerHost)
	for _, cookie := range shopCookie {
		bad.AddCookie(cookie)
		if strings.Contains(cookie.Name, "csrf") {
			bad.Header.Set("X-CSRF-Token", cookie.Value)
		}
	}
	badRec := httptest.NewRecorder()
	handler.ServeHTTP(badRec, bad)
	if badRec.Code != 400 {
		t.Fatal(badRec.Code, badRec.Body.String())
	}
	read := httptest.NewRequest(http.MethodGet, "/api/v1/resellers/me/sub-appearance/brand/logo", nil)
	read.Host = resellerHost
	for _, cookie := range shopCookie {
		read.AddCookie(cookie)
	}
	gotLogo := httptest.NewRecorder()
	handler.ServeHTTP(gotLogo, read)
	if gotLogo.Code != 200 || gotLogo.Body.String() != string(png) {
		t.Fatal(gotLogo.Code, gotLogo.Body.Len())
	}
	mem := panelsettings.NewMemory(8443)
	root := t.TempDir()
	mem.SetSSLRoot(root)
	prevLock := PanelHTTPSLocked
	PanelHTTPSLocked = mem.PanelLocked
	t.Cleanup(func() { PanelHTTPSLocked = prevLock })
	status := proofResellerCall(t, handler, http.MethodGet, "/api/v1/resellers/https-status", e, adminHost, csrf, true, nil)
	if status.Code != 200 || !strings.Contains(status.Body.String(), `"panel_https_locked":false`) {
		t.Fatal(status.Code, status.Body.String())
	}
	certPEM, keyPEM := proofCert(t, "panel.example.com")
	mem.SetCertificateImporter(func(line string) error {
		req, err := sslhost.ParseImport(line)
		if err != nil {
			return err
		}
		dir := filepath.Join(sslhost.Dir(root, req.Surface, req.ResellerID, req.Hostname), "manual")
		return sslhost.Write(dir, certPEM, keyPEM)
	})
	if _, err = mem.IssueSSL(panelsettings.SSLIssue{Hostname: "panel.example.com", Surface: "panel", Mode: "manual", CertificatePath: "/root/cert.crt", PrivateKeyPath: "/root/private.key"}); err != nil {
		t.Fatal(err)
	}
	status = proofResellerCall(t, handler, http.MethodGet, "/api/v1/resellers/https-status", e, adminHost, csrf, true, nil)
	if status.Code != 200 || !strings.Contains(status.Body.String(), `"panel_https_locked":true`) {
		t.Fatal(status.Code, status.Body.String())
	}
	if _, err = mem.DisableSSL(1); err != nil {
		t.Fatal(err)
	}
	status = proofResellerCall(t, handler, http.MethodGet, "/api/v1/resellers/https-status", e, adminHost, csrf, true, nil)
	if status.Code != 200 || !strings.Contains(status.Body.String(), `"panel_https_locked":false`) {
		t.Fatal(status.Code, status.Body.String())
	}
}

func TestProofL2TPRotationMatchesThePanelShape(t *testing.T) {
	e := authDatabase(t)
	_, csrf := authSetup(t, e)
	settings, err := panelsettings.Open(e.pool, 8443, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewPanelSettingsHandler(settings, e.store, e.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	prevExchange := protocolsettings.Exchange
	prevNodes := protocolsettings.PSKNodes
	protocolsettings.UsePSKStore(nil)
	protocolsettings.Exchange = func(string, int, int, string, string) (string, error) { return "", nil }
	protocolsettings.PSKNodes = func() []protocolsettings.PSKNode {
		return []protocolsettings.PSKNode{{ID: 2, Name: "edge", Online: true}, {ID: 3, Name: "far", Online: false}}
	}
	t.Cleanup(func() {
		protocolsettings.Exchange = prevExchange
		protocolsettings.PSKNodes = prevNodes
		protocolsettings.UsePSKStore(nil)
	})
	host := mustHost(t, e.server.URL)
	saved := proofSettingsCall(t, handler, http.MethodPatch, "/api/v1/settings/protocols/l2tp", e, host, csrf, map[string]any{"ipsec_psk": "proof-psk"})
	if saved.Code != 200 || !strings.Contains(saved.Body.String(), `"psk_rotation"`) {
		t.Fatal(saved.Code, saved.Body.String())
	}
	var result struct {
		PSK json.RawMessage `json:"psk_rotation"`
	}
	if json.Unmarshal(saved.Body.Bytes(), &result) != nil {
		t.Fatal(saved.Body.String())
	}
	assertPSKShape(t, result.PSK, "pending", 1, 2)
	var rotation struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(result.PSK, &rotation) != nil || rotation.ID == "" {
		t.Fatal(string(result.PSK))
	}
	current := proofSettingsCall(t, handler, http.MethodGet, "/api/v1/settings/protocols/l2tp/rotations/current", e, host, csrf, nil)
	if current.Code != 200 {
		t.Fatal(current.Code, current.Body.String())
	}
	protocolsettings.NoteApplied(2, "not-this")
	current = proofSettingsCall(t, handler, http.MethodGet, "/api/v1/settings/protocols/l2tp/rotations/current", e, host, csrf, nil)
	assertPSKShape(t, current.Body.Bytes(), "pending", 1, 2)
	protocolsettings.NoteApplied(2, rotation.ID)
	protocolsettings.AdvancePSK()
	current = proofSettingsCall(t, handler, http.MethodGet, "/api/v1/settings/protocols/l2tp/rotations/current", e, host, csrf, nil)
	assertPSKShape(t, current.Body.Bytes(), "partial", 2, 0)
	if !strings.Contains(current.Body.String(), `"error":"offline"`) || !strings.Contains(current.Body.String(), `"name":"far"`) {
		t.Fatal(current.Body.String())
	}
	protocolsettings.PSKNodes = func() []protocolsettings.PSKNode {
		return []protocolsettings.PSKNode{{ID: 2, Name: "edge", Online: true}, {ID: 3, Name: "far", Online: true}}
	}
	protocolsettings.NoteApplied(3, rotation.ID)
	current = proofSettingsCall(t, handler, http.MethodGet, "/api/v1/settings/protocols/l2tp/rotations/current", e, host, csrf, nil)
	assertPSKShape(t, current.Body.Bytes(), "applied", 3, 0)
}

func assertPSKShape(t *testing.T, raw []byte, status string, applied, pending int) {
	t.Helper()
	var body struct {
		ID       string `json:"id"`
		Sequence int    `json:"sequence"`
		Status   string `json:"status"`
		Total    int    `json:"total"`
		Applied  int    `json:"applied"`
		Pending  int    `json:"pending"`
		Failed   int    `json:"failed"`
		Hosts    []struct {
			NodeID int64  `json:"node_id"`
			Name   string `json:"name"`
			Status string `json:"status"`
			Error  string `json:"error"`
		} `json:"hosts"`
	}
	if json.Unmarshal(raw, &body) != nil || body.Status != status || body.Total != 3 || body.Applied != applied || body.Pending != pending || len(body.Hosts) != 3 || body.Hosts[0].NodeID != 1 || body.Hosts[0].Status != "applied" || body.ID == "" || body.Sequence < 1 {
		t.Fatal(status, string(raw))
	}
}

func proofResellerCall(t *testing.T, handler http.Handler, method, path string, e *authPGEnv, host, csrf string, tlsOn bool, payload any) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, body)
	req.Host = host
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", e.server.URL)
		req.Header.Set("X-CSRF-Token", csrf)
	}
	if tlsOn {
		req.TLS = &tls.ConnectionState{}
	}
	parsed, err := url.Parse(e.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, cookie := range e.client.Jar.Cookies(parsed) {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func proofSessionCall(t *testing.T, handler http.Handler, method, path, host string, cookies []*http.Cookie, body []byte, tlsOn bool) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Host = host
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Origin", "http://"+host)
		for _, cookie := range cookies {
			if strings.Contains(cookie.Name, "csrf") {
				req.Header.Set("X-CSRF-Token", cookie.Value)
			}
		}
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	if tlsOn {
		req.TLS = &tls.ConnectionState{}
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func proofAuth(t *testing.T, handler http.Handler, origin, host, username, password string, tlsOn bool) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(map[string]string{"username": username, "password": password})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(raw))
	req.Host = host
	req.Header.Set("Content-Type", "application/json")
	if tlsOn {
		req.TLS = &tls.ConnectionState{}
	}
	_ = origin
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func proofSettingsCall(t *testing.T, handler http.Handler, method, path string, e *authPGEnv, host, csrf string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	return proofResellerCall(t, handler, method, path, e, host, csrf, true, payload)
}

func mustHost(t *testing.T, raw string) string {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Host
}

func proofSubscriptionReload(t *testing.T, store *resellersvc.Store, port int) {
	t.Helper()
	certA, keyA := proofCert(t, "a.example")
	certB, keyB := proofCert(t, "b.example")
	pairA, err := tls.X509KeyPair([]byte(certA), []byte(keyA))
	if err != nil {
		t.Fatal(err)
	}
	pairB, err := tls.X509KeyPair([]byte(certB), []byte(keyB))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	current := &tls.Config{Certificates: []tls.Certificate{pairA}, MinVersion: tls.VersionTLS12}
	store.SetTLS(func(int) *tls.Config {
		mu.Lock()
		defer mu.Unlock()
		return current
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go store.ServeSubscriptions(ctx, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	name := func() string {
		conn, err := tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
		if err != nil {
			return ""
		}
		defer conn.Close()
		if len(conn.ConnectionState().PeerCertificates) == 0 {
			return ""
		}
		return conn.ConnectionState().PeerCertificates[0].Subject.CommonName
	}
	deadline := time.Now().Add(2 * time.Second)
	for name() != "a.example" && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if name() != "a.example" {
		t.Fatal("first certificate")
	}
	mu.Lock()
	current = &tls.Config{Certificates: []tls.Certificate{pairB}, MinVersion: tls.VersionTLS12}
	mu.Unlock()
	store.RestartListeners()
	deadline = time.Now().Add(6 * time.Second)
	for name() != "b.example" && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if name() != "b.example" {
		t.Fatal("certificate was not reloaded")
	}
}

func proofCert(t *testing.T, host string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return string(cert), string(keyPEM)
}
