package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"apadana.local/apadana/internal/panel/panelsettings"
)

func TestGeneralSettingsHTTPMatchesStoredValues(t *testing.T) {
	store := panelsettings.NewMemory(8443)
	handler := &panelSettingsHandler{store: store, allow: func(*http.Request, bool) bool { return true }}
	store.SetBinder(func(int) (func(), func(), error) { return func() {}, func() {}, nil })
	store.SetSubscriptionBinder(func(int) error { return nil })
	if err := store.EnsureSubscription(); err != nil {
		t.Fatal(err)
	}
	body := strings.NewReader(`{"locale":"fa"}`)
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/settings/panel/locale", body)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"default_locale":"fa"`) {
		t.Fatalf("locale: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/settings/panel/display-time", strings.NewReader(`{"display_calendar":"gregorian","display_timezone":"utc"}`))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"display_timezone":"utc"`) {
		t.Fatalf("time: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/settings/panel/server-address", strings.NewReader(`{"server_address":"panel.example"}`))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"effective_server_address":"panel.example"`) {
		t.Fatalf("address: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/settings/panel/port", strings.NewReader(`{"ui_port":443}`))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 409 || !strings.Contains(response.Body.String(), "TCP port 443 is not available for a browser service") {
		t.Fatalf("port: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/settings/panel", strings.NewReader(`{"path_prefix":"shop"}`))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || store.Read().PathPrefix != "shop" || !strings.Contains(response.Body.String(), `"/shop"`) {
		t.Fatalf("path: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/settings/panel/theme", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 404 {
		t.Fatal("unfinished settings route opened")
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/settings/protocols", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"protocol":"wireguard"`) || !strings.Contains(response.Body.String(), `"can_edit_port":true`) || !strings.Contains(response.Body.String(), `"label":"Cisco AnyConnect"`) || !strings.Contains(response.Body.String(), `500/udp (IKE)`) {
		t.Fatalf("protocols: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/settings/protocols/wireguard", strings.NewReader(`{"port":51820}`))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"message":"Settings saved"`) || strings.Contains(response.Body.String(), `"restarted":true`) {
		t.Fatalf("same port: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/settings/protocols/wireguard", strings.NewReader(`{"port":1}`))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 409 {
		t.Fatal("protocol port moved")
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/settings/protocols/openvpn", strings.NewReader(`{"port":443,"transport":"udp"}`))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 409 {
		t.Fatalf("443: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/settings/protocols/wireguard?status_only=true", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"config_content":""`) || !strings.Contains(response.Body.String(), `"applied_port":51820`) {
		t.Fatalf("status: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPut, "/api/v1/settings/protocols/wireguard/config", strings.NewReader(`{"content":"[Interface]\nListenPort = 51820\n"}`))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"message":"Config file saved"`) {
		t.Fatalf("same config: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/system/services/wireguard/restart", nil)
	response = httptest.NewRecorder()
	HandleServiceRestart(handler, response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"ok":false`) {
		t.Fatalf("restart: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/settings/panel/public", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"default_locale":"fa"`) {
		t.Fatalf("public: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/settings/panel/ssl", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"host_available":false`) {
		t.Fatal("ssl")
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/settings/panel/ssl", strings.NewReader(`{"hostname":"example.test","surface":"panel","mode":"auto"}`))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 400 || strings.Contains(response.Body.String(), "443") || !strings.Contains(response.Body.String(), "port 80") {
		t.Fatalf("ssl auto: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/settings/panel/ssl", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"hostname":"example.test"`) || !strings.Contains(response.Body.String(), `"status":"error"`) || strings.Contains(response.Body.String(), "PRIVATE KEY") {
		t.Fatalf("ssl list: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/settings/panel/telegram", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"configured":false`) {
		t.Fatal("telegram")
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/settings/protocols/l2tp/rotations/current", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || strings.TrimSpace(response.Body.String()) != "null" {
		t.Fatalf("rotation: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPut, "/api/v1/settings/protocols/openvpn/config", strings.NewReader(`{"content":"x","restart":true}`))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 409 {
		t.Fatal("config rewrite accepted")
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/settings/panel/subscription", strings.NewReader(`{"subscription_path_prefix":"clients","subscription_server_address":"sub.example"}`))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"subscription_path_prefix":"clients"`) || !strings.Contains(response.Body.String(), `http://sub.example:2099/clients/`) || !strings.Contains(response.Body.String(), `"phase":"applied"`) {
		t.Fatalf("subscription: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/settings/panel/subscription", strings.NewReader(`{"subscription_ui_port":443}`))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 400 || store.Read().SubPort == 443 {
		t.Fatalf("subscription 443: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPut, "/api/v1/settings/panel/sub-appearance/brand", strings.NewReader(`{"name":"Shop","welcome_text":"hello","support_contact":"apadana","channel_url":"t.me/apadana"}`))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"name":"Shop"`) || !strings.Contains(response.Body.String(), `"support_contact":"@apadana"`) {
		t.Fatalf("brand: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/settings/panel/sub-appearance", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"inherit":true`) || !strings.Contains(response.Body.String(), `"name":"Shop"`) {
		t.Fatal("appearance")
	}
}
