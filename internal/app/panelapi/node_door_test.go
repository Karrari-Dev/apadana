package panelapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/nodeendpoint"
	"apadana.local/apadana/internal/panel/httpapi"
	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/nodesvc"
	"apadana.local/apadana/internal/panel/panelsettings"
)

func TestNodeDoorOnlyExposesUnprefixedAgentPaths(t *testing.T) {
	handler := nodeDoor(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tc := range []struct {
		path string
		code int
	}{
		{"/api/v1/agent/heartbeat", 204},
		{"/api/v1/agent/enroll", 204},
		{"/api/v1/agent/commands/ack", 204},
		{"/", 404},
		{"/login", 404},
		{"/api/v1/nodes", 404},
		{"/api/v1/settings/panel", 404},
		{"/sub/example", 404},
		{"/admin/api/v1/agent/heartbeat", 404},
		{"/api/v1/agent/../nodes", 404},
		{"/api/v1/agent/%68eartbeat", 404},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, tc.path, nil))
		if w.Code != tc.code {
			t.Errorf("%s: got %d; want %d", tc.path, w.Code, tc.code)
		}
	}
}

func TestNodeListenerSurvivesPanelListenerReplacement(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	agent, ln, budget, err := openNodeDoor(ctx, "127.0.0.1", "http://127.0.0.1:8443", nil, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/heartbeat" {
			t.Error("non-heartbeat routed to test handler")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	defer agent.Close()
	done := make(chan error, 1)
	go func() { done <- agent.Serve(ln) }()
	ping := func() {
		t.Helper()
		client := &http.Client{Timeout: time.Second}
		req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/api/v1/agent/heartbeat", nodeendpoint.Port), nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusNoContent {
			t.Fatalf("heartbeat: %d", res.StatusCode)
		}
	}
	first := httptest.NewServer(http.NotFoundHandler())
	defer first.Close()
	second := httptest.NewServer(http.NotFoundHandler())
	defer second.Close()
	panel := &panelDoor{}
	panel.use(first.Config)
	ping()
	if err := panel.replace(second.Config).Close(); err != nil {
		t.Fatal(err)
	}
	ping()
	if err := panel.replace(nil).Close(); err != nil {
		t.Fatal(err)
	}
	ping()
	budget.stop()
	if err := agent.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != http.ErrServerClosed {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("node listener did not shut down")
	}
}

func TestFixedNodeAPIWithRealEnrollmentAndHeartbeatsDuringSettingsRoundTrip(t *testing.T) {
	pool, ctx, _ := centralSinkDatabase(t)
	if _, err := pool.Exec(ctx, `INSERT INTO user_locations(id,node_id,name,is_main) VALUES (1,'11111111-1111-4111-8111-111111111111','main',true)`); err != nil {
		t.Fatal(err)
	}
	nodes, err := nodesvc.New(pool)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := identity.NewStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	const origin = "http://127.0.0.1:8443"
	handler, err := httpapi.NewRemoteNodesHandler(nodes, ids, origin)
	if err != nil {
		t.Fatal(err)
	}
	server, ln, budget, err := openNodeDoor(ctx, "127.0.0.1", origin, nil, nil, handler)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	defer server.Close()
	defer budget.stop()
	go func() { _ = server.Serve(ln) }()
	client := &http.Client{Timeout: 2 * time.Second}
	defer client.CloseIdleConnections()
	post := func(route, cred, body string) *http.Response {
		t.Helper()
		address := fmt.Sprintf("http://127.0.0.1:%d%s", nodeendpoint.Port, route)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader(body))
		if err != nil {
			t.Fatal("request initialization failed")
		}
		req.Header.Set("Content-Type", "application/json")
		if cred != "" {
			req.Header.Set("Authorization", "Bearer "+cred)
		}
		rsp, err := client.Do(req)
		if err != nil {
			t.Fatal("HTTP request failed")
		}
		return rsp
	}
	type clientNode struct {
		id         int64
		credential string
		last       time.Time
	}
	fixtures := make([]clientNode, 2)
	for i := range fixtures {
		nodeID, token, err := nodes.CreateManual(ctx, fmt.Sprintf("edge-%d", i+1), "test", fmt.Sprintf("192.0.2.%d", i+1), origin+"/admin", []string{"wireguard"}, 0, 0, "", 0, 0, 0)
		if err != nil {
			t.Fatal("manual node creation failed", err)
		}
		node, err := nodes.Get(ctx, nodeID)
		if err != nil || node.PanelURL != "http://127.0.0.1:8000" {
			t.Fatal("wrong stored node origin")
		}
		rsp := post("/api/v1/agent/enroll", "", `{"token":"`+token+`"}`)
		var body struct{ Credential string }
		err = json.NewDecoder(rsp.Body).Decode(&body)
		rsp.Body.Close()
		if rsp.StatusCode != http.StatusOK || err != nil || len(body.Credential) != 64 {
			t.Fatalf("enrollment failed: status %d", rsp.StatusCode)
		}
		fixtures[i] = clientNode{id: nodeID, credential: body.Credential}
	}
	store, err := panelsettings.Open(pool, 8443, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	store.SetBinder(func(int) (func(), func(), error) {
		return func() {}, func() {}, nil
	})
	for i, port := range []int{8443, 6501, 8443} {
		if i > 0 {
			if _, err := store.SetPort(port); err != nil {
				t.Fatal(err)
			}
			if err := store.CommitPort(port); err != nil {
				t.Fatal(err)
			}
			if _, err := store.SetPath("new-admin"); err != nil {
				t.Fatal(err)
			}
		}
		persisted, err := panelsettings.Open(pool, 8443, "127.0.0.1")
		if err != nil || persisted.Read().UIPort != port || persisted.Read().SubPort != 2099 {
			t.Fatalf("wrong persisted listener settings at port %d", port)
		}
		for j := range fixtures {
			edge := &fixtures[j]
			rsp := post("/api/v1/agent/heartbeat", edge.credential, `{"version":"1.0.0","light":true}`)
			rsp.Body.Close()
			if rsp.StatusCode != http.StatusOK {
				t.Fatalf("heartbeat failed at panel UI %d: status %d", port, rsp.StatusCode)
			}
			node, err := nodes.Get(ctx, edge.id)
			if err != nil || node.Status != "active" || node.LastHeartbeat == nil || !node.LastHeartbeat.After(edge.last) {
				t.Fatalf("heartbeat did not advance at panel UI %d", port)
			}
			edge.last = *node.LastHeartbeat
		}
	}
	for _, route := range []string{"/api/v1/nodes", "/api/v1/auth/status", "/new-admin/api/v1/agent/heartbeat", "/sub/token"} {
		rsp := post(route, "", "{}")
		rsp.Body.Close()
		if rsp.StatusCode != http.StatusNotFound {
			t.Fatalf("route passed the node listener: %s (%d)", route, rsp.StatusCode)
		}
	}
}

func TestFreshPanelInstallHonorsConfiguredUIPort(t *testing.T) {
	pool, ctx, _ := centralSinkDatabase(t)
	store, err := panelsettings.Open(pool, 6501, "panel.example.test")
	if err != nil || store.ListenPort() != 6501 || store.Read().SubPort != 2099 {
		t.Fatal("fresh database ignored the configured panel port")
	}
	if _, err := pool.Exec(ctx, `UPDATE panel_settings SET subscription_ui_port=9443 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	reopened, err := panelsettings.Open(pool, 8443, "panel.example.test")
	if err != nil || reopened.ListenPort() != 6501 || reopened.Read().SubPort != 9443 {
		t.Fatal("startup changed a configured listener")
	}
}
