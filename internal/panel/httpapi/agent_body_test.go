package httpapi

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"apadana.local/apadana/internal/panel/nodesvc"
)

type untouchedBody struct{ t *testing.T }

func (b untouchedBody) Read([]byte) (int, error) {
	b.t.Error("the agent body was read before the node credential was checked")
	return 0, http.ErrBodyReadAfterClose
}

func TestAgentBodiesAreNotReadForAnUnknownNode(t *testing.T) {
	e := authDatabase(t)
	nodes, err := nodesvc.New(e.pool)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := NewRemoteNodesHandler(nodes, e.store, e.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	known := strings.Repeat("ab", 32)
	if _, err = e.pool.Exec(e.ctx, `INSERT INTO user_locations(id, node_id, name, is_main) VALUES (2, '22222222-2222-4222-8222-222222222222', 'edge', false)`); err != nil {
		t.Fatal(err)
	}
	sum := nodesvc.HashSecret(known)
	if _, err = e.pool.Exec(e.ctx, `INSERT INTO remote_nodes(id, address, ssh_port, region, status, protocols, credential_hash) VALUES (2, '203.0.113.10', 22, 'a', 'active', '{wireguard}', $1)`, sum[:]); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/agent/heartbeat", "/api/v1/agent/configs"} {
		for _, credential := range []string{"", "short", strings.Repeat("cd", 32)} {
			req := httptest.NewRequest(http.MethodPost, path, untouchedBody{t})
			req.Host = mustHost(t, e.server.URL)
			req.TLS = &tls.ConnectionState{}
			if credential != "" {
				req.Header.Set("Authorization", "Bearer "+credential)
			}
			rec := httptest.NewRecorder()
			remote.ServeHTTP(rec, req)
			if rec.Code < 400 || rec.Code >= 500 {
				t.Fatal("an unknown node was not refused", path, rec.Code)
			}
		}
	}
	if err = nodes.KnownCredential(e.ctx, known); err != nil {
		t.Fatal("the enrolled node credential was refused", err)
	}
}
