package telegramalert

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/panelsettings"
)

func TestAlertsPostThePythonTextAndHonorToggles(t *testing.T) {
	var got []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/bot12345:abcdefghijklmnopqrstuvwxyz/sendMessage" {
			t.Errorf("path %s", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		var msg struct {
			Chat string `json:"chat_id"`
			Text string `json:"text"`
		}
		if json.Unmarshal(body, &msg) != nil || msg.Chat != "42" {
			t.Errorf("body %s", body)
		}
		got = append(got, msg.Text)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	panelsettings.SetTelegramAPI(server.URL)
	t.Cleanup(func() { panelsettings.SetTelegramAPI("") })
	values := panelsettings.Values{
		TgEnabled: true, TgToken: "12345:abcdefghijklmnopqrstuvwxyz", TgChat: "42", BrandName: "Apadana",
		TgNode: true, TgLogin: true, TgSystem: true, TgExpired: true,
	}
	sender := &Sender{Read: func() panelsettings.Values { return values }, Send: panelsettings.PostMessage}
	sender.UsersExpired([]ExpiredEntry{{Username: "alice"}})
	sender.UsersExpired([]ExpiredEntry{{Username: "alice"}})
	sender.DataLimit("alice", "100", "100", "")
	sender.DataLimit("alice", "100", "100", "")
	sender.ResellerExpired("shop", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	sender.NodeDegraded(7, "edge", []string{"apadana-node-l2tp (failed)"})
	sender.NodeDegraded(7, "edge", []string{"apadana-node-l2tp (failed)"})
	sender.ServiceUnhealthy("panel", "apadana-panel.service", "inactive")
	sender.ServiceUnhealthy("panel", "apadana-panel.service", "inactive")
	sender.ServiceRecovered("panel", "apadana-panel.service")
	if len(got) != 6 {
		t.Fatal(len(got), got)
	}
	want := []string{
		"Account expired and disabled",
		"• alice",
		"Account disabled — data limit reached",
		"Username: alice",
		"Reseller account expired and suspended",
		"Reseller: shop",
		"Node is degraded — a VPN service is not running",
		"Not running: apadana-node-l2tp (failed)",
		"VPN service is not healthy",
		"State: inactive",
		"VPN service recovered",
		"Unit: apadana-panel.service",
	}
	joined := strings.Join(got, "\n")
	for _, line := range want {
		if !strings.Contains(joined, line) {
			t.Fatal(line, joined)
		}
	}
	before := len(got)
	values.TgExpired = false
	values.TgNode = false
	values.TgSystem = false
	sender.forget("user_expired:alice")
	sender.forget("user_data_limit:alice")
	sender.forget("reseller_expired:shop")
	sender.forget("node_degraded:7")
	sender.forget("service_unhealthy:panel")
	sender.forget("service_recovered:panel")
	sender.UsersExpired([]ExpiredEntry{{Username: "bob"}})
	sender.DataLimit("bob", "2", "1", "")
	sender.ResellerExpired("other", time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC))
	sender.NodeDegraded(8, "far", []string{"wg (failed)"})
	sender.ServiceUnhealthy("local-node", "apadana-local-node.service", "failed")
	sender.ServiceRecovered("local-node", "apadana-local-node.service")
	if len(got) != before {
		t.Fatal(got[before:])
	}
}
