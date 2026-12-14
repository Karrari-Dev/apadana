package nodesvc

import (
	"encoding/json"
	"testing"
)

func TestLiveSessionKeepsTheAgentNames(t *testing.T) {
	var rows []LiveSession
	body := []byte(`[{"protocol":"openvpn","session_id":"7","username":"nodeuser","client_ip":"203.0.113.9","connected_unix":1700000000,"rx_bytes":3,"tx_bytes":4}]`)
	if err := json.Unmarshal(body, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Protocol != "openvpn" || rows[0].SessionID != "7" || rows[0].Username != "nodeuser" || rows[0].ClientIP != "203.0.113.9" || rows[0].Connected != 1700000000 || rows[0].RX != 3 || rows[0].TX != 4 {
		t.Fatal("a node session was dropped before it could be stored")
	}
}
