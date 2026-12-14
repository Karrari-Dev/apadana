package nodeagent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCommandPullAsksThePanelToWait(t *testing.T) {
	var asked map[string]any
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&asked)
		_, _ = w.Write([]byte(`{"commands":[]}`))
	}))
	defer panel.Close()
	cfg := Config{PanelURL: panel.URL, Credential: "c"}
	if _, err := pullCommands(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if asked["wait_ms"] != float64(2000) {
		t.Fatalf("pull body %v", asked)
	}
	if pause := commandPause(time.Now().Add(-3 * time.Second)); pause != 0 {
		t.Fatalf("a pull that already waited pauses %v", pause)
	}
	if pause := commandPause(time.Now()); pause < 1900*time.Millisecond || pause > commandWait {
		t.Fatalf("a pull answered at once (old panel) pauses %v, want about 2 s", pause)
	}
}
