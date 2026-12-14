package panelsettings

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTelegramFailuresAreLoggedOncePerChangeWithoutTheToken(t *testing.T) {
	var mode atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode.Load() == 1 {
			_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"description":"Bad Request: chat not found"}`))
	}))
	defer server.Close()
	oldAPI := telegramAPI
	t.Cleanup(func() { telegramAPI = oldAPI })
	var out bytes.Buffer
	oldOut, oldFlags := log.Writer(), log.Flags()
	log.SetOutput(&out)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(oldOut); log.SetFlags(oldFlags) })
	telegramFailure.Lock()
	telegramFailure.last = ""
	telegramFailure.Unlock()
	const token = "123456:SECRETTOKENVALUE"
	telegramAPI = "http://127.0.0.1:1"
	for i := 0; i < 3; i++ {
		if err := PostMessage(token, "42", "x"); err == nil {
			t.Fatal("unreachable API reported success")
		}
	}
	telegramAPI = server.URL
	for i := 0; i < 3; i++ {
		if err := PostMessage(token, "42", "x"); err == nil {
			t.Fatal("rejected message reported success")
		}
	}
	mode.Store(1)
	if err := PostMessage(token, "42", "x"); err != nil {
		t.Fatal(err)
	}
	if err := PostMessage(token, "42", "x"); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if strings.Contains(text, "SECRETTOKENVALUE") {
		t.Fatal("token leaked into the log:", text)
	}
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 log lines, got %d:\n%s", len(lines), text)
	}
	if !strings.Contains(lines[0], "telegram message not delivered") || !strings.Contains(lines[0], "refused") {
		t.Fatal(lines[0])
	}
	if !strings.Contains(lines[1], "HTTP 400: Bad Request: chat not found") {
		t.Fatal(lines[1])
	}
	if !strings.Contains(lines[2], "delivered again") {
		t.Fatal(lines[2])
	}
}
