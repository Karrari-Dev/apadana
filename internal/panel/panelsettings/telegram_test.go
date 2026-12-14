package panelsettings

import (
	"strings"
	"testing"
)

func TestTelegramKeepsTheTokenOutOfTheResponse(t *testing.T) {
	store := NewMemory(8443)
	token := "123456789:" + "AAHexampleTokenValueForTestsOnly"
	chat := "-100123"
	enabled := true
	interval := 15
	if _, err := store.UpdateTelegram(TelegramUpdate{ChatID: &chat, Token: &token, Enabled: &enabled, Interval: &interval}); err == nil {
		t.Fatal("bad interval stored")
	}
	interval = 360
	view, err := store.UpdateTelegram(TelegramUpdate{ChatID: &chat, Token: &token, Enabled: &enabled, Interval: &interval})
	if err != nil {
		t.Fatal(err)
	}
	if view["configured"] != true || view["token_hint"] != "Only" || view["chat_id"] != chat || strings.Contains(anyJoin(view), token) {
		t.Fatal("token leaked")
	}
	sent := ""
	store.SetTelegramSender(func(gotToken, gotChat, text string) error {
		sent = gotToken + " " + gotChat + " " + text
		return nil
	})
	if err = store.TestTelegram(); err != nil || !strings.Contains(sent, chat) || !strings.Contains(sent, token) {
		t.Fatal("test")
	}
	empty := ""
	view, err = store.UpdateTelegram(TelegramUpdate{Token: &empty})
	if err != nil || view["configured"] != false || store.TestTelegram() == nil {
		t.Fatal("cleared token still sent")
	}
}

func anyJoin(value map[string]any) string {
	parts := make([]string, 0, len(value))
	for _, item := range value {
		if text, ok := item.(string); ok {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, " ")
}
