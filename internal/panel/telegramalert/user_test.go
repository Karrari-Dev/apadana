package telegramalert

import (
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/panelsettings"
)

func TestUserAlertsHonorTheExpiredToggle(t *testing.T) {
	values := panelsettings.Values{TgEnabled: true, TgToken: "token", TgChat: "1", TgExpired: true, TgSystem: true}
	var sent []string
	sender := &Sender{Read: func() panelsettings.Values { return values }, Send: func(_, _, text string) error {
		sent = append(sent, text)
		return nil
	}}
	sender.UsersExpired([]ExpiredEntry{{Username: "one"}})
	sender.DataLimit("one", "2", "1", "")
	sender.ResellerExpired("shop", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	sender.ServiceUnhealthy("panel", "apadana-panel.service", "inactive")
	if len(sent) != 4 {
		t.Fatal(len(sent))
	}
	values.TgExpired = false
	sender.UsersExpired([]ExpiredEntry{{Username: "two"}})
	if len(sent) != 4 {
		t.Fatal(sent)
	}
	values.TgExpired = true
	values.TgSystem = false
	sender.forget("service_unhealthy:panel")
	sender.ServiceUnhealthy("panel", "apadana-panel.service", "inactive")
	if len(sent) != 4 {
		t.Fatal("system toggle ignored")
	}
	_ = time.Second
}
