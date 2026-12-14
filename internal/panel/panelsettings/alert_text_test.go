package panelsettings

import (
	"strings"
	"testing"
	"time"
)

func TestAlertTextMatchesThePanelShape(t *testing.T) {
	got := FormatAlert("Apadana", "utc", "info", "test", "Telegram notifications are working", "Panel: Apadana")
	for _, part := range []string{
		"🔵 INFO · Apadana",
		"Telegram notifications are working",
		"Panel: Apadana",
		"#apadana #info #test",
	} {
		if !strings.Contains(got, part) {
			t.Fatalf("missing %q in %q", part, got)
		}
	}
	if strings.Count(got, "\n\n") < 4 {
		t.Fatalf("alert parts ran together: %q", got)
	}
	stamp := time.Now().UTC().Format("2006-01-02 15:04")
	if !strings.Contains(got, "Time: "+stamp+" UTC") && !strings.Contains(got, "Time: "+time.Now().UTC().Add(-time.Minute).Format("2006-01-02 15:04")+" UTC") {
		t.Fatalf("missing utc minute: %q", got)
	}
}

func TestAlertTimeFollowsThePanelTimezone(t *testing.T) {
	at := time.Date(2026, 12, 7, 14, 21, 3, 0, time.UTC)
	if got := AlertTime("asia_tehran", at); got != "2026-12-07 17:51 Asia/Tehran" {
		t.Fatal(got)
	}
	if got := AlertTime("utc", at); got != "2026-12-07 14:21 UTC" {
		t.Fatal(got)
	}
	if got := FormatAlert("Apadana", "asia_tehran", "critical", "node_offline", "Node is offline", "Node: n"); !strings.Contains(got, "Time: ") || !strings.Contains(got, " Asia/Tehran") {
		t.Fatal(got)
	}
}
