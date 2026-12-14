package telegramalert

import (
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/panelsettings"
)

func TestDataLimitRepeatsAfterSixHoursAndUnitsAreCapped(t *testing.T) {
	var got []string
	values := panelsettings.Values{TgEnabled: true, TgToken: "t", TgChat: "1", TgExpired: true, TgNode: true}
	sender := &Sender{Read: func() panelsettings.Values { return values }, Send: func(_, _, text string) error {
		got = append(got, text)
		return nil
	}}
	sender.seen = map[string]time.Time{"user_data_limit:alice": time.Now().Add(-5 * time.Hour)}
	sender.DataLimit("alice", "1.50 MB", "2.00 MB", "shop")
	if len(got) != 0 {
		t.Fatal(got)
	}
	sender.seen["user_data_limit:alice"] = time.Now().Add(-7 * time.Hour)
	sender.DataLimit("alice", "1.50 MB", "2.00 MB", "shop")
	if len(got) != 1 || !strings.Contains(got[0], "1.50 MB of 2.00 MB") || !strings.Contains(got[0], "Owner: shop") {
		t.Fatal(got)
	}
	units := []string{"u1", "u2", "u3", "u4", "u5", "u6", "u7", "u8"}
	sender.NodeDegraded(4, "edge", units)
	if len(got) != 2 || !strings.Contains(got[1], "u6") || strings.Contains(got[1], "u7") || strings.Contains(got[1], "u8") {
		t.Fatal(got[1])
	}
	sender.NodeRecovered(4, "edge", "active")
	if !strings.Contains(got[len(got)-1], "State: active") {
		t.Fatal(got)
	}
	sender.NodeDegraded(4, "edge", []string{"u1"})
	if len(got) != 4 {
		t.Fatal(len(got), got)
	}
	if FormatBytes(1500000000) != "1.50 GB" || FormatBytes(2500000) != "2.50 MB" {
		t.Fatal(FormatBytes(1500000000), FormatBytes(2500000))
	}
	before := len(got)
	sender.UsersExpired([]ExpiredEntry{{Username: "bob", Reason: "subscription date passed", Detail: "expired 2020-01-02 03:04 UTC"}, {Username: "cara", Reason: "subscription date passed"}})
	sender.UsersExpired([]ExpiredEntry{{Username: "cara", Reason: "subscription date passed"}, {Username: "bob", Reason: "subscription date passed", Detail: "expired 2020-01-02 03:04 UTC"}})
	if len(got) != before+1 || !strings.Contains(got[len(got)-1], "2 accounts expired") {
		t.Fatal(got)
	}
}
