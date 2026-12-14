package httpapi

import (
	"apadana.local/apadana/internal/panel/wgservice"
	"encoding/json"
	"strings"
	"testing"
)

func TestWGUsersProjectionDTOUnknownIsNullable(t *testing.T) {
	d := wgUserDTO{WireGuardUsage: wgservice.WireGuardUsage{State: "unknown"}, WireGuardSync: []wgservice.WireGuardSync{}}
	b, e := json.Marshal(d)
	if e != nil {
		t.Fatal("DTO failed")
	}
	s := string(b)
	for _, want := range []string{`"wireguard_usage":{"state":"unknown","upload_bytes":null,"download_bytes":null,"accounted_at":null}`, `"wireguard_sync":[]`} {
		if !strings.Contains(s, want) {
			t.Fatal("unknown usage became missing/fabricated zero")
		}
	}
	for _, forbidden := range []string{`"is_online"`, `"active_sessions"`, `"sessions"`} {
		if strings.Contains(s, forbidden) {
			t.Fatal("unobserved native session state fabricated")
		}
	}
}
func TestWGUsersProjectionRejectsClientFirstObservation(t *testing.T) {
	for _, body := range []string{`{"username":"user","node_ids":[1],"first_observed_unix":123}`, `{"username":"user","node_ids":[1],"meter_epoch":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}`, `{"username":"user","node_ids":[1],"known_spent_upload":0}`} {
		r := wgHTTPTestRequest("POST", "/api/v1/users", body)
		object, e := wgReadUserObject(r)
		if e != nil {
			t.Fatal("synthetic JSON fixture invalid")
		}
		if _, e = wgUserPatch(object); e == nil {
			t.Fatal("client supplied trusted meter/first-use metadata")
		}
	}
}
