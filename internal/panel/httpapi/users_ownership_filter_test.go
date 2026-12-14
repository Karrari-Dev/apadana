package httpapi

import (
	"testing"

	"apadana.local/apadana/internal/panel/wgservice"
)

func TestUsersOwnershipFilterIsOptionalAndCanonical(t *testing.T) {
	for _, query := range []string{"limit=1", "owner=mine", "owner=all", "owner=7", "owner=9007199254740991"} {
		if _, err := wgUserFilter(query); err != nil {
			t.Errorf("%s rejected: %v", query, err)
		}
	}
	for _, query := range []string{"owner=", "owner=0", "owner=07", "owner=-1", "owner=9007199254740992", "owner=all&owner=mine", "owner=ALL", "owner=1,2"} {
		if _, err := wgUserFilter(query); err == nil {
			t.Errorf("%s accepted", query)
		}
	}
	for raw, expected := range map[string]int64{
		"limit=1": 0, "owner=mine": wgservice.UsersOwnerMine, "owner=all": wgservice.UsersOwnerAll, "owner=7": 7,
	} {
		got, err := wgUserFilter(raw)
		if err != nil || got.Owner != expected {
			t.Errorf("%s interpreted as %d, want %d", raw, got.Owner, expected)
		}
	}
}
