package localnode

import (
	"encoding/json"
	"testing"
)

func TestManagedPolicyDirectoryRoundTripAndIsolation(t *testing.T) {
	base, err := parseConfig(configFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	base.PolicyDirectory = "/var/lib/apadana/policy"
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseConfig(raw)
	if err != nil || got.PolicyDirectory != base.PolicyDirectory {
		t.Fatalf("managed trusted directory lost: %v", err)
	}
	for _, bad := range []string{"relative", "/var/lib/../policy", base.JournalDirectory, base.JournalDirectory + "/policy"} {
		t.Run(bad, func(t *testing.T) {
			c := base
			c.PolicyDirectory = bad
			if _, err := validated(c); err == nil {
				t.Fatal("unsafe/overlapping managed directory accepted")
			}
		})
	}
}
