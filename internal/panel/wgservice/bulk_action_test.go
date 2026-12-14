package wgservice

import (
	"errors"
	"testing"
	"time"
)

func TestBulkPlansCoverEveryAction(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	future := now.Add(48 * time.Hour)
	past := now.Add(-24 * time.Hour)
	limit := int64(1000)
	used := int64(1000)
	held := int64(2_000_000_000)
	full := bulkSubject{Name: "one", Active: false, Volume: &limit, Usage: used, Known: true, Expiry: &past}
	open := bulkSubject{Name: "two", Active: true, Expiry: &future, Volume: &held}
	days := 3
	add := int64(5_000_000_000)
	for _, subject := range []bulkSubject{full, open} {
		for _, action := range []string{"enable", "disable", "delete", "reset_traffic", "resync", "extend_expiry_days", "set_expiry_days", "add_data_limit_gb", "set_data_limit_gb"} {
			volume, set := int64(0), false
			switch action {
			case "add_data_limit_gb":
				volume, set = add, true
			case "set_data_limit_gb":
				volume, set = 0, true
			}
			plan, err := planBulk(subject, action, days, volume, set, now)
			if err != nil {
				t.Fatalf("%s %s: %v", subject.Name, action, err)
			}
			switch action {
			case "enable":
				if !plan.ActiveSet || !plan.Active || plan.Kind != "change" {
					t.Fatalf("enable %+v", plan)
				}
			case "disable":
				if !plan.ActiveSet || plan.Active || plan.Kind != "change" {
					t.Fatalf("disable %+v", plan)
				}
			case "delete":
				if plan.Kind != "delete" || plan.ActiveSet {
					t.Fatalf("delete %+v", plan)
				}
			case "reset_traffic":
				if plan.Kind != "reset" || plan.ActiveSet {
					t.Fatalf("reset %+v", plan)
				}
			case "resync":
				if plan.Kind != "resync" || !plan.ActiveSet || plan.Active != subject.Active {
					t.Fatalf("resync %+v", plan)
				}
			case "extend_expiry_days":
				if plan.ExpiryType != "fixed" || plan.At == nil || !plan.TouchExpiry {
					t.Fatalf("extend %+v", plan)
				}
				if subject.Name == "one" {
					if plan.ActiveSet || plan.Warning == "" || !plan.At.Equal(now.Add(72*time.Hour)) {
						t.Fatalf("extend stays off %+v", plan)
					}
				} else if !plan.ActiveSet || !plan.Active || !plan.At.Equal(future.Add(72*time.Hour)) || plan.Warning != "" {
					t.Fatalf("extend turns on %+v", plan)
				}
			case "set_expiry_days":
				if plan.ExpiryType != "duration_days" || plan.Days == nil || *plan.Days != 3 || plan.At != nil || !plan.TouchExpiry {
					t.Fatalf("set expiry %+v", plan)
				}
				if subject.Name == "one" && (plan.ActiveSet || plan.Warning == "") {
					t.Fatalf("set expiry stays off %+v", plan)
				}
				if subject.Name == "two" && (!plan.Active || plan.Warning != "") {
					t.Fatalf("set expiry turns on %+v", plan)
				}
			case "add_data_limit_gb":
				if !plan.TouchVolume || plan.Volume == nil {
					t.Fatalf("add %+v", plan)
				}
				want := add
				if subject.Volume != nil && *subject.Volume > 0 {
					want += *subject.Volume
				}
				if *plan.Volume != want || plan.ActiveSet {
					t.Fatalf("add volume %+v", plan)
				}
			case "set_data_limit_gb":
				if !plan.TouchVolume || plan.Volume != nil || plan.ActiveSet {
					t.Fatalf("unlimited %+v", plan)
				}
			}
		}
	}
	positive := int64(7_000_000_000)
	plan, err := planBulk(open, "set_data_limit_gb", 0, positive, true, now)
	if err != nil || plan.Volume == nil || *plan.Volume != positive {
		t.Fatalf("set volume %+v %v", plan, err)
	}
	unlimited := bulkSubject{Name: "plain", Active: false}
	plan, err = planBulk(unlimited, "add_data_limit_gb", 0, add, true, now)
	if err != nil || plan.Volume == nil || *plan.Volume != add {
		t.Fatalf("add to unlimited %+v %v", plan, err)
	}
	noisy := now.Add(1500 * time.Millisecond)
	plan, err = planBulk(bulkSubject{Name: "plain", Active: true}, "extend_expiry_days", 1, 0, false, noisy)
	want := noisy.UTC().Truncate(time.Second).Add(24 * time.Hour)
	if err != nil || plan.At == nil || !plan.At.Equal(want) || plan.At.Nanosecond() != 0 {
		t.Fatalf("extend second %+v %v", plan, err)
	}
}

func TestBulkOneFailureDoesNotStopTheNextUser(t *testing.T) {
	seen := []int64{}
	processed, failed, warnings, faults := runBulkPlans([]int64{11, 12}, func(id int64) (string, string, error) {
		seen = append(seen, id)
		if id == 11 {
			return "one", "", errors.New("boom")
		}
		return "two", "two: expiry extended but account stays disabled (data limit exceeded)", nil
	})
	if processed != 1 || failed != 1 || len(seen) != 2 || seen[1] != 12 || len(warnings) != 1 || len(faults) != 1 || faults[0].Message != "user storage failed" || faults[0].Username != "one" {
		t.Fatalf("processed=%d failed=%d seen=%v warnings=%v faults=%+v", processed, failed, seen, warnings, faults)
	}
	if !bulkAdditive("extend_expiry_days") || !bulkAdditive("add_data_limit_gb") || bulkAdditive("set_expiry_days") || bulkAdditive("delete") || bulkAdditive("reset_traffic") {
		t.Fatal("additive set")
	}
}

func TestBulkRequestMatchesTheDialog(t *testing.T) {
	days := 2
	gb := 1.5
	zero := 0.0
	action, scope, ids, gotDays, volume, set, err := validateBulkRequest(BulkRequest{Action: "extend_expiry_days", Scope: "selected", UserIDs: []int64{4, 4, 9}, Days: &days})
	if err != nil || action != "extend_expiry_days" || scope != "selected" || len(ids) != 2 || ids[0] != 4 || ids[1] != 9 || gotDays != 2 || set {
		t.Fatalf("extend request %v %v %v %d %d %v %v", action, scope, ids, gotDays, volume, set, err)
	}
	_, _, _, _, volume, set, err = validateBulkRequest(BulkRequest{Action: "add_data_limit_gb", Scope: "expired", Gigabytes: &gb})
	if err != nil || !set || volume != 1_500_000_000 {
		t.Fatalf("add request %d %v %v", volume, set, err)
	}
	_, _, _, _, volume, set, err = validateBulkRequest(BulkRequest{Action: "set_data_limit_gb", Scope: "all", Gigabytes: &zero})
	if err != nil || !set || volume != 0 {
		t.Fatalf("unlimited request %d %v %v", volume, set, err)
	}
	for _, bad := range []BulkRequest{
		{Action: "nope", Scope: "all"},
		{Action: "delete", Scope: "selected"},
		{Action: "extend_expiry_days", Scope: "all"},
		{Action: "add_data_limit_gb", Scope: "all", Gigabytes: &zero},
		{Action: "delete", Scope: "selected", UserIDs: make([]int64, 201)},
	} {
		if _, _, _, _, _, _, err = validateBulkRequest(bad); err == nil {
			t.Fatalf("accepted %#v", bad)
		}
	}
}
