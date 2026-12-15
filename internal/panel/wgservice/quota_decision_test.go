package wgservice

import (
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/users"
)

func TestQuotaMarkAndExpiry(t *testing.T) {
	active, suspended, changed := decideAccount(true, false, false, true, false)
	if active || !suspended || !changed {
		t.Fatal("a full quota left the account open")
	}
	active, suspended, changed = resumeQuota(false, true, false, false, 10, 20, 40, false, true)
	if !active || suspended || !changed {
		t.Fatal("a higher ceiling left the quota mark")
	}
	active, suspended, changed = resumeQuota(false, true, false, true, 10, 20, 40, false, true)
	if active || !suspended || changed {
		t.Fatal("raising volume turned on an expired account")
	}
	active, suspended, changed = resumeQuota(false, true, false, true, 10, 20, 0, true, true)
	if active || !suspended || changed {
		t.Fatal("removing the volume turned on an expired account")
	}
	active, suspended, changed = resumeQuota(false, true, true, false, 10, 20, 40, false, true)
	if active || !suspended || changed {
		t.Fatal("a reseller hold was cleared by a personal volume edit")
	}
	active, suspended, changed = resumeQuota(false, true, false, false, 10, 20, 40, false, false)
	if active || !suspended || changed {
		t.Fatal("a user with no location was turned on")
	}
	active, suspended, changed = decideAccount(false, false, false, true, false)
	if active || suspended || changed {
		t.Fatal("a manual disable was marked as a full quota")
	}
	active, suspended, changed = decideAccount(true, false, false, false, true)
	if active || suspended || !changed {
		t.Fatal("a calendar expiry kept the quota mark")
	}
	days := int64(3)
	policy := users.Policy{ExpiryType: "first_connection", ExpiryDays: &days}
	if resolvedExpiry(policy, 0, 0) != 0 {
		t.Fatal("the clock started before the first session")
	}
	if resolvedExpiry(policy, 0, 100) != 100+3*86400 {
		t.Fatal("the first session did not start the deadline")
	}
	deadline := int64(500)
	duration := users.Policy{ExpiryType: "duration_days", ExpiryDays: &days}
	if resolvedExpiry(duration, deadline, 0) != deadline {
		t.Fatal("a duration deadline was dropped")
	}
	at := time.Unix(900, 0).UTC()
	fixed := users.Policy{ExpiryType: "fixed", ExpiryAt: &at}
	if resolvedExpiry(fixed, 0, 0) != 900 {
		t.Fatal("a fixed date was dropped")
	}
	active, suspended = resumeAfterReset(false, true, false, false)
	if !active || suspended {
		t.Fatal("a volume reset left the quota mark")
	}
	active, suspended = resumeAfterReset(false, true, false, true)
	if active || suspended {
		t.Fatal("a volume reset turned an expired account on")
	}
	active, suspended = resumeAfterReset(false, true, true, false)
	if active || !suspended {
		t.Fatal("a volume reset cleared a reseller hold")
	}
	active, suspended = resumeAfterReset(false, false, false, false)
	if active || suspended {
		t.Fatal("a traffic reset turned a manually disabled account on")
	}
}

func TestRemoteOnlyUsageIsAccounted(t *testing.T) {
	now := time.Unix(10, 0).UTC()
	view := mergeRemoteUsage(UserProjection{Usage: WireGuardUsage{State: "unknown"}}, 20, 5, now)
	if view.Usage.State != "accounted" || view.Usage.UploadBytes == nil || *view.Usage.UploadBytes != 20 || view.Usage.DownloadBytes == nil || *view.Usage.DownloadBytes != 5 {
		t.Fatal("a node-only user stayed unknown")
	}
	localUp, localDown := int64(7), int64(1)
	local := mergeRemoteUsage(UserProjection{Usage: WireGuardUsage{State: "accounted", UploadBytes: &localUp, DownloadBytes: &localDown}}, 20, 5, now)
	if local.Usage.UploadBytes == nil || *local.Usage.UploadBytes != 27 || local.Usage.DownloadBytes == nil || *local.Usage.DownloadBytes != 6 {
		t.Fatal("remote bytes replaced the local total")
	}
}
