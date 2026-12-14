package l2tpaccess

import (
	"strings"
	"testing"
	"time"
)

func TestSharedVolumeUsesTheSameUserTotal(t *testing.T) {
	if !strings.Contains(accountSQL, "NOT u.deleted") || !strings.Contains(accountSQL, "u.active") || !strings.Contains(accountSQL, "u.policy->>'l2tp_enabled' = 'true'") || !strings.Contains(accountSQL, "lp.protocol = 'l2tp'") || !strings.Contains(accountSQL, otherUploadExpr) {
		t.Fatal("the L2TP decision does not use the shared volume")
	}
	volume := "1000"
	account, err := parseAccount("l2tpuser", volume, "", "none", "", "", time.Unix(100, 0).UTC(), 200, "", "", "", "", 40, 10)
	if err != nil || account.Limit.Volume == nil || *account.Limit.Volume != 1000 || account.Limit.OtherUpload != 40 || account.Limit.Deadline != 0 {
		t.Fatal("the stored volume was not kept")
	}
}
