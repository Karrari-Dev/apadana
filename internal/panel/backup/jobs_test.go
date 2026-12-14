package backup

import (
	"strings"
	"testing"
)

func TestCloseOpenJobsSQLOnlyClosesUnfinishedBackupJobs(t *testing.T) {
	if !strings.Contains(CloseOpenJobsSQL, "panel_backup_jobs") || !strings.Contains(CloseOpenJobsSQL, "completed_at IS NULL") || strings.Contains(CloseOpenJobsSQL, "user_accounts") {
		t.Fatal(CloseOpenJobsSQL)
	}
}
