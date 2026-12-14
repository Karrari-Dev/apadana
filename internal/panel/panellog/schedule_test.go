package panellog

import (
	"testing"
	"time"
)

func TestLatestBackupSlotStaysOnTheUTCMinute(t *testing.T) {
	now := time.Date(2026, 11, 29, 22, 37, 40, 0, time.UTC)
	if got := LatestBackupSlot(now, 60); !got.Equal(time.Date(2026, 11, 29, 22, 0, 0, 0, time.UTC)) {
		t.Fatal("hour slot")
	}
	if got := LatestBackupSlot(now, 30); !got.Equal(time.Date(2026, 11, 29, 22, 30, 0, 0, time.UTC)) {
		t.Fatal("half-hour slot")
	}
	exact := time.Date(2026, 11, 29, 0, 0, 12, 0, time.UTC)
	if got := LatestBackupSlot(exact, 1440); !got.Equal(time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("midnight slot")
	}
}
