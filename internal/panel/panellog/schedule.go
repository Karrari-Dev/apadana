package panellog

import "time"

func LatestBackupSlot(now time.Time, interval int) time.Time {
	if !backupInterval(interval) {
		interval = 60
	}
	now = now.UTC().Truncate(time.Minute)
	minutes := now.Hour()*60 + now.Minute()
	minutes -= minutes % interval
	return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).Add(time.Duration(minutes) * time.Minute)
}

func AllowedBackupInterval(value int) bool {
	return backupInterval(value)
}

func backupInterval(value int) bool {
	switch value {
	case 30, 60, 120, 360, 720, 1440:
		return true
	default:
		return false
	}
}
