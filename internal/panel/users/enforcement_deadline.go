package users

func EnforcementDeadline(expiryType string, resolved, legacy int64) int64 {
	if resolved > 0 {
		return resolved
	}
	if expiryType == "duration_days" || expiryType == "fixed" {
		return legacy
	}
	return 0
}
