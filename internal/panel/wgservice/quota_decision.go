package wgservice

func decideAccount(active, suspended, hold, quota, expired bool) (bool, bool, bool) {
	if hold {
		return active, suspended, false
	}
	if active && quota {
		return false, true, true
	}
	if active && expired {
		return false, false, true
	}
	if !active && expired && suspended {
		return false, false, true
	}
	return active, suspended, false
}

func resumeAfterReset(active, suspended, hold, expired bool) (bool, bool) {
	if hold || active {
		return active, suspended
	}
	if expired {
		return false, false
	}
	return suspended, false
}

func resumeQuota(active, suspended, hold, expired bool, used, previous, next int64, unlimited bool, hasNodes bool) (bool, bool, bool) {
	if active || !suspended || hold || expired || previous <= 0 || !hasNodes {
		return active, suspended, false
	}
	if unlimited || next > previous && used < next {
		return true, false, true
	}
	return false, true, false
}
