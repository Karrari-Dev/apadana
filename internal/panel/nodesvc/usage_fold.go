package nodesvc

func foldRemoteCounter(accounted, mark, reported int64) (int64, int64, int64) {
	if reported < 0 {
		reported = 0
	}
	if mark < 0 {
		mark = 0
	}
	if accounted < 0 {
		accounted = 0
	}
	if reported < mark {
		return accounted, reported, 0
	}
	delta := reported - mark
	if delta < 0 || accounted > int64(^uint64(0)>>1)-delta {
		return accounted, mark, 0
	}
	return accounted + delta, reported, delta
}

func foldRemoteReport(accounted, mark, reported int64, sameEpoch bool) (int64, int64, int64) {
	if sameEpoch && reported < mark {
		return accounted, mark, 0
	}
	return foldRemoteCounter(accounted, mark, reported)
}
