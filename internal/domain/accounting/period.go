package accounting

type Fence struct {
	Sequence      int64
	UploadBytes   int64
	DownloadBytes int64
}

func (f Fence) Valid() bool {
	return f.Sequence > 0 && f.UploadBytes >= 0 && f.DownloadBytes >= 0
}

func Classify(previous *Sample, next Sample, fence *Fence) (Credit, error) {
	if !next.valid() {
		return Credit{}, ErrInvalid
	}
	if fence == nil {
		return Credit{}, nil
	}
	if !fence.Valid() || previous == nil || !previous.valid() || previous.Lifetime != next.Lifetime || next.Sequence < previous.Sequence || next.UploadBytes < previous.UploadBytes || next.DownloadBytes < previous.DownloadBytes {
		return Credit{}, ErrInvalid
	}
	if previous.Sequence > fence.Sequence {
		return Credit{}, nil
	}
	if next.Sequence <= fence.Sequence {
		if previous.UploadBytes > fence.UploadBytes || previous.DownloadBytes > fence.DownloadBytes || next.UploadBytes > fence.UploadBytes || next.DownloadBytes > fence.DownloadBytes {
			return Credit{}, ErrConflict
		}
		return Credit{next.UploadBytes - previous.UploadBytes, next.DownloadBytes - previous.DownloadBytes}, nil
	}
	if fence.UploadBytes < previous.UploadBytes || fence.UploadBytes > next.UploadBytes || fence.DownloadBytes < previous.DownloadBytes || fence.DownloadBytes > next.DownloadBytes {
		return Credit{}, ErrConflict
	}
	return Credit{fence.UploadBytes - previous.UploadBytes, fence.DownloadBytes - previous.DownloadBytes}, nil
}

const WireGuardHandshakeInitiation int64 = 148

func ExcludedAfterReset(protocol string, credit Credit) bool {
	return protocol == "wireguard" && credit.UploadBytes == WireGuardHandshakeInitiation && credit.DownloadBytes == 0
}

func LiveSinceReset(current, mark Credit, present bool) (Credit, bool) {
	if !present || current.UploadBytes < 0 || current.DownloadBytes < 0 || mark.UploadBytes < 0 || mark.DownloadBytes < 0 {
		return Credit{}, false
	}
	if current.UploadBytes < mark.UploadBytes || current.DownloadBytes < mark.DownloadBytes {
		return current, true
	}
	return Credit{UploadBytes: current.UploadBytes - mark.UploadBytes, DownloadBytes: current.DownloadBytes - mark.DownloadBytes}, false
}

func PeriodUsage(total, excluded Credit) (Credit, error) {
	if total.UploadBytes < 0 || total.DownloadBytes < 0 || excluded.UploadBytes < 0 || excluded.DownloadBytes < 0 || excluded.UploadBytes > total.UploadBytes || excluded.DownloadBytes > total.DownloadBytes {
		return Credit{}, ErrInvalid
	}
	return Credit{total.UploadBytes - excluded.UploadBytes, total.DownloadBytes - excluded.DownloadBytes}, nil
}
