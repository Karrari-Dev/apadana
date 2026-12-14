package accounting

import "errors"

var (
	ErrInvalid    = errors.New("invalid counter sample")
	ErrLifetime   = errors.New("counter lifetime mismatch")
	ErrConflict   = errors.New("counter sequence payload conflict")
	ErrRegression = errors.New("counter decreased within one lifetime")
	ErrClosed     = errors.New("counter lifetime is closed")
)

type Sample struct {
	Lifetime      string
	Sequence      int64
	UploadBytes   int64
	DownloadBytes int64
	Terminal      bool
}

type Credit struct {
	UploadBytes   int64
	DownloadBytes int64
}

type Result struct {
	Checkpoint Sample
	Credit     Credit
	Duplicate  bool
	Stale      bool
}

func (s Sample) valid() bool {
	return s.Lifetime != "" && len(s.Lifetime) <= 256 && s.Sequence > 0 && s.UploadBytes >= 0 && s.DownloadBytes >= 0
}

func Advance(previous *Sample, next Sample) (Result, error) {
	if !next.valid() {
		return Result{}, ErrInvalid
	}
	if previous == nil {
		return Result{Checkpoint: next, Credit: Credit{next.UploadBytes, next.DownloadBytes}}, nil
	}
	if !previous.valid() {
		return Result{}, ErrInvalid
	}
	if previous.Lifetime != next.Lifetime {
		return Result{}, ErrLifetime
	}
	if next.Sequence < previous.Sequence {
		return Result{Checkpoint: *previous, Stale: true}, nil
	}
	if next.Sequence == previous.Sequence {
		if *previous != next {
			return Result{}, ErrConflict
		}
		return Result{Checkpoint: *previous, Duplicate: true}, nil
	}
	if previous.Terminal {
		return Result{}, ErrClosed
	}
	if next.UploadBytes < previous.UploadBytes || next.DownloadBytes < previous.DownloadBytes {
		return Result{}, ErrRegression
	}
	return Result{Checkpoint: next, Credit: Credit{next.UploadBytes - previous.UploadBytes, next.DownloadBytes - previous.DownloadBytes}}, nil
}
