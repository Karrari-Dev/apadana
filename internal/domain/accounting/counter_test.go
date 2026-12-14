package accounting

import (
	"errors"
	"testing"
)

func TestAdvance(t *testing.T) {
	base := Sample{Lifetime: "node/user/wg/interface-epoch/reset-0", Sequence: 3, UploadBytes: 80, DownloadBytes: 110}
	closed := base
	closed.Terminal = true
	cases := []struct {
		name             string
		previous         *Sample
		next             Sample
		up, down         int64
		duplicate, stale bool
		err              error
	}{
		{"first_exact", nil, base, 80, 110, false, false, nil},
		{"exact_zero", nil, Sample{Lifetime: "zero", Sequence: 1}, 0, 0, false, false, nil},
		{"missing_lifetime", nil, Sample{Sequence: 1}, 0, 0, false, false, ErrInvalid},
		{"missing_sequence", nil, Sample{Lifetime: "x"}, 0, 0, false, false, ErrInvalid},
		{"negative_counter", nil, Sample{Lifetime: "x", Sequence: 1, DownloadBytes: -1}, 0, 0, false, false, ErrInvalid},
		{"duplicate", &base, base, 0, 0, true, false, nil},
		{"same_sequence_conflict", &base, Sample{base.Lifetime, 3, 80, 111, false}, 0, 0, false, false, ErrConflict},
		{"stale_no_rewind", &base, Sample{base.Lifetime, 2, 10, 20, false}, 0, 0, false, true, nil},
		{"delta_not_capped", &base, Sample{base.Lifetime, 4, 100_000_080, 200_000_110, false}, 100_000_000, 200_000_000, false, false, nil},
		{"unchanged_counters_new_sequence", &base, Sample{base.Lifetime, 4, 80, 110, false}, 0, 0, false, false, nil},
		{"upload_regression", &base, Sample{base.Lifetime, 4, 79, 110, false}, 0, 0, false, false, ErrRegression},
		{"download_regression", &base, Sample{base.Lifetime, 4, 80, 109, false}, 0, 0, false, false, ErrRegression},
		{"epoch_must_be_explicit", &base, Sample{"other", 4, 10, 20, false}, 0, 0, false, false, ErrLifetime},
		{"terminal_final_delta", &base, Sample{base.Lifetime, 4, 99, 140, true}, 19, 30, false, false, nil},
		{"terminal_duplicate", &closed, closed, 0, 0, true, false, nil},
		{"terminal_late_sample", &closed, Sample{base.Lifetime, 2, 70, 100, false}, 0, 0, false, true, nil},
		{"terminal_cannot_reopen", &closed, Sample{base.Lifetime, 4, 80, 110, false}, 0, 0, false, false, ErrClosed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Advance(tc.previous, tc.next)
			if !errors.Is(err, tc.err) {
				t.Fatalf("error=%v want=%v", err, tc.err)
			}
			if err != nil {
				return
			}
			if got.Credit != (Credit{tc.up, tc.down}) || got.Duplicate != tc.duplicate || got.Stale != tc.stale {
				t.Fatalf("unexpected result: %+v", got)
			}
			if (got.Duplicate || got.Stale) && got.Checkpoint != *tc.previous {
				t.Fatal("checkpoint rewound")
			}
		})
	}
}

func TestReplayAndTerminalCreditConservation(t *testing.T) {
	stream := []Sample{{"life", 1, 10, 100, false}, {"life", 3, 30, 300, false}, {"life", 2, 20, 200, false}, {"life", 3, 30, 300, false}, {"life", 4, 35, 360, true}, {"life", 4, 35, 360, true}}
	var previous *Sample
	var total Credit
	for _, sample := range stream {
		result, err := Advance(previous, sample)
		if err != nil {
			t.Fatal(err)
		}
		total.UploadBytes += result.Credit.UploadBytes
		total.DownloadBytes += result.Credit.DownloadBytes
		previous = &result.Checkpoint
	}
	if total != (Credit{35, 360}) || !previous.Terminal {
		t.Fatalf("credit conservation failed: %+v", total)
	}
}
