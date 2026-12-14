package accounting

import "testing"

func TestClassifyKeepsLateFramesOutOfTheOpenPeriod(t *testing.T) {
	previous := &Sample{Lifetime: "life", Sequence: 4, UploadBytes: 10, DownloadBytes: 20}
	fence := &Fence{Sequence: 6, UploadBytes: 15, DownloadBytes: 25}
	next := Sample{Lifetime: "life", Sequence: 8, UploadBytes: 40, DownloadBytes: 50}
	late, err := Classify(previous, next, fence)
	if err != nil || late != (Credit{5, 5}) {
		t.Fatalf("cross late=%+v err=%v", late, err)
	}
	atFence := next
	atFence.Sequence, atFence.UploadBytes, atFence.DownloadBytes = 6, 15, 25
	late, err = Classify(previous, atFence, fence)
	if err != nil || late != (Credit{5, 5}) {
		t.Fatalf("closed sample late=%+v err=%v", late, err)
	}
	past := *previous
	past.Sequence = 7
	late, err = Classify(&past, next, fence)
	if err != nil || late != (Credit{}) {
		t.Fatalf("current sample late=%+v err=%v", late, err)
	}
	late, err = Classify(previous, next, nil)
	if err != nil || late != (Credit{}) {
		t.Fatalf("unfenced lifetime late=%+v err=%v", late, err)
	}
	if _, err = Classify(nil, next, fence); err != ErrInvalid {
		t.Fatal("missing checkpoint accepted")
	}
	bad := *fence
	bad.UploadBytes = 100
	if _, err = Classify(previous, next, &bad); err != ErrConflict {
		t.Fatal("fence outside the delta accepted")
	}
}

func TestResetKeepsHandshakeRetriesAndLiveDaemonCounters(t *testing.T) {
	if !ExcludedAfterReset("wireguard", Credit{UploadBytes: WireGuardHandshakeInitiation}) {
		t.Fatal("handshake initiation stayed in the open period")
	}
	if ExcludedAfterReset("wireguard", Credit{UploadBytes: WireGuardHandshakeInitiation, DownloadBytes: 1}) || ExcludedAfterReset("openvpn", Credit{UploadBytes: WireGuardHandshakeInitiation}) || ExcludedAfterReset("wireguard", Credit{UploadBytes: 149}) {
		t.Fatal("real traffic was treated as a handshake retry")
	}
	if got, clear := LiveSinceReset(Credit{8, 9}, Credit{8, 9}, true); got != (Credit{}) || clear {
		t.Fatalf("reset live=%+v clear=%v", got, clear)
	}
	if got, clear := LiveSinceReset(Credit{10, 9}, Credit{8, 9}, true); got != (Credit{2, 0}) || clear {
		t.Fatalf("growth live=%+v clear=%v", got, clear)
	}
	if got, clear := LiveSinceReset(Credit{}, Credit{8, 9}, false); got != (Credit{}) || clear {
		t.Fatalf("missing live=%+v clear=%v", got, clear)
	}
	if got, clear := LiveSinceReset(Credit{1, 0}, Credit{8, 9}, true); got != (Credit{1, 0}) || !clear {
		t.Fatalf("new session live=%+v clear=%v", got, clear)
	}
}

func TestPeriodUsagePreservesExcludedBytes(t *testing.T) {
	got, err := PeriodUsage(Credit{30, 50}, Credit{12, 20})
	if err != nil || got != (Credit{18, 30}) {
		t.Fatalf("usage=%+v err=%v", got, err)
	}
	if _, err = PeriodUsage(Credit{1, 1}, Credit{2, 0}); err != ErrInvalid {
		t.Fatal("excluded above the total accepted")
	}
}
