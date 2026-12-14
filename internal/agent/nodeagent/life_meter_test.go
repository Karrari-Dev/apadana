package nodeagent

import "testing"

func TestReusedL2TPPidAfterItsFinalIsANewSession(t *testing.T) {
	at := int64(1800000000)
	ledger := foldUsageAt(usageLedger{}, []counterSample{{User: "bob", Session: "l2tp:4242", Upload: 7, Download: 70, Life: "9-b"}}, at)
	step := func(sample counterSample, wantUp, wantDown int64, what string) {
		t.Helper()
		at += 2
		ledger = foldUsageAt(ledger, []counterSample{sample}, at)
		if got := ledger.Users["ada"]; got.Upload != wantUp || got.Download != wantDown {
			t.Fatalf("%s: %d/%d, want %d/%d", what, got.Upload, got.Download, wantUp, wantDown)
		}
	}
	step(counterSample{User: "ada", Session: "l2tp:4242", Upload: 600, Download: 6000, Life: "100-b"}, 600, 6000, "first call")
	step(counterSample{User: "ada", Session: "l2tp:4242", Upload: 1000, Download: 9000, Life: "100-b"}, 1000, 9000, "first call grew")
	step(counterSample{User: "ada", Session: "l2tp:4242", Upload: 1100, Download: 9100, Final: true}, 1100, 9100, "first call final")
	step(counterSample{User: "ada", Session: "l2tp:4242", Upload: 1100, Download: 9100, Life: "100-b"}, 1100, 9100, "first call read after its final")
	step(counterSample{User: "ada", Session: "l2tp:4242", Upload: 300, Download: 700, Life: "200-b"}, 1400, 9800, "new pppd with the same pid")
	step(counterSample{User: "ada", Session: "l2tp:4242", Upload: 300, Download: 700, Life: "200-b"}, 1400, 9800, "same reading again")
	step(counterSample{User: "ada", Session: "l2tp:4242", Upload: 1500, Download: 9900, Life: "200-b"}, 2600, 19000, "new call passed the old one")
	step(counterSample{User: "ada", Session: "l2tp:4242", Upload: 1600, Download: 10000, Final: true}, 2700, 19100, "new call final")
	step(counterSample{User: "ada", Session: "l2tp:4242", Upload: 1550, Download: 9950, Life: "200-b"}, 2700, 19100, "stale reading after the final")
	if got := ledger.Users["bob"]; got.Upload != 7 || got.Download != 70 {
		t.Fatalf("other user changed %+v", got)
	}
}

func TestRestartedOcservIDThatComesBackHigherIsANewSession(t *testing.T) {
	at := int64(1800000000)
	ledger := foldUsageAt(usageLedger{}, []counterSample{{User: "ada", Session: "anyconnect:5", Upload: 1000, Download: 9000, Life: "1799990000"}}, at)
	ledger = foldUsageAt(ledger, []counterSample{{User: "ada", Session: "anyconnect:5", Upload: 1500, Download: 9500, Life: "1800000004"}}, at+4)
	if got := ledger.Users["ada"]; got.Upload != 2500 || got.Download != 18500 {
		t.Fatalf("restarted id %d/%d, want 2500/18500", got.Upload, got.Download)
	}
	ledger = foldUsageAt(ledger, []counterSample{{User: "ada", Session: "anyconnect:5", Upload: 1600, Download: 9700, Life: "1800000004"}}, at+6)
	if got := ledger.Users["ada"]; got.Upload != 2600 || got.Download != 18700 {
		t.Fatalf("new session grew %d/%d, want 2600/18700", got.Upload, got.Download)
	}
}

func TestSessionWithoutAStoredLifeKeepsCounting(t *testing.T) {
	at := int64(1800000000)
	ledger := foldUsageAt(usageLedger{}, []counterSample{{User: "ada", Session: "anyconnect:5", Upload: 100, Download: 200}}, at)
	ledger = foldUsageAt(ledger, []counterSample{{User: "ada", Session: "anyconnect:5", Upload: 150, Download: 260, Life: "1799990000"}}, at+2)
	ledger = foldUsageAt(ledger, []counterSample{{User: "ada", Session: "anyconnect:5", Upload: 170, Download: 300, Life: "1799990000"}}, at+4)
	if got := ledger.Users["ada"]; got.Upload != 170 || got.Download != 300 || len(got.Sessions) != 1 {
		t.Fatalf("one session counted as %d/%d in %d rows, want 170/300", got.Upload, got.Download, len(got.Sessions))
	}
}

func TestOldFinalBeforeTheRestartedSessionIsCountedOnce(t *testing.T) {
	at := int64(1800000000)
	ledger := foldUsageAt(usageLedger{}, []counterSample{{User: "ada", Session: "anyconnect:5", Upload: 1000, Download: 9000, Life: "1799990000"}}, at)
	ledger = foldUsageAt(ledger, []counterSample{
		{User: "ada", Session: "anyconnect:5", Upload: 1100, Download: 9100, Final: true},
		{User: "ada", Session: "anyconnect:5", Upload: 10, Download: 20, Life: "1800000004"},
	}, at+4)
	if got := ledger.Users["ada"]; got.Upload != 1110 || got.Download != 9120 {
		t.Fatalf("old final then new session %d/%d, want 1110/9120", got.Upload, got.Download)
	}
}
