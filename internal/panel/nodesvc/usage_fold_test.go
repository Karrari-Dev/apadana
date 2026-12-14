package nodesvc

import "testing"

func TestFoldRemoteCounterKeepsTheTotalWhenTheNodeRestarts(t *testing.T) {
	accounted, mark, delta := foldRemoteCounter(0, 0, 5_000_000_000)
	if accounted != 5_000_000_000 || mark != 5_000_000_000 || delta != 5_000_000_000 {
		t.Fatal("the first sample was not counted")
	}
	accounted, mark, delta = foldRemoteCounter(accounted, mark, 5_200_000_000)
	if accounted != 5_200_000_000 || mark != 5_200_000_000 || delta != 200_000_000 {
		t.Fatal("growth after the first sample was dropped")
	}
	accounted, mark, delta = foldRemoteCounter(accounted, mark, 0)
	if accounted != 5_200_000_000 || mark != 0 || delta != 0 {
		t.Fatal("a restarted counter refunded usage or stayed stuck at the old high")
	}
	accounted, mark, delta = foldRemoteCounter(accounted, mark, 200_000_000)
	if accounted != 5_400_000_000 || mark != 200_000_000 || delta != 200_000_000 {
		t.Fatal("usage after the restart was not counted")
	}
}

func TestFoldRemoteCounterDirectionsAreIndependent(t *testing.T) {
	up, upMark, upDelta := foldRemoteCounter(100, 100, 80)
	down, downMark, downDelta := foldRemoteCounter(40, 40, 55)
	if up != 100 || upMark != 80 || upDelta != 0 || down != 55 || downMark != 55 || downDelta != 15 {
		t.Fatal("one direction falling erased growth in the other")
	}
}

func TestRemoteProtocolEpochIgnoresReorderedReport(t *testing.T) {
	accounted, mark, delta := foldRemoteReport(125, 80, 72, true)
	if accounted != 125 || mark != 80 || delta != 0 {
		t.Fatalf("replayed lower report: %d %d %d", accounted, mark, delta)
	}
	accounted, mark, delta = foldRemoteReport(accounted, mark, 90, true)
	if accounted != 135 || mark != 90 || delta != 10 {
		t.Fatalf("next report: %d %d %d", accounted, mark, delta)
	}
}
