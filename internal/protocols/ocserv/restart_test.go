package ocserv

import (
	"os"
	"testing"
	"time"
)

func restartDir(t *testing.T) string {
	t.Helper()
	endedSessions.Lock()
	endedSessions.seen = map[string]map[string]time.Time{}
	endedSessions.Unlock()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func passOnce(t *testing.T, dir, name string, live []usageRow, now time.Time) (int64, int64) {
	t.Helper()
	if err := foldEnded(dir, name, live, now); err != nil {
		t.Fatalf("fold: %v", err)
	}
	up, down, err := projectUsage(dir, name, live)
	if err != nil {
		t.Fatalf("project: %v", err)
	}
	if len(live) > 0 {
		s, err := commitUsage(dir, name, live)
		if err != nil {
			t.Fatalf("commit: %v", err)
		}
		if s.UploadBytes != up || s.DownloadBytes != down {
			t.Fatalf("commit %d/%d project %d/%d", s.UploadBytes, s.DownloadBytes, up, down)
		}
	}
	return up, down
}

func TestRestartedSessionIDIsCountedAsANewSession(t *testing.T) {
	dir := restartDir(t)
	t0 := time.Unix(1800000000, 0)
	other := []usageRow{{name: "bob", id: "5", upload: 7, download: 70}}
	if _, err := commitUsage(dir, "bob", other); err != nil {
		t.Fatal(err)
	}
	passOnce(t, dir, "alice", []usageRow{{name: "alice", id: "5", upload: 600, download: 6000}}, t0)
	if up, down := passOnce(t, dir, "alice", []usageRow{{name: "alice", id: "5", upload: 1000, download: 9000}}, t0.Add(2*time.Second)); up != 1000 || down != 9000 {
		t.Fatalf("same session grew to %d/%d, want 1000/9000", up, down)
	}
	restarted := []usageRow{{name: "alice", id: "5", upload: 10, download: 20}}
	if up, down := passOnce(t, dir, "alice", restarted, t0.Add(4*time.Second)); up != 1010 || down != 9020 {
		t.Fatalf("after the id restarted %d/%d, want 1010/9020", up, down)
	}
	if up, down := passOnce(t, dir, "alice", restarted, t0.Add(6*time.Second)); up != 1010 || down != 9020 {
		t.Fatalf("same reading again %d/%d, want 1010/9020", up, down)
	}
	grown := []usageRow{{name: "alice", id: "5", upload: 50, download: 80}}
	if up, down := passOnce(t, dir, "alice", grown, t0.Add(8*time.Second)); up != 1050 || down != 9080 {
		t.Fatalf("new session grew %d/%d, want 1050/9080", up, down)
	}
	passOnce(t, dir, "alice", nil, t0.Add(10*time.Second))
	if up, down := passOnce(t, dir, "alice", nil, t0.Add(10*time.Second+foldGrace)); up != 1050 || down != 9080 {
		t.Fatalf("after the fold %d/%d, want 1050/9080", up, down)
	}
	s, ok, err := recordedSample(dir, "alice")
	if err != nil || !ok || s.UploadBytes != 1050 || s.DownloadBytes != 9080 {
		t.Fatalf("stored %+v %v %v", s, ok, err)
	}
	if b, _, _ := recordedSample(dir, "bob"); b.UploadBytes != 7 || b.DownloadBytes != 70 {
		t.Fatalf("other login changed %+v", b)
	}
}

func TestEndedSessionIDThatComesBackHigherIsANewSession(t *testing.T) {
	dir := restartDir(t)
	t0 := time.Unix(1800000000, 0)
	passOnce(t, dir, "alice", []usageRow{{name: "alice", id: "5", upload: 1000, download: 9000}}, t0)
	if up, down := passOnce(t, dir, "alice", nil, t0.Add(2*time.Second)); up != 1000 || down != 9000 {
		t.Fatalf("ended session %d/%d", up, down)
	}
	back := []usageRow{{name: "alice", id: "5", upload: 1500, download: 9500}}
	if up, down := passOnce(t, dir, "alice", back, t0.Add(4*time.Second)); up != 2500 || down != 18500 {
		t.Fatalf("id came back %d/%d, want 2500/18500", up, down)
	}
	back[0].upload, back[0].download = 1600, 9700
	if up, down := passOnce(t, dir, "alice", back, t0.Add(6*time.Second)); up != 2600 || down != 18700 {
		t.Fatalf("new session grew %d/%d, want 2600/18700", up, down)
	}
}
