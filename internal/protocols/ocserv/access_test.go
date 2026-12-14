package ocserv

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSharedVolumeClosesAnyConnect(t *testing.T) {
	volume := int64(100)
	closed, err := LimitClosed(Limit{Volume: &volume, OtherUpload: 40, OtherDownload: 10, Now: 100}, 60, 0)
	if err != nil || !closed {
		t.Fatal("other protocols did not fill the volume")
	}
	closed, err = LimitClosed(Limit{Volume: &volume, OtherUpload: 40, OtherDownload: 10, Now: 100}, 49, 0)
	if err != nil || closed {
		t.Fatal("usage under the shared volume closed")
	}
	zero := int64(0)
	closed, err = LimitClosed(Limit{Volume: &zero, Now: 100}, 5000, 5000)
	if err != nil || closed {
		t.Fatal("a zero volume closed")
	}
	closed, err = LimitClosed(Limit{Now: 50, Deadline: 50}, 0, 0)
	if err != nil || !closed {
		t.Fatal("the deadline second stayed open")
	}
	closed, err = LimitClosed(Limit{Now: 49, Deadline: 50}, 0, 0)
	if err != nil || closed {
		t.Fatal("a future deadline closed")
	}
	cutoff := int64(1)
	if _, err = LimitClosed(Limit{Volume: &volume, Now: 100, CutoffUpload: &cutoff}, 0, 0); err == nil {
		t.Fatal("a partial reset fence was accepted")
	}
	fence := int64(50)
	quiet := int64(0)
	closed, err = LimitClosed(Limit{Volume: &volume, OtherUpload: 40, Now: 100, CutoffUpload: &fence, CutoffDownload: &quiet, LateUpload: &quiet, LateDownload: &quiet}, 0, 0)
	if err != nil || closed {
		t.Fatal("a fence larger than this protocol counter closed an open account")
	}
	small := int64(10)
	closed, err = LimitClosed(Limit{Volume: &small, OtherUpload: 40, Now: 100, CutoffUpload: &quiet, CutoffDownload: &quiet, LateUpload: &quiet, LateDownload: &quiet}, 0, 0)
	if err != nil || !closed {
		t.Fatal("shared usage over the volume stayed open")
	}
	if _, err = LimitClosed(Limit{Volume: &volume, OtherUpload: -1, Now: 100}, 0, 0); err == nil {
		t.Fatal("a negative other protocol was accepted")
	}
}

func TestUsageTotalDoesNotDecrease(t *testing.T) {
	dir := t.TempDir()
	name := testMaterial().ResourceID
	first, err := commitUsage(dir, name, []usageRow{{name: name, id: "7", upload: 40, download: 10}})
	if err != nil || first.UploadBytes != 40 || first.DownloadBytes != 10 || first.Sequence != 1 || first.Terminal {
		t.Fatal("the first sample was not stored")
	}
	restarted, err := commitUsage(dir, name, []usageRow{{name: name, id: "7", upload: 39, download: 10}})
	if err != nil || restarted.UploadBytes != 79 || restarted.DownloadBytes != 20 || restarted.Sequence != 2 {
		t.Fatal("a decreased counter lowered the total or was refused")
	}
	second, err := commitUsage(dir, name, []usageRow{{name: name, id: "8", upload: 5, download: 1}})
	if err != nil || second.UploadBytes != 84 || second.DownloadBytes != 21 || second.Sequence != 3 {
		t.Fatal("the next session was not added")
	}
	if err = holdClient(dir, name); err != nil {
		t.Fatal("the account was not held")
	}
	held, err := clientHeld(dir, name)
	if err != nil || !held {
		t.Fatal("the held account was open")
	}
	if err = releaseClient(dir, name); err != nil {
		t.Fatal("the account was not released")
	}
	held, err = clientHeld(dir, name)
	if err != nil || held {
		t.Fatal("the released account stayed held")
	}
	if err = holdClient("/var/lib/apadana/ocserv", name); err == nil {
		t.Fatal("the product directory accepted a hold")
	}
}

func TestDisconnectCountersRaiseTheStoredSession(t *testing.T) {
	dir := t.TempDir()
	name := testMaterial().ResourceID
	if _, err := commitUsage(dir, name, []usageRow{{name: name, id: "7", upload: 40, download: 10}, {name: name, id: "9", upload: 5, download: 5}}); err != nil {
		t.Fatal("fixture")
	}
	final := filepath.Join(dir, "final", name)
	if err := os.MkdirAll(final, 0700); err != nil || os.WriteFile(filepath.Join(final, "7"), []byte("7 50 12\n"), 0600) != nil || os.WriteFile(filepath.Join(final, "9"), []byte("9 8 6\n"), 0600) != nil {
		t.Fatal("fixture")
	}
	if err := absorbOcservFinal(dir, name, nil); err != nil {
		t.Fatal("final counters were rejected")
	}
	sample, ok, err := recordedSample(dir, name)
	if err != nil || !ok || sample.UploadBytes != 58 || sample.DownloadBytes != 18 {
		t.Fatal("the final counters of both ended sessions were not kept")
	}
	if err = os.WriteFile(filepath.Join(final, "7"), []byte("7 49 12\n"), 0600); err != nil || absorbOcservFinal(dir, name, nil) != nil {
		t.Fatal("a smaller final sample was stored")
	}
	sample, ok, err = recordedSample(dir, name)
	if err != nil || !ok || sample.UploadBytes != 58 || sample.DownloadBytes != 18 {
		t.Fatal("a smaller final sample replaced the total")
	}
	if entries, _ := os.ReadDir(final); len(entries) != 0 {
		t.Fatal("absorbed final files stayed")
	}
}
