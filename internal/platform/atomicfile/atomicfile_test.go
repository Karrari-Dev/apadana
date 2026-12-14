package atomicfile

import (
	"bytes"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestReadersNeverSeeAPartialFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "caps")
	bodies := [][]byte{bytes.Repeat([]byte("a"), 1<<20), bytes.Repeat([]byte("b"), 1<<20)}
	if err := Write(path, bodies[0], 0o600); err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	torn := make(chan int, 1)
	go func() {
		bad := 0
		for !stop.Load() {
			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, bodies[0]) && !bytes.Equal(got, bodies[1]) {
				bad++
			}
		}
		torn <- bad
	}()
	for i := 0; i < 200; i++ {
		if err := Write(path, bodies[i%2], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stop.Store(true)
	if bad := <-torn; bad != 0 {
		t.Fatalf("a reader saw %d partial or missing files", bad)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", info.Mode(), err)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("temporary files left: %d entries", len(entries))
	}
}
