package daemonlog

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCapEmptiesAnAppendLogPastTheLimitAndKeepsWriting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.log")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	writer, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		Cap(file, 1000, 5*time.Millisecond, done)
		close(stopped)
	}()
	chunk := make([]byte, 400)
	for i := range chunk {
		chunk[i] = 'x'
	}
	for range 3 {
		if _, err = writer.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() <= 1000 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the log was not emptied past its limit", info.Size())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err = writer.Write([]byte("after\n")); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil || len(body) > 1000 || string(body[len(body)-6:]) != "after\n" {
		t.Fatal("writing did not continue at the start of the emptied log", len(body), err)
	}
	for _, b := range body[:len(body)-6] {
		if b == 0 {
			t.Fatal("the emptied log has a hole")
		}
	}
	close(done)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("the cap did not stop with the process")
	}
}

func TestCapLeavesASmallLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.log")
	if err := os.WriteFile(path, []byte("ready\n"), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	done := make(chan struct{})
	go Cap(file, 1000, time.Millisecond, done)
	time.Sleep(20 * time.Millisecond)
	close(done)
	body, err := os.ReadFile(path)
	if err != nil || string(body) != "ready\n" {
		t.Fatal("a log under the limit was changed", string(body), err)
	}
}
