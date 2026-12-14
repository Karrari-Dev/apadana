package setupgate

import (
	"sync"
	"testing"
)

func TestSetupTokenAcceptsOnce(t *testing.T) {
	text, hash, err := Token()
	if err != nil || len(text) != 64 || !Accept(hash[:], text) || Accept(hash[:], text+"aa") || Accept(nil, text) {
		t.Fatal("token digest")
	}
	mem := &Memory{}
	mem.Put(hash[:])
	if err = mem.Submit("0000000000000000000000000000000000000000000000000000000000000000"); err != ErrInvalid {
		t.Fatal("invalid token accepted")
	}
	if err = mem.Submit(text); err != nil {
		t.Fatal(err)
	}
	if err = mem.Submit(text); err != ErrDone {
		t.Fatal("token reused")
	}
}

func TestSetupTokenOneWinner(t *testing.T) {
	text, hash, err := Token()
	if err != nil {
		t.Fatal(err)
	}
	mem := &Memory{}
	mem.Put(hash[:])
	var wg sync.WaitGroup
	wins := 0
	var mu sync.Mutex
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if mem.Submit(text) == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatal(wins)
	}
	if _, err = mem.Rotate(); err != ErrDone {
		t.Fatal("rotate after admin")
	}
}

func TestSetupLinkRotates(t *testing.T) {
	text, hash, err := Token()
	if err != nil {
		t.Fatal(err)
	}
	mem := &Memory{}
	mem.Put(hash[:])
	next, err := mem.Rotate()
	if err != nil || next == "" || next == text || mem.Submit(text) == nil {
		t.Fatal("old token still worked")
	}
	if err = mem.Submit(next); err != nil {
		t.Fatal(err)
	}
}
