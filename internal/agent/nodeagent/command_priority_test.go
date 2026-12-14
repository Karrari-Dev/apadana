package nodeagent

import (
	"testing"
	"time"
)

func raceForConfig(t *testing.T, sync func()) []string {
	t.Helper()
	order := make(chan string, 2)
	commandsAhead.Add(1)
	ready := make(chan struct{})
	go func() {
		close(ready)
		sync()
		order <- "full sync"
		configLock.Unlock()
	}()
	<-ready
	time.Sleep(50 * time.Millisecond)
	configLock.Lock()
	order <- "command"
	time.Sleep(100 * time.Millisecond)
	configLock.Unlock()
	commandsAhead.Add(-1)
	return []string{<-order, <-order}
}

func TestQueuedCommandGoesBeforeAFullSync(t *testing.T) {
	got := raceForConfig(t, lockBehindCommands)
	if got[0] != "command" {
		t.Fatalf("order %v", got)
	}
}

func TestPlainLockLetsAFullSyncGoFirst(t *testing.T) {
	got := raceForConfig(t, configLock.Lock)
	if got[0] != "full sync" {
		t.Fatalf("order %v", got)
	}
}
