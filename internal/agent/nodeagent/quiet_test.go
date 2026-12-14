package nodeagent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestQuietTimerStopsListeners(t *testing.T) {
	panelSeen.Lock()
	prevAt, prevDown, prevMiss := panelSeen.at, panelSeen.down, panelSeen.miss
	panelSeen.at = time.Now().Add(-panelQuiet - time.Second)
	panelSeen.down = false
	panelSeen.miss = false
	panelSeen.Unlock()
	stopped := false
	prev := listenerControl
	listenerControl = func(context.Context, bool) error {
		stopped = true
		return nil
	}
	t.Cleanup(func() {
		listenerControl = prev
		panelSeen.Lock()
		panelSeen.at, panelSeen.down, panelSeen.miss = prevAt, prevDown, prevMiss
		panelSeen.Unlock()
	})
	notePanel(context.Background(), false)
	if !stopped || !panelContactLost() {
		t.Fatal("the quiet timer did not stop listeners", stopped, panelContactLost())
	}
	notePanel(context.Background(), false)
	early := false
	panelSeen.Lock()
	panelSeen.at = time.Now()
	panelSeen.down = false
	panelSeen.Unlock()
	listenerControl = func(context.Context, bool) error {
		early = true
		return nil
	}
	notePanel(context.Background(), false)
	if early {
		t.Fatal("the first missed check stopped listeners")
	}
}

func TestRuntimeDenyDropsSessions(t *testing.T) {
	dir := t.TempDir()
	prev := stateDir
	stateDir = dir
	dropped := false
	prevDrop := dropHeld
	dropHeld = func(context.Context) { dropped = true }
	t.Cleanup(func() {
		stateDir = prev
		dropHeld = prevDrop
	})
	noteRuntime(context.Background(), false)
	info, err := os.Stat(filepath.Join(dir, "runtime.deny"))
	if !dropped || !runtimeClosed() || err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("a denied runtime kept the sessions", dropped, err)
	}
	noteRuntime(context.Background(), true)
	if runtimeClosed() {
		t.Fatal("an allowed runtime stayed denied")
	}
}

func TestRuntimeReopenAsksForTheHeldAccountsBack(t *testing.T) {
	dir := t.TempDir()
	prev := stateDir
	stateDir = dir
	prevDrop := dropHeld
	dropHeld = func(context.Context) {}
	t.Cleanup(func() {
		stateDir = prev
		dropHeld = prevDrop
	})
	select {
	case <-runtimeReopened:
	default:
	}
	noteRuntime(context.Background(), true)
	select {
	case <-runtimeReopened:
		t.Fatal("an open runtime asked for a rebuild")
	default:
	}
	noteRuntime(context.Background(), false)
	noteRuntime(context.Background(), true)
	select {
	case <-runtimeReopened:
	default:
		t.Fatal("a reopened runtime did not ask for the held accounts back")
	}
}
