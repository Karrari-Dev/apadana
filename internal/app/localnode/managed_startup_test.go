package localnode

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestManagedStartupLifetimeCommitSurvivesSetupCancellation(t *testing.T) {
	setup, cancel := context.WithCancel(context.Background())
	m, err := newManagedStartupContext(context.Background(), setup)
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	if err = m.commit(); err != nil {
		t.Fatal(err)
	}
	cancel()
	if m.ctx.Err() != nil {
		t.Fatal("completed startup canceled the managed role lifetime")
	}
}

func TestManagedStartupLifetimeDeadlineCancelsUncommitted(t *testing.T) {
	setup, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	m, err := newManagedStartupContext(context.Background(), setup)
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	select {
	case <-m.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("constructor lifetime exceeded startup deadline")
	}
	if !errors.Is(m.commit(), context.DeadlineExceeded) {
		t.Fatal("expired constructor was published")
	}
}

func TestManagedStartupLifetimeCanceledBeforeCommit(t *testing.T) {
	setup, cancel := context.WithCancel(context.Background())
	m, err := newManagedStartupContext(context.Background(), setup)
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	cancel()
	if !errors.Is(m.commit(), context.Canceled) || !errors.Is(m.ctx.Err(), context.Canceled) {
		t.Fatal("canceled constructor committed a live lifetime")
	}
}

func TestManagedStartupLifetimeCloseBeforeCommitJoins(t *testing.T) {
	m, err := newManagedStartupContext(context.Background(), context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m.close()
	m.close()
	select {
	case <-m.joined:
	default:
		t.Fatal("startup watcher was not joined")
	}
	if !errors.Is(m.ctx.Err(), context.Canceled) || !errors.Is(m.commit(), context.Canceled) {
		t.Fatal("closed constructor remained usable")
	}
}

func TestManagedStartupLifetimeParentCancellationStillStopsCommitted(t *testing.T) {
	role, cancelRole := context.WithCancel(context.Background())
	defer cancelRole()
	m, err := newManagedStartupContext(role, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	if err = m.commit(); err != nil {
		t.Fatal(err)
	}
	cancelRole()
	if !errors.Is(m.ctx.Err(), context.Canceled) {
		t.Fatal("role shutdown did not cancel managed kernel lifetime")
	}
}

func TestManagedStartupLifetimeRejectsUnavailableContext(t *testing.T) {
	for _, name := range []string{"nil-role", "nil-startup", "canceled-role", "canceled-startup"} {
		t.Run(name, func(t *testing.T) {
			role, setup := context.Background(), context.Background()
			bad, cancel := context.WithCancel(context.Background())
			cancel()
			want := error(ErrConfig)
			switch name {
			case "nil-role":
				role = nil
			case "nil-startup":
				setup = nil
			case "canceled-role":
				role = bad
				want = context.Canceled
			case "canceled-startup":
				setup = bad
				want = context.Canceled
			}
			if m, err := newManagedStartupContext(role, setup); m != nil || !errors.Is(err, want) {
				t.Fatal("unavailable context created a watcher")
			}
		})
	}
}

func TestManagedStartupLifetimeCommitCancellationRace(t *testing.T) {
	for range 32 {
		setup, cancel := context.WithCancel(context.Background())
		m, err := newManagedStartupContext(context.Background(), setup)
		if err != nil {
			t.Fatal(err)
		}
		var joined sync.WaitGroup
		joined.Add(1)
		go func() { defer joined.Done(); cancel() }()
		err = m.commit()
		joined.Wait()
		if err == nil && m.ctx.Err() != nil {
			t.Fatal("successful commit raced a late startup cancellation")
		}
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatal("unexpected startup race classification")
		}
		m.close()
	}
}
