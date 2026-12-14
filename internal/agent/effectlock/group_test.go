package effectlock

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type acquisition struct {
	release func()
	err     error
}

type observedContext struct {
	context.Context
	seen chan struct{}
	once sync.Once
}

func (c *observedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.seen) })
	return c.Context.Done()
}

type pendingRequest struct {
	result chan acquisition
	cancel context.CancelFunc
}

func queued(t *testing.T, g *Group, key string, urgent bool) pendingRequest {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	wrapped := &observedContext{Context: ctx, seen: make(chan struct{})}
	p := pendingRequest{result: make(chan acquisition, 1), cancel: cancel}
	t.Cleanup(cancel)
	go func() {
		r, err := g.Acquire(wrapped, key, urgent)
		p.result <- acquisition{r, err}
	}()
	select {
	case <-wrapped.seen:
	case got := <-p.result:
		if got.release != nil {
			got.release()
		}
		t.Fatalf("expected waiting admission, got %v", got.err)
	case <-time.After(5 * time.Second):
		t.Fatal("waiting admission did not reach handshake")
	}
	return p
}

func take(t *testing.T, p pendingRequest) acquisition {
	t.Helper()
	select {
	case got := <-p.result:
		return got
	case <-time.After(5 * time.Second):
		t.Fatal("acquisition did not finish")
		return acquisition{}
	}
}

func mustAcquire(t *testing.T, g *Group, key string) func() {
	t.Helper()
	r, err := g.Acquire(context.Background(), key, false)
	if err != nil || r == nil {
		t.Fatalf("acquire failed: %v", err)
	}
	t.Cleanup(r)
	return r
}

func assertEmpty(t *testing.T, g *Group) {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active != 0 || len(g.entries) != 0 {
		t.Fatalf("references leaked: active=%d keys=%d", g.active, len(g.entries))
	}
}

func TestNewCapacityBounds(t *testing.T) {
	for _, capacity := range []int{-1, 0, 129} {
		t.Run(strconv.Itoa(capacity), func(t *testing.T) {
			g, err := New(capacity)
			if g != nil || !errors.Is(err, ErrInvalid) {
				t.Fatalf("expected invalid: %v", err)
			}
		})
	}
	for _, capacity := range []int{1, 128} {
		t.Run("valid_"+strconv.Itoa(capacity), func(t *testing.T) {
			g, err := New(capacity)
			if g == nil || err != nil {
				t.Fatalf("valid capacity: %v", err)
			}
		})
	}
}

func TestInvalidAcquire(t *testing.T) {
	g, _ := New(2)
	var nilGroup *Group
	var zero Group
	cases := []struct {
		name string
		g    *Group
		ctx  context.Context
		key  string
	}{
		{"nil_group", nilGroup, context.Background(), "key"},
		{"zero_group", &zero, context.Background(), "key"},
		{"nil_context", g, nil, "key"},
		{"empty_key", g, context.Background(), ""},
		{"too_long_key", g, context.Background(), strings.Repeat("x", 129)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := tc.g.Acquire(tc.ctx, tc.key, true)
			if r != nil || err != ErrInvalid || err.Error() != "invalid effect lock request" {
				t.Fatalf("expected sanitized invalid: %v", err)
			}
		})
	}
	assertEmpty(t, g)
}

func TestMaximumKeyAndSingleCapacity(t *testing.T) {
	g, _ := New(1)
	r := mustAcquire(t, g, strings.Repeat("k", 128))
	if release, err := g.Acquire(context.Background(), "other", true); release != nil || err != ErrBusy {
		t.Fatalf("full group must refuse immediately: %v", err)
	}
	r()
	r()
	assertEmpty(t, g)
}

func TestCancelledAndExpiredBeforeAdmission(t *testing.T) {
	g, _ := New(1)
	holder := mustAcquire(t, g, "held")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		err  error
	}{{"cancelled", ctx, context.Canceled}, {"deadline", expired, context.DeadlineExceeded}} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := g.Acquire(tc.ctx, "new_key", true)
			if r != nil || err != tc.err {
				t.Fatalf("context error must precede full admission: %v", err)
			}
		})
	}
	holder()
	assertEmpty(t, g)
}

func TestUrgentBeforeNormalAndFIFO(t *testing.T) {
	g, _ := New(5)
	holder := mustAcquire(t, g, "same")
	normal1 := queued(t, g, "same", false)
	normal2 := queued(t, g, "same", false)
	urgent1 := queued(t, g, "same", true)
	urgent2 := queued(t, g, "same", true)
	holder()
	for _, p := range []pendingRequest{urgent1, urgent2, normal1, normal2} {
		got := take(t, p)
		if got.err != nil || got.release == nil {
			t.Fatalf("waiter failed: %v", got.err)
		}
		got.release()
	}
	assertEmpty(t, g)
}

func TestBusyCountsHolderAndWaitersAcrossKeys(t *testing.T) {
	g, _ := New(3)
	a := mustAcquire(t, g, "a")
	waiter := queued(t, g, "a", false)
	b := mustAcquire(t, g, "b")
	for _, key := range []string{"a", "b", "new"} {
		if r, err := g.Acquire(context.Background(), key, true); r != nil || err != ErrBusy {
			t.Fatalf("all holders and waiters count: %v", err)
		}
	}
	b()
	a()
	got := take(t, waiter)
	if got.err != nil {
		t.Fatal(got.err)
	}
	got.release()
	assertEmpty(t, g)
}

func TestCancelledUrgentDoesNotBlockNormal(t *testing.T) {
	g, _ := New(3)
	holder := mustAcquire(t, g, "same")
	normal := queued(t, g, "same", false)
	urgent := queued(t, g, "same", true)
	urgent.cancel()
	got := take(t, urgent)
	if got.release != nil || got.err != context.Canceled {
		t.Fatalf("cancel urgent: %v", got.err)
	}

	other := mustAcquire(t, g, "other")
	other()
	holder()
	got = take(t, normal)
	if got.err != nil || got.release == nil {
		t.Fatalf("normal waiter stuck: %v", got.err)
	}
	got.release()
	assertEmpty(t, g)
}

func TestCancelledNormalKeepsRemainingOrder(t *testing.T) {
	g, _ := New(4)
	holder := mustAcquire(t, g, "same")
	normal1 := queued(t, g, "same", false)
	normal2 := queued(t, g, "same", false)
	urgent := queued(t, g, "same", true)
	normal1.cancel()
	got := take(t, normal1)
	if got.err != context.Canceled || got.release != nil {
		t.Fatalf("cancel normal: %v", got.err)
	}
	holder()
	for _, p := range []pendingRequest{urgent, normal2} {
		got := take(t, p)
		if got.err != nil || got.release == nil {
			t.Fatalf("remaining waiter: %v", got.err)
		}
		got.release()
	}
	assertEmpty(t, g)
}

func TestDifferentKeysProceedConcurrently(t *testing.T) {
	g, _ := New(2)
	a := mustAcquire(t, g, "a")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := make(chan acquisition, 1)
	go func() {
		r, err := g.Acquire(ctx, "b", false)
		result <- acquisition{r, err}
	}()
	var b acquisition
	select {
	case b = <-result:
	case <-ctx.Done():
		t.Fatal("another key was serialized behind a holder")
	}
	if b.err != nil || b.release == nil {
		t.Fatalf("other key: %v", b.err)
	}
	b.release()
	a()
	assertEmpty(t, g)
}

func TestSameKeyDoesNotGrantTwoHolders(t *testing.T) {
	g, _ := New(3)
	holder := mustAcquire(t, g, "same")
	first := queued(t, g, "same", false)
	second := queued(t, g, "same", false)
	holder()
	got := take(t, first)
	if got.err != nil || got.release == nil {
		t.Fatalf("first waiter: %v", got.err)
	}
	select {
	case early := <-second.result:
		if early.release != nil {
			early.release()
		}
		t.Fatal("same key granted to two holders")
	default:
	}
	got.release()
	got = take(t, second)
	if got.err != nil || got.release == nil {
		t.Fatalf("second waiter: %v", got.err)
	}
	got.release()
	assertEmpty(t, g)
}

func TestConcurrentReleaseIsIdempotent(t *testing.T) {
	g, _ := New(2)
	first := mustAcquire(t, g, "same")
	next := queued(t, g, "same", false)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); first() }()
	}
	wg.Wait()
	got := take(t, next)
	if got.err != nil || got.release == nil {
		t.Fatalf("next holder: %v", got.err)
	}
	third := queued(t, g, "same", false)
	first()
	select {
	case early := <-third.result:
		if early.release != nil {
			early.release()
		}
		t.Fatal("old releaser released a later holder")
	default:
	}
	got.release()
	last := take(t, third)
	if last.err != nil || last.release == nil {
		t.Fatalf("third holder: %v", last.err)
	}
	last.release()
	assertEmpty(t, g)
}

func TestCancelAfterSuccessRequiresCallerRelease(t *testing.T) {
	g, _ := New(2)
	ctx, cancel := context.WithCancel(context.Background())
	r, err := g.Acquire(ctx, "same", false)
	if err != nil {
		t.Fatal(err)
	}
	defer r()
	waiter := queued(t, g, "same", false)
	cancel()
	select {
	case got := <-waiter.result:
		if got.release != nil {
			got.release()
		}
		t.Fatal("cancelling an active holder must not interrupt its effect")
	default:
	}
	r()
	got := take(t, waiter)
	if got.err != nil || got.release == nil {
		t.Fatalf("waiter: %v", got.err)
	}
	got.release()
	assertEmpty(t, g)
}

func TestCapacity128AndNoKeyLeak(t *testing.T) {
	g, _ := New(128)
	releases := make([]func(), 0, 128)
	for i := 0; i < 128; i++ {
		releases = append(releases, mustAcquire(t, g, strconv.Itoa(i)))
	}
	if r, err := g.Acquire(context.Background(), "overflow", false); r != nil || err != ErrBusy {
		t.Fatalf("maximum group bound: %v", err)
	}
	for _, release := range releases {
		release()
	}
	assertEmpty(t, g)
	for i := 0; i < 512; i++ {
		r, err := g.Acquire(context.Background(), "retired_"+strconv.Itoa(i), false)
		if err != nil {
			t.Fatal(err)
		}
		r()
	}
	assertEmpty(t, g)
}

func TestConcurrentGrantCancellationLeavesNoAdmission(t *testing.T) {
	for i := 0; i < 100; i++ {
		g, _ := New(2)
		holder := mustAcquire(t, g, "same")
		waiter := queued(t, g, "same", i%2 == 0)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); <-start; holder() }()
		go func() { defer wg.Done(); <-start; waiter.cancel() }()
		close(start)
		wg.Wait()
		got := take(t, waiter)
		if got.err == nil {
			if got.release == nil {
				t.Fatal("success without release")
			}
			got.release()
		} else if got.err != context.Canceled || got.release != nil {
			t.Fatalf("grant/cancel result: %v", got.err)
		}
		assertEmpty(t, g)
	}
}
