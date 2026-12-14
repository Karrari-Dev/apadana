package postgres

import (
	"context"
	"errors"
	"testing"
)

func TestWGPolicySuccessfulErrorNormalization(t *testing.T) {
	if e := wgError(context.Background(), nil); e != nil {
		t.Fatal("successful SQL was converted to storage failure")
	}
	if e := wgError(context.Background(), errors.New("private SQL detail")); !errors.Is(e, ErrWGStorage) {
		t.Fatal("driver error escaped sanitizer")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := wgError(ctx, nil); !errors.Is(e, context.Canceled) {
		t.Fatal("cancelled operation was published as success")
	}
}
