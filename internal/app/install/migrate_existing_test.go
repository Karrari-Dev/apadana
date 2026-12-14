package install

import (
	"context"
	"errors"
	"os"
	"runtime"
	"testing"
)

func TestExistingMigrationRejectsInvalidContextBeforeStorage(t *testing.T) {
	if err := MigrateExisting(nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("nil context reached maintenance storage")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := MigrateExisting(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled migration reached maintenance storage")
	}
}

func TestExistingMigrationRejectsUnprivilegedCallerBeforeStorage(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() == 0 {
		t.Skip("NOT_RUN: actual unprivileged Linux identity required")
	}
	if err := MigrateExisting(context.Background()); !errors.Is(err, ErrDenied) {
		t.Fatal("unprivileged caller reached maintenance storage")
	}
}
