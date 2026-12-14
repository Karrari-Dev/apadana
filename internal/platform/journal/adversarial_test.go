package journal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestRejectedForeignDatabaseBytesAreUnchanged(t *testing.T) {
	dir := privateTempDir(t)
	s := openTest(t, dir)
	if _, err := s.db.Exec("PRAGMA journal_mode=DELETE; PRAGMA application_id=123"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, databaseName))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Open(context.Background(), dir, testNode); !errors.Is(err, ErrUnknownSchema) {
		if got != nil {
			got.Close()
		}
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(dir, databaseName))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("foreign database was changed before rejection")
	}
	if _, err := os.Stat(filepath.Join(dir, databaseName+"-wal")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("foreign database gained WAL", err)
	}
}

func TestCancelledCompleteRetainsRecoverablePending(t *testing.T) {
	s, c := openTest(t, privateTempDir(t)), sampleCommand()
	if _, err := s.Reserve(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Complete(ctx, c); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	r, err := s.Reserve(context.Background(), c)
	if err != nil || !r.NeedsReconcile {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestPendingCannotCompleteWithoutItsHighwater(t *testing.T) {
	s, c := openTest(t, privateTempDir(t)), sampleCommand()
	if _, err := s.Reserve(context.Background(), c); err != nil {
		t.Fatal(err)
	}

	if _, err := s.db.Exec("DELETE FROM resource_highwater WHERE resource_id=?", c.ResourceID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve(context.Background(), c); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	if _, err := s.Complete(context.Background(), c); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
}

func TestReceiptBuffersDoNotMutateStoredIdentity(t *testing.T) {
	s, c, ctx := openTest(t, privateTempDir(t)), sampleCommand(), context.Background()
	r, err := s.Reserve(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	r.Digest[0] ^= 0xff
	receipt, err := s.Complete(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	expected := bytes.Clone(receipt.Digest)
	receipt.Digest[0] ^= 0xff
	again, err := s.Complete(ctx, c)
	if err != nil || !bytes.Equal(again.Digest, expected) {
		t.Fatal("mutable receipt changed storage", err)
	}
}

func TestCompleteFailureKeepsPending(t *testing.T) {
	ctx, s, c := context.Background(), openTest(t, privateTempDir(t)), sampleCommand()
	if _, err := s.Reserve(ctx, c); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER reject_complete BEFORE UPDATE ON inbox WHEN NEW.state='completed' BEGIN SELECT RAISE(ABORT,'injected'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Complete(ctx, c); err == nil {
		t.Fatal("expected failed completion")
	}
	r, err := s.Reserve(ctx, c)
	if err != nil || !r.NeedsReconcile || r.Receipt != nil {
		t.Fatalf("lost pending: %+v %v", r, err)
	}
	if _, err := s.db.Exec("DROP TRIGGER reject_complete"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Complete(ctx, c); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentVersionsConvergeWithoutRewind(t *testing.T) {
	s, ctx := openTest(t, privateTempDir(t)), context.Background()
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for revision := int64(1); revision <= 20; revision++ {
		wg.Add(1)
		go func(revision int64) {
			defer wg.Done()
			c := sampleCommand()
			c.ID = fmt.Sprintf("%08x-3333-3333-3333-333333333333", revision)
			c.Revision = revision
			_, err := s.Reserve(ctx, c)
			if err != nil && !errors.Is(err, ErrStale) {
				errs <- err
			}
		}(revision)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	c := sampleCommand()
	c.ID = fmt.Sprintf("%08x-3333-3333-3333-333333333333", 20)
	c.Revision = 20
	if _, err := s.Complete(ctx, c); err != nil {
		t.Fatal(err)
	}
	var pending int
	if err := s.db.QueryRow("SELECT count(*) FROM inbox WHERE state='pending'").Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("pending=%d %v", pending, err)
	}
}

func TestNewPrivateDirectoryAndCancelledOpen(t *testing.T) {
	dir := filepath.Join(privateTempDir(t), "new-private")
	s := openTest(t, dir)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := Open(ctx, dir, testNode); !errors.Is(err, context.Canceled) {
		if got != nil {
			got.Close()
		}
		t.Fatal(err)
	}
	openTest(t, dir)
}

func TestForeignDatabaseAndCorruptFileRejected(t *testing.T) {
	t.Run("foreign_application", func(t *testing.T) {
		dir := privateTempDir(t)
		s := openTest(t, dir)
		if _, err := s.db.Exec("PRAGMA application_id=123"); err != nil {
			t.Fatal(err)
		}
		s.Close()
		if got, err := Open(context.Background(), dir, testNode); !errors.Is(err, ErrUnknownSchema) {
			if got != nil {
				got.Close()
			}
			t.Fatal(err)
		}
	})
	t.Run("unversioned_tables", func(t *testing.T) {
		dir := privateTempDir(t)
		s := openTest(t, dir)
		if _, err := s.db.Exec("PRAGMA user_version=0; PRAGMA application_id=0"); err != nil {
			t.Fatal(err)
		}
		s.Close()
		if got, err := Open(context.Background(), dir, testNode); !errors.Is(err, ErrUnknownSchema) {
			if got != nil {
				got.Close()
			}
			t.Fatal(err)
		}
	})
	t.Run("not_sqlite", func(t *testing.T) {
		dir := privateTempDir(t)
		if err := os.WriteFile(filepath.Join(dir, databaseName), []byte("not a sqlite file\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := Open(context.Background(), dir, testNode); err == nil {
			if got != nil {
				got.Close()
			}
			t.Fatal("accepted corrupt file")
		}
	})
}

func TestUnsafeFileKindsAndSymlinks(t *testing.T) {
	t.Run("directory_as_database", func(t *testing.T) {
		dir := privateTempDir(t)
		if err := os.Mkdir(filepath.Join(dir, databaseName), 0700); err != nil {
			t.Fatal(err)
		}
		if got, err := Open(context.Background(), dir, testNode); !errors.Is(err, ErrUnsafePath) {
			if got != nil {
				got.Close()
			}
			t.Fatal(err)
		}
	})
	t.Run("symlink_database", func(t *testing.T) {
		dir := privateTempDir(t)
		target := filepath.Join(privateTempDir(t), "target")
		if err := os.WriteFile(target, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, databaseName)); err != nil {
			t.Skip("OS does not permit test symlinks:", err)
		}
		if got, err := Open(context.Background(), dir, testNode); !errors.Is(err, ErrUnsafePath) {
			if got != nil {
				got.Close()
			}
			t.Fatal(err)
		}
	})
	t.Run("symlink_directory", func(t *testing.T) {
		parent, target := privateTempDir(t), privateTempDir(t)
		dir := filepath.Join(parent, "link")
		if err := os.Symlink(target, dir); err != nil {
			t.Skip("OS does not permit test symlinks:", err)
		}
		if got, err := Open(context.Background(), dir, testNode); !errors.Is(err, ErrUnsafePath) {
			if got != nil {
				got.Close()
			}
			t.Fatal(err)
		}
	})
	t.Run("hardlink_database", func(t *testing.T) {
		dir := privateTempDir(t)
		target := filepath.Join(privateTempDir(t), "target")
		if err := os.WriteFile(target, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(target, filepath.Join(dir, databaseName)); err != nil {
			t.Skip("OS does not permit test hardlinks:", err)
		}
		if got, err := Open(context.Background(), dir, testNode); !errors.Is(err, ErrUnsafePath) {
			if got != nil {
				got.Close()
			}
			t.Fatal(err)
		}
	})
}
