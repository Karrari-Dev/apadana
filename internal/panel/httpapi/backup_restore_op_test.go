package httpapi

import (
	"testing"
)

func TestRestoreOperationStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	uuid := "01234567-89ab-cdef-0123-456789abcdef"
	opID := restoreOperationID(uuid)
	if !validRestoreOpID(opID) {
		t.Fatalf("invalid opID: %q", opID)
	}
	if _, ok := readRestoreOp(dir, opID); ok {
		t.Fatal("expected missing before write")
	}
	writeRestoreOp(dir, opID, "completed")
	status, ok := readRestoreOp(dir, opID)
	if !ok || status != "completed" {
		t.Fatalf("got (%q, %v), want (completed, true)", status, ok)
	}
	if _, ok := readRestoreOp(dir, "ffffffffffffffffffffffffffffffff"); ok {
		t.Fatal("expected mismatch for different opID")
	}
	writeRestoreOp(dir, opID, "failed")
	status, ok = readRestoreOp(dir, opID)
	if !ok || status != "failed" {
		t.Fatalf("got (%q, %v), want (failed, true)", status, ok)
	}
}
