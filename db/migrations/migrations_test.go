package migrations

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestMigrationManifestMatchesTheEmbeddedFiles(t *testing.T) {
	entries, err := Manifest()
	if err != nil || len(entries) != 74 {
		t.Fatal("migration manifest unavailable")
	}
	for i, entry := range entries {
		if !strings.HasPrefix(entry.Name, fmt.Sprintf("%04d_", i+1)) {
			t.Fatal("migration numbering has a gap")
		}
		if i > 0 && entries[i-1].Name >= entry.Name {
			t.Fatal("migration ordering is not unique")
		}
		body, err := Files.ReadFile(entry.Name)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(body)) != entry.SHA256 {
			t.Fatal("active migration checksum changed")
		}
	}
	entries[0].Name = "caller-mutation"
	again, err := Manifest()
	if err != nil || again[0].Name != "0001_sync.sql" {
		t.Fatal("caller mutated manifest")
	}
}
